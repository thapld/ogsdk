import { OgsError, OgsNetworkError, OgsValidationError, parseApiError } from "./errors.ts";
import type { CachedResult, FetchLike, OgsSessionStore } from "./types.ts";
import { validateHttpsUrl } from "./validators.ts";

export interface HttpTransportConfig {
  readonly baseUrl: string;
  readonly appKey?: string;
  readonly timeoutMs: number;
  readonly allowInsecureLocalhost?: boolean;
  readonly fetchImpl: FetchLike;
  readonly sessionStore: OgsSessionStore;
  readonly useCookieRefresh?: boolean;
  readonly maxSafeRetries?: number;
  readonly retryBaseDelayMs?: number;
  readonly onServerTime?: (headerValue: string) => void;
  readonly ensureFreshSession?: () => Promise<void>;
  readonly refreshOnUnauthorized?: () => Promise<boolean>;
}

export interface RequestOptions {
  readonly method: "GET" | "POST" | "PUT" | "DELETE";
  readonly path: string;
  readonly query?: Readonly<Record<string, string | undefined>>;
  readonly body?: unknown;
  /** Optional raw JSON body string sent verbatim without JSON.stringify (preserves integers > 2^53). */
  readonly rawBody?: string;
  readonly auth?: boolean;
  readonly includeAppKey?: boolean;
  readonly idempotencyKey?: string;
  readonly extraHeaders?: Readonly<Record<string, string>>;
  readonly includeCredentials?: boolean;
  readonly skipAutoRefresh?: boolean;
  readonly retrySafe?: boolean;
}

interface EtagCacheEntry<T> {
  readonly etag: string;
  readonly configHash?: string;
  readonly data: T;
}

export class OgsHttpTransport {
  private readonly baseUrl: string;
  private readonly appKey?: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;
  private readonly sessionStore: OgsSessionStore;
  private readonly useCookieRefresh: boolean;
  private readonly maxSafeRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly onServerTime?: (headerValue: string) => void;
  private readonly ensureFreshSession?: () => Promise<void>;
  private readonly refreshOnUnauthorized?: () => Promise<boolean>;
  private readonly etagCache = new Map<string, EtagCacheEntry<unknown>>();

  constructor(config: HttpTransportConfig) {
    const trimmed = config.baseUrl.replace(/\/+$/, "");
    validateHttpsUrl(trimmed, {
      allowInsecureLocalhost: config.allowInsecureLocalhost,
      label: "baseUrl",
    });
    this.baseUrl = trimmed;
    this.appKey = config.appKey;
    this.timeoutMs = config.timeoutMs;
    this.fetchImpl = config.fetchImpl;
    this.sessionStore = config.sessionStore;
    this.useCookieRefresh = Boolean(config.useCookieRefresh);
    this.maxSafeRetries =
      config.maxSafeRetries !== undefined && config.maxSafeRetries >= 0
        ? Math.min(config.maxSafeRetries, 5)
        : 2;
    this.retryBaseDelayMs =
      config.retryBaseDelayMs !== undefined && config.retryBaseDelayMs >= 0
        ? config.retryBaseDelayMs
        : 100;
    this.onServerTime = config.onServerTime;
    this.ensureFreshSession = config.ensureFreshSession;
    this.refreshOnUnauthorized = config.refreshOnUnauthorized;
  }

  hasAppKey(): boolean {
    return Boolean(this.appKey && this.appKey.length >= 8);
  }

  buildUrl(path: string, query?: Readonly<Record<string, string | undefined>>): string {
    const url = new URL(`${this.baseUrl}${path}`);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== "") {
          url.searchParams.set(k, v);
        }
      }
    }
    return url.toString();
  }

  async requestJson<T>(options: RequestOptions): Promise<T> {
    const res = await this.requestJsonWithRawText<T>(options);
    return res.data;
  }

  async requestJsonWithRawText<T>(
    options: RequestOptions,
  ): Promise<{ readonly data: T; readonly rawText: string }> {
    if (options.auth && !options.skipAutoRefresh && this.ensureFreshSession) {
      await this.ensureFreshSession();
    }

    const canReplay401 = Boolean(
      options.auth &&
        !options.skipAutoRefresh &&
        this.refreshOnUnauthorized &&
        !OgsHttpTransport.isNonReplayAuthPath(options.path),
    );

    const runOnce = async (): Promise<{ readonly data: T; readonly rawText: string }> => {
      const url = this.buildUrl(options.path, options.query);
      const headers = this.buildHeaders(options);
      const init: RequestInit = {
        method: options.method,
        headers,
        body:
          options.rawBody !== undefined
            ? options.rawBody
            : options.body !== undefined
              ? JSON.stringify(options.body)
              : undefined,
        ...(options.includeCredentials || this.useCookieRefresh
          ? { credentials: "include" as RequestCredentials }
          : {}),
      };
      return this.executeWithTimeout(url, init, (response) =>
        this.handleJsonResponseWithRawText<T>(response),
      );
    };

    const canRetryTransient = this.isTransientRetryAllowed(options);
    const maxAttempts = canRetryTransient ? this.maxSafeRetries + 1 : 1;

    let did401Replay = false;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        return await runOnce();
      } catch (err) {
        if (
          canReplay401 &&
          !did401Replay &&
          err instanceof OgsError &&
          OgsHttpTransport.isAccessTokenUnauthorized(options.path, err)
        ) {
          const refreshed = await this.refreshOnUnauthorized!();
          if (refreshed) {
            did401Replay = true;
            return await runOnce();
          }
        }
        const isTimeoutErr =
          err instanceof OgsNetworkError && err.message.indexOf("timed out") !== -1;
        const retryableErr =
          (!isTimeoutErr && err instanceof OgsNetworkError) ||
          (err instanceof OgsError && err.retryable);
        if (canRetryTransient && retryableErr && attempt + 1 < maxAttempts) {
          await this.sleepBackoff(attempt);
          continue;
        }
        throw err;
      }
    }
    throw new OgsNetworkError("Request failed after retries.");
  }

  private static readonly ACCESS_TOKEN_401_CODES = new Set([
    "UNAUTHORIZED",
    "TOKEN_EXPIRED",
    "INVALID_TOKEN",
    "INVALID_ACCESS_TOKEN",
    "ACCESS_TOKEN_EXPIRED",
    "MISSING_TOKEN",
    "OGS_HTTP_401",
  ]);

  private static isNonReplayAuthPath(path: string): boolean {
    return (
      path === "/v1/auth/refresh" ||
      path === "/v1/auth/guest" ||
      path.indexOf("/v1/auth/oauth/") === 0 ||
      path.indexOf("/v1/auth/passkey/login/") === 0 ||
      path.indexOf("/v1/auth/telegram/") === 0
    );
  }

  private static isAccessTokenUnauthorized(path: string, err: OgsError): boolean {
    if (err.httpStatus !== 401 || OgsHttpTransport.isNonReplayAuthPath(path)) {
      return false;
    }
    return OgsHttpTransport.ACCESS_TOKEN_401_CODES.has(err.code.toUpperCase());
  }

  async requestRaw(
    options: RequestOptions,
  ): Promise<{ readonly status: number; readonly headers: Headers; readonly text: string }> {
    if (options.auth && !options.skipAutoRefresh && this.ensureFreshSession) {
      await this.ensureFreshSession();
    }
    const url = this.buildUrl(options.path, options.query);
    const headers = this.buildHeaders(options);
    return this.executeWithTimeout(
      url,
      {
        method: options.method,
        headers,
        body:
          options.rawBody !== undefined
            ? options.rawBody
            : options.body !== undefined
              ? JSON.stringify(options.body)
              : undefined,
        ...(options.includeCredentials || this.useCookieRefresh
          ? { credentials: "include" as RequestCredentials }
          : {}),
      },
      async (response) => {
        this.captureServerTime(response);
        const text = response.status === 204 ? "" : await response.text();
        if (!response.ok) {
          let parsed: unknown = text;
          if (text.length > 0) {
            try {
              parsed = JSON.parse(text);
            } catch {
              parsed = text;
            }
          }
          const requestId =
            response.headers.get("x-request-id") ??
            response.headers.get("X-Request-Id") ??
            undefined;
          throw parseApiError(response.status, parsed, requestId, text);
        }
        return {
          status: response.status,
          headers: response.headers,
          text,
        };
      },
    );
  }

  async getCachedJson<T>(
    options: Omit<RequestOptions, "method" | "body">,
    validate?: (raw: unknown) => T,
  ): Promise<CachedResult<T>> {
    const url = this.buildUrl(options.path, options.query);
    const cached = this.etagCache.get(url) as EtagCacheEntry<T> | undefined;
    const extraHeaders: Record<string, string> = {
      ...(options.extraHeaders ?? {}),
    };
    if (cached && !extraHeaders["If-None-Match"]) {
      extraHeaders["If-None-Match"] = cached.etag;
    }

    const headers = this.buildHeaders({
      ...options,
      method: "GET",
      extraHeaders,
    });

    const sendCachedAttempt = async (
      reqHeaders: Record<string, string>,
      allowCold304Recovery: boolean,
    ): Promise<CachedResult<T>> => {
      const outcome = await this.executeWithTimeout<
        { readonly retryWithoutEtag: true } | { readonly retryWithoutEtag: false; readonly result: CachedResult<T> }
      >(
        url,
        {
          method: "GET",
          headers: reqHeaders,
          ...(options.includeCredentials || this.useCookieRefresh
            ? { credentials: "include" as RequestCredentials }
            : {}),
        },
        async (response) => {
          this.captureServerTime(response);
          if (response.status === 304) {
            if (!cached) {
              if (allowCold304Recovery) {
                return { retryWithoutEtag: true };
              }
              throw parseApiError(304, {
                code: "OGS_CACHE_MISS_304",
                message: "Received HTTP 304 Not Modified without a cached snapshot.",
              });
            }
            return {
              retryWithoutEtag: false,
              result: {
                data: cached.data,
                etag: cached.etag,
                configHash: cached.configHash,
                notModified: true,
              },
            };
          }

          const parsed = await this.handleJsonResponse<unknown>(response);
          const validated = validate ? validate(parsed) : (parsed as T);
          const etag = response.headers.get("etag") ?? response.headers.get("ETag") ?? undefined;
          const configHash =
            response.headers.get("x-ogs-config-hash") ??
            response.headers.get("X-OGS-Config-Hash") ??
            undefined;

          if (etag) {
            this.etagCache.set(url, { etag, configHash, data: validated });
          }

          return {
            retryWithoutEtag: false,
            result: {
              data: validated,
              etag,
              configHash,
              notModified: false,
            },
          };
        },
      );

      if (outcome.retryWithoutEtag) {
        const freshHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(reqHeaders)) {
          if (k.toLowerCase() !== "if-none-match") {
            freshHeaders[k] = v;
          }
        }
        return sendCachedAttempt(freshHeaders, false);
      }
      return outcome.result;
    };

    const hasIfNoneMatch = Object.keys(headers).some((k) => k.toLowerCase() === "if-none-match");
    const maxAttempts = this.maxSafeRetries + 1;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        return await sendCachedAttempt(headers, !cached && hasIfNoneMatch);
      } catch (err) {
        const isTimeoutErr =
          err instanceof OgsNetworkError && err.message.indexOf("timed out") !== -1;
        const retryableErr =
          (!isTimeoutErr && err instanceof OgsNetworkError) ||
          (err instanceof OgsError && err.retryable);
        if (retryableErr && attempt + 1 < maxAttempts) {
          await this.sleepBackoff(attempt);
          continue;
        }
        throw err;
      }
    }
    throw new OgsNetworkError("GET request failed after retries.");
  }

  clearCache(): void {
    this.etagCache.clear();
  }

  private isTransientRetryAllowed(options: RequestOptions): boolean {
    if (options.retrySafe === false) {
      return false;
    }
    if (options.method === "GET") {
      return true;
    }
    // Only retry non-GET mutations when explicitly marked retrySafe AND carrying an Idempotency-Key.
    return Boolean(options.retrySafe && options.idempotencyKey);
  }

  private async sleepBackoff(attempt: number): Promise<void> {
    if (this.retryBaseDelayMs <= 0) {
      return;
    }
    const exp = this.retryBaseDelayMs * Math.pow(2, attempt);
    const jitter = Math.floor(Math.random() * Math.max(1, Math.floor(exp * 0.25)));
    await new Promise((resolve) => setTimeout(resolve, exp + jitter));
  }

  private captureServerTime(response: Response): void {
    if (!this.onServerTime) {
      return;
    }
    const raw =
      response.headers.get("x-ogs-server-time") ??
      response.headers.get("X-OGS-Server-Time");
    if (raw) {
      this.onServerTime(raw);
    }
  }

  private buildHeaders(options: RequestOptions): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "X-OGS-Client": "ogsdk",
      ...(options.extraHeaders ?? {}),
    };

    if (options.body !== undefined || options.rawBody !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    if (options.includeAppKey) {
      if (!this.appKey || this.appKey.length < 8) {
        throw new OgsValidationError(
          "X-OGS-App-Key is required (minimum 8 characters) for this endpoint.",
        );
      }
      headers["X-OGS-App-Key"] = this.appKey;
    }

    if (options.idempotencyKey) {
      headers["Idempotency-Key"] = options.idempotencyKey;
    }

    if (options.auth) {
      const session = this.sessionStore.get();
      if (!session?.access_token) {
        throw new OgsValidationError(
          "Authenticated session required before calling this endpoint.",
        );
      }
      headers["Authorization"] = `Bearer ${session.access_token}`;
    }

    return headers;
  }

  /**
   * Executes fetch and consumes the entire response body while keeping the
   * AbortController timeout active until body reading finishes.
   */
  private async executeWithTimeout<T>(
    url: string,
    init: RequestInit,
    consume: (response: Response) => Promise<T>,
  ): Promise<T> {
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);
    try {
      const response = await this.fetchImpl(url, {
        ...init,
        signal: controller.signal,
      });
      return await consume(response);
    } catch (err) {
      if (err instanceof OgsError) {
        throw err;
      }
      const message = timedOut
        ? `Request timed out after ${this.timeoutMs}ms.`
        : err instanceof Error
          ? err.message
          : "Network request failed.";
      throw new OgsNetworkError(message, err);
    } finally {
      clearTimeout(timer);
    }
  }

  private async handleJsonResponse<T>(response: Response): Promise<T> {
    const res = await this.handleJsonResponseWithRawText<T>(response);
    return res.data;
  }

  private async handleJsonResponseWithRawText<T>(
    response: Response,
  ): Promise<{ readonly data: T; readonly rawText: string }> {
    this.captureServerTime(response);
    const requestId =
      response.headers.get("x-request-id") ??
      response.headers.get("X-Request-Id") ??
      undefined;
    const text = await response.text();
    let parsed: unknown = undefined;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    if (!response.ok) {
      throw parseApiError(response.status, parsed, requestId, text);
    }
    return { data: parsed as T, rawText: text };
  }
}
