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
}

export interface RequestOptions {
  readonly method: "GET" | "POST" | "DELETE";
  readonly path: string;
  readonly query?: Readonly<Record<string, string | undefined>>;
  readonly body?: unknown;
  readonly auth?: boolean;
  readonly includeAppKey?: boolean;
  readonly idempotencyKey?: string;
  readonly extraHeaders?: Readonly<Record<string, string>>;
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
    const url = this.buildUrl(options.path, options.query);
    const headers = this.buildHeaders(options);
    return this.executeWithTimeout(
      url,
      {
        method: options.method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      },
      (response) => this.handleJsonResponse<T>(response),
    );
  }

  async requestRaw(
    options: RequestOptions,
  ): Promise<{ readonly status: number; readonly headers: Headers; readonly text: string }> {
    const url = this.buildUrl(options.path, options.query);
    const headers = this.buildHeaders(options);
    return this.executeWithTimeout(
      url,
      {
        method: options.method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      },
      async (response) => {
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
          throw parseApiError(response.status, parsed, requestId);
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

    return this.executeWithTimeout(
      url,
      {
        method: "GET",
        headers,
      },
      async (response) => {
        if (response.status === 304) {
          if (!cached) {
            throw parseApiError(304, {
              code: "OGS_CACHE_MISS_304",
              message: "Received HTTP 304 Not Modified without a cached snapshot.",
            });
          }
          return {
            data: cached.data,
            etag: cached.etag,
            configHash: cached.configHash,
            notModified: true,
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
          data: validated,
          etag,
          configHash,
          notModified: false,
        };
      },
    );
  }

  clearCache(): void {
    this.etagCache.clear();
  }

  private buildHeaders(options: RequestOptions): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...(options.extraHeaders ?? {}),
    };

    if (options.body !== undefined) {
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
      throw parseApiError(response.status, parsed, requestId);
    }
    return parsed as T;
  }
}
