import crypto from "node:crypto";

const POSITIVE_DECIMAL_RE =
  /^([1-9][0-9]*(\.[0-9]{1,8})?|0\.([1-9][0-9]{0,7}|0[1-9][0-9]{0,6}|00[1-9][0-9]{0,5}|000[1-9][0-9]{0,4}|0000[1-9][0-9]{0,3}|00000[1-9][0-9]{0,2}|000000[1-9][0-9]?|0000000[1-9]))$/;
const CURRENCY_CODE_RE = /^[A-Z0-9_]{2,32}$/;

export class WalletApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly title?: string;
  readonly detail?: string;
  readonly retryable: boolean;

  constructor(status: number, code: string, detail?: string, title?: string) {
    super(`OGS Wallet API error (HTTP ${status}, code=${code}): ${detail ?? title ?? ""}`);
    this.name = "WalletApiError";
    this.status = status;
    this.code = code;
    this.title = title;
    this.detail = detail;
    this.retryable = status === 429 || (status >= 500 && status <= 599);
  }
}

export interface ManagedWalletConfig {
  readonly baseUrl: string;
  readonly serviceKey: string;
  readonly maxRetries?: number;
  readonly retryBaseDelayMs?: number;
  readonly timeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

export interface WalletBalanceResponse {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly account_id: string;
  readonly currency: string;
  readonly balance_dec: string;
  readonly updated_at?: string | null;
}

export interface WalletDebitRequest {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly currency: string;
  readonly amount_dec: string;
  readonly reason_code: string;
  readonly reference_id: string;
  readonly memo?: string;
  readonly metadata?: Readonly<Record<string, string>>;
}

export interface WalletCreditRequest {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly currency: string;
  readonly amount_dec: string;
  readonly reason_code: string;
  readonly reference_id: string;
  readonly memo?: string;
  readonly metadata?: Readonly<Record<string, string>>;
}

export interface WalletRefundRequest {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly currency: string;
  readonly original_reference_id: string;
  readonly reference_id?: string;
  readonly amount_dec: string;
  readonly reason_code: string;
  readonly memo?: string;
  readonly metadata?: Readonly<Record<string, string>>;
}

export interface WalletMutationResponse {
  readonly ledger_tx_id: string;
  readonly idempotent_replay: boolean;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly currency: string;
  readonly amount_dec: string;
  readonly balance_dec: string;
  readonly committed_at: string;
}

function validatePositiveDecimal(amountDec: string): void {
  if (!POSITIVE_DECIMAL_RE.test(amountDec)) {
    throw new Error(`amount_dec '${amountDec}' must be a strictly positive canonical decimal string (scale <= 8).`);
  }
}

function validateIdempotencyKey(key: string): void {
  if (!key || key.length < 8 || key.length > 128) {
    throw new Error("Idempotency-Key must be between 8 and 128 characters.");
  }
}

export class ManagedWalletClient {
  private readonly baseUrl: string;
  private readonly serviceKey: string;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(config: ManagedWalletConfig) {
    const trimmed = config.baseUrl.trim().replace(/\/+$/, "");
    if (!trimmed) throw new Error("baseUrl is required.");
    if (!config.serviceKey.trim()) throw new Error("serviceKey is required.");
    this.baseUrl = trimmed;
    this.serviceKey = config.serviceKey.trim();
    this.maxRetries = Math.max(0, Math.min(5, config.maxRetries ?? 2));
    this.retryBaseDelayMs = config.retryBaseDelayMs ?? 50;
    this.timeoutMs = config.timeoutMs ?? 5_000;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async getBalance(params: {
    readonly tenant_id: string;
    readonly app_id: string;
    readonly openid: string;
    readonly currency: string;
  }): Promise<WalletBalanceResponse> {
    if (!params.tenant_id || !params.app_id || !params.openid || !CURRENCY_CODE_RE.test(params.currency)) {
      throw new Error("Invalid balance query parameters.");
    }
    const qs = new URLSearchParams({
      tenant_id: params.tenant_id,
      app_id: params.app_id,
      openid: params.openid,
      currency: params.currency,
    });
    return this.requestJson<WalletBalanceResponse>("GET", `/internal/ogs/v1/wallet/balance?${qs.toString()}`);
  }

  async debit(request: WalletDebitRequest, idempotencyKey: string): Promise<WalletMutationResponse> {
    if (!request.tenant_id || !request.app_id || !request.openid || !request.reference_id || !request.reason_code) {
      throw new Error("Missing required fields for wallet debit.");
    }
    if (!CURRENCY_CODE_RE.test(request.currency)) {
      throw new Error(`Invalid currency code '${request.currency}'.`);
    }
    validatePositiveDecimal(request.amount_dec);
    validateIdempotencyKey(idempotencyKey);
    return this.requestJson<WalletMutationResponse>("POST", "/internal/ogs/v1/wallet/debit", request, idempotencyKey);
  }

  async credit(request: WalletCreditRequest, idempotencyKey: string): Promise<WalletMutationResponse> {
    if (!request.tenant_id || !request.app_id || !request.openid || !request.reference_id || !request.reason_code) {
      throw new Error("Missing required fields for wallet credit.");
    }
    if (!CURRENCY_CODE_RE.test(request.currency)) {
      throw new Error(`Invalid currency code '${request.currency}'.`);
    }
    validatePositiveDecimal(request.amount_dec);
    validateIdempotencyKey(idempotencyKey);
    return this.requestJson<WalletMutationResponse>("POST", "/internal/ogs/v1/wallet/credit", request, idempotencyKey);
  }

  async refund(request: WalletRefundRequest, idempotencyKey: string): Promise<WalletMutationResponse> {
    if (
      !request.tenant_id ||
      !request.app_id ||
      !request.openid ||
      !request.original_reference_id ||
      !request.reason_code
    ) {
      throw new Error("Missing required fields for wallet refund.");
    }
    if (!CURRENCY_CODE_RE.test(request.currency)) {
      throw new Error(`Invalid currency code '${request.currency}'.`);
    }
    validatePositiveDecimal(request.amount_dec);
    validateIdempotencyKey(idempotencyKey);
    return this.requestJson<WalletMutationResponse>("POST", "/internal/ogs/v1/wallet/refund", request, idempotencyKey);
  }

  private async requestJson<T>(
    method: "GET" | "POST",
    pathAndQuery: string,
    body?: unknown,
    idempotencyKey?: string,
  ): Promise<T> {
    const reqId = `req_${crypto.randomBytes(12).toString("hex")}`;
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const maxAttempts = this.maxRetries + 1;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const headers: Record<string, string> = {
          Accept: "application/json",
          "X-OGS-Service-Key": this.serviceKey,
          "X-Request-Id": reqId,
        };
        if (payload !== undefined) headers["Content-Type"] = "application/json";
        if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;

        const resp = await this.fetchImpl(`${this.baseUrl}${pathAndQuery}`, {
          method,
          headers,
          body: payload,
          signal: controller.signal,
        });
        const text = await resp.text();
        if (resp.ok) {
          return JSON.parse(text) as T;
        }
        let parsed: Record<string, unknown> = {};
        try {
          parsed = JSON.parse(text) as Record<string, unknown>;
        } catch {
          // non-json error body
        }
        const err = new WalletApiError(
          resp.status,
          String(parsed.code ?? `HTTP_${resp.status}`),
          String(parsed.detail ?? parsed.message ?? text),
          typeof parsed.title === "string" ? parsed.title : undefined,
        );
        if (err.retryable && attempt + 1 < maxAttempts) {
          await new Promise((r) => setTimeout(r, this.retryBaseDelayMs * (1 << attempt)));
          continue;
        }
        throw err;
      } catch (err) {
        if (err instanceof WalletApiError) {
          throw err;
        }
        if (attempt + 1 < maxAttempts) {
          await new Promise((r) => setTimeout(r, this.retryBaseDelayMs * (1 << attempt)));
          continue;
        }
        throw err;
      } finally {
        clearTimeout(timer);
      }
    }
    throw new Error("Wallet request failed after retries.");
  }
}
