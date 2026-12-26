import crypto from "node:crypto";
import { importEd25519PublicKey, OgsServerAuthError, type JWKSVerifier } from "./jwks.ts";

export const DEFAULT_WEBHOOK_MAX_SKEW_SEC = 300;

export type WalletOwnershipMode = "APP_OWNED_LEDGER" | "EXTERNAL_SEAMLESS";

export type FulfillmentSource =
  | "IAP"
  | "SUBSCRIPTION"
  | "WEB_TOPUP"
  | "REWARDED_AD"
  | "PLATFORM_COIN"
  | "LIVEOPS_CHECKIN"
  | "LIVEOPS_PROMO"
  | "MAIL_CLAIM";

export const VALID_WALLET_OWNERSHIP_MODES: readonly WalletOwnershipMode[] = [
  "APP_OWNED_LEDGER",
  "EXTERNAL_SEAMLESS",
];

export const VALID_FULFILLMENT_SOURCES: readonly FulfillmentSource[] = [
  "IAP",
  "SUBSCRIPTION",
  "WEB_TOPUP",
  "REWARDED_AD",
  "PLATFORM_COIN",
  "LIVEOPS_CHECKIN",
  "LIVEOPS_PROMO",
  "MAIL_CLAIM",
];

export const NON_FIAT_FULFILLMENT_SOURCES: ReadonlySet<FulfillmentSource> = new Set<FulfillmentSource>([
  "REWARDED_AD",
  "LIVEOPS_CHECKIN",
  "LIVEOPS_PROMO",
  "MAIL_CLAIM",
]);

const CANONICAL_DECIMAL_RE = /^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$/;

export function isNonFiatFulfillmentSource(source: string): boolean {
  return NON_FIAT_FULFILLMENT_SOURCES.has(source as FulfillmentSource);
}

export function validateFulfillmentEvent(evt: FulfillmentEvent): void {
  if (!evt || typeof evt !== "object" || Array.isArray(evt)) {
    throw new OgsServerAuthError(
      "WEBHOOK_INVALID_PAYLOAD",
      "Fulfillment webhook payload must be a JSON object.",
    );
  }
  if (
    typeof evt.wallet_ownership_mode !== "string" ||
    !VALID_WALLET_OWNERSHIP_MODES.includes(evt.wallet_ownership_mode as WalletOwnershipMode)
  ) {
    throw new OgsServerAuthError(
      "WEBHOOK_INVALID_PAYLOAD",
      `Unsupported wallet_ownership_mode '${String(evt.wallet_ownership_mode)}'.`,
    );
  }
  if (
    typeof evt.source !== "string" ||
    !VALID_FULFILLMENT_SOURCES.includes(evt.source as FulfillmentSource)
  ) {
    throw new OgsServerAuthError(
      "WEBHOOK_INVALID_PAYLOAD",
      `Unsupported fulfillment source '${String(evt.source)}'.`,
    );
  }
  if (!isNonFiatFulfillmentSource(evt.source)) {
    if (typeof evt.currency !== "string" || evt.currency.trim().length === 0) {
      throw new OgsServerAuthError(
        "WEBHOOK_INVALID_PAYLOAD",
        `currency is required for monetary fulfillment source '${evt.source}'.`,
      );
    }
    if (typeof evt.gross_fiat_dec !== "string" || !CANONICAL_DECIMAL_RE.test(evt.gross_fiat_dec.trim())) {
      throw new OgsServerAuthError(
        "WEBHOOK_INVALID_PAYLOAD",
        `Valid canonical gross_fiat_dec is required for monetary fulfillment source '${evt.source}'.`,
      );
    }
  } else {
    if (evt.currency !== undefined && evt.currency !== null && typeof evt.currency !== "string") {
      throw new OgsServerAuthError(
        "WEBHOOK_INVALID_PAYLOAD",
        "currency must be a string when present.",
      );
    }
    if (evt.gross_fiat_dec !== undefined && evt.gross_fiat_dec !== null) {
      if (typeof evt.gross_fiat_dec !== "string") {
        throw new OgsServerAuthError(
          "WEBHOOK_INVALID_PAYLOAD",
          "gross_fiat_dec must be a canonical decimal string.",
        );
      }
      if (evt.gross_fiat_dec !== "" && !CANONICAL_DECIMAL_RE.test(evt.gross_fiat_dec.trim())) {
        throw new OgsServerAuthError(
          "WEBHOOK_INVALID_PAYLOAD",
          "gross_fiat_dec must be a canonical decimal string.",
        );
      }
    }
  }
}

export interface WebhookVerifierConfig {
  readonly publicKeys?: Readonly<Record<string, crypto.KeyObject | Uint8Array>>;
  readonly keyResolver?: Pick<JWKSVerifier, "getPublicKey">;
  readonly hmacSecret?: string | Uint8Array;
  readonly requireHmac?: boolean;
  readonly expectedTenantId?: string;
  readonly expectedAppId?: string;
  readonly maxSkewSec?: number;
  readonly nowMs?: () => number;
}

export interface SessionRevokedEvent {
  readonly event_id: string;
  readonly event_type: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly family_ids?: readonly string[];
  readonly session_version: number;
  readonly reason: string;
  readonly revoked_at: string;
}

export interface SecurityAlertEvent {
  readonly event_id: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly event_type: string;
  readonly device_id?: string;
  readonly ip_hash?: string;
  readonly risk_score?: number;
  readonly occurred_at: string;
  readonly metadata: Readonly<Record<string, string>>;
}

export interface TargetScope {
  readonly tenant_id?: string;
  readonly openid?: string;
  readonly user_id?: string;
  readonly server_id?: string;
  readonly role_id?: string;
  readonly content_ref?: string;
}

export type SubscriptionLifecycleState =
  | "activate"
  | "grace"
  | "renew"
  | "recover"
  | "cancel"
  | "expire_or_hold"
  | "revoke";

export interface SubscriptionLifecycle {
  readonly lifecycle_state: SubscriptionLifecycleState | (string & {});
  readonly provider_subscription_id: string;
  readonly original_transaction_id?: string;
  readonly linked_purchase_token?: string;
  readonly expires_at?: string;
  readonly has_authoritative_expiry: boolean;
  readonly auto_renew: boolean;
}

export interface FulfillmentEvent {
  readonly event_id: string;
  readonly event_type: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly legacy_uid?: string;
  readonly wallet_ownership_mode: WalletOwnershipMode;
  readonly target_scope?: TargetScope;
  readonly idempotency_key: string;
  readonly source: FulfillmentSource;
  readonly provider: string;
  readonly provider_ref?: string;
  readonly provider_payment_ref?: string;
  readonly provider_account_id?: string;
  readonly environment: string;
  readonly sku_id: string;
  readonly store_product_id?: string;
  readonly product_type: string;
  readonly grant_payload: Readonly<Record<string, unknown>>;
  readonly subscription?: SubscriptionLifecycle;
  readonly currency?: string;
  readonly currency_exponent?: number;
  readonly gross_fiat_dec?: string;
  readonly amount_minor_str?: string;
  readonly external_order_id: string;
  readonly ad_event_id?: string;
  readonly order_no?: string;
  readonly out_order_no?: string;
  readonly extras_params?: string;
  readonly issued_at: string;
}

export interface RefundNoticeEvent {
  readonly event_id: string;
  readonly event_type: string;
  readonly notice_kind: string;
  readonly dispute_state?: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly idempotency_key: string;
  readonly original_external_order_id: string;
  readonly order_no?: string;
  readonly provider: string;
  readonly provider_ref?: string;
  readonly currency: string;
  readonly currency_exponent?: number;
  readonly refund_amount_dec: string;
  readonly refund_amount_minor_str?: string;
  readonly is_partial: boolean;
  readonly reason: string;
  readonly issued_at: string;
}

export function canonicalWebhookMessage(
  timestamp: string,
  eventId: string,
  rawBody: string | Uint8Array,
): string {
  const bodyBuf = typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
  const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
  return `${timestamp}.${eventId}.${bodyHash}`;
}

export function computeWebhookHmac(
  secret: string | Uint8Array,
  canonicalMessage: string,
): string {
  const hex = crypto
    .createHmac("sha256", secret)
    .update(canonicalMessage, "utf8")
    .digest("hex");
  return `sha256=${hex}`;
}

function getHeader(
  headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
  name: string,
): string {
  if (headers instanceof Headers) {
    return (headers.get(name) ?? "").trim();
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return (v[0] ?? "").trim();
      return (v ?? "").trim();
    }
  }
  return "";
}

function decodeEd25519Sig(raw: string): Buffer {
  const clean = raw.trim();
  const b64Url = Buffer.from(clean, "base64url");
  if (b64Url.byteLength === 64) return b64Url;
  const b64Std = Buffer.from(clean, "base64");
  if (b64Std.byteLength === 64) return b64Std;
  throw new OgsServerAuthError("WEBHOOK_INVALID_SIGNATURE", "Invalid Ed25519 signature encoding.");
}

function timingSafeEqualStrings(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.byteLength === bb.byteLength && crypto.timingSafeEqual(ab, bb);
}

export class WebhookVerifier {
  private readonly staticKeys = new Map<string, crypto.KeyObject>();
  private readonly keyResolver?: Pick<JWKSVerifier, "getPublicKey">;
  private readonly hmacSecret?: Buffer;
  private readonly requireHmac: boolean;
  private readonly expectedTenantId?: string;
  private readonly expectedAppId?: string;
  private readonly maxSkewSec: number;
  private readonly nowMs: () => number;

  constructor(config: WebhookVerifierConfig) {
    if ((!config.publicKeys || Object.keys(config.publicKeys).length === 0) && !config.keyResolver) {
      throw new OgsServerAuthError("CONFIG_ERROR", "publicKeys or keyResolver is required.");
    }
    if (config.publicKeys) {
      for (const [kid, k] of Object.entries(config.publicKeys)) {
        this.staticKeys.set(kid, importEd25519PublicKey(k));
      }
    }
    this.keyResolver = config.keyResolver;
    const rawSecret = config.hmacSecret
      ? typeof config.hmacSecret === "string"
        ? Buffer.from(config.hmacSecret, "utf8")
        : Buffer.from(config.hmacSecret)
      : undefined;
    this.hmacSecret = rawSecret && rawSecret.byteLength > 0 ? rawSecret : undefined;
    this.requireHmac = Boolean(config.requireHmac);
    if (this.requireHmac && !this.hmacSecret) {
      throw new OgsServerAuthError("CONFIG_ERROR", "requireHmac is true but hmacSecret is empty or unset.");
    }
    if (config.expectedTenantId !== undefined) {
      const trimmed = config.expectedTenantId.trim();
      if (config.expectedTenantId.length > 0 && trimmed.length === 0) {
        throw new OgsServerAuthError("CONFIG_ERROR", "expectedTenantId must not be whitespace-only.");
      }
      this.expectedTenantId = trimmed.length > 0 ? trimmed : undefined;
    }
    if (config.expectedAppId !== undefined) {
      const trimmed = config.expectedAppId.trim();
      if (config.expectedAppId.length > 0 && trimmed.length === 0) {
        throw new OgsServerAuthError("CONFIG_ERROR", "expectedAppId must not be whitespace-only.");
      }
      this.expectedAppId = trimmed.length > 0 ? trimmed : undefined;
    }
    this.maxSkewSec = config.maxSkewSec ?? DEFAULT_WEBHOOK_MAX_SKEW_SEC;
    this.nowMs = config.nowMs ?? (() => Date.now());
  }

  async verify(
    headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
    rawBody: string | Uint8Array,
  ): Promise<void> {
    const tsRaw = getHeader(headers, "X-OGS-Timestamp");
    const eventId = getHeader(headers, "X-OGS-Event-Id");
    const keyId = getHeader(headers, "X-OGS-Key-Id");
    const edSigRaw = getHeader(headers, "X-OGS-Signature-Ed25519");
    const hmacHdr = getHeader(headers, "X-OGS-Signature");

    if (!tsRaw || !eventId || !keyId || !edSigRaw) {
      throw new OgsServerAuthError("WEBHOOK_MISSING_HEADERS", "Missing required OGS webhook headers.");
    }
    let tsSec = Number.parseInt(tsRaw, 10);
    if (!Number.isFinite(tsSec) || tsSec <= 0) {
      throw new OgsServerAuthError("WEBHOOK_TIMESTAMP_SKEW", "Invalid X-OGS-Timestamp header.");
    }
    if (tsSec > 1_000_000_000_000) {
      tsSec = Math.floor(tsSec / 1000);
    }
    const nowSec = Math.floor(this.nowMs() / 1000);
    if (Math.abs(nowSec - tsSec) > this.maxSkewSec) {
      throw new OgsServerAuthError("WEBHOOK_TIMESTAMP_SKEW", "Webhook timestamp outside allowed skew window.");
    }

    const canonical = canonicalWebhookMessage(tsRaw, eventId, rawBody);
    const pubKey = this.staticKeys.get(keyId) ?? (await this.keyResolver?.getPublicKey(keyId));
    if (!pubKey) {
      throw new OgsServerAuthError("WEBHOOK_INVALID_SIGNATURE", `Unknown webhook key_id '${keyId}'.`);
    }
    const sigBytes = decodeEd25519Sig(edSigRaw);
    if (!crypto.verify(null, Buffer.from(canonical, "utf8"), pubKey, sigBytes)) {
      throw new OgsServerAuthError("WEBHOOK_INVALID_SIGNATURE", "Ed25519 webhook signature invalid.");
    }

    if (this.requireHmac) {
      if (!this.hmacSecret || !hmacHdr) {
        throw new OgsServerAuthError("WEBHOOK_INVALID_SIGNATURE", "Missing required HMAC-SHA256 signature or secret.");
      }
      const expected = Buffer.from(computeWebhookHmac(this.hmacSecret, canonical), "utf8");
      const actual = Buffer.from(hmacHdr.toLowerCase(), "utf8");
      if (expected.byteLength !== actual.byteLength || !crypto.timingSafeEqual(expected, actual)) {
        throw new OgsServerAuthError("WEBHOOK_INVALID_SIGNATURE", "HMAC-SHA256 webhook signature invalid.");
      }
    } else if (this.hmacSecret && hmacHdr.length > 0) {
      const expected = Buffer.from(computeWebhookHmac(this.hmacSecret, canonical), "utf8");
      const actual = Buffer.from(hmacHdr.toLowerCase(), "utf8");
      if (expected.byteLength !== actual.byteLength || !crypto.timingSafeEqual(expected, actual)) {
        throw new OgsServerAuthError("WEBHOOK_INVALID_SIGNATURE", "HMAC-SHA256 webhook signature invalid.");
      }
    }

    if (this.expectedTenantId || this.expectedAppId) {
      const text = typeof rawBody === "string" ? rawBody : Buffer.from(rawBody).toString("utf8");
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new OgsServerAuthError("WEBHOOK_INVALID_PAYLOAD", "Webhook body is not valid JSON.");
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new OgsServerAuthError("WEBHOOK_INVALID_PAYLOAD", "Webhook JSON payload must be a JSON object.");
      }
      const scope = parsed as { tenant_id?: unknown; app_id?: unknown };
      if (this.expectedTenantId) {
        const gotTenant = typeof scope.tenant_id === "string" ? scope.tenant_id : "";
        if (!timingSafeEqualStrings(gotTenant, this.expectedTenantId)) {
          throw new OgsServerAuthError("WEBHOOK_TENANT_MISMATCH", "Webhook tenant_id does not match expectedTenantId.");
        }
      }
      if (this.expectedAppId) {
        const gotApp = typeof scope.app_id === "string" ? scope.app_id : "";
        if (!timingSafeEqualStrings(gotApp, this.expectedAppId)) {
          throw new OgsServerAuthError("WEBHOOK_TENANT_MISMATCH", "Webhook app_id does not match expectedAppId.");
        }
      }
    }
  }

  async verifyJson<T>(
    headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
    rawBody: string | Uint8Array,
  ): Promise<T> {
    await this.verify(headers, rawBody);
    const text = typeof rawBody === "string" ? rawBody : Buffer.from(rawBody).toString("utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new OgsServerAuthError("WEBHOOK_INVALID_PAYLOAD", "Webhook body is not valid JSON.");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new OgsServerAuthError("WEBHOOK_INVALID_PAYLOAD", "Webhook JSON payload must be a JSON object.");
    }
    return parsed as T;
  }

  verifySessionRevoked(
    headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
    rawBody: string | Uint8Array,
  ): Promise<SessionRevokedEvent> {
    return this.verifyJson<SessionRevokedEvent>(headers, rawBody);
  }

  async verifyFulfillment(
    headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
    rawBody: string | Uint8Array,
  ): Promise<FulfillmentEvent> {
    const evt = await this.verifyJson<FulfillmentEvent>(headers, rawBody);
    validateFulfillmentEvent(evt);
    return evt;
  }

  verifyRefundNotice(
    headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
    rawBody: string | Uint8Array,
  ): Promise<RefundNoticeEvent> {
    return this.verifyJson<RefundNoticeEvent>(headers, rawBody);
  }

  verifySecurityAlert(
    headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
    rawBody: string | Uint8Array,
  ): Promise<SecurityAlertEvent> {
    return this.verifyJson<SecurityAlertEvent>(headers, rawBody);
  }
}
