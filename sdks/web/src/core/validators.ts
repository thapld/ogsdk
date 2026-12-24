import { assertDecimalAmount } from "./decimal.ts";
import { OgsValidationError } from "./errors.ts";
import type {
  AdNetwork,
  AdSsvCallbackPayload,
  GameManifestResponse,
  ManifestUrls,
  OgsJwtClaims,
  TargetScope,
} from "./types.ts";

export const GAME_SLUG_PATTERN = /^[a-z0-9-]+$/;
export const CONFIG_HASH_PATTERN = /^[a-f0-9]{16,64}$/;
export const COUNTRY_CODE_PATTERN = /^[A-Z]{2}$/;
export const MANIFEST_URL_PATTERN = /^https:\/\/.+\?v=[a-f0-9]{8}$/;
export const MAX_ACCESS_TOKEN_TTL_SECONDS = 900;
export const MAX_CONTENT_REF_LENGTH = 64;

const ALLOWED_AD_NETWORKS = new Set<AdNetwork>([
  "ADMOB",
  "APPLOVIN_MAX",
  "IRONSOURCE",
  "UNITY_ADS",
]);

export interface HttpsUrlValidationOptions {
  readonly allowInsecureLocalhost?: boolean;
  readonly label?: string;
}

/**
 * Strict URL parser enforcing exact protocol === "https:".
 * Rejects localhost-prefix spoofing (e.g. http://localhost.evil.com) and embedded credentials.
 * Cleartext http:// is permitted ONLY for exact localhost / 127.0.0.1 / [::1] when
 * allowInsecureLocalhost is explicitly enabled.
 */
export function validateHttpsUrl(
  rawUrl: string,
  options?: HttpsUrlValidationOptions,
): URL {
  const label = options?.label ?? "URL";
  if (typeof rawUrl !== "string") {
    throw new OgsValidationError(`${label} must be a non-empty string.`);
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    throw new OgsValidationError(`${label} must not be empty.`);
  }
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new OgsValidationError(`${label} contains forbidden control characters.`);
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new OgsValidationError(`Malformed ${label}: '${trimmed}'.`);
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new OgsValidationError(`${label} must not contain embedded credentials.`);
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (host.length === 0) {
    throw new OgsValidationError(`${label} missing hostname.`);
  }
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (
    parsed.protocol === "http:" &&
    options?.allowInsecureLocalhost === true &&
    (host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1")
  ) {
    return parsed;
  }
  throw new OgsValidationError(
    `${label} must use https:// (got '${parsed.protocol}//${host}').`,
  );
}

export function validateGameSlug(gameSlug: string): string {
  if (!GAME_SLUG_PATTERN.test(gameSlug)) {
    throw new OgsValidationError(
      `Invalid gameSlug '${gameSlug}': must match ${GAME_SLUG_PATTERN.source}`,
    );
  }
  return gameSlug;
}

export function validateConfigHash(configHash: string): string {
  if (!CONFIG_HASH_PATTERN.test(configHash)) {
    throw new OgsValidationError(
      `Invalid config_hash '${configHash}': must match ${CONFIG_HASH_PATTERN.source}`,
    );
  }
  return configHash;
}

export function validateCountryCode(countryCode: string): string {
  if (!COUNTRY_CODE_PATTERN.test(countryCode)) {
    throw new OgsValidationError(
      `Invalid country_code '${countryCode}': expected ISO-3166 alpha-2 uppercase.`,
    );
  }
  return countryCode;
}

export function validateIdempotencyKey(key: string): string {
  if (typeof key !== "string" || key.length < 8 || key.length > 128) {
    throw new OgsValidationError(
      "Idempotency-Key must be a string between 8 and 128 characters.",
    );
  }
  return key;
}

export function validateTargetScope(scope?: TargetScope): TargetScope | undefined {
  if (!scope) {
    return undefined;
  }
  if (scope.content_ref !== undefined && scope.content_ref.length > MAX_CONTENT_REF_LENGTH) {
    throw new OgsValidationError(
      `target_scope.content_ref exceeds maximum length ${MAX_CONTENT_REF_LENGTH}.`,
    );
  }
  return scope;
}

export function validateManifestUrls(urls: ManifestUrls): ManifestUrls {
  for (const key of ["i18n", "fonts", "art", "audio"] as const) {
    const val = urls[key];
    if (typeof val !== "string" || !MANIFEST_URL_PATTERN.test(val)) {
      throw new OgsValidationError(
        `Invalid manifest_urls.${key}: must be an https URL with ?v=<sha256[0..8]>.`,
      );
    }
  }
  return urls;
}

export function validateGameManifestResponse(payload: unknown): GameManifestResponse {
  if (payload === null || typeof payload !== "object") {
    throw new OgsValidationError("GameManifestResponse must be an object.");
  }
  const m = payload as Partial<GameManifestResponse>;
  if (typeof m.game_slug !== "string" || m.game_slug.length === 0) {
    throw new OgsValidationError("GameManifestResponse missing game_slug.");
  }
  if (typeof m.tenant_id !== "string" || m.tenant_id.length === 0) {
    throw new OgsValidationError("GameManifestResponse missing tenant_id.");
  }
  if (typeof m.locale !== "string" || m.locale.length === 0) {
    throw new OgsValidationError("GameManifestResponse missing locale.");
  }
  validateConfigHash(String(m.config_hash ?? ""));
  if (!Array.isArray(m.fonts) || !Array.isArray(m.skus)) {
    throw new OgsValidationError("GameManifestResponse requires fonts[] and skus[] arrays.");
  }
  for (const sku of m.skus) {
    if (!sku || typeof sku.sku_id !== "string" || typeof sku.currency !== "string") {
      throw new OgsValidationError("GameManifestResponse sku entry missing sku_id or currency.");
    }
    assertDecimalAmount(sku.price_dec, `skus.${sku.sku_id}.price_dec`);
  }
  return m as GameManifestResponse;
}

export function validateJwtClaims(claims: unknown): OgsJwtClaims {
  if (claims === null || typeof claims !== "object") {
    throw new OgsValidationError("JWT claims must be an object.");
  }
  const c = claims as Partial<OgsJwtClaims>;
  if (typeof c.iss !== "string" || c.iss.length === 0) {
    throw new OgsValidationError("JWT claims missing iss.");
  }
  if (!Array.isArray(c.aud) || c.aud.length === 0 || !c.aud.every((a) => typeof a === "string" && a.length > 0)) {
    throw new OgsValidationError("JWT claims require non-empty aud string array.");
  }
  if (typeof c.sub !== "string" || !c.sub.startsWith("ogs_")) {
    throw new OgsValidationError("JWT claims sub must start with 'ogs_'.");
  }
  if (typeof c.tenant_id !== "string" || c.tenant_id.length === 0) {
    throw new OgsValidationError("JWT claims missing tenant_id.");
  }
  if (typeof c.app_id !== "string" || c.app_id.length === 0) {
    throw new OgsValidationError("JWT claims missing app_id.");
  }
  if (typeof c.role !== "string" || c.role.length === 0) {
    throw new OgsValidationError("JWT claims missing role.");
  }
  if (typeof c.sv !== "number" || !Number.isInteger(c.sv) || c.sv < 1) {
    throw new OgsValidationError("JWT claims sv must be an integer >= 1.");
  }
  if (typeof c.iat !== "number" || !Number.isInteger(c.iat) || typeof c.exp !== "number" || !Number.isInteger(c.exp)) {
    throw new OgsValidationError("JWT claims iat and exp must be integer UNIX seconds.");
  }
  const ttl = c.exp - c.iat;
  if (ttl <= 0 || ttl > MAX_ACCESS_TOKEN_TTL_SECONDS) {
    throw new OgsValidationError(
      `JWT claims TTL (${ttl}s) must be within (0, ${MAX_ACCESS_TOKEN_TTL_SECONDS}] seconds.`,
    );
  }
  return c as OgsJwtClaims;
}

export function validateAdSsvCallback(payload: unknown): AdSsvCallbackPayload {
  if (payload === null || typeof payload !== "object") {
    throw new OgsValidationError("Ad SSV callback payload must be an object.");
  }
  const p = payload as Record<string, unknown>;
  if (typeof p.network !== "string" || !ALLOWED_AD_NETWORKS.has(p.network as AdNetwork)) {
    throw new OgsValidationError(`Unsupported ad network '${String(p.network ?? "")}'.`);
  }
  for (const required of ["ssv_tx_id", "intent_id", "placement_id", "signature"] as const) {
    if (typeof p[required] !== "string" || p[required].length === 0) {
      throw new OgsValidationError(`Ad SSV callback missing required field '${required}'.`);
    }
  }
  if (p.reward_amount_dec !== undefined) {
    assertDecimalAmount(p.reward_amount_dec, "reward_amount_dec");
  }
  if (p.target_scope !== undefined && typeof p.target_scope === "object" && p.target_scope !== null) {
    validateTargetScope(p.target_scope as TargetScope);
  }
  return p as unknown as AdSsvCallbackPayload;
}

/**
 * 3-tier config merge (Platform Default -> Tenant Override -> App/Channel Override):
 * Platform Default (optional) -> Tenant/Brand Override -> App/Channel Override.
 */
export function mergeConfig3Tier<T extends Record<string, unknown>>(
  platformDefault: Partial<T>,
  tenantOverride: Partial<T>,
  appChannelOverride: Partial<T>,
  allowPlatformDefaultFallback: boolean,
): Partial<T> {
  if (allowPlatformDefaultFallback) {
    return {
      ...platformDefault,
      ...tenantOverride,
      ...appChannelOverride,
    };
  }
  return {
    ...tenantOverride,
    ...appChannelOverride,
  };
}

/**
 * Fail-closed compile-time profile provider filter.
 */
export function filterAllowedProviders(
  configuredProviders: readonly string[],
  allowedProviders: readonly string[],
): string[] {
  const allowedSet = new Set(allowedProviders);
  const seen = new Set<string>();
  const result: string[] = [];
  for (const provider of configuredProviders) {
    if (allowedSet.has(provider) && !seen.has(provider)) {
      seen.add(provider);
      result.push(provider);
    }
  }
  return result;
}
