import crypto from "node:crypto";

export const DEFAULT_ISSUER = "https://auth.ogs.internal";
export const DEFAULT_JWT_LEEWAY_SEC = 30;
export const DEFAULT_JWKS_CACHE_TTL_MS = 300_000;
export const DEFAULT_REFETCH_COOLDOWN_MS = 5_000;
export const DEFAULT_JWKS_FETCH_TIMEOUT_MS = 5_000;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export class OgsServerAuthError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "OgsServerAuthError";
    this.code = code;
  }
}

export interface AccessClaims {
  readonly iss: string;
  readonly aud: readonly string[];
  readonly sub: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly role: string;
  readonly sv: number;
  readonly is_guest?: boolean;
  readonly legacy_uid?: string;
  readonly amr?: readonly string[];
  readonly iat: number;
  readonly nbf?: number;
  readonly exp: number;
  readonly jti?: string;
}

export interface JwksVerifierConfig {
  readonly jwksUrl?: string;
  readonly expectedIssuer?: string;
  readonly expectedAud?: string;
  readonly expectedTenant?: string;
  readonly expectedApp?: string;
  readonly leewaySec?: number;
  readonly cacheTtlMs?: number;
  readonly refetchCooldownMs?: number;
  readonly fetchTimeoutMs?: number;
  readonly staticKeys?: Readonly<Record<string, crypto.KeyObject | Uint8Array>>;
  readonly fetchImpl?: typeof fetch;
  readonly nowMs?: () => number;
}

export function importEd25519PublicKey(rawOrKey: crypto.KeyObject | Uint8Array): crypto.KeyObject {
  if (rawOrKey instanceof crypto.KeyObject) {
    return rawOrKey;
  }
  if (rawOrKey.byteLength !== 32) {
    throw new OgsServerAuthError("INVALID_PUBLIC_KEY", "Ed25519 public key must be 32 bytes.");
  }
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(rawOrKey)]),
    format: "der",
    type: "spki",
  });
}

export class JWKSVerifier {
  private readonly jwksUrl: string;
  private readonly expectedIssuer: string;
  private readonly expectedAud?: string;
  private readonly expectedTenant?: string;
  private readonly expectedApp?: string;
  private readonly leewaySec: number;
  private readonly cacheTtlMs: number;
  private readonly refetchCooldownMs: number;
  private readonly fetchTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly nowMs: () => number;
  private readonly staticKeys = new Map<string, crypto.KeyObject>();
  private fetchedKeys = new Map<string, crypto.KeyObject>();
  private readonly minSvByAccount = new Map<string, number>();
  private lastFetchMs = 0;
  private lastAttemptMs = 0;
  private inFlightRefresh: Promise<void> | null = null;

  constructor(config: JwksVerifierConfig) {
    this.jwksUrl = (config.jwksUrl ?? "").trim();
    if (!this.jwksUrl && (!config.staticKeys || Object.keys(config.staticKeys).length === 0)) {
      throw new OgsServerAuthError("CONFIG_ERROR", "Either jwksUrl or staticKeys is required.");
    }
    this.expectedIssuer = (config.expectedIssuer ?? DEFAULT_ISSUER).trim();
    this.expectedAud = config.expectedAud?.trim();
    this.expectedTenant = config.expectedTenant?.trim();
    this.expectedApp = config.expectedApp?.trim();
    this.leewaySec = config.leewaySec ?? DEFAULT_JWT_LEEWAY_SEC;
    this.cacheTtlMs = config.cacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS;
    this.refetchCooldownMs = config.refetchCooldownMs ?? DEFAULT_REFETCH_COOLDOWN_MS;
    this.fetchTimeoutMs = config.fetchTimeoutMs ?? DEFAULT_JWKS_FETCH_TIMEOUT_MS;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.nowMs = config.nowMs ?? (() => Date.now());

    if (config.staticKeys) {
      for (const [kid, k] of Object.entries(config.staticKeys)) {
        this.staticKeys.set(kid, importEd25519PublicKey(k));
      }
    }
  }

  revokeBelow(tenantId: string, openid: string, minSessionVersion: number): void {
    if (!tenantId || !openid || minSessionVersion <= 0) return;
    const key = `${tenantId}|${openid}`;
    const cur = this.minSvByAccount.get(key) ?? 0;
    if (minSessionVersion > cur) {
      this.minSvByAccount.set(key, minSessionVersion);
    }
  }

  applySessionRevokedEvent(evt: {
    readonly tenant_id: string;
    readonly openid: string;
    readonly session_version: number;
  }): void {
    this.revokeBelow(evt.tenant_id, evt.openid, evt.session_version);
  }

  async refreshJwks(): Promise<void> {
    if (!this.jwksUrl) return;
    if (this.inFlightRefresh) {
      return this.inFlightRefresh;
    }
    let run!: Promise<void>;
    run = (async () => {
      try {
        const resp = await this.fetchImpl(this.jwksUrl, {
          method: "GET",
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(this.fetchTimeoutMs),
        });
        if (!resp.ok) {
          throw new OgsServerAuthError("JWKS_FETCH_FAILED", `JWKS fetch returned HTTP ${resp.status}.`);
        }
        const doc = (await resp.json()) as {
          keys?: Array<{ kty?: string; crv?: string; alg?: string; kid?: string; x?: string }>;
        };
        const parsed = new Map<string, crypto.KeyObject>();
        for (const k of doc.keys ?? []) {
          if (k.kty !== "OKP" || k.crv !== "Ed25519" || k.alg !== "EdDSA" || !k.kid || !k.x) {
            continue;
          }
          const raw = Buffer.from(k.x, "base64url");
          if (raw.byteLength !== 32) continue;
          parsed.set(k.kid, importEd25519PublicKey(raw));
        }
        if (parsed.size === 0) {
          throw new OgsServerAuthError("JWKS_EMPTY", "JWKS document contained zero valid Ed25519 keys.");
        }
        // Atomically replace fetched keys so signing keys removed from JWKS are immediately evicted.
        this.fetchedKeys = parsed;
        const ts = this.nowMs();
        this.lastFetchMs = ts;
        this.lastAttemptMs = ts;
      } finally {
        this.lastAttemptMs = this.nowMs();
        if (this.inFlightRefresh === run) {
          this.inFlightRefresh = null;
        }
      }
    })();
    this.inFlightRefresh = run;
    return run;
  }

  async getPublicKey(kid: string): Promise<crypto.KeyObject> {
    const cleanKid = kid.trim();
    if (!cleanKid) {
      throw new OgsServerAuthError("UNKNOWN_KID", "JWT header missing kid.");
    }
    const pinned = this.staticKeys.get(cleanKid);
    if (pinned) {
      return pinned;
    }
    const now = this.nowMs();
    const cached = this.fetchedKeys.get(cleanKid);
    const stale = Boolean(this.jwksUrl) && (this.lastFetchMs === 0 || now - this.lastFetchMs >= this.cacheTtlMs);

    if (cached && !stale) {
      return cached;
    }
    if (!this.jwksUrl) {
      throw new OgsServerAuthError("UNKNOWN_KID", `Unknown JWKS kid '${cleanKid}'.`);
    }
    const canAttempt =
      this.inFlightRefresh !== null ||
      this.lastAttemptMs === 0 ||
      now - this.lastAttemptMs >= this.refetchCooldownMs;
    if (!canAttempt) {
      if (cached) return cached;
      throw new OgsServerAuthError("UNKNOWN_KID", `Unknown JWKS kid '${cleanKid}'.`);
    }
    try {
      await this.refreshJwks();
    } catch (err) {
      if (cached) return cached;
      throw err;
    }
    const resolved = this.fetchedKeys.get(cleanKid);
    if (!resolved) {
      throw new OgsServerAuthError("UNKNOWN_KID", `Unknown JWKS kid '${cleanKid}'.`);
    }
    return resolved;
  }

  async verifyAccessToken(rawToken: string): Promise<AccessClaims> {
    let token = rawToken.trim();
    if (token.toLowerCase().startsWith("bearer ")) {
      token = token.slice(7).trim();
    }
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new OgsServerAuthError("INVALID_TOKEN", "Malformed JWT compact serialization.");
    }

    let hdr: { alg?: string; typ?: string; kid?: string };
    try {
      hdr = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as {
        alg?: string;
        typ?: string;
        kid?: string;
      };
    } catch {
      throw new OgsServerAuthError("INVALID_TOKEN", "Malformed JWT header.");
    }
    if (hdr.alg !== "EdDSA" || hdr.typ !== "at+jwt" || !hdr.kid) {
      throw new OgsServerAuthError("INVALID_TOKEN", "JWT header must specify alg=EdDSA, typ=at+jwt, and kid.");
    }

    const sigBytes = Buffer.from(parts[2], "base64url");
    if (sigBytes.byteLength !== 64) {
      throw new OgsServerAuthError("INVALID_TOKEN", "Invalid Ed25519 signature length.");
    }
    const pubKey = await this.getPublicKey(hdr.kid);
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, "utf8");
    const valid = crypto.verify(null, signingInput, pubKey, sigBytes);
    if (!valid) {
      throw new OgsServerAuthError("INVALID_TOKEN", "Ed25519 signature verification failed.");
    }

    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
    } catch {
      throw new OgsServerAuthError("INVALID_TOKEN", "Malformed JWT payload.");
    }

    const audRaw = payload.aud;
    const aud = typeof audRaw === "string" ? [audRaw] : Array.isArray(audRaw) ? audRaw.map(String) : [];
    const nowSec = Math.floor(this.nowMs() / 1000);
    const exp = typeof payload.exp === "number" ? payload.exp : 0;
    const iat = typeof payload.iat === "number" ? payload.iat : 0;
    const nbf = typeof payload.nbf === "number" ? payload.nbf : 0;

    if (exp <= 0 || nowSec > exp + this.leewaySec) {
      throw new OgsServerAuthError("TOKEN_EXPIRED", "Access token has expired.");
    }
    if (nbf > 0 && nowSec + this.leewaySec < nbf) {
      throw new OgsServerAuthError("INVALID_TOKEN", "Access token not yet valid.");
    }
    if (iat > 0 && nowSec + this.leewaySec < iat) {
      throw new OgsServerAuthError("INVALID_TOKEN", "Access token issued in the future.");
    }

    const iss = String(payload.iss ?? "");
    const sub = String(payload.sub ?? "");
    const tenantId = String(payload.tenant_id ?? "");
    const appId = String(payload.app_id ?? "");
    const role = String(payload.role ?? "");
    const sv = typeof payload.sv === "number" ? payload.sv : 0;

    if (iss !== this.expectedIssuer) {
      throw new OgsServerAuthError("INVALID_TOKEN", "JWT issuer mismatch.");
    }
    if (this.expectedAud && !aud.includes(this.expectedAud)) {
      throw new OgsServerAuthError("INVALID_TOKEN", "JWT audience mismatch.");
    }
    if (this.expectedTenant && tenantId !== this.expectedTenant) {
      throw new OgsServerAuthError("INVALID_TOKEN", "JWT tenant_id mismatch.");
    }
    if (this.expectedApp && appId !== this.expectedApp) {
      throw new OgsServerAuthError("INVALID_TOKEN", "JWT app_id mismatch.");
    }
    if (!sub || !tenantId || sv < 1) {
      throw new OgsServerAuthError("INVALID_TOKEN", "JWT missing required sub, tenant_id, or sv.");
    }

    const minSv = this.minSvByAccount.get(`${tenantId}|${sub}`) ?? 0;
    if (minSv > 0 && sv < minSv) {
      throw new OgsServerAuthError("TOKEN_REVOKED", "Access token session_version has been revoked.");
    }

    return {
      iss,
      aud,
      sub,
      tenant_id: tenantId,
      app_id: appId,
      role,
      sv,
      is_guest: typeof payload.is_guest === "boolean" ? payload.is_guest : undefined,
      legacy_uid: typeof payload.legacy_uid === "string" ? payload.legacy_uid : undefined,
      amr: Array.isArray(payload.amr) ? payload.amr.map(String) : undefined,
      iat,
      nbf: nbf > 0 ? nbf : undefined,
      exp,
      jti: typeof payload.jti === "string" ? payload.jti : undefined,
    };
  }
}
