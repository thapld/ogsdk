import { bytesToHex, sha256Hex as sha256BytesToHex } from "./ed25519.ts";
import { OgsValidationError } from "./errors.ts";
import type {
  AltchaChallenge,
  AltchaPayload,
  EcP256PublicKeyJwk,
  OgsTrustedDeviceKeyRecord,
  OgsTrustedDeviceKeyStore,
} from "./types.ts";

// ---------------------------------------------------------------------------
// Base64 / Base64URL helpers (Chrome 83+ & Node 20+ compatible, zero deps)
// ---------------------------------------------------------------------------

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function randomHex(byteCount = 16): string {
  const cryptoObj = typeof globalThis !== "undefined" ? globalThis.crypto : undefined;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
    throw new OgsValidationError(
      "Cryptographically secure random generator (globalThis.crypto.getRandomValues) is required.",
    );
  }
  const buf = new Uint8Array(byteCount);
  cryptoObj.getRandomValues(buf);
  return bytesToHex(buf);
}

// ---------------------------------------------------------------------------
// Pure-TS SHA-256 (FIPS 180-4) fallback + SubtleCrypto fast path for ALTCHA
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Sync(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export async function sha256TextHex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function") {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(digest));
  }
  return sha256BytesToHex(bytes);
}

/**
 * Pure native ALTCHA SHA-256 Proof-of-Work solver (zero WebView, zero third-party deps).
 * Solves SHA-256(salt + number) == challenge and returns the base64-encoded AltchaPayload JSON.
 */
export async function solveAltchaChallenge(
  challenge: AltchaChallenge,
  options?: { readonly signal?: AbortSignal; readonly yieldEvery?: number },
): Promise<{ readonly token: string; readonly payload: AltchaPayload }> {
  if (challenge.algorithm !== "SHA-256") {
    throw new OgsValidationError(`Unsupported ALTCHA algorithm '${String(challenge.algorithm)}'.`);
  }
  if (!challenge.challenge || !challenge.salt || !challenge.signature) {
    throw new OgsValidationError("ALTCHA challenge missing required fields.");
  }
  const maxNum = Number.isInteger(challenge.maxnumber) && challenge.maxnumber >= 0 ? challenge.maxnumber : 0;
  const target = challenge.challenge.toLowerCase().trim();
  const encoder = new TextEncoder();
  const yieldEvery = options?.yieldEvery ?? 4096;
  const useSubtle =
    typeof crypto !== "undefined" &&
    Boolean(crypto.subtle) &&
    typeof crypto.subtle.digest === "function" &&
    maxNum <= 5000;

  for (let n = 0; n <= maxNum; n++) {
    if (options?.signal?.aborted) {
      throw new OgsValidationError("ALTCHA solver aborted.");
    }
    const candidate = `${challenge.salt}${n}`;
    let hex: string;
    if (useSubtle) {
      const digest = await crypto.subtle.digest("SHA-256", encoder.encode(candidate));
      hex = bytesToHex(new Uint8Array(digest));
    } else {
      hex = bytesToHex(sha256Sync(encoder.encode(candidate)));
      if (yieldEvery > 0 && n > 0 && n % yieldEvery === 0) {
        await Promise.resolve();
      }
    }
    if (hex === target) {
      const payload: AltchaPayload = {
        algorithm: "SHA-256",
        challenge: challenge.challenge,
        number: n,
        salt: challenge.salt,
        signature: challenge.signature,
      };
      const jsonBytes = encoder.encode(JSON.stringify(payload));
      return {
        token: bytesToBase64(jsonBytes),
        payload,
      };
    }
  }

  throw new OgsValidationError(
    `Failed to solve ALTCHA PoW challenge within maxnumber=${maxNum}.`,
  );
}

// ---------------------------------------------------------------------------
// Trusted Device ES256 P-256 (Non-Extractable WebCrypto + IndexedDB Store)
// ---------------------------------------------------------------------------

export class InMemoryTrustedDeviceKeyStore implements OgsTrustedDeviceKeyStore {
  private readonly map = new Map<string, OgsTrustedDeviceKeyRecord>();

  async get(deviceId: string): Promise<OgsTrustedDeviceKeyRecord | null> {
    return this.map.get(deviceId) ?? null;
  }

  async put(record: OgsTrustedDeviceKeyRecord): Promise<void> {
    this.map.set(record.deviceId, record);
  }

  async delete(deviceId: string): Promise<void> {
    this.map.delete(deviceId);
  }
}

/**
 * Browser IndexedDB store persisting non-extractable WebCrypto CryptoKey objects
 * (never serializes private key bytes to localStorage or sessionStorage).
 */
export class IndexedDbTrustedDeviceKeyStore implements OgsTrustedDeviceKeyStore {
  private readonly dbName: string;
  private readonly storeName = "trusted_device_keys";

  constructor(dbName = "ogs_sdk_trusted_devices") {
    this.dbName = dbName;
  }

  private openDb(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName, { keyPath: "deviceId" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB."));
    });
  }

  async get(deviceId: string): Promise<OgsTrustedDeviceKeyRecord | null> {
    const db = await this.openDb();
    try {
      return await new Promise<OgsTrustedDeviceKeyRecord | null>((resolve, reject) => {
        const tx = db.transaction(this.storeName, "readonly");
        const req = tx.objectStore(this.storeName).get(deviceId);
        req.onsuccess = () => resolve((req.result as OgsTrustedDeviceKeyRecord | undefined) ?? null);
        req.onerror = () => reject(req.error ?? new Error("IndexedDB read failed."));
      });
    } finally {
      db.close();
    }
  }

  async put(record: OgsTrustedDeviceKeyRecord): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, "readwrite");
        tx.objectStore(this.storeName).put(record);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error("IndexedDB write failed."));
      });
    } finally {
      db.close();
    }
  }

  async delete(deviceId: string): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, "readwrite");
        tx.objectStore(this.storeName).delete(deviceId);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error("IndexedDB delete failed."));
      });
    } finally {
      db.close();
    }
  }
}

export function createDefaultTrustedDeviceKeyStore(): OgsTrustedDeviceKeyStore {
  if (typeof indexedDB !== "undefined" && typeof indexedDB.open === "function") {
    return new IndexedDbTrustedDeviceKeyStore();
  }
  return new InMemoryTrustedDeviceKeyStore();
}

/**
 * Builds canonical ES256 message matching server `CanonicalDeviceProofMessage`:
 * "<nonce>|<timestamp>|<tenant_id>|<device_id>".
 */
export function buildCanonicalDeviceProofMessage(
  nonce: string,
  timestampUnixSec: number,
  tenantId: string,
  deviceId: string,
): string {
  return `${nonce}|${timestampUnixSec}|${tenantId}|${deviceId}`;
}

export class OgsTrustedDeviceManager {
  private readonly keyStore: OgsTrustedDeviceKeyStore;

  constructor(keyStore?: OgsTrustedDeviceKeyStore) {
    this.keyStore = keyStore ?? createDefaultTrustedDeviceKeyStore();
  }

  async getOrCreateKeyPair(deviceId: string): Promise<OgsTrustedDeviceKeyRecord> {
    if (!deviceId || deviceId.length < 8 || deviceId.length > 128) {
      throw new OgsValidationError("deviceId must be between 8 and 128 characters.");
    }
    const existing = await this.keyStore.get(deviceId);
    if (existing) {
      return existing;
    }
    if (typeof crypto === "undefined" || !crypto.subtle) {
      throw new OgsValidationError("WebCrypto SubtleCrypto is required for ES256 Trusted Device keys.");
    }
    const pair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false, // Strictly non-extractable private key!
      ["sign", "verify"],
    )) as CryptoKeyPair;

    const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
    if (exported.kty !== "EC" || exported.crv !== "P-256" || !exported.x || !exported.y) {
      throw new OgsValidationError("Failed to export EC P-256 public key JWK.");
    }
    const record: OgsTrustedDeviceKeyRecord = {
      deviceId,
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      publicKeyJwk: {
        kty: "EC",
        crv: "P-256",
        x: exported.x,
        y: exported.y,
      },
    };
    await this.keyStore.put(record);
    return record;
  }

  /**
   * Signs canonical "<nonce>|<timestamp>|<tenant_id>|<device_id>" with the non-extractable P-256 key
   * and returns X-OGS-Device-Proof header formatted as "<device_id>.<timestamp>.<nonce>.<sig_b64url>".
   */
  async signDeviceProof(
    nonce: string,
    tenantId: string,
    deviceId: string,
    timestampUnixSec: number,
  ): Promise<string> {
    if (!nonce || nonce.length < 8 || nonce.length > 128) {
      throw new OgsValidationError("Device proof nonce must be between 8 and 128 characters.");
    }
    if (!tenantId) {
      throw new OgsValidationError("tenantId is required to sign X-OGS-Device-Proof.");
    }
    const record = await this.keyStore.get(deviceId);
    if (!record) {
      throw new OgsValidationError(
        `No trusted device P-256 keypair found for deviceId '${deviceId}'. Call trustDevice() first.`,
      );
    }
    const canonical = buildCanonicalDeviceProofMessage(nonce, timestampUnixSec, tenantId, deviceId);
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      record.privateKey,
      new TextEncoder().encode(canonical),
    );
    const sigB64Url = bytesToBase64Url(new Uint8Array(sigBuf));
    return `${deviceId}.${timestampUnixSec}.${nonce}.${sigB64Url}`;
  }

  async deleteKeyPair(deviceId: string): Promise<void> {
    await this.keyStore.delete(deviceId);
  }
}

// ---------------------------------------------------------------------------
// Native WebAuthn Passkey Helper (navigator.credentials.create / get)
// ---------------------------------------------------------------------------

export interface WebAuthnCredentialsContainerLike {
  create(options?: CredentialCreationOptions): Promise<Credential | null>;
  get(options?: CredentialRequestOptions): Promise<Credential | null>;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function decodeCredentialDescriptors(
  raw: unknown,
): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(raw)) {
    return undefined;
  }
  const out: PublicKeyCredentialDescriptor[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i] as Record<string, unknown>;
    if (item && typeof item.id === "string") {
      out.push({
        type: (item.type as PublicKeyCredentialType) ?? "public-key",
        id: toArrayBuffer(base64UrlToBytes(item.id)),
        ...(Array.isArray(item.transports)
          ? { transports: item.transports as AuthenticatorTransport[] }
          : {}),
      });
    }
  }
  return out;
}

function extractPublicKeyNode(options: Readonly<Record<string, unknown>>): Record<string, unknown> {
  if (options.publicKey && typeof options.publicKey === "object") {
    return options.publicKey as Record<string, unknown>;
  }
  return options as Record<string, unknown>;
}

export async function createWebAuthnPasskeyCredential(
  serverOptions: Readonly<Record<string, unknown>>,
  credentialsContainer?: WebAuthnCredentialsContainerLike,
): Promise<Record<string, unknown>> {
  const container =
    credentialsContainer ??
    (typeof navigator !== "undefined" ? (navigator.credentials as WebAuthnCredentialsContainerLike) : undefined);
  if (!container || typeof container.create !== "function") {
    throw new OgsValidationError("WebAuthn navigator.credentials.create is not available in this environment.");
  }
  const pk = extractPublicKeyNode(serverOptions);
  const userObj = (pk.user ?? {}) as Record<string, unknown>;
  const publicKey: PublicKeyCredentialCreationOptions = {
    ...(pk as unknown as PublicKeyCredentialCreationOptions),
    challenge: toArrayBuffer(base64UrlToBytes(String(pk.challenge ?? ""))),
    user: {
      ...(userObj as unknown as PublicKeyCredentialUserEntity),
      id: toArrayBuffer(base64UrlToBytes(String(userObj.id ?? ""))),
    },
    ...(pk.excludeCredentials
      ? { excludeCredentials: decodeCredentialDescriptors(pk.excludeCredentials) }
      : {}),
  };

  const created = (await container.create({ publicKey })) as PublicKeyCredential | null;
  if (!created) {
    throw new OgsValidationError("Passkey registration was cancelled or returned no credential.");
  }
  const resp = created.response as AuthenticatorAttestationResponse;
  return {
    id: created.id,
    rawId: bytesToBase64Url(new Uint8Array(created.rawId)),
    type: created.type,
    response: {
      clientDataJSON: bytesToBase64Url(new Uint8Array(resp.clientDataJSON)),
      attestationObject: bytesToBase64Url(new Uint8Array(resp.attestationObject)),
      ...(typeof resp.getTransports === "function" ? { transports: resp.getTransports() } : {}),
    },
  };
}

export async function getWebAuthnPasskeyAssertion(
  serverOptions: Readonly<Record<string, unknown>>,
  credentialsContainer?: WebAuthnCredentialsContainerLike,
): Promise<Record<string, unknown>> {
  const container =
    credentialsContainer ??
    (typeof navigator !== "undefined" ? (navigator.credentials as WebAuthnCredentialsContainerLike) : undefined);
  if (!container || typeof container.get !== "function") {
    throw new OgsValidationError("WebAuthn navigator.credentials.get is not available in this environment.");
  }
  const pk = extractPublicKeyNode(serverOptions);
  const publicKey: PublicKeyCredentialRequestOptions = {
    ...(pk as unknown as PublicKeyCredentialRequestOptions),
    challenge: toArrayBuffer(base64UrlToBytes(String(pk.challenge ?? ""))),
    ...(pk.allowCredentials
      ? { allowCredentials: decodeCredentialDescriptors(pk.allowCredentials) }
      : {}),
  };

  const assertion = (await container.get({ publicKey })) as PublicKeyCredential | null;
  if (!assertion) {
    throw new OgsValidationError("Passkey login was cancelled or returned no assertion.");
  }
  const resp = assertion.response as AuthenticatorAssertionResponse;
  return {
    id: assertion.id,
    rawId: bytesToBase64Url(new Uint8Array(assertion.rawId)),
    type: assertion.type,
    response: {
      clientDataJSON: bytesToBase64Url(new Uint8Array(resp.clientDataJSON)),
      authenticatorData: bytesToBase64Url(new Uint8Array(resp.authenticatorData)),
      signature: bytesToBase64Url(new Uint8Array(resp.signature)),
      ...(resp.userHandle ? { userHandle: bytesToBase64Url(new Uint8Array(resp.userHandle)) } : {}),
    },
  };
}
