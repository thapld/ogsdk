import {
  sha256,
  sha256Hex,
  sha256HexAsync,
  verifyEd25519Base64,
  type OtaNativeCryptoBridge,
} from "./ed25519.ts";
import {
  OgsError,
  OgsNetworkError,
  OgsPolicyError,
  OgsValidationError,
} from "./errors.ts";
import type { OgsHttpTransport } from "./http.ts";
import type { FetchLike } from "./types.ts";
import { validateHttpsUrl } from "./validators.ts";
import {
  hasForbiddenAssetExecutablePath,
  inspectZipArchive,
  validateArchiveEntryPath,
} from "./zip.ts";

export type OtaPlatform =
  | "ios"
  | "android"
  | "web"
  | "unity_ios"
  | "unity_android"
  | "all";

export type OtaChannel = "dev" | "staging" | "prod";

export type StoreSafeOtaBundleType =
  | "WEB_BUNDLE_ZIP"
  | "UNITY_ADDRESSABLES"
  | "COCOS_MANIFEST"
  | "RN_JS_BUNDLE"
  | "ASSET_PACK_ZIP";

export type OtaBundleType = StoreSafeOtaBundleType | (string & {});

export const STORE_SAFE_OTA_BUNDLE_TYPES: readonly StoreSafeOtaBundleType[] = Object.freeze([
  "WEB_BUNDLE_ZIP",
  "UNITY_ADDRESSABLES",
  "COCOS_MANIFEST",
  "RN_JS_BUNDLE",
  "ASSET_PACK_ZIP",
]);

export const DEFAULT_OTA_WATCHDOG_MS = 10_000;
export const EMPTY_OTA_FILES_SHA256 =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const SEMVER_PATTERN =
  /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?$/;
const MAX_UINT64 = 18446744073709551615n;
const CONTENT_RANGE_PATTERN = /^bytes\s+(\d+)-(\d+)\/(\d+|\*)$/i;

const STORE_SAFE_ALLOWED_STORE_HOSTS = new Set<string>([
  "apps.apple.com",
  "itunes.apple.com",
  "play.google.com",
]);

const VALID_PLATFORMS = new Set<string>([
  "ios",
  "android",
  "web",
  "unity_ios",
  "unity_android",
  "all",
]);

const VALID_CHANNELS = new Set<string>(["dev", "staging", "prod"]);

const DEFAULT_DOWNLOAD_BASE_BACKOFF_MS = 200;
const DEFAULT_DOWNLOAD_MAX_BACKOFF_MS = 5_000;
const DEFAULT_DOWNLOAD_IDLE_TIMEOUT_MS = 15_000;
const POINTER_VERSION_STORAGE_PREFIX = "ogs_ota_pointer_ver:";

export interface OtaDeltaFile {
  readonly path: string;
  readonly sha256: string;
  readonly size_bytes: number;
  readonly url?: string;
}

export interface OtaManifestResponse {
  readonly release_id: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly game_slug?: string;
  readonly platform: OtaPlatform;
  readonly channel: OtaChannel;
  readonly bundle_type: OtaBundleType;
  readonly build_profile: string;
  readonly version: string;
  readonly min_native_version: string;
  readonly url?: string;
  readonly sha256?: string;
  readonly size_bytes?: number;
  readonly rollout_percent: number;
  readonly mandatory: boolean;
  readonly force_store_update: boolean;
  readonly store_url: string;
  readonly release_notes?: string;
  readonly signature_version?: 1 | 2;
  readonly pointer_version?: number;
  readonly ed25519_sig_b64?: string;
  readonly ed25519_sig_v2_b64?: string;
  readonly ed25519_key_id?: string;
  readonly files?: readonly OtaDeltaFile[];
  readonly published_at: string;
}

export interface LegacyMobileOtaManifestCompatPayload {
  readonly version: string;
  readonly channel: "staging" | "prod";
  readonly url?: string;
  readonly sha256?: string;
  readonly sizeBytes?: number;
  readonly minNativeVersion: string;
  readonly mandatory: boolean;
  readonly forceStoreUpdate: boolean;
  readonly storeUrl: string;
  readonly releaseNotesVi: string;
  readonly signature?: string;
  readonly signedPlatform?: OtaPlatform;
  readonly platform?: OtaPlatform;
  readonly pointerVersion?: number;
  readonly signatureVersion?: 1 | 2;
  readonly ed25519SigV2B64?: string;
  readonly ed25519KeyId?: string;
  readonly files?: readonly OtaDeltaFile[];
  readonly publishedAt: string;
}

export type OtaTelemetryEventType =
  | "CHECKED"
  | "DOWNLOAD_STARTED"
  | "DOWNLOAD_COMPLETED"
  | "VERIFIED"
  | "APPLIED"
  | "MARKED_READY"
  | "ROLLBACK_TRIGGERED"
  | "VERIFY_FAILED"
  | "STORE_REDIRECT";

export interface OtaTelemetryRequest {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly platform: OtaPlatform;
  readonly channel: OtaChannel;
  readonly bundle_type: OtaBundleType;
  readonly build_profile: string;
  readonly release_id?: string;
  readonly current_version: string;
  readonly target_version?: string;
  readonly native_version: string;
  readonly event: OtaTelemetryEventType;
  readonly error_code?: string;
  readonly rollback_reason?: string;
  readonly watchdog_elapsed_ms?: number;
  readonly device_id_hash?: string;
}

export interface OtaCanonicalInput {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly game_slug?: string;
  readonly platform: string;
  readonly channel: string;
  readonly bundle_type: string;
  readonly version: string;
  readonly min_native_version: string;
  readonly sha256: string;
  readonly size_bytes: number;
}

export interface OtaCanonicalV2Input {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly game_slug?: string;
  readonly platform: string;
  readonly channel: string;
  readonly bundle_type: string;
  readonly version: string;
  readonly min_native_version: string;
  readonly sha256?: string;
  readonly size_bytes?: number;
  readonly force_store_update: boolean;
  readonly store_url: string;
  readonly files?: readonly OtaDeltaFile[];
  readonly files_sha256?: string;
  readonly pointer_version: number;
}

export interface OtaCanaryInput {
  readonly tenant_id: string;
  readonly app_id: string;
  readonly channel: string;
  readonly bundle_type: string;
  readonly version: string;
  readonly subject: string;
}

export interface OtaCheckRequest {
  readonly tenantId?: string;
  readonly appId?: string;
  readonly gameSlug?: string;
  readonly platform: OtaPlatform;
  readonly channel: OtaChannel;
  readonly bundleType: OtaBundleType;
  readonly nativeVersion: string;
  readonly bundleVersion: string;
  readonly deviceId?: string;
  readonly openid?: string;
  readonly deviceIdHash?: string;
  readonly compatMode?: "canonical" | "legacy_mobile";
  readonly requireSignature?: boolean;
  readonly keyIdFallback?: string;
}

export type OtaCheckResult =
  | { readonly status: "UP_TO_DATE" }
  | {
      readonly status: "FORCE_STORE_UPDATE";
      readonly manifest: OtaManifestResponse;
      readonly storeUrl: string;
      readonly signatureVerified?: boolean;
    }
  | {
      readonly status: "UPDATE_AVAILABLE";
      readonly manifest: OtaManifestResponse;
      readonly signatureVerified: boolean;
    };

export interface OtaDownloadOptions {
  readonly existingBytes?: Uint8Array;
  readonly existingEtag?: string;
  readonly maxRetries?: number;
  readonly baseBackoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly idleTimeoutMs?: number;
  readonly sleepImpl?: (ms: number) => Promise<void>;
  readonly randomImpl?: () => number;
  readonly onProgress?: (downloadedBytes: number, totalBytes: number) => void;
  readonly deviceIdHash?: string;
  readonly currentVersion?: string;
  readonly nativeVersion?: string;
  readonly requireSignature?: boolean;
  readonly expectedPlatform?: OtaPlatform;
  readonly expectedChannel?: OtaChannel;
  readonly expectedBundleType?: OtaBundleType;
  readonly expectedGameSlug?: string;
}

export interface OtaDownloadedBundle {
  readonly manifest: OtaManifestResponse;
  readonly data: Uint8Array;
  readonly sha256: string;
  readonly resumedFromBytes: number;
}

export type OtaApplyResult =
  | { readonly status: "APPLIED"; readonly version: string }
  | { readonly status: "DEFERRED"; readonly version: string; readonly reason: string };

export interface OtaMarkReadyResult {
  readonly confirmed: true;
  readonly confirmedVersion: string;
  readonly elapsedMs: number;
}

export interface OtaStateStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface OtaWatchdogTimerAdapter {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  now(): number;
}

export interface OtaWatchdogConfig {
  readonly timeoutMs?: number;
  readonly initialVersion?: string;
  readonly initialReleaseId?: string;
  readonly storage?: OtaStateStorage;
  readonly storageKey?: string;
  readonly timer?: OtaWatchdogTimerAdapter;
}

export interface OtaClientConfig {
  readonly tenantId?: string;
  readonly appId: string;
  readonly buildProfile: string;
  readonly allowedBundleTypes?: readonly OtaBundleType[];
  readonly allowInsecureLocalhost?: boolean;
  readonly publicKeys?: Readonly<Record<string, string>>;
  readonly defaultPublicKeyB64?: string;
  readonly nativeCryptoBridge?: OtaNativeCryptoBridge;
  readonly watchdogTimeoutMs?: number;
  readonly watchdogTimer?: OtaWatchdogTimerAdapter;
  readonly stateStorage?: OtaStateStorage;
  readonly initialBundleVersion?: string;
  readonly nativeVersion?: string;
  readonly maxInflatedBytes?: number;
  readonly onBootRollback?: (event: OtaRollbackEvent) => Promise<void> | void;
  readonly fetchImpl: FetchLike;
  readonly transport: OgsHttpTransport;
}

export interface ParsedSemver {
  readonly major: bigint;
  readonly minor: bigint;
  readonly patch: bigint;
  readonly prerelease: readonly string[];
}

export class OgsOtaVerificationError extends OgsError {
  constructor(code: string, message: string) {
    super({ code, message, httpStatus: 0 });
    this.name = "OgsOtaVerificationError";
  }
}

export class MemoryOtaStateStore implements OtaStateStorage {
  private readonly map = new Map<string, string>();
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
}

export class InMemoryOtaStateStorage extends MemoryOtaStateStore {}

/**
 * Persistent state store backed by globalThis.localStorage when available,
 * transparently falling back to MemoryOtaStateStore in non-browser or restricted environments.
 */
export class LocalStorageOtaStateStore implements OtaStateStorage {
  private readonly fallback = new MemoryOtaStateStore();
  private readonly storageRef: OtaStateStorage | null;

  constructor(storageOverride?: OtaStateStorage | null) {
    if (storageOverride !== undefined) {
      this.storageRef = storageOverride;
    } else {
      this.storageRef = resolveBrowserLocalStorage();
    }
  }

  isPersistent(): boolean {
    return this.storageRef !== null;
  }

  getItem(key: string): string | null {
    if (this.storageRef) {
      try {
        return this.storageRef.getItem(key);
      } catch {
        // Fall through to memory store
      }
    }
    return this.fallback.getItem(key);
  }

  setItem(key: string, value: string): void {
    if (this.storageRef) {
      try {
        this.storageRef.setItem(key, value);
        return;
      } catch {
        // Fall through to memory store
      }
    }
    this.fallback.setItem(key, value);
  }

  removeItem(key: string): void {
    if (this.storageRef) {
      try {
        this.storageRef.removeItem(key);
        return;
      } catch {
        // Fall through to memory store
      }
    }
    this.fallback.removeItem(key);
  }
}

function resolveBrowserLocalStorage(): OtaStateStorage | null {
  try {
    if (typeof globalThis === "undefined") {
      return null;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
    if (!desc) {
      return null;
    }
    // Avoid triggering Node 22+/26's unconfigured experimental localStorage getter warning
    // when running outside a browser window without an injected/data localStorage property.
    if (
      typeof desc.get === "function" &&
      typeof (globalThis as { window?: unknown }).window === "undefined" &&
      desc.get.name === "get localStorage"
    ) {
      return null;
    }
    const candidate = (globalThis as { localStorage?: OtaStateStorage }).localStorage;
    if (
      candidate &&
      typeof candidate.getItem === "function" &&
      typeof candidate.setItem === "function" &&
      typeof candidate.removeItem === "function"
    ) {
      const probeKey = "__ogs_ota_ls_probe__";
      candidate.setItem(probeKey, "1");
      candidate.removeItem(probeKey);
      return candidate;
    }
  } catch {
    // Restricted storage (Safari private mode, sandboxed iframe, Node without localStorage)
  }
  return null;
}

const DEFAULT_TIMER: OtaWatchdogTimerAdapter = {
  setTimeout: (fn, ms) => {
    const handle = globalThis.setTimeout(fn, ms);
    if (
      handle !== null &&
      typeof handle === "object" &&
      "unref" in handle &&
      typeof (handle as { unref?: () => void }).unref === "function"
    ) {
      (handle as { unref: () => void }).unref();
    }
    return handle;
  },
  clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
  now: () => Date.now(),
};

function validateCanonicalComponent(name: string, value: string): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new OgsValidationError(`Canonical component '${name}' must not be empty.`);
  }
  if (value.trim() !== value) {
    throw new OgsValidationError(
      `Canonical component '${name}' must not have leading or trailing whitespace.`,
    );
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x7c || code < 0x20 || code === 0x7f) {
      throw new OgsValidationError(
        `Canonical component '${name}' contains forbidden delimiter or control character.`,
      );
    }
  }
}

/**
 * Builds the legacy v1 canonical Ed25519 signing string defined in
 * contracts/test-vectors/ota-ed25519-canonical.json:
 * v1|<tenant_id>|<app_id>|<platform>|<channel>|<bundle_type>|<version>|<min_native_version>|<sha256>|<size_bytes>
 */
export function buildOtaCanonicalString(input: OtaCanonicalInput): string {
  const slug = input.game_slug ? input.game_slug.trim() : "";
  if (slug.length > 0) {
    validateCanonicalComponent("game_slug", slug);
    return [
      "v1g",
      slug,
      input.tenant_id,
      input.app_id,
      input.platform,
      input.channel,
      input.bundle_type,
      input.version,
      input.min_native_version,
      input.sha256,
      String(input.size_bytes),
    ].join("|");
  }
  return [
    "v1",
    input.tenant_id,
    input.app_id,
    input.platform,
    input.channel,
    input.bundle_type,
    input.version,
    input.min_native_version,
    input.sha256,
    String(input.size_bytes),
  ].join("|");
}

/**
 * Computes SHA-256 lower-hex over delta files[] sorted ascending by path:
 * SHA-256(join(sort_by_path_asc(files).map(f => f.path + '\u0000' + f.sha256 + '\u0000' + f.size_bytes + '\n')))
 */
export function computeOtaFilesSha256(files?: readonly OtaDeltaFile[]): string {
  if (!files || files.length === 0) {
    return EMPTY_OTA_FILES_SHA256;
  }
  const sorted = files.slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  let acc = "";
  for (let i = 0; i < sorted.length; i++) {
    const f = sorted[i];
    if (
      typeof f.path !== "string" ||
      f.path.length === 0 ||
      f.path.indexOf("\0") !== -1 ||
      f.path.indexOf("\n") !== -1 ||
      f.path.indexOf("\r") !== -1
    ) {
      throw new OgsValidationError(`Invalid delta file path at index ${i}.`);
    }
    if (typeof f.sha256 !== "string" || !SHA256_HEX_PATTERN.test(f.sha256)) {
      throw new OgsValidationError(`Invalid delta file sha256 at index ${i}.`);
    }
    if (typeof f.size_bytes !== "number" || !Number.isInteger(f.size_bytes) || f.size_bytes < 1) {
      throw new OgsValidationError(`Invalid delta file size_bytes at index ${i}.`);
    }
    acc += `${f.path}\u0000${f.sha256}\u0000${f.size_bytes}\n`;
  }
  return sha256Hex(acc);
}

/**
 * Builds the hardened canonical v2 Ed25519 signing string defined in
 * contracts/test-vectors/ota-ed25519-canonical.json:
 * v2|<tenant_id>|<app_id>|<platform>|<channel>|<bundle_type>|<version>|<min_native_version>|<sha256>|<size_bytes>|<force_store_update>|<store_url>|<files_sha256>|<pointer_version>
 */
export function buildOtaCanonicalStringV2(input: OtaCanonicalV2Input): string {
  validateCanonicalComponent("tenant_id", input.tenant_id);
  validateCanonicalComponent("app_id", input.app_id);
  validateCanonicalComponent("platform", input.platform);
  validateCanonicalComponent("channel", input.channel);
  validateCanonicalComponent("bundle_type", input.bundle_type);
  parseSemver(input.version);
  parseSemver(input.min_native_version);
  if (input.store_url.length > 0) {
    validateCanonicalComponent("store_url", input.store_url);
  }
  if (
    typeof input.pointer_version !== "number" ||
    !Number.isInteger(input.pointer_version) ||
    input.pointer_version < 0
  ) {
    throw new OgsValidationError("pointer_version must be a non-negative integer.");
  }

  let sha = input.sha256 ?? "";
  let sizeBytes = input.size_bytes ?? 0;
  let filesHash: string;

  if (input.force_store_update) {
    if (sha !== "" || sizeBytes !== 0) {
      throw new OgsValidationError(
        "Canonical v2 with force_store_update=true requires empty sha256 and size_bytes=0.",
      );
    }
    if (input.files && input.files.length > 0) {
      throw new OgsValidationError(
        "Canonical v2 with force_store_update=true must not include files[].",
      );
    }
    if (input.files_sha256 && input.files_sha256 !== EMPTY_OTA_FILES_SHA256) {
      throw new OgsValidationError(
        "Canonical v2 with force_store_update=true requires empty files_sha256.",
      );
    }
    sha = "";
    sizeBytes = 0;
    filesHash = EMPTY_OTA_FILES_SHA256;
  } else {
    if (!SHA256_HEX_PATTERN.test(sha)) {
      throw new OgsValidationError(`Invalid canonical v2 sha256 '${sha}'.`);
    }
    if (!Number.isInteger(sizeBytes) || sizeBytes < 1) {
      throw new OgsValidationError(`Invalid canonical v2 size_bytes '${sizeBytes}'.`);
    }
    if (input.files_sha256) {
      if (!SHA256_HEX_PATTERN.test(input.files_sha256)) {
        throw new OgsValidationError(`Invalid files_sha256 '${input.files_sha256}'.`);
      }
      filesHash = input.files_sha256;
    } else {
      filesHash = computeOtaFilesSha256(input.files);
    }
  }

  const slug = input.game_slug ? input.game_slug.trim() : "";
  if (slug.length > 0) {
    validateCanonicalComponent("game_slug", slug);
    return [
      "v2g",
      slug,
      input.tenant_id,
      input.app_id,
      input.platform,
      input.channel,
      input.bundle_type,
      input.version,
      input.min_native_version,
      sha,
      String(sizeBytes),
      input.force_store_update ? "true" : "false",
      input.store_url,
      filesHash,
      String(input.pointer_version),
    ].join("|");
  }

  return [
    "v2",
    input.tenant_id,
    input.app_id,
    input.platform,
    input.channel,
    input.bundle_type,
    input.version,
    input.min_native_version,
    sha,
    String(sizeBytes),
    input.force_store_update ? "true" : "false",
    input.store_url,
    filesHash,
    String(input.pointer_version),
  ].join("|");
}

/**
 * Computes deterministic canary bucket (0..99) matching
 * uint32_be(SHA-256('v1|<tenant_id>|<app_id>|<channel>|<bundle_type>|<version>|<subject>')[0:4]) % 100
 */
export function computeOtaCanaryBucket(input: OtaCanaryInput): number {
  const hashInput = [
    "v1",
    input.tenant_id,
    input.app_id,
    input.channel,
    input.bundle_type,
    input.version,
    input.subject,
  ].join("|");
  const digest = sha256(hashInput);
  const uint32Be =
    ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
  return uint32Be % 100;
}

export function isOtaCanaryEligible(
  input: OtaCanaryInput,
  rolloutPercent: number,
): boolean {
  if (!Number.isInteger(rolloutPercent) || rolloutPercent <= 0) {
    return false;
  }
  if (rolloutPercent >= 100) {
    return true;
  }
  return computeOtaCanaryBucket(input) < rolloutPercent;
}

function isAllDigits(s: string): boolean {
  if (s.length === 0) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) {
      return false;
    }
  }
  return true;
}

/**
 * Strictly parses a SemVer 2.0.0 version string matching contracts/test-vectors/semver-and-zip-security.json.
 * Enforces uint64 ceiling on major/minor/patch and rejects empty prerelease segments or leading zeros.
 */
export function parseSemver(raw: string): ParsedSemver {
  if (typeof raw !== "string") {
    throw new OgsValidationError(`Invalid SemVer: '${String(raw)}'.`);
  }
  const m = SEMVER_PATTERN.exec(raw);
  if (!m) {
    throw new OgsValidationError(`Invalid SemVer: '${raw}'.`);
  }
  const major = BigInt(m[1]);
  const minor = BigInt(m[2]);
  const patch = BigInt(m[3]);
  if (major > MAX_UINT64 || minor > MAX_UINT64 || patch > MAX_UINT64) {
    throw new OgsValidationError(`SemVer numeric component overflows uint64: '${raw}'.`);
  }
  const preRaw = m[4];
  let prerelease: string[] = [];
  if (preRaw !== undefined) {
    if (preRaw.length === 0) {
      throw new OgsValidationError(`Empty SemVer prerelease in '${raw}'.`);
    }
    prerelease = preRaw.split(".");
    for (let i = 0; i < prerelease.length; i++) {
      const id = prerelease[i];
      if (id.length === 0 || !/^[0-9A-Za-z-]+$/.test(id)) {
        throw new OgsValidationError(`Invalid SemVer prerelease identifier '${id}' in '${raw}'.`);
      }
      if (isAllDigits(id) && id.length > 1 && id.charCodeAt(0) === 48) {
        throw new OgsValidationError(
          `Leading zero in numeric SemVer prerelease identifier '${id}' in '${raw}'.`,
        );
      }
    }
  }
  return { major, minor, patch, prerelease };
}

/**
 * Compares two SemVer 2.0.0 strings (major.minor.patch[-prerelease]).
 * Returns -1 if a < b, 0 if a == b, 1 if a > b.
 */
export function compareSemver(a: string, b: string): number {
  const va = parseSemver(a);
  const vb = parseSemver(b);

  if (va.major !== vb.major) return va.major < vb.major ? -1 : 1;
  if (va.minor !== vb.minor) return va.minor < vb.minor ? -1 : 1;
  if (va.patch !== vb.patch) return va.patch < vb.patch ? -1 : 1;

  if (va.prerelease.length === 0 && vb.prerelease.length === 0) return 0;
  if (va.prerelease.length === 0) return 1;
  if (vb.prerelease.length === 0) return -1;

  const len = Math.max(va.prerelease.length, vb.prerelease.length);
  for (let i = 0; i < len; i++) {
    const pa = va.prerelease[i];
    const pb = vb.prerelease[i];
    if (pa === undefined) return -1;
    if (pb === undefined) return 1;
    if (pa === pb) continue;
    const isNumA = isAllDigits(pa);
    const isNumB = isAllDigits(pb);
    if (isNumA && isNumB) {
      const na = BigInt(pa);
      const nb = BigInt(pb);
      if (na !== nb) {
        return na < nb ? -1 : 1;
      }
      continue;
    }
    if (isNumA) return -1;
    if (isNumB) return 1;
    return pa < pb ? -1 : 1;
  }
  return 0;
}

/**
 * Validates store_url for force_store_update redirects.
 * Under STORE_SAFE, only official Apple App Store (https://apps.apple.com, https://itunes.apple.com)
 * and Google Play (https://play.google.com, market://details?...) URLs are permitted.
 */
export function validateStoreUrl(rawUrl: string, buildProfile: string): void {
  if (typeof rawUrl !== "string") {
    throw new OgsValidationError("force_store_update requires a valid store_url.");
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 512) {
    throw new OgsValidationError("store_url must be between 1 and 512 characters.");
  }
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new OgsValidationError("store_url contains forbidden control characters.");
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new OgsValidationError(`Malformed store_url: '${trimmed}'.`);
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new OgsValidationError("store_url must not contain embedded credentials.");
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (parsed.protocol === "market:") {
    if (host !== "details" || parsed.search.length <= 1) {
      throw new OgsValidationError(
        `market:// store_url must target market://details?..., got '${trimmed}'.`,
      );
    }
    return;
  }

  validateHttpsUrl(trimmed, {
    allowInsecureLocalhost: false,
    label: "store_url",
  });

  if (buildProfile === "STORE_SAFE") {
    if (!STORE_SAFE_ALLOWED_STORE_HOSTS.has(host)) {
      throw new OgsPolicyError(
        `STORE_SAFE forbids untrusted store_url host '${host}': only Apple App Store and Google Play URLs are permitted.`,
      );
    }
  }
}

/**
 * Validates ASSET_PACK_ZIP archive entries against zip-slip traversal, Unicode combining marks,
 * UTF-8 byte limits, and the hardened executable denylist.
 */
export function validateAssetPackEntryPath(entryPath: string): void {
  validateArchiveEntryPath(entryPath, { blockExecutables: true });
}

export function validateAssetPackUrl(
  url: string,
  options?: { readonly allowInsecureLocalhost?: boolean },
): void {
  const parsed = validateHttpsUrl(url, {
    allowInsecureLocalhost: options?.allowInsecureLocalhost,
    label: "OTA bundle URL",
  });
  if (hasForbiddenAssetExecutablePath(parsed.pathname)) {
    throw new OgsPolicyError(
      `Executable bundle URL forbidden inside ASSET_PACK_ZIP: '${url}'.`,
    );
  }
}

export function validateAssetPackEntries(entryPaths: readonly string[]): void {
  for (let i = 0; i < entryPaths.length; i++) {
    validateAssetPackEntryPath(entryPaths[i]);
  }
}

/**
 * Normalizes a legacy mobile camelCase manifest (GET /api/v1/mobile/ota/manifest)
 * into the canonical OGSDK v1 snake_case OtaManifestResponse, preserving server-provided
 * signedPlatform (e.g. "all") and canonical v2 fields.
 */
export function normalizeLegacyMobileOtaManifest(
  raw: LegacyMobileOtaManifestCompatPayload,
  context: {
    readonly tenantId: string;
    readonly appId: string;
    readonly platform: OtaPlatform;
    readonly buildProfile: string;
    readonly bundleType?: OtaBundleType;
    readonly keyId?: string;
    readonly releaseId?: string;
  },
): OtaManifestResponse {
  const effectivePlatform = raw.signedPlatform ?? raw.platform ?? context.platform;
  const effectiveKeyId = raw.ed25519KeyId ?? context.keyId;
  const effectiveSigVersion: 1 | 2 | undefined =
    raw.signatureVersion ??
    (raw.ed25519SigV2B64 ? 2 : raw.signature ? 1 : undefined);

  return {
    release_id: context.releaseId ?? `legacy_mobile_${raw.channel}_${raw.version}`,
    tenant_id: context.tenantId,
    app_id: context.appId,
    platform: effectivePlatform,
    channel: raw.channel,
    bundle_type: context.bundleType ?? "WEB_BUNDLE_ZIP",
    build_profile: context.buildProfile,
    version: raw.version,
    min_native_version: raw.minNativeVersion,
    url: raw.url,
    sha256: raw.sha256,
    size_bytes: raw.sizeBytes,
    rollout_percent: 100,
    mandatory: raw.mandatory,
    force_store_update: raw.forceStoreUpdate,
    store_url: raw.storeUrl,
    release_notes: raw.releaseNotesVi,
    signature_version: effectiveSigVersion,
    pointer_version: raw.pointerVersion,
    ed25519_sig_b64: raw.signature,
    ed25519_sig_v2_b64: raw.ed25519SigV2B64,
    ed25519_key_id: effectiveKeyId,
    files: raw.files,
    published_at: raw.publishedAt,
  };
}

export type OtaWatchdogState =
  | "IDLE"
  | "AWAITING_READY"
  | "READY"
  | "ROLLED_BACK";

export interface OtaRollbackEvent {
  readonly fromVersion: string;
  readonly toVersion: string;
  readonly fromReleaseId?: string;
  readonly toReleaseId?: string;
  readonly reason: string;
  readonly elapsedMs: number;
  readonly metadata?: PersistedBootMarkerMetadata;
}

export interface PersistedBootMarkerMetadata {
  readonly tenantId?: string;
  readonly appId?: string;
  readonly platform?: OtaPlatform;
  readonly channel?: OtaChannel;
  readonly bundleType?: OtaBundleType;
  readonly nativeVersion?: string;
  readonly deviceIdHash?: string;
}

export interface PersistedBootMarker extends PersistedBootMarkerMetadata {
  readonly pendingReleaseId: string;
  readonly pendingVersion: string;
  readonly lastKnownGoodReleaseId: string;
  readonly lastKnownGoodVersion: string;
  readonly bootAttempts: number;
  readonly appliedAtMs: number;
}

/**
 * Crash-surviving 10s Auto-Rollback Watchdog guarding bundle activation until OGSDK.ota.markReady().
 * Persists pending markers to LocalStorageOtaStateStore (or injected store) BEFORE apply() runs,
 * survives immediate crash/reload via 2-stage boot recovery (bootAttempts 0 -> 1 + re-arm; >= 1 -> rollback),
 * and enforces markReady() as a no-op returning false after rollback.
 */
export class OgsOtaWatchdog {
  readonly timeoutMs: number;
  private readonly storage: OtaStateStorage;
  private readonly storageKey: string;
  private readonly timer: OtaWatchdogTimerAdapter;

  private lastKnownGoodVersion: string;
  private lastKnownGoodReleaseId: string;
  private activeVersion: string;
  private activeReleaseId: string;
  private pendingVersion: string | null = null;
  private pendingReleaseId: string | null = null;
  private pendingMetadata: PersistedBootMarkerMetadata | undefined;
  private state: OtaWatchdogState = "IDLE";
  private armedAtMs = 0;
  private timerHandle: unknown = null;
  private pendingManualRecoveryEvent: OtaRollbackEvent | null = null;

  constructor(config?: OtaWatchdogConfig) {
    this.timeoutMs = config?.timeoutMs ?? DEFAULT_OTA_WATCHDOG_MS;
    this.storage = config?.storage ?? new LocalStorageOtaStateStore();
    this.storageKey = config?.storageKey ?? "ogs_ota_pending_boot";
    this.timer = config?.timer ?? DEFAULT_TIMER;
    this.lastKnownGoodVersion = config?.initialVersion ?? "0.0.0";
    this.lastKnownGoodReleaseId = config?.initialReleaseId ?? this.lastKnownGoodVersion;
    this.activeVersion = this.lastKnownGoodVersion;
    this.activeReleaseId = this.lastKnownGoodReleaseId;
  }

  getState(): OtaWatchdogState {
    return this.state;
  }

  getActiveVersion(): string {
    return this.activeVersion;
  }

  getLastKnownGoodVersion(): string {
    return this.lastKnownGoodVersion;
  }

  getLastKnownGoodReleaseId(): string {
    return this.lastKnownGoodReleaseId;
  }

  getStorage(): OtaStateStorage {
    return this.storage;
  }

  /**
   * Persists the pending boot marker with bootAttempts: 0 BEFORE applyFn() runs
   * so an immediate crash or page reload is guaranteed to be detected on the next boot.
   */
  persistPendingBeforeApply(params: {
    readonly pendingReleaseId: string;
    readonly pendingVersion: string;
    readonly metadata?: PersistedBootMarkerMetadata;
  }): PersistedBootMarker {
    this.cancelTimer();
    this.pendingManualRecoveryEvent = null;
    const now = this.timer.now();
    const marker: PersistedBootMarker = {
      pendingReleaseId: params.pendingReleaseId,
      pendingVersion: params.pendingVersion,
      lastKnownGoodReleaseId: this.lastKnownGoodReleaseId,
      lastKnownGoodVersion: this.lastKnownGoodVersion,
      bootAttempts: 0,
      appliedAtMs: now,
      ...(params.metadata ?? {}),
    };
    this.storage.setItem(this.storageKey, JSON.stringify(marker));
    return marker;
  }

  /**
   * Clears any persisted pending boot marker when applyFn() throws cleanly so no ghost marker remains.
   */
  clearPendingMarker(): void {
    this.cancelTimer();
    this.storage.removeItem(this.storageKey);
  }

  /**
   * Checks persisted crash-recovery state on boot:
   * - If bootAttempts === 0 (first boot of newly applied bundle): increments bootAttempts to 1,
   *   persists back to storage, sets AWAITING_READY, and re-arms the 10s rollback timer.
   * - If bootAttempts >= 1 (subsequent boot after unconfirmed crash): rolls back to lastKnownGood,
   *   clears marker, sets ROLLED_BACK, and invokes onRollback.
   */
  checkBootCrashRecovery(
    onRollback: (event: OtaRollbackEvent) => void,
    options?: { readonly isAutoBoot?: boolean },
  ): OtaRollbackEvent | null {
    const raw = this.storage.getItem(this.storageKey);
    if (!raw) {
      if (!options?.isAutoBoot && this.pendingManualRecoveryEvent !== null) {
        const cached = this.pendingManualRecoveryEvent;
        this.pendingManualRecoveryEvent = null;
        onRollback(cached);
        return cached;
      }
      return null;
    }

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      this.storage.removeItem(this.storageKey);
      return null;
    }

    const pendingVersion =
      typeof parsed.pendingVersion === "string" && parsed.pendingVersion.length > 0
        ? parsed.pendingVersion
        : typeof parsed.pendingReleaseId === "string"
          ? parsed.pendingReleaseId
          : "";
    const lastKnownGoodVersion =
      typeof parsed.lastKnownGoodVersion === "string" && parsed.lastKnownGoodVersion.length > 0
        ? parsed.lastKnownGoodVersion
        : typeof parsed.lastKnownGoodReleaseId === "string"
          ? parsed.lastKnownGoodReleaseId
          : this.lastKnownGoodVersion;
    const pendingReleaseId =
      typeof parsed.pendingReleaseId === "string" && parsed.pendingReleaseId.length > 0
        ? parsed.pendingReleaseId
        : pendingVersion;
    const lastKnownGoodReleaseId =
      typeof parsed.lastKnownGoodReleaseId === "string" &&
      parsed.lastKnownGoodReleaseId.length > 0
        ? parsed.lastKnownGoodReleaseId
        : lastKnownGoodVersion;
    const appliedAtMs =
      typeof parsed.appliedAtMs === "number"
        ? parsed.appliedAtMs
        : typeof parsed.startedAtMs === "number"
          ? parsed.startedAtMs
          : this.timer.now();
    // Legacy markers without bootAttempts are treated as already-attempted (immediate crash rollback).
    const bootAttempts =
      typeof parsed.bootAttempts === "number" && Number.isInteger(parsed.bootAttempts)
        ? parsed.bootAttempts
        : 1;

    const metadata: PersistedBootMarkerMetadata = {
      tenantId: typeof parsed.tenantId === "string" ? parsed.tenantId : undefined,
      appId: typeof parsed.appId === "string" ? parsed.appId : undefined,
      platform: typeof parsed.platform === "string" ? (parsed.platform as OtaPlatform) : undefined,
      channel: typeof parsed.channel === "string" ? (parsed.channel as OtaChannel) : undefined,
      bundleType:
        typeof parsed.bundleType === "string" ? (parsed.bundleType as OtaBundleType) : undefined,
      nativeVersion: typeof parsed.nativeVersion === "string" ? parsed.nativeVersion : undefined,
      deviceIdHash: typeof parsed.deviceIdHash === "string" ? parsed.deviceIdHash : undefined,
    };

    if (bootAttempts === 0) {
      // First boot of the newly applied bundle: increment bootAttempts -> 1 and re-arm 10s timer.
      const updatedMarker: PersistedBootMarker = {
        pendingReleaseId,
        pendingVersion,
        lastKnownGoodReleaseId,
        lastKnownGoodVersion,
        bootAttempts: 1,
        appliedAtMs,
        ...metadata,
      };
      this.storage.setItem(this.storageKey, JSON.stringify(updatedMarker));
      this.lastKnownGoodVersion = lastKnownGoodVersion;
      this.lastKnownGoodReleaseId = lastKnownGoodReleaseId;
      this.pendingVersion = pendingVersion;
      this.pendingReleaseId = pendingReleaseId;
      this.pendingMetadata = metadata;
      this.activeVersion = pendingVersion;
      this.activeReleaseId = pendingReleaseId;
      this.state = "AWAITING_READY";
      this.armedAtMs = this.timer.now();
      this.scheduleTimeout(onRollback);
      return null;
    }

    // bootAttempts >= 1: previous boot crashed before markReady() -> immediate rollback to lastKnownGood.
    this.cancelTimer();
    this.storage.removeItem(this.storageKey);
    const elapsedMs = Math.max(0, this.timer.now() - appliedAtMs);
    this.lastKnownGoodVersion = lastKnownGoodVersion;
    this.lastKnownGoodReleaseId = lastKnownGoodReleaseId;
    this.activeVersion = lastKnownGoodVersion;
    this.activeReleaseId = lastKnownGoodReleaseId;
    this.pendingVersion = null;
    this.pendingReleaseId = null;
    this.pendingMetadata = undefined;
    this.state = "ROLLED_BACK";

    const evt: OtaRollbackEvent = {
      fromVersion: pendingVersion,
      toVersion: lastKnownGoodVersion,
      fromReleaseId: pendingReleaseId,
      toReleaseId: lastKnownGoodReleaseId,
      reason: "boot_crash_unconfirmed",
      elapsedMs,
      metadata,
    };
    if (options?.isAutoBoot) {
      this.pendingManualRecoveryEvent = evt;
    }
    onRollback(evt);
    return evt;
  }

  arm(
    pendingVersion: string,
    onRollback: (event: OtaRollbackEvent) => void,
    options?: {
      readonly pendingReleaseId?: string;
      readonly metadata?: PersistedBootMarkerMetadata;
      readonly markerAlreadyPersisted?: boolean;
    },
  ): void {
    this.cancelTimer();
    this.pendingManualRecoveryEvent = null;
    const releaseId = options?.pendingReleaseId ?? pendingVersion;
    this.pendingVersion = pendingVersion;
    this.pendingReleaseId = releaseId;
    this.pendingMetadata = options?.metadata;
    this.activeVersion = pendingVersion;
    this.activeReleaseId = releaseId;
    this.state = "AWAITING_READY";
    this.armedAtMs = this.timer.now();

    if (!options?.markerAlreadyPersisted) {
      const marker: PersistedBootMarker = {
        pendingReleaseId: releaseId,
        pendingVersion,
        lastKnownGoodReleaseId: this.lastKnownGoodReleaseId,
        lastKnownGoodVersion: this.lastKnownGoodVersion,
        bootAttempts: 0,
        appliedAtMs: this.armedAtMs,
        ...(options?.metadata ?? {}),
      };
      this.storage.setItem(this.storageKey, JSON.stringify(marker));
    }

    this.scheduleTimeout(onRollback);
  }

  /**
   * Marks the currently active bundle as healthy.
   * After a rollback has already occurred (state === "ROLLED_BACK"), this is strictly a no-op returning false.
   */
  markReady(): OtaMarkReadyResult | false {
    if (this.state === "ROLLED_BACK") {
      return false;
    }
    this.cancelTimer();
    const elapsedMs = this.armedAtMs > 0 ? Math.max(0, this.timer.now() - this.armedAtMs) : 0;
    if (this.pendingVersion !== null) {
      this.lastKnownGoodVersion = this.pendingVersion;
      this.activeVersion = this.pendingVersion;
      this.pendingVersion = null;
    }
    if (this.pendingReleaseId !== null) {
      this.lastKnownGoodReleaseId = this.pendingReleaseId;
      this.activeReleaseId = this.pendingReleaseId;
      this.pendingReleaseId = null;
    }
    this.pendingMetadata = undefined;
    this.state = "READY";
    this.storage.removeItem(this.storageKey);
    return { confirmed: true, confirmedVersion: this.activeVersion, elapsedMs };
  }

  dispose(): void {
    this.cancelTimer();
  }

  private scheduleTimeout(onRollback: (event: OtaRollbackEvent) => void): void {
    this.cancelTimer();
    this.timerHandle = this.timer.setTimeout(() => {
      if (this.state !== "AWAITING_READY") {
        return;
      }
      const elapsedMs = Math.max(0, this.timer.now() - this.armedAtMs);
      const failedVersion = this.pendingVersion ?? this.activeVersion;
      const failedReleaseId = this.pendingReleaseId ?? this.activeReleaseId;
      const metadata = this.pendingMetadata;

      this.activeVersion = this.lastKnownGoodVersion;
      this.activeReleaseId = this.lastKnownGoodReleaseId;
      this.pendingVersion = null;
      this.pendingReleaseId = null;
      this.pendingMetadata = undefined;
      this.state = "ROLLED_BACK";
      this.timerHandle = null;
      this.storage.removeItem(this.storageKey);

      onRollback({
        fromVersion: failedVersion,
        toVersion: this.lastKnownGoodVersion,
        fromReleaseId: failedReleaseId,
        toReleaseId: this.lastKnownGoodReleaseId,
        reason: "watchdog_timeout_mark_ready_missing",
        elapsedMs,
        metadata,
      });
    }, this.timeoutMs);
  }

  private cancelTimer(): void {
    if (this.timerHandle !== null) {
      this.timer.clearTimeout(this.timerHandle);
      this.timerHandle = null;
    }
  }
}

interface DeferredOtaUpdate {
  readonly manifest: OtaManifestResponse;
  readonly bundleData: Uint8Array;
  readonly applyFn: (manifest: OtaManifestResponse, data: Uint8Array) => Promise<void> | void;
  readonly onRollback?: (event: OtaRollbackEvent) => Promise<void> | void;
  readonly deviceIdHash?: string;
  readonly requireSignature?: boolean;
  readonly expectedPlatform?: OtaPlatform;
  readonly expectedChannel?: OtaChannel;
  readonly expectedBundleType?: OtaBundleType;
  readonly expectedGameSlug?: string;
}

interface VerifiedBundleCacheEntry {
  readonly sha256: string;
  readonly byteLength: number;
}

/**
 * Core OGSDK.ota client shared across all build profiles.
 * Enforces positive-only bundle type allowlists, X-OGS-App-Key on canonical manifest checks,
 * pure-TS RFC 8032 Ed25519 v1/v2 verification, streaming resumable downloads with size cap &
 * Content-Range/If-Range validation, pure-TS ZIP Central Directory security inspection,
 * in-game reload guards, and crash-surviving 10s auto-rollback watchdog.
 */
export class OgsOtaClient {
  private readonly config: OtaClientConfig;
  private readonly allowedBundleTypes: ReadonlySet<string>;
  private readonly stateStorage: OtaStateStorage;
  private readonly verifiedBundleHashes = new WeakMap<Uint8Array, VerifiedBundleCacheEntry>();
  readonly watchdog: OgsOtaWatchdog;

  private applyBlocked = false;
  private deferredUpdate: DeferredOtaUpdate | null = null;
  private lastAppliedManifest: OtaManifestResponse | null = null;
  private lastDeviceIdHash?: string;

  constructor(config: OtaClientConfig) {
    this.config = config;
    const allowed = config.allowedBundleTypes ?? STORE_SAFE_OTA_BUNDLE_TYPES;
    this.allowedBundleTypes = new Set(allowed);
    this.stateStorage = config.stateStorage ?? new LocalStorageOtaStateStore();
    this.watchdog = new OgsOtaWatchdog({
      timeoutMs: config.watchdogTimeoutMs ?? DEFAULT_OTA_WATCHDOG_MS,
      initialVersion: config.initialBundleVersion ?? config.nativeVersion ?? "0.0.0",
      storage: this.stateStorage,
      timer: config.watchdogTimer,
    });

    // Automatically run crash-surviving boot recovery on startup.
    this.watchdog.checkBootCrashRecovery(
      (rollbackEvent) => {
        this.handleBootRollbackEvent(rollbackEvent);
      },
      { isAutoBoot: true },
    );
  }

  getAllowedBundleTypes(): readonly string[] {
    return Array.from(this.allowedBundleTypes);
  }

  assertBundleTypeAllowed(bundleType: string): void {
    if (!this.allowedBundleTypes.has(bundleType)) {
      throw new OgsPolicyError(
        `OTA bundle_type '${bundleType}' is forbidden under build profile '${this.config.buildProfile}'.`,
      );
    }
  }

  setApplyBlocked(blocked: boolean): void {
    this.applyBlocked = blocked;
  }

  isApplyBlocked(): boolean {
    return this.applyBlocked;
  }

  hasDeferredUpdate(): boolean {
    return this.deferredUpdate !== null;
  }

  dispose(): void {
    this.watchdog.dispose();
  }

  /**
   * Checks for a new OTA release via GET /v1/ota/manifest (with X-OGS-App-Key) or legacy mobile compat route,
   * enforces Cache-Control: no-store, handles 204 No Content, verifies Ed25519 v1/v2 signatures
   * (including signed force_store_update + store_url allowlist + monotonic pointer_version),
   * and enforces build_profile + archive security policies.
   */
  async checkForUpdate(request: OtaCheckRequest): Promise<OtaCheckResult> {
    const tenantId = request.tenantId ?? this.config.tenantId;
    const appId = request.appId ?? this.config.appId;
    if (!tenantId) {
      throw new OgsValidationError("tenantId is required for OTA manifest check.");
    }
    this.assertBundleTypeAllowed(request.bundleType);
    this.lastDeviceIdHash = request.deviceIdHash;

    const isLegacyMobileCompat = request.compatMode === "legacy_mobile";
    const path = isLegacyMobileCompat ? "/api/v1/mobile/ota/manifest" : "/v1/ota/manifest";
    const query: Record<string, string | undefined> = isLegacyMobileCompat
      ? {
          platform: request.platform,
          nativeVersion: request.nativeVersion,
          bundleVersion: request.bundleVersion,
          channel: request.channel,
          appId,
          deviceId: request.deviceId,
        }
      : {
          tenant_id: tenantId,
          app_id: appId,
          ...(request.gameSlug ? { game_slug: request.gameSlug } : {}),
          platform: request.platform,
          channel: request.channel,
          bundle_type: request.bundleType,
          build_profile: this.config.buildProfile,
          native_version: request.nativeVersion,
          bundle_version: request.bundleVersion,
          device_id: request.deviceId,
          openid: request.openid,
        };

    const raw = await this.config.transport.requestRaw({
      method: "GET",
      path,
      query,
      includeAppKey: !isLegacyMobileCompat,
      extraHeaders: {
        "Cache-Control": "no-store",
        Pragma: "no-cache",
      },
    });

    if (raw.status === 204) {
      await this.emitTelemetryBestEffort({
        tenant_id: tenantId,
        app_id: appId,
        platform: request.platform,
        channel: request.channel,
        bundle_type: request.bundleType,
        build_profile: this.config.buildProfile,
        current_version: request.bundleVersion,
        native_version: request.nativeVersion,
        event: "CHECKED",
        device_id_hash: request.deviceIdHash,
      });
      return { status: "UP_TO_DATE" };
    }

    const parsedJson = JSON.parse(raw.text) as unknown;
    const manifest: OtaManifestResponse = isLegacyMobileCompat
      ? normalizeLegacyMobileOtaManifest(parsedJson as LegacyMobileOtaManifestCompatPayload, {
          tenantId,
          appId,
          platform: request.platform,
          buildProfile: this.config.buildProfile,
          bundleType: request.bundleType,
          keyId: request.keyIdFallback,
        })
      : (parsedJson as OtaManifestResponse);

    this.validateManifestEnvelope(manifest);
    this.assertBundleTypeAllowed(manifest.bundle_type);

    if (manifest.build_profile !== this.config.buildProfile) {
      throw new OgsPolicyError(
        `Manifest build_profile '${manifest.build_profile}' does not match client profile '${this.config.buildProfile}'.`,
      );
    }

    this.validateManifestScopeBinding(manifest, {
      tenantId,
      appId,
      gameSlug: request.gameSlug,
      platform: request.platform,
      channel: request.channel,
      bundleType: request.bundleType,
    });

    this.assertPointerVersionNotReplayed(manifest);

    if (
      manifest.force_store_update ||
      compareSemver(request.nativeVersion, manifest.min_native_version) < 0
    ) {
      validateStoreUrl(manifest.store_url, this.config.buildProfile);

      const isProdForceStore =
        request.channel === "prod" || manifest.channel === "prod";
      const mustVerifyForceStoreSig =
        isProdForceStore ||
        Boolean(manifest.ed25519_sig_v2_b64) ||
        manifest.signature_version === 2 ||
        request.requireSignature === true;

      let forceStoreSigVerified = false;
      let forceStoreSigVersion: 1 | 2 = this.isV2Manifest(manifest) ? 2 : 1;
      if (mustVerifyForceStoreSig) {
        if (!this.hasConfiguredPublicKeys()) {
          await this.emitTelemetryBestEffort({
            tenant_id: manifest.tenant_id,
            app_id: manifest.app_id,
            platform: manifest.platform,
            channel: manifest.channel,
            bundle_type: manifest.bundle_type,
            build_profile: this.config.buildProfile,
            release_id: manifest.release_id,
            current_version: request.bundleVersion,
            target_version: manifest.version,
            native_version: request.nativeVersion,
            event: "VERIFY_FAILED",
            error_code: "OTA_PUBLIC_KEY_MISSING",
            device_id_hash: request.deviceIdHash,
          });
          throw new OgsOtaVerificationError(
            "OTA_PUBLIC_KEY_MISSING",
            `Ed25519 public key is required for force_store_update release '${manifest.release_id}'.`,
          );
        }
        if (isProdForceStore && !manifest.ed25519_sig_v2_b64) {
          await this.emitTelemetryBestEffort({
            tenant_id: manifest.tenant_id,
            app_id: manifest.app_id,
            platform: manifest.platform,
            channel: manifest.channel,
            bundle_type: manifest.bundle_type,
            build_profile: this.config.buildProfile,
            release_id: manifest.release_id,
            current_version: request.bundleVersion,
            target_version: manifest.version,
            native_version: request.nativeVersion,
            event: "VERIFY_FAILED",
            error_code: "OTA_ED25519_INVALID",
            device_id_hash: request.deviceIdHash,
          });
          throw new OgsOtaVerificationError(
            "OTA_ED25519_INVALID",
            `Ed25519 v2 signature is mandatory for prod force_store_update release '${manifest.release_id}'.`,
          );
        }
        const sigResult = await this.verifyManifestSignatureDetailed(manifest);
        forceStoreSigVerified = sigResult.verified;
        forceStoreSigVersion = sigResult.signatureVersion;
        if (!forceStoreSigVerified || forceStoreSigVersion !== 2) {
          await this.emitTelemetryBestEffort({
            tenant_id: manifest.tenant_id,
            app_id: manifest.app_id,
            platform: manifest.platform,
            channel: manifest.channel,
            bundle_type: manifest.bundle_type,
            build_profile: this.config.buildProfile,
            release_id: manifest.release_id,
            current_version: request.bundleVersion,
            target_version: manifest.version,
            native_version: request.nativeVersion,
            event: "VERIFY_FAILED",
            error_code: "OTA_ED25519_INVALID",
            device_id_hash: request.deviceIdHash,
          });
          throw new OgsOtaVerificationError(
            "OTA_ED25519_INVALID",
            `Ed25519 v2 signature verification failed for force_store_update release '${manifest.release_id}'.`,
          );
        }
      }

      this.recordVerifiedV2PointerVersion(
        manifest,
        forceStoreSigVerified,
        forceStoreSigVersion,
      );

      await this.emitTelemetryBestEffort({
        tenant_id: manifest.tenant_id,
        app_id: manifest.app_id,
        platform: manifest.platform,
        channel: manifest.channel,
        bundle_type: manifest.bundle_type,
        build_profile: this.config.buildProfile,
        release_id: manifest.release_id,
        current_version: request.bundleVersion,
        target_version: manifest.version,
        native_version: request.nativeVersion,
        event: "STORE_REDIRECT",
        device_id_hash: request.deviceIdHash,
      });
      return {
        status: "FORCE_STORE_UPDATE",
        manifest,
        storeUrl: manifest.store_url,
        signatureVerified: forceStoreSigVerified,
      };
    }

    this.validateBundleManifestFields(manifest);

    const mustVerifySig = this.shouldVerifyManifestSignature(manifest, {
      channel: request.channel,
      requireSignature: request.requireSignature,
    });

    let signatureVerified = false;
    let signatureVersion: 1 | 2 = this.isV2Manifest(manifest) ? 2 : 1;
    if (mustVerifySig) {
      const sigResult = await this.verifyManifestSignatureDetailed(manifest);
      signatureVerified = sigResult.verified;
      signatureVersion = sigResult.signatureVersion;
      if (!signatureVerified) {
        await this.emitTelemetryBestEffort({
          tenant_id: manifest.tenant_id,
          app_id: manifest.app_id,
          platform: manifest.platform,
          channel: manifest.channel,
          bundle_type: manifest.bundle_type,
          build_profile: this.config.buildProfile,
          release_id: manifest.release_id,
          current_version: request.bundleVersion,
          target_version: manifest.version,
          native_version: request.nativeVersion,
          event: "VERIFY_FAILED",
          error_code: "OTA_ED25519_INVALID",
          device_id_hash: request.deviceIdHash,
        });
        throw new OgsOtaVerificationError(
          "OTA_ED25519_INVALID",
          `Ed25519 signature verification failed for release '${manifest.release_id}'.`,
        );
      }
    }

    this.recordVerifiedV2PointerVersion(manifest, signatureVerified, signatureVersion);

    await this.emitTelemetryBestEffort({
      tenant_id: manifest.tenant_id,
      app_id: manifest.app_id,
      platform: manifest.platform,
      channel: manifest.channel,
      bundle_type: manifest.bundle_type,
      build_profile: this.config.buildProfile,
      release_id: manifest.release_id,
      current_version: request.bundleVersion,
      target_version: manifest.version,
      native_version: request.nativeVersion,
      event: "CHECKED",
      device_id_hash: request.deviceIdHash,
    });

    return {
      status: "UPDATE_AVAILABLE",
      manifest,
      signatureVerified,
    };
  }

  /**
   * Verifies the manifest's Ed25519 signature over canonical v2 (when ed25519_sig_v2_b64 or
   * signature_version === 2 is present) or legacy canonical v1.
   * Delegates to nativeCryptoBridge when present; defaults to pure-TS RFC 8032 verifier (Chrome 83 safe).
   */
  async verifyManifestSignature(manifest: OtaManifestResponse): Promise<boolean> {
    const res = await this.verifyManifestSignatureDetailed(manifest);
    return res.verified;
  }

  private isV2Manifest(manifest: OtaManifestResponse): boolean {
    return manifest.signature_version === 2 || Boolean(manifest.ed25519_sig_v2_b64);
  }

  private async verifyManifestSignatureDetailed(
    manifest: OtaManifestResponse,
  ): Promise<{ readonly verified: boolean; readonly signatureVersion: 1 | 2 }> {
    const useV2 = this.isV2Manifest(manifest);
    const pubKey =
      (manifest.ed25519_key_id && this.config.publicKeys?.[manifest.ed25519_key_id]) ||
      this.config.defaultPublicKeyB64;
    if (!pubKey) {
      return { verified: false, signatureVersion: useV2 ? 2 : 1 };
    }

    if (useV2) {
      if (
        !manifest.ed25519_sig_v2_b64 ||
        typeof manifest.pointer_version !== "number" ||
        !Number.isInteger(manifest.pointer_version) ||
        manifest.pointer_version < 0
      ) {
        return { verified: false, signatureVersion: 2 };
      }
      let canonicalV2: string;
      try {
        canonicalV2 = buildOtaCanonicalStringV2({
          tenant_id: manifest.tenant_id,
          app_id: manifest.app_id,
          game_slug: manifest.game_slug,
          platform: manifest.platform,
          channel: manifest.channel,
          bundle_type: manifest.bundle_type,
          version: manifest.version,
          min_native_version: manifest.min_native_version,
          sha256: manifest.force_store_update ? "" : manifest.sha256,
          size_bytes: manifest.force_store_update ? 0 : manifest.size_bytes,
          force_store_update: manifest.force_store_update,
          store_url: manifest.store_url ?? "",
          files: manifest.force_store_update ? undefined : manifest.files,
          pointer_version: manifest.pointer_version,
        });
      } catch {
        return { verified: false, signatureVersion: 2 };
      }
      const verified = this.config.nativeCryptoBridge
        ? Boolean(
            await this.config.nativeCryptoBridge.verifyEd25519Base64(
              pubKey,
              canonicalV2,
              manifest.ed25519_sig_v2_b64,
            ),
          )
        : verifyEd25519Base64(pubKey, canonicalV2, manifest.ed25519_sig_v2_b64);
      return { verified, signatureVersion: 2 };
    }

    if (
      manifest.force_store_update ||
      !manifest.ed25519_sig_b64 ||
      !manifest.sha256 ||
      typeof manifest.size_bytes !== "number" ||
      manifest.size_bytes < 1
    ) {
      return { verified: false, signatureVersion: 1 };
    }
    const canonical = buildOtaCanonicalString({
      tenant_id: manifest.tenant_id,
      app_id: manifest.app_id,
      game_slug: manifest.game_slug,
      platform: manifest.platform,
      channel: manifest.channel,
      bundle_type: manifest.bundle_type,
      version: manifest.version,
      min_native_version: manifest.min_native_version,
      sha256: manifest.sha256,
      size_bytes: manifest.size_bytes,
    });
    const verified = this.config.nativeCryptoBridge
      ? Boolean(
          await this.config.nativeCryptoBridge.verifyEd25519Base64(
            pubKey,
            canonical,
            manifest.ed25519_sig_b64,
          ),
        )
      : verifyEd25519Base64(pubKey, canonical, manifest.ed25519_sig_b64);
    return { verified, signatureVersion: 1 };
  }

  /**
   * Alias for downloadBundle() preserving API ergonomics.
   */
  async downloadUpdate(
    manifest: OtaManifestResponse,
    options?: OtaDownloadOptions,
  ): Promise<OtaDownloadedBundle> {
    return this.downloadBundle(manifest, options);
  }

  /**
   * Re-verifies manifest scope, build_profile, HTTPS URLs, and Ed25519 signature, then downloads
   * the OTA bundle via true streaming resumable Range/If-Range requests with Content-Range validation,
   * immediate size-cap abort, jittered exponential backoff + idle timeout, and automatic clean reset
   * of corrupted/oversized partials.
   */
  async downloadBundle(
    manifest: OtaManifestResponse,
    options?: OtaDownloadOptions,
  ): Promise<OtaDownloadedBundle> {
    await this.verifyManifestForDirectUse(manifest, {
      requireSignature: options?.requireSignature,
      expectedPlatform: options?.expectedPlatform,
      expectedChannel: options?.expectedChannel,
      expectedBundleType: options?.expectedBundleType,
      expectedGameSlug: options?.expectedGameSlug,
    });
    const { url: bundleUrl, sha256: expectedSha, sizeBytes } =
      this.validateBundleManifestFields(manifest);

    const currentVersion = options?.currentVersion ?? this.watchdog.getActiveVersion();
    const nativeVersion = options?.nativeVersion ?? this.config.nativeVersion ?? "1.0.0";
    const deviceIdHash = options?.deviceIdHash ?? this.lastDeviceIdHash;

    void this.emitTelemetryBestEffort({
      tenant_id: manifest.tenant_id,
      app_id: manifest.app_id,
      platform: manifest.platform,
      channel: manifest.channel,
      bundle_type: manifest.bundle_type,
      build_profile: this.config.buildProfile,
      release_id: manifest.release_id,
      current_version: currentVersion,
      target_version: manifest.version,
      native_version: nativeVersion,
      event: "DOWNLOAD_STARTED",
      device_id_hash: deviceIdHash,
    });

    const maxRetries = options?.maxRetries ?? 3;
    const baseBackoffMs = options?.baseBackoffMs ?? DEFAULT_DOWNLOAD_BASE_BACKOFF_MS;
    const maxBackoffMs = options?.maxBackoffMs ?? DEFAULT_DOWNLOAD_MAX_BACKOFF_MS;
    const idleTimeoutMs = options?.idleTimeoutMs ?? DEFAULT_DOWNLOAD_IDLE_TIMEOUT_MS;
    const sleepImpl =
      options?.sleepImpl ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    const randomImpl = options?.randomImpl ?? (() => Math.random());

    const chunks: Uint8Array[] = [];
    let offset = 0;
    let resumedFromBytes = 0;
    let etag: string | undefined = options?.existingEtag;
    let didResetPartial = false;

    if (options?.existingBytes && options.existingBytes.byteLength > 0) {
      if (options.existingBytes.byteLength > sizeBytes) {
        // Oversized partial: automatically reset cleanly to byte 0.
        didResetPartial = true;
      } else {
        chunks.push(options.existingBytes);
        offset = options.existingBytes.byteLength;
        resumedFromBytes = offset;
      }
    }

    let retryCount = 0;
    let totalIterations = 0;
    const maxIterations = Math.max(maxRetries * 4 + 12, 20);

    const downloadLoop = async (): Promise<Uint8Array> => {
      while (offset < sizeBytes) {
        totalIterations += 1;
        if (totalIterations > maxIterations) {
          throw new OgsOtaVerificationError(
            "OTA_DOWNLOAD_INCOMPLETE",
            `Exceeded maximum download resume iterations (${offset}/${sizeBytes} bytes).`,
          );
        }

        const headers: Record<string, string> = {};
        if (offset > 0) {
          headers["Range"] = `bytes=${offset}-`;
          headers["If-Range"] = etag ?? `"${expectedSha}"`;
        }

        const controller = new AbortController();
        let response: Response;
        try {
          response = await this.fetchWithIdleTimeout(
            bundleUrl,
            { method: "GET", headers, signal: controller.signal },
            controller,
            idleTimeoutMs,
          );
        } catch (err) {
          if (retryCount < maxRetries) {
            const delay = computeJitteredBackoff(
              baseBackoffMs,
              maxBackoffMs,
              retryCount,
              randomImpl,
            );
            retryCount += 1;
            await sleepImpl(delay);
            continue;
          }
          throw err instanceof OgsError
            ? err
            : new OgsNetworkError(
                err instanceof Error ? err.message : "OTA download network failure.",
                err,
              );
        }

        const responseEtag = response.headers.get("etag") ?? response.headers.get("ETag");
        if (responseEtag) {
          etag = responseEtag;
        }

        if (response.status === 416 || response.status === 412) {
          if (offset > 0 && !didResetPartial) {
            chunks.length = 0;
            offset = 0;
            resumedFromBytes = 0;
            etag = undefined;
            didResetPartial = true;
            continue;
          }
          throw new OgsOtaVerificationError(
            "OTA_CONTENT_RANGE_MISMATCH",
            `Server rejected range request with HTTP ${response.status}.`,
          );
        }

        if (response.status === 429 || response.status >= 500) {
          if (retryCount < maxRetries) {
            const delay = computeJitteredBackoff(
              baseBackoffMs,
              maxBackoffMs,
              retryCount,
              randomImpl,
            );
            retryCount += 1;
            await sleepImpl(delay);
            continue;
          }
          throw new OgsError({
            code: `OTA_DOWNLOAD_HTTP_${response.status}`,
            message: `Failed to download OTA bundle: HTTP ${response.status}`,
            httpStatus: response.status,
          });
        }

        if (response.status !== 206 && response.status !== 200) {
          throw new OgsError({
            code: `OTA_DOWNLOAD_HTTP_${response.status}`,
            message: `Failed to download OTA bundle: HTTP ${response.status}`,
            httpStatus: response.status,
          });
        }

        if (response.status === 206) {
          const acceptRanges = response.headers.get("accept-ranges");
          if (acceptRanges && acceptRanges.toLowerCase() === "none") {
            throw new OgsOtaVerificationError(
              "OTA_RANGE_NOT_SUPPORTED",
              "Server returned 206 with Accept-Ranges: none.",
            );
          }
          const contentRangeHeader =
            response.headers.get("content-range") ?? response.headers.get("Content-Range");
          if (!isValidContentRangeForOffset(contentRangeHeader, offset, sizeBytes)) {
            await cancelResponseBodyBestEffort(response);
            if (!didResetPartial) {
              chunks.length = 0;
              offset = 0;
              resumedFromBytes = 0;
              etag = undefined;
              didResetPartial = true;
              continue;
            }
            throw new OgsOtaVerificationError(
              "OTA_CONTENT_RANGE_MISMATCH",
              `Invalid or mismatched Content-Range '${String(contentRangeHeader ?? "")}' for offset ${offset}/${sizeBytes}.`,
            );
          }
        } else {
          // HTTP 200 OK: full object response replaces any partial state.
          const contentLengthHeader =
            response.headers.get("content-length") ?? response.headers.get("Content-Length");
          if (contentLengthHeader !== null) {
            const declaredLen = Number(contentLengthHeader);
            if (Number.isFinite(declaredLen) && declaredLen > sizeBytes) {
              await cancelResponseBodyBestEffort(response);
              controller.abort();
              throw new OgsOtaVerificationError(
                "OTA_SIZE_MISMATCH",
                `Server Content-Length (${declaredLen}) exceeds manifest size_bytes (${sizeBytes}).`,
              );
            }
          }
          chunks.length = 0;
          offset = 0;
          resumedFromBytes = 0;
        }

        const startOffset = offset;
        try {
          await this.streamResponseWithSizeCap(
            response,
            controller,
            idleTimeoutMs,
            sizeBytes,
            (chunk) => {
              chunks.push(chunk);
              offset += chunk.byteLength;
              options?.onProgress?.(offset, sizeBytes);
            },
            () => offset,
          );
        } catch (err) {
          if (err instanceof OgsOtaVerificationError) {
            throw err;
          }
          // Network or idle timeout dropped mid-stream: keep all received chunks & offset!
          if (retryCount < maxRetries) {
            const delay = computeJitteredBackoff(
              baseBackoffMs,
              maxBackoffMs,
              retryCount,
              randomImpl,
            );
            retryCount += 1;
            await sleepImpl(delay);
            continue;
          }
          throw err instanceof OgsError
            ? err
            : new OgsNetworkError(
                err instanceof Error ? err.message : "OTA stream interrupted.",
                err,
              );
        }

        if (offset < sizeBytes) {
          if (offset === startOffset) {
            // Zero progress on a completed stream
            if (response.status === 206) {
              throw new OgsOtaVerificationError(
                "OTA_EMPTY_RANGE_CHUNK",
                "Received empty 206 Partial Content response.",
              );
            }
            break;
          }
          // Partial stream ended cleanly before full sizeBytes: continue with Range request
          // if 206, or break on truncated 200 unless retries remain.
          if (response.status === 200) {
            if (retryCount < maxRetries) {
              retryCount += 1;
              continue;
            }
            break;
          }
        }
      }

      return concatUint8Arrays(chunks);
    };

    let combined = await downloadLoop();

    if (combined.byteLength !== sizeBytes) {
      void this.emitTelemetryBestEffort({
        tenant_id: manifest.tenant_id,
        app_id: manifest.app_id,
        platform: manifest.platform,
        channel: manifest.channel,
        bundle_type: manifest.bundle_type,
        build_profile: this.config.buildProfile,
        release_id: manifest.release_id,
        current_version: currentVersion,
        target_version: manifest.version,
        native_version: nativeVersion,
        event: "VERIFY_FAILED",
        error_code: "OTA_SIZE_MISMATCH",
        device_id_hash: deviceIdHash,
      });
      throw new OgsOtaVerificationError(
        "OTA_SIZE_MISMATCH",
        `Bundle size mismatch: expected ${sizeBytes} bytes, got ${combined.byteLength}.`,
      );
    }

    let actualSha256 = (await this.computeBundleSha256Hex(combined)).toLowerCase();

    // If resumed partial produced a corrupt bundle, automatically reset to 0 and re-download cleanly once.
    if (actualSha256 !== expectedSha.toLowerCase() && resumedFromBytes > 0 && !didResetPartial) {
      chunks.length = 0;
      offset = 0;
      resumedFromBytes = 0;
      etag = undefined;
      didResetPartial = true;
      retryCount = 0;
      combined = await downloadLoop();
      if (combined.byteLength !== sizeBytes) {
        throw new OgsOtaVerificationError(
          "OTA_SIZE_MISMATCH",
          `Bundle size mismatch after clean retry: expected ${sizeBytes} bytes, got ${combined.byteLength}.`,
        );
      }
      actualSha256 = (await this.computeBundleSha256Hex(combined)).toLowerCase();
    }

    if (actualSha256 !== expectedSha.toLowerCase()) {
      void this.emitTelemetryBestEffort({
        tenant_id: manifest.tenant_id,
        app_id: manifest.app_id,
        platform: manifest.platform,
        channel: manifest.channel,
        bundle_type: manifest.bundle_type,
        build_profile: this.config.buildProfile,
        release_id: manifest.release_id,
        current_version: currentVersion,
        target_version: manifest.version,
        native_version: nativeVersion,
        event: "VERIFY_FAILED",
        error_code: "OTA_SHA256_MISMATCH",
        device_id_hash: deviceIdHash,
      });
      throw new OgsOtaVerificationError(
        "OTA_SHA256_MISMATCH",
        `Bundle SHA-256 mismatch: expected ${expectedSha}, got ${actualSha256}.`,
      );
    }

    // Cache verified digest so subsequent applyUpdate() does not hash the same buffer twice.
    this.verifiedBundleHashes.set(combined, {
      sha256: actualSha256,
      byteLength: combined.byteLength,
    });

    await this.emitTelemetryBestEffort({
      tenant_id: manifest.tenant_id,
      app_id: manifest.app_id,
      platform: manifest.platform,
      channel: manifest.channel,
      bundle_type: manifest.bundle_type,
      build_profile: this.config.buildProfile,
      release_id: manifest.release_id,
      current_version: currentVersion,
      target_version: manifest.version,
      native_version: nativeVersion,
      event: "DOWNLOAD_COMPLETED",
      device_id_hash: deviceIdHash,
    });

    await this.emitTelemetryBestEffort({
      tenant_id: manifest.tenant_id,
      app_id: manifest.app_id,
      platform: manifest.platform,
      channel: manifest.channel,
      bundle_type: manifest.bundle_type,
      build_profile: this.config.buildProfile,
      release_id: manifest.release_id,
      current_version: currentVersion,
      target_version: manifest.version,
      native_version: nativeVersion,
      event: "VERIFIED",
      device_id_hash: deviceIdHash,
    });

    return {
      manifest,
      data: combined,
      sha256: actualSha256,
      resumedFromBytes,
    };
  }

  /**
   * Applies a verified OTA bundle:
   * - Re-verifies manifest scope, build_profile, HTTPS URLs, and Ed25519 signature (never trusts bypassed manifests)
   * - Verifies exact size_bytes & SHA-256 (single-hash reuse when already verified by downloadBundle, respecting nativeCryptoBridge & subtle.digest)
   * - Runs real pure-TS ZIP Central Directory security inspection for WEB_BUNDLE_ZIP / ASSET_PACK_ZIP
   * - Persists pending crash-recovery marker (bootAttempts: 0) BEFORE invoking applyFn()
   * - Arms 10s auto-rollback watchdog and emits APPLIED telemetry fire-and-forget (non-blocking)
   */
  async applyUpdate(
    manifest: OtaManifestResponse,
    bundleData: Uint8Array,
    applyFn: (manifest: OtaManifestResponse, data: Uint8Array) => Promise<void> | void,
    options?: {
      readonly onRollback?: (event: OtaRollbackEvent) => Promise<void> | void;
      readonly deviceIdHash?: string;
      readonly requireSignature?: boolean;
      readonly expectedPlatform?: OtaPlatform;
      readonly expectedChannel?: OtaChannel;
      readonly expectedBundleType?: OtaBundleType;
    },
  ): Promise<OtaApplyResult> {
    const directVerify = await this.verifyManifestForDirectUse(manifest, {
      requireSignature: options?.requireSignature,
      expectedPlatform: options?.expectedPlatform,
      expectedChannel: options?.expectedChannel,
      expectedBundleType: options?.expectedBundleType,
    });
    const { sha256: expectedSha, sizeBytes } = this.validateBundleManifestFields(manifest);

    if (bundleData.byteLength !== sizeBytes) {
      throw new OgsOtaVerificationError(
        "OTA_SIZE_MISMATCH",
        `Cannot apply bundle: expected ${sizeBytes} bytes, got ${bundleData.byteLength}.`,
      );
    }

    const expectedShaLower = expectedSha.toLowerCase();
    const cached = this.verifiedBundleHashes.get(bundleData);
    let digest: string;
    if (
      cached &&
      cached.byteLength === bundleData.byteLength &&
      cached.sha256 === expectedShaLower
    ) {
      digest = cached.sha256;
    } else {
      digest = (await this.computeBundleSha256Hex(bundleData)).toLowerCase();
      if (digest === expectedShaLower) {
        this.verifiedBundleHashes.set(bundleData, {
          sha256: digest,
          byteLength: bundleData.byteLength,
        });
      }
    }

    if (digest !== expectedShaLower) {
      throw new OgsOtaVerificationError(
        "OTA_SHA256_MISMATCH",
        "Cannot apply bundle: SHA-256 verification failed.",
      );
    }

    if (
      manifest.bundle_type === "WEB_BUNDLE_ZIP" ||
      manifest.bundle_type === "ASSET_PACK_ZIP"
    ) {
      inspectZipArchive(bundleData, {
        blockExecutables: true,
        maxInflatedBytes: this.config.maxInflatedBytes,
        declaredFiles: manifest.files,
      });
    }

    if (this.applyBlocked) {
      this.deferredUpdate = {
        manifest,
        bundleData,
        applyFn,
        onRollback: options?.onRollback,
        deviceIdHash: options?.deviceIdHash ?? this.lastDeviceIdHash,
        requireSignature: options?.requireSignature,
        expectedPlatform: options?.expectedPlatform,
        expectedChannel: options?.expectedChannel,
        expectedBundleType: options?.expectedBundleType,
      };
      return {
        status: "DEFERRED",
        version: manifest.version,
        reason: "apply_blocked_in_game_guard",
      };
    }

    this.deferredUpdate = null;
    this.lastAppliedManifest = manifest;
    const deviceIdHash = options?.deviceIdHash ?? this.lastDeviceIdHash;
    const previousVersion = this.watchdog.getActiveVersion();
    const nativeVersion = this.config.nativeVersion ?? manifest.min_native_version;

    const markerMetadata: PersistedBootMarkerMetadata = {
      tenantId: manifest.tenant_id,
      appId: manifest.app_id,
      platform: manifest.platform,
      channel: manifest.channel,
      bundleType: manifest.bundle_type,
      nativeVersion,
      deviceIdHash,
    };

    // Persist pending marker (bootAttempts: 0) BEFORE calling applyFn() so immediate crash/reload is caught.
    this.watchdog.persistPendingBeforeApply({
      pendingReleaseId: manifest.release_id,
      pendingVersion: manifest.version,
      metadata: markerMetadata,
    });

    try {
      await applyFn(manifest, bundleData);
    } catch (err) {
      this.watchdog.clearPendingMarker();
      throw err;
    }

    this.recordVerifiedV2PointerVersion(
      manifest,
      directVerify.signatureVerified,
      directVerify.signatureVersion,
    );

    this.watchdog.arm(
      manifest.version,
      (rollbackEvent) => {
        void options?.onRollback?.(rollbackEvent);
        void this.emitTelemetryBestEffort({
          tenant_id: manifest.tenant_id,
          app_id: manifest.app_id,
          platform: manifest.platform,
          channel: manifest.channel,
          bundle_type: manifest.bundle_type,
          build_profile: this.config.buildProfile,
          release_id: manifest.release_id,
          current_version: rollbackEvent.toVersion,
          target_version: rollbackEvent.fromVersion,
          native_version: nativeVersion,
          event: "ROLLBACK_TRIGGERED",
          rollback_reason: rollbackEvent.reason,
          watchdog_elapsed_ms: rollbackEvent.elapsedMs,
          device_id_hash: deviceIdHash,
        });
      },
      {
        pendingReleaseId: manifest.release_id,
        metadata: markerMetadata,
        markerAlreadyPersisted: true,
      },
    );

    // Fire-and-forget telemetry: never block applyUpdate() or eat into the 10s watchdog budget.
    void this.emitTelemetryBestEffort({
      tenant_id: manifest.tenant_id,
      app_id: manifest.app_id,
      platform: manifest.platform,
      channel: manifest.channel,
      bundle_type: manifest.bundle_type,
      build_profile: this.config.buildProfile,
      release_id: manifest.release_id,
      current_version: previousVersion,
      target_version: manifest.version,
      native_version: nativeVersion,
      event: "APPLIED",
      device_id_hash: deviceIdHash,
    });

    return { status: "APPLIED", version: manifest.version };
  }

  /**
   * Applies any previously deferred update once the in-game guard is cleared.
   */
  async applyDeferredUpdateIfReady(): Promise<OtaApplyResult | null> {
    if (this.applyBlocked || !this.deferredUpdate) {
      return null;
    }
    const pending = this.deferredUpdate;
    this.deferredUpdate = null;
    return this.applyUpdate(pending.manifest, pending.bundleData, pending.applyFn, {
      onRollback: pending.onRollback,
      deviceIdHash: pending.deviceIdHash,
      requireSignature: pending.requireSignature,
      expectedPlatform: pending.expectedPlatform,
      expectedChannel: pending.expectedChannel,
      expectedBundleType: pending.expectedBundleType,
    });
  }

  /**
   * Signals that the newly activated OTA bundle booted cleanly, cancelling the 10s rollback watchdog.
   * Returns false (strict no-op) if a rollback has already occurred.
   */
  async markReady(): Promise<OtaMarkReadyResult | false> {
    const result = this.watchdog.markReady();
    if (result === false) {
      return false;
    }
    if (this.lastAppliedManifest) {
      const m = this.lastAppliedManifest;
      await this.emitTelemetryBestEffort({
        tenant_id: m.tenant_id,
        app_id: m.app_id,
        platform: m.platform,
        channel: m.channel,
        bundle_type: m.bundle_type,
        build_profile: this.config.buildProfile,
        release_id: m.release_id,
        current_version: result.confirmedVersion,
        target_version: m.version,
        native_version: this.config.nativeVersion ?? m.min_native_version,
        event: "MARKED_READY",
        watchdog_elapsed_ms: result.elapsedMs,
        device_id_hash: this.lastDeviceIdHash,
      });
    }
    return result;
  }

  async reportTelemetry(event: OtaTelemetryRequest): Promise<{ readonly accepted: boolean }> {
    return this.config.transport.requestJson<{ readonly accepted: boolean }>({
      method: "POST",
      path: "/v1/ota/telemetry",
      includeAppKey: this.config.transport.hasAppKey(),
      body: event,
    });
  }

  private hasConfiguredPublicKeys(): boolean {
    if (this.config.defaultPublicKeyB64) {
      return true;
    }
    return Boolean(
      this.config.publicKeys && Object.keys(this.config.publicKeys).length > 0,
    );
  }

  private shouldVerifyManifestSignature(
    manifest: OtaManifestResponse,
    opts?: { readonly channel?: OtaChannel; readonly requireSignature?: boolean },
  ): boolean {
    return (
      opts?.channel === "prod" ||
      manifest.channel === "prod" ||
      opts?.requireSignature === true ||
      manifest.signature_version === 2 ||
      Boolean(manifest.ed25519_sig_b64) ||
      Boolean(manifest.ed25519_sig_v2_b64)
    );
  }

  /**
   * Verifies an externally fetched OTA manifest (e.g., embedded inside LobbyGameLaunchResponse)
   * enforcing profile hygiene, scope + game_slug binding, pointer_version anti-rollback, and Ed25519 signature.
   */
  async verifyExternalManifest(
    manifest: OtaManifestResponse,
    options: {
      readonly tenantId: string;
      readonly appId: string;
      readonly gameSlug?: string;
      readonly platform: OtaPlatform;
      readonly channel: OtaChannel;
      readonly bundleType: OtaBundleType;
      readonly requireSignature?: boolean;
    },
  ): Promise<{ readonly signatureVerified: boolean; readonly signatureVersion: 1 | 2 }> {
    this.validateManifestEnvelope(manifest);
    this.assertBundleTypeAllowed(manifest.bundle_type);
    if (manifest.build_profile !== this.config.buildProfile) {
      throw new OgsPolicyError(
        `Manifest build_profile '${manifest.build_profile}' does not match client profile '${this.config.buildProfile}'.`,
      );
    }
    this.validateManifestScopeBinding(manifest, {
      tenantId: options.tenantId,
      appId: options.appId,
      gameSlug: options.gameSlug,
      platform: options.platform,
      channel: options.channel,
      bundleType: options.bundleType,
    });
    this.assertPointerVersionNotReplayed(manifest);
    if (
      this.shouldVerifyManifestSignature(manifest, {
        channel: options.channel,
        requireSignature: options.requireSignature,
      })
    ) {
      const sigResult = await this.verifyManifestSignatureDetailed(manifest);
      if (!sigResult.verified) {
        throw new OgsOtaVerificationError(
          "OTA_ED25519_INVALID",
          `Ed25519 signature verification failed for release '${manifest.release_id}'.`,
        );
      }
      return {
        signatureVerified: true,
        signatureVersion: sigResult.signatureVersion,
      };
    }
    return {
      signatureVerified: false,
      signatureVersion: this.isV2Manifest(manifest) ? 2 : 1,
    };
  }

  /**
   * Persists the monotonic verified v2 pointer_version after a bundle has been downloaded,
   * SHA-256 verified, and committed to cache.
   */
  commitVerifiedPointerVersion(
    manifest: OtaManifestResponse,
    signatureVerified: boolean,
    signatureVersion: 1 | 2,
  ): void {
    this.recordVerifiedV2PointerVersion(manifest, signatureVerified, signatureVersion);
  }

  private async verifyManifestForDirectUse(
    manifest: OtaManifestResponse,
    options?: {
      readonly requireSignature?: boolean;
      readonly expectedPlatform?: OtaPlatform;
      readonly expectedChannel?: OtaChannel;
      readonly expectedBundleType?: OtaBundleType;
      readonly expectedGameSlug?: string;
    },
  ): Promise<{ readonly signatureVerified: boolean; readonly signatureVersion: 1 | 2 }> {
    this.validateManifestEnvelope(manifest);
    this.assertBundleTypeAllowed(manifest.bundle_type);

    if (manifest.build_profile !== this.config.buildProfile) {
      throw new OgsPolicyError(
        `Manifest build_profile '${manifest.build_profile}' does not match client profile '${this.config.buildProfile}'.`,
      );
    }

    if (this.config.tenantId && manifest.tenant_id !== this.config.tenantId) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest tenant_id '${manifest.tenant_id}' does not match client tenantId '${this.config.tenantId}'.`,
      );
    }
    if (manifest.app_id !== this.config.appId) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest app_id '${manifest.app_id}' does not match client appId '${this.config.appId}'.`,
      );
    }
    if (options?.expectedGameSlug !== undefined) {
      const actualSlug = manifest.game_slug ?? "";
      if (actualSlug !== options.expectedGameSlug) {
        throw new OgsOtaVerificationError(
          "OTA_SCOPE_MISMATCH",
          `Manifest game_slug '${actualSlug}' does not match expected '${options.expectedGameSlug}'.`,
        );
      }
    }
    if (options?.expectedChannel && manifest.channel !== options.expectedChannel) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest channel '${manifest.channel}' does not match expected '${options.expectedChannel}'.`,
      );
    }
    if (options?.expectedBundleType && manifest.bundle_type !== options.expectedBundleType) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest bundle_type '${manifest.bundle_type}' does not match expected '${options.expectedBundleType}'.`,
      );
    }
    if (
      options?.expectedPlatform &&
      manifest.platform !== options.expectedPlatform &&
      manifest.platform !== "all"
    ) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest platform '${manifest.platform}' does not match expected '${options.expectedPlatform}'.`,
      );
    }

    this.assertPointerVersionNotReplayed(manifest);

    if (
      this.shouldVerifyManifestSignature(manifest, {
        channel: options?.expectedChannel,
        requireSignature: options?.requireSignature,
      })
    ) {
      const sigResult = await this.verifyManifestSignatureDetailed(manifest);
      if (!sigResult.verified) {
        throw new OgsOtaVerificationError(
          "OTA_ED25519_INVALID",
          `Ed25519 signature verification failed for release '${manifest.release_id}'.`,
        );
      }
      return {
        signatureVerified: true,
        signatureVersion: sigResult.signatureVersion,
      };
    }

    return {
      signatureVerified: false,
      signatureVersion: this.isV2Manifest(manifest) ? 2 : 1,
    };
  }

  private async computeBundleSha256Hex(data: Uint8Array): Promise<string> {
    if (this.config.nativeCryptoBridge?.sha256Hex) {
      return String(await this.config.nativeCryptoBridge.sha256Hex(data));
    }
    return sha256HexAsync(data);
  }

  private handleBootRollbackEvent(rollbackEvent: OtaRollbackEvent): void {
    void this.config.onBootRollback?.(rollbackEvent);
    const meta = rollbackEvent.metadata;
    const tenantId = meta?.tenantId ?? this.config.tenantId;
    if (!tenantId) {
      return;
    }
    void this.emitTelemetryBestEffort({
      tenant_id: tenantId,
      app_id: meta?.appId ?? this.config.appId,
      platform: meta?.platform ?? "web",
      channel: meta?.channel ?? "prod",
      bundle_type: meta?.bundleType ?? "WEB_BUNDLE_ZIP",
      build_profile: this.config.buildProfile,
      release_id: rollbackEvent.fromReleaseId,
      current_version: rollbackEvent.toVersion,
      target_version: rollbackEvent.fromVersion,
      native_version: meta?.nativeVersion ?? this.config.nativeVersion ?? "1.0.0",
      event: "ROLLBACK_TRIGGERED",
      rollback_reason: rollbackEvent.reason,
      watchdog_elapsed_ms: rollbackEvent.elapsedMs,
      device_id_hash: meta?.deviceIdHash ?? this.lastDeviceIdHash,
    });
  }

  private pointerVersionStorageKey(manifest: OtaManifestResponse): string {
    const slug = manifest.game_slug ? manifest.game_slug.trim() : "";
    if (slug.length > 0) {
      return `${POINTER_VERSION_STORAGE_PREFIX}${manifest.tenant_id}|${manifest.app_id}|g:${slug}|${manifest.channel}|${manifest.bundle_type}`;
    }
    return `${POINTER_VERSION_STORAGE_PREFIX}${manifest.tenant_id}|${manifest.app_id}|${manifest.channel}|${manifest.bundle_type}`;
  }

  private assertPointerVersionNotReplayed(manifest: OtaManifestResponse): void {
    if (manifest.pointer_version !== undefined) {
      if (!Number.isInteger(manifest.pointer_version) || manifest.pointer_version < 0) {
        throw new OgsValidationError(
          `Invalid pointer_version '${String(manifest.pointer_version)}'.`,
        );
      }
    }
    const storedRaw = this.stateStorage.getItem(this.pointerVersionStorageKey(manifest));
    if (storedRaw === null) {
      return;
    }
    const storedVer = Number(storedRaw);
    if (!Number.isInteger(storedVer) || storedVer < 0) {
      return;
    }
    // Once a scope has verified a v2 manifest, reject ANY v1-only manifest (stripped OR forged pointer_version).
    if (!this.isV2Manifest(manifest) || !manifest.ed25519_sig_v2_b64) {
      throw new OgsOtaVerificationError(
        "OTA_V1_DOWNGRADE_FORBIDDEN",
        `Manifest v1 downgrade forbidden after verified v2 pointer_version (${storedVer}).`,
      );
    }
    if (manifest.pointer_version === undefined) {
      throw new OgsOtaVerificationError(
        "OTA_V1_DOWNGRADE_FORBIDDEN",
        `Manifest missing pointer_version after verified v2 pointer_version (${storedVer}).`,
      );
    }
    if (manifest.pointer_version < storedVer) {
      throw new OgsOtaVerificationError(
        "OTA_POINTER_VERSION_REPLAY",
        `Manifest pointer_version (${manifest.pointer_version}) is older than last verified pointer_version (${storedVer}).`,
      );
    }
  }

  private recordVerifiedV2PointerVersion(
    manifest: OtaManifestResponse,
    signatureVerified: boolean,
    signatureVersion: 1 | 2,
  ): void {
    if (
      !signatureVerified ||
      signatureVersion !== 2 ||
      manifest.pointer_version === undefined ||
      !Number.isInteger(manifest.pointer_version) ||
      manifest.pointer_version < 0
    ) {
      return;
    }
    const key = this.pointerVersionStorageKey(manifest);
    const storedRaw = this.stateStorage.getItem(key);
    const storedVer = storedRaw !== null ? Number(storedRaw) : -1;
    if (!Number.isInteger(storedVer) || manifest.pointer_version > storedVer) {
      this.stateStorage.setItem(key, String(manifest.pointer_version));
    }
  }

  private validateManifestEnvelope(manifest: OtaManifestResponse): void {
    if (!manifest || typeof manifest !== "object") {
      throw new OgsValidationError("OTA manifest must be an object.");
    }
    if (!manifest.release_id || !manifest.tenant_id || !manifest.app_id) {
      throw new OgsValidationError("OTA manifest missing release_id, tenant_id, or app_id.");
    }
    if (!VALID_PLATFORMS.has(manifest.platform)) {
      throw new OgsValidationError(`Invalid OTA manifest platform '${String(manifest.platform)}'.`);
    }
    if (!VALID_CHANNELS.has(manifest.channel)) {
      throw new OgsValidationError(`Invalid OTA manifest channel '${String(manifest.channel)}'.`);
    }
    parseSemver(manifest.version);
    parseSemver(manifest.min_native_version);
  }

  private validateManifestScopeBinding(
    manifest: OtaManifestResponse,
    expected: {
      readonly tenantId: string;
      readonly appId: string;
      readonly gameSlug?: string;
      readonly platform: OtaPlatform;
      readonly channel: OtaChannel;
      readonly bundleType: OtaBundleType;
    },
  ): void {
    if (manifest.tenant_id !== expected.tenantId) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest tenant_id '${manifest.tenant_id}' does not match requested '${expected.tenantId}'.`,
      );
    }
    if (manifest.app_id !== expected.appId) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest app_id '${manifest.app_id}' does not match requested '${expected.appId}'.`,
      );
    }
    const expectedSlug = expected.gameSlug ? expected.gameSlug.trim() : "";
    const actualSlug = manifest.game_slug ? manifest.game_slug.trim() : "";
    if (actualSlug !== expectedSlug) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest game_slug '${actualSlug}' does not match requested '${expectedSlug}'.`,
      );
    }
    if (manifest.channel !== expected.channel) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest channel '${manifest.channel}' does not match requested '${expected.channel}'.`,
      );
    }
    if (manifest.bundle_type !== expected.bundleType) {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest bundle_type '${manifest.bundle_type}' does not match requested '${expected.bundleType}'.`,
      );
    }
    if (manifest.platform !== expected.platform && manifest.platform !== "all") {
      throw new OgsOtaVerificationError(
        "OTA_SCOPE_MISMATCH",
        `Manifest platform '${manifest.platform}' does not match requested '${expected.platform}'.`,
      );
    }
  }

  private validateBundleManifestFields(manifest: OtaManifestResponse): {
    readonly url: string;
    readonly sha256: string;
    readonly sizeBytes: number;
  } {
    if (typeof manifest.url !== "string" || manifest.url.length === 0) {
      throw new OgsValidationError("Invalid OTA manifest url: missing or empty.");
    }
    // Enforce strict HTTPS across ALL bundle types (allowInsecureLocalhost opt-in only).
    const parsedUrl = validateHttpsUrl(manifest.url, {
      allowInsecureLocalhost: this.config.allowInsecureLocalhost,
      label: "OTA bundle URL",
    });
    if (typeof manifest.sha256 !== "string" || !SHA256_HEX_PATTERN.test(manifest.sha256)) {
      throw new OgsValidationError(
        `Invalid OTA manifest sha256 '${String(manifest.sha256 ?? "")}'.`,
      );
    }
    if (
      typeof manifest.size_bytes !== "number" ||
      !Number.isInteger(manifest.size_bytes) ||
      manifest.size_bytes < 1
    ) {
      throw new OgsValidationError(
        `Invalid OTA manifest size_bytes '${String(manifest.size_bytes ?? "")}'.`,
      );
    }
    const blockExecs =
      manifest.bundle_type === "ASSET_PACK_ZIP" || manifest.bundle_type === "WEB_BUNDLE_ZIP";
    if (blockExecs && hasForbiddenAssetExecutablePath(parsedUrl.pathname)) {
      throw new OgsPolicyError(
        `Executable bundle URL forbidden inside ${manifest.bundle_type}: '${manifest.url}'.`,
      );
    }
    if (manifest.files) {
      for (let i = 0; i < manifest.files.length; i++) {
        const f = manifest.files[i];
        validateArchiveEntryPath(f.path, { blockExecutables: blockExecs });
        if (f.url) {
          const fileUrl = validateHttpsUrl(f.url, {
            allowInsecureLocalhost: this.config.allowInsecureLocalhost,
            label: `manifest.files[${i}].url`,
          });
          if (blockExecs && hasForbiddenAssetExecutablePath(fileUrl.pathname)) {
            throw new OgsPolicyError(
              `Executable delta file URL forbidden inside ${manifest.bundle_type}: '${f.url}'.`,
            );
          }
        }
      }
    }
    return {
      url: manifest.url,
      sha256: manifest.sha256,
      sizeBytes: manifest.size_bytes,
    };
  }

  private async fetchWithIdleTimeout(
    url: string,
    init: RequestInit,
    controller: AbortController,
    idleTimeoutMs: number,
  ): Promise<Response> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await new Promise<Response>((resolve, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(new OgsNetworkError(`OTA download request timed out after ${idleTimeoutMs}ms.`));
        }, idleTimeoutMs);
        this.config
          .fetchImpl(url, init)
          .then(resolve, reject);
      });
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  private async streamResponseWithSizeCap(
    response: Response,
    controller: AbortController,
    idleTimeoutMs: number,
    maxTotalBytes: number,
    onChunk: (chunk: Uint8Array) => void,
    getOffset: () => number,
  ): Promise<void> {
    const body = response.body;
    if (body && typeof body.getReader === "function") {
      const reader = body.getReader();
      try {
        while (true) {
          const readResult = await readChunkWithIdleTimeout(reader, controller, idleTimeoutMs);
          if (readResult.done) {
            break;
          }
          const value = readResult.value;
          if (!value || value.byteLength === 0) {
            continue;
          }
          const chunk =
            value instanceof Uint8Array
              ? value
              : new Uint8Array(value as ArrayBufferLike);
          if (getOffset() + chunk.byteLength > maxTotalBytes) {
            await reader.cancel().catch(() => {});
            controller.abort();
            throw new OgsOtaVerificationError(
              "OTA_SIZE_MISMATCH",
              `Streamed OTA bundle exceeded manifest size_bytes (${maxTotalBytes}).`,
            );
          }
          onChunk(chunk);
        }
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // Reader already released
        }
      }
      return;
    }

    // Fallback when Response.body ReadableStream is unavailable.
    let timer: ReturnType<typeof setTimeout> | undefined;
    let buf: ArrayBuffer;
    try {
      buf = await new Promise<ArrayBuffer>((resolve, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(new OgsNetworkError(`OTA body read timed out after ${idleTimeoutMs}ms.`));
        }, idleTimeoutMs);
        response.arrayBuffer().then(resolve, reject);
      });
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
    const bytes = new Uint8Array(buf);
    if (getOffset() + bytes.byteLength > maxTotalBytes) {
      throw new OgsOtaVerificationError(
        "OTA_SIZE_MISMATCH",
        `Downloaded OTA bundle exceeded manifest size_bytes (${maxTotalBytes}).`,
      );
    }
    if (bytes.byteLength > 0) {
      onChunk(bytes);
    }
  }

  private async emitTelemetryBestEffort(event: OtaTelemetryRequest): Promise<void> {
    try {
      await this.reportTelemetry(event);
    } catch {
      // Telemetry failure must never block update check, download, or rollback.
    }
  }
}

async function readChunkWithIdleTimeout(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  controller: AbortController,
  idleTimeoutMs: number,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<ReadableStreamReadResult<Uint8Array>>((resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        void reader.cancel().catch(() => {});
        reject(new OgsNetworkError(`OTA stream idle timeout after ${idleTimeoutMs}ms.`));
      }, idleTimeoutMs);
      reader.read().then(resolve, reject);
    });
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function isValidContentRangeForOffset(
  header: string | null,
  expectedOffset: number,
  expectedTotalBytes: number,
): boolean {
  if (!header) {
    return false;
  }
  const m = CONTENT_RANGE_PATTERN.exec(header.trim());
  if (!m) {
    return false;
  }
  const start = Number(m[1]);
  const end = Number(m[2]);
  const totalRaw = m[3];
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) {
    return false;
  }
  if (start !== expectedOffset || end < start || end >= expectedTotalBytes) {
    return false;
  }
  if (totalRaw !== "*") {
    const total = Number(totalRaw);
    if (!Number.isSafeInteger(total) || total !== expectedTotalBytes) {
      return false;
    }
  }
  return true;
}

function computeJitteredBackoff(
  baseMs: number,
  maxMs: number,
  retryIndex: number,
  randomFn: () => number,
): number {
  const exp = Math.min(maxMs, baseMs * Math.pow(2, retryIndex));
  const jitter = 0.5 + 0.5 * Math.min(1, Math.max(0, randomFn()));
  return Math.max(1, Math.floor(exp * jitter));
}

async function cancelResponseBodyBestEffort(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore cancellation failures
  }
}

function concatUint8Arrays(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (let i = 0; i < chunks.length; i++) {
    total += chunks[i].byteLength;
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (let i = 0; i < chunks.length; i++) {
    out.set(chunks[i], pos);
    pos += chunks[i].byteLength;
  }
  return out;
}
