import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  LocalStorageOtaStateStore,
  MemoryOtaStateStore,
  OgsNetworkError,
  OgsOtaVerificationError,
  OgsPolicyError,
  OgsValidationError,
  buildOtaCanonicalStringV2,
  compareSemver,
  computeOtaFilesSha256,
  createGlobalOgsBridge as createStoreSafeGlobalBridge,
  createStoreSafeClient,
  inspectZipArchive,
  parseSemver,
  sha256Hex,
  sha256HexAsync,
  validateArchiveEntryPath,
  validateAssetPackUrl,
  validateHttpsUrl,
  validateStoreUrl,
  verifyEd25519Base64,
  type FetchLike,
  type OtaManifestResponse,
  type OtaRollbackEvent,
  type OtaTelemetryRequest,
} from "../src/profiles/store-safe/index.ts";
import {
  DIRECT_APK_BUNDLE_TYPE,
  createGlobalOgsBridge as createWebPortalGlobalBridge,
  createWebPortalMiniAppClient,
} from "../src/profiles/web-portal-miniapp/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = resolve(__dirname, "..");
const REPO_ROOT = resolve(__dirname, "../../..");

interface RecordedCall {
  readonly url: string;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body?: unknown;
  readonly signal?: AbortSignal | null;
}

function createMockFetch(
  handler: (call: RecordedCall, index: number) => Response | Promise<Response>,
): { fetchImpl: FetchLike; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const fetchImpl: FetchLike = async (input, init) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const method = init?.method ?? "GET";
    const headers: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
    }
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const call: RecordedCall = { url, method, headers, body, signal: init?.signal };
    calls.push(call);
    return handler(call, calls.length - 1);
  };
  return { fetchImpl, calls };
}

function jsonResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
  });
}

interface SyntheticZipEntry {
  readonly name: string;
  readonly localName?: string;
  readonly content?: Uint8Array | string;
  readonly declaredUncompressedSize?: number;
  readonly externalAttr?: number;
  readonly generalFlags?: number;
}

function buildSyntheticZip(entries: readonly SyntheticZipEntry[]): Uint8Array {
  const enc = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const cdNameBytes = enc.encode(entry.name);
    const localNameBytes = enc.encode(entry.localName ?? entry.name);
    const dataBytes =
      entry.content === undefined
        ? new Uint8Array(0)
        : typeof entry.content === "string"
          ? enc.encode(entry.content)
          : entry.content;
    const uncompSize = entry.declaredUncompressedSize ?? dataBytes.byteLength;
    const flags = entry.generalFlags ?? 0;

    const local = new Uint8Array(30 + localNameBytes.byteLength + dataBytes.byteLength);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, flags, true);
    lv.setUint32(18, dataBytes.byteLength, true);
    lv.setUint32(22, uncompSize, true);
    lv.setUint16(26, localNameBytes.byteLength, true);
    local.set(localNameBytes, 30);
    local.set(dataBytes, 30 + localNameBytes.byteLength);
    localParts.push(local);

    const cd = new Uint8Array(46 + cdNameBytes.byteLength);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 0x0314, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, flags, true);
    cv.setUint32(20, dataBytes.byteLength, true);
    cv.setUint32(24, uncompSize, true);
    cv.setUint16(28, cdNameBytes.byteLength, true);
    cv.setUint32(38, entry.externalAttr ?? 0o100644 << 16, true);
    cv.setUint32(42, offset, true);
    cd.set(cdNameBytes, 46);
    cdParts.push(cd);

    offset += local.byteLength;
  }

  let cdSize = 0;
  for (const c of cdParts) cdSize += c.byteLength;

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);

  const out = new Uint8Array(offset + cdSize + eocd.byteLength);
  let pos = 0;
  for (const l of localParts) {
    out.set(l, pos);
    pos += l.byteLength;
  }
  for (const c of cdParts) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  out.set(eocd, pos);
  return out;
}

// ---------------------------------------------------------------------------
// Finding #1 (Sev-1): Canonical OTA GET /v1/ota/manifest MUST send X-OGS-App-Key
// ---------------------------------------------------------------------------
test("Finding #1: canonical GET /v1/ota/manifest sends X-OGS-App-Key and rejects missing appKey", async () => {
  const { fetchImpl, calls } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
  });

  const clientMissingKey = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    fetchImpl,
  });

  await assert.rejects(
    () =>
      clientMissingKey.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "1.0.0",
        bundleVersion: "1.0.0",
      }),
    OgsValidationError,
  );
  assert.equal(calls.length, 0, "request must fail fast before network when appKey is missing");

  const clientWithKey = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    appKey: "ogs_canonical_app_key_99",
    version: "1.0.0",
    fetchImpl,
  });

  const res = await clientWithKey.ota.checkForUpdate({
    platform: "android",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "1.0.0",
    bundleVersion: "1.0.0",
  });
  assert.equal(res.status, "UP_TO_DATE");
  assert.equal(calls[0].headers["x-ogs-app-key"], "ogs_canonical_app_key_99");
});

// ---------------------------------------------------------------------------
// Finding #3 (Sev-1): Global window.OGSDK init(config), snake_case<->camelCase, STORE_SAFE isolation
// ---------------------------------------------------------------------------
test("Finding #3: global OGSDK bridge exposes init(config), normalizes snake_case<->camelCase, and hides non-store methods in STORE_SAFE", async () => {
  const { fetchImpl, calls } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (call.url.includes("/v1/ota/manifest")) {
      return jsonResponse({
        release_id: "rel_webgl_1",
        tenant_id: "tnt_arcade",
        app_id: "sample-arcade",
        platform: "web",
        channel: "staging",
        bundle_type: "UNITY_ADDRESSABLES",
        build_profile: "STORE_SAFE",
        version: "1.2.0",
        min_native_version: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/arcade-1.2.0.json",
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        size_bytes: 1024,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        published_at: "2026-12-23T09:00:00.000Z",
      });
    }
    if (call.url.includes("/v1/auth/guest")) {
      return jsonResponse({
        access_token: "tok_guest",
        refresh_token: "refresh_guest_0123456789",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_webgl_1",
      });
    }
    return jsonResponse({}, 404);
  });

  const storeSafeBridge = createStoreSafeGlobalBridge();
  assert.equal(storeSafeBridge.isInitialized(), false);
  assert.equal("createCheckoutOrder" in storeSafeBridge, false);
  assert.equal("loginTelegramMiniApp" in storeSafeBridge, false);
  assert.equal("sendSmsOtp" in storeSafeBridge, false);
  assert.equal("directApk" in storeSafeBridge, false);
  assert.equal("checkUserInfo" in storeSafeBridge, false);

  // Rejects non-store profile initialization in STORE_SAFE bridge
  assert.throws(
    () =>
      storeSafeBridge.init(
        {
          base_url: "https://api.ogs.example.com",
          app_id: "sample-arcade",
          app_key: "ogs_key_webgl_01",
          tenant_id: "tnt_arcade",
          version: "1.0.0",
          fetchImpl,
        },
        "WEB_PORTAL_MINIAPP",
      ),
    OgsPolicyError,
  );

  // Supports Unity JsonUtility PascalCase / snake_case init config
  storeSafeBridge.init(
    {
      BaseUrl: "https://api.ogs.example.com",
      AppId: "sample-arcade",
      AppKey: "ogs_key_webgl_01",
      TenantId: "tnt_arcade",
      Version: "1.0.0",
      fetchImpl,
    },
    "STORE_SAFE",
  );
  assert.equal(storeSafeBridge.isInitialized(), true);

  // Unity WebGL JSON string with snake_case keys (bundle_type, native_version, bundle_version)
  const otaRes = await storeSafeBridge.ota.checkForUpdate(
    JSON.stringify({
      platform: "web",
      channel: "staging",
      bundle_type: "UNITY_ADDRESSABLES",
      native_version: "1.0.0",
      bundle_version: "1.0.0",
    }),
  );
  assert.equal(otaRes.status, "UPDATE_AVAILABLE");
  if (otaRes.status === "UPDATE_AVAILABLE") {
    assert.equal(otaRes.signatureVerified, false);
    assert.equal(otaRes.signature_verified, false);
  }
  assert.equal(calls[0].headers["x-ogs-app-key"], "ogs_key_webgl_01");

  // Unity WebGL numeric boolean for setApplyBlocked(1 / 0)
  storeSafeBridge.ota.setApplyBlocked(1);
  assert.equal(storeSafeBridge.ota.isApplyBlocked(), true);
  storeSafeBridge.ota.setApplyBlocked(0);
  assert.equal(storeSafeBridge.ota.isApplyBlocked(), false);

  // Non-store profile method blocked on STORE_SAFE invokeProfileMethod
  await assert.rejects(
    () => storeSafeBridge.invokeProfileMethod("createCheckoutOrder", "{}"),
    OgsPolicyError,
  );

  // Non-store bridge DOES expose non-store methods
  const webBridge = createWebPortalGlobalBridge();
  assert.equal("createCheckoutOrder" in webBridge, true);
  assert.equal("directApk" in webBridge, true);
});

// ---------------------------------------------------------------------------
// Finding #5 (Sev-1): Crash-surviving 10s watchdog (LocalStorage default, pre-apply marker, 2-boot recovery)
// ---------------------------------------------------------------------------
test("Finding #5: LocalStorageOtaStateStore uses localStorage when present and falls back to MemoryOtaStateStore", () => {
  const backing = new Map<string, string>();
  const mockLocalStorage = {
    getItem: (k: string) => backing.get(k) ?? null,
    setItem: (k: string, v: string) => {
      backing.set(k, v);
    },
    removeItem: (k: string) => {
      backing.delete(k);
    },
  };
  const persistent = new LocalStorageOtaStateStore(mockLocalStorage);
  assert.equal(persistent.isPersistent(), true);
  persistent.setItem("k1", "v1");
  assert.equal(backing.get("k1"), "v1");
  persistent.removeItem("k1");
  assert.equal(backing.has("k1"), false);

  // Fallback when storage throws (e.g. Safari Private Mode QuotaExceeded / SecurityError)
  const brokenStorage = {
    getItem: () => {
      throw new Error("SecurityError");
    },
    setItem: () => {
      throw new Error("QuotaExceededError");
    },
    removeItem: () => {
      throw new Error("SecurityError");
    },
  };
  const fallbackStore = new LocalStorageOtaStateStore(brokenStorage);
  fallbackStore.setItem("k2", "v2");
  assert.equal(fallbackStore.getItem("k2"), "v2");

  // Default fallback in non-browser Node environment
  const defaultStore = new LocalStorageOtaStateStore();
  defaultStore.setItem("k3", "v3");
  assert.equal(defaultStore.getItem("k3"), "v3");
});

test("Finding #5: pending marker persisted BEFORE apply(), Boot 1 increments bootAttempts->1 & re-arms, Boot 2 auto-rolls back + telemetry", async () => {
  const zipBytes = buildSyntheticZip([{ name: "index.html", content: "<html>v2</html>" }]);
  const zipSha = sha256Hex(zipBytes);
  const telemetryEvents: OtaTelemetryRequest[] = [];

  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      telemetryEvents.push(call.body as OtaTelemetryRequest);
      return jsonResponse({ accepted: true }, 202);
    }
    return jsonResponse({}, 200);
  });

  const manifest: OtaManifestResponse = {
    release_id: "rel_crash_200",
    tenant_id: "tnt_demo",
    app_id: "com.ogs.demo",
    platform: "web",
    channel: "staging",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "2.0.0",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/demo-2.0.0.zip",
    sha256: zipSha,
    size_bytes: zipBytes.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  const sharedStorage = new MemoryOtaStateStore();

  // Step 1: applyUpdate persists pending marker BEFORE applyFn() runs (survives crash/reload during applyFn!)
  const clientApply = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    appKey: "ogs_app_key_crash_1",
    version: "1.0.0",
    otaInitialBundleVersion: "1.0.0",
    otaStateStorage: sharedStorage,
    fetchImpl,
  });

  // Step 1a (Round 2 Finding #14): applyFn() throwing cleans up the pending marker (no ghost marker left behind!)
  let markerSeenInsideFailingApply: Record<string, unknown> | null = null;
  await assert.rejects(
    () =>
      clientApply.ota.applyUpdate(manifest, zipBytes, () => {
        const raw = sharedStorage.getItem("ogs_ota_pending_boot");
        assert.ok(raw, "pending boot marker MUST exist on disk BEFORE applyFn runs");
        markerSeenInsideFailingApply = JSON.parse(raw) as Record<string, unknown>;
        throw new Error("Simulated recoverable error inside apply()");
      }),
    /Simulated recoverable error/,
  );

  assert.ok(markerSeenInsideFailingApply !== null);
  assert.equal((markerSeenInsideFailingApply as Record<string, unknown>).pendingReleaseId, "rel_crash_200");
  assert.equal((markerSeenInsideFailingApply as Record<string, unknown>).lastKnownGoodReleaseId, "1.0.0");
  assert.equal((markerSeenInsideFailingApply as Record<string, unknown>).bootAttempts, 0);
  assert.equal(typeof (markerSeenInsideFailingApply as Record<string, unknown>).appliedAtMs, "number");
  assert.equal(
    sharedStorage.getItem("ogs_ota_pending_boot"),
    null,
    "Finding #14: pending marker MUST be cleared when applyFn() throws",
  );

  // Step 1b: applyUpdate succeeds & persists bootAttempts=0 marker, then process dies before markReady()
  await clientApply.ota.applyUpdate(manifest, zipBytes, () => {
    assert.ok(sharedStorage.getItem("ogs_ota_pending_boot"), "marker exists during applyFn");
  });
  clientApply.ota.dispose();

  // Step 2: Boot 1 (new bundle boots for the first time) -> auto increments bootAttempts 0 -> 1 & re-arms watchdog
  let boot1RolledBack = false;
  const clientBoot1 = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    appKey: "ogs_app_key_crash_1",
    version: "1.0.0",
    otaWatchdogTimeoutMs: 5_000,
    otaStateStorage: sharedStorage,
    otaOnBootRollback: () => {
      boot1RolledBack = true;
    },
    fetchImpl,
  });

  assert.equal(boot1RolledBack, false, "Boot 1 must NOT immediately rollback");
  assert.equal(clientBoot1.ota.watchdog.getState(), "AWAITING_READY");
  assert.equal(clientBoot1.ota.watchdog.getActiveVersion(), "2.0.0");
  const afterBoot1Raw = sharedStorage.getItem("ogs_ota_pending_boot");
  assert.ok(afterBoot1Raw);
  assert.equal((JSON.parse(afterBoot1Raw) as { bootAttempts: number }).bootAttempts, 1);

  // Simulate Boot 1 crashing BEFORE markReady() (dispose timer to mimic hard process crash)
  clientBoot1.ota.dispose();

  // Step 3: Boot 2 (next launch after Boot 1 crashed) -> bootAttempts >= 1 -> auto rollback + ROLLBACK_TRIGGERED telemetry!
  let boot2RollbackEvent: OtaRollbackEvent | null = null;
  const clientBoot2 = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    appKey: "ogs_app_key_crash_1",
    version: "1.0.0",
    otaStateStorage: sharedStorage,
    otaOnBootRollback: (ev) => {
      boot2RollbackEvent = ev;
    },
    fetchImpl,
  });

  assert.ok(boot2RollbackEvent !== null, "Boot 2 MUST auto-rollback on startup");
  assert.equal((boot2RollbackEvent as OtaRollbackEvent).fromVersion, "2.0.0");
  assert.equal((boot2RollbackEvent as OtaRollbackEvent).toVersion, "1.0.0");
  assert.equal((boot2RollbackEvent as OtaRollbackEvent).reason, "boot_crash_unconfirmed");
  assert.equal(clientBoot2.ota.watchdog.getState(), "ROLLED_BACK");
  assert.equal(clientBoot2.ota.watchdog.getActiveVersion(), "1.0.0");
  assert.equal(sharedStorage.getItem("ogs_ota_pending_boot"), null);

  // Let fire-and-forget telemetry flush
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(
    telemetryEvents.some((e) => e.event === "ROLLBACK_TRIGGERED" && e.release_id === "rel_crash_200"),
    true,
  );

  // Finding #13: markReady() AFTER rollback MUST be a no-op returning false!
  const markRes = await clientBoot2.ota.markReady();
  assert.equal(markRes, false);
  assert.equal(clientBoot2.ota.watchdog.getState(), "ROLLED_BACK");
  assert.equal(
    telemetryEvents.some((e) => e.event === "MARKED_READY"),
    false,
  );
});

// ---------------------------------------------------------------------------
// Findings #7, #8, #14, #22: Canonical v2 vectors, legacy mobile signedPlatform="all", STORE_SAFE store_url, direct re-verify
// ---------------------------------------------------------------------------
test("Findings #7, #8, #14, #22: Canonical OTA v2 vectors, tamper rejection, monotonic pointer_version, legacy mobile signedPlatform='all', and STORE_SAFE store_url", async () => {
  const vectors = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "contracts/test-vectors/ota-ed25519-canonical.json"), "utf-8"),
  ) as {
    test_signing_key_v2: { key_id: string; public_key_b64: string };
    signature_v2_vectors: Array<{
      name: string;
      tenant_id: string;
      app_id: string;
      platform: string;
      channel: string;
      bundle_type: string;
      version: string;
      min_native_version: string;
      sha256: string;
      size_bytes: number;
      force_store_update: boolean;
      store_url: string;
      files: Array<{ path: string; sha256: string; size_bytes: number }>;
      pointer_version: number;
      expected_files_sha256: string;
      expected_canonical_string: string;
      expected_ed25519_sig_b64: string;
    }>;
    tamper_v2_vectors: Array<{
      name: string;
      tampered_canonical_string: string;
      ed25519_sig_b64: string;
      expected_valid: boolean;
    }>;
    [extra: string]: unknown;
  };

  const pubV2 = vectors.test_signing_key_v2.public_key_b64;

  // 1. Verify 100% of signature_v2_vectors
  for (const vec of vectors.signature_v2_vectors) {
    assert.equal(
      computeOtaFilesSha256(vec.files),
      vec.expected_files_sha256,
      `files_sha256 mismatch: ${vec.name}`,
    );
    const canonical = buildOtaCanonicalStringV2(vec);
    assert.equal(canonical, vec.expected_canonical_string, `canonical v2 mismatch: ${vec.name}`);
    assert.equal(
      verifyEd25519Base64(pubV2, canonical, vec.expected_ed25519_sig_b64),
      true,
      `v2 sig verify failed: ${vec.name}`,
    );
  }

  // 2. Reject 100% of tamper_v2_vectors
  for (const tamper of vectors.tamper_v2_vectors) {
    assert.equal(
      verifyEd25519Base64(pubV2, tamper.tampered_canonical_string, tamper.ed25519_sig_b64),
      tamper.expected_valid,
      `tamper_v2_vector not blocked: ${tamper.name}`,
    );
  }

  // 3. Legacy mobile compat v2 with signedPlatform="all" requested from platform="ios" (#14)
  const compatAllKey = Object.keys(vectors).find((k) =>
    k.endsWith("_ogs_compat_v2_all_platform_fixture"),
  );
  assert.ok(compatAllKey, "expected *_ogs_compat_v2_all_platform_fixture");
  const compatAllFixture = vectors[compatAllKey] as {
    query: { platform: "ios" | "android"; nativeVersion: string; bundleVersion: string; channel: "prod" };
    expected_200_body: Record<string, unknown>;
  };
  const forceStoreVec = vectors.signature_v2_vectors.find(
    (v) => v.force_store_update === true && v.bundle_type === "WEB_BUNDLE_ZIP",
  )!;
  const rollbackVec = vectors.signature_v2_vectors.find(
    (v) => v.name === "rollback_pointer_version_monotonic_v2",
  )!;
  const olderPointerVec = vectors.signature_v2_vectors.find(
    (v) =>
      v.bundle_type === "WEB_BUNDLE_ZIP" &&
      v.force_store_update === false &&
      v.pointer_version === 1,
  )!;
  assert.ok(forceStoreVec && rollbackVec && olderPointerVec);

  let scenario: "compat_all" | "force_store_valid" | "force_store_evil" | "rollback_v5" | "stale_replay_v1" =
    "compat_all";

  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (scenario === "compat_all") {
      return jsonResponse(compatAllFixture.expected_200_body, 200, { "Cache-Control": "no-store" });
    }
    if (scenario === "force_store_valid") {
      return jsonResponse({
        release_id: "rel_force_v2",
        tenant_id: forceStoreVec.tenant_id,
        app_id: forceStoreVec.app_id,
        platform: forceStoreVec.platform,
        channel: forceStoreVec.channel,
        bundle_type: forceStoreVec.bundle_type,
        build_profile: "STORE_SAFE",
        version: forceStoreVec.version,
        min_native_version: forceStoreVec.min_native_version,
        rollout_percent: 100,
        mandatory: true,
        force_store_update: true,
        store_url: forceStoreVec.store_url,
        signature_version: 2,
        pointer_version: forceStoreVec.pointer_version,
        ed25519_sig_v2_b64: forceStoreVec.expected_ed25519_sig_b64,
        ed25519_key_id: vectors.test_signing_key_v2.key_id,
        published_at: "2026-12-23T09:00:00.000Z",
      });
    }
    if (scenario === "force_store_evil") {
      return jsonResponse({
        release_id: "rel_force_evil",
        tenant_id: forceStoreVec.tenant_id,
        app_id: forceStoreVec.app_id,
        platform: forceStoreVec.platform,
        channel: forceStoreVec.channel,
        bundle_type: forceStoreVec.bundle_type,
        build_profile: "STORE_SAFE",
        version: forceStoreVec.version,
        min_native_version: forceStoreVec.min_native_version,
        rollout_percent: 100,
        mandatory: true,
        force_store_update: true,
        store_url: "https://evil.example/app.apk",
        signature_version: 2,
        pointer_version: forceStoreVec.pointer_version,
        ed25519_sig_v2_b64: forceStoreVec.expected_ed25519_sig_b64,
        ed25519_key_id: vectors.test_signing_key_v2.key_id,
        published_at: "2026-12-23T09:00:00.000Z",
      });
    }
    if (scenario === "rollback_v5") {
      return jsonResponse({
        release_id: "rel_rollback_v5",
        tenant_id: rollbackVec.tenant_id,
        app_id: rollbackVec.app_id,
        platform: rollbackVec.platform,
        channel: rollbackVec.channel,
        bundle_type: rollbackVec.bundle_type,
        build_profile: "STORE_SAFE",
        version: rollbackVec.version,
        min_native_version: rollbackVec.min_native_version,
        url: "https://cdn.ogs.example.com/ota/demo-0.1.0.zip",
        sha256: rollbackVec.sha256,
        size_bytes: rollbackVec.size_bytes,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        signature_version: 2,
        pointer_version: rollbackVec.pointer_version,
        ed25519_sig_v2_b64: rollbackVec.expected_ed25519_sig_b64,
        ed25519_key_id: vectors.test_signing_key_v2.key_id,
        published_at: "2026-12-23T09:00:00.000Z",
      });
    }
    // stale_replay_v1 (pointer_version=1 < recorded 5)
    return jsonResponse({
      release_id: "rel_stale_v1",
      tenant_id: olderPointerVec.tenant_id,
      app_id: olderPointerVec.app_id,
      platform: olderPointerVec.platform,
      channel: olderPointerVec.channel,
      bundle_type: olderPointerVec.bundle_type,
      build_profile: "STORE_SAFE",
      version: olderPointerVec.version,
      min_native_version: olderPointerVec.min_native_version,
      url: "https://cdn.ogs.example.com/ota/demo-0.1.1.zip",
      sha256: olderPointerVec.sha256,
      size_bytes: olderPointerVec.size_bytes,
      rollout_percent: 100,
      mandatory: false,
      force_store_update: false,
      store_url: "",
      signature_version: 2,
      pointer_version: olderPointerVec.pointer_version,
      ed25519_sig_v2_b64: olderPointerVec.expected_ed25519_sig_b64,
      ed25519_key_id: vectors.test_signing_key_v2.key_id,
      published_at: "2026-12-23T09:00:00.000Z",
    });
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: forceStoreVec.tenant_id,
    appId: forceStoreVec.app_id,
    appKey: "ogs_key_v2_0001",
    version: "0.1.0",
    otaStateStorage: new MemoryOtaStateStore(),
    otaPublicKeys: {
      [vectors.test_signing_key_v2.key_id]: pubV2,
    },
    fetchImpl,
  });

  // Legacy mobile compat with signedPlatform="all" requested by iOS succeeds with v2 sig
  scenario = "compat_all";
  const compatRes = await client.ota.checkForUpdate({
    platform: compatAllFixture.query.platform,
    channel: compatAllFixture.query.channel,
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: compatAllFixture.query.nativeVersion,
    bundleVersion: compatAllFixture.query.bundleVersion,
    compatMode: "legacy_mobile",
  });
  assert.equal(compatRes.status, "UPDATE_AVAILABLE");
  if (compatRes.status === "UPDATE_AVAILABLE") {
    assert.equal(compatRes.signatureVerified, true);
    assert.equal(compatRes.manifest.platform, "all");
    assert.equal(compatRes.manifest.pointer_version, 4);
  }

  // Signed force_store_update v2 with official Google Play URL passes (use fresh storage so pointer_version=2 is not behind 4)
  const freshClient = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: forceStoreVec.tenant_id,
    appId: forceStoreVec.app_id,
    appKey: "ogs_key_v2_0001",
    version: "0.1.0",
    otaStateStorage: new MemoryOtaStateStore(),
    otaPublicKeys: { [vectors.test_signing_key_v2.key_id]: pubV2 },
    fetchImpl,
  });

  scenario = "force_store_valid";
  const forceRes = await freshClient.ota.checkForUpdate({
    platform: "android",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "0.1.0",
    bundleVersion: "0.1.0",
  });
  assert.equal(forceRes.status, "FORCE_STORE_UPDATE");
  if (forceRes.status === "FORCE_STORE_UPDATE") {
    assert.equal(forceRes.signatureVerified, true);
  }

  // STORE_SAFE rejects untrusted evil.example/app.apk store_url
  scenario = "force_store_evil";
  await assert.rejects(
    () =>
      freshClient.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "0.1.0",
        bundleVersion: "0.1.0",
      }),
    OgsPolicyError,
  );

  // Monotonic pointer_version accepts deliberate rollback (pointer_version=5) and rejects stale replay (pointer_version=1)
  scenario = "rollback_v5";
  const rbRes = await freshClient.ota.checkForUpdate({
    platform: "android",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "0.1.0",
    bundleVersion: "0.1.1",
  });
  assert.equal(rbRes.status, "UPDATE_AVAILABLE");

  scenario = "stale_replay_v1";
  await assert.rejects(
    () =>
      freshClient.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "0.1.0",
        bundleVersion: "0.1.0",
      }),
    (err: unknown) => {
      assert.equal(err instanceof OgsOtaVerificationError, true);
      assert.equal((err as OgsOtaVerificationError).code, "OTA_POINTER_VERSION_REPLAY");
      return true;
    },
  );
});

test("Findings #7 & #8: downloadBundle/downloadUpdate, applyUpdate, and DirectApkUpdater re-verify signature & scope when checkForUpdate is bypassed", async () => {
  const zipBytes = buildSyntheticZip([{ name: "index.html", content: "ok" }]);
  const zipSha = sha256Hex(zipBytes);
  const { fetchImpl } = createMockFetch(() => new Response(Buffer.from(zipBytes), { status: 200 }));

  const storeClient = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    appKey: "ogs_key_reverify",
    version: "1.0.0",
    otaDefaultPublicKeyB64: "uSJYNLq9Omr6xd/D31KTrHmWAv+i1upADssfSoh6Y5Q=",
    fetchImpl,
  });

  // 1. Unsigned prod manifest passed directly to downloadUpdate() -> MUST reject!
  const unsignedProdManifest: OtaManifestResponse = {
    release_id: "rel_unsigned_prod",
    tenant_id: "tnt_demo",
    app_id: "com.ogs.demo",
    platform: "web",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "1.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/unsigned.zip",
    sha256: zipSha,
    size_bytes: zipBytes.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  await assert.rejects(
    () => storeClient.ota.downloadUpdate(unsignedProdManifest),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_ED25519_INVALID",
  );
  await assert.rejects(
    () => storeClient.ota.applyUpdate(unsignedProdManifest, zipBytes, () => {}),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_ED25519_INVALID",
  );

  // 2. Cross-tenant / wrong-app / wrong-profile staging manifest bypassed into applyUpdate() -> MUST reject!
  const crossAppManifest: OtaManifestResponse = {
    ...unsignedProdManifest,
    channel: "staging",
    app_id: "com.evil.other",
  };
  await assert.rejects(
    () => storeClient.ota.downloadBundle(crossAppManifest),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_SCOPE_MISMATCH",
  );
  await assert.rejects(
    () => storeClient.ota.applyUpdate(crossAppManifest, zipBytes, () => {}),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_SCOPE_MISMATCH",
  );

  const wrongProfileManifest: OtaManifestResponse = {
    ...unsignedProdManifest,
    channel: "staging",
    build_profile: "WEB_PORTAL_MINIAPP",
  };
  await assert.rejects(
    () => storeClient.ota.applyUpdate(wrongProfileManifest, zipBytes, () => {}),
    OgsPolicyError,
  );

  // 3. DirectApkUpdater rejects unsigned prod manifest & wrong build_profile
  const webPortal = createWebPortalMiniAppClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_wl_alpha",
    appId: "wl-portal",
    appKey: "ogs_key_wl_02",
    version: "1.0.0",
    otaDefaultPublicKeyB64: "uSJYNLq9Omr6xd/D31KTrHmWAv+i1upADssfSoh6Y5Q=",
    fetchImpl,
  });

  const unsignedProdApk: OtaManifestResponse = {
    release_id: "rel_apk_prod_unsigned",
    tenant_id: "tnt_wl_alpha",
    app_id: "wl-portal",
    platform: "android",
    channel: "prod",
    bundle_type: DIRECT_APK_BUNDLE_TYPE,
    build_profile: "WEB_PORTAL_MINIAPP",
    version: "3.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/app.apk",
    sha256: zipSha,
    size_bytes: zipBytes.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };
  await assert.rejects(
    () => webPortal.directApk.downloadAndInstallApk(unsignedProdApk, { installPackage: () => {} }),
    OgsOtaVerificationError,
  );
  await assert.rejects(
    () =>
      webPortal.directApk.downloadAndInstallApk(
        { ...unsignedProdApk, channel: "staging", build_profile: "STORE_SAFE" },
        { installPackage: () => {} },
      ),
    OgsPolicyError,
  );
});

// ---------------------------------------------------------------------------
// Findings #6, #9, #10, #17, #24: Shared semver-and-zip-security.json + real ZIP CD inspection
// ---------------------------------------------------------------------------
test("Findings #6, #10, #17, #24: 100% parity with contracts/test-vectors/semver-and-zip-security.json", () => {
  const secVectors = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "contracts/test-vectors/semver-and-zip-security.json"), "utf-8"),
  ) as {
    zip_slip_and_unicode_reject_paths: Array<{ name: string; path: string }>;
    executable_denylist_reject_paths: Array<{ name: string; path: string }>;
    safe_asset_pass_paths: Array<{ name: string; path: string }>;
    url_and_store_url_vectors: Array<{
      name: string;
      url: string;
      context: string;
      build_profile: string;
      expected_allowed: boolean;
    }>;
    semver_valid_comparisons: Array<{ name: string; a: string; b: string; expected_cmp: number }>;
    semver_invalid_versions: Array<{ name: string; version: string }>;
  };

  for (const item of secVectors.zip_slip_and_unicode_reject_paths) {
    assert.throws(
      () => validateArchiveEntryPath(item.path, { blockExecutables: true }),
      `expected reject for zip_slip_and_unicode: ${item.name}`,
    );
  }

  for (const item of secVectors.executable_denylist_reject_paths) {
    assert.throws(
      () => validateArchiveEntryPath(item.path, { blockExecutables: true }),
      OgsPolicyError,
      `expected OgsPolicyError for executable_denylist: ${item.name}`,
    );
  }

  for (const item of secVectors.safe_asset_pass_paths) {
    assert.doesNotThrow(
      () => validateArchiveEntryPath(item.path, { blockExecutables: true }),
      `expected safe pass: ${item.name}`,
    );
  }

  for (const vec of secVectors.url_and_store_url_vectors) {
    if (vec.context === "store_url") {
      if (vec.expected_allowed) {
        assert.doesNotThrow(() => validateStoreUrl(vec.url, vec.build_profile), vec.name);
      } else {
        assert.throws(() => validateStoreUrl(vec.url, vec.build_profile), vec.name);
      }
    } else {
      if (vec.expected_allowed) {
        assert.doesNotThrow(() => validateHttpsUrl(vec.url), vec.name);
      } else {
        assert.throws(() => validateHttpsUrl(vec.url), vec.name);
        assert.throws(() => validateAssetPackUrl(vec.url), vec.name);
      }
    }
  }

  // Finding #17: localhost cleartext HTTP allowed ONLY when allowInsecureLocalhost=true
  assert.throws(() => validateHttpsUrl("http://localhost:8080/api"), OgsValidationError);
  assert.throws(() => validateHttpsUrl("http://127.0.0.1:8080/api"), OgsValidationError);
  assert.doesNotThrow(() =>
    validateHttpsUrl("http://localhost:8080/api", { allowInsecureLocalhost: true }),
  );
  assert.doesNotThrow(() =>
    validateHttpsUrl("http://127.0.0.1:8080/api", { allowInsecureLocalhost: true }),
  );
  // Spoofed localhost subdomain STILL rejected even when allowInsecureLocalhost=true!
  assert.throws(
    () => validateHttpsUrl("http://localhost.evil.com/x", { allowInsecureLocalhost: true }),
    OgsValidationError,
  );

  // Finding #24: SemVer 2.0.0 valid comparisons + overflow/invalid rejections
  for (const cmp of secVectors.semver_valid_comparisons) {
    assert.equal(compareSemver(cmp.a, cmp.b), cmp.expected_cmp, cmp.name);
  }
  for (const bad of secVectors.semver_invalid_versions) {
    assert.throws(() => parseSemver(bad.version), OgsValidationError, bad.name);
    assert.throws(() => compareSemver(bad.version, "1.0.0"), OgsValidationError, bad.name);
  }
});

test("Finding #9: Real pure-TS ZIP Central Directory parser blocks symlinks, duplicates, undeclared entries, zip bombs, and traversal inside applyUpdate", async () => {
  const { fetchImpl } = createMockFetch(() => jsonResponse({ accepted: true }, 202));
  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "demo_app",
    appKey: "ogs_key_zip_01",
    version: "1.0.0",
    otaMaxInflatedBytes: 1024,
    fetchImpl,
  });

  const makeManifest = (
    zipData: Uint8Array,
    files?: ReadonlyArray<{ path: string; sha256: string; size_bytes: number }>,
  ): OtaManifestResponse => ({
    release_id: "rel_zip_sec",
    tenant_id: "tnt_demo",
    app_id: "demo_app",
    platform: "web",
    channel: "staging",
    bundle_type: "ASSET_PACK_ZIP",
    build_profile: "STORE_SAFE",
    version: "1.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/assets.zip",
    sha256: sha256Hex(zipData),
    size_bytes: zipData.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    files,
    published_at: "2026-12-23T09:00:00.000Z",
  });

  // 1. Unix symlink ((externalAttr >>> 16) & 0o170000 === 0o120000) -> blocked!
  const symlinkZip = buildSyntheticZip([
    { name: "assets/link.json", content: "/etc/passwd", externalAttr: 0o120777 << 16 },
  ]);
  await assert.rejects(
    () => client.ota.applyUpdate(makeManifest(symlinkZip), symlinkZip, () => {}),
    OgsPolicyError,
  );

  // 2. Duplicate filename in Central Directory -> blocked!
  const dupZip = buildSyntheticZip([
    { name: "assets/i18n/vi.json", content: "{}" },
    { name: "assets/i18n/vi.json", content: '{"evil":true}' },
  ]);
  await assert.rejects(
    () => client.ota.applyUpdate(makeManifest(dupZip), dupZip, () => {}),
    OgsPolicyError,
  );

  // 3. Undeclared entry when manifest.files[] is specified -> blocked!
  const undeclaredZip = buildSyntheticZip([
    { name: "assets/i18n/vi.json", content: "{}" },
    { name: "assets/sneaky.json", content: "{}" },
  ]);
  const declared = [
    { path: "assets/i18n/vi.json", sha256: sha256Hex("{}"), size_bytes: 2 },
  ];
  await assert.rejects(
    () => client.ota.applyUpdate(makeManifest(undeclaredZip, declared), undeclaredZip, () => {}),
    OgsPolicyError,
  );

  // 4. Zip bomb (claimed uncompressedSize > otaMaxInflatedBytes cap of 1024) -> blocked!
  const zipBomb = buildSyntheticZip([
    { name: "assets/huge.json", content: "x", declaredUncompressedSize: 50_000_000 },
  ]);
  await assert.rejects(
    () => client.ota.applyUpdate(makeManifest(zipBomb), zipBomb, () => {}),
    OgsPolicyError,
  );

  // 5. Unicode combining traversal & versioned .so inside ZIP -> blocked!
  const combiningZip = buildSyntheticZip([{ name: "../\u0301evil", content: "x" }]);
  await assert.rejects(
    () => client.ota.applyUpdate(makeManifest(combiningZip), combiningZip, () => {}),
    OgsPolicyError,
  );
  const soVersionedZip = buildSyntheticZip([{ name: "libfoo.so.1", content: "ELF" }]);
  await assert.rejects(
    () => client.ota.applyUpdate(makeManifest(soVersionedZip), soVersionedZip, () => {}),
    OgsPolicyError,
  );

  // 6. Local header vs Central Directory filename desync -> blocked!
  const desyncZip = buildSyntheticZip([
    { name: "assets/safe.json", localName: "classes.dex", content: "x" },
  ]);
  assert.throws(() => inspectZipArchive(desyncZip), OgsPolicyError);

  // 7. Valid ZIP matching manifest.files[] -> passes!
  const goodZip = buildSyntheticZip([{ name: "assets/i18n/vi.json", content: "{}" }]);
  const applied = await client.ota.applyUpdate(makeManifest(goodZip, declared), goodZip, () => {});
  assert.equal(applied.status, "APPLIED");
  client.ota.dispose();
});

// ---------------------------------------------------------------------------
// Finding #11 (Sev-2): http.ts keeps AbortController timeout alive until AFTER body is fully read
// ---------------------------------------------------------------------------
test("Finding #11: OgsHttpTransport aborts hung response body after timeoutMs (does not clearTimeout early)", async () => {
  const { fetchImpl } = createMockFetch((call) => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        // Send headers immediately, then stall body until signal aborts!
        call.signal?.addEventListener("abort", () => {
          controller.error(new DOMException("Aborted", "AbortError"));
        });
      },
    });
    return new Response(stream, {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    timeoutMs: 40,
    fetchImpl,
  });

  const startedAt = Date.now();
  await assert.rejects(() => client.fetchJwks(), OgsNetworkError);
  const elapsed = Date.now() - startedAt;
  assert.ok(elapsed < 500, `expected timeout around 40ms, got ${elapsed}ms`);
});

// ---------------------------------------------------------------------------
// Finding #12 (Sev-2): Streaming resumable download, mid-stream drop preservation, If-Range, Content-Range, size cap, auto-reset
// ---------------------------------------------------------------------------
test("Finding #12: streaming download preserves mid-stream chunks on drop, sends If-Range, aborts oversize stream, and auto-resets corrupt partial", async () => {
  const fullPayload = new TextEncoder().encode(
    "CHUNK-ONE-0123456789-CHUNK-TWO-ABCDEFGHIJ-CHUNK-THREE-XYZ",
  );
  const fullSha = sha256Hex(fullPayload);

  // A. Mid-stream network drop after 20 bytes -> retries with Range: bytes=20- & If-Range, preserving first 20 bytes!
  let attemptA = 0;
  const { fetchImpl: fetchA, calls: callsA } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    attemptA += 1;
    if (attemptA === 1) {
      let sentChunk = false;
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (!sentChunk) {
            sentChunk = true;
            controller.enqueue(fullPayload.subarray(0, 20));
          } else {
            controller.error(new Error("4G connection dropped mid-stream"));
          }
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { ETag: '"etag-v1"' },
      });
    }
    assert.equal(call.headers["range"], "bytes=20-");
    assert.equal(call.headers["if-range"], '"etag-v1"');
    return new Response(fullPayload.subarray(20), {
      status: 206,
      headers: {
        "Accept-Ranges": "bytes",
        "Content-Range": `bytes 20-${fullPayload.byteLength - 1}/${fullPayload.byteLength}`,
      },
    });
  });

  const clientA = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    fetchImpl: fetchA,
  });

  const manifest: OtaManifestResponse = {
    release_id: "rel_stream_1",
    tenant_id: "tnt_demo",
    app_id: "com.ogs.demo",
    platform: "web",
    channel: "staging",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "1.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/stream.zip",
    sha256: fullSha,
    size_bytes: fullPayload.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  const dlA = await clientA.ota.downloadBundle(manifest, {
    baseBackoffMs: 1,
    maxBackoffMs: 5,
    sleepImpl: async () => {},
  });
  assert.deepEqual(dlA.data, fullPayload);
  assert.equal(attemptA, 2);
  assert.equal(callsA.some((c) => c.headers["if-range"] === '"etag-v1"'), true);

  // B. Oversized stream exceeding manifest.size_bytes -> aborts immediately!
  let pulledChunks = 0;
  const { fetchImpl: fetchOversize } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulledChunks += 1;
        controller.enqueue(new Uint8Array(40));
      },
    });
    return new Response(stream, { status: 200 });
  });

  const clientOversize = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    fetchImpl: fetchOversize,
  });

  await assert.rejects(
    () => clientOversize.ota.downloadBundle(manifest),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_SIZE_MISMATCH",
  );
  assert.ok(pulledChunks <= 3, `stream must abort immediately on size cap, pulled ${pulledChunks}`);

  // C. Corrupted partial (or mismatched Content-Range) -> auto-resets to 0 and downloads cleanly!
  let sawFreshRequest = false;
  const { fetchImpl: fetchReset } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (call.headers["range"]) {
      // Return wrong start offset -> triggers auto-reset to byte 0!
      return new Response(fullPayload.subarray(10), {
        status: 206,
        headers: {
          "Content-Range": `bytes 0-${fullPayload.byteLength - 1}/${fullPayload.byteLength}`,
        },
      });
    }
    sawFreshRequest = true;
    return new Response(fullPayload, { status: 200 });
  });

  const clientReset = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    fetchImpl: fetchReset,
  });

  const dlReset = await clientReset.ota.downloadBundle(manifest, {
    existingBytes: new Uint8Array([9, 9, 9, 9, 9]),
    baseBackoffMs: 1,
    sleepImpl: async () => {},
  });
  assert.equal(sawFreshRequest, true);
  assert.deepEqual(dlReset.data, fullPayload);
});

// ---------------------------------------------------------------------------
// Finding #13 (Sev-2): applyUpdate emits telemetry fire-and-forget (never blocks)
// ---------------------------------------------------------------------------
test("Finding #13: applyUpdate does not await slow telemetry endpoint", async () => {
  const zipBytes = buildSyntheticZip([{ name: "index.html", content: "fast" }]);
  const zipSha = sha256Hex(zipBytes);

  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return new Promise<Response>((resolve) => {
        const t = setTimeout(() => resolve(jsonResponse({ accepted: true }, 202)), 3_000);
        t.unref();
      });
    }
    return jsonResponse({}, 200);
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    otaWatchdogTimeoutMs: 500,
    fetchImpl,
  });

  const manifest: OtaManifestResponse = {
    release_id: "rel_nonblock",
    tenant_id: "tnt_demo",
    app_id: "com.ogs.demo",
    platform: "web",
    channel: "staging",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "1.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/fast.zip",
    sha256: zipSha,
    size_bytes: zipBytes.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  const t0 = Date.now();
  const res = await client.ota.applyUpdate(manifest, zipBytes, () => {});
  const elapsed = Date.now() - t0;
  assert.equal(res.status, "APPLIED");
  assert.ok(elapsed < 250, `applyUpdate must not block on slow telemetry, took ${elapsed}ms`);
  client.ota.dispose();
});

// ---------------------------------------------------------------------------
// Finding #17 (Sev-2): HTTPS enforced across ALL bundle_types (not just ASSET_PACK_ZIP)
// ---------------------------------------------------------------------------
test("Finding #17: cleartext HTTP bundle URL rejected across all bundle types including WEB_BUNDLE_ZIP & UNITY_ADDRESSABLES", async () => {
  const zipBytes = buildSyntheticZip([{ name: "index.html", content: "x" }]);
  const { fetchImpl } = createMockFetch(() => new Response(Buffer.from(zipBytes), { status: 200 }));
  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    fetchImpl,
  });

  for (const bundleType of [
    "WEB_BUNDLE_ZIP",
    "UNITY_ADDRESSABLES",
    "COCOS_MANIFEST",
    "RN_JS_BUNDLE",
    "ASSET_PACK_ZIP",
  ] as const) {
    const httpManifest: OtaManifestResponse = {
      release_id: `rel_http_${bundleType}`,
      tenant_id: "tnt_demo",
      app_id: "com.ogs.demo",
      platform: "web",
      channel: "staging",
      bundle_type: bundleType,
      build_profile: "STORE_SAFE",
      version: "1.0.1",
      min_native_version: "1.0.0",
      url: "http://localhost.evil.com/bundle.zip",
      sha256: sha256Hex(zipBytes),
      size_bytes: zipBytes.byteLength,
      rollout_percent: 100,
      mandatory: false,
      force_store_update: false,
      store_url: "",
      published_at: "2026-12-23T09:00:00.000Z",
    };
    await assert.rejects(
      () => client.ota.downloadBundle(httpManifest),
      OgsValidationError,
      bundleType,
    );
  }
});

// ---------------------------------------------------------------------------
// Finding #23 (Sev-3): Async crypto.subtle.digest, single-hash download->apply, nativeCryptoBridge in applyUpdate
// ---------------------------------------------------------------------------
test("Finding #23: sha256HexAsync matches pure-TS, download->apply hashes once, and direct applyUpdate respects nativeCryptoBridge", async () => {
  const zipBytes = buildSyntheticZip([{ name: "index.html", content: "hash-once-test" }]);
  const expectedSha = sha256Hex(zipBytes);
  assert.equal(await sha256HexAsync(zipBytes), expectedSha);

  let nativeHashCalls = 0;
  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    return new Response(Buffer.from(zipBytes), { status: 200 });
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    otaNativeCryptoBridge: {
      verifyEd25519Base64: () => true,
      sha256Hex: async (data) => {
        nativeHashCalls += 1;
        return sha256Hex(data);
      },
    },
    fetchImpl,
  });

  const manifest: OtaManifestResponse = {
    release_id: "rel_hash_once",
    tenant_id: "tnt_demo",
    app_id: "com.ogs.demo",
    platform: "web",
    channel: "staging",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "1.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/hash-once.zip",
    sha256: expectedSha,
    size_bytes: zipBytes.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  // downloadBundle -> applyUpdate hashes ONCE (not twice!)
  const downloaded = await client.ota.downloadBundle(manifest);
  assert.equal(nativeHashCalls, 1);
  await client.ota.applyUpdate(manifest, downloaded.data, () => {});
  assert.equal(nativeHashCalls, 1, "applyUpdate must reuse downloadBundle verification without hashing twice");

  // Direct applyUpdate with fresh buffer DOES call nativeCryptoBridge.sha256Hex
  const freshCopy = new Uint8Array(zipBytes);
  await client.ota.applyUpdate(manifest, freshCopy, () => {});
  assert.equal(nativeHashCalls, 2, "direct applyUpdate must delegate to nativeCryptoBridge.sha256Hex");
  client.ota.dispose();
});

// ---------------------------------------------------------------------------
// Finding #19 (Sev-2): Built ESM + UMD + .d.ts artifacts & STORE_SAFE zero forbidden tokens
// ---------------------------------------------------------------------------
test("Finding #19: dist/esm, dist/umd, and .d.ts build outputs execute cleanly with 0 forbidden tokens in STORE_SAFE", async () => {
  const requiredArtifacts = [
    "dist/esm/store-safe.js",
    "dist/esm/store-safe.d.ts",
    "dist/esm/web-portal-miniapp.js",
    "dist/esm/index.js",
    "dist/esm/core/index.js",
    "dist/esm/core/index.d.ts",
    "dist/esm/profiles/store-safe/index.js",
    "dist/esm/profiles/store-safe/index.d.ts",
    "dist/umd/ogsdk-store-safe.min.js",
    "dist/umd/ogsdk-web.min.js",
  ];

  // Ensure dist/ artifacts exist even if `node --test` is run directly on a clean checkout
  if (!existsSync(resolve(WEB_ROOT, "dist/umd/ogsdk-store-safe.min.js"))) {
    execFileSync(process.execPath, [resolve(WEB_ROOT, "scripts/build.mjs")], {
      cwd: WEB_ROOT,
      stdio: "pipe",
    });
  }

  for (const rel of requiredArtifacts) {
    assert.equal(existsSync(resolve(WEB_ROOT, rel)), true, `missing built artifact: ${rel}`);
  }

  // Verify Chrome 83 compatibility across all src/ and dist/ JS/TS files
  const walk = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of readdirSync(dir)) {
      const full = resolve(dir, entry);
      if (statSync(full).isDirectory()) out.push(...walk(full));
      else out.push(full);
    }
    return out;
  };
  const bannedChrome83 = ["Object.hasOwn", ".replaceAll(", "randomUUID(", "AbortSignal.timeout("];
  for (const f of [...walk(resolve(WEB_ROOT, "src")), ...walk(resolve(WEB_ROOT, "dist")).filter((p) => p.endsWith(".js"))]) {
    const code = readFileSync(f, "utf-8");
    for (const tok of bannedChrome83) {
      assert.equal(code.includes(tok), false, `Chrome 83 banned API '${tok}' found in ${f}`);
    }
    assert.equal(/\.\s*at\s*\(/.test(code), false, `Array.prototype.at() found in ${f}`);
  }

  // Zero forbidden tokens in dist/esm/store-safe.js & dist/umd/ogsdk-store-safe.min.js
  const profiles = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "sdks/profiles.json"), "utf-8"),
  ) as { store_safe_forbidden_patterns: string[] };
  const forbidden = profiles.store_safe_forbidden_patterns.map((p) => p.toLowerCase());

  for (const rel of [
    "dist/esm/store-safe.js",
    "dist/esm/profiles/store-safe/index.js",
    "dist/umd/ogsdk-store-safe.min.js",
  ]) {
    const content = readFileSync(resolve(WEB_ROOT, rel), "utf-8").toLowerCase();
    for (const pat of forbidden) {
      assert.equal(content.includes(pat), false, `forbidden token '${pat}' in ${rel}`);
    }
  }

  // Execute dist/umd/ogsdk-store-safe.min.js in fresh browser-like VM sandbox
  const sandbox: Record<string, unknown> = {
    console,
    URL,
    TextEncoder,
    TextDecoder,
    AbortController,
    Headers,
    Response,
    ReadableStream,
    setTimeout,
    clearTimeout,
    Date,
    BigInt,
    Uint8Array,
    Uint32Array,
    Int16Array,
    DataView,
    Map,
    Set,
    WeakMap,
    Promise,
    Error,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    RegExp,
    JSON,
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;

  const umdCode = readFileSync(resolve(WEB_ROOT, "dist/umd/ogsdk-store-safe.min.js"), "utf-8");
  vm.runInNewContext(umdCode, sandbox, { filename: "ogsdk-store-safe.min.js" });

  const ogsdk = sandbox.OGSDK as Record<string, unknown>;
  assert.ok(ogsdk && typeof ogsdk.init === "function", "UMD must expose window.OGSDK.init");
  assert.equal("createCheckoutOrder" in ogsdk, false);
  assert.equal("directApk" in ogsdk, false);
  assert.equal("checkUserInfo" in ogsdk, false);

  const { fetchImpl } = createMockFetch(() => new Response(null, { status: 204 }));
  (ogsdk.init as (cfg: Record<string, unknown>) => unknown)({
    base_url: "https://api.ogs.example.com",
    app_id: "demo_app",
    app_key: "ogs_umd_key_001",
    tenant_id: "tnt_demo",
    version: "1.0.0",
    fetchImpl,
  });
  const otaObj = ogsdk.ota as { checkForUpdate: (req: Record<string, unknown>) => Promise<{ status: string }> };
  const checkRes = await otaObj.checkForUpdate({
    platform: "web",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    native_version: "1.0.0",
    bundle_version: "1.0.0",
  });
  assert.equal(checkRes.status, "UP_TO_DATE");
});

// ---------------------------------------------------------------------------
// Round 2 Finding #2 (Sev-2): Block v1 downgrade after verified v2 & forbid storing unsigned pointer_version
// ---------------------------------------------------------------------------
test("Round 2 Finding #2: blocks v1 downgrade (stripped & forged max pointer_version) after verified v2, never stores unsigned pointer_version, accepts next valid v2", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const rawPubKeyB64 = spkiDer.subarray(spkiDer.length - 32).toString("base64");

  const signV2 = (m: {
    version: string;
    sha256: string;
    size_bytes: number;
    pointer_version: number;
  }): string => {
    const canon = buildOtaCanonicalStringV2({
      tenant_id: "tnt_r2",
      app_id: "app_r2",
      platform: "web",
      channel: "prod",
      bundle_type: "WEB_BUNDLE_ZIP",
      version: m.version,
      min_native_version: "1.0.0",
      sha256: m.sha256,
      size_bytes: m.size_bytes,
      force_store_update: false,
      store_url: "",
      files: [],
      pointer_version: m.pointer_version,
    });
    return cryptoSign(null, Buffer.from(canon, "utf-8"), privateKey).toString("base64");
  };

  const signV1 = (m: { version: string; sha256: string; size_bytes: number }): string => {
    const canon = `v1|tnt_r2|app_r2|web|prod|WEB_BUNDLE_ZIP|${m.version}|1.0.0|${m.sha256}|${m.size_bytes}`;
    return cryptoSign(null, Buffer.from(canon, "utf-8"), privateKey).toString("base64");
  };

  const sha5 = "11".repeat(32);
  const shaOld = "22".repeat(32);
  const sha6 = "33".repeat(32);

  let mode:
    | "unsigned_staging_high_ptr"
    | "v2_ptr5"
    | "v1_stripped_ptr"
    | "v1_forged_max_ptr"
    | "v2_forged_bad_sig_max_ptr"
    | "v2_ptr6" = "unsigned_staging_high_ptr";

  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (mode === "unsigned_staging_high_ptr") {
      return jsonResponse({
        release_id: "rel_stg_unsigned",
        tenant_id: "tnt_r2",
        app_id: "app_r2",
        platform: "web",
        channel: "staging",
        bundle_type: "WEB_BUNDLE_ZIP",
        build_profile: "STORE_SAFE",
        version: "1.0.1",
        min_native_version: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/stg.zip",
        sha256: sha5,
        size_bytes: 1024,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        pointer_version: 999999,
        published_at: "2026-12-24T00:00:00.000Z",
      });
    }
    if (mode === "v2_ptr5") {
      return jsonResponse({
        release_id: "rel_v2_5",
        tenant_id: "tnt_r2",
        app_id: "app_r2",
        platform: "web",
        channel: "prod",
        bundle_type: "WEB_BUNDLE_ZIP",
        build_profile: "STORE_SAFE",
        version: "1.5.0",
        min_native_version: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/v5.zip",
        sha256: sha5,
        size_bytes: 2048,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        signature_version: 2,
        pointer_version: 5,
        ed25519_sig_v2_b64: signV2({ version: "1.5.0", sha256: sha5, size_bytes: 2048, pointer_version: 5 }),
        ed25519_key_id: "k_r2",
        published_at: "2026-12-24T00:00:00.000Z",
      });
    }
    if (mode === "v1_stripped_ptr") {
      return jsonResponse({
        release_id: "rel_v1_old",
        tenant_id: "tnt_r2",
        app_id: "app_r2",
        platform: "web",
        channel: "prod",
        bundle_type: "WEB_BUNDLE_ZIP",
        build_profile: "STORE_SAFE",
        version: "1.1.0",
        min_native_version: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/v1.zip",
        sha256: shaOld,
        size_bytes: 1024,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        signature_version: 1,
        ed25519_sig_b64: signV1({ version: "1.1.0", sha256: shaOld, size_bytes: 1024 }),
        ed25519_key_id: "k_r2",
        published_at: "2026-12-24T00:00:00.000Z",
      });
    }
    if (mode === "v1_forged_max_ptr") {
      return jsonResponse({
        release_id: "rel_v1_forged_max",
        tenant_id: "tnt_r2",
        app_id: "app_r2",
        platform: "web",
        channel: "prod",
        bundle_type: "WEB_BUNDLE_ZIP",
        build_profile: "STORE_SAFE",
        version: "1.1.0",
        min_native_version: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/v1.zip",
        sha256: shaOld,
        size_bytes: 1024,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        signature_version: 1,
        pointer_version: Number.MAX_SAFE_INTEGER,
        ed25519_sig_b64: signV1({ version: "1.1.0", sha256: shaOld, size_bytes: 1024 }),
        ed25519_key_id: "k_r2",
        published_at: "2026-12-24T00:00:00.000Z",
      });
    }
    if (mode === "v2_forged_bad_sig_max_ptr") {
      return jsonResponse({
        release_id: "rel_v2_bad_sig",
        tenant_id: "tnt_r2",
        app_id: "app_r2",
        platform: "web",
        channel: "prod",
        bundle_type: "WEB_BUNDLE_ZIP",
        build_profile: "STORE_SAFE",
        version: "1.9.0",
        min_native_version: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/v9.zip",
        sha256: sha6,
        size_bytes: 2048,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        signature_version: 2,
        pointer_version: Number.MAX_SAFE_INTEGER,
        ed25519_sig_v2_b64: Buffer.alloc(64, 7).toString("base64"),
        ed25519_key_id: "k_r2",
        published_at: "2026-12-24T00:00:00.000Z",
      });
    }
    return jsonResponse({
      release_id: "rel_v2_6",
      tenant_id: "tnt_r2",
      app_id: "app_r2",
      platform: "web",
      channel: "prod",
      bundle_type: "WEB_BUNDLE_ZIP",
      build_profile: "STORE_SAFE",
      version: "1.6.0",
      min_native_version: "1.0.0",
      url: "https://cdn.ogs.example.com/ota/v6.zip",
      sha256: sha6,
      size_bytes: 2048,
      rollout_percent: 100,
      mandatory: false,
      force_store_update: false,
      store_url: "",
      signature_version: 2,
      pointer_version: 6,
      ed25519_sig_v2_b64: signV2({ version: "1.6.0", sha256: sha6, size_bytes: 2048, pointer_version: 6 }),
      ed25519_key_id: "k_r2",
      published_at: "2026-12-24T00:00:00.000Z",
    });
  });

  const storage = new MemoryOtaStateStore();
  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_r2",
    appId: "app_r2",
    appKey: "ogs_r2_app_key_01",
    version: "1.0.0",
    otaPublicKeys: { k_r2: rawPubKeyB64 },
    otaStateStorage: storage,
    fetchImpl,
  });

  // 1. Unsigned staging manifest with pointer_version=999999 MUST NOT persist pointer_version!
  mode = "unsigned_staging_high_ptr";
  const stgRes = await client.ota.checkForUpdate({
    platform: "web",
    channel: "staging",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "1.0.0",
    bundleVersion: "1.0.0",
  });
  assert.equal(stgRes.status, "UPDATE_AVAILABLE");
  assert.equal(storage.getItem("ogs_ota_pointer_ver:tnt_r2|app_r2|staging|WEB_BUNDLE_ZIP"), null);

  // 2. Receive genuine v2 prod manifest ptr=5 -> accepted & persisted
  mode = "v2_ptr5";
  const v2Res5 = await client.ota.checkForUpdate({
    platform: "web",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "1.0.0",
    bundleVersion: "1.0.0",
  });
  assert.equal(v2Res5.status, "UPDATE_AVAILABLE");
  assert.equal(storage.getItem("ogs_ota_pointer_ver:tnt_r2|app_r2|prod|WEB_BUNDLE_ZIP"), "5");

  // 3. Reject legacy v1-only manifest with stripped pointer_version
  mode = "v1_stripped_ptr";
  await assert.rejects(
    () =>
      client.ota.checkForUpdate({
        platform: "web",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "1.0.0",
        bundleVersion: "1.5.0",
      }),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_V1_DOWNGRADE_FORBIDDEN",
  );

  // 4. Reject legacy v1-only manifest with forged pointer_version = MAX_SAFE_INTEGER (must NOT poison storage!)
  mode = "v1_forged_max_ptr";
  await assert.rejects(
    () =>
      client.ota.checkForUpdate({
        platform: "web",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "1.0.0",
        bundleVersion: "1.5.0",
      }),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_V1_DOWNGRADE_FORBIDDEN",
  );
  assert.equal(storage.getItem("ogs_ota_pointer_ver:tnt_r2|app_r2|prod|WEB_BUNDLE_ZIP"), "5");

  // 5. Reject forged v2 manifest with bad signature & MAX_SAFE_INTEGER pointer_version (must NOT poison storage!)
  mode = "v2_forged_bad_sig_max_ptr";
  await assert.rejects(
    () =>
      client.ota.checkForUpdate({
        platform: "web",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "1.0.0",
        bundleVersion: "1.5.0",
      }),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_ED25519_INVALID",
  );
  assert.equal(storage.getItem("ogs_ota_pointer_ver:tnt_r2|app_r2|prod|WEB_BUNDLE_ZIP"), "5");

  // 6. Subsequent genuine v2 manifest ptr=6 MUST succeed!
  mode = "v2_ptr6";
  const v2Res6 = await client.ota.checkForUpdate({
    platform: "web",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "1.0.0",
    bundleVersion: "1.5.0",
  });
  assert.equal(v2Res6.status, "UPDATE_AVAILABLE");
  assert.equal(storage.getItem("ogs_ota_pointer_ver:tnt_r2|app_r2|prod|WEB_BUNDLE_ZIP"), "6");
});

// ---------------------------------------------------------------------------
// Round 2 Findings #3 & #13: Reject unsigned prod force_store_update (with or without public keys, incl. WEB_PORTAL_MINIAPP)
// ---------------------------------------------------------------------------
test("Round 2 Findings #3 & #13: prod force_store_update MUST fail-closed without public key or valid Ed25519 v2 signature (incl. WEB_PORTAL_MINIAPP)", async () => {
  const vectors = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "contracts/test-vectors/ota-ed25519-canonical.json"), "utf-8"),
  ) as {
    test_signing_key_v2: { key_id: string; public_key_b64: string };
    signature_v2_vectors: Array<{
      name: string;
      tenant_id: string;
      app_id: string;
      platform: string;
      channel: string;
      bundle_type: string;
      force_store_update: boolean;
      version: string;
      min_native_version: string;
      store_url: string;
      pointer_version: number;
      expected_ed25519_sig_b64: string;
    }>;
  };
  const forceVec = vectors.signature_v2_vectors.find(
    (v) => v.force_store_update === true && v.bundle_type === "WEB_BUNDLE_ZIP",
  )!;
  assert.ok(forceVec, "expected signed v2 force_store_update WEB_BUNDLE_ZIP vector");
  const ptrKey = `ogs_ota_pointer_ver:${forceVec.tenant_id}|${forceVec.app_id}|prod|WEB_BUNDLE_ZIP`;

  let payload: Record<string, unknown> = {};
  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    return jsonResponse(payload, 200, { "Cache-Control": "no-store" });
  });

  // 1. STORE_SAFE client with NO public keys configured -> unsigned prod force_store_update MUST reject!
  const noKeyStore = new MemoryOtaStateStore();
  const noKeyClient = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: forceVec.tenant_id,
    appId: forceVec.app_id,
    appKey: "ogs_key_no_pub_01",
    version: "0.1.0",
    otaStateStorage: noKeyStore,
    fetchImpl,
  });
  payload = {
    release_id: "rel_unsigned_force",
    tenant_id: forceVec.tenant_id,
    app_id: forceVec.app_id,
    platform: "android",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "0.2.0",
    min_native_version: "0.2.0",
    rollout_percent: 100,
    mandatory: true,
    force_store_update: true,
    store_url: forceVec.store_url,
    pointer_version: 99,
    published_at: "2026-12-24T00:00:00.000Z",
  };
  await assert.rejects(
    () =>
      noKeyClient.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "0.1.0",
        bundleVersion: "0.1.0",
      }),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_PUBLIC_KEY_MISSING",
  );
  assert.equal(noKeyStore.getItem(ptrKey), null);

  // 2. WEB_PORTAL_MINIAPP client with configured key -> unsigned evil.example.net/x.apk MUST reject!
  const nonStoreStore = new MemoryOtaStateStore();
  const nonStoreClient = createWebPortalMiniAppClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: forceVec.tenant_id,
    appId: forceVec.app_id,
    appKey: "ogs_key_nonstore_01",
    version: "0.1.0",
    otaPublicKeys: { [vectors.test_signing_key_v2.key_id]: vectors.test_signing_key_v2.public_key_b64 },
    otaStateStorage: nonStoreStore,
    fetchImpl,
  });
  payload = {
    release_id: "rel_evil_nonstore_unsigned",
    tenant_id: forceVec.tenant_id,
    app_id: forceVec.app_id,
    platform: "android",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "WEB_PORTAL_MINIAPP",
    version: "0.2.0",
    min_native_version: "0.2.0",
    rollout_percent: 100,
    mandatory: true,
    force_store_update: true,
    store_url: "https://evil.example.net/x.apk",
    pointer_version: 99,
    published_at: "2026-12-24T00:00:00.000Z",
  };
  await assert.rejects(
    () =>
      nonStoreClient.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "0.1.0",
        bundleVersion: "0.1.0",
      }),
    (err: unknown) =>
      err instanceof OgsOtaVerificationError && err.code === "OTA_ED25519_INVALID",
  );
  assert.equal(nonStoreStore.getItem(ptrKey), null);

  // 3. Genuine golden v2 signed force_store_update MUST pass & record pointer_version=2
  const validStore = new MemoryOtaStateStore();
  const validClient = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: forceVec.tenant_id,
    appId: forceVec.app_id,
    appKey: "ogs_key_valid_01",
    version: "0.1.0",
    otaPublicKeys: { [vectors.test_signing_key_v2.key_id]: vectors.test_signing_key_v2.public_key_b64 },
    otaStateStorage: validStore,
    fetchImpl,
  });
  payload = {
    release_id: "rel_valid_force_v2",
    tenant_id: forceVec.tenant_id,
    app_id: forceVec.app_id,
    platform: forceVec.platform,
    channel: forceVec.channel,
    bundle_type: forceVec.bundle_type,
    build_profile: "STORE_SAFE",
    version: forceVec.version,
    min_native_version: forceVec.min_native_version,
    rollout_percent: 100,
    mandatory: true,
    force_store_update: true,
    store_url: forceVec.store_url,
    signature_version: 2,
    pointer_version: forceVec.pointer_version,
    ed25519_sig_v2_b64: forceVec.expected_ed25519_sig_b64,
    ed25519_key_id: vectors.test_signing_key_v2.key_id,
    published_at: "2026-12-24T00:00:00.000Z",
  };
  const okForce = await validClient.ota.checkForUpdate({
    platform: "android",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "0.1.0",
    bundleVersion: "0.1.0",
  });
  assert.equal(okForce.status, "FORCE_STORE_UPDATE");
  if (okForce.status === "FORCE_STORE_UPDATE") {
    assert.equal(okForce.signatureVerified, true);
  }
  assert.equal(validStore.getItem(ptrKey), String(forceVec.pointer_version));
});
