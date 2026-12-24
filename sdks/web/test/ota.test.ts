import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  InMemoryOtaStateStorage,
  OgsOtaVerificationError,
  OgsPolicyError,
  StoreSafeClient,
  base64Encode,
  buildOtaCanonicalString,
  compareSemver,
  computeOtaCanaryBucket,
  createStoreSafeClient,
  isOtaCanaryEligible,
  normalizeLegacyMobileOtaManifest,
  sha256Hex,
  validateAssetPackEntries,
  validateAssetPackUrl,
  verifyEd25519,
  verifyEd25519Base64,
  type FetchLike,
  type OtaManifestResponse,
  type OtaRollbackEvent,
  type OtaTelemetryRequest,
} from "../src/profiles/store-safe/index.ts";
import * as storeSafeExports from "../src/profiles/store-safe/index.ts";
import {
  DIRECT_APK_BUNDLE_TYPE,
  DIRECT_APK_MIME_TYPE,
  DirectApkUpdater,
  createWebPortalMiniAppClient,
} from "../src/profiles/web-portal-miniapp/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");

interface OtaGoldenVectors {
  readonly test_signing_key: {
    readonly key_id: string;
    readonly public_key_b64: string;
    readonly public_key_hex: string;
  };
  readonly signature_vectors: ReadonlyArray<{
    readonly name: string;
    readonly tenant_id: string;
    readonly app_id: string;
    readonly platform: string;
    readonly channel: string;
    readonly bundle_type: string;
    readonly version: string;
    readonly min_native_version: string;
    readonly sha256: string;
    readonly size_bytes: number;
    readonly expected_canonical_string: string;
    readonly expected_ed25519_sig_b64: string;
  }>;
  readonly tamper_vectors: ReadonlyArray<{
    readonly name: string;
    readonly tampered_canonical_string: string;
    readonly ed25519_sig_b64: string;
    readonly expected_valid: boolean;
  }>;
  readonly canary_hash_vectors: ReadonlyArray<{
    readonly name: string;
    readonly tenant_id: string;
    readonly app_id: string;
    readonly channel: string;
    readonly bundle_type: string;
    readonly version: string;
    readonly subject: string;
    readonly rollout_percent: number;
    readonly expected_hash_input: string;
    readonly expected_sha256_hex: string;
    readonly expected_bucket: number;
    readonly expected_eligible: boolean;
  }>;
  readonly [extra: string]: unknown;
}

interface OtaCompatFixture {
  readonly route: string;
  readonly query: {
    readonly platform: "ios" | "android";
    readonly nativeVersion: string;
    readonly bundleVersion: string;
    readonly channel: "staging" | "prod";
  };
  readonly expected_200_body: {
    readonly version: string;
    readonly channel: "staging" | "prod";
    readonly url: string;
    readonly sha256: string;
    readonly sizeBytes: number;
    readonly minNativeVersion: string;
    readonly mandatory: boolean;
    readonly forceStoreUpdate: boolean;
    readonly storeUrl: string;
    readonly releaseNotesVi: string;
    readonly signature: string;
    readonly publishedAt: string;
  };
  readonly expected_force_store_update: {
    readonly nativeVersion: string;
    readonly forceStoreUpdate: boolean;
    readonly storeUrl: string;
  };
}

function getCompatFixture(vectors: Record<string, unknown>): OtaCompatFixture {
  const key = Object.keys(vectors).find((k) => k.endsWith("_ogs_compat_fixture"));
  assert.ok(key, "expected *_ogs_compat_fixture in ota-ed25519-canonical.json");
  return vectors[key] as OtaCompatFixture;
}

function loadOtaVectors(): OtaGoldenVectors {
  return JSON.parse(
    readFileSync(
      resolve(REPO_ROOT, "contracts/test-vectors/ota-ed25519-canonical.json"),
      "utf-8",
    ),
  ) as OtaGoldenVectors;
}

interface RecordedCall {
  readonly url: string;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body?: unknown;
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
    const call: RecordedCall = { url, method, headers, body };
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

function buildStoredZip(
  entries: ReadonlyArray<{
    readonly name: string;
    readonly content?: Uint8Array | string;
    readonly externalAttr?: number;
  }>,
): Uint8Array {
  const enc = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = enc.encode(entry.name);
    const dataBytes =
      entry.content === undefined
        ? new Uint8Array(0)
        : typeof entry.content === "string"
          ? enc.encode(entry.content)
          : entry.content;

    const local = new Uint8Array(30 + nameBytes.byteLength + dataBytes.byteLength);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(26, nameBytes.byteLength, true);
    lv.setUint32(18, dataBytes.byteLength, true);
    lv.setUint32(22, dataBytes.byteLength, true);
    local.set(nameBytes, 30);
    local.set(dataBytes, 30 + nameBytes.byteLength);
    localParts.push(local);

    const cd = new Uint8Array(46 + nameBytes.byteLength);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 0x0314, true);
    cv.setUint16(6, 20, true);
    cv.setUint32(20, dataBytes.byteLength, true);
    cv.setUint32(24, dataBytes.byteLength, true);
    cv.setUint16(28, nameBytes.byteLength, true);
    cv.setUint32(38, entry.externalAttr ?? 0o100644 << 16, true);
    cv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);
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

  const total = offset + cdSize + eocd.byteLength;
  const out = new Uint8Array(total);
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

test("Pure-TS RFC 8032 Ed25519 verifier (Chrome 83 safe): verifies 100% golden signatures & rejects tampers", () => {
  const vectors = loadOtaVectors();
  const pubKeyB64 = vectors.test_signing_key.public_key_b64;

  for (const vec of vectors.signature_vectors) {
    const canonical = buildOtaCanonicalString(vec);
    assert.equal(canonical, vec.expected_canonical_string, `canonical mismatch: ${vec.name}`);
    assert.equal(
      verifyEd25519Base64(pubKeyB64, canonical, vec.expected_ed25519_sig_b64),
      true,
      `expected valid Ed25519 signature for ${vec.name}`,
    );
  }

  for (const tamper of vectors.tamper_vectors) {
    assert.equal(
      verifyEd25519Base64(pubKeyB64, tamper.tampered_canonical_string, tamper.ed25519_sig_b64),
      tamper.expected_valid,
      `expected tamper rejection for ${tamper.name}`,
    );
  }

  // Malformed key / signature must return false (never throw)
  assert.equal(verifyEd25519Base64("not-valid-b64!!!", "msg", "bad"), false);
  assert.equal(
    verifyEd25519Base64(pubKeyB64, vectors.signature_vectors[0].expected_canonical_string, "AAAA"),
    false,
  );

  // Small-order public keys (all-zero key, identity point (0,1), order-2 point (0,P-1))
  // and forged R=(0,1), S=0 MUST be rejected fail-closed!
  const msg = new TextEncoder().encode(vectors.signature_vectors[0].expected_canonical_string);
  const forgedIdentityRSig = new Uint8Array(64);
  forgedIdentityRSig[0] = 1; // R = (0, 1) identity, S = 0

  const allZeroPub = new Uint8Array(32); // order 8
  const identityPub = new Uint8Array(32);
  identityPub[0] = 1; // order 1: (0, 1)
  const order2Pub = new Uint8Array(32).fill(0xff);
  order2Pub[0] = 0xec; // y = P - 1 = 2^255 - 20 (order 2)
  order2Pub[31] = 0x7f;

  assert.equal(verifyEd25519(allZeroPub, msg, forgedIdentityRSig), false, "all-zero key + R=(0,1), S=0 must fail");
  assert.equal(verifyEd25519(allZeroPub, msg, new Uint8Array(64)), false, "all-zero key + all-zero sig must fail");
  assert.equal(verifyEd25519(identityPub, msg, forgedIdentityRSig), false, "identity pubkey + R=(0,1), S=0 must fail");
  assert.equal(verifyEd25519(order2Pub, msg, forgedIdentityRSig), false, "order-2 pubkey + R=(0,1), S=0 must fail");
  assert.equal(
    verifyEd25519Base64(base64Encode(identityPub), vectors.signature_vectors[0].expected_canonical_string, base64Encode(forgedIdentityRSig)),
    false,
    "base64 identity pubkey must fail",
  );
  assert.equal(
    verifyEd25519Base64(pubKeyB64, vectors.signature_vectors[0].expected_canonical_string, base64Encode(forgedIdentityRSig)),
    false,
    "valid pubkey with R=(0,1), S=0 must fail",
  );
});

test("Pure-TS SHA-256 & canary hash vectors: 100% parity with ota-ed25519-canonical.json", () => {
  const vectors = loadOtaVectors();

  for (const vec of vectors.canary_hash_vectors) {
    assert.equal(sha256Hex(vec.expected_hash_input), vec.expected_sha256_hex, vec.name);
    const bucket = computeOtaCanaryBucket(vec);
    assert.equal(bucket, vec.expected_bucket, `bucket mismatch: ${vec.name}`);
    const eligible = isOtaCanaryEligible(vec, vec.rollout_percent);
    assert.equal(eligible, vec.expected_eligible, `eligibility mismatch: ${vec.name}`);
  }

  assert.equal(compareSemver("0.0.9", "0.1.0"), -1);
  assert.equal(compareSemver("0.1.0", "0.1.0"), 0);
  assert.equal(compareSemver("0.1.1", "0.1.0"), 1);
  assert.equal(compareSemver("1.0.0-beta.1", "1.0.0"), -1);
});

test("OGSDK.ota: 204 No Content, Cache-Control: no-store, and signed v2 prod force_store_update", async () => {
  const vectorsRaw = JSON.parse(
    readFileSync(
      resolve(REPO_ROOT, "contracts/test-vectors/ota-ed25519-canonical.json"),
      "utf-8",
    ),
  ) as {
    test_signing_key_v2: { key_id: string; public_key_b64: string };
    signature_v2_vectors: Array<{
      name: string;
      tenant_id: string;
      app_id: string;
      bundle_type: string;
      force_store_update: boolean;
      version: string;
      min_native_version: string;
      store_url: string;
      pointer_version: number;
      expected_ed25519_sig_b64: string;
    }>;
  };
  const forceV2 = vectorsRaw.signature_v2_vectors.find(
    (v) => v.force_store_update === true && v.bundle_type === "WEB_BUNDLE_ZIP",
  )!;
  assert.ok(forceV2, "expected signed v2 force_store_update WEB_BUNDLE_ZIP vector");
  const telemetryEvents: OtaTelemetryRequest[] = [];
  const { fetchImpl, calls } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      telemetryEvents.push(call.body as OtaTelemetryRequest);
      return jsonResponse({ accepted: true }, 202);
    }
    if (call.url.includes("bundle_version=0.1.1")) {
      return new Response(null, {
        status: 204,
        headers: { "Cache-Control": "no-store" },
      });
    }
    if (call.url.includes("native_version=0.0.9")) {
      // Real Go/Rust signed v2 force_store_update wire payload: omits url, sha256, size_bytes
      return jsonResponse(
        {
          release_id: "rel_demo_020",
          tenant_id: forceV2.tenant_id,
          app_id: forceV2.app_id,
          platform: "android",
          channel: "prod",
          bundle_type: "WEB_BUNDLE_ZIP",
          build_profile: "STORE_SAFE",
          version: forceV2.version,
          min_native_version: forceV2.min_native_version,
          rollout_percent: 0,
          mandatory: true,
          force_store_update: true,
          store_url: forceV2.store_url,
          signature_version: 2,
          pointer_version: forceV2.pointer_version,
          ed25519_sig_v2_b64: forceV2.expected_ed25519_sig_b64,
          ed25519_key_id: vectorsRaw.test_signing_key_v2.key_id,
          published_at: "2026-12-23T09:00:00.000Z",
        },
        200,
        { "Cache-Control": "no-store" },
      );
    }
    if (call.url.includes("/api/v1/mobile/ota/manifest") && call.url.includes("nativeVersion=0.0.9")) {
      // Real Go/Rust legacy mobile compat signed v2 forceStoreUpdate wire payload: omits url, sha256, sizeBytes
      return jsonResponse(
        {
          version: forceV2.version,
          channel: "prod",
          minNativeVersion: forceV2.min_native_version,
          mandatory: true,
          forceStoreUpdate: true,
          storeUrl: forceV2.store_url,
          releaseNotesVi: "Vui long cap nhat ban moi tren Store",
          signedPlatform: "android",
          signatureVersion: 2,
          pointerVersion: forceV2.pointer_version,
          ed25519SigV2B64: forceV2.expected_ed25519_sig_b64,
          ed25519KeyId: vectorsRaw.test_signing_key_v2.key_id,
          publishedAt: "2026-12-23T09:00:00.000Z",
        },
        200,
        { "Cache-Control": "no-store" },
      );
    }
    return jsonResponse({ code: "NOT_FOUND", message: "not found" }, 404);
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: forceV2.tenant_id,
    appId: forceV2.app_id,
    appKey: "ogs_app_key_demo_01",
    version: "0.1.0",
    otaPublicKeys: {
      [vectorsRaw.test_signing_key_v2.key_id]: vectorsRaw.test_signing_key_v2.public_key_b64,
    },
    otaStateStorage: new InMemoryOtaStateStorage(),
    fetchImpl,
  });

  const upToDate = await client.ota.checkForUpdate({
    platform: "android",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "0.1.0",
    bundleVersion: "0.1.1",
  });
  assert.equal(upToDate.status, "UP_TO_DATE");
  assert.equal(calls[0].headers["cache-control"], "no-store");
  assert.equal(calls[0].headers["x-ogs-app-key"], "ogs_app_key_demo_01");
  assert.equal(telemetryEvents.some((e) => e.event === "CHECKED"), true);

  const forceStore = await client.ota.checkForUpdate({
    platform: "android",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "0.0.9",
    bundleVersion: "0.0.9",
  });
  assert.equal(forceStore.status, "FORCE_STORE_UPDATE");
  if (forceStore.status === "FORCE_STORE_UPDATE") {
    assert.equal(forceStore.storeUrl, forceV2.store_url);
    assert.equal(forceStore.manifest.url, undefined);
    assert.equal(forceStore.manifest.sha256, undefined);
    assert.equal(forceStore.manifest.size_bytes, undefined);
  }
  assert.equal(telemetryEvents.some((e) => e.event === "STORE_REDIRECT"), true);

  // Legacy mobile compat forceStoreUpdate payload (no url/sha256/sizeBytes/signature) must also decode cleanly.
  const compatForce = await client.ota.checkForUpdate({
    platform: "android",
    channel: "prod",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "0.0.9",
    bundleVersion: "0.0.9",
    compatMode: "legacy_mobile",
  });
  assert.equal(compatForce.status, "FORCE_STORE_UPDATE");
  if (compatForce.status === "FORCE_STORE_UPDATE") {
    assert.equal(compatForce.storeUrl, forceV2.store_url);
  }
});

test("OGSDK.ota: blocks prod->staging signature downgrade & cross-tenant/cross-app replay", async () => {
  const vectors = loadOtaVectors();
  const unityVec = vectors.signature_vectors.find((v) => v.bundle_type === "UNITY_ADDRESSABLES");
  assert.ok(unityVec, "expected UNITY_ADDRESSABLES golden vector");

  let mode: "downgrade_staging" | "cross_app_replay" | "platform_mismatch" | "platform_all" = "downgrade_staging";

  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (mode === "downgrade_staging") {
      // Attacker/MITM returns unsigned channel="staging" when client requested channel="prod"
      return jsonResponse({
        release_id: "rel_downgrade",
        tenant_id: "tnt_demo",
        app_id: "com.ogs.demo",
        platform: "android",
        channel: "staging",
        bundle_type: "WEB_BUNDLE_ZIP",
        build_profile: "STORE_SAFE",
        version: "0.1.9",
        min_native_version: "0.1.0",
        url: "https://cdn.ogs.example.com/ota/unsigned.zip",
        sha256: unityVec.sha256,
        size_bytes: 1024,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        published_at: "2026-12-23T09:00:00.000Z",
      });
    }
    if (mode === "cross_app_replay") {
      // Attacker replays validly signed tnt_arcade/UNITY_ADDRESSABLES manifest to com.ogs.demo!
      return jsonResponse({
        release_id: "rel_replayed_arcade",
        tenant_id: unityVec.tenant_id,
        app_id: unityVec.app_id,
        platform: unityVec.platform,
        channel: unityVec.channel,
        bundle_type: unityVec.bundle_type,
        build_profile: "STORE_SAFE",
        version: unityVec.version,
        min_native_version: unityVec.min_native_version,
        url: "https://cdn.ogs.example.com/ota/arcade/catalog_2.4.0.json",
        sha256: unityVec.sha256,
        size_bytes: unityVec.size_bytes,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        ed25519_sig_b64: unityVec.expected_ed25519_sig_b64,
        ed25519_key_id: vectors.test_signing_key.key_id,
        published_at: "2026-12-23T09:00:00.000Z",
      });
    }
    if (mode === "platform_mismatch") {
      return jsonResponse({
        release_id: "rel_wrong_plat",
        tenant_id: "tnt_demo",
        app_id: "com.ogs.demo",
        platform: "ios",
        channel: "staging",
        bundle_type: "WEB_BUNDLE_ZIP",
        build_profile: "STORE_SAFE",
        version: "0.1.2",
        min_native_version: "0.1.0",
        url: "https://cdn.ogs.example.com/ota/demo-ios.zip",
        sha256: unityVec.sha256,
        size_bytes: 2048,
        rollout_percent: 100,
        mandatory: false,
        force_store_update: false,
        store_url: "",
        published_at: "2026-12-23T09:00:00.000Z",
      });
    }
    // platform: "all" is valid for any requested platform
    return jsonResponse({
      release_id: "rel_all_plat",
      tenant_id: "tnt_demo",
      app_id: "com.ogs.demo",
      platform: "all",
      channel: "staging",
      bundle_type: "WEB_BUNDLE_ZIP",
      build_profile: "STORE_SAFE",
      version: "0.1.2",
      min_native_version: "0.1.0",
      url: "https://cdn.ogs.example.com/ota/demo-all.zip",
      sha256: unityVec.sha256,
      size_bytes: 2048,
      rollout_percent: 100,
      mandatory: false,
      force_store_update: false,
      store_url: "",
      published_at: "2026-12-23T09:00:00.000Z",
    });
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    appKey: "ogs_app_key_demo_02",
    version: "0.1.0",
    otaPublicKeys: {
      [vectors.test_signing_key.key_id]: vectors.test_signing_key.public_key_b64,
    },
    fetchImpl,
  });

  // (a) Prod -> staging downgrade without signature MUST fail
  mode = "downgrade_staging";
  await assert.rejects(
    () =>
      client.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "0.1.0",
        bundleVersion: "0.1.0",
      }),
    OgsOtaVerificationError,
  );

  // (b) Validly signed manifest for another tenant/app/bundleType replayed to com.ogs.demo MUST fail
  mode = "cross_app_replay";
  await assert.rejects(
    () =>
      client.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "2.3.0",
        bundleVersion: "0.1.0",
      }),
    OgsOtaVerificationError,
  );

  // (c) Platform mismatch MUST fail, while platform="all" is accepted
  mode = "platform_mismatch";
  await assert.rejects(
    () =>
      client.ota.checkForUpdate({
        platform: "android",
        channel: "staging",
        bundleType: "WEB_BUNDLE_ZIP",
        nativeVersion: "0.1.0",
        bundleVersion: "0.1.0",
      }),
    OgsOtaVerificationError,
  );

  mode = "platform_all";
  const allRes = await client.ota.checkForUpdate({
    platform: "android",
    channel: "staging",
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: "0.1.0",
    bundleVersion: "0.1.0",
  });
  assert.equal(allRes.status, "UPDATE_AVAILABLE");
});

test("OGSDK.ota: Legacy mobile camelCase adapter (/api/v1/mobile/ota/manifest) + Ed25519 verification", async () => {
  const vectors = loadOtaVectors();
  const fixture = getCompatFixture(vectors);
  const webProdVec = vectors.signature_vectors.find(
    (v) => v.bundle_type === "WEB_BUNDLE_ZIP" && v.channel === "prod",
  );
  assert.ok(webProdVec, "expected WEB_BUNDLE_ZIP prod signature vector");

  const { fetchImpl, calls } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (call.url.includes("/api/v1/mobile/ota/manifest")) {
      return jsonResponse(fixture.expected_200_body, 200, {
        "Cache-Control": "no-store",
      });
    }
    return jsonResponse({ code: "NOT_FOUND", message: "missing" }, 404);
  });

  const normalized = normalizeLegacyMobileOtaManifest(fixture.expected_200_body, {
    tenantId: webProdVec.tenant_id,
    appId: webProdVec.app_id,
    platform: "android",
    buildProfile: "STORE_SAFE",
    keyId: vectors.test_signing_key.key_id,
  });
  assert.equal(normalized.size_bytes, 8715104);
  assert.equal(normalized.min_native_version, "0.1.0");
  assert.equal(normalized.ed25519_sig_b64, fixture.expected_200_body.signature);

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: webProdVec.tenant_id,
    appId: webProdVec.app_id,
    appKey: "ogs_app_key_demo_02",
    version: "0.1.0",
    otaPublicKeys: {
      [vectors.test_signing_key.key_id]: vectors.test_signing_key.public_key_b64,
    },
    fetchImpl,
  });

  const res = await client.ota.checkForUpdate({
    platform: fixture.query.platform,
    channel: fixture.query.channel,
    bundleType: "WEB_BUNDLE_ZIP",
    nativeVersion: fixture.query.nativeVersion,
    bundleVersion: fixture.query.bundleVersion,
    compatMode: "legacy_mobile",
    keyIdFallback: vectors.test_signing_key.key_id,
  });

  assert.equal(res.status, "UPDATE_AVAILABLE");
  if (res.status === "UPDATE_AVAILABLE") {
    assert.equal(res.signatureVerified, true);
    assert.equal(res.manifest.version, "0.1.1");
    assert.equal(res.manifest.size_bytes, 8715104);
  }
  assert.equal(calls[0].url.includes("/api/v1/mobile/ota/manifest"), true);
  assert.equal(calls[0].url.includes("nativeVersion=0.1.0"), true);
  assert.equal(calls[0].url.includes("bundleVersion=0.1.0"), true);
});

test("OGSDK.ota: resumable Range: bytes=... 4G download + SHA-256 verification & mismatch rejection", async () => {
  const payload = new TextEncoder().encode("OGSDK-OTA-BUNDLE-PAYLOAD-CHUNK-1-AND-CHUNK-2");
  const expectedSha = sha256Hex(payload);
  const splitAt = 18;
  const part1 = payload.subarray(0, splitAt);
  const part2 = payload.subarray(splitAt);

  const { fetchImpl, calls } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (call.url === "https://cdn.ogs.example.com/ota/bundle-ok.zip") {
      assert.equal(call.headers["range"], `bytes=${splitAt}-`);
      return new Response(part2, {
        status: 206,
        headers: {
          "Accept-Ranges": "bytes",
          "Content-Range": `bytes ${splitAt}-${payload.byteLength - 1}/${payload.byteLength}`,
        },
      });
    }
    if (call.url === "https://cdn.ogs.example.com/ota/bundle-corrupt.zip") {
      const corrupted = new Uint8Array(payload);
      corrupted[corrupted.length - 1] ^= 0xff;
      return new Response(corrupted, { status: 200 });
    }
    return new Response(null, { status: 404 });
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "com.ogs.demo",
    version: "1.0.0",
    fetchImpl,
  });

  const manifest: OtaManifestResponse = {
    release_id: "rel_range_01",
    tenant_id: "tnt_demo",
    app_id: "com.ogs.demo",
    platform: "web",
    channel: "staging",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "1.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/bundle-ok.zip",
    sha256: expectedSha,
    size_bytes: payload.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  const progressUpdates: Array<[number, number]> = [];
  const downloaded = await client.ota.downloadBundle(manifest, {
    existingBytes: part1,
    onProgress: (done, total) => progressUpdates.push([done, total]),
  });

  assert.equal(downloaded.resumedFromBytes, splitAt);
  assert.equal(downloaded.sha256, expectedSha);
  assert.deepEqual(downloaded.data, payload);
  assert.deepEqual(progressUpdates, [[payload.byteLength, payload.byteLength]]);
  assert.equal(calls.some((c) => c.headers["range"] === `bytes=${splitAt}-`), true);

  const corruptManifest: OtaManifestResponse = {
    ...manifest,
    url: "https://cdn.ogs.example.com/ota/bundle-corrupt.zip",
  };
  await assert.rejects(
    () => client.ota.downloadBundle(corruptManifest),
    (err: unknown) => {
      assert.equal(err instanceof OgsOtaVerificationError, true);
      assert.equal((err as OgsOtaVerificationError).code, "OTA_SHA256_MISMATCH");
      return true;
    },
  );
});

test("OGSDK.ota: In-game guard deferral + auto-rollback watchdog & markReady() cancellation", async () => {
  const payload = buildStoredZip([{ name: "index.html", content: "BUNDLE-V2-DATA" }]);
  const expectedSha = sha256Hex(payload);
  const telemetryEvents: OtaTelemetryRequest[] = [];

  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      telemetryEvents.push(call.body as OtaTelemetryRequest);
      return jsonResponse({ accepted: true }, 202);
    }
    return jsonResponse({}, 200);
  });

  const manifestV2: OtaManifestResponse = {
    release_id: "rel_v2",
    tenant_id: "tnt_arcade",
    app_id: "sample-arcade",
    platform: "web",
    channel: "staging",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "STORE_SAFE",
    version: "2.0.0",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/v2.zip",
    sha256: expectedSha,
    size_bytes: payload.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  // Scenario A: In-game guard defers apply, then timeout triggers rollback_triggered
  const storageA = new InMemoryOtaStateStorage();
  const clientA = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_arcade",
    appId: "sample-arcade",
    version: "1.0.0",
    otaInitialBundleVersion: "1.0.0",
    otaWatchdogTimeoutMs: 40,
    otaStateStorage: storageA,
    fetchImpl,
  });

  let appliedCount = 0;
  let rollbackEvent: OtaRollbackEvent | null = null;

  clientA.ota.setApplyBlocked(true);
  const deferred = await clientA.ota.applyUpdate(
    manifestV2,
    payload,
    () => {
      appliedCount += 1;
    },
    {
      onRollback: (ev) => {
        rollbackEvent = ev;
      },
    },
  );
  assert.equal(deferred.status, "DEFERRED");
  assert.equal(appliedCount, 0);
  assert.equal(clientA.ota.hasDeferredUpdate(), true);

  // Match ends -> unblock and apply deferred update
  clientA.ota.setApplyBlocked(false);
  const applied = await clientA.ota.applyDeferredUpdateIfReady();
  assert.equal(applied?.status, "APPLIED");
  assert.equal(appliedCount, 1);
  assert.equal(clientA.ota.watchdog.getState(), "AWAITING_READY");

  // Do not call markReady() -> watchdog auto-rolls back after 40ms
  await new Promise((r) => setTimeout(r, 90));
  assert.equal(clientA.ota.watchdog.getState(), "ROLLED_BACK");
  assert.equal(clientA.ota.watchdog.getActiveVersion(), "1.0.0");
  assert.equal(clientA.ota.watchdog.getLastKnownGoodVersion(), "1.0.0");
  assert.ok(rollbackEvent !== null);
  assert.equal((rollbackEvent as OtaRollbackEvent).fromVersion, "2.0.0");
  assert.equal((rollbackEvent as OtaRollbackEvent).toVersion, "1.0.0");
  assert.equal(telemetryEvents.some((e) => e.event === "ROLLBACK_TRIGGERED"), true);

  // Scenario B: Calling markReady() cancels rollback and promotes lastKnownGood
  const clientB = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_arcade",
    appId: "sample-arcade",
    version: "1.0.0",
    otaInitialBundleVersion: "1.0.0",
    otaWatchdogTimeoutMs: 60,
    fetchImpl,
  });

  let rolledBackB = false;
  await clientB.ota.applyUpdate(manifestV2, payload, () => {}, {
    onRollback: () => {
      rolledBackB = true;
    },
  });
  const readyRes = await clientB.ota.markReady();
  assert.notEqual(readyRes, false);
  if (readyRes !== false) {
    assert.equal(readyRes.confirmedVersion, "2.0.0");
  }
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(rolledBackB, false);
  assert.equal(clientB.ota.watchdog.getState(), "READY");
  assert.equal(clientB.ota.watchdog.getLastKnownGoodVersion(), "2.0.0");
  assert.equal(telemetryEvents.some((e) => e.event === "MARKED_READY"), true);

  // Scenario C: Boot crash recovery on next cold start (persisted boot marker present)
  const crashStorage = new InMemoryOtaStateStorage();
  crashStorage.setItem(
    "ogs_ota_pending_boot",
    JSON.stringify({
      pendingVersion: "2.0.0",
      lastKnownGoodVersion: "1.0.0",
      startedAtMs: Date.now() - 3500,
    }),
  );
  const clientC = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_arcade",
    appId: "sample-arcade",
    version: "1.0.0",
    otaStateStorage: crashStorage,
    fetchImpl,
  });
  let crashRecovery: OtaRollbackEvent | null = null;
  clientC.ota.watchdog.checkBootCrashRecovery((ev) => {
    crashRecovery = ev;
  });
  assert.ok(crashRecovery !== null);
  assert.equal((crashRecovery as OtaRollbackEvent).reason, "boot_crash_unconfirmed");
  assert.equal(clientC.ota.watchdog.getActiveVersion(), "1.0.0");
});

test("STORE_SAFE OTA isolation: rejects DIRECT_APK & blocks ASSET_PACK_ZIP zip-slip / .dex/.so/.dylib", async () => {
  const { fetchImpl } = createMockFetch(() => jsonResponse({ accepted: true }, 202));

  // StoreSafe exports must not expose DirectApkUpdater
  assert.equal("DirectApkUpdater" in storeSafeExports, false);
  assert.equal("DIRECT_APK_BUNDLE_TYPE" in storeSafeExports, false);

  const storeClient = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_demo",
    appId: "demo_app",
    version: "1.2.0",
    fetchImpl,
  });
  assert.equal(storeClient instanceof StoreSafeClient, true);
  assert.equal("directApk" in storeClient, false);

  // Fail-closed: STORE_SAFE rejects DIRECT_APK check
  await assert.rejects(
    () =>
      storeClient.ota.checkForUpdate({
        platform: "android",
        channel: "prod",
        bundleType: DIRECT_APK_BUNDLE_TYPE,
        nativeVersion: "1.2.0",
        bundleVersion: "1.2.0",
      }),
    OgsPolicyError,
  );

  // ASSET_PACK_ZIP validator blocks zip-slip and executable binaries
  assert.doesNotThrow(() =>
    validateAssetPackEntries(["i18n/vi.json", "fonts/inter.woff2", "art/banner.webp"]),
  );
  assert.doesNotThrow(() =>
    validateAssetPackUrl("https://cdn.ogs.example.com/ota/demo-assets-1.2.3.zip"),
  );

  for (const badPath of [
    "../evil.json",
    "assets/../../etc/passwd",
    "/etc/passwd",
    "classes.dex",
    "lib/arm64-v8a/libnative.so",
    "Frameworks/Inject.dylib",
    "Frameworks/Evil.framework",
    "Frameworks/Evil.framework/Evil",
    "payload.jar",
    "dropper.apk",
    "app.ipa",
  ]) {
    assert.throws(() => validateAssetPackEntries([badPath]), OgsPolicyError, badPath);
  }

  for (const badUrl of [
    "https://cdn.ogs.example.com/ota/classes.dex",
    "https://cdn.ogs.example.com/ota/libhack.so?v=1",
    "https://cdn.ogs.example.com/ota/inject.dylib",
    "https://cdn.ogs.example.com/ota/Evil.framework/Evil?v=1",
  ]) {
    assert.throws(() => validateAssetPackUrl(badUrl), OgsPolicyError, badUrl);
  }
});

test("Non-store profiles export DirectApkUpdater and allow DIRECT_APK download & install", async () => {
  const apkBytes = new TextEncoder().encode("PK-MOCK-APK-CONTENT-VERIFIED");
  const apkSha = sha256Hex(apkBytes);

  const apkManifest: OtaManifestResponse = {
    release_id: "rel_apk_301",
    tenant_id: "tnt_wl_alpha",
    app_id: "wl-portal",
    platform: "android",
    channel: "staging",
    bundle_type: DIRECT_APK_BUNDLE_TYPE,
    build_profile: "WEB_PORTAL_MINIAPP",
    version: "3.0.1",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/wl-portal-3.0.1.apk",
    sha256: apkSha,
    size_bytes: apkBytes.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    published_at: "2026-12-23T09:00:00.000Z",
  };

  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.includes("/v1/ota/telemetry")) {
      return jsonResponse({ accepted: true }, 202);
    }
    if (call.url.includes("/v1/ota/manifest")) {
      return jsonResponse(apkManifest, 200, { "Cache-Control": "no-store" });
    }
    if (call.url === apkManifest.url) {
      return new Response(apkBytes, { status: 200 });
    }
    return jsonResponse({}, 404);
  });

  const webPortal = createWebPortalMiniAppClient({
    baseUrl: "https://api.ogs.example.com",
    tenantId: "tnt_wl_alpha",
    appId: "wl-portal",
    appKey: "ogs_app_key_wl_01",
    version: "1.0.0",
    fetchImpl,
  });
  assert.equal(webPortal.directApk instanceof DirectApkUpdater, true);

  const checked = await webPortal.directApk.checkForApkUpdate({
    channel: "staging",
    nativeVersion: "1.0.0",
    bundleVersion: "3.0.0",
  });
  assert.equal(checked.status, "UPDATE_AVAILABLE");

  let installedMime = "";
  let installedLen = 0;
  if (checked.status === "UPDATE_AVAILABLE") {
    await webPortal.directApk.downloadAndInstallApk(checked.manifest, {
      installPackage: (bytes, mime) => {
        installedLen = bytes.byteLength;
        installedMime = mime;
      },
    });
  }
  assert.equal(installedMime, DIRECT_APK_MIME_TYPE);
  assert.equal(installedLen, apkBytes.byteLength);
});
