import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { sha256Hex } from "../src/core/ed25519.ts";
import { buildOtaCanonicalStringV2 } from "../src/core/ota.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = resolve(__dirname, "..");
const REPO_ROOT = resolve(__dirname, "../../..");

function buildStoredZip(entries: ReadonlyArray<{ name: string; content: string }>): Uint8Array {
  const enc = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = enc.encode(entry.name);
    const dataBytes = enc.encode(entry.content);

    const local = new Uint8Array(30 + nameBytes.byteLength + dataBytes.byteLength);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint32(18, dataBytes.byteLength, true);
    lv.setUint32(22, dataBytes.byteLength, true);
    lv.setUint16(26, nameBytes.byteLength, true);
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
    cv.setUint32(38, 0o100644 << 16, true);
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

/**
 * Round 2 Finding #4 (Sev-2):
 * End-to-end test loading BOTH the real Unity WebGL bridge (`OgsWebGLBridge.jslib`)
 * AND the real built UMD bundle (`dist/umd/ogsdk-web.min.js`), driving the full OTA lifecycle:
 *   init(ota_public_keys) -> otaCheckForUpdate -> otaDownloadUpdate -> otaApplyUpdate -> otaMarkReady
 *   (testing both confirmed: true AND confirmed: false after watchdog rollback!).
 */
test("Round 2 Finding #4: Unity OgsWebGLBridge.jslib + built dist/umd/ogsdk-web.min.js full OTA E2E", async () => {
  const umdPath = resolve(WEB_ROOT, "dist/umd/ogsdk-web.min.js");
  if (!existsSync(umdPath)) {
    execFileSync(process.execPath, [resolve(WEB_ROOT, "scripts/build.mjs")], {
      cwd: WEB_ROOT,
      stdio: "pipe",
    });
  }
  assert.equal(existsSync(umdPath), true, "dist/umd/ogsdk-web.min.js must exist");

  const umdCode = readFileSync(umdPath, "utf-8");
  const jslibCode = readFileSync(
    resolve(REPO_ROOT, "sdks/unity/Runtime/Core/Plugins/WebGL/OgsWebGLBridge.jslib"),
    "utf-8",
  );

  // Ephemeral Ed25519 key pair for signing a real canonical v2 OTA manifest
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const rawPubKeyB64 = spkiDer.subarray(spkiDer.length - 32).toString("base64");

  const zipBytes = buildStoredZip([{ name: "assets/i18n/en.json", content: '{"hello":"webgl"}' }]);
  const zipSha = sha256Hex(zipBytes);
  const canonV2 = buildOtaCanonicalStringV2({
    tenant_id: "tnt_webgl_e2e",
    app_id: "app_webgl_e2e",
    platform: "web",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    version: "1.3.0",
    min_native_version: "1.0.0",
    sha256: zipSha,
    size_bytes: zipBytes.byteLength,
    force_store_update: false,
    store_url: "",
    files: [],
    pointer_version: 3,
  });
  const sigV2 = cryptoSign(null, Buffer.from(canonV2, "utf-8"), privateKey).toString("base64");

  const manifestPayload = {
    release_id: "rel_webgl_130",
    tenant_id: "tnt_webgl_e2e",
    app_id: "app_webgl_e2e",
    platform: "web",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    build_profile: "WEB_PORTAL_MINIAPP",
    version: "1.3.0",
    min_native_version: "1.0.0",
    url: "https://cdn.ogs.example.com/ota/webgl-1.3.0.zip",
    sha256: zipSha,
    size_bytes: zipBytes.byteLength,
    rollout_percent: 100,
    mandatory: false,
    force_store_update: false,
    store_url: "",
    signature_version: 2,
    pointer_version: 3,
    ed25519_sig_v2_b64: sigV2,
    ed25519_key_id: "k_webgl_v2",
    published_at: "2026-12-24T00:00:00.000Z",
  };

  const storageMap = new Map<string, string>();
  const mockLocalStorage = {
    getItem: (k: string) => storageMap.get(k) ?? null,
    setItem: (k: string, v: string) => {
      storageMap.set(k, v);
    },
    removeItem: (k: string) => {
      storageMap.delete(k);
    },
  };

  const mockFetch = async (input: string | URL | Request): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/v1/ota/telemetry")) {
      return new Response(JSON.stringify({ accepted: true }), {
        status: 202,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/v1/ota/manifest")) {
      return new Response(JSON.stringify(manifestPayload), {
        status: 200,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }
    if (url === "https://cdn.ogs.example.com/ota/webgl-1.3.0.zip") {
      return new Response(Buffer.from(zipBytes), {
        status: 200,
        headers: { "Content-Type": "application/zip", "Accept-Ranges": "bytes" },
      });
    }
    return new Response("not found", { status: 404 });
  };

  // Tiny Emscripten JS-library heap & SendMessage harness
  const heapStrings = new Map<number, string>();
  let nextPtr = 1024;
  const pendingCallbacks = new Map<
    string,
    { resolve: (envelope: Record<string, unknown>) => void }
  >();

  const libraryTarget: Record<string, unknown> = {};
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
    fetch: mockFetch,
    localStorage: mockLocalStorage,
    LibraryManager: { library: libraryTarget },
    mergeInto: (lib: Record<string, unknown>, funcs: Record<string, unknown>) => {
      for (const k of Object.keys(funcs)) {
        lib[k] = funcs[k];
      }
    },
    lengthBytesUTF8: (s: string) => Buffer.byteLength(s, "utf-8"),
    _malloc: () => {
      const ptr = nextPtr;
      nextPtr += 1;
      return ptr;
    },
    stringToUTF8: (str: string, ptr: number) => {
      heapStrings.set(ptr, str);
    },
    UTF8ToString: (ptr: number) => heapStrings.get(ptr) ?? "",
    SendMessage: (_go: string, _method: string, payloadJson: string) => {
      const env = JSON.parse(payloadJson) as Record<string, unknown>;
      const reqId = String(env.request_id ?? "");
      const waiter = pendingCallbacks.get(reqId);
      if (waiter) {
        pendingCallbacks.delete(reqId);
        waiter.resolve(env);
      }
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;

  // 1. Evaluate built UMD bundle + OgsWebGLBridge.jslib in the same browser-like sandbox
  vm.runInNewContext(umdCode, sandbox, { filename: "ogsdk-web.min.js" });
  vm.runInNewContext(jslibCode, sandbox, { filename: "OgsWebGLBridge.jslib" });

  // Bind Emscripten $Helper symbols into sandbox scope (just like emcc linker does!)
  for (const key of Object.keys(libraryTarget)) {
    if (key.endsWith("__deps")) continue;
    const cleanName = key.startsWith("$") ? key.slice(1) : key;
    sandbox[cleanName] = libraryTarget[key];
  }

  const allocInput = (str: string): number => {
    const ptr = nextPtr++;
    heapStrings.set(ptr, str);
    return ptr;
  };
  const readOutput = (ptr: number): Record<string, unknown> => {
    const raw = heapStrings.get(ptr);
    assert.ok(raw, "expected allocated JSON string");
    return JSON.parse(raw) as Record<string, unknown>;
  };

  let reqSeq = 0;
  const invokeAsync = (method: string, payload: Record<string, unknown>): Promise<Record<string, unknown>> => {
    const requestId = `req_${++reqSeq}`;
    return new Promise((resolvePromise) => {
      pendingCallbacks.set(requestId, { resolve: resolvePromise });
      const fn = sandbox.OgsWebGL_InvokeAsync as (
        reqPtr: number,
        methodPtr: number,
        payloadPtr: number,
        goPtr: number,
        cbPtr: number,
      ) => void;
      fn(
        allocInput(requestId),
        allocInput(method),
        allocInput(JSON.stringify(payload)),
        allocInput("__OGSDK_WebGL_Bridge__"),
        allocInput("OnOgsWebGLCallback"),
      );
    });
  };

  // 2. OgsWebGL_Init with ota_public_keys & build_profile=WEB_PORTAL_MINIAPP
  const initFn = sandbox.OgsWebGL_Init as (ptr: number) => number;
  const initRes = readOutput(
    initFn(
      allocInput(
        JSON.stringify({
          base_url: "https://api.ogs.example.com",
          app_id: "app_webgl_e2e",
          app_key: "ogs_webgl_e2e_key_01",
          tenant_id: "tnt_webgl_e2e",
          version: "1.0.0",
          build_profile: "WEB_PORTAL_MINIAPP",
          ota_watchdog_timeout_ms: 40,
          ota_public_keys: { k_webgl_v2: rawPubKeyB64 },
        }),
      ),
    ),
  );
  assert.equal(initRes.ok, true, `OgsWebGL_Init failed: ${JSON.stringify(initRes)}`);

  // 3. otaCheckForUpdate -> verifies real Ed25519 v2 signature using ota_public_keys forwarded by jslib!
  const checkRes = await invokeAsync("otaCheckForUpdate", {
    platform: "web",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    native_version: "1.0.0",
    bundle_version: "1.0.0",
  });
  assert.equal(checkRes.ok, true, `otaCheckForUpdate failed: ${JSON.stringify(checkRes)}`);
  const checkData = checkRes.data as Record<string, unknown>;
  assert.equal(checkData.status, "UPDATE_AVAILABLE");
  assert.equal(checkData.signature_verified, true);

  // 4. otaDownloadUpdate -> returns compact metadata JSON with download_id (NO serialized Uint8Array!)
  const dlRes = await invokeAsync("otaDownloadUpdate", {
    manifest: checkData.manifest,
  });
  assert.equal(dlRes.ok, true, `otaDownloadUpdate failed: ${JSON.stringify(dlRes)}`);
  const dlData = dlRes.data as Record<string, unknown>;
  assert.equal(typeof dlData.download_id, "string");
  assert.equal(dlData.release_id, "rel_webgl_130");
  assert.equal(dlData.sha256, zipSha);
  assert.equal(dlData.size_bytes, zipBytes.byteLength);
  assert.equal("data" in dlData, false, "raw Uint8Array must NOT be JSON-serialized into bridge response");

  // 5a (Round 3 Finding #7): otaApplyUpdate MUST fail closed with OTA_APPLY_HANDLER_NOT_CONFIGURED when window.OGSDK_WEBGL_OTA_APPLY is unset!
  const applyNoHandlerRes = await invokeAsync("otaApplyUpdate", {
    manifest: checkData.manifest,
    download_id: dlData.download_id,
  });
  assert.equal(
    applyNoHandlerRes.ok,
    false,
    "otaApplyUpdate MUST fail closed when window.OGSDK_WEBGL_OTA_APPLY is not registered",
  );
  const noHandlerErr = applyNoHandlerRes.error as Record<string, unknown>;
  assert.equal(noHandlerErr.code, "OTA_APPLY_HANDLER_NOT_CONFIGURED");
  assert.equal(noHandlerErr.status, 500);
  // Cached download bytes remain intact until a real handler applies them
  const stateBeforeApply = sandbox.OgsWebGL_State as { downloadedBundles: Record<string, unknown> };
  assert.equal(Object.keys(stateBeforeApply.downloadedBundles).length, 1);

  // 5b. Register window.OGSDK_WEBGL_OTA_APPLY -> otaApplyUpdate retrieves Uint8Array by download_id, runs real applyUpdate + ZIP check, cleans cache!
  let appliedBytesLen = 0;
  sandbox.OGSDK_WEBGL_OTA_APPLY = (_m: unknown, bytes: Uint8Array) => {
    assert.equal(bytes instanceof Uint8Array, true, "applyFn must receive real Uint8Array");
    appliedBytesLen = bytes.byteLength;
  };
  const applyRes = await invokeAsync("otaApplyUpdate", {
    manifest: checkData.manifest,
    download_id: dlData.download_id,
  });
  assert.equal(applyRes.ok, true, `otaApplyUpdate failed: ${JSON.stringify(applyRes)}`);
  const applyData = applyRes.data as Record<string, unknown>;
  assert.equal(applyData.status, "APPLIED");
  assert.equal(applyData.version, "1.3.0");
  assert.equal(appliedBytesLen, zipBytes.byteLength);

  // Verify downloaded bundle cache entry was cleaned up after apply
  const stateObj = sandbox.OgsWebGL_State as { downloadedBundles: Record<string, unknown> };
  assert.equal(Object.keys(stateObj.downloadedBundles).length, 0, "downloaded bundle cache must be cleaned up after apply");

  // 6. otaMarkReady -> confirmed: true
  const readyRes = await invokeAsync("otaMarkReady", {});
  assert.equal(readyRes.ok, true);
  assert.equal((readyRes.data as Record<string, unknown>).confirmed, true);

  // 7. Re-download & apply, wait for 40ms watchdog rollback, then verify BOTH async & sync markReady return confirmed: false!
  const dlRes2 = await invokeAsync("otaDownloadUpdate", { manifest: checkData.manifest });
  assert.equal(dlRes2.ok, true);
  const applyRes2 = await invokeAsync("otaApplyUpdate", {
    manifest: checkData.manifest,
    download_id: (dlRes2.data as Record<string, unknown>).download_id,
  });
  assert.equal(applyRes2.ok, true);

  await new Promise((r) => setTimeout(r, 90));

  const syncMarkReadyFn = sandbox.OgsWebGL_OtaMarkReady as (ptr: number) => number;
  const syncReadyAfterRollback = readOutput(syncMarkReadyFn(allocInput("{}")));
  assert.equal(syncReadyAfterRollback.ok, true);
  assert.equal(
    (syncReadyAfterRollback.data as Record<string, unknown>).confirmed,
    false,
    "OgsWebGL_OtaMarkReady MUST return confirmed: false after watchdog rollback",
  );

  const asyncReadyAfterRollback = await invokeAsync("otaMarkReady", {});
  assert.equal(asyncReadyAfterRollback.ok, true);
  assert.equal(
    (asyncReadyAfterRollback.data as Record<string, unknown>).confirmed,
    false,
    "async otaMarkReady MUST return confirmed: false after watchdog rollback",
  );
});
