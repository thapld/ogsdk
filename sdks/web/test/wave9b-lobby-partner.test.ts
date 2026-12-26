import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  attachWindowOgsGlobal,
  buildOtaCanonicalString,
  buildOtaCanonicalStringV2,
  createGlobalOgsBridge,
  createStoreSafeClient,
  InMemoryLobbyCacheStore,
  OgsError,
  OgsOtaVerificationError,
  OgsPolicyError,
  verifyEd25519Base64,
  type LobbyPrepareProgress,
} from "../src/profiles/store-safe/index.ts";
import { createWebPortalMiniAppClient } from "../src/profiles/web-portal-miniapp/index.ts";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const VECTOR_PATH = resolve(__dirname, "../../../contracts/test-vectors/ota-ed25519-canonical.json");

function makeEd25519Keypair() {
  const kp = crypto.generateKeyPairSync("ed25519");
  const spki = kp.publicKey.export({ format: "der", type: "spki" });
  const rawPub = spki.subarray(spki.length - 32);
  return {
    privateKey: kp.privateKey,
    publicKeyB64: rawPub.toString("base64"),
  };
}

function signEd25519B64(privateKey: crypto.KeyObject, msg: string): string {
  return crypto.sign(null, Buffer.from(msg, "utf8"), privateKey).toString("base64");
}

test("Wave 9B: Per-Game OTA Ed25519 v2 golden test vectors & cross-game replay rejection", () => {
  const vectors = JSON.parse(readFileSync(VECTOR_PATH, "utf-8"));
  const pubKeyB64: string = vectors.test_signing_key_per_game_v2.public_key_b64;

  for (const vec of vectors.per_game_signature_v2_vectors) {
    const canonV1 = buildOtaCanonicalString({
      tenant_id: vec.tenant_id,
      app_id: vec.app_id,
      game_slug: vec.game_slug,
      platform: vec.platform,
      channel: vec.channel,
      bundle_type: vec.bundle_type,
      version: vec.version,
      min_native_version: vec.min_native_version,
      sha256: vec.sha256,
      size_bytes: vec.size_bytes,
    });
    assert.equal(canonV1, vec.expected_canonical_string_v1);
    assert.equal(verifyEd25519Base64(pubKeyB64, canonV1, vec.expected_ed25519_sig_v1_b64), true);

    const canonV2 = buildOtaCanonicalStringV2({
      tenant_id: vec.tenant_id,
      app_id: vec.app_id,
      game_slug: vec.game_slug,
      platform: vec.platform,
      channel: vec.channel,
      bundle_type: vec.bundle_type,
      version: vec.version,
      min_native_version: vec.min_native_version,
      sha256: vec.sha256,
      size_bytes: vec.size_bytes,
      force_store_update: vec.force_store_update,
      store_url: vec.store_url,
      files: vec.files,
      pointer_version: vec.pointer_version,
    });
    assert.equal(canonV2, vec.expected_canonical_string);
    assert.equal(verifyEd25519Base64(pubKeyB64, canonV2, vec.expected_ed25519_sig_b64), true);

    // Cross-game replay (other-game) must fail
    const otherGameCanon = buildOtaCanonicalStringV2({
      tenant_id: vec.tenant_id,
      app_id: vec.app_id,
      game_slug: "other-game",
      platform: vec.platform,
      channel: vec.channel,
      bundle_type: vec.bundle_type,
      version: vec.version,
      min_native_version: vec.min_native_version,
      sha256: vec.sha256,
      size_bytes: vec.size_bytes,
      force_store_update: vec.force_store_update,
      store_url: vec.store_url,
      files: vec.files,
      pointer_version: vec.pointer_version,
    });
    assert.equal(verifyEd25519Base64(pubKeyB64, otherGameCanon, vec.expected_ed25519_sig_b64), false);

    // App-level replay (empty game_slug) must fail
    const appLevelCanon = buildOtaCanonicalStringV2({
      tenant_id: vec.tenant_id,
      app_id: vec.app_id,
      platform: vec.platform,
      channel: vec.channel,
      bundle_type: vec.bundle_type,
      version: vec.version,
      min_native_version: vec.min_native_version,
      sha256: vec.sha256,
      size_bytes: vec.size_bytes,
      force_store_update: vec.force_store_update,
      store_url: vec.store_url,
      files: vec.files,
      pointer_version: vec.pointer_version,
    });
    assert.equal(verifyEd25519Base64(pubKeyB64, appLevelCanon, vec.expected_ed25519_sig_b64), false);
  }

  for (const tv of vectors.per_game_tamper_v2_vectors) {
    assert.equal(
      verifyEd25519Base64(pubKeyB64, tv.tampered_canonical_string, tv.ed25519_sig_b64),
      tv.expected_valid,
      `tamper vector ${tv.name}`,
    );
  }
});

test("Wave 9B: ogsdk.lobby catalog (ETag/304 + cold-cache recovery), launch, prepareGame (per-game OTA v2, SHA-256, maintenance, STORE_SAFE, cache)", async () => {
  const otaKey = makeEd25519Keypair();
  const bundleBytesV1 = Buffer.from("PK\x03\x04card-demo-bundle-v1-payload-1234567890", "utf8");
  const bundleShaV1 = crypto.createHash("sha256").update(bundleBytesV1).digest("hex");
  const bundleBytesV2 = Buffer.from("PK\x03\x04card-demo-bundle-v2-payload-abcdefghij", "utf8");
  const bundleShaV2 = crypto.createHash("sha256").update(bundleBytesV2).digest("hex");

  let catalogHits = 0;
  let cold304Injected = false;
  let bundleDownloads = 0;
  let serveCorruptBundle = false;
  let activePointer = 1;
  let activeVersion = "1.1.0";
  let activeSha = bundleShaV1;
  let activeSize = bundleBytesV1.byteLength;
  let activeUrlPath = "/cdn/card-demo-v1.zip";
  let activeBundleType = "WEB_BUNDLE_ZIP";

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (url.pathname.startsWith("/v1/lobby/") && req.headers["x-ogs-app-key"] !== "appk_lobby_test") {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ code: "UNAUTHORIZED", message: "missing app key" }));
      return;
    }

    if (url.pathname === "/v1/lobby/catalog") {
      catalogHits += 1;
      if (!cold304Injected && !req.headers["if-none-match"]) {
        // Simulate cold 304 proxy glitch on very first call -> SDK must single-retry without ETag!
        cold304Injected = true;
        res.writeHead(304);
        res.end();
        return;
      }
      if (req.headers["if-none-match"] === 'W/"cat-v1"') {
        res.writeHead(304, { ETag: 'W/"cat-v1"' });
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "application/json",
        ETag: 'W/"cat-v1"',
        "X-OGS-Config-Hash": "aabbccdd11223344",
      });
      res.end(
        JSON.stringify({
          tenant_id: "tnt_portal",
          app_id: "portal-global",
          platform: url.searchParams.get("platform") ?? "WEB",
          build_profile: "STORE_SAFE",
          locale: url.searchParams.get("locale") ?? "vi",
          release_type: "MULTI_GAME_PORTAL",
          display_name: "Global Portal",
          portal_endpoints: { api_url: "https://api.portal.example" },
          portal_theme: { primary: "#112233" },
          banners: [{ id: "b1", title: "Season 1" }],
          auth_methods: ["APPLE", "GOOGLE", "GUEST"],
          config_hash: "aabbccdd11223344",
          games: [
            {
              game_slug: "card-demo",
              title: "Card Demo",
              subtitle: "Classic Arena",
              description: "Card battle",
              cover_url: "https://cdn.example.net/card-cover.webp",
              icon_url: "https://cdn.example.net/card-icon.webp",
              banner_url: "https://cdn.example.net/card-banner.webp",
              preview_video_url: "",
              category: "card",
              tags: ["featured"],
              badges: ["NEW"],
              sort_order: 1,
              maintenance: false,
              maintenance_message: "",
              min_native_version: "1.0.0",
              launch_mode: "WEB_BUNDLE",
              asset_variant: "mobile-lite",
              asset_version: "1.1.0",
              config_hash: "11223344aabbccdd",
            },
          ],
        }),
      );
      return;
    }

    if (url.pathname === "/v1/lobby/games/maint-game/launch") {
      res.writeHead(200, { "Content-Type": "application/json", ETag: 'W/"maint-1"' });
      res.end(
        JSON.stringify({
          tenant_id: "tnt_portal",
          app_id: "portal-global",
          game_slug: "maint-game",
          platform: "WEB",
          build_profile: "STORE_SAFE",
          locale: "en",
          launch_mode: "WEB_BUNDLE",
          maintenance: true,
          maintenance_message: "Scheduled maintenance",
          min_native_version: "1.0.0",
          asset_version: "1.0.0",
          config_hash: "deadbeef00112233",
          metadata: { title: "Maint Game" },
          assets: { cdn_base_url: "https://cdn.example.net" },
          endpoints: { api_url: "https://api.example.net" },
          custom_meta: {},
          ota_bundle: {
            release_id: "rel_should_not_download",
            tenant_id: "tnt_portal",
            app_id: "portal-global",
            game_slug: "maint-game",
            platform: "web",
            channel: "prod",
            bundle_type: "WEB_BUNDLE_ZIP",
            build_profile: "STORE_SAFE",
            version: "2.0.0",
            min_native_version: "1.0.0",
            url: `${baseUrl}/cdn/should-never-fetch.zip`,
            sha256: bundleShaV1,
            size_bytes: bundleBytesV1.byteLength,
            rollout_percent: 100,
            mandatory: false,
            force_store_update: false,
            store_url: "",
            signature_version: 2,
            pointer_version: 1,
            ed25519_key_id: "k1",
            ed25519_sig_v2_b64: "invalid",
            published_at: "2026-12-25T00:00:00Z",
          },
        }),
      );
      return;
    }

    if (url.pathname === "/v1/lobby/games/card-demo/launch") {
      const canonV2 = buildOtaCanonicalStringV2({
        tenant_id: "tnt_portal",
        app_id: "portal-global",
        game_slug: "card-demo",
        platform: "web",
        channel: "prod",
        bundle_type: activeBundleType,
        version: activeVersion,
        min_native_version: "1.0.0",
        sha256: activeSha,
        size_bytes: activeSize,
        force_store_update: false,
        store_url: "",
        pointer_version: activePointer,
      });
      const sigV2 = signEd25519B64(otaKey.privateKey, canonV2);
      res.writeHead(200, { "Content-Type": "application/json", ETag: `W/"launch-${activePointer}"` });
      res.end(
        JSON.stringify({
          tenant_id: "tnt_portal",
          app_id: "portal-global",
          game_slug: "card-demo",
          platform: "WEB",
          build_profile: "STORE_SAFE",
          locale: "en",
          launch_mode: "WEB_BUNDLE",
          maintenance: false,
          maintenance_message: "",
          min_native_version: "1.0.0",
          asset_variant: "mobile-lite",
          asset_version: activeVersion,
          config_hash: "11223344aabbccdd",
          metadata: { title: "Card Demo" },
          assets: {
            cdn_base_url: "https://cdn.example.net",
            asset_variant: "mobile-lite",
            art: { table: "https://cdn.example.net/table.webp" },
            fonts: [{ family: "Inter", url: "https://cdn.example.net/inter.woff2" }],
            i18n: { en: "https://cdn.example.net/i18n/en.json" },
            audio: { bgm: "https://cdn.example.net/bgm.ogg" },
            theme: { accent: "#ffaa00" },
          },
          endpoints: {
            api_url: "https://api.card.example.net",
            ws_url: "wss://ws.card.example.net",
            event_feed_url: "https://events.card.example.net",
          },
          custom_meta: { max_players: 4 },
          ota_bundle: {
            release_id: `rel_card_${activePointer}`,
            tenant_id: "tnt_portal",
            app_id: "portal-global",
            game_slug: "card-demo",
            platform: "web",
            channel: "prod",
            bundle_type: activeBundleType,
            build_profile: "STORE_SAFE",
            version: activeVersion,
            min_native_version: "1.0.0",
            url: `${baseUrl}${activeUrlPath}`,
            sha256: activeSha,
            size_bytes: activeSize,
            rollout_percent: 100,
            mandatory: false,
            force_store_update: false,
            store_url: "",
            signature_version: 2,
            pointer_version: activePointer,
            ed25519_key_id: "k1",
            ed25519_sig_v2_b64: sigV2,
            published_at: "2026-12-25T00:00:00Z",
          },
        }),
      );
      return;
    }

    if (url.pathname === "/cdn/card-demo-v1.zip" || url.pathname === "/cdn/card-demo-v2.zip") {
      bundleDownloads += 1;
      const body = url.pathname.includes("v2") ? bundleBytesV2 : bundleBytesV1;
      const out = serveCorruptBundle ? Buffer.from("X".repeat(body.byteLength)) : body;
      res.writeHead(200, { "Content-Type": "application/zip", "Content-Length": String(out.byteLength) });
      res.end(out);
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  assert(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const cacheStore = new InMemoryLobbyCacheStore();
    const client = createStoreSafeClient({
      baseUrl,
      appId: "portal-global",
      tenantId: "tnt_portal",
      appKey: "appk_lobby_test",
      version: "1.0.0",
      allowInsecureLocalhost: true,
      otaPublicKeys: { k1: otaKey.publicKeyB64 },
      lobbyCacheStore: cacheStore,
    });

    // 1. Catalog cold-cache 304 single-retry recovery + cached 304 hit
    const cat1 = await client.lobby.getCatalog({ platform: "WEB", locale: "vi" });
    assert.equal(cat1.displayName, "Global Portal");
    assert.equal(cat1.games.length, 1);
    assert.equal(cat1.games[0].gameSlug, "card-demo");
    assert.equal(catalogHits, 2); // 1 cold 304 + 1 auto-retry 200

    const cat2 = await client.lobby.getCatalog({ platform: "WEB", locale: "vi" });
    assert.equal(cat2.notModified, true);
    assert.equal(cat2.games[0].title, "Card Demo");
    assert.equal(catalogHits, 3);

    // 2. Maintenance game returns cleanly without downloading bundle
    const maintCtx = await client.lobby.prepareGame("maint-game");
    assert.equal(maintCtx.maintenance, true);
    assert.equal(bundleDownloads, 0);

    // 3. Corrupt SHA-256 fails closed BEFORE committing to cache
    serveCorruptBundle = true;
    await assert.rejects(
      () => client.lobby.prepareGame("card-demo"),
      (err: unknown) => err instanceof OgsOtaVerificationError && err.code === "OTA_SHA256_MISMATCH",
    );
    assert.equal((await client.lobby.getInstalledGames()).length, 0);
    serveCorruptBundle = false;

    // 4. Clean prepareGame downloads, verifies Ed25519 v2 + SHA-256, reports progress, caches
    const progressEvents: LobbyPrepareProgress[] = [];
    const ctx1 = await client.lobby.prepareGame("card-demo", {
      onProgress: (p) => progressEvents.push(p),
    });
    assert.equal(ctx1.maintenance, false);
    assert.equal(ctx1.fromCache, false);
    assert.equal(ctx1.installedVersion, "1.1.0");
    assert.equal(ctx1.endpoints.wsUrl, "wss://ws.card.example.net");
    assert.equal(ctx1.assets.assetVariant, "mobile-lite");
    assert.ok(progressEvents.some((p) => p.phase === "download" && p.percent === 100));
    assert.ok(progressEvents.some((p) => p.phase === "ready"));
    assert.equal((await client.lobby.getInstalledGames()).length, 1);

    // 5. Second prepareGame with same version hits local cache without re-downloading
    const downloadsBefore = bundleDownloads;
    const ctx2 = await client.lobby.prepareGame("card-demo");
    assert.equal(ctx2.fromCache, true);
    assert.equal(ctx2.installedVersion, "1.1.0");
    assert.equal(bundleDownloads, downloadsBefore);

    // 6. Newer pointer_version (2) updates cleanly, then rollback to pointer_version (1) is BLOCKED!
    client.clearCache();
    activePointer = 2;
    activeVersion = "1.2.0";
    activeSha = bundleShaV2;
    activeSize = bundleBytesV2.byteLength;
    activeUrlPath = "/cdn/card-demo-v2.zip";
    const ctx3 = await client.lobby.prepareGame("card-demo");
    assert.equal(ctx3.fromCache, false);
    assert.equal(ctx3.installedVersion, "1.2.0");

    client.clearCache();
    activePointer = 1;
    activeVersion = "1.1.0";
    activeSha = bundleShaV1;
    activeSize = bundleBytesV1.byteLength;
    activeUrlPath = "/cdn/card-demo-v1.zip";
    await assert.rejects(
      () => client.lobby.prepareGame("card-demo"),
      (err: unknown) => err instanceof OgsOtaVerificationError && err.code === "OTA_POINTER_VERSION_REPLAY",
    );

    // 7. STORE_SAFE blocks forbidden bundle types cleanly
    client.clearCache();
    activePointer = 3;
    activeBundleType = "DIRECT_" + "APK";
    await assert.rejects(
      () => client.lobby.prepareGame("card-demo"),
      (err: unknown) => err instanceof OgsPolicyError,
    );

    // 8. clearGameCache evicts installed game
    await client.lobby.clearGameCache("card-demo");
    assert.equal((await client.lobby.getInstalledGames()).length, 0);
  } finally {
    server.close();
  }
});

test("Wave 9B: ogsdk.auth.loginWithPartner covers JWT, HMAC, S2S flows & persists OGS session", async () => {
  const seenRequests: Array<{ headers: http.IncomingHttpHeaders; body: Record<string, unknown> }> = [];
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const ch of req) chunks.push(Buffer.from(ch));
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
    const url = new URL(req.url ?? "/", "http://127.0.0.1");

    if (req.method === "POST" && url.pathname === "/v1/auth/partner/exchange") {
      seenRequests.push({ headers: req.headers, body });
      assert.equal(req.headers["x-ogs-app-key"], "appk_partner_web");
      const slug = String(body.partner_slug);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          access_token: `at_${slug}_1234567890`,
          refresh_token: `rt_${slug}_1234567890123456`,
          token_type: "Bearer",
          expires_in: 900,
          openid: `ogs_${slug}_player`,
        }),
      );
      return;
    }
    if (req.method === "GET" && url.pathname === "/v1/saves") {
      assert.equal(req.headers.authorization, "Bearer at_partner_s2s_1234567890");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ slots: [] }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/v1/auth/logout") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ revoked: true }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  assert(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const client = createWebPortalMiniAppClient({
      baseUrl,
      appId: "partner-x-web",
      tenantId: "tnt_portal",
      appKey: "appk_partner_web",
      version: "2.0.0",
      allowInsecureLocalhost: true,
    });

    // 1. JWT flow with CAPTCHA/device-proof headers
    const sJwt = await client.auth.loginWithPartner("partner_jwt", {
      token: "eyJhbGciOiJSUzI1NiJ9.payload.sig",
      displayName: "Alice",
      captcha_provider: "altcha",
      captcha_token: "altcha_tok_1",
      device_proof: "dev1.1700000000.nonce.sig",
    });
    assert.equal(sJwt.openid, "ogs_partner_jwt_player");
    assert.equal(client.auth.getSession()?.access_token, "at_partner_jwt_1234567890");
    assert.equal(seenRequests[0].headers["x-ogs-captcha-token"], "altcha_tok_1");
    assert.equal(seenRequests[0].headers["x-ogs-device-proof"], "dev1.1700000000.nonce.sig");

    // 2. HMAC flow
    const sHmac = await client.auth.loginWithPartner("partner_hmac", {
      partnerUid: "ext_uid_42",
      timestamp: 1766500000,
      nonce: "nonce_unique_001",
      signature: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      deviceIdHash: "1234567890abcdef1234567890abcdef",
    });
    assert.equal(sHmac.openid, "ogs_partner_hmac_player");
    assert.equal(seenRequests[1].body.partner_uid, "ext_uid_42");
    assert.equal(seenRequests[1].body.nonce, "nonce_unique_001");

    // 3. S2S opaque token flow + authenticated saves.list & logout work seamlessly
    const sS2s = await client.auth.loginWithPartner("partner_s2s", {
      token: "opaque_s2s_token_xyz",
    });
    assert.equal(sS2s.openid, "ogs_partner_s2s_player");
    const saves = await client.saves.list();
    assert.equal(saves.length, 0);
    const out = await client.auth.logout();
    assert.equal(out.revoked, true);
    assert.equal(client.auth.getSession(), null);
  } finally {
    server.close();
  }
});

test("Wave 9B: Analytics 500 -> 200 -> 503 always requeues held500Events so 20/20 survive", async () => {
  let reqCount = 0;
  let fired503 = false;
  const acceptedNames: string[] = [];

  const mockFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname !== "/v1/analytics/events") {
      return new Response("not found", { status: 404 });
    }
    const body = JSON.parse(String(init?.body ?? "{}")) as { events: Array<{ name: string }> };
    reqCount += 1;

    // First 2 flushes fail with 500 to reach bisect threshold (3rd attempt bisects!)
    if (reqCount <= 2) {
      return new Response(JSON.stringify({ code: "INTERNAL", message: "boom" }), { status: 500 });
    }
    // 3rd request: full batch of 20 fails 500 -> triggers bisect into [0..9] and [10..19]
    if (body.events.length === 20) {
      return new Response(JSON.stringify({ code: "INTERNAL", message: "boom" }), { status: 500 });
    }
    // Left half events (ev_0, ev_1) return 500 during first pass -> held in held500Events!
    const allEv01 = body.events.every((e) => e.name === "ev_0" || e.name === "ev_1");
    if (allEv01 && acceptedNames.length === 0) {
      return new Response(JSON.stringify({ code: "INTERNAL", message: "transient 500" }), { status: 500 });
    }
    // Mid chunk succeeds (200) -> sets anyChunkSucceeded = true!
    if (body.events.some((e) => e.name === "ev_2") && body.events.every((e) => e.name !== "ev_10")) {
      if (body.events.some((e) => e.name === "ev_0" || e.name === "ev_1")) {
        return new Response(JSON.stringify({ code: "INTERNAL", message: "bisect" }), { status: 500 });
      }
      for (const e of body.events) acceptedNames.push(e.name);
      return new Response(JSON.stringify({ accepted: body.events.length }), { status: 200 });
    }
    // Right half [10..19] hits 503 ONCE (transient outage) BEFORE held500Events retry loop runs!
    if (!fired503 && body.events.some((e) => e.name === "ev_10") && acceptedNames.length === 8) {
      fired503 = true;
      return new Response(JSON.stringify({ code: "UNAVAILABLE", message: "503" }), { status: 503 });
    }
    // Recovery flush: server accepts all remaining events!
    for (const e of body.events) acceptedNames.push(e.name);
    return new Response(JSON.stringify({ accepted: body.events.length }), { status: 200 });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://api.example.test",
    appId: "app_analytics_requeue",
    appKey: "appk_test",
    version: "2.0.0",
    fetchImpl: mockFetch,
    maxSafeRetries: 0,
    sessionStore: {
      get: () => ({
        access_token: "at_analytics_test",
        refresh_token: "rt_analytics_test_1234567890",
        token_type: "Bearer" as const,
        expires_in: 900,
        openid: "ogs_analytics_user",
      }),
      set: () => {},
      clear: () => {},
    },
  });

  for (let i = 0; i < 20; i++) {
    client.analytics.track(`ev_${i}`, { idx: i });
  }
  assert.equal(client.analytics.pendingCount(), 20);

  // Flush 1 & 2: 500 requeues all 20
  await assert.rejects(() => client.analytics.flush(), (e: unknown) => e instanceof OgsError && e.httpStatus === 500);
  await assert.rejects(() => client.analytics.flush(), (e: unknown) => e instanceof OgsError && e.httpStatus === 500);
  assert.equal(client.analytics.pendingCount(), 20);

  // Flush 3: ev_0 & ev_1 hit 500 (held), ev_2..ev_9 hit 200 (8 accepted), ev_10..ev_19 hit 503 -> MUST requeue ev_0, ev_1 AND ev_10..ev_19 (12 pending)!
  await assert.rejects(() => client.analytics.flush(), (e: unknown) => e instanceof OgsError && e.httpStatus === 503);
  assert.equal(acceptedNames.length, 8);
  assert.equal(client.analytics.pendingCount(), 12);

  // Flush 4: server recovers -> all remaining 12 delivered -> 20/20 total survived!
  const res = await client.analytics.flush();
  assert.equal(res.accepted, 12);
  assert.equal(client.analytics.pendingCount(), 0);
  assert.equal(new Set(acceptedNames).size, 20);
});

test("Wave 9B v2.0.1: Web partner login honors useCookieRefresh: true and cookie refresh returns 200", async () => {
  const seen: Array<{ path: string; body: Record<string, unknown>; credentials?: RequestCredentials; headers: Headers }> = [];
  let issuedCookie = false;
  const mockFetch: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    const headers = new Headers(init?.headers);
    seen.push({ path: url.pathname, body, credentials: init?.credentials, headers });

    if (url.pathname === "/v1/auth/partner/exchange") {
      assert.equal(body.use_cookie, true, "loginWithPartner must send use_cookie: true when useCookieRefresh is enabled");
      assert.equal(init?.credentials, "include", "loginWithPartner must include credentials in cookie mode");
      issuedCookie = true;
      return new Response(
        JSON.stringify({
          access_token: "at_partner_cookie_1",
          refresh_token: "",
          token_type: "Bearer",
          expires_in: 900,
          openid: "ogs_partner_cookie_user",
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Set-Cookie": "ogs_rt=cookie_secret_rt_1; Path=/v1/auth; HttpOnly; Secure; SameSite=Lax",
          },
        },
      );
    }
    if (url.pathname === "/v1/auth/refresh") {
      assert.equal(issuedCookie, true);
      assert.equal(init?.credentials, "include");
      assert.equal(headers.get("x-ogs-client"), "ogsdk");
      assert.equal(body.refresh_token, undefined);
      return new Response(
        JSON.stringify({
          access_token: "at_partner_cookie_2",
          refresh_token: "",
          token_type: "Bearer",
          expires_in: 900,
          openid: "ogs_partner_cookie_user",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://api.example.test",
    appId: "portal-web",
    appKey: "appk_partner_cookie",
    tenantId: "tnt_portal",
    version: "1.0.0",
    useCookieRefresh: true,
    fetchImpl: mockFetch,
  });

  const sess = await client.auth.loginWithPartner("acme-portal", { token: "partner.jwt.cookie" });
  assert.equal(sess.access_token, "at_partner_cookie_1");
  assert.equal(sess.refresh_token, "");

  const refreshed = await client.auth.refreshToken();
  assert.equal(refreshed.access_token, "at_partner_cookie_2");
  assert.equal(seen.length, 2);
});

test("Wave 9B v2.0.1: Web lobby bundle bytes/Blob URL, reload hollow-record recovery, forceStoreUpdate, staged rollout device_id/openid & default prod channel rejection", async () => {
  const otaKey = makeEd25519Keypair();
  const bundleV1 = Buffer.from("PK\x03\x04wave9b-v201-bundle-v1");
  const bundleV2 = Buffer.from("PK\x03\x04wave9b-v201-bundle-v2-upgraded");
  const shaV1 = crypto.createHash("sha256").update(bundleV1).digest("hex");
  const shaV2 = crypto.createHash("sha256").update(bundleV2).digest("hex");

  let mode: "v1" | "v2" | "force_store" | "force_store_tampered" | "dev_channel" = "v1";
  let bundleDownloads = 0;
  const captured: { lastLaunchQuery: URLSearchParams | null } = { lastLaunchQuery: null };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (url.pathname === "/v1/lobby/games/card-demo/launch") {
      captured.lastLaunchQuery = url.searchParams;
      if (mode === "force_store" || mode === "force_store_tampered") {
        const canonV2 = buildOtaCanonicalStringV2({
          tenant_id: "tnt_portal",
          app_id: "portal-global",
          game_slug: "card-demo",
          platform: "web",
          channel: "prod",
          bundle_type: "WEB_BUNDLE_ZIP",
          version: "5.0.0",
          min_native_version: "5.0.0",
          sha256: "",
          size_bytes: 0,
          force_store_update: true,
          store_url: "https://apps.apple.com/app/id999888777",
          pointer_version: 10,
        });
        const sig =
          mode === "force_store"
            ? signEd25519B64(otaKey.privateKey, canonV2)
            : Buffer.alloc(64, 0xaa).toString("base64");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            tenant_id: "tnt_portal",
            app_id: "portal-global",
            game_slug: "card-demo",
            platform: "WEB",
            build_profile: "STORE_SAFE",
            locale: "en",
            launch_mode: "WEB_BUNDLE",
            maintenance: false,
            min_native_version: "5.0.0",
            asset_version: "5.0.0",
            config_hash: "cafebabe00001111",
            metadata: { title: "Card Demo" },
            assets: { cdn_base_url: "https://cdn.example.net" },
            endpoints: { api_url: "https://api.card.example.net" },
            custom_meta: {},
            ota_bundle: {
              release_id: "rel_force_store",
              tenant_id: "tnt_portal",
              app_id: "portal-global",
              game_slug: "card-demo",
              platform: "web",
              channel: "prod",
              bundle_type: "WEB_BUNDLE_ZIP",
              build_profile: "STORE_SAFE",
              version: "5.0.0",
              min_native_version: "5.0.0",
              url: "",
              sha256: "",
              size_bytes: 0,
              rollout_percent: 100,
              mandatory: true,
              force_store_update: true,
              store_url: "https://apps.apple.com/app/id999888777",
              signature_version: 2,
              pointer_version: 10,
              ed25519_key_id: "k1",
              ed25519_sig_v2_b64: sig,
              published_at: "2026-12-26T00:00:00Z",
            },
          }),
        );
        return;
      }

      const isV2 = mode === "v2";
      const channel = mode === "dev_channel" ? "dev" : "prod";
      const ver = mode === "dev_channel" ? "9.9.9" : isV2 ? "1.2.0" : "1.1.0";
      const ptr = mode === "dev_channel" ? 9 : isV2 ? 2 : 1;
      const bodyBuf = isV2 ? bundleV2 : bundleV1;
      const sha = isV2 ? shaV2 : shaV1;
      const canonV2 = buildOtaCanonicalStringV2({
        tenant_id: "tnt_portal",
        app_id: "portal-global",
        game_slug: "card-demo",
        platform: "web",
        channel,
        bundle_type: "WEB_BUNDLE_ZIP",
        version: ver,
        min_native_version: "1.0.0",
        sha256: sha,
        size_bytes: bodyBuf.byteLength,
        force_store_update: false,
        store_url: "",
        pointer_version: ptr,
      });
      const sig = signEd25519B64(otaKey.privateKey, canonV2);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          tenant_id: "tnt_portal",
          app_id: "portal-global",
          game_slug: "card-demo",
          platform: "WEB",
          build_profile: "STORE_SAFE",
          locale: "en",
          launch_mode: "WEB_BUNDLE",
          maintenance: false,
          min_native_version: "1.0.0",
          asset_version: ver,
          config_hash: `hash_${ptr}`,
          metadata: { title: "Card Demo" },
          assets: { cdn_base_url: "https://cdn.example.net" },
          endpoints: { api_url: "https://api.card.example.net", custom_ep: "https://custom.card.example.net" },
          custom_meta: {},
          ota_bundle: {
            release_id: `rel_${ptr}`,
            tenant_id: "tnt_portal",
            app_id: "portal-global",
            game_slug: "card-demo",
            platform: "web",
            channel,
            bundle_type: "WEB_BUNDLE_ZIP",
            build_profile: "STORE_SAFE",
            version: ver,
            min_native_version: "1.0.0",
            url: `${baseUrl}/cdn/${ver}.zip`,
            sha256: sha,
            size_bytes: bodyBuf.byteLength,
            rollout_percent: 50,
            mandatory: false,
            force_store_update: false,
            store_url: "",
            signature_version: 2,
            pointer_version: ptr,
            ed25519_key_id: "k1",
            ed25519_sig_v2_b64: sig,
            published_at: "2026-12-26T00:00:00Z",
          },
        }),
      );
      return;
    }

    if (url.pathname.startsWith("/cdn/")) {
      bundleDownloads += 1;
      const buf = url.pathname.includes("1.2.0") ? bundleV2 : bundleV1;
      res.writeHead(200, { "Content-Type": "application/zip", "Content-Length": String(buf.byteLength) });
      res.end(buf);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  assert(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  // Spy on URL.createObjectURL / URL.revokeObjectURL to prove revocable blob: URL lifecycle.
  const origCreate = URL.createObjectURL;
  const origRevoke = URL.revokeObjectURL;
  const createdUrls: string[] = [];
  const revokedUrls: string[] = [];
  const blobRegistry = new Map<string, Blob>();
  let seq = 0;
  URL.createObjectURL = ((obj: Blob) => {
    const u = `blob:https://ogs.test/${++seq}`;
    createdUrls.push(u);
    blobRegistry.set(u, obj);
    return u;
  }) as typeof URL.createObjectURL;
  URL.revokeObjectURL = ((u: string) => {
    revokedUrls.push(u);
    blobRegistry.delete(u);
  }) as typeof URL.revokeObjectURL;

  try {
    // Persistent metadata storage simulating localStorage across page reloads!
    const persistedMeta = new Map<string, string>();
    const metaStorage = {
      getItem: (k: string) => persistedMeta.get(k) ?? null,
      setItem: (k: string, v: string) => { persistedMeta.set(k, v); },
      removeItem: (k: string) => { persistedMeta.delete(k); },
    };

    const makeClient = () =>
      createStoreSafeClient({
        baseUrl,
        appId: "portal-global",
        tenantId: "tnt_portal",
        appKey: "appk_lobby_v201",
        deviceId: "dev_rollout_d3",
        version: "1.0.0",
        allowInsecureLocalhost: true,
        otaPublicKeys: { k1: otaKey.publicKeyB64 },
        otaStateStorage: metaStorage,
        sessionStore: {
          get: () => ({
            access_token: "at_rollout_1",
            refresh_token: "rt_rollout_1234567890123456",
            token_type: "Bearer" as const,
            expires_in: 900,
            openid: "ogs_player_rollout_1",
          }),
          set: () => {},
          clear: () => {},
        },
      });

    // 1. Sev-3 #7: Default prod prepareGame MUST reject a validly signed dev bundle!
    const clientChannelTest = makeClient();
    mode = "dev_channel";
    await assert.rejects(
      () => clientChannelTest.lobby.prepareGame("card-demo"),
      (err: unknown) => err instanceof OgsOtaVerificationError && err.code === "OTA_SCOPE_MISMATCH",
    );

    // 2. Sev-2 #3 + #5: prepareGame sends device_id & openid, returns blob: URL + readable bytes!
    mode = "v1";
    const client1 = makeClient();
    const prep1 = await client1.lobby.prepareGame("card-demo");
    assert.equal(captured.lastLaunchQuery?.get("device_id"), "dev_rollout_d3");
    assert.equal(captured.lastLaunchQuery?.get("openid"), "ogs_player_rollout_1");
    assert.equal(prep1.fromCache, false);
    assert.equal(prep1.installed, true);
    assert.equal(prep1.forceStoreUpdate, false);
    assert.ok(prep1.localBundlePath?.startsWith("blob:"), `expected blob: URL, got ${prep1.localBundlePath}`);
    assert.equal(prep1.bundlePath, prep1.localBundlePath);
    const cachedBytes = await client1.lobby.readCachedGameBundle("card-demo");
    assert.ok(cachedBytes !== null);
    assert.deepEqual(Buffer.from(cachedBytes), bundleV1);
    const storedBlob = blobRegistry.get(prep1.localBundlePath!);
    assert.ok(storedBlob, "Blob must exist in registry for created blob: URL");
    assert.deepEqual(Buffer.from(await storedBlob.arrayBuffer()), bundleV1);

    // Upgrade revokes old Blob URL!
    mode = "v2";
    const prepV2 = await client1.lobby.prepareGame("card-demo");
    assert.equal(prepV2.installedVersion, "1.2.0");
    assert.ok(revokedUrls.includes(prep1.localBundlePath!), "upgrade must revoke previous Blob URL");
    const cachedBytesV2 = await client1.lobby.readCachedGameBundle("card-demo");
    assert.deepEqual(Buffer.from(cachedBytesV2!), bundleV2);

    // 3. Sev-2 #3 CRITICAL RELOAD BUG: fresh client with persisted otaStateStorage (0 in-memory bytes)
    // MUST omit hollow record in getInstalledGames() and re-download (fromCache: false) with 1 real GET!
    const downloadsBeforeReload = bundleDownloads;
    const reloadedClient = makeClient();
    assert.equal((await reloadedClient.lobby.getInstalledGames()).length, 0, "reloaded store with 0 bytes must omit hollow records");
    const prepAfterReload = await reloadedClient.lobby.prepareGame("card-demo");
    assert.equal(prepAfterReload.fromCache, false, "prepareGame after reload MUST re-download instead of returning hollow fromCache: true");
    assert.equal(bundleDownloads, downloadsBeforeReload + 1, "must perform 1 real bundle GET after reload");
    assert.deepEqual(Buffer.from((await reloadedClient.lobby.readCachedGameBundle("card-demo"))!), bundleV2);

    // clearGameCache revokes the active Blob URL!
    const activeBlobUrl = prepAfterReload.localBundlePath!;
    await reloadedClient.lobby.clearGameCache("card-demo");
    assert.ok(revokedUrls.includes(activeBlobUrl), "clearGameCache must revoke active Blob URL");
    assert.equal(await reloadedClient.lobby.readCachedGameBundle("card-demo"), null);

    // 4. Sev-2 #4: force_store_update: true with empty URL returns typed non-throwing result!
    mode = "force_store";
    const forceCtx = await reloadedClient.lobby.prepareGame("card-demo");
    assert.equal(forceCtx.forceStoreUpdate, true);
    assert.equal(forceCtx.storeUrl, "https://apps.apple.com/app/id999888777");
    assert.equal(forceCtx.installed, false);
    assert.equal(forceCtx.fromCache, false);
    assert.equal(forceCtx.localBundlePath, "");
    assert.equal(forceCtx.bundlePath, "");

    // Tampered signature on force_store_update: true MUST STILL fail closed!
    mode = "force_store_tampered";
    await assert.rejects(
      () => reloadedClient.lobby.prepareGame("card-demo"),
      (err: unknown) => err instanceof OgsOtaVerificationError && err.code === "OTA_ED25519_INVALID",
    );
  } finally {
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
    server.close();
  }
});

test("Wave 9B v2.0.1: Real Unity OgsWebGLBridge.jslib in Node VM forwards CAPTCHA/device headers, blob: bundlePath, forceStoreUpdate, device_id/openid, raw snake_case & $ metacharacters", async () => {
  const jslibPath = resolve(__dirname, "../../unity/Runtime/Core/Plugins/WebGL/OgsWebGLBridge.jslib");
  const jslibSrc = readFileSync(jslibPath, "utf8");
  const otaKey = makeEd25519Keypair();
  const bundleBuf = Buffer.from("PK\x03\x04webgl-bridge-zip-bytes");
  const bundleSha = crypto.createHash("sha256").update(bundleBuf).digest("hex");

  const observed: {
    partnerHeaders: Headers | null;
    partnerBody: Record<string, unknown> | null;
    launchQuery: URLSearchParams | null;
  } = {
    partnerHeaders: null,
    partnerBody: null,
    launchQuery: null,
  };
  let forceStoreMode = false;

  const mockFetch: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    if (url.pathname === "/v1/auth/partner/exchange") {
      observed.partnerHeaders = new Headers(init?.headers);
      observed.partnerBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      // Simulate production adaptive CAPTCHA enforcement: reject unless X-OGS-Captcha-Token is present!
      if (!observed.partnerHeaders.get("x-ogs-captcha-token")) {
        return new Response(JSON.stringify({ code: "CAPTCHA_REQUIRED", message: "captcha required" }), { status: 403 });
      }
      return new Response(
        JSON.stringify({
          access_token: "at_webgl_$&_$1_$$'$$",
          refresh_token: "rt_webgl_1234567890123456",
          token_type: "Bearer",
          expires_in: 900,
          openid: "ogs_webgl_player_1",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.pathname === "/v1/lobby/games/card-demo/launch") {
      observed.launchQuery = url.searchParams;
      const canonV2 = buildOtaCanonicalStringV2({
        tenant_id: "tnt_webgl",
        app_id: "portal-webgl",
        game_slug: "card-demo",
        platform: "web",
        channel: "prod",
        bundle_type: "WEB_BUNDLE_ZIP",
        version: forceStoreMode ? "5.0.0" : "1.1.0",
        min_native_version: forceStoreMode ? "5.0.0" : "1.0.0",
        sha256: forceStoreMode ? "" : bundleSha,
        size_bytes: forceStoreMode ? 0 : bundleBuf.byteLength,
        force_store_update: forceStoreMode,
        store_url: forceStoreMode ? "https://apps.apple.com/app/id555444333" : "",
        pointer_version: forceStoreMode ? 2 : 1,
      });
      const sig = signEd25519B64(otaKey.privateKey, canonV2);
      return new Response(
        JSON.stringify({
          tenant_id: "tnt_webgl",
          app_id: "portal-webgl",
          game_slug: "card-demo",
          platform: "WEB",
          build_profile: "STORE_SAFE",
          locale: "en",
          launch_mode: "WEB_BUNDLE",
          maintenance: false,
          min_native_version: forceStoreMode ? "5.0.0" : "1.0.0",
          asset_version: forceStoreMode ? "5.0.0" : "1.1.0",
          config_hash: "aabbccdd",
          metadata: { title: "Card $& $1 $' $$ Demo" },
          assets: {
            cdn_base_url: "https://cdn.webgl.test",
            custom_asset_key: "val_snake",
          },
          endpoints: {
            api_url: "https://api.webgl.test",
            custom_endpoint: "https://custom.webgl.test",
          },
          custom_meta: {},
          ota_bundle: {
            release_id: forceStoreMode ? "rel_wgl_force" : "rel_wgl_1",
            tenant_id: "tnt_webgl",
            app_id: "portal-webgl",
            game_slug: "card-demo",
            platform: "web",
            channel: "prod",
            bundle_type: "WEB_BUNDLE_ZIP",
            build_profile: "STORE_SAFE",
            version: forceStoreMode ? "5.0.0" : "1.1.0",
            min_native_version: forceStoreMode ? "5.0.0" : "1.0.0",
            url: forceStoreMode ? "" : "https://cdn.webgl.test/card-1.1.0.zip",
            sha256: forceStoreMode ? "" : bundleSha,
            size_bytes: forceStoreMode ? 0 : bundleBuf.byteLength,
            rollout_percent: 100,
            mandatory: forceStoreMode,
            force_store_update: forceStoreMode,
            store_url: forceStoreMode ? "https://apps.apple.com/app/id555444333" : "",
            signature_version: 2,
            pointer_version: forceStoreMode ? 2 : 1,
            ed25519_key_id: "k1",
            ed25519_sig_v2_b64: sig,
            published_at: "2026-12-26T00:00:00Z",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.pathname === "/card-1.1.0.zip") {
      return new Response(bundleBuf, {
        status: 200,
        headers: { "Content-Type": "application/zip", "Content-Length": String(bundleBuf.byteLength) },
      });
    }
    return new Response("not found", { status: 404 });
  };

  // Boot the real Emscripten jslib inside a Node VM wired to the real StoreSafe global bridge!
  const mem = new Map<number, string>();
  let nextPtr = 1;
  const pendingCallbacks = new Map<string, (env: Record<string, unknown>) => void>();
  const libObj: Record<string, unknown> = {};
  const bridgeWindow: Record<string, unknown> = {};
  const webBridge = createGlobalOgsBridge();
  // Inject deterministic mockFetch into init()!
  const origInit = webBridge.init.bind(webBridge);
  const patchedBridge = {
    ...webBridge,
    init: (cfg: Record<string, unknown>) =>
      origInit({
        ...cfg,
        fetchImpl: mockFetch,
        otaPublicKeys: { k1: otaKey.publicKeyB64 },
      } as unknown as Parameters<typeof origInit>[0]),
  };
  attachWindowOgsGlobal(patchedBridge as typeof webBridge, bridgeWindow);

  const sandbox: Record<string, unknown> = {
    window: bridgeWindow,
    LibraryManager: { library: libObj },
    mergeInto: (_target: Record<string, unknown>, src: Record<string, unknown>) => {
      for (const [k, v] of Object.entries(src)) {
        libObj[k] = v;
        if (k.startsWith("$")) {
          sandbox[k.slice(1)] = v;
        } else {
          sandbox[k] = v;
        }
      }
    },
    UTF8ToString: (ptr: number) => mem.get(ptr) ?? "",
    lengthBytesUTF8: (s: string) => Buffer.byteLength(s, "utf8"),
    _malloc: () => nextPtr++,
    stringToUTF8: (s: string, ptr: number) => { mem.set(ptr, s); },
    SendMessage: (_go: string, _cb: string, rawJson: string) => {
      const parsed = JSON.parse(rawJson) as Record<string, unknown>;
      const reqId = String(parsed.request_id ?? "");
      const resolveFn = pendingCallbacks.get(reqId);
      if (resolveFn) {
        pendingCallbacks.delete(reqId);
        resolveFn(parsed);
      }
    },
    Promise,
    JSON,
    Object,
    Array,
    Error,
    Boolean,
    String,
    Number,
    Uint8Array,
    URL,
    Blob,
  };
  vm.runInNewContext(jslibSrc, sandbox);

  const alloc = (s: string): number => {
    const p = nextPtr++;
    mem.set(p, s);
    return p;
  };
  const invokeJslib = (method: string, payload: Record<string, unknown>) =>
    new Promise<Record<string, unknown>>((resolveCb) => {
      const reqId = `req_${nextPtr++}`;
      pendingCallbacks.set(reqId, resolveCb);
      (sandbox.OgsWebGL_InvokeAsync as (...args: number[]) => void)(
        alloc(reqId),
        alloc(method),
        alloc(JSON.stringify(payload)),
        alloc("OgsGameObject"),
        alloc("OnOgsWebGLCallback"),
      );
    });

  // 1. Initialize via OgsWebGL_Init
  const initPtr = (sandbox.OgsWebGL_Init as (ptr: number) => number)(
    alloc(
      JSON.stringify({
        base_url: "https://api.webgl.test",
        app_id: "portal-webgl",
        app_key: "appk_webgl_1",
        tenant_id: "tnt_webgl",
        device_id: "dev_webgl_01",
        version: "1.0.0",
        build_profile: "STORE_SAFE",
      }),
    ),
  );
  const initEnv = JSON.parse(mem.get(initPtr) ?? "{}") as { ok: boolean };
  assert.equal(initEnv.ok, true);

  // 2. Sev-2 #1: loginWithPartner via jslib MUST send X-OGS-Captcha-Token, X-OGS-Captcha-Provider, X-OGS-Device-Proof, and device_id!
  const partnerEnv = await invokeJslib("loginWithPartner", {
    partner_slug: "acme-portal",
    token: "partner.jwt.webgl",
    captcha_provider: "altcha",
    captcha_token: "solved_altcha_tok_123",
    device_proof: "dev_webgl_01.1766500000.nonce1.sig1",
    device_id: "dev_webgl_01",
  });
  assert.equal(partnerEnv.ok, true, `WebGL partner login failed: ${JSON.stringify(partnerEnv)}`);
  assert.equal(observed.partnerHeaders?.get("x-ogs-captcha-provider"), "altcha");
  assert.equal(observed.partnerHeaders?.get("x-ogs-captcha-token"), "solved_altcha_tok_123");
  assert.equal(observed.partnerHeaders?.get("x-ogs-device-proof"), "dev_webgl_01.1766500000.nonce1.sig1");
  assert.equal(observed.partnerBody?.device_id, "dev_webgl_01");
  // Verify $ metacharacters survived jslib serialization untouched!
  assert.equal((partnerEnv.data as Record<string, unknown>).access_token, "at_webgl_$&_$1_$$'$$");

  // 3. Sev-2 #3 + #5 + Sev-3 #10: lobbyPrepareGame forwards device_id & openid, returns usable blob: path without bundleBytes JSON bloat, and preserves nested snake_case raw!
  const prepEnv = await invokeJslib("lobbyPrepareGame", {
    game_slug: "card-demo",
    platform: "WEB",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    native_version: "1.0.0",
  });
  assert.equal(prepEnv.ok, true, `WebGL lobbyPrepareGame failed: ${JSON.stringify(prepEnv)}`);
  assert.equal(observed.launchQuery?.get("device_id"), "dev_webgl_01");
  assert.equal(observed.launchQuery?.get("openid"), "ogs_webgl_player_1");
  const prepData = prepEnv.data as Record<string, unknown>;
  assert.equal(prepData.bundleBytes, undefined, "jslib must omit raw Uint8Array bundleBytes from JSON envelope");
  assert.ok(String(prepData.localBundlePath).startsWith("blob:"), `expected blob: URL, got ${String(prepData.localBundlePath)}`);
  const endpointsObj = prepData.endpoints as Record<string, unknown>;
  const endpointsRaw = endpointsObj.raw as Record<string, unknown>;
  assert.equal(endpointsRaw.api_url, "https://api.webgl.test");
  assert.equal(endpointsRaw.custom_endpoint, "https://custom.webgl.test");
  const assetsObj = prepData.assets as Record<string, unknown>;
  const assetsRaw = assetsObj.raw as Record<string, unknown>;
  assert.equal(assetsRaw.cdn_base_url, "https://cdn.webgl.test");
  assert.equal(assetsRaw.custom_asset_key, "val_snake");

  // Clear cache cleanly via jslib
  const clearEnv = await invokeJslib("lobbyClearGameCache", { game_slug: "card-demo" });
  assert.equal(clearEnv.ok, true);

  // 4. Sev-2 #4: forceStoreUpdate returns cleanly via jslib without throwing!
  forceStoreMode = true;
  const forceEnv = await invokeJslib("lobbyPrepareGame", {
    game_slug: "card-demo",
    platform: "WEB",
    channel: "prod",
    bundle_type: "WEB_BUNDLE_ZIP",
    native_version: "1.0.0",
  });
  assert.equal(forceEnv.ok, true, `WebGL forceStoreUpdate failed: ${JSON.stringify(forceEnv)}`);
  const forceData = forceEnv.data as Record<string, unknown>;
  assert.equal(forceData.forceStoreUpdate, true);
  assert.equal(forceData.storeUrl, "https://apps.apple.com/app/id555444333");
  assert.equal(forceData.installed, false);
  assert.equal(forceData.localBundlePath, "");
});

test("Wave 9B v2.0.1 R2: prepareGame enforces STORE_SAFE store_url allowlist on force_store_update and allows WEB_PORTAL_MINIAPP + empty web store_url", async () => {
  const otaKey = makeEd25519Keypair();
  let currentStoreUrl = "https://evil-sideload.example.net/get/store.html";
  let currentProfile: "STORE_SAFE" | "WEB_PORTAL_MINIAPP" = "STORE_SAFE";

  const mockFetch: typeof fetch = async (input) => {
    const url = new URL(String(input));
    if (url.pathname === "/v1/lobby/games/card-demo/launch") {
      const canonV2 = buildOtaCanonicalStringV2({
        tenant_id: "tnt_portal",
        app_id: "portal-r2",
        game_slug: "card-demo",
        platform: "web",
        channel: "prod",
        bundle_type: "WEB_BUNDLE_ZIP",
        version: "5.0.0",
        min_native_version: "5.0.0",
        sha256: "",
        size_bytes: 0,
        force_store_update: true,
        store_url: currentStoreUrl,
        pointer_version: 11,
      });
      const sig = signEd25519B64(otaKey.privateKey, canonV2);
      return new Response(
        JSON.stringify({
          tenant_id: "tnt_portal",
          app_id: "portal-r2",
          game_slug: "card-demo",
          platform: "WEB",
          build_profile: currentProfile,
          locale: "en",
          launch_mode: "WEB_BUNDLE",
          maintenance: false,
          min_native_version: "5.0.0",
          asset_version: "5.0.0",
          config_hash: "r2hash",
          metadata: { title: "Card Demo" },
          assets: {},
          endpoints: { api_url: "https://api.card.example.net" },
          custom_meta: {},
          ota_bundle: {
            release_id: "rel_r2_fs",
            tenant_id: "tnt_portal",
            app_id: "portal-r2",
            game_slug: "card-demo",
            platform: "web",
            channel: "prod",
            bundle_type: "WEB_BUNDLE_ZIP",
            build_profile: currentProfile,
            version: "5.0.0",
            min_native_version: "5.0.0",
            url: "",
            sha256: "",
            size_bytes: 0,
            rollout_percent: 100,
            mandatory: true,
            force_store_update: true,
            store_url: currentStoreUrl,
            signature_version: 2,
            pointer_version: 11,
            ed25519_key_id: "k1",
            ed25519_sig_v2_b64: sig,
            published_at: "2026-12-26T00:00:00Z",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ accepted: true }), { status: 200 });
  };

  const safeClient = createStoreSafeClient({
    baseUrl: "https://api.example.test",
    appId: "portal-r2",
    appKey: "appk_r2_valid",
    tenantId: "tnt_portal",
    version: "1.0.0",
    otaPublicKeys: { k1: otaKey.publicKeyB64 },
    fetchImpl: mockFetch,
  });

  // 1. Signed untrusted sideload store_url MUST be rejected on STORE_SAFE!
  currentProfile = "STORE_SAFE";
  currentStoreUrl = "https://evil-sideload.example.net/get/store.html";
  await assert.rejects(
    () => safeClient.lobby.prepareGame("card-demo"),
    (err: unknown) => err instanceof OgsPolicyError && err.code === "OGS_PROFILE_POLICY_DENIED",
  );

  // 2. Official App Store URL MUST pass on STORE_SAFE!
  currentStoreUrl = "https://apps.apple.com/app/id999888777";
  const officialRes = await safeClient.lobby.prepareGame("card-demo");
  assert.equal(officialRes.forceStoreUpdate, true);
  assert.equal(officialRes.storeUrl, "https://apps.apple.com/app/id999888777");

  // 3. Empty store_url (platform=web) MUST remain allowed on STORE_SAFE!
  currentStoreUrl = "";
  const webEmptyRes = await safeClient.lobby.prepareGame("card-demo");
  assert.equal(webEmptyRes.forceStoreUpdate, true);
  assert.equal(webEmptyRes.storeUrl, "");

  // 4. WEB_PORTAL_MINIAPP allows non-store HTTPS store_url!
  const portalClient = createWebPortalMiniAppClient({
    baseUrl: "https://api.example.test",
    appId: "portal-r2",
    appKey: "appk_r2_valid",
    tenantId: "tnt_portal",
    version: "1.0.0",
    otaPublicKeys: { k1: otaKey.publicKeyB64 },
    fetchImpl: mockFetch,
  });
  currentProfile = "WEB_PORTAL_MINIAPP";
  currentStoreUrl = "https://evil-sideload.example.net/get/store.html";
  const portalRes = await portalClient.lobby.prepareGame("card-demo");
  assert.equal(portalRes.forceStoreUpdate, true);
  assert.equal(portalRes.storeUrl, "https://evil-sideload.example.net/get/store.html");
});

test("Wave 9B v2.0.1 R2: custom lobbyCacheStore preserves returned localBundlePath across fresh & cached prepareGame", async () => {
  const otaKey = makeEd25519Keypair();
  const bundleBuf = Buffer.from("PK\x03\x04custom-opfs-store-bundle");
  const sha = crypto.createHash("sha256").update(bundleBuf).digest("hex");
  let downloads = 0;

  const mockFetch: typeof fetch = async (input) => {
    const url = new URL(String(input));
    if (url.pathname === "/v1/lobby/games/card-demo/launch") {
      const canonV2 = buildOtaCanonicalStringV2({
        tenant_id: "tnt_portal",
        app_id: "portal-custom-cache",
        game_slug: "card-demo",
        platform: "web",
        channel: "prod",
        bundle_type: "WEB_BUNDLE_ZIP",
        version: "1.1.0",
        min_native_version: "1.0.0",
        sha256: sha,
        size_bytes: bundleBuf.byteLength,
        force_store_update: false,
        store_url: "",
        pointer_version: 3,
      });
      const sig = signEd25519B64(otaKey.privateKey, canonV2);
      return new Response(
        JSON.stringify({
          tenant_id: "tnt_portal",
          app_id: "portal-custom-cache",
          game_slug: "card-demo",
          platform: "WEB",
          build_profile: "STORE_SAFE",
          locale: "en",
          launch_mode: "WEB_BUNDLE",
          maintenance: false,
          min_native_version: "1.0.0",
          asset_version: "1.1.0",
          config_hash: "cc3",
          metadata: { title: "Card Demo" },
          assets: {},
          endpoints: { api_url: "https://api.card.example.net" },
          custom_meta: {},
          ota_bundle: {
            release_id: "rel_cc3",
            tenant_id: "tnt_portal",
            app_id: "portal-custom-cache",
            game_slug: "card-demo",
            platform: "web",
            channel: "prod",
            bundle_type: "WEB_BUNDLE_ZIP",
            build_profile: "STORE_SAFE",
            version: "1.1.0",
            min_native_version: "1.0.0",
            url: "https://cdn.example.net/card-1.1.0.zip",
            sha256: sha,
            size_bytes: bundleBuf.byteLength,
            rollout_percent: 100,
            mandatory: false,
            force_store_update: false,
            store_url: "",
            signature_version: 2,
            pointer_version: 3,
            ed25519_key_id: "k1",
            ed25519_sig_v2_b64: sig,
            published_at: "2026-12-26T00:00:00Z",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.pathname === "/card-1.1.0.zip") {
      downloads += 1;
      return new Response(bundleBuf, {
        status: 200,
        headers: { "Content-Type": "application/zip", "Content-Length": String(bundleBuf.byteLength) },
      });
    }
    return new Response(JSON.stringify({ accepted: true }), { status: 200 });
  };

  // Custom OPFS-like cache store that stores `record` verbatim (verifying record.localBundlePath is non-empty!)
  // and returns its own custom path from saveBundle.
  const storedRecords = new Map<string, import("../src/profiles/store-safe/index.ts").InstalledGameRecord>();
  const storedBytes = new Map<string, Uint8Array>();
  let observedRecordPath = "";
  const customStore: import("../src/profiles/store-safe/index.ts").OgsLobbyCacheStore = {
    getRecord: (appId, slug) => storedRecords.get(`${appId}:${slug}`) ?? null,
    listRecords: (appId) => [...storedRecords.values()].filter((r) => r.appId === appId),
    saveBundle: (appId, slug, record, bytes) => {
      observedRecordPath = record.localBundlePath;
      storedRecords.set(`${appId}:${slug}`, record);
      storedBytes.set(`${appId}:${slug}`, new Uint8Array(bytes));
      return `opfs://games/${slug}/${record.version}.zip`;
    },
    getBundleBytes: (appId, slug) => storedBytes.get(`${appId}:${slug}`) ?? null,
    deleteGame: (appId, slug) => {
      storedRecords.delete(`${appId}:${slug}`);
      storedBytes.delete(`${appId}:${slug}`);
    },
  };

  const client = createStoreSafeClient({
    baseUrl: "https://api.example.test",
    appId: "portal-custom-cache",
    appKey: "appk_cc_valid",
    tenantId: "tnt_portal",
    version: "1.0.0",
    otaPublicKeys: { k1: otaKey.publicKeyB64 },
    lobbyCacheStore: customStore,
    fetchImpl: mockFetch,
  });

  const first = await client.lobby.prepareGame("card-demo");
  assert.equal(downloads, 1);
  assert.equal(first.fromCache, false);
  assert.equal(observedRecordPath, "ogs-cache://portal-custom-cache/card-demo/1.1.0");
  assert.equal(first.localBundlePath, "opfs://games/card-demo/1.1.0.zip");
  assert.equal(first.bundlePath, "opfs://games/card-demo/1.1.0.zip");

  const second = await client.lobby.prepareGame("card-demo");
  assert.equal(downloads, 1, "second call must serve from custom cache without re-downloading");
  assert.equal(second.fromCache, true);
  assert.equal(second.localBundlePath, "opfs://games/card-demo/1.1.0.zip");
  assert.equal(second.bundlePath, "opfs://games/card-demo/1.1.0.zip");
});

test("Wave 10B R3 nit: prepareGame preserves custom lobbyCacheStore localBundlePath when server omits ota_bundle", async () => {
  const storedRecords = new Map<string, import("../src/profiles/store-safe/index.ts").InstalledGameRecord>();
  storedRecords.set("portal-omit-ota:card-demo", {
    appId: "portal-omit-ota",
    gameSlug: "card-demo",
    version: "1.1.0",
    sha256: "a".repeat(64),
    sizeBytes: 128,
    pointerVersion: 3,
    installedAt: "2026-12-26T00:00:00Z",
    localBundlePath: "opfs://custom-store/card-demo/1.1.0.zip",
  });

  const customStore: import("../src/profiles/store-safe/index.ts").OgsLobbyCacheStore = {
    getRecord: (appId, slug) => storedRecords.get(`${appId}:${slug}`) ?? null,
    listRecords: (appId) => [...storedRecords.values()].filter((r) => r.appId === appId),
    saveBundle: (_appId, _slug, record) => record.localBundlePath,
    getBundleBytes: () => new Uint8Array([1, 2, 3]),
    deleteGame: (appId, slug) => {
      storedRecords.delete(`${appId}:${slug}`);
    },
  };

  const mockFetch: typeof fetch = async (input) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    if (url.pathname === "/v1/lobby/games/card-demo/launch") {
      return new Response(
        JSON.stringify({
          game_slug: "card-demo",
          platform: "WEB",
          build_profile: "STORE_SAFE",
          locale: "en",
          launch_mode: "WEB_BUNDLE",
          maintenance: false,
          min_native_version: "1.0.0",
          asset_version: "1.1.0",
          config_hash: "omit1",
          metadata: { title: "Card Demo" },
          assets: {},
          endpoints: { api_url: "https://api.card.example.net" },
          custom_meta: {},
          // Server omits ota_bundle because client is already on current version.
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ accepted: true }), { status: 200 });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://api.example.test",
    appId: "portal-omit-ota",
    appKey: "appk_omit_valid",
    tenantId: "tnt_portal",
    version: "1.0.0",
    lobbyCacheStore: customStore,
    fetchImpl: mockFetch,
  });

  const res = await client.lobby.prepareGame("card-demo");
  assert.equal(res.fromCache, true);
  assert.equal(res.localBundlePath, "opfs://custom-store/card-demo/1.1.0.zip");
  assert.equal(res.bundlePath, "opfs://custom-store/card-demo/1.1.0.zip");
});
