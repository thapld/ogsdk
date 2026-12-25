import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildOtaCanonicalString,
  buildOtaCanonicalStringV2,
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
