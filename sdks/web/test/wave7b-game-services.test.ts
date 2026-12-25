import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import {
  OgsPolicyError,
  OgsSaveRevisionConflictError,
  createGlobalOgsBridge as createStoreSafeBridge,
  createStoreSafeClient,
} from "../src/profiles/store-safe/index.ts";
import {
  createGlobalOgsBridge as createWebBridge,
  createWebPortalMiniAppClient,
} from "../src/profiles/web-portal-miniapp/index.ts";

function jsonResponse(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "X-OGS-Server-Time": String(Math.floor(Date.now() / 1000)),
    ...headers,
  });
  res.end(JSON.stringify(body));
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const text = Buffer.concat(chunks).toString("utf-8").trim();
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

test("Wave 7B Web SDK: all 14 ergonomic namespaces against live HTTP server", async () => {
  const saves = new Map<
    string,
    {
      slot_key: string;
      revision: number;
      payload: Record<string, unknown>;
      payload_sha256: string;
      size_bytes: number;
      updated_at: string;
    }
  >();
  let profileDisplayName = "Player One";
  let profileLocale = "en";
  let mailReadAt: string | undefined;
  let mailClaimedAt: string | undefined;
  let bestScore = 0;
  const analyticsBatches: Array<Array<Record<string, unknown>>> = [];
  const catalogQueries: Array<string> = [];
  let manifestFetches = 0;

  let baseUrl = "";
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", baseUrl);
    const method = req.method ?? "GET";
    const auth = req.headers.authorization;

    if (method === "POST" && url.pathname === "/v1/auth/guest") {
      return jsonResponse(res, 200, {
        access_token: "at_w7b_live_001",
        refresh_token: "rt_w7b_live_001_1234567890",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_player_w7b",
      });
    }

    if (method === "GET" && url.pathname === "/v1/runtime-config") {
      return jsonResponse(
        res,
        200,
        {
          tenantId: "tnt_demo",
          appId: "demo_web",
          configHash: "0123456789abcdef0123456789abcdef",
          buildProfile: url.searchParams.get("buildProfile") ?? "STORE_SAFE",
          authMethods: ["GUEST", "PASSKEY"],
          paymentPolicy: {
            allowedMethods: ["APPLE_IAP", "GOOGLE_IAP", "VNPAY"],
            walletOwnershipMode: "OGS_MANAGED_WALLET",
          },
          adPlacements: [{ placementId: "rewarded_main", network: "ADMOB", dailyCap: 5 }],
          manifestUrls: {
            i18n: `${baseUrl}/cdn/i18n/en.json?v=12345678`,
            fonts: `${baseUrl}/cdn/fonts.json?v=12345678`,
            art: `${baseUrl}/cdn/art.json?v=12345678`,
            audio: `${baseUrl}/cdn/audio.json?v=12345678`,
          },
          maintenance: false,
          minVersion: "1.0.0",
          forceUpdate: false,
          featureFlags: {
            season_live: true,
            banner_text: "Wave 7B Live",
            max_energy: 120,
          },
        },
        { ETag: '"cfg-w7b-1"' },
      );
    }

    if (method === "GET" && url.pathname === "/v1/manifest/demo-game") {
      manifestFetches += 1;
      if (req.headers["if-none-match"] === '"man-w7b-1"') {
        res.writeHead(304);
        res.end();
        return;
      }
      const loc = url.searchParams.get("locale") ?? "en";
      return jsonResponse(
        res,
        200,
        {
          game_slug: "demo-game",
          tenant_id: "tnt_demo",
          locale: loc,
          config_hash: "0123456789abcdef0123456789abcdef",
          fonts: [
            {
              family: "BeVietnamPro",
              url: `${baseUrl}/cdn/fonts/bevietnam.woff2?v=abcdef12`,
              sha256: "a".repeat(64),
            },
          ],
          i18n: `${baseUrl}/cdn/i18n/${loc}.json?v=abcdef12`,
          art: {
            hero_banner: `${baseUrl}/cdn/art/hero.webp?v=abcdef12`,
          },
          audio: {
            bgm_lobby: `${baseUrl}/cdn/audio/bgm.ogg?v=abcdef12`,
          },
          skus: [{ sku_id: "gem_100", currency: "USD", price_dec: "0.99" }],
        },
        { ETag: '"man-w7b-1"' },
      );
    }

    if (method === "GET" && url.pathname.startsWith("/cdn/i18n/")) {
      return jsonResponse(res, 200, {
        play_now: "Play Now",
        shop_title: "Treasure Shop",
      });
    }

    // All Game Services routes below require Bearer JWT
    if (auth !== "Bearer at_w7b_live_001") {
      return jsonResponse(res, 401, { code: "UNAUTHORIZED", message: "missing bearer" });
    }

    // 2. players
    if (method === "GET" && url.pathname === "/v1/player/profile") {
      return jsonResponse(res, 200, {
        openid: "ogs_player_w7b",
        tenant_id: "tnt_demo",
        app_id: "demo_web",
        display_name: profileDisplayName,
        avatar_url: "https://cdn.your-domain.com/avatars/p1.png",
        locale: profileLocale,
        linked_providers: ["GUEST"],
        mfa_enabled: false,
        roles: [
          {
            app_id: "demo_web",
            server_id: "s1",
            server_name: "Alpha",
            role_id: "r1",
            role_name: "Knight",
            role_level: 25,
            vip_level: 2,
          },
        ],
        balances: [{ currency: "GEM", balance_dec: "250.50" }],
      });
    }
    if (method === "PUT" && url.pathname === "/v1/player/profile") {
      const body = await readJsonBody(req);
      if (typeof body.display_name === "string") profileDisplayName = body.display_name;
      if (typeof body.locale === "string") profileLocale = body.locale;
      return jsonResponse(res, 200, {
        openid: "ogs_player_w7b",
        tenant_id: "tnt_demo",
        app_id: "demo_web",
        display_name: profileDisplayName,
        avatar_url: String(body.avatar_url ?? "https://cdn.your-domain.com/avatars/p1.png"),
        locale: profileLocale,
        linked_providers: ["GUEST"],
        mfa_enabled: false,
        roles: [],
        balances: [{ currency: "GEM", balance_dec: "250.50" }],
      });
    }
    if (method === "POST" && url.pathname === "/v1/player/role") {
      return jsonResponse(res, 200, { recorded: true });
    }
    if (method === "GET" && url.pathname === "/v1/player/roles") {
      return jsonResponse(res, 200, {
        openid: "ogs_player_w7b",
        app_id: "demo_web",
        roles: [
          {
            app_id: "demo_web",
            server_id: "s1",
            server_name: "Alpha",
            role_id: "r1",
            role_name: "Knight",
            role_level: 25,
            vip_level: 2,
          },
        ],
      });
    }

    // 3. saves
    if (method === "GET" && url.pathname === "/v1/saves") {
      const slots = Array.from(saves.values()).map((s) => ({
        slot_key: s.slot_key,
        revision: s.revision,
        payload_sha256: s.payload_sha256,
        size_bytes: s.size_bytes,
        updated_at: s.updated_at,
      }));
      return jsonResponse(res, 200, { slots });
    }
    if (url.pathname.startsWith("/v1/saves/")) {
      const slotKey = decodeURIComponent(url.pathname.slice("/v1/saves/".length));
      if (method === "GET") {
        const slot = saves.get(slotKey);
        if (!slot) return jsonResponse(res, 404, { code: "NOT_FOUND", message: "save not found" });
        return jsonResponse(res, 200, slot);
      }
      if (method === "PUT") {
        const body = await readJsonBody(req);
        const existing = saves.get(slotKey);
        const expRev = body.expected_revision as number | undefined;
        if (existing && expRev !== undefined && expRev !== existing.revision) {
          return jsonResponse(res, 409, {
            code: "SAVE_REVISION_CONFLICT",
            message: "expected_revision mismatch",
            current: existing,
          });
        }
        const payload = body.payload as Record<string, unknown>;
        const next = {
          slot_key: slotKey,
          revision: (existing?.revision ?? 0) + 1,
          payload,
          payload_sha256: "b".repeat(64),
          size_bytes: JSON.stringify(payload).length,
          updated_at: "2026-12-25T10:00:00Z",
        };
        saves.set(slotKey, next);
        return jsonResponse(res, 200, next);
      }
      if (method === "DELETE") {
        if (!saves.delete(slotKey)) {
          return jsonResponse(res, 404, { code: "NOT_FOUND", message: "save not found" });
        }
        res.writeHead(204);
        res.end();
        return;
      }
    }

    // 4. catalog
    if (method === "GET" && url.pathname === "/v1/catalog/items") {
      const bp = url.searchParams.get("buildProfile") ?? "STORE_SAFE";
      catalogQueries.push(bp);
      return jsonResponse(res, 200, {
        build_profile: bp,
        locale: url.searchParams.get("locale") ?? "en",
        items: [
          {
            offer_id: "starter_pack",
            sku_id: "gem_100",
            title: "Starter Pack",
            art_slot: "offer_starter",
            currency: "USD",
            price_dec: "0.99",
            tags: ["featured"],
            rewards: [
              { type: "CURRENCY", currency: "GEM", amount_dec: "100" },
              { type: "ITEM", item_id: "sword_01", quantity: 1 },
            ],
            max_per_user: 1,
            store_safe: true,
          },
        ],
      });
    }

    // 5. iap & 6. ads
    if (method === "POST" && url.pathname === "/v1/billing/checkout-sheet") {
      return jsonResponse(res, 200, {
        sku_id: "gem_100",
        currency: "USD",
        price_dec: "0.99",
        build_profile: "STORE_SAFE",
        methods: [
          { provider: "APPLE_IAP", display_name: "Apple IAP", flow_type: "STORE_IAP" },
          { provider: "VNPAY", display_name: "VNPay", flow_type: "REDIRECT_WEBVIEW" },
        ],
      });
    }
    if (method === "POST" && url.pathname === "/v1/ads/intents") {
      return jsonResponse(res, 201, {
        intent_id: "ad_int_01",
        placement_id: "rewarded_main",
        expires_at: "2026-12-25T11:00:00Z",
      });
    }

    // 7. liveops
    if (method === "GET" && url.pathname === "/v1/liveops/offers") {
      const bp = url.searchParams.get("buildProfile") ?? "STORE_SAFE";
      return jsonResponse(res, 200, {
        build_profile: bp,
        locale: url.searchParams.get("locale") ?? "en",
        offers: [
          {
            offer_id: "weekend_bundle",
            title: "Weekend Bundle",
            currency: "USD",
            price_dec: "4.99",
            tags: ["liveops"],
            rewards: [{ type: "CURRENCY", currency: "GEM", amount_dec: "500" }],
            max_per_user: 2,
            store_safe: true,
          },
        ],
        checkin: {
          cycle_key: "2026-12",
          days: [{ day: 1, rewards: [{ type: "CURRENCY", currency: "GOLD", amount_dec: "100" }] }],
          claimed_days: [],
          current_streak: 0,
          can_claim_today: true,
          next_day: 1,
        },
      });
    }
    if (method === "POST" && url.pathname === "/v1/liveops/checkin/claim") {
      const body = await readJsonBody(req);
      return jsonResponse(res, 200, {
        cycle_key: String(body.cycle_key ?? "2026-12"),
        day: Number(body.day),
        streak_count: 1,
        rewards: [{ type: "CURRENCY", currency: "GOLD", amount_dec: "100" }],
        ledger_tx_id: "tx_checkin_01",
        claimed_at: "2026-12-25T10:01:00Z",
      });
    }
    if (method === "POST" && url.pathname === "/v1/liveops/promo/redeem") {
      return jsonResponse(res, 200, {
        redemption_id: "red_01",
        code_prefix: "WELC",
        rewards: [{ type: "ITEM", item_id: "skin_gold", quantity: 1 }],
        ledger_tx_id: "tx_promo_01",
        redeemed_at: "2026-12-25T10:02:00Z",
      });
    }

    // 8. mail
    if (method === "GET" && url.pathname === "/v1/mail") {
      return jsonResponse(res, 200, {
        items: [
          {
            mail_id: "mail_01",
            tenant_id: "tnt_demo",
            app_id: "demo_web",
            openid: "ogs_player_w7b",
            title: "Welcome Gift",
            body: "Enjoy 50 Gems!",
            attachments: [{ type: "CURRENCY", currency: "GEM", amount_dec: "50" }],
            read_at: mailReadAt,
            claimed_at: mailClaimedAt,
            created_at: "2026-12-25T09:00:00Z",
          },
        ],
      });
    }
    if (method === "POST" && url.pathname === "/v1/mail/mail_01/read") {
      mailReadAt = "2026-12-25T10:03:00Z";
      return jsonResponse(res, 200, {
        mail_id: "mail_01",
        tenant_id: "tnt_demo",
        app_id: "demo_web",
        openid: "ogs_player_w7b",
        title: "Welcome Gift",
        body: "Enjoy 50 Gems!",
        attachments: [{ type: "CURRENCY", currency: "GEM", amount_dec: "50" }],
        read_at: mailReadAt,
        created_at: "2026-12-25T09:00:00Z",
      });
    }
    if (method === "POST" && url.pathname === "/v1/mail/mail_01/claim") {
      mailClaimedAt = "2026-12-25T10:04:00Z";
      return jsonResponse(res, 200, {
        mail_id: "mail_01",
        claimed_at: mailClaimedAt,
        rewards: [{ type: "CURRENCY", currency: "GEM", amount_dec: "50" }],
        ledger_tx_id: "tx_mail_01",
      });
    }

    // 9. leaderboards
    if (method === "POST" && url.pathname === "/v1/leaderboards/weekly_high/submit") {
      const body = await readJsonBody(req);
      const score = Number(body.score);
      const improved = score > bestScore;
      if (improved) bestScore = score;
      return jsonResponse(res, 200, {
        board_key: "weekly_high",
        season_id: String(body.season_id ?? "S1"),
        accepted: true,
        best_score: bestScore,
        improved,
        rank: 1,
      });
    }
    if (method === "GET" && url.pathname === "/v1/leaderboards/weekly_high") {
      return jsonResponse(res, 200, {
        board_key: "weekly_high",
        season_id: url.searchParams.get("season") ?? "S1",
        entries: [
          {
            rank: 1,
            openid: "ogs_player_w7b",
            display_name: profileDisplayName,
            score: bestScore,
            duration_sec: 120,
            submitted_at: "2026-12-25T10:05:00Z",
          },
        ],
        me: { rank: 1, score: bestScore, total_players: 42 },
      });
    }

    // 13. analytics
    if (method === "POST" && url.pathname === "/v1/analytics/events") {
      const body = await readJsonBody(req);
      const evs = (body.events as Array<Record<string, unknown>>) ?? [];
      analyticsBatches.push(evs);
      return jsonResponse(res, 202, { accepted: evs.length });
    }

    return jsonResponse(res, 404, { code: "NOT_FOUND", message: `unhandled ${method} ${url.pathname}` });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  baseUrl = `http://127.0.0.1:${port}`;

  try {
    const sdk = createStoreSafeClient({
      baseUrl,
      appId: "demo_web",
      gameSlug: "demo-game",
      appKey: "ogs_w7b_test_key_01",
      tenantId: "tnt_demo",
      version: "1.2.0",
      allowInsecureLocalhost: true,
    });

    // 1. auth
    const session = await sdk.auth.loginGuest({ device_id_hash: "w7b_web_device_hash_0001" });
    assert.equal(session.openid, "ogs_player_w7b");

    // 14. config
    await sdk.config.fetchRuntimeConfig();
    assert.equal(sdk.config.getFlagBool("season_live"), true);
    assert.equal(sdk.config.getFlagString("banner_text"), "Wave 7B Live");
    assert.equal(sdk.config.getFlagInt("max_energy"), 120);
    assert.equal(sdk.config.getPublicFlags().season_live, true);

    // 2. players
    const prof1 = await sdk.players.getProfile();
    assert.equal(prof1.display_name, "Player One");
    assert.equal(prof1.balances[0].balance_dec, "250.50");
    const prof2 = await sdk.players.updateProfile({ display_name: "Ace Hero", locale: "vi" });
    assert.equal(prof2.display_name, "Ace Hero");
    assert.equal((await sdk.players.syncRole({
      server_id: "s1",
      server_name: "Alpha",
      role_id: "r1",
      role_name: "Knight",
      role_level: 25,
    })).recorded, true);
    const rolesList = await sdk.players.listRoles("s1");
    assert.equal(rolesList.roles.length, 1);

    // 3. saves + 409 SAVE_REVISION_CONFLICT + exact JSON preservation
    const saved1 = await sdk.saves.put("slot_main", {
      level: 42,
      exact_id_str: "9007199254740993",
      nested: { gold: 1000, stage: "3-2" },
    });
    assert.equal(saved1.revision, 1);
    assert.equal(saved1.payload.exact_id_str, "9007199254740993");

    const saved2 = await sdk.saves.put("slot_main", { level: 43 }, 1);
    assert.equal(saved2.revision, 2);

    await assert.rejects(
      () => sdk.saves.put("slot_main", { level: 99 }, 1),
      (err: unknown) => {
        assert.ok(err instanceof OgsSaveRevisionConflictError);
        assert.equal(err.code, "SAVE_REVISION_CONFLICT");
        assert.equal(err.httpStatus, 409);
        assert.equal(err.current?.revision, 2);
        assert.equal(err.current?.payload.level, 43);
        return true;
      },
    );

    const listedSaves = await sdk.saves.list();
    assert.equal(listedSaves.length, 1);
    assert.equal((await sdk.saves.get("slot_main")).revision, 2);
    await sdk.saves.delete("slot_main");
    assert.equal((await sdk.saves.list()).length, 0);

    // 4. catalog (STORE_SAFE always sends STORE_SAFE and rejects override)
    const cat = await sdk.catalog.listItems({ locale: "en" });
    assert.equal(cat.build_profile, "STORE_SAFE");
    assert.equal(cat.items[0].price_dec, "0.99");
    assert.deepEqual(catalogQueries, ["STORE_SAFE"]);
    await assert.rejects(
      () => sdk.catalog.listItems({ buildProfile: "WEB_PORTAL_MINIAPP" }),
      OgsPolicyError,
    );

    // 5. iap (STORE_SAFE filtered)
    const sheet = await sdk.iap.getCheckoutSheet({ sku_id: "gem_100", country_code: "US" });
    assert.deepEqual(sheet.methods.map((m) => m.provider), ["APPLE_IAP"]);

    // 6. ads
    const intent = await sdk.ads.createIntent({ placement_id: "rewarded_main" });
    assert.equal(intent.intent_id, "ad_int_01");

    // 7. liveops
    const lo = await sdk.liveops.getOffers();
    assert.equal(lo.build_profile, "STORE_SAFE");
    assert.equal(lo.checkin?.can_claim_today, true);
    const checkin = await sdk.liveops.claimCheckin(1, "2026-12");
    assert.equal(checkin.rewards[0].amount_dec, "100");
    const promo = await sdk.liveops.redeemPromo("WELCOME2026");
    assert.equal(promo.rewards[0].item_id, "skin_gold");

    // 8. mail
    const inbox = await sdk.mail.list(10);
    assert.equal(inbox.length, 1);
    const readMsg = await sdk.mail.markRead("mail_01");
    assert.ok(readMsg.read_at);
    const claimedMail = await sdk.mail.claim("mail_01");
    assert.equal(claimedMail.rewards[0].amount_dec, "50");

    // 9. leaderboards
    const submitted = await sdk.leaderboards.submit("weekly_high", 9500, 120, { season_id: "S1" });
    assert.equal(submitted.accepted, true);
    assert.equal(submitted.best_score, 9500);
    const board = await sdk.leaderboards.get("weekly_high", { season: "S1", limit: 10, aroundMe: true });
    assert.equal(board.me.rank, 1);
    assert.equal(board.entries[0].score, 9500);

    // 10. art, 11. fonts, 12. i18n (with ETag 304 caching)
    const art1 = await sdk.art.getActiveManifest();
    assert.ok(art1.art.hero_banner.includes("?v=abcdef12"));
    assert.equal(art1.notModified, false);
    const fonts = await sdk.fonts.getLocaleFont("en");
    assert.equal(fonts.fonts[0].family, "BeVietnamPro");
    assert.equal(fonts.notModified, true);
    const i18n = await sdk.i18n.loadBundle("en");
    assert.equal(i18n.i18n.play_now, "Play Now");
    assert.ok(manifestFetches >= 2);

    // 13. analytics: batch max 50 events + redaction -> POST /v1/analytics/events
    for (let i = 0; i < 65; i++) {
      sdk.analytics.track("level_clear", {
        level: i + 1,
        access_token: "must_be_redacted",
        phone: "+84901234567",
      });
    }
    const flushed = await sdk.analytics.flush({ sessionId: "sess_w7b_01" });
    assert.equal(flushed.accepted, 65);
    assert.equal(sdk.analytics.pendingCount(), 0);
    assert.equal(analyticsBatches.length, 2);
    assert.equal(analyticsBatches[0].length, 50);
    assert.equal(analyticsBatches[1].length, 15);
    const firstProps = analyticsBatches[0][0].props as Record<string, unknown>;
    assert.equal(firstProps.access_token, "[REDACTED]");
    assert.equal(firstProps.phone, "[REDACTED]");
    assert.equal(firstProps.level, 1);

    // Verify Global Bridges (STORE_SAFE & WEB_PORTAL_MINIAPP) expose all 14 namespaces cleanly
    const ssBridge = createStoreSafeBridge();
    ssBridge.init({
      baseUrl,
      appId: "demo_web",
      gameSlug: "demo-game",
      appKey: "ogs_w7b_test_key_01",
      tenantId: "tnt_demo",
      version: "1.2.0",
      allowInsecureLocalhost: true,
    });
    for (const ns of [
      "auth",
      "players",
      "saves",
      "catalog",
      "iap",
      "ads",
      "liveops",
      "mail",
      "leaderboards",
      "art",
      "fonts",
      "i18n",
      "analytics",
      "config",
    ] as const) {
      assert.ok(ssBridge[ns], `StoreSafe global bridge missing namespace '${ns}'`);
    }

    const webSdk = createWebPortalMiniAppClient({
      baseUrl,
      appId: "demo_web",
      gameSlug: "demo-game",
      appKey: "ogs_w7b_test_key_01",
      tenantId: "tnt_demo",
      version: "1.2.0",
      allowInsecureLocalhost: true,
    });
    assert.equal(typeof webSdk.iap.createCheckoutOrder, "function");
    assert.equal(typeof webSdk.auth.loginTelegramMiniApp, "function");

    const webBridge = createWebBridge();
    webBridge.init({
      baseUrl,
      appId: "demo_web",
      gameSlug: "demo-game",
      appKey: "ogs_w7b_test_key_01",
      tenantId: "tnt_demo",
      version: "1.2.0",
      allowInsecureLocalhost: true,
    });
    await webBridge.auth.loginGuest({ device_id_hash: "w7b_web_bridge_hash_0001" });
    const bridgeProfile = await webBridge.players.getProfile();
    assert.equal(bridgeProfile.openid, "ogs_player_w7b");
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("Wave 7B Fix R1: analytics hygiene/byte-split/4xx-drop, cold-304 recovery, manifest appId+buildProfile, >2^53 saves & Sev-3 guards", async () => {
  const analyticsPayloads: Array<{ bytes: number; events: Array<Record<string, unknown>> }> = [];
  let failTransientOnce = false;
  let analytics403Hits = 0;
  let manifestQueries: Array<Record<string, string>> = [];
  let cold304Count = 0;
  let lastSavedRawBody = "";
  let storedRawPayload = "";
  const roleBodies: Array<Record<string, unknown>> = [];

  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://127.0.0.1");
    const method = req.method ?? "GET";
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const json = (status: number, obj: unknown, extraHeaders: Record<string, string> = {}) => {
        res.writeHead(status, { "Content-Type": "application/json", ...extraHeaders });
        res.end(JSON.stringify(obj));
      };

      if (u.pathname === "/v1/auth/guest") {
        return json(200, {
          access_token: "at_r1_valid",
          refresh_token: "rt_r1_valid_1234567890",
          token_type: "Bearer",
          expires_in: 900,
          openid: "ogs_r1_player",
        });
      }

      if (u.pathname === "/v1/analytics/events" && method === "POST") {
        const bodyBytes = Buffer.byteLength(rawBody, "utf8");
        if (bodyBytes > 64 * 1024) {
          return json(413, { code: "PAYLOAD_TOO_LARGE", message: "batch > 64KB" });
        }
        const parsed = JSON.parse(rawBody) as { events: Array<Record<string, unknown>> };
        if (failTransientOnce) {
          failTransientOnce = false;
          return json(503, { code: "SERVICE_UNAVAILABLE", message: "try again" });
        }
        if (parsed.events.some((e) => e.name === "server_reject_400")) {
          return json(400, { code: "INVALID_REQUEST", message: "bad event name rejected by server" });
        }
        if (parsed.events.some((e) => e.name === "server_reject_403")) {
          analytics403Hits += 1;
          return json(403, { code: "FORBIDDEN", message: "analytics disabled" });
        }
        analyticsPayloads.push({ bytes: bodyBytes, events: parsed.events });
        return json(202, { accepted: parsed.events.length });
      }

      if (u.pathname === "/v1/manifest/my-game" && method === "GET") {
        const q: Record<string, string> = {};
        u.searchParams.forEach((v, k) => {
          q[k] = v;
        });
        manifestQueries.push(q);
        if (req.headers["if-none-match"] === '"persisted-cold-v1"') {
          cold304Count += 1;
          res.writeHead(304, { ETag: '"persisted-cold-v1"' });
          return res.end();
        }
        return json(
          200,
          {
            game_slug: "my-game",
            tenant_id: "tnt_demo",
            locale: "en",
            config_hash: "0123456789abcdef0123456789abcdef",
            fonts: [],
            i18n: "",
            art: { hero: "https://cdn.your-domain.com/hero.webp?v=abcdef01" },
            audio: {},
            skus: [],
          },
          { ETag: '"persisted-cold-v1"' },
        );
      }

      if (u.pathname === "/v1/saves/big_int" && method === "PUT") {
        lastSavedRawBody = rawBody;
        const m = rawBody.match(/"payload":(\{.*\})\}$/);
        if (rawBody.includes('"expected_revision":1') && storedRawPayload) {
          res.writeHead(409, { "Content-Type": "application/json" });
          res.end(
            `{"code":"SAVE_REVISION_CONFLICT","message":"stale","current":{"slot_key":"big_int","revision":2,"payload":${storedRawPayload},"payload_sha256":"${"a".repeat(64)}","size_bytes":25,"updated_at":"2026-12-25T10:00:00Z"}}`,
          );
          return;
        }
        storedRawPayload = m ? m[1] : '{"big":9007199254740993}';
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          `{"slot_key":"big_int","revision":2,"payload":${storedRawPayload},"payload_sha256":"${"a".repeat(64)}","size_bytes":25,"updated_at":"2026-12-25T10:00:00Z"}`,
        );
        return;
      }

      if (u.pathname === "/v1/saves/big_int" && method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          `{"slot_key":"big_int","revision":2,"payload":${storedRawPayload},"payload_sha256":"${"a".repeat(64)}","size_bytes":25,"updated_at":"2026-12-25T10:00:00Z"}`,
        );
        return;
      }

      if (u.pathname === "/v1/player/role" && method === "POST") {
        roleBodies.push(JSON.parse(rawBody) as Record<string, unknown>);
        return json(200, { recorded: true });
      }

      return json(404, { code: "NOT_FOUND", message: `${method} ${u.pathname}` });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const sdk = createWebPortalMiniAppClient({
      baseUrl,
      appId: "my_game",
      gameSlug: "my-game",
      appKey: "ogs_r1_web_portal_key",
      tenantId: "tnt_demo",
      version: "1.2.0",
      allowInsecureLocalhost: true,
      maxSafeRetries: 0,
    });
    await sdk.auth.loginGuest({ device_id_hash: "r1_web_device_hash_0001" });

    // Sev-2 #1a + Sev-3: Invalid event name dropped in track(), valid event flushes cleanly + ip/clientIp/remoteIp redacted (vip_level kept)
    assert.equal(sdk.analytics.track("level complete"), null);
    assert.notEqual(
      sdk.analytics.track("purchase_ok", {
        ip: "198.51.100.1",
        client_ip: "203.0.113.2",
        clientIp: "203.0.113.3",
        remoteIp: "192.0.2.4",
        remote_ip: "192.0.2.5",
        vip_level: 7,
      }),
      null,
    );
    const r1 = await sdk.analytics.flush();
    assert.equal(r1.accepted, 1);
    assert.equal(analyticsPayloads.length, 1);
    assert.equal(analyticsPayloads[0].events[0].name, "purchase_ok");
    const props = analyticsPayloads[0].events[0].props as Record<string, unknown>;
    assert.equal(props.ip, "[REDACTED]");
    assert.equal(props.client_ip, "[REDACTED]");
    assert.equal(props.clientIp, "[REDACTED]");
    assert.equal(props.remoteIp, "[REDACTED]");
    assert.equal(props.remote_ip, "[REDACTED]");
    assert.equal(props.vip_level, 7);

    // Sev-2 #1b: 50 large events (~2 KB each = ~100 KB total) split automatically into multiple < 64 KB batches!
    analyticsPayloads.length = 0;
    const bigProps: Record<string, string> = {};
    for (let k = 0; k < 10; k++) {
      bigProps[`field_${k}`] = "x".repeat(200);
    }
    for (let i = 0; i < 50; i++) {
      sdk.analytics.track("large_evt", { ...bigProps, idx: i });
    }
    const rBig = await sdk.analytics.flush();
    assert.equal(rBig.accepted, 50);
    assert.ok(analyticsPayloads.length >= 2, `expected >= 2 size-split batches, got ${analyticsPayloads.length}`);
    for (const batch of analyticsPayloads) {
      assert.ok(batch.bytes < 64 * 1024, `batch exceeded 64KB: ${batch.bytes}`);
    }

    // Sev-2 #1c: Permanent 400 drops rejected event via bisect & rescues valid events; transient 503 requeues!
    analyticsPayloads.length = 0;
    sdk.analytics.track("server_reject_400", { a: 1 });
    sdk.analytics.track("valid_after_400", { ok: true });
    const rBisect = await sdk.analytics.flush();
    assert.equal(rBisect.accepted, 1);
    assert.equal(sdk.analytics.pendingCount(), 0);

    // Permanent 403 MUST NOT bisect-storm (drops batch in 1 call)
    analytics403Hits = 0;
    for (let i = 0; i < 8; i++) {
      sdk.analytics.track("server_reject_403", { i });
    }
    const r403 = await sdk.analytics.flush();
    assert.equal(r403.accepted, 0);
    assert.equal(analytics403Hits, 1, "403 must drop batch directly without bisect storm");
    assert.equal(sdk.analytics.pendingCount(), 0);

    failTransientOnce = true;
    sdk.analytics.track("retry_me", { n: 1 });
    await assert.rejects(() => sdk.analytics.flush());
    assert.equal(sdk.analytics.pendingCount(), 1, "transient 503 must requeue event");
    const rRetry = await sdk.analytics.flush();
    assert.equal(rRetry.accepted, 1);
    assert.equal(sdk.analytics.pendingCount(), 0);

    // Sev-2 #2 & #3: Cold-cache 304 auto-recovery + appId & buildProfile query params on fetchManifest!
    const art = await sdk.art.getActiveManifest("my-game", { cachedETag: '"persisted-cold-v1"' });
    assert.equal(cold304Count, 1, "first cold request should hit 304 and auto-retry once");
    assert.equal(art.notModified, false);
    assert.equal(art.art.hero, "https://cdn.your-domain.com/hero.webp?v=abcdef01");
    assert.equal(manifestQueries.length, 2);
    assert.equal(manifestQueries[0].appId, "my_game");
    assert.equal(manifestQueries[0].buildProfile, "WEB_PORTAL_MINIAPP");
    assert.equal(manifestQueries[1].appId, "my_game");
    assert.equal(manifestQueries[1].buildProfile, "WEB_PORTAL_MINIAPP");

    // Sev-2 #4: Preserve integers > 2^53 in Cloud Saves (putRaw, get, and 409 conflict current)
    const putSlot = await sdk.saves.putRaw("big_int", '{"big":9007199254740993}');
    assert.ok(lastSavedRawBody.includes("9007199254740993"), `raw PUT body lost precision: ${lastSavedRawBody}`);
    assert.equal(putSlot.rawPayloadJson, '{"big":9007199254740993}');
    const gotSlot = await sdk.saves.get("big_int");
    assert.equal(gotSlot.rawPayloadJson, '{"big":9007199254740993}');
    let conflictRaw: string | undefined;
    try {
      await sdk.saves.put("big_int", '{"big":9007199254740995}', 1);
    } catch (e) {
      assert.ok(e instanceof OgsSaveRevisionConflictError);
      conflictRaw = e.current?.rawPayloadJson;
    }
    assert.equal(conflictRaw, '{"big":9007199254740993}');

    // Sev-3 guards: reject "." and "..", reject unsafe integer score, forward extra_meta in syncRole
    await assert.rejects(() => sdk.saves.get("."), /slotKey/);
    await assert.rejects(() => sdk.saves.get(".."), /slotKey/);
    await assert.rejects(() => sdk.leaderboards.get(".."), /boardKey/);
    await assert.rejects(
      () => sdk.leaderboards.submit("weekly", Number.MAX_SAFE_INTEGER + 1, 10),
      /safe integer/,
    );
    await sdk.players.syncRole({
      server_id: "s1",
      server_name: "Alpha",
      role_id: "r1",
      role_name: "Knight",
      role_level: 10,
      extra_meta: { guild: "Knights" },
    });
    assert.equal(roleBodies.length, 1);
    assert.deepEqual(roleBodies[0].extra_meta, { guild: "Knights" });
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("Wave 8B Web SDK: logout/logoutAll clear session on 500 (preserve on 403/429), analytics NUL guard + 503/500 outage safety + poison bisect, OTA telemetry X-OGS-App-Key", async () => {
  const otaTelemetryAppKeys: Array<string | undefined> = [];
  const analyticsAcceptedEvents: string[] = [];
  let analyticsMode: "normal" | "503" | "500_all" | "fail_first_n_500" = "normal";
  let analyticsFail500Remaining = 0;
  let analyticsRequests = 0;
  let logoutAllStatus = 500;

  const server = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://127.0.0.1");
    const method = req.method ?? "GET";
    let rawBody = "";
    req.on("data", (c) => {
      rawBody += String(c);
    });
    req.on("end", () => {
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(body));
      };

      if (u.pathname === "/v1/auth/guest" && method === "POST") {
        return json(200, {
          access_token: "at_w8b_web",
          refresh_token: "rt_w8b_web",
          token_type: "Bearer",
          expires_in: 900,
          openid: "ogs_w8b_web",
        });
      }
      if (u.pathname === "/v1/auth/logout" && method === "POST") {
        return json(500, { code: "INTERNAL", message: "server unreachable" });
      }
      if (u.pathname === "/v1/auth/logout-all" && method === "POST") {
        const code =
          logoutAllStatus === 403
            ? "INVALID_STEP_UP_TOKEN"
            : logoutAllStatus === 429
              ? "RATE_LIMITED"
              : "INTERNAL";
        return json(logoutAllStatus, { code, message: "logout-all error" });
      }
      if (u.pathname === "/v1/analytics/events" && method === "POST") {
        analyticsRequests += 1;
        if (analyticsMode === "503") {
          return json(503, { code: "UNAVAILABLE", message: "gateway 503" });
        }
        if (analyticsMode === "500_all") {
          return json(500, { code: "INTERNAL", message: "full 500 outage" });
        }
        if (analyticsMode === "fail_first_n_500" && analyticsFail500Remaining > 0) {
          analyticsFail500Remaining -= 1;
          return json(500, { code: "INTERNAL", message: "transient mid-bisect 500" });
        }
        const parsed = JSON.parse(rawBody) as { events: Array<{ name: string; props?: Record<string, unknown> }> };
        if (parsed.events.some((e) => e.name === "poison_500")) {
          return json(500, { code: "INTERNAL", message: "db error on poison row" });
        }
        for (const ev of parsed.events) {
          analyticsAcceptedEvents.push(ev.name);
        }
        return json(200, { accepted: parsed.events.length });
      }
      if (u.pathname === "/v1/ota/telemetry" && method === "POST") {
        const hdr = req.headers["x-ogs-app-key"];
        otaTelemetryAppKeys.push(typeof hdr === "string" ? hdr : undefined);
        return json(200, { accepted: true });
      }
      return json(404, { code: "NOT_FOUND", message: `${method} ${u.pathname}` });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const sdk = createWebPortalMiniAppClient({
      baseUrl,
      appId: "my_game",
      gameSlug: "my-game",
      appKey: "ogs_w8b_app_key_01",
      tenantId: "tnt_demo",
      version: "1.2.1",
      allowInsecureLocalhost: true,
      maxSafeRetries: 0,
    });

    // S3-1 & Sev-3 #3: logout() clears session on 500; logoutAll() preserves session on 403/429 and clears on 500
    await sdk.auth.loginGuest({ device_id_hash: "w8b_web_device_01" });
    assert.notEqual(sdk.auth.getSession(), null);
    await assert.rejects(() => sdk.auth.logout());
    assert.equal(sdk.auth.getSession(), null, "logout() must clear local session even on 500");

    await sdk.auth.loginGuest({ device_id_hash: "w8b_web_device_01" });
    logoutAllStatus = 403;
    await assert.rejects(() => sdk.auth.logoutAll("bad_stepup"));
    assert.notEqual(sdk.auth.getSession(), null, "logoutAll() must preserve session on 403 step-up failure");

    logoutAllStatus = 429;
    await assert.rejects(() => sdk.auth.logoutAll("bad_stepup"));
    assert.notEqual(sdk.auth.getSession(), null, "logoutAll() must preserve session on 429 rate limit");

    logoutAllStatus = 500;
    await assert.rejects(() => sdk.auth.logoutAll());
    assert.equal(sdk.auth.getSession(), null, "logoutAll() must clear local session on 500");

    // Re-login for analytics & OTA checks
    await sdk.auth.loginGuest({ device_id_hash: "w8b_web_device_01" });

    // S3-10: NUL byte rejected at track() before enqueueing
    assert.equal(sdk.analytics.track("bad\u0000name"), null);
    assert.equal(sdk.analytics.track("bad_prop_val", { note: "hello\u0000world" }), null);
    assert.equal(sdk.analytics.track("bad_prop_key", { ["k\u0000ey"]: "val" }), null);
    assert.equal(sdk.analytics.pendingCount(), 0);

    // S2-B Case 1: 503 outage-then-recovery (4 consecutive 503 flushes -> 1 req/flush -> recovery 20/20)
    analyticsRequests = 0;
    analyticsMode = "503";
    for (let i = 0; i < 20; i++) {
      assert.notEqual(sdk.analytics.track(`outage_503_${i}`, { idx: i }), null);
    }
    for (let attempt = 1; attempt <= 4; attempt++) {
      await assert.rejects(() => sdk.analytics.flush());
      assert.equal(analyticsRequests, attempt, "503 must NEVER bisect (1 request per flush)");
      assert.equal(sdk.analytics.pendingCount(), 20);
    }
    analyticsMode = "normal";
    const rec503 = await sdk.analytics.flush();
    assert.equal(rec503.accepted, 20);
    assert.equal(sdk.analytics.pendingCount(), 0);

    // S2-B Case 2: Full 500 outage-then-recovery (4 consecutive 500 flushes -> 0 dropped -> recovery 20/20)
    analyticsAcceptedEvents.length = 0;
    analyticsMode = "500_all";
    for (let i = 0; i < 20; i++) {
      assert.notEqual(sdk.analytics.track(`outage_500_${i}`, { idx: i }), null);
    }
    for (let attempt = 1; attempt <= 4; attempt++) {
      await assert.rejects(() => sdk.analytics.flush());
      assert.equal(sdk.analytics.pendingCount(), 20, `full 500 outage attempt ${attempt} must drop 0 events`);
    }
    analyticsMode = "normal";
    const rec500 = await sdk.analytics.flush();
    assert.equal(rec500.accepted, 20);
    assert.equal(sdk.analytics.pendingCount(), 0);

    // S2-B Case 3: Real poison 500 (20 healthy + 1 poison -> retries 2x then bisects on 3rd 500 -> 20/20 delivered, 1 poison dropped)
    analyticsAcceptedEvents.length = 0;
    analyticsMode = "normal";
    for (let i = 0; i < 10; i++) {
      assert.notEqual(sdk.analytics.track(`valid_pre_${i}`, { idx: i }), null);
    }
    assert.notEqual(sdk.analytics.track("poison_500", { bad: true }), null);
    for (let i = 0; i < 10; i++) {
      assert.notEqual(sdk.analytics.track(`valid_post_${i}`, { idx: i }), null);
    }
    assert.equal(sdk.analytics.pendingCount(), 21);

    await assert.rejects(() => sdk.analytics.flush());
    assert.equal(sdk.analytics.pendingCount(), 21, "1st 500 must requeue");
    await assert.rejects(() => sdk.analytics.flush());
    assert.equal(sdk.analytics.pendingCount(), 21, "2nd 500 must requeue");

    const rescued = await sdk.analytics.flush();
    assert.equal(rescued.accepted, 20, "3rd 500 must bisect, drop poison event, and flush all 20 valid events");
    assert.equal(sdk.analytics.pendingCount(), 0, "analytics queue must not deadlock");
    assert.equal(analyticsAcceptedEvents.length, 20);
    assert.ok(!analyticsAcceptedEvents.includes("poison_500"));

    // Wave 8B R2 Sev-3 #1: Mid-bisect 500 recovery (first 7 calls 500 so event 0 lands in held500Events, then 200 -> 20/20 delivered)
    analyticsAcceptedEvents.length = 0;
    analyticsMode = "fail_first_n_500";
    analyticsFail500Remaining = 7;
    for (let i = 0; i < 20; i++) {
      assert.notEqual(sdk.analytics.track(`mid_bisect_${i}`, { idx: i }), null);
    }
    await assert.rejects(() => sdk.analytics.flush());
    await assert.rejects(() => sdk.analytics.flush());
    const midBisectRes = await sdk.analytics.flush();
    assert.equal(midBisectRes.accepted, 20, "mid-bisect 500 recovery must retry held single events and deliver 20/20");
    assert.equal(sdk.analytics.pendingCount(), 0);
    assert.equal(analyticsAcceptedEvents.length, 20);
    assert.ok(analyticsAcceptedEvents.includes("mid_bisect_0"));
    analyticsMode = "normal";

    // S3-19: POST /v1/ota/telemetry sends X-OGS-App-Key when configured
    const telRes = await sdk.ota.reportTelemetry({
      tenant_id: "tnt_demo",
      app_id: "my_game",
      platform: "web",
      channel: "prod",
      bundle_type: "WEB_BUNDLE_ZIP",
      build_profile: "WEB_PORTAL_MINIAPP",
      current_version: "1.2.1",
      native_version: "1.2.1",
      event: "CHECKED",
    });
    assert.equal(telRes.accepted, true);
    assert.deepEqual(otaTelemetryAppKeys, ["ogs_w8b_app_key_01"]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
