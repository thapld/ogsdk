import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  InMemorySessionStore,
  OgsError,
  OgsPolicyError,
  OgsValidationError,
  StoreSafeClient,
  attachWindowOgsGlobal,
  createStoreSafeClient,
} from "../src/profiles/store-safe/index.ts";
import {
  WebPortalMiniAppClient,
  createWebPortalMiniAppClient,
} from "../src/profiles/web-portal-miniapp/index.ts";
import type { FetchLike } from "../src/core/types.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");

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
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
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

test("StoreSafeClient: exposes zero non-store billing/messaging/compat methods", () => {
  const { fetchImpl } = createMockFetch(() => jsonResponse({}));
  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    appId: "demo_app",
    appKey: "ogs_app_key_12345",
    tenantId: "550e8400-e29b-41d4-a716-446655440000",
    version: "1.0.0",
    fetchImpl,
  });

  assert.equal(client instanceof StoreSafeClient, true);
  assert.equal(client.profile.buildProfile, "STORE_SAFE");
  assert.equal("createCheckoutOrder" in client, false);
  assert.equal("loginTelegramMiniApp" in client, false);
  assert.equal("sendSmsOtp" in client, false);
  assert.equal("verifySmsOtp" in client, false);
  assert.equal("sendTelegramOtp" in client, false);
  assert.equal("checkUserInfo" in client, false);

  const fakeWindow: Record<string, unknown> = {};
  attachWindowOgsGlobal(client, fakeWindow);
  assert.equal(fakeWindow.OGSDK, client);
});

test("Touchpoint 1: fetchRuntimeConfig & fetchManifest with X-OGS-App-Key, ETag and 304 Not Modified", async () => {
  const manifestPayload = {
    game_slug: "demo-main",
    tenant_id: "550e8400-e29b-41d4-a716-446655440000",
    locale: "vi",
    config_hash: "0123456789abcdef0123456789abcdef",
    fonts: [
      {
        family: "Inter",
        url: "https://cdn.ogs.example.com/fonts/inter.woff2?v=a1b2c3d4",
        sha256: "a1b2c3d4",
      },
    ],
    i18n: "https://cdn.ogs.example.com/i18n/vi.json?v=11223344",
    art: { logo: "https://cdn.ogs.example.com/art/logo.webp?v=55667788" },
    audio: { bgm: "https://cdn.ogs.example.com/audio/bgm.ogg?v=99aabbcc" },
    skus: [{ sku_id: "demo_coin_500_vip", currency: "VND", price_dec: "100000.0000" }],
  };

  const { fetchImpl, calls } = createMockFetch((call) => {
    if (call.url.includes("/v1/runtime-config")) {
      if (call.headers["if-none-match"] === 'W/"cfg-v1"') {
        return new Response(null, { status: 304 });
      }
      return jsonResponse(
        {
          tenantId: "550e8400-e29b-41d4-a716-446655440000",
          appId: "demo_app",
          configHash: "0123456789abcdef",
          buildProfile: "STORE_SAFE",
          authMethods: ["APPLE", "GOOGLE", "GUEST"],
          paymentPolicy: {
            // Even if an upstream mistakenly returned non-store providers, StoreSafeClient filters fail-closed
            allowedMethods: ["APPLE_IAP", "GOOGLE_IAP", "VNPAY", "STRIPE"],
            walletOwnershipMode: "APP_OWNED_LEDGER",
          },
          adPlacements: [{ placementId: "unlock_ep", network: "ADMOB", dailyCap: 5 }],
          manifestUrls: {
            i18n: "https://cdn.ogs.example.com/i18n/vi.json?v=11223344",
            fonts: "https://cdn.ogs.example.com/fonts/manifest.json?v=a1b2c3d4",
            art: "https://cdn.ogs.example.com/art/manifest.json?v=55667788",
            audio: "https://cdn.ogs.example.com/audio/manifest.json?v=99aabbcc",
          },
          maintenance: false,
          minVersion: "1.0.0",
          forceUpdate: false,
          featureFlags: { rewarded_ads: true },
        },
        200,
        { ETag: 'W/"cfg-v1"', "X-OGS-Config-Hash": "0123456789abcdef" },
      );
    }

    if (call.url.includes("/v1/manifest/demo-main")) {
      if (call.headers["if-none-match"] === 'W/"man-v1"') {
        return new Response(null, { status: 304 });
      }
      return jsonResponse(manifestPayload, 200, { ETag: 'W/"man-v1"' });
    }

    return jsonResponse({ code: "NOT_FOUND", message: "Not found" }, 404);
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com/",
    appId: "demo_app",
    appKey: "ogs_app_key_12345",
    tenantId: "550e8400-e29b-41d4-a716-446655440000",
    locale: "vi",
    version: "1.2.3",
    fetchImpl,
  });

  const cfg1 = await client.fetchRuntimeConfig();
  assert.equal(cfg1.notModified, false);
  assert.equal(cfg1.etag, 'W/"cfg-v1"');
  assert.equal(cfg1.configHash, "0123456789abcdef");
  assert.deepEqual(cfg1.data.paymentPolicy.allowedMethods, ["APPLE_IAP", "GOOGLE_IAP"]);

  const cfg2 = await client.fetchRuntimeConfig();
  assert.equal(cfg2.notModified, true);
  assert.equal(calls[1].headers["if-none-match"], 'W/"cfg-v1"');
  assert.deepEqual(cfg2.data.paymentPolicy.allowedMethods, ["APPLE_IAP", "GOOGLE_IAP"]);

  const man1 = await client.fetchManifest("demo-main");
  assert.equal(man1.notModified, false);
  assert.equal(calls[2].headers["x-ogs-app-key"], "ogs_app_key_12345");
  assert.equal(man1.data.skus[0].price_dec, "100000.0000");

  const man2 = await client.fetchManifest("demo-main");
  assert.equal(man2.notModified, true);
  assert.equal(calls[3].headers["if-none-match"], 'W/"man-v1"');

  await assert.rejects(() => client.fetchManifest("Invalid_Slug!"), OgsValidationError);
});

test("Touchpoint 2, 3, 4 on StoreSafeClient: Auth, Role, CheckoutSheet filtering, VerifyIAP, AdIntent", async () => {
  const sessionStore = new InMemorySessionStore();
  const { fetchImpl, calls } = createMockFetch((call) => {
    if (call.url.endsWith("/v1/auth/guest")) {
      return jsonResponse({
        access_token: "eddsa.access.token.1",
        refresh_token: "refresh_token_1234567890",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_01J9Z8X7W6V5U4T3S2R1",
      });
    }
    if (call.url.endsWith("/v1/auth/oauth/apple")) {
      return jsonResponse({
        access_token: "eddsa.apple.token.2",
        refresh_token: "refresh_token_apple_12345",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_01J9Z8X7W6V5U4T3S2R1",
      });
    }
    if (call.url.endsWith("/v1/auth/refresh")) {
      return jsonResponse({
        access_token: "eddsa.refreshed.token.3",
        refresh_token: "refresh_token_rotated_67890",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_01J9Z8X7W6V5U4T3S2R1",
      });
    }
    if (call.url.endsWith("/v1/player/role")) {
      return jsonResponse({ recorded: true });
    }
    if (call.url.endsWith("/v1/billing/checkout-sheet")) {
      return jsonResponse({
        sku_id: "demo_coin_500_vip",
        currency: "VND",
        price_dec: "100000.0000",
        build_profile: "STORE_SAFE",
        methods: [
          { provider: "APPLE_IAP", display_name: "App Store", flow_type: "STORE_IAP" },
          { provider: "VNPAY", display_name: "VNPay", flow_type: "REDIRECT_WEBVIEW" },
        ],
      });
    }
    if (call.url.endsWith("/v1/billing/iap/verify")) {
      return jsonResponse(
        {
          external_order_id: "ord_01J9Z8X7",
          status: "FULFILLMENT_PENDING",
          sku_id: "demo_coin_500_vip",
          currency: "VND",
          gross_fiat_dec: "100000.0000",
          wallet_ownership_mode: "APP_OWNED_LEDGER",
        },
        201,
      );
    }
    if (call.url.endsWith("/v1/ads/intents")) {
      return jsonResponse(
        {
          intent_id: "intent_01J9Z8X7W6V5",
          placement_id: "unlock_episode_rewarded",
          expires_at: "2026-12-23T17:00:00Z",
        },
        201,
      );
    }
    return jsonResponse({ code: "NOT_FOUND", message: "missing" }, 404);
  });

  const client = createStoreSafeClient({
    baseUrl: "https://api.ogs.example.com",
    appId: "demo_app",
    tenantId: "550e8400-e29b-41d4-a716-446655440000",
    version: "1.0.0",
    fetchImpl,
    sessionStore,
  });

  const guest = await client.loginGuest({ device_id_hash: "0123456789abcdef0123456789abcdef" });
  assert.equal(guest.openid, "ogs_01J9Z8X7W6V5U4T3S2R1");
  // Ensure session store JSON redaction never exposes access_token or refresh_token
  const redactedJson = JSON.stringify(sessionStore);
  assert.equal(redactedJson.includes("eddsa.access.token.1"), false);
  assert.equal(redactedJson.includes("refresh_token_1234567890"), false);

  await client.loginOidc("apple", { id_token: "apple.oidc.jwt" });
  await client.refreshToken();

  const roleResp = await client.upsertPlayerRole({
    server_id: "s1",
    server_name: "Server 1",
    role_id: "r100",
    role_name: "Hero",
    role_level: 12,
    vip_level: 2,
  });
  assert.equal(roleResp.recorded, true);
  assert.equal(calls[3].headers.authorization, "Bearer eddsa.refreshed.token.3");

  const sheet = await client.getCheckoutSheet({
    sku_id: "demo_coin_500_vip",
    country_code: "VN",
  });
  // Fail-closed: VNPAY is stripped out even if server returned it
  assert.equal(sheet.methods.length, 1);
  assert.equal(sheet.methods[0].provider, "APPLE_IAP");

  const iapOrder = await client.verifyIap(
    {
      provider: "APPLE_IAP",
      sku_id: "demo_coin_500_vip",
      product_id: "com.demo.coin500",
      signed_transaction_jws: "eyJhbGciOiJFUzI1NiJ9.payload.sig",
      target_scope: { content_ref: "story:42:ch:12" },
    },
    "idem_key_iap_0001",
  );
  assert.equal(iapOrder.gross_fiat_dec, "100000.0000");
  assert.equal(calls[5].headers["idempotency-key"], "idem_key_iap_0001");

  const adIntent = await client.createAdIntent({
    placement_id: "unlock_episode_rewarded",
    target_scope: { content_ref: "story:42:ch:12" },
  });
  assert.equal(adIntent.intent_id, "intent_01J9Z8X7W6V5");

  // Guard: content_ref > 64 chars fails fast
  await assert.rejects(
    () =>
      client.createAdIntent({
        placement_id: "unlock_episode_rewarded",
        target_scope: { content_ref: "x".repeat(65) },
      }),
    OgsValidationError,
  );
});

test("Touchpoint 3 & 5 on Non-Store Profile (WEB_PORTAL_MINIAPP): Dynamic Checkout, Telegram Mini App, SMS OTP, RFC 7807 errors", async () => {
  const { fetchImpl } = createMockFetch((call) => {
    if (call.url.endsWith("/v1/auth/telegram/miniapp")) {
      return jsonResponse({
        access_token: "eddsa.tg.token",
        refresh_token: "refresh_tg_1234567890",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_tg_001",
      });
    }
    if (call.url.endsWith("/v1/billing/orders")) {
      return jsonResponse(
        {
          external_order_id: "ord_web_001",
          status: "PENDING",
          sku_id: "coin_pack_100",
          currency: "VND",
          gross_fiat_dec: "50000.00",
          wallet_ownership_mode: "APP_OWNED_LEDGER",
          checkout_url: "https://pay.ogs.example.com/checkout/ord_web_001",
        },
        201,
      );
    }
    if (call.url.endsWith("/v1/messaging/sms/otp")) {
      return jsonResponse({ dispatch_id: "sms_disp_01", cooldown_sec: 60 }, 202);
    }
    if (call.url.endsWith("/v1/messaging/sms/otp/verify")) {
      return jsonResponse({
        verified: true,
        auth: {
          access_token: "eddsa.sms.token",
          refresh_token: "refresh_sms_1234567890",
          token_type: "Bearer",
          expires_in: 900,
          openid: "ogs_sms_001",
        },
      });
    }
    if (call.url.endsWith("/v1/messaging/telegram/otp")) {
      return jsonResponse({ dispatch_id: "tg_disp_01", cooldown_sec: 60 }, 202);
    }
    return new Response(
      JSON.stringify({
        type: "https://ogs.example/problems/idempotency-conflict",
        title: "Idempotency Conflict",
        status: 409,
        detail: "Idempotency-Key reused with different payload",
        instance: "/v1/billing/orders",
      }),
      {
        status: 409,
        headers: {
          "Content-Type": "application/problem+json",
          "X-Request-Id": "req-409-abc",
        },
      },
    );
  });

  const webClient = createWebPortalMiniAppClient({
    baseUrl: "https://api.ogs.example.com",
    appId: "demo_app",
    tenantId: "550e8400-e29b-41d4-a716-446655440000",
    version: "1.0.0",
    fetchImpl,
  });
  assert.equal(webClient instanceof WebPortalMiniAppClient, true);

  await webClient.loginTelegramMiniApp({ init_data: "query_id=AAHdF6IQ&hash=abcd" });
  const order = await webClient.createCheckoutOrder(
    { sku_id: "coin_pack_100", provider: "VNPAY" },
    "idem_order_0001",
  );
  assert.equal(order.external_order_id, "ord_web_001");
  assert.equal(order.gross_fiat_dec, "50000.00");

  // Policy enforcement: EXTERNAL_SEAMLESS is forbidden in WEB_PORTAL_MINIAPP
  await assert.rejects(
    () =>
      webClient.createCheckoutOrder(
        { sku_id: "coin_pack_100", provider: "EXTERNAL_SEAMLESS" },
        "idem_order_0002",
      ),
    OgsPolicyError,
  );

  // Messaging Hub SMS OTP + Telegram OTP
  const smsDispatch = await webClient.sendSmsOtp(
    { country_code: "VN", phone_e164: "+84901234567", purpose: "LOGIN_OTP" },
    "idem_sms_0001",
  );
  assert.equal(smsDispatch.cooldown_sec, 60);

  await assert.rejects(
    () =>
      webClient.sendSmsOtp(
        { country_code: "VN", phone_e164: "0901234567", purpose: "LOGIN_OTP" },
        "idem_sms_0002",
      ),
    OgsValidationError,
  );

  const smsVerified = await webClient.verifySmsOtp({
    dispatch_id: "sms_disp_01",
    otp_code: "123456",
  });
  assert.equal(smsVerified.verified, true);
  assert.equal(webClient.getSession()?.openid, "ogs_sms_001");

  const tgOtp = await webClient.sendTelegramOtp(
    { telegram_user_id: "123456789", purpose: "STEP_UP_MFA" },
    "idem_tg_0001",
  );
  assert.equal(tgOtp.dispatch_id, "tg_disp_01");

  // RFC 7807 Problem Details parsing check
  await assert.rejects(
    () => webClient.fetchJwks(),
    (err: unknown) => {
      assert.equal(err instanceof OgsError, true);
      const ogsErr = err as OgsError;
      assert.equal(ogsErr.httpStatus, 409);
      assert.equal(ogsErr.code, "IDEMPOTENCY-CONFLICT");
      assert.equal(ogsErr.requestId, "req-409-abc");
      assert.equal(ogsErr.detail, "Idempotency-Key reused with different payload");
      assert.equal(ogsErr.retryable, false);
      return true;
    },
  );
});

test("STORE_SAFE compile-time hygiene: zero forbidden patterns in sdks/web/src/core and store-safe", () => {
  const profiles = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "sdks/profiles.json"), "utf-8"),
  ) as { store_safe_forbidden_patterns: string[] };

  const patterns = profiles.store_safe_forbidden_patterns.map((p) => p.toLowerCase());
  const scanDirs = [
    resolve(REPO_ROOT, "sdks/web/src/core"),
    resolve(REPO_ROOT, "sdks/web/src/profiles/store-safe"),
  ];

  function walk(dir: string): string[] {
    const out: string[] = [];
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (statSync(full).isDirectory()) {
        out.push(...walk(full));
      } else {
        out.push(full);
      }
    }
    return out;
  }

  for (const dir of scanDirs) {
    for (const file of walk(dir)) {
      const content = readFileSync(file, "utf-8").toLowerCase();
      for (const pat of patterns) {
        assert.equal(
          content.includes(pat),
          false,
          `Forbidden token '${pat}' found in STORE_SAFE file: ${file}`,
        );
      }
    }
  }
});
