import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";

import {
  DEFAULT_ISSUER,
  JWKSVerifier,
  OgsServerAuthError,
  WebhookVerifier,
  canonicalWebhookMessage,
  computeWebhookHmac,
  isNonFiatFulfillmentSource,
  type FulfillmentSource,
} from "../src/index.ts";

function signJwt(
  privateKey: crypto.KeyObject,
  kid: string,
  typ: string,
  claims: Record<string, unknown>,
): string {
  const hdr = Buffer.from(JSON.stringify({ alg: "EdDSA", typ, kid })).toString("base64url");
  const pay = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const sig = crypto.sign(null, Buffer.from(`${hdr}.${pay}`, "utf8"), privateKey).toString("base64url");
  return `${hdr}.${pay}.${sig}`;
}

function rawEd25519Pub(pub: crypto.KeyObject): Buffer {
  const spki = pub.export({ format: "der", type: "spki" });
  return spki.subarray(12);
}

test("server-ts JWKSVerifier: verifies EdDSA at+jwt, auto-refetches unknown kid, and enforces sv revocation", async () => {
  const kp1 = crypto.generateKeyPairSync("ed25519");
  const kp2 = crypto.generateKeyPairSync("ed25519");
  let rotated = false;
  let fetches = 0;

  const mockFetch: typeof fetch = async () => {
    fetches += 1;
    const keys = [
      { kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "k1", x: rawEd25519Pub(kp1.publicKey).toString("base64url") },
      ...(rotated
        ? [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "k2", x: rawEd25519Pub(kp2.publicKey).toString("base64url") }]
        : []),
    ];
    return new Response(JSON.stringify({ keys }), { status: 200 });
  };

  let nowMs = 1766500000_000;
  const verifier = new JWKSVerifier({
    jwksUrl: "https://ogs.example.test/.well-known/jwks.json",
    expectedAud: "ogs-games",
    expectedTenant: "tnt_demo",
    refetchCooldownMs: 1,
    fetchImpl: mockFetch,
    nowMs: () => nowMs,
  });

  const tok1 = signJwt(kp1.privateKey, "k1", "at+jwt", {
    iss: DEFAULT_ISSUER,
    aud: ["ogs-games"],
    sub: "ogs_ts_01",
    tenant_id: "tnt_demo",
    app_id: "demo",
    role: "PLAYER",
    sv: 1,
    iat: 1766500000,
    exp: 1766500900,
  });

  const claims1 = await verifier.verifyAccessToken(`Bearer ${tok1}`);
  assert.equal(claims1.sub, "ogs_ts_01");
  assert.equal(claims1.sv, 1);

  // Rotate key -> auto-refetch
  rotated = true;
  nowMs += 1000;
  const tok2 = signJwt(kp2.privateKey, "k2", "at+jwt", {
    iss: DEFAULT_ISSUER,
    aud: ["ogs-games"],
    sub: "ogs_ts_01",
    tenant_id: "tnt_demo",
    app_id: "demo",
    role: "PLAYER",
    sv: 2,
    iat: 1766500001,
    exp: 1766500901,
  });
  const claims2 = await verifier.verifyAccessToken(tok2);
  assert.equal(claims2.sv, 2);
  assert.equal(fetches, 2);

  // sv revocation cache rejects sv=1 while keeping sv=2 valid
  verifier.applySessionRevokedEvent({ tenant_id: "tnt_demo", openid: "ogs_ts_01", session_version: 2 });
  await assert.rejects(
    () => verifier.verifyAccessToken(tok1),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "TOKEN_REVOKED",
  );
  const stillOk = await verifier.verifyAccessToken(tok2);
  assert.equal(stillOk.sv, 2);
});

test("server-ts WebhookVerifier: golden canonical vector parity + Ed25519 + HMAC + skew guard", async () => {
  const rawBody = '{"event_type":"FULFILLMENT_GRANTED","gross_fiat_dec":"100000.0000"}';
  const canonical = canonicalWebhookMessage("1766470000", "evt_01J9Z8X7W6V5U4T3S2R1Q0P9N8", rawBody);
  assert.equal(
    canonical,
    "1766470000.evt_01J9Z8X7W6V5U4T3S2R1Q0P9N8.52ea697258f91693b9bd6a87315ecc0aaa4cd5c3544d8cb5c8955d5a4c4847dd",
  );
  assert.equal(
    computeWebhookHmac("ogs-golden-vector-hmac-secret-32b", canonical),
    "sha256=779e747c65ba3874dd46c5c18bbc16be095c83380bf45f6e0c5d10eb8db74998",
  );

  const kp = crypto.generateKeyPairSync("ed25519");
  const verifier = new WebhookVerifier({
    publicKeys: { "k-wh-1": kp.publicKey },
    hmacSecret: "ogs-golden-vector-hmac-secret-32b",
    requireHmac: true,
    nowMs: () => 1766470100_000,
  });

  const evtJson = JSON.stringify({
    event_id: "evt_sr_ts_1",
    event_type: "SESSION_REVOKED",
    tenant_id: "tnt_demo",
    app_id: "demo",
    openid: "ogs_ts_01",
    session_version: 4,
    reason: "logout_all",
    revoked_at: "2026-12-25T00:00:00Z",
  });
  const msg = canonicalWebhookMessage("1766470050", "evt_sr_ts_1", evtJson);
  const sig = crypto.sign(null, Buffer.from(msg, "utf8"), kp.privateKey).toString("base64url");
  const hmac = computeWebhookHmac("ogs-golden-vector-hmac-secret-32b", msg);

  const parsed = await verifier.verifySessionRevoked(
    {
      "X-OGS-Timestamp": "1766470050",
      "X-OGS-Event-Id": "evt_sr_ts_1",
      "X-OGS-Key-Id": "k-wh-1",
      "X-OGS-Signature-Ed25519": sig,
      "X-OGS-Signature": hmac,
    },
    evtJson,
  );
  assert.equal(parsed.session_version, 4);

  // Expired timestamp rejected
  await assert.rejects(
    () =>
      verifier.verifySessionRevoked(
        {
          "X-OGS-Timestamp": "1766460000",
          "X-OGS-Event-Id": "evt_sr_ts_1",
          "X-OGS-Key-Id": "k-wh-1",
          "X-OGS-Signature-Ed25519": sig,
          "X-OGS-Signature": hmac,
        },
        evtJson,
      ),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_TIMESTAMP_SKEW",
  );
});

test("server-ts WebhookVerifier: LiveOps sources exempt from fiat fields & pure APP_OWNED_LEDGER enforced", async () => {
  const kp = crypto.generateKeyPairSync("ed25519");
  const hmacSecret = Buffer.from("liveops_ts_hmac_v2", "utf8");
  const verifier = new WebhookVerifier({
    publicKeys: { "k-lo": kp.publicKey },
    hmacSecret,
    requireHmac: true,
    expectedTenantId: "tnt_portal",
    expectedAppId: "portal-global",
    nowMs: () => 1766500100_000,
  });

  const sign = (eventId: string, rawBody: string) => {
    const ts = "1766500090";
    const canonical = canonicalWebhookMessage(ts, eventId, rawBody);
    const sig = crypto.sign(null, Buffer.from(canonical, "utf8"), kp.privateKey).toString("base64url");
    return {
      "X-OGS-Timestamp": ts,
      "X-OGS-Event-Id": eventId,
      "X-OGS-Key-Id": "k-lo",
      "X-OGS-Signature-Ed25519": sig,
      "X-OGS-Signature": computeWebhookHmac(hmacSecret, canonical),
    };
  };

  const liveopsSources: readonly FulfillmentSource[] = [
    "LIVEOPS_CHECKIN",
    "LIVEOPS_PROMO",
    "MAIL_CLAIM",
    "REWARDED_AD",
  ];
  for (const source of liveopsSources) {
    assert.equal(isNonFiatFulfillmentSource(source), true);
    const eventId = `evt_${source.toLowerCase()}`;
    const raw = JSON.stringify({
      event_id: eventId,
      event_type: "FULFILLMENT_GRANTED",
      tenant_id: "tnt_portal",
      app_id: "portal-global",
      openid: "ogs_p1",
      wallet_ownership_mode: "APP_OWNED_LEDGER",
      target_scope: { tenant_id: "tnt_portal", openid: "ogs_p1" },
      idempotency_key: `idem_${source.toLowerCase()}`,
      source,
      provider: "ogs_liveops",
      environment: "production",
      sku_id: "reward_pack_1",
      product_type: "CONSUMABLE_CURRENCY",
      grant_payload: { currency_code: "GEM", amount: "25" },
      external_order_id: `ord_${source.toLowerCase()}`,
      issued_at: "2026-12-25T00:00:00Z",
    });
    const evt = await verifier.verifyFulfillment(sign(eventId, raw), raw);
    assert.equal(evt.source, source);
    assert.equal(evt.wallet_ownership_mode, "APP_OWNED_LEDGER");
  }

  // Monetary IAP missing currency/gross_fiat_dec must fail closed
  const badIap = JSON.stringify({
    event_id: "evt_iap_missing_fiat",
    event_type: "FULFILLMENT_GRANTED",
    tenant_id: "tnt_portal",
    app_id: "portal-global",
    openid: "ogs_p1",
    wallet_ownership_mode: "APP_OWNED_LEDGER",
    idempotency_key: "idem_iap_missing_fiat",
    source: "IAP",
    provider: "apple",
    environment: "production",
    sku_id: "gem_100",
    product_type: "CONSUMABLE_CURRENCY",
    grant_payload: { currency_code: "GEM", amount: "100" },
    external_order_id: "ord_iap_bad",
    issued_at: "2026-12-25T00:00:00Z",
  });
  await assert.rejects(
    () => verifier.verifyFulfillment(sign("evt_iap_missing_fiat", badIap), badIap),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_INVALID_PAYLOAD",
  );

  // Unsupported wallet_ownership_mode must fail closed
  const badWalletMode = JSON.stringify({
    event_id: "evt_bad_wallet_mode",
    event_type: "FULFILLMENT_GRANTED",
    tenant_id: "tnt_portal",
    app_id: "portal-global",
    openid: "ogs_p1",
    wallet_ownership_mode: "LEGACY_MANAGED_MODE",
    idempotency_key: "idem_bad_wallet_mode",
    source: "LIVEOPS_CHECKIN",
    provider: "ogs_liveops",
    environment: "production",
    sku_id: "daily_1",
    product_type: "CONSUMABLE_CURRENCY",
    grant_payload: { currency_code: "GEM", amount: "10" },
    external_order_id: "ord_bad_mode",
    issued_at: "2026-12-25T00:00:00Z",
  });
  await assert.rejects(
    () => verifier.verifyFulfillment(sign("evt_bad_wallet_mode", badWalletMode), badWalletMode),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_INVALID_PAYLOAD",
  );
});

test("server-ts JWKSVerifier: single-flight cold verify, outage cooldown, and 5s timeout signal", async () => {
  const kp = crypto.generateKeyPairSync("ed25519");
  let coldFetches = 0;
  let sawAbortSignal = false;

  const coldFetch: typeof fetch = async (_url, init) => {
    coldFetches += 1;
    sawAbortSignal = Boolean(init?.signal);
    await new Promise((r) => setTimeout(r, 20));
    return new Response(
      JSON.stringify({
        keys: [
          {
            kty: "OKP",
            crv: "Ed25519",
            alg: "EdDSA",
            use: "sig",
            kid: "k_sf",
            x: rawEd25519Pub(kp.publicKey).toString("base64url"),
          },
        ],
      }),
      { status: 200 },
    );
  };

  const nowMs = 1766500000_000;
  const verifier = new JWKSVerifier({
    jwksUrl: "https://ogs.example.test/.well-known/jwks.json",
    expectedAud: "ogs-games",
    expectedTenant: "tnt_demo",
    refetchCooldownMs: 10_000,
    fetchImpl: coldFetch,
    nowMs: () => nowMs,
  });

  const tok = signJwt(kp.privateKey, "k_sf", "at+jwt", {
    iss: DEFAULT_ISSUER,
    aud: ["ogs-games"],
    sub: "ogs_sf_ts",
    tenant_id: "tnt_demo",
    app_id: "demo",
    role: "PLAYER",
    sv: 1,
    iat: 1766500000,
    exp: 1766500900,
  });

  // 20 concurrent cold verifies must trigger exactly 1 HTTP fetch
  const results = await Promise.all(Array.from({ length: 20 }, () => verifier.verifyAccessToken(tok)));
  assert.equal(results.length, 20);
  assert.equal(coldFetches, 1);
  assert.equal(sawAbortSignal, true);

  // Outage cooldown: 20 concurrent + 1 sequential retry against HTTP 503 must trigger only 1 fetch
  let outageFetches = 0;
  const outageFetch: typeof fetch = async () => {
    outageFetches += 1;
    await new Promise((r) => setTimeout(r, 15));
    return new Response("unavailable", { status: 503 });
  };
  const outageVerifier = new JWKSVerifier({
    jwksUrl: "https://ogs.example.test/.well-known/jwks.json",
    expectedAud: "ogs-games",
    expectedTenant: "tnt_demo",
    refetchCooldownMs: 30_000,
    fetchImpl: outageFetch,
    nowMs: () => nowMs,
  });
  await Promise.allSettled(Array.from({ length: 20 }, () => outageVerifier.verifyAccessToken(tok)));
  await assert.rejects(() => outageVerifier.verifyAccessToken(tok));
  assert.equal(outageFetches, 1);
});

test("server-ts WebhookVerifier: round-trip FulfillmentEvent & RefundNoticeEvent match s2s-fulfillment.yaml", async () => {
  const kp = crypto.generateKeyPairSync("ed25519");
  const verifier = new WebhookVerifier({
    publicKeys: { "k-wh-rt": kp.publicKey },
    nowMs: () => 1766470100_000,
  });

  const signHeaders = (eventId: string, rawBody: string) => {
    const ts = "1766470090";
    const msg = canonicalWebhookMessage(ts, eventId, rawBody);
    const sig = crypto.sign(null, Buffer.from(msg, "utf8"), kp.privateKey).toString("base64url");
    return {
      "X-OGS-Timestamp": ts,
      "X-OGS-Event-Id": eventId,
      "X-OGS-Key-Id": "k-wh-rt",
      "X-OGS-Signature-Ed25519": sig,
    };
  };

  const fulfillRaw = JSON.stringify({
    event_id: "evt_fulfill_rt_1",
    event_type: "SUBSCRIPTION_STARTED",
    tenant_id: "tnt_demo",
    app_id: "demo",
    openid: "ogs_1",
    legacy_uid: "uid_99",
    wallet_ownership_mode: "APP_OWNED_LEDGER",
    target_scope: { tenant_id: "tnt_demo", openid: "ogs_1", user_id: "u_1", server_id: "s1", role_id: "r1", content_ref: "vip:monthly" },
    idempotency_key: "idem_fulfill_rt_1",
    source: "SUBSCRIPTION",
    provider: "apple",
    provider_ref: "pref_1",
    provider_payment_ref: "ppay_1",
    provider_account_id: "pacc_1",
    environment: "production",
    sku_id: "vip_month",
    store_product_id: "com.demo.vip",
    product_type: "SUBSCRIPTION",
    grant_payload: { currency_code: "VIP_DAYS", amount: "30" },
    subscription: {
      lifecycle_state: "activate",
      provider_subscription_id: "sub_1",
      original_transaction_id: "orig_tx_1",
      linked_purchase_token: "lpt_1",
      expires_at: "2027-01-25T00:00:00Z",
      has_authoritative_expiry: true,
      auto_renew: true,
    },
    currency: "USD",
    currency_exponent: 2,
    gross_fiat_dec: "9.99",
    amount_minor_str: "999",
    external_order_id: "ord_rt_1",
    order_no: "ORD-1",
    out_order_no: "OUT-1",
    extras_params: "k=v",
    issued_at: "2026-12-25T00:00:00Z",
  });
  const fulfill = await verifier.verifyFulfillment(signHeaders("evt_fulfill_rt_1", fulfillRaw), fulfillRaw);
  assert.equal(fulfill.legacy_uid, "uid_99");
  assert.equal(fulfill.provider_ref, "pref_1");
  assert.equal(fulfill.provider_payment_ref, "ppay_1");
  assert.equal(fulfill.provider_account_id, "pacc_1");
  assert.equal(fulfill.store_product_id, "com.demo.vip");
  assert.equal(fulfill.currency_exponent, 2);
  assert.equal(fulfill.amount_minor_str, "999");
  assert.equal(fulfill.order_no, "ORD-1");
  assert.equal(fulfill.out_order_no, "OUT-1");
  assert.equal(fulfill.extras_params, "k=v");
  assert.equal(fulfill.subscription?.lifecycle_state, "activate");
  assert.equal(fulfill.subscription?.original_transaction_id, "orig_tx_1");
  assert.equal(fulfill.subscription?.linked_purchase_token, "lpt_1");
  assert.equal(fulfill.subscription?.has_authoritative_expiry, true);
  assert.equal(fulfill.subscription?.auto_renew, true);

  const refundRaw = JSON.stringify({
    event_id: "evt_refund_rt_1",
    event_type: "DISPUTE",
    notice_kind: "dispute",
    dispute_state: "created",
    tenant_id: "tnt_demo",
    app_id: "demo",
    openid: "ogs_1",
    idempotency_key: "idem_refund_rt_1",
    original_external_order_id: "ord_rt_1",
    order_no: "ORD-1",
    provider: "stripe",
    provider_ref: "dp_1",
    currency: "USD",
    currency_exponent: 2,
    refund_amount_dec: "9.99",
    refund_amount_minor_str: "999",
    is_partial: false,
    reason: "chargeback",
    issued_at: "2026-12-25T00:00:00Z",
  });
  const refund = await verifier.verifyRefundNotice(signHeaders("evt_refund_rt_1", refundRaw), refundRaw);
  assert.equal(refund.dispute_state, "created");
  assert.equal(refund.order_no, "ORD-1");
  assert.equal(refund.provider_ref, "dp_1");
  assert.equal(refund.currency_exponent, 2);
  assert.equal(refund.refund_amount_minor_str, "999");
});

test("server-ts JWKSVerifier: evicts signing keys removed from JWKS while preserving explicit staticKeys", async () => {
  const kp1 = crypto.generateKeyPairSync("ed25519");
  const kp2 = crypto.generateKeyPairSync("ed25519");
  const kpStatic = crypto.generateKeyPairSync("ed25519");
  let rotatedOut = false;

  const mockFetch: typeof fetch = async () => {
    const keys = rotatedOut
      ? [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "k2", x: rawEd25519Pub(kp2.publicKey).toString("base64url") }]
      : [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "k1", x: rawEd25519Pub(kp1.publicKey).toString("base64url") }];
    return new Response(JSON.stringify({ keys }), { status: 200 });
  };

  let nowMs = 1766500000_000;
  const verifier = new JWKSVerifier({
    jwksUrl: "https://ogs.example.test/.well-known/jwks.json",
    expectedAud: "ogs-games",
    expectedTenant: "tnt_demo",
    refetchCooldownMs: 1,
    staticKeys: { "k-static": kpStatic.publicKey },
    fetchImpl: mockFetch,
    nowMs: () => nowMs,
  });

  const makeTok = (priv: crypto.KeyObject, kid: string) =>
    signJwt(priv, kid, "at+jwt", {
      iss: DEFAULT_ISSUER,
      aud: ["ogs-games"],
      sub: "ogs_evict_ts",
      tenant_id: "tnt_demo",
      app_id: "demo",
      role: "PLAYER",
      sv: 1,
      iat: 1766500000,
      exp: 1766500900,
    });

  const tok1 = makeTok(kp1.privateKey, "k1");
  const tok2 = makeTok(kp2.privateKey, "k2");
  const tokStatic = makeTok(kpStatic.privateKey, "k-static");

  assert.equal((await verifier.verifyAccessToken(tok1)).sub, "ogs_evict_ts");
  assert.equal((await verifier.verifyAccessToken(tokStatic)).sub, "ogs_evict_ts");

  // Rotate JWKS to {k2} only and refresh
  rotatedOut = true;
  nowMs += 1000;
  await verifier.refreshJwks();

  // k1 MUST be rejected even though exp is still valid
  await assert.rejects(
    () => verifier.verifyAccessToken(tok1),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "UNKNOWN_KID",
  );
  // k2 and explicit static key MUST succeed
  assert.equal((await verifier.verifyAccessToken(tok2)).sub, "ogs_evict_ts");
  assert.equal((await verifier.verifyAccessToken(tokStatic)).sub, "ogs_evict_ts");
});

test("server-ts WebhookVerifier: requireHmac fails closed without secret and expectedTenantId/expectedAppId rejects cross-tenant events", async () => {
  const kp = crypto.generateKeyPairSync("ed25519");

  assert.throws(
    () => new WebhookVerifier({ publicKeys: { k1: kp.publicKey }, requireHmac: true }),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "CONFIG_ERROR",
  );
  assert.throws(
    () => new WebhookVerifier({ publicKeys: { k1: kp.publicKey }, requireHmac: true, hmacSecret: "" }),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "CONFIG_ERROR",
  );
  assert.throws(
    () => new WebhookVerifier({ publicKeys: { k1: kp.publicKey }, expectedTenantId: "   " }),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "CONFIG_ERROR",
  );
  assert.throws(
    () => new WebhookVerifier({ publicKeys: { k1: kp.publicKey }, expectedAppId: "\t " }),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "CONFIG_ERROR",
  );

  const verifier = new WebhookVerifier({
    publicKeys: { k1: kp.publicKey },
    expectedTenantId: "tnt_alpha",
    expectedAppId: "app_alpha",
    nowMs: () => 1766470100_000,
  });

  const signHeaders = (eventId: string, rawBody: string) => {
    const ts = "1766470090";
    const msg = canonicalWebhookMessage(ts, eventId, rawBody);
    const sig = crypto.sign(null, Buffer.from(msg, "utf8"), kp.privateKey).toString("base64url");
    return {
      "X-OGS-Timestamp": ts,
      "X-OGS-Event-Id": eventId,
      "X-OGS-Key-Id": "k1",
      "X-OGS-Signature-Ed25519": sig,
    };
  };

  const okBody = JSON.stringify({
    event_id: "evt_ts_ok",
    event_type: "SESSION_REVOKED",
    tenant_id: "tnt_alpha",
    app_id: "app_alpha",
    openid: "ogs_1",
    session_version: 2,
    reason: "logout",
    revoked_at: "2026-12-25T00:00:00Z",
  });
  const okEvt = await verifier.verifySessionRevoked(signHeaders("evt_ts_ok", okBody), okBody);
  assert.equal(okEvt.tenant_id, "tnt_alpha");

  const crossTenantBody = JSON.stringify({
    event_id: "evt_ts_other_t",
    event_type: "SESSION_REVOKED",
    tenant_id: "tnt_beta",
    app_id: "app_alpha",
    openid: "ogs_1",
    session_version: 2,
    reason: "logout",
    revoked_at: "2026-12-25T00:00:00Z",
  });
  await assert.rejects(
    () => verifier.verifySessionRevoked(signHeaders("evt_ts_other_t", crossTenantBody), crossTenantBody),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_TENANT_MISMATCH",
  );

  const crossAppBody = JSON.stringify({
    event_id: "evt_ts_other_a",
    event_type: "SESSION_REVOKED",
    tenant_id: "tnt_alpha",
    app_id: "app_beta",
    openid: "ogs_1",
    session_version: 2,
    reason: "logout",
    revoked_at: "2026-12-25T00:00:00Z",
  });
  await assert.rejects(
    () => verifier.verifySessionRevoked(signHeaders("evt_ts_other_a", crossAppBody), crossAppBody),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_TENANT_MISMATCH",
  );

  // Signed JSON literal `null` or array MUST throw OgsServerAuthError (never raw TypeError)
  await assert.rejects(
    () => verifier.verify(signHeaders("evt_ts_null", "null"), "null"),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_INVALID_PAYLOAD",
  );
  await assert.rejects(
    () => verifier.verify(signHeaders("evt_ts_arr", "[]"), "[]"),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_INVALID_PAYLOAD",
  );

  // Wave 8B R2 Sev-3 #4: verifyJson with malformed JSON MUST throw OgsServerAuthError even when tenant/app binding is unset
  const unboundVerifier = new WebhookVerifier({
    publicKeys: { k1: kp.publicKey },
    nowMs: () => 1766470100_000,
  });
  await assert.rejects(
    () => unboundVerifier.verifyJson(signHeaders("evt_ts_badjson", "{not-json"), "{not-json"),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_INVALID_PAYLOAD",
  );
  await assert.rejects(
    () => unboundVerifier.verifySessionRevoked(signHeaders("evt_ts_badjson2", "{not-json"), "{not-json"),
    (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_INVALID_PAYLOAD",
  );

  // Wave 9B v2.0.1 Sev-3 #12: null body, null gross_fiat_dec, and numeric amount/currency MUST throw OgsServerAuthError (never raw TypeError)
  for (const [idx, badBody] of [
    "null",
    "[]",
    "123",
    JSON.stringify({
      event_id: "evt_null_amt",
      event_type: "FULFILLMENT",
      tenant_id: "tnt_alpha",
      app_id: "app_alpha",
      openid: "ogs_1",
      wallet_ownership_mode: "APP_OWNED_LEDGER",
      idempotency_key: "ik_1",
      source: "IAP",
      provider: "APPLE_IAP",
      environment: "prod",
      sku_id: "gem_100",
      product_type: "CONSUMABLE",
      grant_payload: {},
      currency: "USD",
      gross_fiat_dec: null,
      external_order_id: "ord_1",
      issued_at: "2026-12-25T00:00:00Z",
    }),
    JSON.stringify({
      event_id: "evt_num_amt",
      event_type: "FULFILLMENT",
      tenant_id: "tnt_alpha",
      app_id: "app_alpha",
      openid: "ogs_1",
      wallet_ownership_mode: "APP_OWNED_LEDGER",
      idempotency_key: "ik_2",
      source: "IAP",
      provider: "APPLE_IAP",
      environment: "prod",
      sku_id: "gem_100",
      product_type: "CONSUMABLE",
      grant_payload: {},
      currency: "USD",
      gross_fiat_dec: 9.99,
      external_order_id: "ord_2",
      issued_at: "2026-12-25T00:00:00Z",
    }),
    JSON.stringify({
      event_id: "evt_num_cur",
      event_type: "FULFILLMENT",
      tenant_id: "tnt_alpha",
      app_id: "app_alpha",
      openid: "ogs_1",
      wallet_ownership_mode: "APP_OWNED_LEDGER",
      idempotency_key: "ik_3",
      source: "IAP",
      provider: "APPLE_IAP",
      environment: "prod",
      sku_id: "gem_100",
      product_type: "CONSUMABLE",
      grant_payload: {},
      currency: 840,
      gross_fiat_dec: "9.99",
      external_order_id: "ord_3",
      issued_at: "2026-12-25T00:00:00Z",
    }),
    JSON.stringify({
      event_id: "evt_nonfiat_num_amt",
      event_type: "FULFILLMENT",
      tenant_id: "tnt_alpha",
      app_id: "app_alpha",
      openid: "ogs_1",
      wallet_ownership_mode: "APP_OWNED_LEDGER",
      idempotency_key: "ik_4",
      source: "REWARDED_AD",
      provider: "ADMOB",
      environment: "prod",
      sku_id: "ad_50",
      product_type: "CONSUMABLE",
      grant_payload: {},
      gross_fiat_dec: 0,
      external_order_id: "ord_4",
      issued_at: "2026-12-25T00:00:00Z",
    }),
  ].entries()) {
    await assert.rejects(
      () => unboundVerifier.verifyFulfillment(signHeaders(`evt_malformed_${idx}`, badBody), badBody),
      (err: unknown) => err instanceof OgsServerAuthError && err.code === "WEBHOOK_INVALID_PAYLOAD",
      `Malformed fulfillment payload #${idx} must throw OgsServerAuthError(WEBHOOK_INVALID_PAYLOAD), never TypeError`,
    );
  }

  // Non-fiat source with gross_fiat_dec: null must be accepted cleanly without TypeError
  const nonFiatNullAmtBody = JSON.stringify({
    event_id: "evt_nonfiat_null_ok",
    event_type: "FULFILLMENT",
    tenant_id: "tnt_alpha",
    app_id: "app_alpha",
    openid: "ogs_1",
    wallet_ownership_mode: "APP_OWNED_LEDGER",
    idempotency_key: "ik_5",
    source: "MAIL_CLAIM",
    provider: "OGS_LIVEOPS",
    environment: "prod",
    sku_id: "mail_reward",
    product_type: "CONSUMABLE",
    grant_payload: {},
    gross_fiat_dec: null,
    external_order_id: "ord_5",
    issued_at: "2026-12-25T00:00:00Z",
  });
  const okNonFiat = await unboundVerifier.verifyFulfillment(
    signHeaders("evt_nonfiat_null_ok", nonFiatNullAmtBody),
    nonFiatNullAmtBody,
  );
  assert.equal(okNonFiat.source, "MAIL_CLAIM");
});
