import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  assertDecimalAmount,
  filterAllowedProviders,
  isValidDecimalAmount,
  mergeConfig3Tier,
  validateAdSsvCallback,
  validateJwtClaims,
} from "../src/core/index.ts";
import { STORE_SAFE_PROFILE } from "../src/profiles/store-safe/index.ts";
import { WEB_PORTAL_MINIAPP_PROFILE } from "../src/profiles/web-portal-miniapp/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");

function loadJson<T>(relativePath: string): T {
  const fullPath = resolve(REPO_ROOT, relativePath);
  return JSON.parse(readFileSync(fullPath, "utf-8")) as T;
}

test("checkout-sku-decimal.json: valid and invalid decimal money strings", () => {
  const vector = loadJson<{
    valid_decimals: string[];
    invalid_decimals: string[];
    sku_fixture: {
      settlement: { price_dec: string };
      grant_payload: { amount: string; bonus_amount: string };
    };
  }>("contracts/test-vectors/checkout-sku-decimal.json");

  for (const val of vector.valid_decimals) {
    assert.equal(isValidDecimalAmount(val), true, `expected valid decimal: ${val}`);
    assert.equal(assertDecimalAmount(val), val);
  }

  for (const bad of vector.invalid_decimals) {
    assert.equal(isValidDecimalAmount(bad), false, `expected invalid decimal: ${bad}`);
    assert.throws(() => assertDecimalAmount(bad));
  }

  // Strictly forbid JavaScript numbers (float/int) for money
  for (const numeric of [0, 1, 99.99, 100000, NaN, Infinity, null, undefined]) {
    assert.equal(isValidDecimalAmount(numeric), false);
    assert.throws(() => assertDecimalAmount(numeric));
  }

  assert.equal(assertDecimalAmount(vector.sku_fixture.settlement.price_dec), "100000.0000");
  assert.equal(assertDecimalAmount(vector.sku_fixture.grant_payload.amount), "500");
  assert.equal(assertDecimalAmount(vector.sku_fixture.grant_payload.bonus_amount), "50");
});

test("auth-jwks-claims.json: valid and invalid JWT claims", () => {
  const vector = loadJson<{
    valid_claims: Array<{ name: string; claims: Record<string, unknown> }>;
    invalid_claims: Array<{ name: string; reason: string; claims: Record<string, unknown> }>;
  }>("contracts/test-vectors/auth-jwks-claims.json");

  for (const entry of vector.valid_claims) {
    const validated = validateJwtClaims(entry.claims);
    assert.equal(validated.sub.startsWith("ogs_"), true, entry.name);
    assert.ok(validated.exp - validated.iat <= 900, entry.name);
  }

  for (const entry of vector.invalid_claims) {
    assert.throws(
      () => validateJwtClaims(entry.claims),
      `expected invalid claim to fail: ${entry.name} (${entry.reason})`,
    );
  }
});

test("3-tier config merge and build profile payment gating (2 clean profiles)", () => {
  const mergeCases: Array<{
    name: string;
    allow_platform_default_fallback: boolean;
    platform_default: Record<string, unknown>;
    tenant_override: Record<string, unknown>;
    app_channel_override: Record<string, unknown>;
    expected: Record<string, unknown>;
  }> = [
    {
      name: "app_channel_overrides_tenant_and_platform_with_fallback",
      allow_platform_default_fallback: true,
      platform_default: { timeout_ms: 5000, retry: 3, provider: "DEFAULT" },
      tenant_override: { timeout_ms: 3000, brand_locale: "vi" },
      app_channel_override: { retry: 1, provider: "CUSTOM" },
      expected: { timeout_ms: 3000, retry: 1, provider: "CUSTOM", brand_locale: "vi" },
    },
    {
      name: "fallback_disabled_ignores_platform_default",
      allow_platform_default_fallback: false,
      platform_default: { timeout_ms: 5000, retry: 3 },
      tenant_override: { brand_locale: "en" },
      app_channel_override: { retry: 2 },
      expected: { brand_locale: "en", retry: 2 },
    },
  ];

  for (const mc of mergeCases) {
    const merged = mergeConfig3Tier(
      mc.platform_default,
      mc.tenant_override,
      mc.app_channel_override,
      mc.allow_platform_default_fallback,
    );
    assert.deepEqual(merged, mc.expected, mc.name);
  }

  const configured = ["APPLE_IAP", "GOOGLE_IAP", "STRIPE", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN"];
  assert.deepEqual(
    filterAllowedProviders(configured, STORE_SAFE_PROFILE.allowedProviders),
    ["APPLE_IAP", "GOOGLE_IAP"],
    "STORE_SAFE",
  );
  assert.deepEqual(
    filterAllowedProviders(configured, WEB_PORTAL_MINIAPP_PROFILE.allowedProviders),
    ["STRIPE", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN"],
    "WEB_PORTAL_MINIAPP",
  );
});

test("ads-ssv-callback.json: valid AdMob SSV callback and numeric reward_amount rejection", () => {
  const vector = loadJson<{
    valid_callbacks: Array<Record<string, unknown>>;
    invalid_callbacks: Array<{ name: string; payload: Record<string, unknown> }>;
  }>("contracts/test-vectors/ads-ssv-callback.json");

  for (const valid of vector.valid_callbacks) {
    const parsed = validateAdSsvCallback(valid);
    assert.equal(parsed.network, "ADMOB");
    assert.equal(parsed.reward_amount_dec, "1");
  }

  for (const invalid of vector.invalid_callbacks) {
    assert.throws(
      () => validateAdSsvCallback(invalid.payload),
      `expected invalid callback to throw: ${invalid.name}`,
    );
  }
});

test("s2s-signing-canonical.json: canonical digest and HMAC-SHA256 parity", () => {
  const vector = loadJson<{
    timestamp: string;
    event_id: string;
    raw_body: string;
    hmac_secret_utf8: string;
    expected_canonical_prefix: string;
    expected_body_sha256_hex: string;
    expected_canonical_message: string;
    expected_hmac_sha256_hex: string;
  }>("contracts/test-vectors/s2s-signing-canonical.json");

  const bodyHash = createHash("sha256").update(vector.raw_body, "utf8").digest("hex");
  assert.equal(bodyHash, vector.expected_body_sha256_hex);

  const canonical = `${vector.timestamp}.${vector.event_id}.${bodyHash}`;
  assert.equal(canonical.startsWith(vector.expected_canonical_prefix), true);
  assert.equal(canonical, vector.expected_canonical_message);

  const hmac = createHmac("sha256", Buffer.from(vector.hmac_secret_utf8, "utf8"))
    .update(canonical, "utf8")
    .digest("hex");
  assert.equal(hmac, vector.expected_hmac_sha256_hex);
});

test("sdks/profiles.json: profile definitions match Web SDK constants 1:1", () => {
  const profilesJson = loadJson<{
    profiles: Record<
      string,
      { allowed_payment_plugins: string[]; allowed_features: string[] }
    >;
  }>("sdks/profiles.json");

  assert.deepEqual(
    [...STORE_SAFE_PROFILE.allowedProviders],
    profilesJson.profiles.STORE_SAFE.allowed_payment_plugins,
  );
  assert.deepEqual(
    [...WEB_PORTAL_MINIAPP_PROFILE.allowedProviders],
    profilesJson.profiles.WEB_PORTAL_MINIAPP.allowed_payment_plugins,
  );
});
