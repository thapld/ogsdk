import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";

import {
  OgsCaptchaRequiredError,
  OgsError,
  OgsStepUpRequiredError,
  buildCanonicalDeviceProofMessage,
  createStoreSafeClient,
  solveAltchaChallenge,
  type AltchaChallenge,
  type FetchLike,
  type OgsConfigCacheStorage,
  type OgsSession,
} from "../src/profiles/store-safe/index.ts";
import { createWebPortalMiniAppClient } from "../src/profiles/web-portal-miniapp/index.ts";

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
  });
}

function makeSession(accessToken: string, refreshToken: string, expiresIn = 900): OgsSession {
  return {
    access_token: accessToken,
    refresh_token: refreshToken,
    token_type: "Bearer",
    expires_in: expiresIn,
    openid: "ogs_player_w6b_001",
  };
}

test("Wave 6B Web: monotonic clock, X-OGS-Server-Time, proactive refresh, and single-flight 401 replay", async () => {
  let monoMs = 1_000;
  let refreshCalls = 0;
  let roleCalls = 0;
  const authHeaders: string[] = [];

  const mockFetch: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    const hdrs = (init?.headers ?? {}) as Record<string, string>;
    if (url.pathname === "/v1/auth/guest") {
      return jsonResponse(200, makeSession("at_initial", "rt_initial_1234567890", 900), {
        "X-OGS-Server-Time": "1766500000",
      });
    }
    if (url.pathname === "/v1/auth/refresh") {
      refreshCalls += 1;
      // Simulate brief async latency to verify single-flight deduplication across concurrent callers.
      await new Promise((r) => setTimeout(r, 15));
      return jsonResponse(
        200,
        makeSession(`at_refreshed_${refreshCalls}`, `rt_refreshed_${refreshCalls}_12345678`, 900),
        { "X-OGS-Server-Time": "1766500850" },
      );
    }
    if (url.pathname === "/v1/player/role") {
      roleCalls += 1;
      authHeaders.push(hdrs.Authorization ?? "");
      if (hdrs.Authorization === "Bearer at_refreshed_1" && roleCalls === 2) {
        return jsonResponse(401, { code: "TOKEN_EXPIRED", message: "access token expired" });
      }
      return jsonResponse(200, { recorded: true }, { "X-OGS-Server-Time": "1766500860" });
    }
    return jsonResponse(404, { code: "NOT_FOUND", message: "not found" });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
    monotonicNowMs: () => monoMs,
  });

  await client.loginGuest({ device_id_hash: "device_hash_w6b_0001" });
  assert.equal(client.getEstimatedServerUnixSec(), 1766500000);
  assert.equal(client.getAccessTokenRemainingSeconds(), 900);

  // Advance monotonic clock by 850s -> only 50s remaining (<= 60s threshold) -> proactive refresh!
  monoMs += 850_000;
  assert.equal(client.getEstimatedServerUnixSec(), 1766500850);

  // Concurrent calls should share a single refresh call via CrossTabRefreshCoordinator.
  await Promise.all([
    client.upsertPlayerRole({
      server_id: "s1",
      server_name: "S1",
      role_id: "r1",
      role_name: "Hero",
      role_level: 10,
    }),
    client.upsertPlayerRole({
      server_id: "s1",
      server_name: "S1",
      role_id: "r1",
      role_name: "Hero",
      role_level: 11,
    }),
  ]);

  // First refresh was proactive (1); second call got 401 and triggered single-flight 401 replay (2).
  assert.equal(refreshCalls, 2);
  assert.equal(client.getSession()?.access_token, "at_refreshed_2");
  assert.ok(authHeaders.includes("Bearer at_refreshed_2"));
});

test("Wave 6B Web: HttpOnly cookie refresh mode sends credentials include and X-OGS-Client: ogsdk", async () => {
  const seenInits: Array<{ path: string; credentials?: RequestCredentials; headers: Record<string, string>; body?: string }> = [];

  const mockFetch: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    seenInits.push({
      path: url.pathname,
      credentials: init?.credentials,
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: typeof init?.body === "string" ? init.body : undefined,
    });
    if (url.pathname === "/v1/auth/telegram/miniapp") {
      return jsonResponse(200, makeSession("at_tg_1", "", 900));
    }
    if (url.pathname === "/v1/auth/refresh") {
      return jsonResponse(200, makeSession("at_tg_2", "", 900));
    }
    return jsonResponse(200, { revoked: true });
  };

  const client = createWebPortalMiniAppClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_miniapp",
    tenantId: "tnt_demo",
    version: "1.1.0",
    useCookieRefresh: true,
    fetchImpl: mockFetch,
  });

  await client.loginTelegramMiniApp("query_id=AAHdF6IQAAAAAN0XohDhrOrc&user=%7B%22id%22%3A1%7D&hash=abc");
  const refreshed = await client.refreshToken();
  assert.equal(refreshed.access_token, "at_tg_2");

  const refreshCall = seenInits.find((c) => c.path === "/v1/auth/refresh");
  assert.ok(refreshCall);
  assert.equal(refreshCall.credentials, "include");
  assert.equal(refreshCall.headers["X-OGS-Client"], "ogsdk");
  assert.equal(refreshCall.body, "{}");
});

test("Wave 6B Web: 2FA/TOTP, 428 OgsStepUpRequiredError, logoutAll, deleteAccount, and sessions", async () => {
  const mockFetch: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    const hdrs = (init?.headers ?? {}) as Record<string, string>;
    if (url.pathname === "/v1/auth/guest") {
      return jsonResponse(200, makeSession("at_1", "rt_1_1234567890123456"));
    }
    if (url.pathname === "/v1/auth/sessions") {
      return jsonResponse(200, {
        sessions: [
          {
            family_id: "fam_01",
            device_id: "dev_web_01",
            platform: "WEB",
            created_at: "2026-12-25T00:00:00Z",
            last_used_at: "2026-12-25T01:00:00Z",
            current: true,
          },
        ],
      });
    }
    if (url.pathname === "/v1/auth/mfa/totp/enroll") {
      return jsonResponse(200, {
        otpauth_uri: "otpauth://totp/OGS:ogs_player_w6b_001?secret=JBSWY3DPEHPK3PXP",
        secret: "JBSWY3DPEHPK3PXP",
        issuer: "OGS",
        account_name: "ogs_player_w6b_001",
        digits: 6,
        period: 30,
      });
    }
    if (url.pathname === "/v1/auth/mfa/totp/activate") {
      return jsonResponse(200, { activated: true, recovery_codes: ["ABCD-1234", "EFGH-5678"] });
    }
    if (url.pathname === "/v1/auth/logout-all") {
      if (!hdrs["X-OGS-Step-Up-Token"]) {
        return jsonResponse(428, {
          code: "STEP_UP_REQUIRED",
          message: "step-up verification required",
          challenge_id: "ch_stepup_001",
          scope: "ogs:logout-all",
          allowed_methods: ["totp", "recovery_code"],
          expires_in: 300,
        });
      }
      return jsonResponse(200, { revoked: true, revoked_sessions: 3, session_version: 2 });
    }
    if (url.pathname === "/v1/auth/mfa/step-up/verify") {
      return jsonResponse(200, {
        step_up_token: "su_jwt_verified",
        scope: "ogs:logout-all",
        expires_in: 300,
      });
    }
    if (url.pathname === "/v1/auth/mfa/totp/disable") {
      return jsonResponse(200, { disabled: true });
    }
    if (url.pathname === "/v1/auth/mfa/recovery-codes/regenerate") {
      return jsonResponse(200, { recovery_codes: ["NEW1-1111"] });
    }
    if (url.pathname === "/v1/auth/account-delete") {
      return jsonResponse(200, { deleted: true, session_version: 3 });
    }
    return jsonResponse(404, { code: "NOT_FOUND", message: "not found" });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
  });

  await client.loginGuest({ device_id_hash: "device_hash_w6b_0002" });
  const sessions = await client.listSessions();
  assert.equal(sessions.sessions.length, 1);

  const enrolled = await client.enrollTotp("OGS");
  assert.equal(enrolled.digits, 6);
  const activated = await client.activateTotp("123456");
  assert.equal(activated.activated, true);

  // Trigger 428 STEP_UP_REQUIRED
  let stepUpErr: OgsStepUpRequiredError | null = null;
  try {
    await client.logoutAll();
  } catch (err) {
    assert.ok(err instanceof OgsStepUpRequiredError);
    stepUpErr = err;
  }
  assert.ok(stepUpErr);
  assert.equal(stepUpErr.challengeId, "ch_stepup_001");
  assert.deepEqual(stepUpErr.allowedMethods, ["totp", "recovery_code"]);

  const verified = await client.verifyStepUp({
    challenge_id: stepUpErr.challengeId,
    method: "totp",
    code: "123456",
  });
  assert.equal(verified.step_up_token, "su_jwt_verified");

  const regen = await client.regenerateRecoveryCodes(verified.step_up_token);
  assert.equal(regen.recovery_codes[0], "NEW1-1111");
  const disabled = await client.disableTotp(verified.step_up_token);
  assert.equal(disabled.disabled, true);

  const logoutAllRes = await client.logoutAll(verified.step_up_token);
  assert.equal(logoutAllRes.revoked_sessions, 3);
  assert.equal(client.getSession(), null);

  await client.loginGuest({ device_id_hash: "device_hash_w6b_0002" });
  const delRes = await client.deleteAccount({ reason: "user_request", stepUpToken: "su_del" });
  assert.equal(delRes.deleted, true);
  assert.equal(client.getSession(), null);
});

test("Wave 6B Web: Trusted Device ES256 non-extractable keypair + X-OGS-Device-Proof cryptographic verify", async () => {
  let registeredJwk: Record<string, unknown> | null = null;

  const mockFetch: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname === "/v1/auth/guest") {
      return jsonResponse(200, makeSession("at_dev", "rt_dev_1234567890123456"), {
        "X-OGS-Server-Time": "1766501000",
      });
    }
    if (url.pathname === "/v1/auth/devices/trust") {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      registeredJwk = parsed.public_key_jwk as Record<string, unknown>;
      return jsonResponse(201, {
        device_id: parsed.device_id,
        device_name: parsed.device_name,
        platform: "WEB",
        trusted_until: "2027-02-01T00:00:00Z",
        created_at: "2026-12-25T00:00:00Z",
      });
    }
    if (url.pathname === "/v1/auth/devices") {
      return jsonResponse(200, { devices: [{ device_id: "dev_es256_001", trusted_until: "2027-02-01T00:00:00Z", created_at: "2026-12-25T00:00:00Z" }] });
    }
    if (url.pathname.startsWith("/v1/auth/devices/")) {
      return jsonResponse(200, { revoked: true, revoked_sessions: 1 });
    }
    return jsonResponse(404, { code: "NOT_FOUND", message: "not found" });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    deviceId: "dev_es256_001",
    version: "1.1.0",
    fetchImpl: mockFetch,
  });

  await client.loginGuest({ device_id_hash: "device_hash_w6b_0003" });
  const trusted = await client.trustDevice({ device_name: "Chrome Mac" }, "su_trust_tok");
  assert.equal(trusted.device_id, "dev_es256_001");
  const jwk = registeredJwk as Record<string, unknown> | null;
  assert.ok(jwk);
  assert.equal(jwk.kty, "EC");
  assert.equal(jwk.crv, "P-256");

  // Sign device proof & verify using Node crypto with registered public JWK!
  const proof = await client.signDeviceProof("nonce_12345678");
  const parts = proof.split(".");
  assert.equal(parts.length, 4);
  const [devId, tsStr, nonce, sigB64Url] = parts;
  assert.equal(devId, "dev_es256_001");
  assert.equal(nonce, "nonce_12345678");

  const canonical = buildCanonicalDeviceProofMessage(nonce, Number(tsStr), "tnt_demo", devId);
  const pubKey = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: "jwk" });
  const sigBytes = Buffer.from(sigB64Url, "base64url");
  assert.equal(sigBytes.length, 64);
  const ok = crypto.verify(
    "sha256",
    Buffer.from(canonical, "utf8"),
    { key: pubKey, dsaEncoding: "ieee-p1363" },
    sigBytes,
  );
  assert.equal(ok, true, "ES256 P-256 device proof must verify against registered JWK");

  const devs = await client.listDevices();
  assert.equal(devs.devices.length, 1);

  const revoked = await client.revokeDevice("dev_es256_001", "su_revoke");
  assert.equal(revoked.revoked, true);
});

test("Wave 6B Web: native ALTCHA SHA-256 PoW solver + 403 CAPTCHA_REQUIRED parsing", async () => {
  const salt = "aabbccddeeff001122334455?action=guest_register&expires=1999999999&tenant=tnt_demo|";
  const secretNumber = 317;
  const challengeHex = crypto.createHash("sha256").update(`${salt}${secretNumber}`).digest("hex");
  const challenge: AltchaChallenge = {
    algorithm: "SHA-256",
    challenge: challengeHex,
    salt,
    maxnumber: 1000,
    signature: "deadbeef".repeat(8),
    risk_tier: "medium",
  };

  const solved = await solveAltchaChallenge(challenge);
  assert.equal(solved.payload.number, secretNumber);
  const decoded = JSON.parse(Buffer.from(solved.token, "base64").toString("utf8")) as Record<string, unknown>;
  assert.equal(decoded.number, secretNumber);
  assert.equal(decoded.challenge, challengeHex);

  const mockFetch: FetchLike = async (input) => {
    const url = new URL(String(input));
    if (url.pathname === "/v1/auth/guest") {
      return jsonResponse(403, {
        code: "CAPTCHA_REQUIRED",
        message: "captcha verification required",
        provider: "altcha",
        risk_tier: "medium",
        challenge,
      });
    }
    return jsonResponse(200, challenge);
  };

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
  });

  await assert.rejects(
    () => client.loginGuest({ device_id_hash: "device_hash_w6b_0004" }),
    (err: unknown) => {
      assert.ok(err instanceof OgsCaptchaRequiredError);
      assert.equal(err.provider, "altcha");
      assert.equal(err.challenge?.challenge, challengeHex);
      return true;
    },
  );
});

test("Wave 6B Web: LiveOps callbacks, typed feature flags with disk cache, telemetry redaction & safe GET retry", async () => {
  const storageMap = new Map<string, string>();
  const diskCache: OgsConfigCacheStorage = {
    getItem: (k) => storageMap.get(k) ?? null,
    setItem: (k, v) => {
      storageMap.set(k, v);
    },
    removeItem: (k) => {
      storageMap.delete(k);
    },
  };

  let configAttempts = 0;
  const mockFetch: FetchLike = async () => {
    configAttempts += 1;
    if (configAttempts === 1) {
      return jsonResponse(503, { code: "SERVICE_UNAVAILABLE", message: "transient" });
    }
    return jsonResponse(
      200,
      {
        tenantId: "tnt_demo",
        appId: "demo_app",
        configHash: "0123456789abcdef0123456789abcdef",
        buildProfile: "STORE_SAFE",
        authMethods: ["GUEST", "PASSKEY"],
        paymentPolicy: { allowedMethods: ["APPLE_IAP"], walletOwnershipMode: "APP_OWNED_LEDGER" },
        adPlacements: [],
        manifestUrls: {
          i18n: "https://cdn.example.test/i18n.json",
          fonts: "https://cdn.example.test/fonts.json",
          art: "https://cdn.example.test/art.json",
          audio: "https://cdn.example.test/audio.json",
        },
        maintenance: true,
        minVersion: "2.0.0",
        forceUpdate: true,
        featureFlags: {
          enable_passkey: true,
          welcome_banner: "Hello",
          max_retries: 5,
          store_url: "https://apps.apple.com/app/id123",
          "kill_switch.chat": true,
          "kill_switch_reason.chat": "maintenance_window",
        },
      },
      { ETag: '"cfg-v2"' },
    );
  };

  const events: string[] = [];
  const flushed: unknown[] = [];
  const reportedErrors: string[] = [];

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
    retryBaseDelayMs: 1,
    configCacheStorage: diskCache,
    liveOps: {
      onMaintenance: (info) => events.push(`maint:${info.maintenance}`),
      onForceUpdate: (minVer, storeUrl) => events.push(`update:${minVer}:${storeUrl}`),
      onKillSwitch: (mod, reason) => events.push(`kill:${mod}:${reason}`),
    },
    telemetry: {
      maxQueueSize: 3,
      batchSize: 2,
      onFlush: (batch) => {
        flushed.push(...batch);
      },
      onError: (rep) => reportedErrors.push(rep.code),
    },
  });

  const cfg = await client.fetchRuntimeConfig();
  assert.equal(configAttempts, 2, "Safe GET should automatically retry transient 503 once");
  assert.equal(cfg.data.maintenance, true);
  assert.deepEqual(events, [
    "maint:true",
    "update:2.0.0:https://apps.apple.com/app/id123",
    "kill:chat:maintenance_window",
  ]);
  assert.equal(client.getFlagBool("enable_passkey", false), true);
  assert.equal(client.getFlagString("welcome_banner", ""), "Hello");
  assert.equal(client.getFlagInt("max_retries", 0), 5);

  // Cold-boot new client from non-sensitive disk cache without network!
  const offlineClient = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
    configCacheStorage: diskCache,
  });
  assert.equal(offlineClient.getFlagBool("enable_passkey", false), true);
  assert.equal(offlineClient.getFlagString("welcome_banner", ""), "Hello");
  assert.equal(offlineClient.getFlagInt("max_retries", 0), 5);

  // Telemetry redaction + bounded queue + error hook
  const ev1 = client.track("login_clicked", {
    access_token: "secret_jwt",
    phone_e164: "+84901234567",
    raw_phone: "+84901234567",
    screen: "lobby",
  });
  assert.equal(ev1?.props.access_token, "[REDACTED]");
  assert.equal(ev1?.props.phone_e164, "[REDACTED]");
  assert.equal(ev1?.props.raw_phone, "[REDACTED]");
  assert.equal(ev1?.props.screen, "lobby");

  client.track("e2");
  client.track("e3");
  client.track("e4"); // ev1 evicted because maxQueueSize = 3
  assert.equal(client.telemetry.pendingCount(), 3);

  await client.flushTelemetry();
  assert.equal(flushed.length, 2);
  client.reportError(new Error("boom"), { otp_code: "123456" });
  assert.equal(reportedErrors.length, 1);
});

test("Wave 6B Fix R1 Web: wrong TOTP 401 INVALID_MFA_CODE never triggers refresh or replay", async () => {
  let refreshCalls = 0;
  let verifyCalls = 0;
  const mockFetch: FetchLike = async (input) => {
    const url = new URL(String(input));
    if (url.pathname === "/v1/auth/guest") {
      return jsonResponse(200, {
        access_token: "at_mfa_web",
        refresh_token: "rt_mfa_web_1234567890",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_web_mfa",
      });
    }
    if (url.pathname === "/v1/auth/refresh") {
      refreshCalls += 1;
      return jsonResponse(200, {
        access_token: "at_mfa_web_2",
        refresh_token: "rt_mfa_web_2234567890",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_web_mfa",
      });
    }
    if (url.pathname === "/v1/auth/mfa/step-up/verify" || url.pathname === "/v1/auth/mfa/totp/activate") {
      verifyCalls += 1;
      return jsonResponse(401, {
        code: "INVALID_MFA_CODE",
        message: "Invalid TOTP verification code.",
      });
    }
    return jsonResponse(404, { code: "NOT_FOUND", message: "not found" });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
  });
  await client.loginGuest({ device_id_hash: "web_device_hash_mfa01" });

  await assert.rejects(
    () => client.activateTotp("000000"),
    (err: unknown) => err instanceof OgsError && err.httpStatus === 401 && err.code === "INVALID_MFA_CODE",
  );
  await assert.rejects(
    () => client.verifyStepUp({ challenge_id: "ch_1", method: "totp", code: "000000" }),
    (err: unknown) => err instanceof OgsError && err.httpStatus === 401 && err.code === "INVALID_MFA_CODE",
  );
  assert.equal(refreshCalls, 0);
  assert.equal(verifyCalls, 2);
});

test("Wave 6B Fix R1 Web: bound per-request device_id persists across refresh when config.deviceId unset", async () => {
  let seenRefreshDeviceId: string | undefined;
  const mockFetch: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname === "/v1/auth/guest") {
      return jsonResponse(200, {
        access_token: "at_dev_1",
        refresh_token: "rt_dev_12345678901234",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_web_dev",
      });
    }
    if (url.pathname === "/v1/auth/refresh") {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      seenRefreshDeviceId = typeof body.device_id === "string" ? body.device_id : undefined;
      if (seenRefreshDeviceId !== "bound_web_dev_001") {
        return jsonResponse(401, { code: "INVALID_REFRESH_TOKEN", message: "device_id mismatch" });
      }
      return jsonResponse(200, {
        access_token: "at_dev_2",
        refresh_token: "rt_dev_22345678901234",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_web_dev",
      });
    }
    return jsonResponse(404, { code: "NOT_FOUND", message: "not found" });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
  });
  const loginSession = await client.loginGuest({
    device_id_hash: "web_device_hash_dev01",
    device_id: "bound_web_dev_001",
  });
  assert.equal(loginSession.device_id, "bound_web_dev_001");

  const refreshed = await client.refreshToken();
  assert.equal(refreshed.access_token, "at_dev_2");
  assert.equal(refreshed.device_id, "bound_web_dev_001");
  assert.equal(seenRefreshDeviceId, "bound_web_dev_001");
});

test("Wave 6B Fix R2 Web: expired AT on enrollTotp (/v1/auth/mfa/*) auto-refreshes while wrong TOTP returns INVALID_MFA_CODE with 0 refresh", async () => {
  let refreshCalls = 0;
  let enrollCalls = 0;
  let verifyCalls = 0;

  const mockFetch: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    const auth = (init?.headers as Record<string, string> | undefined)?.Authorization ?? "";
    if (url.pathname === "/v1/auth/guest") {
      return jsonResponse(200, {
        access_token: "at_expired_mfa",
        refresh_token: "rt_mfa_r2_1234567890",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_web_mfa_r2",
      });
    }
    if (url.pathname === "/v1/auth/refresh") {
      refreshCalls += 1;
      return jsonResponse(200, {
        access_token: "at_fresh_mfa",
        refresh_token: "rt_mfa_r2_fresh_123456",
        token_type: "Bearer",
        expires_in: 900,
        openid: "ogs_web_mfa_r2",
      });
    }
    if (url.pathname === "/v1/auth/mfa/totp/enroll") {
      enrollCalls += 1;
      if (auth === "Bearer at_expired_mfa") {
        return jsonResponse(401, { code: "TOKEN_EXPIRED", message: "Access token expired." });
      }
      return jsonResponse(200, {
        otpauth_uri: "otpauth://totp/OGS:ogs_web_mfa_r2?secret=JBSWY3DPEHPK3PXP",
        secret: "JBSWY3DPEHPK3PXP",
        issuer: "OGS",
        account_name: "ogs_web_mfa_r2",
        digits: 6,
        period: 30,
      });
    }
    if (url.pathname === "/v1/auth/mfa/step-up/verify") {
      verifyCalls += 1;
      return jsonResponse(401, { code: "INVALID_MFA_CODE", message: "Wrong TOTP code." });
    }
    return jsonResponse(404, { code: "NOT_FOUND", message: "not found" });
  };

  const client = createStoreSafeClient({
    baseUrl: "https://ogs.example.test",
    appId: "demo_app",
    tenantId: "tnt_demo",
    version: "1.1.0",
    fetchImpl: mockFetch,
  });
  await client.loginGuest({ device_id_hash: "web_device_hash_mfa_r2" });

  // Expired access token on /v1/auth/mfa/totp/enroll MUST auto-refresh and succeed!
  const enrolled = await client.enrollTotp("OGS");
  assert.equal(enrolled.issuer, "OGS");
  assert.equal(refreshCalls, 1);
  assert.equal(enrollCalls, 2);

  // Wrong TOTP code on /v1/auth/mfa/step-up/verify MUST NOT refresh or replay!
  await assert.rejects(
    () => client.verifyStepUp({ challenge_id: "ch_r2", method: "totp", code: "000000" }),
    (err: unknown) => err instanceof OgsError && err.httpStatus === 401 && err.code === "INVALID_MFA_CODE",
  );
  assert.equal(refreshCalls, 1);
  assert.equal(verifyCalls, 1);
});
