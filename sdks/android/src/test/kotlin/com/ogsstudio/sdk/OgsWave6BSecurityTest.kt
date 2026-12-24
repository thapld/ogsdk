package com.ogsstudio.sdk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class OgsWave6BSecurityTest {
    private class TestStoreSafeBridge : OgsBillingBridge {
        override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
        override fun buildProfile(): String = "STORE_SAFE"
    }

    private class InMemoryBlobStore : OgsEncryptedBlobStore {
        val map = ConcurrentHashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) { map[key] = value }
        override fun remove(key: String) { map.remove(key) }
    }

    private class InMemoryConfigCache : OgsConfigCacheStore {
        private val map = ConcurrentHashMap<String, String>()
        override fun load(key: String): String? = map[key]
        override fun save(key: String, json: String) { map[key] = json }
        override fun remove(key: String) { map.remove(key) }
    }

    private fun jsonResp(status: Int, body: String, headers: Map<String, String> = emptyMap()) =
        OgsHttpResponse(statusCode = status, headers = mapOf("Content-Type" to "application/json") + headers, body = body)

    @Test
    fun keystoreAesGcmSessionStoreEncryptsAndRecoversFromCorruption() {
        val keyGen = KeyGenerator.getInstance("AES").apply { init(256) }
        val key: SecretKey = keyGen.generateKey()
        val blobs = InMemoryBlobStore()
        var resetCount = 0
        val store = OgsKeystoreSessionStore(
            appId = "demo_android",
            blobStore = blobs,
            secretKeyProvider = { key },
            keyResetter = { resetCount++ }
        )

        val session = OgsSession(
            accessToken = "at_secret_123",
            refreshToken = "rt_secret_1234567890",
            expiresIn = 900,
            openid = "ogs_android_01"
        )
        store.set(session)
        val rawBlob = blobs.getString("session_gcm_v1")
        assertNotNull(rawBlob)
        assertTrue(!rawBlob!!.contains("at_secret_123"))
        assertEquals("ogs_android_01", store.get()?.openid)

        // Corrupt ciphertext -> must gracefully wipe & return null instead of crashing!
        blobs.putString("session_gcm_v1", rawBlob.dropLast(4) + "AAAA")
        assertNull(store.get())
        assertEquals(1, resetCount)
        assertNull(blobs.getString("session_gcm_v1"))
    }

    @Test
    fun monotonicClockProactiveRefreshAndSingleFlight401Replay() {
        val monoMs = AtomicLong(1000L)
        val refreshCount = AtomicInteger(0)
        val roleCount = AtomicInteger(0)

        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                return when {
                    request.url.endsWith("/v1/auth/guest") -> jsonResp(
                        200,
                        """{"access_token":"at_1","refresh_token":"rt_1_123456789012345","token_type":"Bearer","expires_in":900,"openid":"ogs_a1"}""",
                        mapOf("X-OGS-Server-Time" to "1766500000")
                    )
                    request.url.endsWith("/v1/auth/refresh") -> {
                        val n = refreshCount.incrementAndGet()
                        Thread.sleep(20)
                        jsonResp(
                            200,
                            """{"access_token":"at_ref_$n","refresh_token":"rt_ref_${n}_1234567890","token_type":"Bearer","expires_in":900,"openid":"ogs_a1"}""",
                            mapOf("X-OGS-Server-Time" to "1766500850")
                        )
                    }
                    request.url.endsWith("/v1/player/role") -> {
                        val c = roleCount.incrementAndGet()
                        if (request.headers["Authorization"] == "Bearer at_ref_1" && c == 2) {
                            jsonResp(401, """{"code":"TOKEN_EXPIRED","message":"expired"}""")
                        } else {
                            jsonResp(200, """{"recorded":true}""")
                        }
                    }
                    else -> jsonResp(404, """{"code":"NOT_FOUND","message":"not found"}""")
                }
            }
        }

        val sdk = OgsSdk(
            config = OgsInitConfig(
                appId = "demo_android",
                tenantId = "tnt_demo",
                version = "1.1.0",
                baseUrl = "https://ogs.example.test",
                monotonicNowMs = { monoMs.get() }
            ),
            billingBridge = TestStoreSafeBridge(),
            transport = transport
        )

        sdk.auth.loginGuest("android_device_hash_0001")
        assertEquals(1766500000L, sdk.auth.sessionClock.estimatedServerUnixSec())

        // Advance monotonic clock by 850s -> triggers proactive single-flight refresh
        monoMs.addAndGet(850_000L)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val role = OgsPlayerRole("demo_android", "s1", "S1", "r1", "Hero", 10)
            val f1 = pool.submit<Boolean> { sdk.auth.upsertPlayerRole(role) }
            val f2 = pool.submit<Boolean> { sdk.auth.upsertPlayerRole(role) }
            assertTrue(f1.get())
            assertTrue(f2.get())
        } finally {
            pool.shutdownNow()
        }
        assertEquals(2, refreshCount.get())
        assertEquals("at_ref_2", sdk.sessionStore.get()?.accessToken)
    }

    @Test
    fun stepUp428TotpTrustedDeviceAltchaLiveOpsAndTelemetry() {
        val cache = InMemoryConfigCache()
        val events = mutableListOf<String>()
        var registeredJwk: JSONObject? = null
        val cfgAttempts = AtomicInteger(0)

        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.endsWith("/v1/auth/guest") -> jsonResp(
                    200,
                    """{"access_token":"at_s","refresh_token":"rt_s_123456789012345","token_type":"Bearer","expires_in":900,"openid":"ogs_a2"}""",
                    mapOf("X-OGS-Server-Time" to "1766501000")
                )
                request.url.endsWith("/v1/auth/logout-all") -> {
                    if (request.headers["X-OGS-Step-Up-Token"].isNullOrEmpty()) {
                        jsonResp(
                            428,
                            """{"code":"STEP_UP_REQUIRED","message":"step up","challenge_id":"ch_and_1","scope":"ogs:logout-all","allowed_methods":["totp","recovery_code"],"expires_in":300}"""
                        )
                    } else {
                        jsonResp(200, """{"revoked":true,"revoked_sessions":2,"session_version":2}""")
                    }
                }
                request.url.endsWith("/v1/auth/mfa/step-up/verify") ->
                    jsonResp(200, """{"step_up_token":"su_and_ok","scope":"ogs:logout-all","expires_in":300}""")
                request.url.endsWith("/v1/auth/devices/trust") -> {
                    registeredJwk = JSONObject(request.body!!).getJSONObject("public_key_jwk")
                    jsonResp(201, """{"device_id":"and_dev_p256_001","trusted_until":"2027-02-01T00:00:00Z","created_at":"2026-12-25T00:00:00Z"}""")
                }
                request.url.contains("/v1/runtime-config") -> {
                    if (cfgAttempts.incrementAndGet() == 1) {
                        jsonResp(503, """{"code":"SERVICE_UNAVAILABLE","message":"retry"}""")
                    } else {
                        jsonResp(
                            200,
                            """{"tenantId":"tnt_demo","appId":"demo_android","configHash":"0123456789abcdef0123456789abcdef","buildProfile":"STORE_SAFE","authMethods":["GUEST"],"paymentPolicy":{"allowedMethods":["GOOGLE_IAP"],"walletOwnershipMode":"APP_OWNED_LEDGER"},"adPlacements":[],"manifestUrls":{"i18n":"https://cdn.example.test/i18n","fonts":"https://cdn.example.test/fonts","art":"https://cdn.example.test/art","audio":"https://cdn.example.test/audio"},"maintenance":true,"minVersion":"2.0.0","forceUpdate":true,"featureFlags":{"enable_passkey":true,"limit":9,"store_url":"https://play.google.com/store/apps/details?id=com.demo","kill_switch.chat":true,"kill_switch_reason.chat":"ops"}}""",
                            mapOf("ETag" to "\"cfg-1\"")
                        )
                    }
                }
                else -> jsonResp(404, """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }

        val sdk = OgsSdk(
            config = OgsInitConfig(
                appId = "demo_android",
                tenantId = "tnt_demo",
                version = "1.1.0",
                baseUrl = "https://ogs.example.test",
                deviceId = "and_dev_p256_001",
                configCacheStore = cache
            ),
            billingBridge = TestStoreSafeBridge(),
            transport = transport
        )
        sdk.auth.loginGuest("android_device_hash_0002")

        // 428 STEP_UP_REQUIRED
        var caught: OgsStepUpRequiredException? = null
        try {
            sdk.auth.logoutAll()
        } catch (e: OgsStepUpRequiredException) {
            caught = e
        }
        assertNotNull(caught)
        assertEquals("ch_and_1", caught!!.challengeId)
        val stepUp = sdk.auth.verifyStepUp(OgsStepUpVerifyRequest("ch_and_1", "totp", code = "123456"))
        assertEquals("su_and_ok", stepUp.stepUpToken)

        // Trusted Device ES256 signDeviceProof
        sdk.auth.trustDevice(deviceName = "Pixel 9", stepUpToken = stepUp.stepUpToken)
        assertNotNull(registeredJwk)
        assertEquals("EC", registeredJwk!!.getString("kty"))
        assertEquals("P-256", registeredJwk!!.getString("crv"))
        val proof = sdk.auth.signDeviceProof("and_nonce_123456")
        val parts = proof.split(".")
        assertEquals(4, parts.size)

        // Native ALTCHA SHA-256 PoW solver
        val salt = "112233?action=login&expires=1999999999&tenant=tnt_demo|"
        val num = 211L
        val hashHex = MessageDigest.getInstance("SHA-256")
            .digest("$salt$num".toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        val sol = OgsAltchaSolver.solve(OgsAltchaChallenge("SHA-256", hashHex, salt, 500L, "sig"))
        assertEquals(num, sol.number)

        // LiveOps callbacks + typed flags + safe GET retry
        sdk.manifest.onMaintenance { events += "maint:${it.maintenance}" }
        sdk.manifest.onForceUpdate { minVer, url -> events += "update:$minVer:$url" }
        sdk.manifest.onKillSwitch { mod, reason -> events += "kill:$mod:$reason" }
        sdk.manifest.fetchRuntimeConfig()
        assertEquals(2, cfgAttempts.get())
        assertEquals(3, events.size)
        assertTrue(sdk.manifest.getFlagBool("enable_passkey"))
        assertEquals(9, sdk.manifest.getFlagInt("limit"))

        // Telemetry redaction
        val tracked = sdk.telemetry.track("buy_click", mapOf("access_token" to "secret", "phone" to "+84901234567", "sku" to "gem_10"))
        assertEquals("[REDACTED]", tracked?.props?.get("access_token"))
        assertEquals("[REDACTED]", tracked?.props?.get("phone"))
        assertEquals("gem_10", tracked?.props?.get("sku"))
    }

    @Test
    fun wrongTotpCode401DoesNotTriggerRefreshOrReplay() {
        val refreshCalls = AtomicInteger(0)
        val activateCalls = AtomicInteger(0)
        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.endsWith("/v1/auth/guest") -> jsonResp(
                    200,
                    """{"access_token":"at_mfa_1","refresh_token":"rt_mfa_12345678901234","token_type":"Bearer","expires_in":900,"openid":"ogs_mfa_1"}"""
                )
                request.url.endsWith("/v1/auth/refresh") -> {
                    refreshCalls.incrementAndGet()
                    jsonResp(200, """{"access_token":"at_mfa_2","refresh_token":"rt_mfa_22345678901234","token_type":"Bearer","expires_in":900,"openid":"ogs_mfa_1"}""")
                }
                request.url.endsWith("/v1/auth/mfa/totp/activate") -> {
                    activateCalls.incrementAndGet()
                    jsonResp(401, """{"code":"INVALID_MFA_CODE","message":"Invalid TOTP code"}""")
                }
                else -> jsonResp(404, """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }
        val sdk = OgsSdk(
            config = OgsInitConfig(appId = "demo_android", tenantId = "tnt_demo", version = "1.1.0", baseUrl = "https://ogs.example.test"),
            billingBridge = TestStoreSafeBridge(),
            transport = transport
        )
        sdk.auth.loginGuest("android_device_hash_0003")

        var caught: OgsException? = null
        try {
            sdk.auth.activateTotp("000000")
        } catch (e: OgsException) {
            caught = e
        }
        assertNotNull(caught)
        assertEquals("INVALID_MFA_CODE", caught!!.code)
        assertEquals(0, refreshCalls.get())
        assertEquals(1, activateCalls.get())
    }

    @Test
    fun boundDeviceIdPersistsAcrossRefreshWhenConfigDeviceIdUnset() {
        var lastRefreshBody: JSONObject? = null
        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.endsWith("/v1/auth/guest") -> jsonResp(
                    200,
                    """{"access_token":"at_dev_1","refresh_token":"rt_dev_12345678901234","token_type":"Bearer","expires_in":900,"openid":"ogs_dev_1"}"""
                )
                request.url.endsWith("/v1/auth/refresh") -> {
                    lastRefreshBody = JSONObject(request.body!!)
                    if (lastRefreshBody!!.optNullableString("device_id") != "bound_dev_001") {
                        jsonResp(401, """{"code":"INVALID_REFRESH_TOKEN","message":"device mismatch"}""")
                    } else {
                        jsonResp(200, """{"access_token":"at_dev_2","refresh_token":"rt_dev_22345678901234","token_type":"Bearer","expires_in":900,"openid":"ogs_dev_1"}""")
                    }
                }
                else -> jsonResp(404, """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }
        val sdk = OgsSdk(
            config = OgsInitConfig(appId = "demo_android", tenantId = "tnt_demo", version = "1.1.0", baseUrl = "https://ogs.example.test", deviceId = null),
            billingBridge = TestStoreSafeBridge(),
            transport = transport
        )
        sdk.auth.loginGuest("android_device_hash_0004", deviceId = "bound_dev_001")
        val refreshed = sdk.auth.refreshToken()
        assertEquals("at_dev_2", refreshed.accessToken)
        assertEquals("bound_dev_001", lastRefreshBody?.optNullableString("device_id"))
        assertEquals("bound_dev_001", sdk.sessionStore.get()?.deviceId)
    }
}
