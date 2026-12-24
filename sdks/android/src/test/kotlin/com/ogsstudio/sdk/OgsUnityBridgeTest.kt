package com.ogsstudio.sdk

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * End-to-end tests for the locked 22-method Unity <-> Android JNI bridge
 * (`OgsUnityBridge` + `@JvmStatic` delegators on `OgsSdk`).
 */
class OgsUnityBridgeTest {
    @After
    fun tearDown() {
        OgsUnityBridge.resetForTesting()
    }

    private fun buildZipBytes(): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("assets/i18n/en.json"))
            zos.write("""{"ok":true}""".toByteArray())
            zos.closeEntry()
        }
        return baos.toByteArray()
    }

    @Test
    fun all22CanonicalBridgeMethodsAndStoreSafeFailClosed() {
        val zipBytes = buildZipBytes()
        val zipSha = OgsOtaCanonical.sha256Hex(zipBytes)

        val mockHttp = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.contains("/v1/runtime-config") -> OgsHttpResponse(
                    200,
                    mapOf("ETag" to "W/\"cfg-1\""),
                    """{"tenantId":"tnt_1","appId":"app_unity","configHash":"0123456789abcdef0123456789abcdef","buildProfile":"STORE_SAFE","authMethods":["GUEST","GOOGLE","PASSKEY"],"paymentPolicy":{"allowedMethods":["GOOGLE_IAP"],"walletOwnershipMode":"APP_OWNED_LEDGER"},"adPlacements":[{"placementId":"rew_1","network":"ADMOB","dailyCap":5}],"manifestUrls":{"i18n":"https://cdn.ogs.example.com/i18n.json","fonts":"https://cdn.ogs.example.com/fonts.json","art":"https://cdn.ogs.example.com/art.json","audio":"https://cdn.ogs.example.com/audio.json"},"maintenance":false,"minVersion":"1.0.0","forceUpdate":false,"featureFlags":{"ota":true}}"""
                )
                request.url.contains("/v1/manifest/demo-game") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"game_slug":"demo-game","tenant_id":"tnt_1","locale":"en","config_hash":"0123456789abcdef0123456789abcdef","fonts":[],"i18n":"https://cdn.ogs.example.com/en.json","art":{},"audio":{},"skus":[{"sku_id":"sku_1","currency":"USD","price_dec":"4.99"}]}"""
                )
                request.url.endsWith("/.well-known/jwks.json") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"k1","x":"abc"}]}"""
                )
                request.url.endsWith("/v1/auth/guest") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"access_token":"tok_guest","refresh_token":"ref_guest_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_u_1"}"""
                )
                request.url.endsWith("/v1/auth/oauth/google") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"access_token":"tok_oidc","refresh_token":"ref_oidc_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_u_2"}"""
                )
                request.url.endsWith("/v1/auth/refresh") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"access_token":"tok_ref2","refresh_token":"ref_next_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_u_2"}"""
                )
                request.url.endsWith("/v1/player/role") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"recorded":true}"""
                )
                request.url.endsWith("/v1/billing/checkout-sheet") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"sku_id":"sku_1","currency":"USD","price_dec":"4.99","build_profile":"STORE_SAFE","methods":[{"provider":"GOOGLE_IAP","display_name":"Google Play","flow_type":"STORE_IAP"}]}"""
                )
                request.url.endsWith("/v1/billing/iap/verify") -> OgsHttpResponse(
                    201,
                    emptyMap(),
                    """{"external_order_id":"ord_1","status":"VERIFIED","sku_id":"sku_1","currency":"USD","gross_fiat_dec":"4.99","wallet_ownership_mode":"APP_OWNED_LEDGER"}"""
                )
                request.url.endsWith("/v1/ads/intents") -> OgsHttpResponse(
                    201,
                    emptyMap(),
                    """{"intent_id":"int_1","placement_id":"rew_1","expires_at":"2026-12-24T00:00:00Z"}"""
                )
                request.url.endsWith("/v1/auth/passkey/register/begin") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"challenge_id":"chg_r1","options":{"rp":{"id":"ogs.example.com"}}}"""
                )
                request.url.endsWith("/v1/auth/passkey/register/finish") -> OgsHttpResponse(
                    201,
                    emptyMap(),
                    """{"credential_id":"cred_12345678","label":"Phone","transports":["internal"],"backup_eligible":true,"backup_state":true,"created_at":"2026-12-24T00:00:00Z"}"""
                )
                request.url.endsWith("/v1/auth/passkey/login/begin") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"challenge_id":"chg_l1","options":{"challenge":"xyz"}}"""
                )
                request.url.endsWith("/v1/auth/passkey/login/finish") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"access_token":"tok_pk","refresh_token":"ref_pk_1234567890","token_type":"Bearer","expires_in":900,"openid":"ogs_u_pk"}"""
                )
                request.url.contains("/v1/ota/manifest") -> OgsHttpResponse(
                    200,
                    mapOf("Cache-Control" to "no-store"),
                    """{"release_id":"rel_u_1","tenant_id":"tnt_1","app_id":"app_unity","platform":"unity_android","channel":"staging","bundle_type":"ASSET_PACK_ZIP","build_profile":"STORE_SAFE","version":"1.2.0","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/u.zip","sha256":"$zipSha","size_bytes":${zipBytes.size},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","published_at":"2026-12-24T00:00:00Z"}"""
                )
                request.url.endsWith("/v1/ota/telemetry") -> OgsHttpResponse(
                    202,
                    emptyMap(),
                    """{"accepted":true}"""
                )
                else -> OgsHttpResponse(404, emptyMap(), """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }

        val mockBinary = object : OgsBinaryHttpTransport {
            override fun getBytes(url: String, headers: Map<String, String>) =
                OgsBinaryHttpResponse(200, mapOf("Accept-Ranges" to "bytes"), zipBytes)
        }

        val storeSafe = object : OgsBillingBridge {
            override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
            override fun buildProfile(): String = "STORE_SAFE"
        }

        var applyHandlerInvoked = false
        OgsUnityBridge.configureForTesting(
            billingBridge = storeSafe,
            transport = mockHttp,
            binaryTransport = mockBinary,
            otaStateStore = OgsInMemoryOtaStateStore(),
            applyHandler = { _, file ->
                assertTrue(file.exists())
                applyHandlerInvoked = true
            }
        )

        // 1. initializeFromJson (fails on profile mismatch, succeeds on STORE_SAFE)
        val badInit = JSONObject(
            OgsUnityBridge.initializeFromJson("""{"app_id":"app_unity","tenant_id":"tnt_1","app_key":"ogs_key_1234","version":"1.0.0","build_profile":"OTHER_PROFILE"}""")
        )
        assertFalse(badInit.getBoolean("ok"))
        assertEquals("OGS_PROFILE_POLICY_DENIED", badInit.getJSONObject("error").getString("code"))

        val initOk = JSONObject(
            OgsSdk.initializeFromJson("""{"app_id":"app_unity","tenant_id":"tnt_1","app_key":"ogs_key_1234","version":"1.0.0","build_profile":"STORE_SAFE"}""")
        )
        assertTrue(initOk.getBoolean("ok"))
        assertEquals("STORE_SAFE", initOk.getJSONObject("data").getString("build_profile"))

        // 2..6 Auth + Manifest + RuntimeConfig
        val guest = JSONObject(OgsSdk.loginGuestJson("""{"device_id_hash":"0123456789abcdef0123456789abcdef","locale":"en"}"""))
        assertTrue(guest.getBoolean("ok"))
        assertEquals("ogs_u_1", guest.getJSONObject("data").getString("openid"))

        val oidc = JSONObject(OgsSdk.loginOidcJson("""{"provider":"google","id_token":"id_tok_1","nonce":"n1"}"""))
        assertTrue(oidc.getBoolean("ok"))
        assertEquals("ogs_u_2", oidc.getJSONObject("data").getString("openid"))

        val ref = JSONObject(OgsSdk.refreshTokenJson("""{"refresh_token":"ref_oidc_12345678"}"""))
        assertTrue(ref.getBoolean("ok"))

        val rtCfg = JSONObject(OgsSdk.fetchRuntimeConfigJson("""{"locale":"en"}"""))
        assertTrue(rtCfg.getBoolean("ok"))
        assertEquals("STORE_SAFE", rtCfg.getJSONObject("data").getString("buildProfile"))

        val manifest = JSONObject(OgsSdk.fetchManifestJson("""{"game_slug":"demo-game","locale":"en"}"""))
        assertTrue(manifest.getBoolean("ok"))
        assertEquals("demo-game", manifest.getJSONObject("data").getString("game_slug"))

        // 7. upsertRoleJson & legacy upsertPlayerRoleJson
        val role = JSONObject(OgsSdk.upsertRoleJson("""{"server_id":"s1","server_name":"S1","role_id":"r1","role_name":"Hero","role_level":10}"""))
        assertTrue(role.getBoolean("ok"))
        assertTrue(role.getJSONObject("data").getBoolean("recorded"))
        assertTrue(JSONObject(OgsSdk.upsertPlayerRoleJson("""{"server_id":"s1","server_name":"S1","role_id":"r1","role_name":"Hero","role_level":11}""")).getBoolean("ok"))

        // 8..11 Billing & Ads (createOrderJson MUST fail closed on STORE_SAFE!)
        val sheet = JSONObject(OgsSdk.getCheckoutSheetJson("""{"sku_id":"sku_1","country_code":"US"}"""))
        assertTrue(sheet.getBoolean("ok"))

        val deniedOrder = JSONObject(OgsSdk.createOrderJson("""{"sku_id":"sku_1","provider":"GOOGLE_IAP","idempotency_key":"idem_order_0001"}"""))
        assertFalse(deniedOrder.getBoolean("ok"))
        assertEquals("OGS_PROFILE_POLICY_DENIED", deniedOrder.getJSONObject("error").getString("code"))

        val iap = JSONObject(OgsSdk.verifyIapJson("""{"provider":"GOOGLE_IAP","sku_id":"sku_1","product_id":"prod_1","purchase_token":"ptok_1","idempotency_key":"idem_iap_00001"}"""))
        assertTrue(iap.getBoolean("ok"))
        assertEquals("ord_1", iap.getJSONObject("data").getString("external_order_id"))

        val ad = JSONObject(OgsSdk.createAdIntentJson("""{"placement_id":"rew_1"}"""))
        assertTrue(ad.getBoolean("ok"))
        assertEquals("int_1", ad.getJSONObject("data").getString("intent_id"))

        // 12..15 Passkey methods
        assertTrue(JSONObject(OgsSdk.passkeyRegisterBeginJson("""{"label":"Phone"}""")).getBoolean("ok"))
        assertTrue(JSONObject(OgsSdk.passkeyRegisterFinishJson("""{"challenge_id":"chg_r1","credential":{"id":"cred_12345678"}}""")).getBoolean("ok"))
        assertTrue(JSONObject(OgsSdk.passkeyLoginBeginJson("""{"username":"hero"}""")).getBoolean("ok"))
        val pkLogin = JSONObject(OgsSdk.passkeyLoginFinishJson("""{"challenge_id":"chg_l1","credential":{"id":"cred_12345678"}}"""))
        assertTrue(pkLogin.getBoolean("ok"))
        assertEquals("ogs_u_pk", pkLogin.getJSONObject("data").getString("openid"))

        // 16..21 OTA methods
        val check = JSONObject(OgsSdk.otaCheckForUpdateJson("""{"platform":"unity_android","channel":"staging","bundle_type":"ASSET_PACK_ZIP","native_version":"1.0.0","bundle_version":"1.0.0"}"""))
        assertTrue(check.getBoolean("ok"))
        val manifestObj = check.getJSONObject("data").getJSONObject("manifest")

        val tmpFile = File(System.getProperty("java.io.tmpdir"), "ogs_unity_bridge_${System.nanoTime()}.zip")
        try {
            val dl = JSONObject(
                OgsSdk.otaDownloadUpdateJson(
                    JSONObject().put("manifest", manifestObj).put("destination_path", tmpFile.absolutePath).toString()
                )
            )
            assertTrue(dl.getBoolean("ok"))
            assertEquals(zipSha, dl.getJSONObject("data").getString("sha256"))

            val blocked = JSONObject(OgsSdk.otaSetApplyBlockedJson("""{"blocked":true}"""))
            assertTrue(blocked.getBoolean("ok"))
            assertTrue(blocked.getJSONObject("data").getBoolean("blocked"))

            val deferred = JSONObject(OgsSdk.otaApplyUpdateJson(JSONObject().put("manifest", manifestObj).toString()))
            assertTrue(deferred.getBoolean("ok"))
            assertEquals("DEFERRED", deferred.getJSONObject("data").getString("status"))

            OgsSdk.otaSetApplyBlocked(false)
            val applied = JSONObject(OgsSdk.otaApplyUpdateJson(JSONObject().put("manifest", manifestObj).toString()))
            assertTrue(applied.getBoolean("ok"))
            assertEquals("APPLIED", applied.getJSONObject("data").getString("status"))
            assertTrue(applyHandlerInvoked)

            val ready = JSONObject(OgsSdk.otaMarkReadyJson("{}"))
            assertTrue(ready.getBoolean("ok"))
            assertTrue(ready.getJSONObject("data").getBoolean("confirmed"))

            val tel = JSONObject(OgsSdk.otaReportTelemetryJson("""{"event":"MARKED_READY"}"""))
            assertTrue(tel.getBoolean("ok"))
            assertTrue(tel.getJSONObject("data").getBoolean("accepted"))
        } finally {
            tmpFile.delete()
        }

        // 22. invokeProfileMethodJson (strict STORE_SAFE allowlist; fail-closed on unknown method)
        val allowed = JSONObject(OgsSdk.invokeProfileMethodJson("""{"method_name":"get_build_profile"}"""))
        assertTrue(allowed.getBoolean("ok"))
        assertEquals("STORE_SAFE", allowed.getJSONObject("data").getString("build_profile"))

        val jwks = JSONObject(OgsSdk.invokeProfileMethodJson("""{"method_name":"fetch_jwks"}"""))
        assertTrue(jwks.getBoolean("ok"))

        val forbidden = JSONObject(OgsSdk.invokeProfileMethodJson("""{"method_name":"unsupported_method","payload":{}}"""))
        assertFalse(forbidden.getBoolean("ok"))
        assertEquals("OGS_PROFILE_POLICY_DENIED", forbidden.getJSONObject("error").getString("code"))
    }

    @Test
    fun otaApplyUpdateFailsClosedWhenNoApplyHandlerConfigured() {
        val zipBytes = buildZipBytes()
        val zipSha = OgsOtaCanonical.sha256Hex(zipBytes)
        val mockHttp = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse =
                OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
        }
        val mockBinary = object : OgsBinaryHttpTransport {
            override fun getBytes(url: String, headers: Map<String, String>) =
                OgsBinaryHttpResponse(200, mapOf("Accept-Ranges" to "bytes"), zipBytes)
        }
        val storeSafe = object : OgsBillingBridge {
            override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
            override fun buildProfile(): String = "STORE_SAFE"
        }

        // Configure WITHOUT an applyHandler (null)
        OgsUnityBridge.configureForTesting(
            billingBridge = storeSafe,
            transport = mockHttp,
            binaryTransport = mockBinary,
            otaStateStore = OgsInMemoryOtaStateStore(),
            applyHandler = null
        )
        OgsSdk.initializeFromJson("""{"app_id":"app_unity","tenant_id":"tnt_1","app_key":"ogs_key_1234","version":"1.0.0","build_profile":"STORE_SAFE"}""")

        val tmpFile = File(System.getProperty("java.io.tmpdir"), "ogs_no_handler_${System.nanoTime()}.zip")
        try {
            tmpFile.writeBytes(zipBytes)
            val manifestJson = """{"release_id":"rel_no_h","tenant_id":"tnt_1","app_id":"app_unity","platform":"unity_android","channel":"staging","bundle_type":"ASSET_PACK_ZIP","build_profile":"STORE_SAFE","version":"1.2.0","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/u.zip","sha256":"$zipSha","size_bytes":${zipBytes.size},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","published_at":"2026-12-24T00:00:00Z"}"""
            val res = JSONObject(
                OgsSdk.otaApplyUpdateJson(
                    JSONObject().put("manifest", JSONObject(manifestJson)).put("file_path", tmpFile.absolutePath).toString()
                )
            )
            assertFalse("otaApplyUpdate MUST fail closed when no apply handler is registered", res.getBoolean("ok"))
            assertEquals("OTA_APPLY_HANDLER_NOT_CONFIGURED", res.getJSONObject("error").getString("code"))
        } finally {
            tmpFile.delete()
        }
    }
}
