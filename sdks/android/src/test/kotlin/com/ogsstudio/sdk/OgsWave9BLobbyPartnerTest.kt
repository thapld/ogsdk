package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class OgsWave9BLobbyPartnerTest {
    private class StoreSafeBridge : OgsBillingBridge {
        override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
        override fun buildProfile(): String = "STORE_SAFE"
    }

    private fun loadVectorsFile(): JSONObject {
        val candidates = listOf(
            File("../../contracts/test-vectors/ota-ed25519-canonical.json"),
            File("contracts/test-vectors/ota-ed25519-canonical.json")
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: throw IllegalStateException("Cannot locate contracts/test-vectors/ota-ed25519-canonical.json")
        return JSONObject(file.readText(Charsets.UTF_8))
    }

    @Test
    fun testPerGameOtaEd25519V2GoldenVectorsAndReplayRejection() {
        val root = loadVectorsFile()
        val pubKeyB64 = root.getJSONObject("test_signing_key_per_game_v2").getString("public_key_b64")
        val vecs = root.getJSONArray("per_game_signature_v2_vectors")
        assertTrue(vecs.length() > 0)

        for (i in 0 until vecs.length()) {
            val v = vecs.getJSONObject(i)
            val canonV1 = OgsOtaCanonical.buildCanonicalString(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                platform = v.getString("platform"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                minNativeVersion = v.getString("min_native_version"),
                sha256 = v.getString("sha256"),
                sizeBytes = v.getLong("size_bytes"),
                gameSlug = v.getString("game_slug")
            )
            assertEquals(v.getString("expected_canonical_string_v1"), canonV1)
            assertTrue(
                OgsOtaCanonical.verifyEd25519Signature(
                    pubKeyB64,
                    canonV1,
                    v.getString("expected_ed25519_sig_v1_b64")
                )
            )

            val canonV2 = OgsOtaCanonical.buildCanonicalStringV2(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                platform = v.getString("platform"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                minNativeVersion = v.getString("min_native_version"),
                sha256 = v.getString("sha256"),
                sizeBytes = v.getLong("size_bytes"),
                forceStoreUpdate = v.getBoolean("force_store_update"),
                storeUrl = v.getString("store_url"),
                files = emptyList(),
                pointerVersion = v.getLong("pointer_version"),
                gameSlug = v.getString("game_slug")
            )
            assertEquals(v.getString("expected_canonical_string"), canonV2)
            assertTrue(
                OgsOtaCanonical.verifyEd25519Signature(
                    pubKeyB64,
                    canonV2,
                    v.getString("expected_ed25519_sig_b64")
                )
            )

            // Cross-game replay (other-game) must fail
            val otherCanon = OgsOtaCanonical.buildCanonicalStringV2(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                platform = v.getString("platform"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                minNativeVersion = v.getString("min_native_version"),
                sha256 = v.getString("sha256"),
                sizeBytes = v.getLong("size_bytes"),
                forceStoreUpdate = v.getBoolean("force_store_update"),
                storeUrl = v.getString("store_url"),
                files = emptyList(),
                pointerVersion = v.getLong("pointer_version"),
                gameSlug = "other-game"
            )
            assertFalse(
                OgsOtaCanonical.verifyEd25519Signature(
                    pubKeyB64,
                    otherCanon,
                    v.getString("expected_ed25519_sig_b64")
                )
            )

            // App-level replay (empty gameSlug) must fail
            val appLevelCanon = OgsOtaCanonical.buildCanonicalStringV2(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                platform = v.getString("platform"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                minNativeVersion = v.getString("min_native_version"),
                sha256 = v.getString("sha256"),
                sizeBytes = v.getLong("size_bytes"),
                forceStoreUpdate = v.getBoolean("force_store_update"),
                storeUrl = v.getString("store_url"),
                files = emptyList(),
                pointerVersion = v.getLong("pointer_version"),
                gameSlug = null
            )
            assertFalse(
                OgsOtaCanonical.verifyEd25519Signature(
                    pubKeyB64,
                    appLevelCanon,
                    v.getString("expected_ed25519_sig_b64")
                )
            )
        }
    }

    @Test
    fun testLobbyCatalogLaunchPrepareGameAndCache() {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val spki = kp.public.encoded
        val rawPub = spki.copyOfRange(spki.size - 32, spki.size)
        val pubB64 = Base64.getEncoder().encodeToString(rawPub)

        fun signV2(msg: String): String {
            val sig = Signature.getInstance("Ed25519")
            sig.initSign(kp.private)
            sig.update(msg.toByteArray(Charsets.UTF_8))
            return Base64.getEncoder().encodeToString(sig.sign())
        }

        val bundleV1 = "PK\u0003\u0004android-card-demo-v1-bundle-bytes".toByteArray(Charsets.UTF_8)
        val shaV1 = OgsOtaCanonical.sha256Hex(bundleV1)
        val bundleV2 = "PK\u0003\u0004android-card-demo-v2-bundle-bytes-updated".toByteArray(Charsets.UTF_8)
        val shaV2 = OgsOtaCanonical.sha256Hex(bundleV2)

        var catalogHits = 0
        var cold304Sent = false
        var downloads = 0
        var corruptDownload = false
        var pointerVer = 1L
        var version = "1.1.0"
        var sha = shaV1
        var sizeBytes = bundleV1.size.toLong()
        var bundleUrl = "https://cdn.example.net/card-v1.zip"
        var bundleType = "WEB_BUNDLE_ZIP"

        val httpTransport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                if (request.url.contains("/v1/lobby/")) {
                    assertEquals("appk_android_lobby", request.headers["X-OGS-App-Key"])
                }
                if (request.url.contains("/v1/lobby/catalog")) {
                    catalogHits += 1
                    if (!cold304Sent) {
                        cold304Sent = true
                        return OgsHttpResponse(304, emptyMap(), "")
                    }
                    if (request.headers["If-None-Match"] == "W/\"cat-a1\"") {
                        return OgsHttpResponse(304, mapOf("ETag" to "W/\"cat-a1\""), "")
                    }
                    return OgsHttpResponse(
                        200,
                        mapOf("ETag" to "W/\"cat-a1\"", "X-OGS-Config-Hash" to "1122334455667788"),
                        """{"tenant_id":"tnt_portal","app_id":"portal-global","platform":"ANDROID","build_profile":"STORE_SAFE","locale":"en","release_type":"MULTI_GAME_PORTAL","display_name":"Global Android","portal_endpoints":{"api_url":"https://api.portal.example"},"portal_theme":{"primary":"#224466"},"banners":[],"auth_methods":["GOOGLE","GUEST"],"config_hash":"1122334455667788","games":[{"game_slug":"card-demo","title":"Card Demo","subtitle":"Arena","description":"Battle","cover_url":"https://cdn.example.net/c.webp","icon_url":"https://cdn.example.net/i.webp","banner_url":"","preview_video_url":"","category":"card","tags":["hot"],"badges":["NEW"],"sort_order":1,"maintenance":false,"maintenance_message":"","min_native_version":"1.0.0","launch_mode":"WEB_BUNDLE","asset_variant":"mobile-lite","asset_version":"1.1.0","config_hash":"aabbccdd11223344"}]}"""
                    )
                }
                if (request.url.contains("/v1/lobby/games/maint-game/launch")) {
                    return OgsHttpResponse(
                        200,
                        mapOf("ETag" to "W/\"maint-1\""),
                        """{"tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"maint-game","platform":"ANDROID","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":true,"maintenance_message":"Down for patch","min_native_version":"1.0.0","asset_version":"1.0.0","config_hash":"deadbeef00112233","metadata":{"title":"Maint"},"assets":{},"endpoints":{},"custom_meta":{}}"""
                    )
                }
                if (request.url.contains("/v1/lobby/games/card-demo/launch")) {
                    val canonV2 = OgsOtaCanonical.buildCanonicalStringV2(
                        tenantId = "tnt_portal",
                        appId = "portal-global",
                        platform = "android",
                        channel = "prod",
                        bundleType = bundleType,
                        version = version,
                        minNativeVersion = "1.0.0",
                        sha256 = sha,
                        sizeBytes = sizeBytes,
                        forceStoreUpdate = false,
                        storeUrl = "",
                        files = emptyList(),
                        pointerVersion = pointerVer,
                        gameSlug = "card-demo"
                    )
                    val sigV2 = signV2(canonV2)
                    return OgsHttpResponse(
                        200,
                        mapOf("ETag" to "W/\"launch-$pointerVer\""),
                        """{"tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"ANDROID","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"maintenance_message":"","min_native_version":"1.0.0","asset_variant":"mobile-lite","asset_version":"$version","config_hash":"aabbccdd11223344","metadata":{"title":"Card Demo"},"assets":{"cdn_base_url":"https://cdn.example.net","asset_variant":"mobile-lite","art":{"table":"https://cdn.example.net/t.webp"}},"endpoints":{"api_url":"https://api.card.example","ws_url":"wss://ws.card.example"},"custom_meta":{},"ota_bundle":{"release_id":"rel_$pointerVer","tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"android","channel":"prod","bundle_type":"$bundleType","build_profile":"STORE_SAFE","version":"$version","min_native_version":"1.0.0","url":"$bundleUrl","sha256":"$sha","size_bytes":$sizeBytes,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":$pointerVer,"ed25519_key_id":"k1","ed25519_sig_v2_b64":"$sigV2","published_at":"2026-12-25T00:00:00Z"}}"""
                    )
                }
                if (request.url.contains("/v1/ota/telemetry")) {
                    return OgsHttpResponse(200, emptyMap(), """{"ok":true}""")
                }
                return OgsHttpResponse(404, emptyMap(), """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }

        val binaryTransport = object : OgsBinaryHttpTransport {
            override fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse {
                downloads += 1
                val payload = if (url.contains("v2")) bundleV2 else bundleV1
                val out = if (corruptDownload) ByteArray(payload.size) { 0x58 } else payload
                return OgsBinaryHttpResponse(200, mapOf("Content-Length" to out.size.toString()), out)
            }
        }

        val tmpDir = Files.createTempDirectory("ogs-android-lobby-test").toFile()
        try {
            val sdk = OgsSdk(
                config = OgsConfig(
                    appId = "portal-global",
                    tenantId = "tnt_portal",
                    appKey = "appk_android_lobby",
                    version = "1.0.0",
                    baseUrl = "https://api.ogs.example.test",
                    otaPublicKeys = mapOf("k1" to pubB64),
                    otaCacheDir = tmpDir,
                    lobbyCacheStore = OgsFileLobbyCacheStore(File(tmpDir, "lobby"))
                ),
                billingBridge = StoreSafeBridge(),
                transport = httpTransport,
                binaryTransport = binaryTransport,
                telemetryExecutor = { r -> r.run() }
            )

            // 1. Catalog cold-304 auto-recovery + warm 304 hit
            val cat1 = sdk.lobby.getCatalog()
            assertEquals("Global Android", cat1.displayName)
            assertEquals(1, cat1.games.size)
            assertEquals(2, catalogHits)

            val cat2 = sdk.lobby.getCatalog()
            assertTrue(cat2.notModified)
            assertEquals(3, catalogHits)

            // 2. Maintenance returns cleanly without downloading
            val maint = sdk.lobby.prepareGame("maint-game")
            assertTrue(maint.maintenance)
            assertEquals(0, downloads)

            // 3. Corrupt SHA-256 fails closed before committing to cache
            corruptDownload = true
            try {
                sdk.lobby.prepareGame("card-demo")
                fail("expected SHA-256 mismatch")
            } catch (e: OgsOtaVerificationException) {
                assertEquals("OTA_SHA256_MISMATCH", e.code)
            }
            assertTrue(sdk.lobby.getInstalledGames().isEmpty())
            corruptDownload = false

            // 4. Clean prepareGame verifies Ed25519 v2 + SHA-256, reports progress, caches
            val phases = mutableListOf<String>()
            val ctx1 = sdk.lobby.prepareGame("card-demo") { p -> phases += p.phase }
            assertFalse(ctx1.maintenance)
            assertFalse(ctx1.fromCache)
            assertEquals("1.1.0", ctx1.installedVersion)
            assertEquals("wss://ws.card.example", ctx1.endpoints.wsUrl)
            assertTrue(phases.contains("download"))
            assertTrue(phases.contains("ready"))
            assertEquals(1, sdk.lobby.getInstalledGames().size)

            // 5. Second prepareGame hits local cache
            val dlBefore = downloads
            val ctx2 = sdk.lobby.prepareGame("card-demo")
            assertTrue(ctx2.fromCache)
            assertEquals(dlBefore, downloads)

            // 6. Newer pointer_version=2 updates, then rollback to 1 is blocked
            sdk.http.clearCache()
            pointerVer = 2L
            version = "1.2.0"
            sha = shaV2
            sizeBytes = bundleV2.size.toLong()
            bundleUrl = "https://cdn.example.net/card-v2.zip"
            val ctx3 = sdk.lobby.prepareGame("card-demo")
            assertFalse(ctx3.fromCache)
            assertEquals("1.2.0", ctx3.installedVersion)

            sdk.http.clearCache()
            pointerVer = 1L
            version = "1.1.0"
            sha = shaV1
            sizeBytes = bundleV1.size.toLong()
            bundleUrl = "https://cdn.example.net/card-v1.zip"
            try {
                sdk.lobby.prepareGame("card-demo")
                fail("expected pointer rollback rejection")
            } catch (e: OgsOtaVerificationException) {
                assertEquals("OTA_POINTER_REPLAY", e.code)
            }

            // 7. STORE_SAFE blocks non-store bundle type
            sdk.http.clearCache()
            pointerVer = 3L
            bundleType = "DIRECT_" + "APK"
            try {
                sdk.lobby.prepareGame("card-demo")
                fail("expected OgsPolicyException")
            } catch (_: OgsPolicyException) {
                // expected
            }

            // 8. Clear cache
            sdk.lobby.clearGameCache("card-demo")
            assertTrue(sdk.lobby.getInstalledGames().isEmpty())
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun testLoginWithPartnerJwtHmacS2sAndUnityBridge() {
        val seenBodies = mutableListOf<JSONObject>()
        val seenHeaders = mutableListOf<Map<String, String>>()
        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                if (request.url.endsWith("/v1/auth/partner/exchange")) {
                    assertEquals("appk_partner_and", request.headers["X-OGS-App-Key"])
                    val body = JSONObject(request.body ?: "{}")
                    seenBodies += body
                    seenHeaders += request.headers
                    val slug = body.getString("partner_slug")
                    return OgsHttpResponse(
                        200,
                        emptyMap(),
                        """{"access_token":"at_${slug}_123456","refresh_token":"rt_${slug}_1234567890123456","token_type":"Bearer","expires_in":900,"openid":"ogs_${slug}_1"}"""
                    )
                }
                if (request.url.endsWith("/v1/auth/logout")) {
                    return OgsHttpResponse(200, emptyMap(), """{"revoked":true}""")
                }
                return OgsHttpResponse(404, emptyMap(), """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }

        val sdk = OgsSdk(
            config = OgsConfig(
                appId = "partner-and",
                tenantId = "tnt_portal",
                appKey = "appk_partner_and",
                version = "2.0.0",
                baseUrl = "https://api.ogs.example.test"
            ),
            billingBridge = StoreSafeBridge(),
            transport = transport
        )

        // JWT + CAPTCHA/device-proof headers
        val s1 = sdk.auth.loginWithPartner(
            partnerSlug = "partner_jwt",
            token = "jwt.tok.sig",
            displayName = "Bob",
            captchaProvider = "altcha",
            captchaToken = "cap_tok",
            deviceProof = "dev1.1700000000.n.sig"
        )
        assertEquals("ogs_partner_jwt_1", s1.openid)
        assertEquals("cap_tok", seenHeaders[0]["X-OGS-Captcha-Token"])
        assertEquals("dev1.1700000000.n.sig", seenHeaders[0]["X-OGS-Device-Proof"])

        // HMAC
        val s2 = sdk.auth.loginWithPartner(
            partnerSlug = "partner_hmac",
            partnerUid = "u_99",
            timestamp = 1766500000L,
            nonce = "nonce_99",
            signature = "abcd".repeat(16)
        )
        assertEquals("ogs_partner_hmac_1", s2.openid)
        assertEquals("u_99", seenBodies[1].getString("partner_uid"))

        // S2S via Unity JNI bridge
        OgsSdk.setSharedInternal(sdk)
        try {
            val bridgeJson = OgsUnityBridge.loginWithPartnerJson(
                """{"partner_slug":"partner_s2s","token":"opaque_tok"}"""
            )
            val env = JSONObject(bridgeJson)
            assertTrue(env.getBoolean("ok"))
            assertEquals("ogs_partner_s2s_1", env.getJSONObject("data").getString("openid"))
            assertNotNull(sdk.sessionStore.get())
            assertTrue(sdk.auth.logout())
            assertNull(sdk.sessionStore.get())
        } finally {
            OgsSdk.setSharedInternal(null)
        }
    }

    @Test
    fun testAnalytics500Then200Then503RequeuesHeld500Events() {
        var reqCount = 0
        var fired503 = false
        val accepted = mutableListOf<String>()

        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                val events = JSONObject(request.body ?: "{}").getJSONArray("events")
                val names = (0 until events.length()).map { events.getJSONObject(it).getString("name") }
                reqCount += 1
                if (reqCount <= 2) {
                    return OgsHttpResponse(500, emptyMap(), """{"code":"INTERNAL","message":"boom"}""")
                }
                if (names.size == 20) {
                    return OgsHttpResponse(500, emptyMap(), """{"code":"INTERNAL","message":"boom"}""")
                }
                if (names.all { it == "ev_0" || it == "ev_1" } && accepted.isEmpty()) {
                    return OgsHttpResponse(500, emptyMap(), """{"code":"INTERNAL","message":"500"}""")
                }
                if (names.contains("ev_2") && !names.contains("ev_10")) {
                    if (names.any { it == "ev_0" || it == "ev_1" }) {
                        return OgsHttpResponse(500, emptyMap(), """{"code":"INTERNAL","message":"bisect"}""")
                    }
                    accepted.addAll(names)
                    return OgsHttpResponse(200, emptyMap(), """{"accepted":${names.size}}""")
                }
                if (!fired503 && names.contains("ev_10") && accepted.size == 8) {
                    fired503 = true
                    return OgsHttpResponse(503, emptyMap(), """{"code":"UNAVAILABLE","message":"503"}""")
                }
                accepted.addAll(names)
                return OgsHttpResponse(200, emptyMap(), """{"accepted":${names.size}}""")
            }
        }

        val sessionStore = OgsInMemorySessionStore().apply {
            set(OgsSession("at_an", "rt_an_1234567890123456", "Bearer", 900, "ogs_an_1"))
        }
        val sdk = OgsSdk(
            config = OgsConfig(
                appId = "app_an",
                tenantId = "tnt_1",
                appKey = "appk_1",
                version = "2.0.0",
                baseUrl = "https://api.ogs.example.test",
                maxSafeRetries = 0
            ),
            billingBridge = StoreSafeBridge(),
            transport = transport,
            sessionStore = sessionStore
        )

        for (i in 0 until 20) {
            sdk.analytics.track("ev_$i", mapOf("idx" to i))
        }
        assertEquals(20, sdk.analytics.pendingCount())

        repeat(2) {
            try {
                sdk.analytics.flush()
                fail("expected 500")
            } catch (e: OgsException) {
                assertEquals(500, e.httpStatus)
            }
        }
        assertEquals(20, sdk.analytics.pendingCount())

        try {
            sdk.analytics.flush()
            fail("expected 503")
        } catch (e: OgsException) {
            assertEquals(503, e.httpStatus)
        }
        assertEquals(8, accepted.size)
        assertEquals(12, sdk.analytics.pendingCount())

        val res = sdk.analytics.flush()
        assertEquals(12, res.accepted)
        assertEquals(0, sdk.analytics.pendingCount())
        assertEquals(20, accepted.toSet().size)
    }

    @Test
    fun testV201ForceStoreUpdateStagedRolloutDeviceIdAndUpgradeCleanup() {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val rawPub = kp.public.encoded.copyOfRange(kp.public.encoded.size - 32, kp.public.encoded.size)
        val pubB64 = Base64.getEncoder().encodeToString(rawPub)

        fun signV2(msg: String): String {
            val sig = Signature.getInstance("Ed25519")
            sig.initSign(kp.private)
            sig.update(msg.toByteArray(Charsets.UTF_8))
            return Base64.getEncoder().encodeToString(sig.sign())
        }

        val bundleV1 = "PK\u0003\u0004android-v201-upgrade-v1".toByteArray(Charsets.UTF_8)
        val shaV1 = OgsOtaCanonical.sha256Hex(bundleV1)
        val bundleV2 = "PK\u0003\u0004android-v201-upgrade-v2".toByteArray(Charsets.UTF_8)
        val shaV2 = OgsOtaCanonical.sha256Hex(bundleV2)

        var mode = "v1"
        var lastLaunchUrl = ""

        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                val url = request.url
                if (url.contains("/v1/lobby/games/card-demo/launch")) {
                    lastLaunchUrl = url
                    if (mode == "force_store" || mode == "force_store_tampered") {
                        val canon = OgsOtaCanonical.buildCanonicalStringV2(
                            tenantId = "tnt_portal",
                            appId = "portal-global",
                            platform = "android",
                            channel = "prod",
                            bundleType = "WEB_BUNDLE_ZIP",
                            version = "5.0.0",
                            minNativeVersion = "5.0.0",
                            sha256 = "",
                            sizeBytes = 0L,
                            forceStoreUpdate = true,
                            storeUrl = "https://play.google.com/store/apps/details?id=com.ogs.portal",
                            files = emptyList(),
                            pointerVersion = 5L,
                            gameSlug = "card-demo"
                        )
                        val sig = if (mode == "force_store") signV2(canon) else Base64.getEncoder().encodeToString(ByteArray(64) { 0x55 })
                        return OgsHttpResponse(
                            200,
                            emptyMap(),
                            """{"tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"ANDROID","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"min_native_version":"5.0.0","asset_version":"5.0.0","config_hash":"f001","metadata":{"title":"Card"},"assets":{},"endpoints":{"api_url":"https://api.card.test"},"custom_meta":{},"ota_bundle":{"release_id":"rel_fs","tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"5.0.0","min_native_version":"5.0.0","url":"","sha256":"","size_bytes":0,"rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"https://play.google.com/store/apps/details?id=com.ogs.portal","signature_version":2,"pointer_version":5,"ed25519_key_id":"k1","ed25519_sig_v2_b64":"$sig","published_at":"2026-12-26T00:00:00Z"}}"""
                        )
                    }
                    val isV2 = mode == "v2"
                    val ver = if (isV2) "1.2.0" else "1.1.0"
                    val ptr = if (isV2) 2L else 1L
                    val buf = if (isV2) bundleV2 else bundleV1
                    val sha = if (isV2) shaV2 else shaV1
                    val canon = OgsOtaCanonical.buildCanonicalStringV2(
                        tenantId = "tnt_portal",
                        appId = "portal-global",
                        platform = "android",
                        channel = "prod",
                        bundleType = "WEB_BUNDLE_ZIP",
                        version = ver,
                        minNativeVersion = "1.0.0",
                        sha256 = sha,
                        sizeBytes = buf.size.toLong(),
                        forceStoreUpdate = false,
                        storeUrl = "",
                        files = emptyList(),
                        pointerVersion = ptr,
                        gameSlug = "card-demo"
                    )
                    val sig = signV2(canon)
                    return OgsHttpResponse(
                        200,
                        emptyMap(),
                        """{"tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"ANDROID","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"min_native_version":"1.0.0","asset_version":"$ver","config_hash":"h$ptr","metadata":{"title":"Card"},"assets":{},"endpoints":{"api_url":"https://api.card.test"},"custom_meta":{},"ota_bundle":{"release_id":"rel_$ptr","tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"$ver","min_native_version":"1.0.0","url":"https://cdn.example.net/card-$ver.zip","sha256":"$sha","size_bytes":${buf.size},"rollout_percent":50,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":$ptr,"ed25519_key_id":"k1","ed25519_sig_v2_b64":"$sig","published_at":"2026-12-26T00:00:00Z"}}"""
                    )
                }
                if (url.contains("/v1/ota/telemetry")) {
                    return OgsHttpResponse(200, emptyMap(), """{"accepted":true}""")
                }
                return OgsHttpResponse(404, emptyMap(), """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }

        val binaryTransport = object : OgsBinaryHttpTransport {
            override fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse {
                val payload = if (url.contains("1.2.0")) bundleV2 else bundleV1
                return OgsBinaryHttpResponse(200, mapOf("Content-Length" to payload.size.toString()), payload)
            }
        }

        val tmpDir = Files.createTempDirectory("ogs-android-v201-test").toFile()
        try {
            val sessionStore = OgsInMemorySessionStore()
            sessionStore.set(
                OgsSession(
                    accessToken = "at_and_v201",
                    refreshToken = "rt_and_v201_1234567890123456",
                    tokenType = "Bearer",
                    expiresIn = 900,
                    openid = "ogs_and_rollout_1"
                )
            )
            val sdk = OgsSdk(
                config = OgsConfig(
                    baseUrl = "https://api.ogs.example.test",
                    appId = "portal-global",
                    appKey = "appk_and_v201",
                    tenantId = "tnt_portal",
                    deviceId = "dev_and_d3",
                    version = "1.0.0",
                    otaPublicKeys = mapOf("k1" to pubB64),
                    otaCacheDir = tmpDir,
                    lobbyCacheStore = OgsFileLobbyCacheStore(File(tmpDir, "lobby"))
                ),
                billingBridge = StoreSafeBridge(),
                transport = transport,
                binaryTransport = binaryTransport,
                sessionStore = sessionStore,
                telemetryExecutor = { r -> r.run() }
            )

            // 1. Sev-2 #5 + Sev-3 #11: install 1.1.0, verify device_id & openid sent, then upgrade to 1.2.0 and assert old 1.1.0 file is deleted!
            mode = "v1"
            val ctx1 = sdk.lobby.prepareGame("card-demo")
            assertTrue("expected device_id=dev_and_d3 in $lastLaunchUrl", lastLaunchUrl.contains("device_id=dev_and_d3"))
            assertTrue("expected openid=ogs_and_rollout_1 in $lastLaunchUrl", lastLaunchUrl.contains("openid=ogs_and_rollout_1"))
            val fileV1 = File(ctx1.localBundlePath!!)
            assertTrue(fileV1.isFile)
            assertTrue(ctx1.installed)
            assertFalse(ctx1.forceStoreUpdate)

            mode = "v2"
            val ctx2 = sdk.lobby.prepareGame("card-demo")
            val fileV2 = File(ctx2.localBundlePath!!)
            assertTrue(fileV2.isFile)
            assertFalse("superseded 1.1.0 bundle file MUST be deleted after 1.2.0 commit", fileV1.exists())

            // 2. Sev-2 #4: force_store_update: true with empty URL returns typed non-throwing context!
            mode = "force_store"
            val fsCtx = sdk.lobby.prepareGame("card-demo")
            assertTrue(fsCtx.forceStoreUpdate)
            assertEquals("https://play.google.com/store/apps/details?id=com.ogs.portal", fsCtx.storeUrl)
            assertFalse(fsCtx.installed)
            assertFalse(fsCtx.fromCache)
            assertEquals("", fsCtx.localBundlePath)

            // Tampered signature on force_store_update MUST STILL fail closed!
            mode = "force_store_tampered"
            try {
                sdk.lobby.prepareGame("card-demo")
                fail("expected OTA_ED25519_INVALID for tampered force_store_update")
            } catch (e: OgsOtaVerificationException) {
                assertEquals("OTA_ED25519_INVALID", e.code)
            }
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun testV201R2ForceStoreUpdateStoreSafeAllowlistAndV200PositionalOverload() {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val rawPub = kp.public.encoded.copyOfRange(kp.public.encoded.size - 32, kp.public.encoded.size)
        val pubB64 = Base64.getEncoder().encodeToString(rawPub)

        fun signV2(msg: String): String {
            val sig = Signature.getInstance("Ed25519")
            sig.initSign(kp.private)
            sig.update(msg.toByteArray(Charsets.UTF_8))
            return Base64.getEncoder().encodeToString(sig.sign())
        }

        var currentStoreUrl = "https://evil-sideload.example.net/get/store.html"
        var currentProfile = "STORE_SAFE"

        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                if (request.url.contains("/v1/lobby/games/card-demo/launch")) {
                    val canon = OgsOtaCanonical.buildCanonicalStringV2(
                        tenantId = "tnt_portal",
                        appId = "portal-r2",
                        platform = "android",
                        channel = "prod",
                        bundleType = "WEB_BUNDLE_ZIP",
                        version = "5.0.0",
                        minNativeVersion = "5.0.0",
                        sha256 = "",
                        sizeBytes = 0L,
                        forceStoreUpdate = true,
                        storeUrl = currentStoreUrl,
                        files = emptyList(),
                        pointerVersion = 9L,
                        gameSlug = "card-demo"
                    )
                    val sig = signV2(canon)
                    return OgsHttpResponse(
                        200,
                        emptyMap(),
                        """{"tenant_id":"tnt_portal","app_id":"portal-r2","game_slug":"card-demo","platform":"ANDROID","build_profile":"$currentProfile","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"min_native_version":"5.0.0","asset_version":"5.0.0","config_hash":"r2","metadata":{"title":"Card"},"assets":{},"endpoints":{"api_url":"https://api.card.test"},"custom_meta":{},"ota_bundle":{"release_id":"rel_r2","tenant_id":"tnt_portal","app_id":"portal-r2","game_slug":"card-demo","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"$currentProfile","version":"5.0.0","min_native_version":"5.0.0","url":"","sha256":"","size_bytes":0,"rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"$currentStoreUrl","signature_version":2,"pointer_version":9,"ed25519_key_id":"k1","ed25519_sig_v2_b64":"$sig","published_at":"2026-12-26T00:00:00Z"}}"""
                    )
                }
                return OgsHttpResponse(200, emptyMap(), """{"accepted":true}""")
            }
        }

        val webPortalBridge = object : OgsBillingBridge {
            override fun allowedStoreProviders(): List<String> = listOf("STRIPE", "MOMO")
            override fun buildProfile(): String = "WEB_PORTAL_MINIAPP"
        }

        val tmpDir = Files.createTempDirectory("ogs-android-v201-r2").toFile()
        try {
            val safeSdk = OgsSdk(
                config = OgsConfig(
                    baseUrl = "https://api.ogs.example.test",
                    appId = "portal-r2",
                    appKey = "appk_r2_valid",
                    tenantId = "tnt_portal",
                    version = "1.0.0",
                    otaPublicKeys = mapOf("k1" to pubB64),
                    otaCacheDir = tmpDir,
                    lobbyCacheStore = OgsFileLobbyCacheStore(File(tmpDir, "lobby-safe"))
                ),
                billingBridge = StoreSafeBridge(),
                transport = transport,
                sessionStore = OgsInMemorySessionStore(),
                telemetryExecutor = { r -> r.run() }
            )

            // 1. Signed untrusted sideload store_url MUST throw OgsPolicyException on STORE_SAFE!
            currentProfile = "STORE_SAFE"
            currentStoreUrl = "https://evil-sideload.example.net/get/store.html"
            try {
                safeSdk.lobby.prepareGame("card-demo")
                fail("expected OgsPolicyException for sideload store_url on STORE_SAFE")
            } catch (e: OgsPolicyException) {
                assertEquals("OGS_PROFILE_POLICY_DENIED", e.code)
            }

            // 2. Official Play Store URL passes on STORE_SAFE — invoke via v2.0.0 positional 8-arg overload (Sev-3 #5)!
            currentStoreUrl = "https://play.google.com/store/apps/details?id=com.ogs.portal"
            val phases = mutableListOf<String>()
            val officialCtx = safeSdk.lobby.prepareGame(
                "card-demo",
                "ANDROID",
                "prod",
                "WEB_BUNDLE_ZIP",
                "1.0.0",
                "en",
                true,
                { p -> phases.add(p.phase) }
            )
            assertTrue(officialCtx.forceStoreUpdate)
            assertEquals("https://play.google.com/store/apps/details?id=com.ogs.portal", officialCtx.storeUrl)
            assertTrue("expected progress callback invoked via v2.0.0 positional overload", phases.contains("ready"))

            // 3. Empty store_url (platform=web) remains allowed on STORE_SAFE!
            currentStoreUrl = ""
            val emptyCtx = safeSdk.lobby.prepareGame("card-demo")
            assertTrue(emptyCtx.forceStoreUpdate)
            assertEquals("", emptyCtx.storeUrl)

            // 4. WEB_PORTAL_MINIAPP allows non-store HTTPS store_url!
            val portalSdk = OgsSdk(
                config = OgsConfig(
                    baseUrl = "https://api.ogs.example.test",
                    appId = "portal-r2",
                    appKey = "appk_r2_valid",
                    tenantId = "tnt_portal",
                    version = "1.0.0",
                    otaPublicKeys = mapOf("k1" to pubB64),
                    otaCacheDir = tmpDir,
                    lobbyCacheStore = OgsFileLobbyCacheStore(File(tmpDir, "lobby-portal"))
                ),
                billingBridge = webPortalBridge,
                transport = transport,
                sessionStore = OgsInMemorySessionStore(),
                telemetryExecutor = { r -> r.run() }
            )
            currentProfile = "WEB_PORTAL_MINIAPP"
            currentStoreUrl = "https://evil-sideload.example.net/get/store.html"
            val portalCtx = portalSdk.lobby.prepareGame("card-demo")
            assertTrue(portalCtx.forceStoreUpdate)
            assertEquals("https://evil-sideload.example.net/get/store.html", portalCtx.storeUrl)
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
