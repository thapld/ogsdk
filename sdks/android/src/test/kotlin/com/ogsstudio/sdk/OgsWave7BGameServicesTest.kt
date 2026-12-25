package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OgsWave7BGameServicesTest {
    private class TestStoreSafeBridge : OgsBillingBridge {
        override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
        override fun buildProfile(): String = "STORE_SAFE"
    }

    private fun jsonResp(status: Int, body: String, headers: Map<String, String> = emptyMap()) =
        OgsHttpResponse(statusCode = status, headers = mapOf("Content-Type" to "application/json") + headers, body = body)

    private fun buildMockTransport(
        analyticsBatches: MutableList<Int> = mutableListOf(),
        catalogBuildProfiles: MutableList<String> = mutableListOf()
    ): OgsHttpTransport {
        val saves = LinkedHashMap<String, Pair<Long, String>>()
        return object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                val url = request.url
                return when {
                    url.endsWith("/v1/auth/guest") -> jsonResp(
                        200,
                        """{"access_token":"at_w7b_and","refresh_token":"rt_w7b_and_1234567890","token_type":"Bearer","expires_in":900,"openid":"ogs_and_w7b"}"""
                    )
                    url.contains("/v1/runtime-config") -> jsonResp(
                        200,
                        """{"tenantId":"tnt_demo","appId":"demo_and","configHash":"0123456789abcdef0123456789abcdef","buildProfile":"STORE_SAFE","authMethods":["GUEST"],"paymentPolicy":{"allowedMethods":["GOOGLE_IAP"],"walletOwnershipMode":"OGS_MANAGED_WALLET"},"adPlacements":[],"manifestUrls":{"i18n":"https://cdn.your-domain.com/i18n/en.json","fonts":"https://cdn.your-domain.com/fonts.json","art":"https://cdn.your-domain.com/art.json","audio":"https://cdn.your-domain.com/audio.json"},"maintenance":false,"minVersion":"1.0.0","forceUpdate":false,"featureFlags":{"season_live":true,"banner":"Wave7B","cap":50}}""",
                        mapOf("ETag" to "\"cfg-and-1\"")
                    )
                    url.contains("/v1/manifest/demo-game") -> jsonResp(
                        200,
                        """{"game_slug":"demo-game","tenant_id":"tnt_demo","locale":"en","config_hash":"0123456789abcdef0123456789abcdef","fonts":[{"family":"BeVietnamPro","url":"https://cdn.your-domain.com/fonts/bvp.woff2?v=12345678","sha256":"${"a".repeat(64)}"}],"i18n":"https://cdn.your-domain.com/i18n/en.json?v=12345678","art":{"hero":"https://cdn.your-domain.com/art/hero.webp?v=12345678"},"audio":{},"skus":[{"sku_id":"gem_100","currency":"USD","price_dec":"0.99"}]}""",
                        mapOf("ETag" to "\"man-and-1\"")
                    )
                    url.startsWith("https://cdn.your-domain.com/i18n/") -> jsonResp(
                        200,
                        """{"play_now":"Play Now","shop":"Shop"}"""
                    )
                    url.endsWith("/v1/player/profile") && request.method == "GET" -> jsonResp(
                        200,
                        """{"openid":"ogs_and_w7b","tenant_id":"tnt_demo","app_id":"demo_and","display_name":"Android Hero","avatar_url":"https://cdn.your-domain.com/a.png","locale":"en","linked_providers":["GUEST"],"mfa_enabled":false,"roles":[],"balances":[{"currency":"GEM","balance_dec":"120.25"}]}"""
                    )
                    url.endsWith("/v1/player/profile") && request.method == "PUT" -> {
                        val b = JSONObject(request.body!!)
                        jsonResp(
                            200,
                            """{"openid":"ogs_and_w7b","tenant_id":"tnt_demo","app_id":"demo_and","display_name":"${b.optSafeString("display_name", "Android Hero")}","avatar_url":"https://cdn.your-domain.com/a.png","locale":"${b.optSafeString("locale", "en")}","linked_providers":["GUEST"],"mfa_enabled":false,"roles":[],"balances":[{"currency":"GEM","balance_dec":"120.25"}]}"""
                        )
                    }
                    url.endsWith("/v1/player/role") -> jsonResp(200, """{"recorded":true}""")
                    url.contains("/v1/player/roles") -> jsonResp(
                        200,
                        """{"openid":"ogs_and_w7b","app_id":"demo_and","roles":[{"app_id":"demo_and","server_id":"s1","server_name":"Alpha","role_id":"r1","role_name":"Knight","role_level":20,"vip_level":1}]}"""
                    )
                    url.endsWith("/v1/saves") && request.method == "GET" -> {
                        val arr = JSONArray()
                        for ((k, v) in saves) {
                            arr.put(JSONObject().put("slot_key", k).put("revision", v.first).put("payload_sha256", "b".repeat(64)).put("size_bytes", v.second.length).put("updated_at", "2026-12-25T10:00:00Z"))
                        }
                        jsonResp(200, JSONObject().put("slots", arr).toString())
                    }
                    url.contains("/v1/saves/") -> {
                        val slotKey = url.substringAfter("/v1/saves/")
                        when (request.method) {
                            "GET" -> {
                                val existing = saves[slotKey]
                                if (existing == null) jsonResp(404, """{"code":"NOT_FOUND","message":"not found"}""")
                                else jsonResp(200, """{"slot_key":"$slotKey","revision":${existing.first},"payload":${existing.second},"payload_sha256":"${"b".repeat(64)}","size_bytes":${existing.second.length},"updated_at":"2026-12-25T10:00:00Z"}""")
                            }
                            "PUT" -> {
                                val bodyObj = JSONObject(request.body!!)
                                val existing = saves[slotKey]
                                val expRev = if (bodyObj.has("expected_revision")) bodyObj.getLong("expected_revision") else null
                                if (existing != null && expRev != null && expRev != existing.first) {
                                    jsonResp(
                                        409,
                                        """{"code":"SAVE_REVISION_CONFLICT","message":"revision conflict","current":{"slot_key":"$slotKey","revision":${existing.first},"payload":${existing.second},"payload_sha256":"${"b".repeat(64)}","size_bytes":${existing.second.length},"updated_at":"2026-12-25T10:00:00Z"}}"""
                                    )
                                } else {
                                    val payloadRaw = bodyObj.getJSONObject("payload").toString()
                                    val nextRev = (existing?.first ?: 0L) + 1L
                                    saves[slotKey] = nextRev to payloadRaw
                                    jsonResp(200, """{"slot_key":"$slotKey","revision":$nextRev,"payload":$payloadRaw,"payload_sha256":"${"b".repeat(64)}","size_bytes":${payloadRaw.length},"updated_at":"2026-12-25T10:00:00Z"}""")
                                }
                            }
                            "DELETE" -> {
                                saves.remove(slotKey)
                                jsonResp(204, "")
                            }
                            else -> jsonResp(405, """{"code":"METHOD_NOT_ALLOWED","message":"unsupported"}""")
                        }
                    }
                    url.contains("/v1/catalog/items") -> {
                        val bp = url.substringAfter("buildProfile=").substringBefore("&")
                        catalogBuildProfiles += bp
                        jsonResp(
                            200,
                            """{"build_profile":"$bp","locale":"en","items":[{"offer_id":"starter","sku_id":"gem_100","title":"Starter","currency":"USD","price_dec":"0.99","tags":["hot"],"rewards":[{"type":"CURRENCY","currency":"GEM","amount_dec":"100"}],"max_per_user":1,"store_safe":true}]}"""
                        )
                    }
                    url.contains("/v1/liveops/offers") -> jsonResp(
                        200,
                        """{"build_profile":"STORE_SAFE","locale":"en","offers":[],"checkin":{"cycle_key":"2026-12","days":[{"day":1,"rewards":[{"type":"CURRENCY","currency":"GOLD","amount_dec":"100"}]}],"claimed_days":[],"current_streak":0,"can_claim_today":true,"next_day":1}}"""
                    )
                    url.endsWith("/v1/liveops/checkin/claim") -> jsonResp(
                        200,
                        """{"cycle_key":"2026-12","day":1,"streak_count":1,"rewards":[{"type":"CURRENCY","currency":"GOLD","amount_dec":"100"}],"ledger_tx_id":"tx_chk_1","claimed_at":"2026-12-25T10:01:00Z"}"""
                    )
                    url.endsWith("/v1/liveops/promo/redeem") -> jsonResp(
                        200,
                        """{"redemption_id":"red_1","code_prefix":"WELC","rewards":[{"type":"ITEM","item_id":"hat_01","quantity":1}],"claimed_at":"2026-12-25T10:02:00Z","redeemed_at":"2026-12-25T10:02:00Z"}"""
                    )
                    url.contains("/v1/mail") && request.method == "GET" -> jsonResp(
                        200,
                        """{"items":[{"mail_id":"m1","tenant_id":"tnt_demo","app_id":"demo_and","openid":"ogs_and_w7b","title":"Gift","body":"Hi","attachments":[{"type":"CURRENCY","currency":"GEM","amount_dec":"50"}],"created_at":"2026-12-25T09:00:00Z"}]}"""
                    )
                    url.endsWith("/v1/mail/m1/read") -> jsonResp(
                        200,
                        """{"mail_id":"m1","tenant_id":"tnt_demo","app_id":"demo_and","openid":"ogs_and_w7b","title":"Gift","body":"Hi","attachments":[{"type":"CURRENCY","currency":"GEM","amount_dec":"50"}],"read_at":"2026-12-25T10:03:00Z","created_at":"2026-12-25T09:00:00Z"}"""
                    )
                    url.endsWith("/v1/mail/m1/claim") -> jsonResp(
                        200,
                        """{"mail_id":"m1","claimed_at":"2026-12-25T10:04:00Z","rewards":[{"type":"CURRENCY","currency":"GEM","amount_dec":"50"}],"ledger_tx_id":"tx_mail_1"}"""
                    )
                    url.endsWith("/v1/leaderboards/weekly/submit") -> jsonResp(
                        200,
                        """{"board_key":"weekly","season_id":"S1","accepted":true,"best_score":9500,"improved":true,"rank":1}"""
                    )
                    url.contains("/v1/leaderboards/weekly") && request.method == "GET" -> jsonResp(
                        200,
                        """{"board_key":"weekly","season_id":"S1","entries":[{"rank":1,"openid":"ogs_and_w7b","display_name":"Android Hero","score":9500,"duration_sec":120,"submitted_at":"2026-12-25T10:05:00Z"}],"me":{"rank":1,"score":9500,"total_players":10}}"""
                    )
                    url.endsWith("/v1/analytics/events") -> {
                        val arr = JSONObject(request.body!!).getJSONArray("events")
                        analyticsBatches += arr.length()
                        jsonResp(202, """{"accepted":${arr.length()}}""")
                    }
                    else -> jsonResp(404, """{"code":"NOT_FOUND","message":"unhandled $url"}""")
                }
            }
        }
    }

    @Test
    fun all14NamespacesAndUnityBridgeWorkEndToEnd() {
        val batches = mutableListOf<Int>()
        val catalogProfiles = mutableListOf<String>()
        val transport = buildMockTransport(batches, catalogProfiles)

        val sdk = OgsSdk(
            config = OgsInitConfig(
                appId = "demo_and",
                tenantId = "tnt_demo",
                version = "1.2.0",
                baseUrl = "https://ogs.your-domain.com",
                appKey = "ogs_and_key_0001",
                gameSlug = "demo-game"
            ),
            billingBridge = TestStoreSafeBridge(),
            transport = transport
        )

        // 1. auth & 14. config
        sdk.auth.loginGuest("android_w7b_device_hash_01")
        sdk.config.fetchRuntimeConfig()
        assertTrue(sdk.config.getFlagBool("season_live"))
        assertEquals("Wave7B", sdk.config.getFlagString("banner"))
        assertEquals(50, sdk.config.getFlagInt("cap"))
        assertEquals(true, sdk.config.getPublicFlags()["season_live"])

        // 2. players
        val profile = sdk.players.getProfile()
        assertEquals("120.25", profile.balances[0].balanceDec)
        val updated = sdk.players.updateProfile(OgsUpdateProfileRequest(displayName = "Legend", locale = "vi"))
        assertEquals("Legend", updated.displayName)
        assertTrue(sdk.players.syncRole(OgsPlayerRole("demo_and", "s1", "Alpha", "r1", "Knight", 20)))
        assertEquals(1, sdk.players.listRoles("s1").roles.size)

        // 3. saves + 409 OgsSaveConflictException
        val s1 = sdk.saves.put("slot_1", """{"level":10,"exact_big":"9007199254740993"}""")
        assertEquals(1L, s1.revision)
        val s2 = sdk.saves.put("slot_1", """{"level":11}""", expectedRevision = 1L)
        assertEquals(2L, s2.revision)

        var conflict: OgsSaveConflictException? = null
        try {
            sdk.saves.put("slot_1", """{"level":99}""", expectedRevision = 1L)
        } catch (e: OgsSaveConflictException) {
            conflict = e
        }
        assertNotNull(conflict)
        assertEquals(409, conflict!!.httpStatus)
        assertEquals(2L, conflict.current?.revision)
        assertEquals(1, sdk.saves.list().size)
        sdk.saves.delete("slot_1")
        assertTrue(sdk.saves.list().isEmpty())

        // 4. catalog (STORE_SAFE locked)
        val cat = sdk.catalog.listItems()
        assertEquals("STORE_SAFE", cat.buildProfile)
        assertEquals("0.99", cat.items[0].priceDec)
        assertEquals(listOf("STORE_SAFE"), catalogProfiles)
        var denied = false
        try {
            sdk.catalog.listItems(buildProfile = "WEB_PORTAL_MINIAPP")
        } catch (_: OgsPolicyException) {
            denied = true
        }
        assertTrue(denied)

        // 5. iap & 6. ads aliases
        assertNotNull(sdk.iap)
        assertNotNull(sdk.ads)

        // 7. liveops
        assertTrue(sdk.liveops.getOffers().checkin?.canClaimToday == true)
        assertEquals("100", sdk.liveops.claimCheckin(1, "2026-12").rewards[0].amountDec)
        assertEquals("hat_01", sdk.liveops.redeemPromo("WELCOME2026").rewards[0].itemId)

        // 8. mail
        assertEquals(1, sdk.mail.list(10).size)
        assertNotNull(sdk.mail.markRead("m1").readAt)
        assertEquals("50", sdk.mail.claim("m1").rewards[0].amountDec)

        // 9. leaderboards
        assertTrue(sdk.leaderboards.submit("weekly", 9500L, 120, seasonId = "S1").accepted)
        assertEquals(1L, sdk.leaderboards.get("weekly", season = "S1", limit = 10, aroundMe = true).me.rank)

        // 10. art, 11. fonts, 12. i18n
        assertTrue(sdk.art.getActiveManifest().art["hero"]!!.contains("?v=12345678"))
        assertEquals("BeVietnamPro", sdk.fonts.getLocaleFont("en").fonts[0].family)
        assertEquals("Play Now", sdk.i18n.loadBundle("en").i18n["play_now"])

        // 13. analytics (max 50 batch)
        for (i in 1..60) {
            sdk.analytics.track("stage_win", mapOf("stage" to i, "access_token" to "secret"))
        }
        val flushRes = sdk.analytics.flush("sess_and_1")
        assertEquals(60, flushRes.accepted)
        assertEquals(listOf(50, 10), batches)
        assertEquals(0, sdk.analytics.pendingCount())

        // Unity JNI bridge round-trip including 409 current slot
        OgsUnityBridge.resetForTesting()
        try {
            OgsUnityBridge.configureForTesting(billingBridge = TestStoreSafeBridge(), transport = transport)
            val initJson = OgsUnityBridge.initializeFromJson(
                """{"base_url":"https://ogs.your-domain.com","app_id":"demo_and","tenant_id":"tnt_demo","app_key":"ogs_and_key_0001","game_slug":"demo-game","version":"1.2.0","build_profile":"STORE_SAFE"}"""
            )
            assertTrue(JSONObject(initJson).getBoolean("ok"))
            val loginJson = OgsUnityBridge.loginGuestJson("""{"device_id_hash":"android_unity_w7b_01"}""")
            assertTrue(JSONObject(loginJson).getBoolean("ok"))
            val profJson = JSONObject(OgsUnityBridge.getProfileJson("{}"))
            assertTrue(profJson.getBoolean("ok"))
            assertEquals("ogs_and_w7b", profJson.getJSONObject("data").getString("openid"))

            val put1 = JSONObject(OgsUnityBridge.savesPutJson("""{"slot_key":"u1","payload":{"hp":100}}"""))
            assertTrue(put1.getBoolean("ok"))
            val put2 = JSONObject(OgsUnityBridge.savesPutJson("""{"slot_key":"u1","payload":{"hp":200},"expected_revision":1}"""))
            assertTrue(put2.getBoolean("ok"))
            val conflictEnv = JSONObject(OgsUnityBridge.savesPutJson("""{"slot_key":"u1","payload":{"hp":300},"expected_revision":1}"""))
            assertFalse(conflictEnv.getBoolean("ok"))
            assertEquals("SAVE_REVISION_CONFLICT", conflictEnv.getJSONObject("error").getString("code"))
            assertEquals(2L, conflictEnv.getJSONObject("error").getJSONObject("current").getLong("revision"))
        } finally {
            OgsUnityBridge.resetForTesting()
        }
    }

    @Test
    fun testWave7BFixRound1AnalyticsCold304ManifestScopeAndBridgeAvatarClear() {
        val batchBytes = mutableListOf<Int>()
        val batchNames = mutableListOf<List<String>>()
        val manifestUrls = mutableListOf<String>()
        var lastAvatarSent: String? = "UNSET"
        var cold304Hits = 0
        var fail503Once = false

        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                val url = request.url
                return when {
                    url.contains("/v1/auth/guest") -> jsonResp(
                        200,
                        """{"access_token":"at_r1","refresh_token":"rt_r1_1234567890","token_type":"Bearer","expires_in":900,"openid":"ogs_and_r1"}"""
                    )
                    url.contains("/v1/analytics/events") -> {
                        val body = request.body ?: "{}"
                        val bytes = body.toByteArray(Charsets.UTF_8).size
                        if (bytes > 64 * 1024) {
                            return jsonResp(413, """{"code":"PAYLOAD_TOO_LARGE","message":"too big"}""")
                        }
                        if (fail503Once) {
                            fail503Once = false
                            return jsonResp(503, """{"code":"SERVICE_UNAVAILABLE","message":"retry"}""")
                        }
                        val arr = JSONObject(body).getJSONArray("events")
                        val names = (0 until arr.length()).map { arr.getJSONObject(it).getString("name") }
                        if (names.contains("server_reject_400")) {
                            return jsonResp(400, """{"code":"INVALID_REQUEST","message":"bad event"}""")
                        }
                        batchBytes += bytes
                        batchNames += names
                        jsonResp(202, """{"accepted":${arr.length()}}""")
                    }
                    url.contains("/v1/manifest/my-game") -> {
                        manifestUrls += url
                        if (request.headers["If-None-Match"] == "\"cold-etag-v1\"") {
                            cold304Hits += 1
                            return jsonResp(304, "", mapOf("ETag" to "\"cold-etag-v1\""))
                        }
                        jsonResp(
                            200,
                            """{"game_slug":"my-game","tenant_id":"tnt_demo","locale":"en","config_hash":"0123456789abcdef0123456789abcdef","fonts":[],"i18n":"","art":{"hero":"https://cdn.your-domain.com/hero.webp?v=12345678"},"audio":{},"skus":[]}""",
                            mapOf("ETag" to "\"cold-etag-v1\"")
                        )
                    }
                    url.contains("/v1/player/profile") && request.method == "PUT" -> {
                        val reqObj = JSONObject(request.body ?: "{}")
                        lastAvatarSent = if (reqObj.has("avatar_url")) reqObj.getString("avatar_url") else null
                        jsonResp(
                            200,
                            """{"openid":"ogs_and_r1","tenant_id":"tnt_demo","app_id":"my_game","display_name":"A","avatar_url":"","locale":"en","linked_providers":["GUEST"],"mfa_enabled":false,"roles":[],"balances":[]}"""
                        )
                    }
                    else -> jsonResp(404, """{"code":"NOT_FOUND","message":"$url"}""")
                }
            }
        }

        val webPortalBridge = object : OgsBillingBridge {
            override fun buildProfile(): String = "WEB_PORTAL_MINIAPP"
            override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
        }

        val sdk = OgsSdk(
            config = OgsConfig(
                baseUrl = "https://ogs.your-domain.com",
                appId = "my_game",
                gameSlug = "my-game",
                appKey = "ogs_and_r1_key_01",
                tenantId = "tnt_demo",
                version = "1.2.0"
            ),
            billingBridge = webPortalBridge,
            transport = transport
        )
        sdk.auth.loginGuest("android_r1_device_hash_01")

        // Sev-2 #1: invalid event name dropped, NaN/Infinity safe, ip redacted
        assertNull(sdk.analytics.track("level complete"))
        val okEv = sdk.analytics.track(
            "purchase_ok",
            mapOf("ip" to "198.51.100.9", "vip_level" to 5, "bad_d" to Double.NaN, "bad_f" to Float.POSITIVE_INFINITY)
        )
        assertNotNull(okEv)
        assertEquals("[REDACTED]", okEv!!.props["ip"])
        assertEquals(5, okEv.props["vip_level"])
        assertEquals(1, sdk.analytics.flush().accepted)

        // 50 large events split automatically into < 64 KB batches
        batchBytes.clear()
        val largeProps = LinkedHashMap<String, Any>()
        for (k in 0 until 10) largeProps["f_$k"] = "x".repeat(200)
        for (i in 1..50) {
            sdk.analytics.track("large_evt", largeProps + ("idx" to i))
        }
        assertEquals(50, sdk.analytics.flush().accepted)
        assertTrue(batchBytes.size >= 2)
        assertTrue(batchBytes.all { it < 64 * 1024 })

        // Permanent 400 drops bad event via bisect; transient 503 requeues
        sdk.analytics.track("server_reject_400")
        sdk.analytics.track("valid_after_400")
        assertEquals(1, sdk.analytics.flush().accepted)
        assertEquals(0, sdk.analytics.pendingCount())

        fail503Once = true
        sdk.analytics.track("retry_503")
        var threw503 = false
        try {
            sdk.analytics.flush()
        } catch (_: OgsException) {
            threw503 = true
        }
        assertTrue(threw503)
        assertEquals(1, sdk.analytics.pendingCount())
        assertEquals(1, sdk.analytics.flush().accepted)

        // Sev-2 #2 & #3: Cold-cache 304 auto-recovery + appId & buildProfile on fetchManifest
        val art = sdk.art.getActiveManifest(gameSlug = "my-game", cachedETag = "\"cold-etag-v1\"")
        assertEquals(1, cold304Hits)
        assertFalse(art.notModified)
        assertEquals(2, manifestUrls.size)
        assertTrue(manifestUrls[0].contains("appId=my_game"))
        assertTrue(manifestUrls[0].contains("buildProfile=WEB_PORTAL_MINIAPP"))

        // Sev-3: explicit avatar_url="" clears avatar through OgsUnityBridge
        OgsUnityBridge.resetForTesting()
        try {
            OgsUnityBridge.configureForTesting(billingBridge = webPortalBridge, transport = transport)
            assertTrue(JSONObject(OgsUnityBridge.initializeFromJson(
                """{"base_url":"https://ogs.your-domain.com","app_id":"my_game","tenant_id":"tnt_demo","app_key":"ogs_and_r1_key_01","version":"1.2.0","build_profile":"WEB_PORTAL_MINIAPP"}"""
            )).getBoolean("ok"))
            assertTrue(JSONObject(OgsUnityBridge.loginGuestJson("""{"device_id_hash":"android_r1_unity_01"}""")).getBoolean("ok"))
            assertTrue(JSONObject(OgsUnityBridge.updateProfileJson("""{"avatar_url":""}""")).getBoolean("ok"))
            assertEquals("", lastAvatarSent)
        } finally {
            OgsUnityBridge.resetForTesting()
        }
    }

    @Test
    fun wave8bKeystoreFailClosedAnalyticsNulAnd5xxBisectAndOtaTelemetryAppKey() {
        // S3-3: Android Keystore production error surfacing (never silently fall back to memory when useAndroidKeyStore = true)
        val prodCrypto = OgsTrustedDeviceCrypto(useAndroidKeyStore = true)
        val jwkErr = try {
            prodCrypto.getOrCreatePublicKeyJwk("dev_w8b_12345678")
            null
        } catch (e: OgsException) {
            e
        }
        assertNotNull("Expected OgsException when AndroidKeyStore is unavailable", jwkErr)
        assertEquals("DEVICE_KEYSTORE_UNAVAILABLE", jwkErr!!.code)

        val signErr = try {
            prodCrypto.signDeviceProof("nonce_12345678", "tnt_demo", "dev_w8b_12345678", 1766500000L)
            null
        } catch (e: OgsException) {
            e
        }
        assertNotNull("Expected OgsException on signDeviceProof when AndroidKeyStore is unavailable", signErr)
        assertEquals("DEVICE_KEYSTORE_UNAVAILABLE", signErr!!.code)

        val delErr = try {
            prodCrypto.deleteKey("dev_w8b_12345678")
            null
        } catch (e: OgsException) {
            e
        }
        assertNotNull("Expected OgsException on deleteKey when AndroidKeyStore is unavailable", delErr)
        assertEquals("DEVICE_KEYSTORE_UNAVAILABLE", delErr!!.code)

        // Explicit in-memory override for tests still succeeds
        val testCrypto = OgsTrustedDeviceCrypto(useAndroidKeyStore = false)
        assertEquals("P-256", testCrypto.getOrCreatePublicKeyJwk("dev_w8b_12345678").getString("crv"))

        // S3-10, S2-B, S3-19 & Sev-3 #3/#4: Analytics NUL + 503/500 outage safety + poison bisect + OTA X-OGS-App-Key + logout/revoke
        val acceptedNames = mutableListOf<String>()
        val telemetryAppKeys = mutableListOf<String?>()
        var analyticsMode = "normal" // "normal" | "503" | "500_all" | "fail_first_n_500"
        var analyticsFail500Remaining = 0
        var analyticsRequests = 0
        var logoutAllStatus = 500

        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                val url = request.url
                return when {
                    url.endsWith("/v1/auth/guest") -> jsonResp(
                        200,
                        """{"access_token":"at_w8b_and","refresh_token":"rt_w8b_and","token_type":"Bearer","expires_in":900,"openid":"ogs_w8b_and"}"""
                    )
                    url.endsWith("/v1/auth/logout") -> jsonResp(
                        500,
                        """{"code":"INTERNAL","message":"server down"}"""
                    )
                    url.endsWith("/v1/auth/logout-all") -> {
                        val code = when (logoutAllStatus) {
                            403 -> "INVALID_STEP_UP_TOKEN"
                            429 -> "RATE_LIMITED"
                            else -> "INTERNAL"
                        }
                        jsonResp(logoutAllStatus, """{"code":"$code","message":"logout-all err"}""")
                    }
                    url.contains("/v1/auth/devices/") && request.method == "DELETE" -> jsonResp(
                        200,
                        """{"revoked":true,"revoked_sessions":1}"""
                    )
                    url.contains("/v1/analytics/events") -> {
                        analyticsRequests += 1
                        if (analyticsMode == "503") {
                            return jsonResp(503, """{"code":"UNAVAILABLE","message":"gateway 503"}""")
                        }
                        if (analyticsMode == "500_all") {
                            return jsonResp(500, """{"code":"INTERNAL","message":"full 500 outage"}""")
                        }
                        if (analyticsMode == "fail_first_n_500" && analyticsFail500Remaining > 0) {
                            analyticsFail500Remaining -= 1
                            return jsonResp(500, """{"code":"INTERNAL","message":"transient mid-bisect 500"}""")
                        }
                        val body = JSONObject(request.body ?: "{}")
                        val evs = body.getJSONArray("events")
                        var hasPoison = false
                        for (i in 0 until evs.length()) {
                            if (evs.getJSONObject(i).getString("name") == "poison_500") hasPoison = true
                        }
                        if (hasPoison) {
                            jsonResp(500, """{"code":"INTERNAL","message":"poison row"}""")
                        } else {
                            for (i in 0 until evs.length()) {
                                acceptedNames.add(evs.getJSONObject(i).getString("name"))
                            }
                            jsonResp(200, """{"accepted":${evs.length()}}""")
                        }
                    }
                    url.endsWith("/v1/ota/telemetry") -> {
                        telemetryAppKeys.add(request.headers["X-OGS-App-Key"])
                        jsonResp(200, """{"accepted":true}""")
                    }
                    else -> jsonResp(404, """{"code":"NOT_FOUND","message":"$url"}""")
                }
            }
        }

        val webPortalBridge = object : OgsBillingBridge {
            override fun buildProfile(): String = "WEB_PORTAL_MINIAPP"
            override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
        }
        val sdk = OgsSdk(
            config = OgsConfig(
                baseUrl = "https://ogs.your-domain.com",
                appId = "my_game",
                appKey = "ogs_w8b_and_key_01",
                tenantId = "tnt_demo",
                version = "1.2.1",
                maxSafeRetries = 0
            ),
            billingBridge = webPortalBridge,
            transport = transport,
            sessionStore = OgsInMemorySessionStore()
        )
        sdk.auth.loginGuest("android_w8b_dev_01")

        // Sev-3 #3: logout() clears session on 500; logoutAll() preserves on 403/429 and clears on 500
        var logoutThrew = false
        try { sdk.auth.logout() } catch (_: OgsException) { logoutThrew = true }
        assertTrue(logoutThrew)
        assertNull("logout() must clear local session on 500", sdk.sessionStore.get())

        sdk.auth.loginGuest("android_w8b_dev_01")
        logoutAllStatus = 403
        try { sdk.auth.logoutAll("bad_stepup") } catch (_: OgsException) {}
        assertNotNull("logoutAll() must preserve session on 403", sdk.sessionStore.get())

        logoutAllStatus = 429
        try { sdk.auth.logoutAll("bad_stepup") } catch (_: OgsException) {}
        assertNotNull("logoutAll() must preserve session on 429", sdk.sessionStore.get())

        logoutAllStatus = 500
        try { sdk.auth.logoutAll() } catch (_: OgsException) {}
        assertNull("logoutAll() must clear local session on 500", sdk.sessionStore.get())

        // Sev-3 #4: revokeDevice succeeds after server 200 even if local Keystore delete fails, surfacing error
        val reportedCodes = mutableListOf<String>()
        val authWithFailingKs = OgsAuthClient(
            config = sdk.initConfig,
            http = sdk.http,
            sessionStore = sdk.sessionStore,
            trustedDeviceCrypto = prodCrypto,
            onKeystoreError = { err ->
                if (err is OgsException) reportedCodes.add(err.code)
            }
        )
        authWithFailingKs.loginGuest("android_w8b_dev_01")
        val revRes = authWithFailingKs.revokeDevice("dev_w8b_12345678")
        assertTrue(revRes.revoked)
        assertTrue(reportedCodes.contains("DEVICE_KEYSTORE_UNAVAILABLE"))

        // NUL byte rejected at track() before enqueueing
        assertNull(sdk.analytics.track("bad\u0000name"))
        assertNull(sdk.analytics.track("bad_prop", mapOf("note" to "hi\u0000there")))
        assertNull(sdk.analytics.track("bad_key", mapOf("k\u0000ey" to "ok")))
        assertEquals(0, sdk.analytics.pendingCount())

        // S2-B Case 1: 503 outage-then-recovery (4 consecutive 503 flushes -> ONLY 1 req/flush -> 200 delivers 20/20)
        analyticsRequests = 0
        analyticsMode = "503"
        for (i in 0 until 20) assertNotNull(sdk.analytics.track("outage_503_$i", mapOf("i" to i)))
        for (attempt in 1..4) {
            var threw = false
            try { sdk.analytics.flush() } catch (_: OgsException) { threw = true }
            assertTrue(threw)
            assertEquals("503 must NEVER bisect (1 req/flush)", attempt, analyticsRequests)
            assertEquals(20, sdk.analytics.pendingCount())
        }
        analyticsMode = "normal"
        assertEquals(20, sdk.analytics.flush().accepted)
        assertEquals(0, sdk.analytics.pendingCount())

        // S2-B Case 2: Full 500 outage-then-recovery (4 consecutive 500 flushes -> 0 dropped -> 200 delivers 20/20)
        acceptedNames.clear()
        analyticsMode = "500_all"
        for (i in 0 until 20) assertNotNull(sdk.analytics.track("outage_500_$i", mapOf("i" to i)))
        for (attempt in 1..4) {
            var threw = false
            try { sdk.analytics.flush() } catch (_: OgsException) { threw = true }
            assertTrue(threw)
            assertEquals("Full 500 outage attempt $attempt must drop 0 events", 20, sdk.analytics.pendingCount())
        }
        analyticsMode = "normal"
        assertEquals(20, sdk.analytics.flush().accepted)
        assertEquals(0, sdk.analytics.pendingCount())

        // S2-B Case 3: Real poison 500 (20 valid + 1 simulated 500 poison event -> 20/20 delivered, 1 poison dropped)
        acceptedNames.clear()
        analyticsMode = "normal"
        for (i in 0 until 10) assertNotNull(sdk.analytics.track("valid_pre_$i", mapOf("i" to i)))
        assertNotNull(sdk.analytics.track("poison_500", mapOf("bad" to true)))
        for (i in 0 until 10) assertNotNull(sdk.analytics.track("valid_post_$i", mapOf("i" to i)))
        assertEquals(21, sdk.analytics.pendingCount())

        for (attempt in 1..2) {
            var threw = false
            try {
                sdk.analytics.flush()
            } catch (_: OgsException) {
                threw = true
            }
            assertTrue("Attempt $attempt must requeue and throw 500", threw)
            assertEquals(21, sdk.analytics.pendingCount())
        }

        val rescued = sdk.analytics.flush()
        assertEquals(20, rescued.accepted)
        assertEquals(0, sdk.analytics.pendingCount())
        assertEquals(20, acceptedNames.size)
        assertFalse(acceptedNames.contains("poison_500"))

        // Wave 8B R2 Sev-3 #1: Mid-bisect 500 recovery (first 7 calls 500 so event 0 lands in held500Events, then 200 -> 20/20 delivered)
        acceptedNames.clear()
        analyticsMode = "fail_first_n_500"
        analyticsFail500Remaining = 7
        for (i in 0 until 20) assertNotNull(sdk.analytics.track("mid_bisect_$i", mapOf("i" to i)))
        for (attempt in 1..2) {
            var threw = false
            try { sdk.analytics.flush() } catch (_: OgsException) { threw = true }
            assertTrue(threw)
        }
        val midBisectRes = sdk.analytics.flush()
        assertEquals("mid-bisect 500 recovery must retry held single events and deliver 20/20", 20, midBisectRes.accepted)
        assertEquals(0, sdk.analytics.pendingCount())
        assertEquals(20, acceptedNames.size)
        assertTrue(acceptedNames.contains("mid_bisect_0"))
        analyticsMode = "normal"

        // S3-19: OTA telemetry sends X-OGS-App-Key when configured
        val telOk = sdk.ota.reportTelemetry(
            OgsOtaTelemetryEvent(
                tenantId = "tnt_demo",
                appId = "my_game",
                platform = "android",
                channel = "prod",
                bundleType = "ASSET_PACK_ZIP",
                buildProfile = "WEB_PORTAL_MINIAPP",
                currentVersion = "1.2.1",
                nativeVersion = "1.2.1",
                event = "CHECKED"
            )
        )
        assertTrue(telOk)
        assertEquals(listOf("ogs_w8b_and_key_01"), telemetryAppKeys)
    }
}
