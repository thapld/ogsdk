package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

class OgsWave10B2AssetsTest {
    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun assetsMultiCdnFailoverRangeResumeAndFailClosedSha256() {
        val payload = "ogs-android-multi-cdn-verified-asset-v2.1.0".toByteArray(StandardCharsets.UTF_8)
        val expectedSha = sha256Hex(payload)
        var observedRange = ""
        val progressEvents = mutableListOf<Int>()

        val httpTransport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                assertEquals("studio-a", request.headers["X-OGS-Tenant-Id"])
                if (request.url.contains("/v1/cdn/assets/ast_1/access")) {
                    val body = JSONObject().apply {
                        put("asset_id", "ast_1")
                        put("asset_kind", "ART")
                        put("visibility", "PUBLIC_CACHEABLE")
                        put("sha256", expectedSha)
                        put("size_bytes", payload.size.toLong())
                        put("mime_type", "image/webp")
                        put("original_filename", "hero.webp")
                        put("cdn_url", "https://cdn1.example.com/public/a/studio-a/app1/art/ab/hero.webp")
                        put("fallback_cdn_urls", JSONArray(listOf(
                            "https://cdn2-bad.example.com/public/a/studio-a/app1/art/ab/hero.webp",
                            "https://cdn3-ok.example.com/public/a/studio-a/app1/art/ab/hero.webp"
                        )))
                        put("cache_control", "public, max-age=31536000, immutable")
                    }
                    return OgsHttpResponse(200, mapOf("Content-Type" to "application/json"), body.toString())
                }
                if (request.url.contains("/v1/cdn/assets")) {
                    val item = JSONObject().apply {
                        put("asset_id", "ast_1")
                        put("asset_kind", "ART")
                        put("visibility", "PUBLIC_CACHEABLE")
                        put("sha256", expectedSha)
                        put("size_bytes", payload.size.toLong())
                        put("mime_type", "image/webp")
                        put("original_filename", "hero.webp")
                        put("cdn_url", "https://cdn1.example.com/public/a/studio-a/app1/art/ab/hero.webp")
                        put("fallback_cdn_urls", JSONArray())
                        put("cache_control", "public, max-age=31536000, immutable")
                        put("created_at", "2026-12-26T00:00:00Z")
                    }
                    return OgsHttpResponse(200, mapOf("Content-Type" to "application/json"), JSONObject().put("items", JSONArray(listOf(item))).toString())
                }
                return OgsHttpResponse(404, emptyMap(), """{"code":"NOT_FOUND","message":"not found"}""")
            }
        }

        val binTransport = object : OgsBinaryHttpTransport {
            override fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse {
                if (url.startsWith("https://cdn1.example.com/")) {
                    return OgsBinaryHttpResponse(503, emptyMap(), ByteArray(0))
                }
                if (url.startsWith("https://cdn2-bad.example.com/")) {
                    return OgsBinaryHttpResponse(200, emptyMap(), "corrupted".toByteArray(StandardCharsets.UTF_8))
                }
                observedRange = headers["Range"] ?: ""
                if (observedRange == "bytes=8-") {
                    return OgsBinaryHttpResponse(206, emptyMap(), payload.copyOfRange(8, payload.size))
                }
                return OgsBinaryHttpResponse(200, emptyMap(), payload)
            }
        }

        val sdk = OgsSdk.initialize(
            config = OgsConfig(
                baseUrl = "https://api.example.com",
                tenantId = "studio-a",
                appId = "app1",
                appKey = "ogs_live_android_key_1234",
                version = "2.1.0"
            ),
            billingBridge = object : OgsBillingBridge {
                override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
                override fun buildProfile(): String = "STORE_SAFE"
            },
            transport = httpTransport,
            binaryTransport = binTransport
        )

        val listed = sdk.assets.listAssets(kind = "ART", limit = 10)
        assertEquals(1, listed.items.size)
        assertEquals("ast_1", listed.items[0].assetId)

        val dl = sdk.assets.downloadAsset(
            assetId = "ast_1",
            resumeBytes = payload.copyOfRange(0, 8),
            onProgress = { p -> progressEvents += p.percent }
        )
        assertEquals("ast_1", dl.assetId)
        assertEquals(expectedSha, dl.sha256)
        assertEquals(3, dl.attempts)
        assertEquals("bytes=8-", observedRange)
        assertArrayEquals(payload, dl.bytes)
        assertTrue(progressEvents.isNotEmpty())

        // Verify Unity bridge JNI methods work end-to-end too
        val listEnv = JSONObject(OgsUnityBridge.assetsListJson("""{"kind":"ART"}"""))
        assertTrue(listEnv.getBoolean("ok"))
        val resolveEnv = JSONObject(OgsUnityBridge.assetsResolveJson("""{"asset_id":"ast_1"}"""))
        assertTrue(resolveEnv.getBoolean("ok"))
        val dlEnv = JSONObject(OgsUnityBridge.assetsDownloadJson("""{"asset_id":"ast_1"}"""))
        assertTrue(dlEnv.getBoolean("ok"))

        // Verify fail-closed CDN_SHA256_MISMATCH when every CDN returns tampered bytes
        val badSdk = OgsSdk.initialize(
            config = OgsConfig(
                baseUrl = "https://api.example.com",
                tenantId = "studio-a",
                appId = "app1",
                appKey = "ogs_live_android_key_1234",
                version = "2.1.0"
            ),
            billingBridge = object : OgsBillingBridge {
                override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
                override fun buildProfile(): String = "STORE_SAFE"
            },
            transport = httpTransport,
            binaryTransport = object : OgsBinaryHttpTransport {
                override fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse =
                    OgsBinaryHttpResponse(200, emptyMap(), "tampered-all".toByteArray(StandardCharsets.UTF_8))
            }
        )
        try {
            badSdk.assets.downloadAsset("ast_1")
            fail("expected CDN_SHA256_MISMATCH")
        } catch (e: OgsException) {
            assertEquals("CDN_SHA256_MISMATCH", e.code)
        }
    }

    @Test
    fun goldenVectorMetadataRoundTripAndResume416StaleAutoRetry() {
        // Golden vector matching contracts/test-vectors/cdn-asset-access.json (Sev-2 #6)
        val goldenPayload = "ogs-golden-cdn-asset-v2.1.0".toByteArray(StandardCharsets.UTF_8)
        val goldenSha = sha256Hex(goldenPayload)
        val goldenAccessJson = """
        {
          "asset_id": "ast_golden_cover_01",
          "asset_kind": "COVER",
          "visibility": "PUBLIC_CACHEABLE",
          "sha256": "$goldenSha",
          "size_bytes": 27,
          "mime_type": "image/webp",
          "original_filename": "hero-cover.webp",
          "metadata": {
            "animated": true,
            "height": 512,
            "locale": "en",
            "tag": "season-1",
            "width": 1024
          },
          "cdn_url": "https://cdn.your-domain.com/public/a/studio-demo/app-demo/cover/e0/$goldenSha-hero-cover.webp",
          "fallback_cdn_urls": [
            "https://cdn-fb.your-domain.com/public/a/studio-demo/app-demo/cover/e0/$goldenSha-hero-cover.webp"
          ],
          "cache_control": "public, max-age=31536000, immutable"
        }
        """.trimIndent()

        val access = OgsCdnAssetAccess.fromJson(JSONObject(goldenAccessJson))
        assertEquals("en", access.metadata["locale"])
        assertEquals(1024, (access.metadata["width"] as Number).toInt())
        assertEquals(true, access.metadata["animated"])
        val reserializedMeta = access.toJson().getJSONObject("metadata")
        assertEquals("season-1", reserializedMeta.getString("tag"))
        assertEquals(512, reserializedMeta.getInt("height"))

        val goldenSummaryObj = JSONObject(goldenAccessJson).put("created_at", "2026-12-26T12:00:00Z")
        val summary = OgsCdnAssetSummary.fromJson(goldenSummaryObj)
        assertEquals("en", summary.metadata["locale"])
        assertEquals(1024, summary.toJson().getJSONObject("metadata").getInt("width"))

        // Sev-3 #11: HTTP 416 AND stale resumeBytes SHA-256 mismatch auto-retry from byte 0
        for (mode in listOf("416", "stale")) {
            val seenRanges = mutableListOf<String?>()
            val sdk = OgsSdk.initialize(
                config = OgsConfig(
                    baseUrl = "https://api.example.com",
                    tenantId = "studio-demo",
                    appId = "app-demo",
                    appKey = "ogs_live_android_key_1234",
                    version = "2.1.0"
                ),
                billingBridge = object : OgsBillingBridge {
                    override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
                    override fun buildProfile(): String = "STORE_SAFE"
                },
                transport = object : OgsHttpTransport {
                    override fun send(request: OgsHttpRequest): OgsHttpResponse =
                        OgsHttpResponse(200, mapOf("Content-Type" to "application/json"), goldenAccessJson)
                },
                binaryTransport = object : OgsBinaryHttpTransport {
                    override fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse {
                        val range = headers["Range"]
                        seenRanges += range
                        if (range != null) {
                            return if (mode == "416") {
                                OgsBinaryHttpResponse(416, emptyMap(), ByteArray(0))
                            } else {
                                OgsBinaryHttpResponse(206, emptyMap(), goldenPayload.copyOfRange(5, goldenPayload.size))
                            }
                        }
                        return OgsBinaryHttpResponse(200, emptyMap(), goldenPayload)
                    }
                }
            )
            val dl = sdk.assets.downloadAsset("ast_golden_cover_01", resumeBytes = "STALE".toByteArray(StandardCharsets.UTF_8))
            assertArrayEquals(goldenPayload, dl.bytes)
            assertEquals(2, dl.attempts)
            assertEquals("bytes=5-", seenRanges[0])
            assertEquals(null, seenRanges[1])
            assertEquals("en", dl.access.metadata["locale"])
        }
    }
}
