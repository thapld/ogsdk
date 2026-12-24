package com.ogsstudio.sdk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Shared OGSDK v1 contract test vector suite for Android Kotlin SDK.
 * Verifies 100% parity with contracts/test-vectors JSON files across all flavors.
 */
class OgsContractVectorsTest {
    private fun loadVector(relativePath: String): JSONObject {
        val candidates = listOf(
            File("../../$relativePath"),
            File(relativePath)
        )
        val file = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate contract test vector: $relativePath")
        return JSONObject(file.readText(StandardCharsets.UTF_8))
    }

    @Test
    fun checkoutSkuDecimalVectors() {
        val vector = loadVector("contracts/test-vectors/checkout-sku-decimal.json")
        val valid = vector.getJSONArray("valid_decimals")
        for (i in 0 until valid.length()) {
            val s = valid.getString(i)
            assertTrue("Expected valid decimal: $s", OgsDecimalAmount.isValid(s))
            assertEquals(s, OgsDecimalAmount.parse(s).rawValue)
        }
        val invalid = vector.getJSONArray("invalid_decimals")
        for (i in 0 until invalid.length()) {
            val s = invalid.getString(i)
            assertFalse("Expected invalid decimal: $s", OgsDecimalAmount.isValid(s))
            assertThrows(OgsValidationException::class.java) { OgsDecimalAmount.parse(s) }
        }
    }

    @Test
    fun authJwksClaimsVectors() {
        val vector = loadVector("contracts/test-vectors/auth-jwks-claims.json")
        val validArr = vector.getJSONArray("valid_claims")
        for (i in 0 until validArr.length()) {
            val c = validArr.getJSONObject(i).getJSONObject("claims")
            OgsContractValidator.validateJwtClaims(parseClaims(c))
        }
        val invalidArr = vector.getJSONArray("invalid_claims")
        for (i in 0 until invalidArr.length()) {
            val c = invalidArr.getJSONObject(i).getJSONObject("claims")
            assertThrows(OgsValidationException::class.java) {
                OgsContractValidator.validateJwtClaims(parseClaims(c))
            }
        }
    }

    @Test
    fun config3TierAndProfileVectors() {
        val mergedWithFallback = OgsContractValidator.mergeConfig3Tier(
            platformDefault = mapOf("timeout_ms" to 5000, "retry" to 3, "provider" to "DEFAULT"),
            tenantOverride = mapOf("timeout_ms" to 3000, "brand_locale" to "vi"),
            appChannelOverride = mapOf("retry" to 1, "provider" to "CUSTOM"),
            allowPlatformDefaultFallback = true
        )
        assertEquals(
            mapOf("timeout_ms" to 3000, "retry" to 1, "provider" to "CUSTOM", "brand_locale" to "vi"),
            mergedWithFallback
        )

        val mergedNoFallback = OgsContractValidator.mergeConfig3Tier(
            platformDefault = mapOf("timeout_ms" to 5000, "retry" to 3),
            tenantOverride = mapOf("brand_locale" to "en"),
            appChannelOverride = mapOf("retry" to 2),
            allowPlatformDefaultFallback = false
        )
        assertEquals(mapOf("brand_locale" to "en", "retry" to 2), mergedNoFallback)

        val filtered = OgsContractValidator.filterAllowedProviders(
            configuredProviders = listOf("APPLE_IAP", "GOOGLE_IAP", "STRIPE", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN"),
            allowedProviders = listOf("APPLE_IAP", "GOOGLE_IAP")
        )
        assertEquals(listOf("APPLE_IAP", "GOOGLE_IAP"), filtered)
    }

    @Test
    fun adsSsvCallbackVectors() {
        val vector = loadVector("contracts/test-vectors/ads-ssv-callback.json")
        val valid = vector.getJSONArray("valid_callbacks")
        for (i in 0 until valid.length()) {
            OgsContractValidator.validateAdSsvCallback(valid.getJSONObject(i))
        }
        val invalid = vector.getJSONArray("invalid_callbacks")
        for (i in 0 until invalid.length()) {
            val payload = invalid.getJSONObject(i).getJSONObject("payload")
            assertThrows(OgsValidationException::class.java) {
                OgsContractValidator.validateAdSsvCallback(payload)
            }
        }
    }

    @Test
    fun s2sSigningCanonicalVector() {
        val v = loadVector("contracts/test-vectors/s2s-signing-canonical.json")
        val rawBody = v.getString("raw_body")
        val bodyHash = MessageDigest.getInstance("SHA-256")
            .digest(rawBody.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        assertEquals(v.getString("expected_body_sha256_hex"), bodyHash)

        val canonical = "${v.getString("timestamp")}.${v.getString("event_id")}.$bodyHash"
        assertEquals(v.getString("expected_canonical_message"), canonical)

        val mac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(v.getString("hmac_secret_utf8").toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        }
        val sigHex = mac.doFinal(canonical.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        assertEquals(v.getString("expected_hmac_sha256_hex"), sigHex)
    }

    @Test
    fun mockTransportCoreFlowAndEtagCache() {
        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.contains("/v1/manifest/demo-main") -> {
                    if (request.headers["If-None-Match"] == "W/\"man-1\"") {
                        OgsHttpResponse(304, emptyMap(), "")
                    } else {
                        OgsHttpResponse(
                            200,
                            mapOf("ETag" to "W/\"man-1\""),
                            """{"game_slug":"demo-main","tenant_id":"550e8400-e29b-41d4-a716-446655440000","locale":"vi","config_hash":"0123456789abcdef0123456789abcdef","fonts":[],"i18n":"https://cdn.ogs.example.com/vi.json?v=12345678","art":{},"audio":{},"skus":[{"sku_id":"demo_coin_500_vip","currency":"VND","price_dec":"100000.0000"}]}"""
                        )
                    }
                }
                request.url.endsWith("/v1/auth/guest") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"access_token":"jwt.android.1","refresh_token":"refresh_android_1234","token_type":"Bearer","expires_in":900,"openid":"ogs_and_001"}"""
                )
                request.url.endsWith("/v1/ads/intents") -> OgsHttpResponse(
                    201,
                    emptyMap(),
                    """{"intent_id":"intent_and_1","placement_id":"unlock_ep","expires_at":"2026-12-23T17:00:00Z"}"""
                )
                else -> OgsHttpResponse(404, emptyMap(), """{"code":"NOT_FOUND","message":"Not found"}""")
            }
        }

        val bridge = object : OgsBillingBridge {
            override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
            override fun buildProfile(): String = "STORE_SAFE"
        }

        val sdk = OgsSdk(
            config = OgsConfig(
                appId = "demo_app",
                tenantId = "550e8400-e29b-41d4-a716-446655440000",
                appKey = "ogs_android_key_01",
                locale = "vi",
                version = "1.0.0"
            ),
            billingBridge = bridge,
            transport = transport
        )

        val m1 = sdk.manifest.fetchManifest("demo-main")
        assertFalse(m1.notModified)
        assertEquals("100000.0000", m1.data.skus.first().priceDec)

        val m2 = sdk.manifest.fetchManifest("demo-main")
        assertTrue(m2.notModified)

        val session = sdk.auth.loginGuest("0123456789abcdef0123456789abcdef")
        assertEquals("ogs_and_001", session.openid)
        assertFalse(session.toString().contains("jwt.android.1"))

        val intent = sdk.ads.createAdIntent("unlock_ep", OgsTargetScope(contentRef = "story:42:ch:12"))
        assertEquals("intent_and_1", intent.intentId)
    }

    private fun parseClaims(c: JSONObject): OgsJwtClaims = OgsJwtClaims(
        iss = c.getString("iss"),
        aud = OgsContractValidator.jsonArrayToStringList(c.getJSONArray("aud")),
        sub = c.getString("sub"),
        tenantId = c.getString("tenant_id"),
        appId = c.getString("app_id"),
        role = c.getString("role"),
        sv = c.getInt("sv"),
        iat = c.getLong("iat"),
        exp = c.getLong("exp")
    )

    private fun toMap(obj: JSONObject): Map<String, Any> {
        val out = LinkedHashMap<String, Any>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            out[k] = obj.get(k)
        }
        return out
    }
}
