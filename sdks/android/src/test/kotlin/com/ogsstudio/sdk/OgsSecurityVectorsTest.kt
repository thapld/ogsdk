package com.ogsstudio.sdk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

/**
 * Shared adversarial security vector suite enforcing 100% parity with
 * contracts/test-vectors/semver-and-zip-security.json, strict URI host parsing,
 * null-safe JSON error parsing, Passkey lifecycle, and async off-main-thread execution.
 */
class OgsSecurityVectorsTest {
    private fun loadSecurityVectors(): JSONObject {
        val candidates = listOf(
            File("../../contracts/test-vectors/semver-and-zip-security.json"),
            File("contracts/test-vectors/semver-and-zip-security.json")
        )
        val file = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate contracts/test-vectors/semver-and-zip-security.json")
        return JSONObject(file.readText(StandardCharsets.UTF_8))
    }

    @Test
    fun zipSlipAndUnicodeRejectPathsMatchSharedVectors() {
        val vec = loadSecurityVectors()
        val arr = vec.getJSONArray("zip_slip_and_unicode_reject_paths")
        assertTrue(arr.length() > 0)
        for (i in 0 until arr.length()) {
            val item = arr.getJSONObject(i)
            val name = item.getString("name")
            val path = item.getString("path")
            assertThrows("Expected rejection for $name ($path)", OgsException::class.java) {
                OgsAssetPackValidator.validateEntryPath(path, blockExecutables = true)
            }
        }
    }

    @Test
    fun hardenedExecutableDenylistMatchesSharedVectors() {
        val vec = loadSecurityVectors()
        val arr = vec.getJSONArray("executable_denylist_reject_paths")
        assertTrue(arr.length() > 0)
        for (i in 0 until arr.length()) {
            val item = arr.getJSONObject(i)
            val name = item.getString("name")
            val path = item.getString("path")
            assertThrows("Expected denylist rejection for $name ($path)", OgsPolicyException::class.java) {
                OgsAssetPackValidator.validateEntryPath(path, blockExecutables = true)
            }
        }

        val safeArr = vec.getJSONArray("safe_asset_pass_paths")
        assertTrue(safeArr.length() > 0)
        for (i in 0 until safeArr.length()) {
            val item = safeArr.getJSONObject(i)
            OgsAssetPackValidator.validateEntryPath(item.getString("path"), blockExecutables = true)
        }
    }

    @Test
    fun urlAndStoreUrlVectorsEnforceStrictUriHostParsing() {
        val vec = loadSecurityVectors()
        val arr = vec.getJSONArray("url_and_store_url_vectors")
        assertTrue(arr.length() > 0)
        for (i in 0 until arr.length()) {
            val item = arr.getJSONObject(i)
            val name = item.getString("name")
            val url = item.getString("url")
            val context = item.getString("context")
            val profile = item.getString("build_profile")
            val expectedAllowed = item.getBoolean("expected_allowed")

            if (expectedAllowed) {
                if (context == "store_url") {
                    OgsUrlValidator.validateStoreUrl(url, profile)
                } else {
                    OgsUrlValidator.validateApiOrBundleUrl(url, allowInsecureLocalhost = false)
                }
            } else {
                assertThrows("Expected URL rejection for $name ($url)", OgsException::class.java) {
                    if (context == "store_url") {
                        OgsUrlValidator.validateStoreUrl(url, profile)
                    } else {
                        OgsUrlValidator.validateApiOrBundleUrl(url, allowInsecureLocalhost = false)
                    }
                }
            }
        }

        // Prefix-spoofed localhost MUST fail even when allowInsecureLocalhost = true!
        assertThrows(OgsValidationException::class.java) {
            OgsUrlValidator.validateApiOrBundleUrl("http://localhost.evil.com/x", allowInsecureLocalhost = true)
        }
        assertThrows(OgsValidationException::class.java) {
            OgsUrlValidator.validateApiOrBundleUrl("http://127.0.0.1.evil.com/x", allowInsecureLocalhost = true)
        }
        // Exact localhost / 127.0.0.1 rejected by default, allowed only when allowInsecureLocalhost = true
        assertThrows(OgsValidationException::class.java) {
            OgsUrlValidator.validateApiOrBundleUrl("http://localhost:8080/v1", allowInsecureLocalhost = false)
        }
        OgsUrlValidator.validateApiOrBundleUrl("http://localhost:8080/v1", allowInsecureLocalhost = true)
        OgsUrlValidator.validateApiOrBundleUrl("http://127.0.0.1:8080/v1", allowInsecureLocalhost = true)
    }

    @Test
    fun semverValidAndInvalidOverflowVectorsMatchSharedVectors() {
        val vec = loadSecurityVectors()
        val validArr = vec.getJSONArray("semver_valid_comparisons")
        assertTrue(validArr.length() > 0)
        for (i in 0 until validArr.length()) {
            val item = validArr.getJSONObject(i)
            val cmp = OgsOtaCanonical.compareSemver(item.getString("a"), item.getString("b"))
            val normalizedCmp = when {
                cmp < 0 -> -1
                cmp > 0 -> 1
                else -> 0
            }
            assertEquals("SemVer cmp mismatch for ${item.getString("name")}", item.getInt("expected_cmp"), normalizedCmp)
        }

        val invalidArr = vec.getJSONArray("semver_invalid_versions")
        assertTrue(invalidArr.length() > 0)
        for (i in 0 until invalidArr.length()) {
            val item = invalidArr.getJSONObject(i)
            val version = item.getString("version")
            // MUST throw OgsValidationException, NEVER raw NumberFormatException!
            assertThrows("Expected OgsValidationException for ${item.getString("name")} ($version)", OgsValidationException::class.java) {
                OgsOtaCanonical.parseSemver(version)
            }
        }
    }

    @Test
    fun httpErrorNullSafetyUrlConnectionWrappingAndPasskeyLifecycle() {
        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.endsWith("/v1/error-nulls") -> OgsHttpResponse(
                    statusCode = 400,
                    headers = mapOf("X-Request-Id" to "req_fallback_1"),
                    body = """{"type":null,"title":null,"detail":null,"code":null,"message":null,"request_id":null}"""
                )
                request.url.endsWith("/v1/auth/passkey/register/begin") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"challenge_id":"chg_reg_1","options":{"rp":{"id":"ogs.example.com"}}}"""
                )
                request.url.endsWith("/v1/auth/passkey/register/finish") -> OgsHttpResponse(
                    201,
                    emptyMap(),
                    """{"credential_id":"cred_abc_12345","label":"Pixel 9","transports":["internal"],"backup_eligible":true,"backup_state":true,"created_at":"2026-12-23T09:00:00Z","last_used_at":null}"""
                )
                request.url.endsWith("/v1/auth/passkey/login/begin") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"challenge_id":"chg_log_1","options":{"challenge":"abc123"}}"""
                )
                request.url.endsWith("/v1/auth/passkey/login/finish") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"access_token":"jwt.pk.1","refresh_token":"refresh_pk_123456","token_type":"Bearer","expires_in":900,"openid":"ogs_pk_001","legacy_uid":null}"""
                )
                request.url.endsWith("/v1/auth/passkeys") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"passkeys":[{"credential_id":"cred_abc_12345","label":"Pixel 9","transports":["internal"],"backup_eligible":true,"backup_state":true,"created_at":"2026-12-23T09:00:00Z","last_used_at":null}]}"""
                )
                request.url.endsWith("/v1/auth/passkeys/cred_abc_12345") -> OgsHttpResponse(
                    200,
                    emptyMap(),
                    """{"deleted":true}"""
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
                tenantId = "tnt_demo",
                appKey = "ogs_app_key_001",
                version = "1.0.0"
            ),
            billingBridge = bridge,
            transport = transport
        )

        // JSON null fields must NOT coerce to literal string "null"
        val err = assertThrows(OgsException::class.java) {
            sdk.http.requestJson("GET", "/v1/error-nulls")
        }
        assertEquals("HTTP_400", err.code)
        assertEquals("HTTP 400", err.message)
        assertEquals("req_fallback_1", err.requestId)
        assertNull(err.type)
        assertNull(err.title)
        assertNull(err.detail)

        // Passkey login + register + list + delete
        val loginBegin = sdk.auth.passkeyLoginBegin("player1")
        assertEquals("chg_log_1", loginBegin.challengeId)
        val pkSession = sdk.auth.passkeyLoginFinish(
            OgsPasskeyFinishRequest(challengeId = "chg_log_1", credentialJson = """{"id":"cred_abc_12345"}""")
        )
        assertEquals("ogs_pk_001", pkSession.openid)
        assertNull(pkSession.legacyUid)

        val regBegin = sdk.auth.passkeyRegisterBegin("Pixel 9")
        assertEquals("chg_reg_1", regBegin.challengeId)
        val summary = sdk.auth.passkeyRegisterFinish(
            OgsPasskeyFinishRequest(challengeId = "chg_reg_1", credentialJson = """{"id":"cred_abc_12345"}""", label = "Pixel 9")
        )
        assertEquals("cred_abc_12345", summary.credentialId)
        assertNull(summary.lastUsedAt)
        assertEquals(1, sdk.auth.listPasskeys().size)
        assertTrue(sdk.auth.deletePasskey("cred_abc_12345"))

        // Async executor executes off caller thread
        val callerThread = Thread.currentThread().id
        val asyncRes = sdk.executeAsync {
            assertFalse(Thread.currentThread().id == callerThread)
            sdk.auth.listPasskeys().size
        }.get(2, TimeUnit.SECONDS)
        assertTrue(asyncRes.isSuccess)
        assertEquals(1, asyncRes.getOrNull())

        // OgsUrlConnectionTransport wraps connection/POST write failures in OgsNetworkException
        val realTransport = OgsUrlConnectionTransport(timeoutMs = 200)
        assertThrows(OgsNetworkException::class.java) {
            realTransport.send(OgsHttpRequest("POST", "http://127.0.0.1:1/unreachable", emptyMap(), """{"a":1}"""))
        }
    }
}
