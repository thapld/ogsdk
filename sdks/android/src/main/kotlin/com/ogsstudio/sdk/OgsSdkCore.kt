package com.ogsstudio.sdk

import org.json.JSONObject
import java.io.File
import java.net.URI
import java.net.URISyntaxException
import java.util.Locale
import java.util.concurrent.atomic.AtomicReference

/**
 * Core non-invasive OGSDK v1 contract shared across all Android flavors.
 * Java-compatible via @JvmStatic and @JvmOverloads (Android API 24+ compatible).
 */
data class OgsInitConfig @JvmOverloads constructor(
    val appId: String,
    val tenantHint: String = "",
    val locale: String = "en",
    val version: String,
    val baseUrl: String = "https://api.ogs.example.com",
    val appKey: String = "",
    val tenantId: String = "",
    val timeoutMs: Int = 10_000,
    val otaPublicKeys: Map<String, String> = emptyMap(),
    val otaDefaultPublicKeyB64: String? = null,
    val otaWatchdogTimeoutMs: Long = OgsOtaWatchdog.DEFAULT_TIMEOUT_MS,
    val allowInsecureLocalhost: Boolean = false,
    val initialBundleVersion: String = version,
    val otaStateStore: OgsOtaStateStore? = null,
    val otaCacheDir: File? = null,
    val otaMaxZipInflatedBytes: Long = OgsAssetPackValidator.DEFAULT_MAX_INFLATED_BYTES,
    val deviceId: String? = null,
    val proactiveRefreshThresholdSec: Long = 60L,
    val maxSafeRetries: Int = 2,
    val configCacheStore: OgsConfigCacheStore? = null,
    val monotonicNowMs: (() -> Long)? = null,
    val gameSlug: String = "",
    val lobbyCacheStore: OgsLobbyCacheStore? = null
)

typealias OgsConfig = OgsInitConfig

data class OgsPurchaseRequest @JvmOverloads constructor(
    val skuId: String,
    val serverId: String = "default",
    val roleId: String = "",
    val contentRef: String = "",
    val outOrderNo: String = ""
)

interface OgsBillingBridge {
    fun allowedStoreProviders(): List<String>
    fun buildProfile(): String
    fun allowedOtaBundleTypes(): List<String> = OgsOtaCanonical.STORE_SAFE_BUNDLE_TYPES

    fun invokeProfileMethod(
        sdk: OgsSdk,
        methodName: String,
        payloadJson: String,
        idempotencyKey: String? = null
    ): JSONObject {
        throw OgsPolicyException(
            "Profile method '$methodName' is not permitted under build profile '${buildProfile()}'."
        )
    }
}

/**
 * Strict java.net.URI URL & store redirect allowlist validator.
 * Rejects prefix-spoofed hosts (e.g. http://localhost.evil.com), control chars, userinfo,
 * cleartext HTTP (unless allowInsecureLocalhost=true on exact localhost/127.0.0.1), and
 * non-official store hosts under STORE_SAFE.
 */
object OgsUrlValidator {
    private val STORE_SAFE_ALLOWED_HOSTS = setOf(
        "apps.apple.com",
        "itunes.apple.com",
        "play.google.com"
    )
    private val LOCALHOST_HOSTS = setOf(
        "localhost",
        "127.0.0.1",
        "::1",
        "[::1]"
    )

    @JvmStatic
    @JvmOverloads
    fun validateApiOrBundleUrl(rawUrl: String, allowInsecureLocalhost: Boolean = false): URI {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            throw OgsValidationException("URL must not be empty.")
        }
        for (i in trimmed.indices) {
            val c = trimmed[i].code
            if (c < 0x20 || c == 0x7F) {
                throw OgsValidationException("URL contains forbidden control characters.")
            }
        }
        val uri = try {
            URI(trimmed)
        } catch (e: URISyntaxException) {
            throw OgsValidationException("Malformed URL '$rawUrl': ${e.message}")
        }
        if (uri.rawUserInfo != null) {
            throw OgsValidationException("URL userinfo is forbidden.")
        }
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
            ?: throw OgsValidationException("URL missing scheme: '$rawUrl'.")
        val rawHost = uri.host
        if (rawHost.isNullOrEmpty()) {
            throw OgsValidationException("URL missing valid host: '$rawUrl'.")
        }
        val host = rawHost.lowercase(Locale.ROOT).trimEnd('.')
        if (host.isEmpty()) {
            throw OgsValidationException("URL host is empty: '$rawUrl'.")
        }
        when (scheme) {
            "https" -> return uri
            "http" -> {
                if (allowInsecureLocalhost && host in LOCALHOST_HOSTS) {
                    return uri
                }
                throw OgsValidationException(
                    "URL must use https:// (cleartext http:// is forbidden for host '$host'): '$rawUrl'."
                )
            }
            else -> throw OgsValidationException("Unsupported URL scheme '$scheme': '$rawUrl'.")
        }
    }

    @JvmStatic
    fun validateStoreUrl(rawUrl: String, buildProfile: String): URI {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.length > 512) {
            throw OgsValidationException("store_url must be between 1 and 512 characters.")
        }
        for (i in trimmed.indices) {
            val c = trimmed[i].code
            if (c < 0x20 || c == 0x7F) {
                throw OgsValidationException("store_url contains forbidden control characters.")
            }
        }
        val uri = try {
            URI(trimmed)
        } catch (e: URISyntaxException) {
            throw OgsValidationException("Malformed store_url '$rawUrl': ${e.message}")
        }
        if (uri.rawUserInfo != null) {
            throw OgsValidationException("store_url userinfo is forbidden.")
        }
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
            ?: throw OgsValidationException("store_url missing scheme: '$rawUrl'.")
        val host = uri.host?.lowercase(Locale.ROOT)?.trimEnd('.') ?: ""

        if (scheme == "market") {
            if (host != "details" || uri.rawQuery.isNullOrBlank()) {
                throw OgsValidationException("market:// store_url must target market://details?...")
            }
            return uri
        }
        if (scheme != "https") {
            throw OgsValidationException("store_url must use https:// or market:// scheme, got '$scheme'.")
        }
        if (host.isEmpty() ||
            host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.endsWith(".internal") ||
            host.endsWith(".localdomain") ||
            !host.contains('.')
        ) {
            throw OgsValidationException("store_url host '$host' is not a valid public host.")
        }
        if (buildProfile == "STORE_SAFE" && host !in STORE_SAFE_ALLOWED_HOSTS) {
            throw OgsPolicyException(
                "STORE_SAFE store_url host '$host' is forbidden; only official app store hosts are allowed."
            )
        }
        return uri
    }
}

/**
 * Null-safe JSONObject string accessors avoiding org.json's "null" coercion bug
 * when a field is explicitly present with JSON null value.
 */
internal fun JSONObject.optNullableString(key: String): String? {
    if (!has(key) || isNull(key)) return null
    val raw = opt(key) ?: return null
    if (raw === JSONObject.NULL) return null
    val str = raw.toString()
    return str.ifEmpty { null }
}

internal fun JSONObject.optSafeString(key: String, default: String = ""): String {
    if (!has(key) || isNull(key)) return default
    val raw = opt(key) ?: return default
    if (raw === JSONObject.NULL) return default
    return raw.toString()
}

/**
 * Canonical money decimal string matching contracts/openapi/ogsdk-v1.yaml DecimalAmount.
 * Floating-point types are strictly forbidden for currency values.
 */
class OgsDecimalAmount private constructor(val rawValue: String) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is OgsDecimalAmount && rawValue == other.rawValue)

    override fun hashCode(): Int = rawValue.hashCode()
    override fun toString(): String = rawValue

    companion object {
        @JvmField
        val CANONICAL_REGEX = Regex("^(0|[1-9][0-9]*)(\\.[0-9]{1,8})?$")

        @JvmStatic
        fun isValid(value: String?): Boolean =
            value != null && value.isNotEmpty() && CANONICAL_REGEX.matches(value)

        @JvmStatic
        fun parse(value: String): OgsDecimalAmount {
            if (!isValid(value)) {
                throw OgsValidationException(
                    "Invalid decimal string '$value': expected non-negative decimal with scale <= 8."
                )
            }
            return OgsDecimalAmount(value)
        }
    }
}

sealed class OgsResult<out T> {
    data class Success<T>(val value: T) : OgsResult<T>()
    data class Failure(val error: OgsException) : OgsResult<Nothing>()

    val isSuccess: Boolean get() = this is Success
    val isFailure: Boolean get() = this is Failure

    fun getOrNull(): T? = (this as? Success)?.value
    fun errorOrNull(): OgsException? = (this as? Failure)?.error

    companion object {
        @JvmStatic
        fun <T> runCatchingOgs(block: () -> T): OgsResult<T> = try {
            Success(block())
        } catch (e: OgsException) {
            Failure(e)
        } catch (e: Exception) {
            Failure(OgsNetworkException(e.message ?: "Unexpected error", e))
        }
    }
}

open class OgsException @JvmOverloads constructor(
    val code: String,
    override val message: String,
    val httpStatus: Int = 0,
    val requestId: String? = null,
    val type: String? = null,
    val title: String? = null,
    val detail: String? = null,
    val instance: String? = null,
    cause: Throwable? = null
) : RuntimeException(message, cause) {
    val isRetryable: Boolean
        get() = httpStatus == 429 || httpStatus in 500..599
}

class OgsValidationException(message: String) : OgsException("OGS_VALIDATION_ERROR", message, 0)

class OgsPolicyException(message: String) : OgsException("OGS_PROFILE_POLICY_DENIED", message, 403)

class OgsNetworkException @JvmOverloads constructor(
    message: String,
    cause: Throwable? = null
) : OgsException("OGS_NETWORK_ERROR", message, 0, cause = cause)

class OgsSaveConflictException @JvmOverloads constructor(
    val current: OgsCloudSaveSlot? = null,
    message: String = "Cloud save expected_revision does not match current server revision.",
    requestId: String? = null
) : OgsException("SAVE_REVISION_CONFLICT", message, 409, requestId = requestId)

data class OgsSession @JvmOverloads constructor(
    val accessToken: String,
    val refreshToken: String,
    val tokenType: String = "Bearer",
    val expiresIn: Int = 900,
    val openid: String,
    val legacyUid: String? = null,
    val deviceId: String? = null
) {
    override fun toString(): String =
        "OgsSession(openid=$openid, tokenType=$tokenType, expiresIn=$expiresIn)"
}

interface OgsSessionStore {
    fun get(): OgsSession?
    fun set(session: OgsSession)
    fun clear()
}

class OgsInMemorySessionStore : OgsSessionStore {
    private val ref = AtomicReference<OgsSession?>(null)
    override fun get(): OgsSession? = ref.get()
    override fun set(session: OgsSession) {
        ref.set(session)
    }
    override fun clear() {
        ref.set(null)
    }
}
