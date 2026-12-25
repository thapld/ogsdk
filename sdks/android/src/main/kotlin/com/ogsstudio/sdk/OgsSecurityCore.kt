package com.ogsstudio.sdk

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// ----------------------------------------------------------------------------
// Wave 6B Structured Security Exceptions & Models
// ----------------------------------------------------------------------------

class OgsStepUpRequiredException(
    val challengeId: String,
    val scope: String,
    val allowedMethods: List<String>,
    val expiresIn: Int,
    message: String = "Step-up verification required for sensitive action.",
    requestId: String? = null
) : OgsException(
    code = "STEP_UP_REQUIRED",
    message = message,
    httpStatus = 428,
    requestId = requestId
)

data class OgsAltchaChallenge(
    val algorithm: String,
    val challenge: String,
    val salt: String,
    val maxnumber: Long,
    val signature: String,
    val riskTier: String? = null,
    val expiresAt: Long? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("algorithm", algorithm)
        put("challenge", challenge)
        put("salt", salt)
        put("maxnumber", maxnumber)
        put("signature", signature)
        riskTier?.let { put("risk_tier", it) }
        expiresAt?.let { put("expires_at", it) }
    }

    companion object {
        @JvmStatic
        fun fromJson(json: JSONObject): OgsAltchaChallenge = OgsAltchaChallenge(
            algorithm = json.getString("algorithm"),
            challenge = json.getString("challenge"),
            salt = json.getString("salt"),
            maxnumber = json.getLong("maxnumber"),
            signature = json.getString("signature"),
            riskTier = json.optNullableString("risk_tier"),
            expiresAt = if (json.has("expires_at") && !json.isNull("expires_at")) json.getLong("expires_at") else null
        )
    }
}

data class OgsAltchaSolution(
    val token: String,
    val number: Long
)

class OgsCaptchaRequiredException(
    val provider: String,
    val riskTier: String,
    val challenge: OgsAltchaChallenge? = null,
    message: String = "CAPTCHA verification required.",
    requestId: String? = null
) : OgsException(
    code = "CAPTCHA_REQUIRED",
    message = message,
    httpStatus = 403,
    requestId = requestId
)

data class OgsSessionSummary(
    val familyId: String,
    val deviceId: String?,
    val platform: String?,
    val createdAt: String,
    val lastUsedAt: String,
    val current: Boolean
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("family_id", familyId)
        deviceId?.let { put("device_id", it) }
        platform?.let { put("platform", it) }
        put("created_at", createdAt)
        put("last_used_at", lastUsedAt)
        put("current", current)
    }
}

data class OgsLogoutAllResult(
    val revoked: Boolean,
    val revokedSessions: Int,
    val sessionVersion: Long
) {
    fun toJson(): JSONObject = JSONObject()
        .put("revoked", revoked)
        .put("revoked_sessions", revokedSessions)
        .put("session_version", sessionVersion)
}

data class OgsAccountDeleteResult(
    val deleted: Boolean,
    val sessionVersion: Long
) {
    fun toJson(): JSONObject = JSONObject()
        .put("deleted", deleted)
        .put("session_version", sessionVersion)
}

data class OgsTotpEnrollResult(
    val otpauthUri: String,
    val secret: String,
    val issuer: String,
    val accountName: String,
    val digits: Int,
    val period: Int
) {
    fun toJson(): JSONObject = JSONObject()
        .put("otpauth_uri", otpauthUri)
        .put("secret", secret)
        .put("issuer", issuer)
        .put("account_name", accountName)
        .put("digits", digits)
        .put("period", period)
}

data class OgsTotpActivateResult(
    val activated: Boolean,
    val recoveryCodes: List<String>
) {
    fun toJson(): JSONObject = JSONObject()
        .put("activated", activated)
        .put("recovery_codes", JSONArray(recoveryCodes))
}

data class OgsStepUpVerifyRequest @JvmOverloads constructor(
    val challengeId: String,
    val method: String,
    val code: String? = null,
    val recoveryCode: String? = null,
    val passkeyChallengeId: String? = null,
    val passkeyCredentialJson: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("challenge_id", challengeId)
        put("method", method)
        code?.let { put("code", it) }
        recoveryCode?.let { put("recovery_code", it) }
        passkeyChallengeId?.let { put("passkey_challenge_id", it) }
        passkeyCredentialJson?.takeIf { it.isNotBlank() }?.let { put("passkey_credential", JSONObject(it)) }
    }
}

data class OgsStepUpVerifyResult(
    val stepUpToken: String,
    val scope: String,
    val expiresIn: Int
) {
    fun toJson(): JSONObject = JSONObject()
        .put("step_up_token", stepUpToken)
        .put("scope", scope)
        .put("expires_in", expiresIn)
}

data class OgsTrustedDeviceSummary(
    val deviceId: String,
    val deviceName: String?,
    val platform: String?,
    val trustedUntil: String,
    val lastUsedAt: String?,
    val createdAt: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("device_id", deviceId)
        deviceName?.let { put("device_name", it) }
        platform?.let { put("platform", it) }
        put("trusted_until", trustedUntil)
        lastUsedAt?.let { put("last_used_at", it) }
        put("created_at", createdAt)
    }
}

data class OgsRevokeDeviceResult(
    val revoked: Boolean,
    val revokedSessions: Int
) {
    fun toJson(): JSONObject = JSONObject()
        .put("revoked", revoked)
        .put("revoked_sessions", revokedSessions)
}

data class OgsMaintenanceInfo(
    val maintenance: Boolean,
    val configHash: String,
    val message: String? = null
)

// ----------------------------------------------------------------------------
// Monotonic Clock & X-OGS-Server-Time Skew Compensation
// ----------------------------------------------------------------------------

/**
 * Tracks access-token expiry via monotonic elapsedRealtime (never comparing wall-clock
 * System.currentTimeMillis() against JWT exp) and captures X-OGS-Server-Time headers.
 */
class OgsMonotonicSessionClock @JvmOverloads constructor(
    private val monotonicNowMs: () -> Long = { defaultMonotonicMs() }
) {
    private val lock = Any()
    private var expiresAtMonoMs: Long? = null
    private var lastServerUnixSec: Long? = null
    private var lastServerObservedMonoMs: Long? = null

    fun recordSessionIssued(expiresInSeconds: Int) {
        synchronized(lock) {
            val safeMs = maxOf(0L, expiresInSeconds.toLong()) * 1000L
            expiresAtMonoMs = monotonicNowMs() + safeMs
        }
    }

    fun clearSession() {
        synchronized(lock) {
            expiresAtMonoMs = null
        }
    }

    fun remainingSeconds(): Double? = synchronized(lock) {
        val exp = expiresAtMonoMs ?: return null
        (exp - monotonicNowMs()) / 1000.0
    }

    @JvmOverloads
    fun isExpiringSoon(thresholdSeconds: Long = 60L): Boolean {
        val rem = remainingSeconds() ?: return false
        return rem <= thresholdSeconds.toDouble()
    }

    fun observeServerTimeHeader(rawHeader: String?) {
        val parsed = rawHeader?.trim()?.toLongOrNull() ?: return
        if (parsed <= 0L) return
        synchronized(lock) {
            lastServerUnixSec = parsed
            lastServerObservedMonoMs = monotonicNowMs()
        }
    }

    fun estimatedServerUnixSec(): Long = synchronized(lock) {
        val base = lastServerUnixSec
        val obs = lastServerObservedMonoMs
        if (base != null && obs != null) {
            val elapsedSec = maxOf(0L, (monotonicNowMs() - obs) / 1000L)
            return base + elapsedSec
        }
        return System.currentTimeMillis() / 1000L
    }

    companion object {
        internal fun defaultMonotonicMs(): Long = try {
            val v = SystemClock.elapsedRealtime()
            if (v > 0L) v else System.nanoTime() / 1_000_000L
        } catch (_: Throwable) {
            System.nanoTime() / 1_000_000L
        }
    }
}

// ----------------------------------------------------------------------------
// Single-Flight Refresh Lock (Thread & Coroutine Safe, Zero External Deps)
// ----------------------------------------------------------------------------

class OgsSingleFlightRefreshLock {
    private val guard = ReentrantLock()
    private var inFlight: CompletableFuture<OgsSession>? = null

    fun runSingleFlight(refreshBlock: () -> OgsSession): OgsSession {
        val future: CompletableFuture<OgsSession>
        val isLeader: Boolean
        guard.lock()
        try {
            val current = inFlight
            if (current != null) {
                future = current
                isLeader = false
            } else {
                future = CompletableFuture()
                inFlight = future
                isLeader = true
            }
        } finally {
            guard.unlock()
        }

        if (!isLeader) {
            return try {
                future.get()
            } catch (e: Exception) {
                val cause = e.cause
                if (cause is OgsException) throw cause
                throw OgsNetworkException(cause?.message ?: e.message ?: "Refresh failed", cause ?: e)
            }
        }

        return try {
            val session = refreshBlock()
            future.complete(session)
            session
        } catch (t: Throwable) {
            future.completeExceptionally(t)
            throw t
        } finally {
            guard.lock()
            try {
                if (inFlight === future) {
                    inFlight = null
                }
            } finally {
                guard.unlock()
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Pure Android Keystore AES-256-GCM Session Store (Zero EncryptedSharedPreferences)
// ----------------------------------------------------------------------------

interface OgsEncryptedBlobStore {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)
}

/**
 * Pure Android Keystore AES/GCM/NoPadding (256-bit TEE default, NOT forcing StrongBox)
 * session store backed by private SharedPreferences (`ogs_secure_session`), using a 12-byte
 * random IV and collision-proof length-prefixed AAD with automatic corruption recovery wipe
 * on AEADBadTagException / GeneralSecurityException.
 *
 * Strictly replaces deprecated EncryptedSharedPreferences with zero third-party dependencies.
 */
class OgsKeystoreSessionStore private constructor(
    private val appId: String,
    private val keyAlias: String,
    private val blobStore: OgsEncryptedBlobStore,
    private val keyProvider: () -> SecretKey,
    private val keyResetter: () -> Unit
) : OgsSessionStore {
    private val lock = Any()
    private val random = SecureRandom()

    @JvmOverloads
    constructor(
        context: Context,
        appId: String,
        keyAlias: String = "ogs_sdk_session_aes256_gcm_$appId",
        prefsName: String = DEFAULT_PREFS_NAME
    ) : this(
        appId = appId,
        keyAlias = keyAlias,
        blobStore = SharedPrefsBlobStore(context.applicationContext ?: context, prefsName),
        keyProvider = { getOrCreateAndroidKeystoreAesKey(keyAlias) },
        keyResetter = { deleteAndroidKeystoreKey(keyAlias) }
    )

    internal constructor(
        appId: String,
        blobStore: OgsEncryptedBlobStore,
        secretKeyProvider: () -> SecretKey,
        keyResetter: () -> Unit = {}
    ) : this(
        appId = appId,
        keyAlias = "test_alias_$appId",
        blobStore = blobStore,
        keyProvider = secretKeyProvider,
        keyResetter = keyResetter
    )

    override fun get(): OgsSession? = synchronized(lock) {
        val raw = blobStore.getString(BLOB_KEY) ?: return null
        return try {
            val parts = raw.split(".")
            if (parts.size != 2) {
                recoverFromCorruption()
                return null
            }
            val iv = OgsBase64.decode(parts[0])
            val cipherBytes = OgsBase64.decode(parts[1])
            if (iv.size != GCM_IV_BYTES || cipherBytes.size < 16) {
                recoverFromCorruption()
                return null
            }
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, keyProvider(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(buildLengthPrefixedAad(appId, keyAlias))
            val plain = cipher.doFinal(cipherBytes)
            val json = JSONObject(String(plain, StandardCharsets.UTF_8))
            OgsContractValidator.parseSession(json)
        } catch (_: AEADBadTagException) {
            recoverFromCorruption()
            null
        } catch (_: GeneralSecurityException) {
            recoverFromCorruption()
            null
        } catch (_: Exception) {
            recoverFromCorruption()
            null
        }
    }

    override fun set(session: OgsSession) {
        synchronized(lock) {
            val plainBytes = OgsContractValidator.sessionToJson(session).toString().toByteArray(StandardCharsets.UTF_8)
            val iv = ByteArray(GCM_IV_BYTES)
            random.nextBytes(iv)
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, keyProvider(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(buildLengthPrefixedAad(appId, keyAlias))
            val encrypted = cipher.doFinal(plainBytes)
            val encoded = "${OgsBase64.encode(iv)}.${OgsBase64.encode(encrypted)}"
            blobStore.putString(BLOB_KEY, encoded)
        }
    }

    override fun clear() {
        synchronized(lock) {
            blobStore.remove(BLOB_KEY)
        }
    }

    private fun recoverFromCorruption() {
        blobStore.remove(BLOB_KEY)
        try {
            keyResetter()
        } catch (_: Exception) {
            // Best-effort keystore alias reset on corrupt blob recovery.
        }
    }

    private class SharedPrefsBlobStore(context: Context, prefsName: String) : OgsEncryptedBlobStore {
        private val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        override fun getString(key: String): String? = prefs.getString(key, null)
        override fun putString(key: String, value: String) {
            prefs.edit().putString(key, value).apply()
        }
        override fun remove(key: String) {
            prefs.edit().remove(key).apply()
        }
    }

    companion object {
        const val DEFAULT_PREFS_NAME = "ogs_secure_session"
        private const val BLOB_KEY = "session_gcm_v1"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        internal fun buildLengthPrefixedAad(appId: String, keyAlias: String): ByteArray {
            val out = ByteArrayOutputStream()
            fun writePart(part: String) {
                val b = part.toByteArray(StandardCharsets.UTF_8)
                out.write((b.size shr 24) and 0xFF)
                out.write((b.size shr 16) and 0xFF)
                out.write((b.size shr 8) and 0xFF)
                out.write(b.size and 0xFF)
                out.write(b)
            }
            writePart("ogs-session-gcm-v1")
            writePart(appId)
            writePart(keyAlias)
            return out.toByteArray()
        }

        private fun getOrCreateAndroidKeystoreAesKey(alias: String): SecretKey {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = ks.getKey(alias, null) as? SecretKey
            if (existing != null) return existing
            val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(false) // SDK generates fresh 12-byte SecureRandom IV per write
                .build()
            keyGen.init(spec)
            return keyGen.generateKey()
        }

        private fun deleteAndroidKeystoreKey(alias: String) {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Native ALTCHA SHA-256 PoW Solver (Zero WebView, Zero Third-Party Deps)
// ----------------------------------------------------------------------------

object OgsAltchaSolver {
    @JvmStatic
    fun solve(challenge: OgsAltchaChallenge): OgsAltchaSolution {
        if (challenge.algorithm != "SHA-256") {
            throw OgsValidationException("Unsupported ALTCHA algorithm '${challenge.algorithm}'.")
        }
        if (challenge.challenge.isBlank() || challenge.salt.isBlank() || challenge.signature.isBlank()) {
            throw OgsValidationException("ALTCHA challenge missing required fields.")
        }
        val target = challenge.challenge.lowercase()
        val maxNum = maxOf(0L, challenge.maxnumber)
        val md = MessageDigest.getInstance("SHA-256")

        for (n in 0L..maxNum) {
            md.reset()
            val digest = md.digest("${challenge.salt}$n".toByteArray(StandardCharsets.UTF_8))
            val hex = bytesToHexLower(digest)
            if (hex == target) {
                val payload = JSONObject()
                    .put("algorithm", "SHA-256")
                    .put("challenge", challenge.challenge)
                    .put("number", n)
                    .put("salt", challenge.salt)
                    .put("signature", challenge.signature)
                val token = OgsBase64.encode(payload.toString().toByteArray(StandardCharsets.UTF_8))
                return OgsAltchaSolution(token = token, number = n)
            }
        }
        throw OgsValidationException("Failed to solve ALTCHA challenge within maxnumber=$maxNum.")
    }

    private fun bytesToHexLower(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }
}

// ----------------------------------------------------------------------------
// Trusted Device ES256 P-256 (AndroidKeyStore + JCA Fallback)
// ----------------------------------------------------------------------------

class OgsTrustedDeviceCrypto @JvmOverloads constructor(
    private val useAndroidKeyStore: Boolean = isAndroidRuntime(),
    private val aliasPrefix: String = "ogs_trusted_device_p256_"
) {
    private val memoryPairs = ConcurrentHashMap<String, KeyPair>()

    fun getOrCreatePublicKeyJwk(deviceId: String): JSONObject {
        if (deviceId.length !in 8..128) {
            throw OgsValidationException("device_id must be between 8 and 128 characters.")
        }
        val ecPub = getOrCreateKeyPair(deviceId).public as? ECPublicKey
            ?: throw OgsValidationException("Trusted device key is not an EC P-256 key.")
        val xBytes = toFixedLengthUnsigned(ecPub.w.affineX, 32)
        val yBytes = toFixedLengthUnsigned(ecPub.w.affineY, 32)
        return JSONObject()
            .put("kty", "EC")
            .put("crv", "P-256")
            .put("x", base64UrlNoPad(xBytes))
            .put("y", base64UrlNoPad(yBytes))
    }

    fun signDeviceProof(
        nonce: String,
        tenantId: String,
        deviceId: String,
        timestampUnixSec: Long
    ): String {
        if (nonce.length !in 8..128) {
            throw OgsValidationException("Device proof nonce must be between 8 and 128 characters.")
        }
        if (tenantId.isBlank()) {
            throw OgsValidationException("tenantId is required for signDeviceProof.")
        }
        val privateKey = loadPrivateKey(deviceId)
            ?: throw OgsValidationException("No trusted device keypair found for '$deviceId'. Call trustDevice() first.")
        val canonical = canonicalDeviceProofMessage(nonce, timestampUnixSec, tenantId, deviceId)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(canonical.toByteArray(StandardCharsets.UTF_8))
        val derSig = sig.sign()
        return "$deviceId.$timestampUnixSec.$nonce.${base64UrlNoPad(derSig)}"
    }

    fun deleteKey(deviceId: String) {
        memoryPairs.remove(deviceId)
        if (useAndroidKeyStore) {
            try {
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                val alias = aliasPrefix + deviceId
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias)
                }
            } catch (e: Throwable) {
                throw OgsException(
                    code = "DEVICE_KEYSTORE_UNAVAILABLE",
                    message = "Android Keystore unavailable while deleting trusted device key: ${e.message ?: e::class.java.simpleName}",
                    httpStatus = 0,
                    cause = e
                )
            }
        }
    }

    private fun getOrCreateKeyPair(deviceId: String): KeyPair {
        if (useAndroidKeyStore) {
            try {
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                val alias = aliasPrefix + deviceId
                val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                if (entry != null) {
                    return KeyPair(entry.certificate.publicKey, entry.privateKey)
                }
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build()
                kpg.initialize(spec)
                return kpg.generateKeyPair()
            } catch (e: Throwable) {
                throw OgsException(
                    code = "DEVICE_KEYSTORE_UNAVAILABLE",
                    message = "Android Keystore unavailable while provisioning trusted device key: ${e.message ?: e::class.java.simpleName}",
                    httpStatus = 0,
                    cause = e
                )
            }
        }
        return memoryPairs.computeIfAbsent(deviceId) {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            kpg.generateKeyPair()
        }
    }

    private fun loadPrivateKey(deviceId: String): PrivateKey? {
        if (useAndroidKeyStore) {
            try {
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                val entry = ks.getEntry(aliasPrefix + deviceId, null) as? KeyStore.PrivateKeyEntry
                return entry?.privateKey
            } catch (e: Throwable) {
                throw OgsException(
                    code = "DEVICE_KEYSTORE_UNAVAILABLE",
                    message = "Android Keystore unavailable while loading trusted device key: ${e.message ?: e::class.java.simpleName}",
                    httpStatus = 0,
                    cause = e
                )
            }
        }
        return memoryPairs[deviceId]?.private
    }

    companion object {
        @JvmStatic
        fun canonicalDeviceProofMessage(
            nonce: String,
            timestampUnixSec: Long,
            tenantId: String,
            deviceId: String
        ): String = "$nonce|$timestampUnixSec|$tenantId|$deviceId"

        private fun isAndroidRuntime(): Boolean = try {
            Build.VERSION.SDK_INT >= 24
        } catch (_: Throwable) {
            false
        }

        private fun toFixedLengthUnsigned(v: BigInteger, len: Int): ByteArray {
            val raw = v.toByteArray()
            val out = ByteArray(len)
            if (raw.size == len) return raw
            if (raw.size > len) {
                System.arraycopy(raw, raw.size - len, out, 0, len)
            } else {
                System.arraycopy(raw, 0, out, len - raw.size, raw.size)
            }
            return out
        }

        private fun base64UrlNoPad(bytes: ByteArray): String =
            OgsBase64.encodeUrlNoPad(bytes)
    }
}

/**
 * Pure-Kotlin Base64 / Base64URL codec compatible with Android minSdk 24 (API 24+)
 * and plain JVM unit tests, avoiding API 26+ JDK encoders and Android framework stubs.
 */
internal object OgsBase64 {
    private const val STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (i in STD_ALPHABET.indices) this[STD_ALPHABET[i].code] = i
        this['-'.code] = 62
        this['_'.code] = 63
    }

    fun encode(bytes: ByteArray): String = encodeInternal(bytes, STD_ALPHABET, pad = true)

    fun encodeUrlNoPad(bytes: ByteArray): String = encodeInternal(bytes, URL_ALPHABET, pad = false)

    fun decode(input: String): ByteArray {
        val out = ByteArrayOutputStream((input.length * 3) / 4 + 3)
        var buffer = 0
        var bits = 0
        for (i in input.indices) {
            val ch = input[i]
            if (ch == '=' || ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t') continue
            val code = ch.code
            if (code >= 128) throw IllegalArgumentException("Invalid Base64 character '$ch'.")
            val v = DECODE_TABLE[code]
            if (v < 0) throw IllegalArgumentException("Invalid Base64 character '$ch'.")
            buffer = (buffer shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((buffer shr bits) and 0xFF)
            }
        }
        return out.toByteArray()
    }

    private fun encodeInternal(bytes: ByteArray, alphabet: String, pad: Boolean): String {
        if (bytes.isEmpty()) return ""
        val sb = StringBuilder(((bytes.size + 2) / 3) * 4)
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i].toInt() and 0xFF
            val hasB1 = i + 1 < bytes.size
            val hasB2 = i + 2 < bytes.size
            val b1 = if (hasB1) bytes[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) bytes[i + 2].toInt() and 0xFF else 0
            val triple = (b0 shl 16) or (b1 shl 8) or b2
            sb.append(alphabet[(triple ushr 18) and 0x3F])
            sb.append(alphabet[(triple ushr 12) and 0x3F])
            if (hasB1) {
                sb.append(alphabet[(triple ushr 6) and 0x3F])
            } else if (pad) {
                sb.append('=')
            }
            if (hasB2) {
                sb.append(alphabet[triple and 0x3F])
            } else if (pad) {
                sb.append('=')
            }
            i += 3
        }
        return sb.toString()
    }
}

// ----------------------------------------------------------------------------
// Credential-Manager-Ready Passkey Provider Hook (Zero Third-Party Deps)
// ----------------------------------------------------------------------------

interface OgsPasskeyProvider {
    fun createPasskeyCredential(requestJson: String): String
    fun getPasskeyAssertion(requestJson: String): String
}

// ----------------------------------------------------------------------------
// Non-Sensitive Runtime Config Disk Cache & Lightweight Zero-PII Telemetry
// ----------------------------------------------------------------------------

interface OgsConfigCacheStore {
    fun load(key: String): String?
    fun save(key: String, json: String)
    fun remove(key: String)
}

class SharedPreferencesConfigCacheStore(
    context: Context,
    prefsName: String = "ogs_runtime_config_cache"
) : OgsConfigCacheStore {
    private val prefs = (context.applicationContext ?: context).getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    override fun load(key: String): String? = prefs.getString(key, null)
    override fun save(key: String, json: String) {
        prefs.edit().putString(key, json).apply()
    }
    override fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }
}

data class OgsTelemetryEvent(
    val event: String,
    val timestampMs: Long,
    val appId: String,
    val buildProfile: String,
    val props: Map<String, Any?>
)

data class OgsErrorReport(
    val code: String,
    val message: String,
    val httpStatus: Int,
    val context: Map<String, Any?>,
    val timestampMs: Long
)

class OgsTelemetryClient @JvmOverloads constructor(
    private val appId: String,
    private val buildProfile: String,
    private val maxQueueSize: Int = 200,
    private val batchSize: Int = 20,
    private val onFlush: ((List<OgsTelemetryEvent>) -> Unit)? = null
) {
    private val lock = Any()
    private val queue = ArrayDeque<OgsTelemetryEvent>()
    private val errorListeners = mutableListOf<(OgsErrorReport) -> Unit>()

    @JvmOverloads
    fun track(event: String, props: Map<String, Any?> = emptyMap()): OgsTelemetryEvent? {
        if (event.indexOf('\u0000') >= 0) return null
        val clean = event.trim()
        if (!EVENT_NAME_RE.matches(clean)) return null
        if (containsNulByte(props)) return null
        val redacted = redactMap(props)
        if (containsNulByte(redacted)) return null
        val entry = OgsTelemetryEvent(
            event = clean,
            timestampMs = System.currentTimeMillis(),
            appId = appId,
            buildProfile = buildProfile,
            props = redacted
        )
        synchronized(lock) {
            if (queue.size >= maxQueueSize) {
                queue.removeFirst()
            }
            queue.addLast(entry)
        }
        return entry
    }

    private fun containsNulByte(value: Any?, depth: Int = 0): Boolean {
        if (value == null || depth > 8) return false
        return when (value) {
            is CharSequence -> value.indexOf('\u0000') >= 0
            is Map<*, *> -> value.entries.any { (k, v) ->
                (k is CharSequence && k.indexOf('\u0000') >= 0) ||
                    (k?.toString()?.indexOf('\u0000') ?: -1) >= 0 ||
                    containsNulByte(v, depth + 1)
            }
            is Iterable<*> -> value.any { containsNulByte(it, depth + 1) }
            is Array<*> -> value.any { containsNulByte(it, depth + 1) }
            is JSONObject -> value.toString().let { it.indexOf('\u0000') >= 0 || it.contains("\\u0000") }
            is JSONArray -> value.toString().let { it.indexOf('\u0000') >= 0 || it.contains("\\u0000") }
            else -> value.toString().indexOf('\u0000') >= 0
        }
    }

    fun pendingCount(): Int = synchronized(lock) { queue.size }

    fun takeBatch(maxCount: Int = 50): List<OgsTelemetryEvent> = synchronized(lock) {
        val cap = maxCount.coerceIn(1, 50)
        val out = ArrayList<OgsTelemetryEvent>(minOf(cap, queue.size))
        while (out.size < cap && queue.isNotEmpty()) {
            out.add(queue.removeFirst())
        }
        out
    }

    fun requeueFront(events: List<OgsTelemetryEvent>) {
        synchronized(lock) {
            for (i in events.size - 1 downTo 0) {
                if (queue.size < maxQueueSize) {
                    queue.addFirst(events[i])
                }
            }
        }
    }

    fun flush(): List<OgsTelemetryEvent> {
        val batch = synchronized(lock) {
            val out = ArrayList<OgsTelemetryEvent>(minOf(batchSize, queue.size))
            while (out.size < batchSize && queue.isNotEmpty()) {
                out.add(queue.removeFirst())
            }
            out
        }
        if (batch.isEmpty()) return emptyList()
        if (onFlush != null) {
            try {
                onFlush.invoke(batch)
            } catch (_: Exception) {
                synchronized(lock) {
                    for (i in batch.size - 1 downTo 0) {
                        if (queue.size < maxQueueSize) {
                            queue.addFirst(batch[i])
                        }
                    }
                }
                return emptyList()
            }
        }
        return batch
    }

    fun onError(listener: (OgsErrorReport) -> Unit) {
        synchronized(lock) { errorListeners.add(listener) }
    }

    @JvmOverloads
    fun reportError(error: Throwable, context: Map<String, Any?> = emptyMap()): OgsErrorReport {
        val ogsErr = error as? OgsException
        val code = ogsErr?.code ?: "OGS_UNEXPECTED_ERROR"
        val status = ogsErr?.httpStatus ?: 0
        val safeCtx = redactMap(context)
        val report = OgsErrorReport(
            code = code,
            message = redactString(error.message ?: code),
            httpStatus = status,
            context = safeCtx,
            timestampMs = System.currentTimeMillis()
        )
        val eventProps = LinkedHashMap<String, Any?>(safeCtx)
        eventProps["code"] = code
        eventProps["http_status"] = status
        track("sdk_error", eventProps)
        val listeners = synchronized(lock) { errorListeners.toList() }
        for (l in listeners) {
            try {
                l(report)
            } catch (_: Throwable) {
                // Never let user error hook break SDK execution.
            }
        }
        return report
    }

    companion object {
        private val EVENT_NAME_RE = Regex("^[a-zA-Z0-9._:-]{1,64}$")
        private val SENSITIVE_KEY_RE = Regex(
            "(?i)(token|secret|password|passwd|otp|phone|email|authorization|cookie|credential|private_key|init_data|recovery_code|step_up|api_key|app_key|jwt|session|(?:^|[._-])ip(?:$|[._-])|(?:client|remote|user|source|src|peer)_?ip|ip_?addr(?:ess)?)"
        )
        private val PHONE_E164_RE = Regex("^\\+[1-9][0-9]{6,14}$")

        @JvmStatic
        fun redactMap(input: Map<String, Any?>): Map<String, Any?> {
            val out = LinkedHashMap<String, Any?>(input.size)
            for ((k, v) in input) {
                if (SENSITIVE_KEY_RE.containsMatchIn(k)) {
                    out[k] = "[REDACTED]"
                } else {
                    out[k] = redactValue(v)
                }
            }
            return out
        }

        private fun redactValue(v: Any?): Any? = when (v) {
            null, is Boolean -> v
            is Double -> if (v.isFinite()) v else null
            is Float -> if (v.isFinite()) v else null
            is Number -> v
            is String -> redactString(v)
            is Map<*, *> -> {
                val m = LinkedHashMap<String, Any?>()
                for ((k, mv) in v) {
                    if (k != null) {
                        val ks = k.toString()
                        m[ks] = if (SENSITIVE_KEY_RE.containsMatchIn(ks)) "[REDACTED]" else redactValue(mv)
                    }
                }
                m
            }
            is List<*> -> v.take(32).map { redactValue(it) }
            else -> redactString(v.toString())
        }

        private fun redactString(s: String): String {
            val t = s.trim()
            if (t.startsWith("Bearer ") || PHONE_E164_RE.matches(t) || (t.startsWith("eyJ") && t.count { it == '.' } == 2)) {
                return "[REDACTED]"
            }
            return s.take(256)
        }
    }
}
