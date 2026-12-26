package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale
import java.util.Random
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class OgsOtaVerificationException(
    code: String,
    message: String
) : OgsException(code = code, message = message, httpStatus = 0)

data class OgsOtaDeltaFile @JvmOverloads constructor(
    val path: String,
    val sha256: String,
    val sizeBytes: Long,
    val url: String? = null
)

data class OgsOtaManifest @JvmOverloads constructor(
    val releaseId: String,
    val tenantId: String,
    val appId: String,
    val platform: String,
    val channel: String,
    val bundleType: String,
    val buildProfile: String,
    val version: String,
    val minNativeVersion: String,
    val url: String? = null,
    val sha256: String? = null,
    val sizeBytes: Long? = null,
    val rolloutPercent: Int,
    val mandatory: Boolean,
    val forceStoreUpdate: Boolean,
    val storeUrl: String,
    val releaseNotes: String? = null,
    val ed25519SigB64: String? = null,
    val ed25519KeyId: String? = null,
    val files: List<OgsOtaDeltaFile> = emptyList(),
    val publishedAt: String,
    val signatureVersion: Int = 1,
    val pointerVersion: Long = 0L,
    val ed25519SigV2B64: String? = null,
    val signedPlatform: String? = null,
    val gameSlug: String? = null
) {
    fun effectiveSignedPlatform(): String = signedPlatform?.ifEmpty { null } ?: platform

    fun canonicalSigningString(): String {
        val digest = sha256 ?: throw OgsValidationException("OTA manifest missing sha256 for signing.")
        val size = sizeBytes ?: throw OgsValidationException("OTA manifest missing size_bytes for signing.")
        return OgsOtaCanonical.buildCanonicalString(
            tenantId = tenantId,
            appId = appId,
            platform = effectiveSignedPlatform(),
            channel = channel,
            bundleType = bundleType,
            version = version,
            minNativeVersion = minNativeVersion,
            sha256 = digest,
            sizeBytes = size,
            gameSlug = gameSlug
        )
    }

    fun canonicalSigningStringV2(): String {
        return OgsOtaCanonical.buildCanonicalStringV2(
            tenantId = tenantId,
            appId = appId,
            platform = effectiveSignedPlatform(),
            channel = channel,
            bundleType = bundleType,
            version = version,
            minNativeVersion = minNativeVersion,
            sha256 = if (forceStoreUpdate) "" else (sha256 ?: ""),
            sizeBytes = if (forceStoreUpdate) 0L else (sizeBytes ?: 0L),
            forceStoreUpdate = forceStoreUpdate,
            storeUrl = storeUrl,
            files = if (forceStoreUpdate) emptyList() else files,
            pointerVersion = pointerVersion,
            gameSlug = gameSlug
        )
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("release_id", releaseId)
        put("tenant_id", tenantId)
        put("app_id", appId)
        gameSlug?.takeIf { it.isNotEmpty() }?.let { put("game_slug", it) }
        put("platform", platform)
        put("channel", channel)
        put("bundle_type", bundleType)
        put("build_profile", buildProfile)
        put("version", version)
        put("min_native_version", minNativeVersion)
        url?.let { put("url", it) }
        sha256?.let { put("sha256", it) }
        sizeBytes?.let { put("size_bytes", it) }
        put("rollout_percent", rolloutPercent)
        put("mandatory", mandatory)
        put("force_store_update", forceStoreUpdate)
        put("store_url", storeUrl)
        releaseNotes?.let { put("release_notes", it) }
        put("signature_version", signatureVersion)
        put("pointer_version", pointerVersion)
        ed25519SigB64?.let { put("ed25519_sig_b64", it) }
        ed25519SigV2B64?.let { put("ed25519_sig_v2_b64", it) }
        ed25519KeyId?.let { put("ed25519_key_id", it) }
        signedPlatform?.let { put("signed_platform", it) }
        if (files.isNotEmpty()) {
            val arr = JSONArray()
            for (f in files) {
                arr.put(JSONObject().apply {
                    put("path", f.path)
                    put("sha256", f.sha256)
                    put("size_bytes", f.sizeBytes)
                    f.url?.let { put("url", it) }
                })
            }
            put("files", arr)
        }
        put("published_at", publishedAt)
    }
}

data class OgsOtaCheckRequest @JvmOverloads constructor(
    val platform: String = "android",
    val channel: String = "prod",
    val bundleType: String = "WEB_BUNDLE_ZIP",
    val nativeVersion: String,
    val bundleVersion: String,
    val deviceId: String? = null,
    val openid: String? = null,
    val deviceIdHash: String? = null,
    val compatLegacyMobile: Boolean = false,
    val requireSignature: Boolean = false,
    val keyIdFallback: String? = null,
    val gameSlug: String? = null
)

sealed class OgsOtaCheckResult {
    object UpToDate : OgsOtaCheckResult()
    data class ForceStoreUpdate(
        val manifest: OgsOtaManifest,
        val storeUrl: String,
        val signatureVerified: Boolean = false
    ) : OgsOtaCheckResult()
    data class UpdateAvailable(val manifest: OgsOtaManifest, val signatureVerified: Boolean) : OgsOtaCheckResult()
}

data class OgsOtaDownloadResult(
    val manifest: OgsOtaManifest,
    val data: ByteArray,
    val sha256: String,
    val resumedFromBytes: Long
)

data class OgsOtaFileDownloadResult(
    val manifest: OgsOtaManifest,
    val file: File,
    val sha256: String,
    val resumedFromBytes: Long
)

sealed class OgsOtaApplyResult {
    data class Applied(val version: String) : OgsOtaApplyResult()
    data class Deferred(val version: String, val reason: String) : OgsOtaApplyResult()
}

data class OgsOtaTelemetryEvent @JvmOverloads constructor(
    val tenantId: String,
    val appId: String,
    val platform: String,
    val channel: String,
    val bundleType: String,
    val buildProfile: String,
    val currentVersion: String,
    val nativeVersion: String,
    val event: String,
    val releaseId: String? = null,
    val targetVersion: String? = null,
    val errorCode: String? = null,
    val rollbackReason: String? = null,
    val watchdogElapsedMs: Long? = null,
    val deviceIdHash: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("tenant_id", tenantId)
        put("app_id", appId)
        put("platform", platform)
        put("channel", channel)
        put("bundle_type", bundleType)
        put("build_profile", buildProfile)
        put("current_version", currentVersion)
        put("native_version", nativeVersion)
        put("event", event)
        releaseId?.let { put("release_id", it) }
        targetVersion?.let { put("target_version", it) }
        errorCode?.let { put("error_code", it) }
        rollbackReason?.let { put("rollback_reason", it) }
        watchdogElapsedMs?.let { put("watchdog_elapsed_ms", it) }
        deviceIdHash?.let { put("device_id_hash", it) }
    }
}

data class OgsBinaryHttpResponse(
    val statusCode: Int,
    val headers: Map<String, String>,
    val bytes: ByteArray
) {
    fun header(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
}

class OgsStreamingHttpResponse(
    val statusCode: Int,
    val headers: Map<String, String>,
    val stream: InputStream,
    private val onClose: () -> Unit = {}
) : Closeable {
    fun header(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value

    override fun close() {
        try {
            stream.close()
        } finally {
            onClose()
        }
    }
}

interface OgsBinaryHttpTransport {
    fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse

    fun openStream(url: String, headers: Map<String, String>): OgsStreamingHttpResponse {
        val resp = getBytes(url, headers)
        return OgsStreamingHttpResponse(
            statusCode = resp.statusCode,
            headers = resp.headers,
            stream = ByteArrayInputStream(resp.bytes)
        )
    }
}

/**
 * Streaming HttpURLConnection binary transport with enforced connect & read timeouts.
 * Never buffers entire bundles or packages into heap ByteArrays when openStream() is used.
 */
class OgsUrlConnectionBinaryTransport @JvmOverloads constructor(
    private val timeoutMs: Int = 30_000,
    private val readTimeoutMs: Int = timeoutMs
) : OgsBinaryHttpTransport {
    override fun openStream(url: String, headers: Map<String, String>): OgsStreamingHttpResponse {
        var conn: HttpURLConnection? = null
        try {
            val connection = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = readTimeoutMs
                useCaches = false
                for ((k, v) in headers) {
                    setRequestProperty(k, v)
                }
            }
            conn = connection
            val status = connection.responseCode
            val rawStream: InputStream = (if (status in 200..299) connection.inputStream else connection.errorStream)
                ?: ByteArrayInputStream(ByteArray(0))
            val responseHeaders = LinkedHashMap<String, String>()
            for ((k, v) in connection.headerFields) {
                if (k != null && !v.isNullOrEmpty()) {
                    responseHeaders[k] = v.first()
                }
            }
            return OgsStreamingHttpResponse(
                statusCode = status,
                headers = responseHeaders,
                stream = rawStream,
                onClose = { connection.disconnect() }
            )
        } catch (e: OgsException) {
            conn?.disconnect()
            throw e
        } catch (e: Exception) {
            conn?.disconnect()
            throw OgsNetworkException(e.message ?: "Binary download failed", e)
        }
    }

    override fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse {
        openStream(url, headers).use { resp ->
            return OgsBinaryHttpResponse(
                statusCode = resp.statusCode,
                headers = resp.headers,
                bytes = resp.stream.readBytes()
            )
        }
    }
}

private data class DeferredBytesHolder(
    val manifest: OgsOtaManifest,
    val bundleBytes: ByteArray,
    val applyFn: (OgsOtaManifest, ByteArray) -> Unit,
    val onRollback: ((OgsOtaRollbackEvent) -> Unit)?
)

private data class DeferredFileHolder(
    val manifest: OgsOtaManifest,
    val bundleFile: File,
    val applyFn: (OgsOtaManifest, File) -> Unit,
    val onRollback: ((OgsOtaRollbackEvent) -> Unit)?
)

private data class ParsedContentRange(
    val start: Long,
    val end: Long,
    val total: Long?
)

/**
 * Core Android OGSDK.ota client supporting:
 * - Canonical OTA v1 & v2 Ed25519 verification + legacy mobile compat signedPlatform & pointer_version anti-replay
 * - Mandatory X-OGS-App-Key on canonical GET /v1/ota/manifest
 * - File-streaming resumable downloads (.part, Range, If-Range, Content-Range, hard size cap, jittered backoff)
 * - Real ZIP Central Directory + streaming zip-bomb/symlink/duplicate/undeclared entry validation in applyUpdate
 * - Crash-surviving 10s watchdog with automatic boot crash recovery in init
 * - Non-blocking background telemetry executor (never blocks applyUpdate or main thread)
 */
class OgsOtaClient @JvmOverloads constructor(
    private val config: OgsConfig,
    private val billingBridge: OgsBillingBridge,
    private val http: OgsHttpClient,
    private val binaryTransport: OgsBinaryHttpTransport = OgsUrlConnectionBinaryTransport(config.timeoutMs),
    val watchdog: OgsOtaWatchdog = OgsOtaWatchdog(
        timeoutMs = config.otaWatchdogTimeoutMs,
        initialVersion = config.initialBundleVersion,
        stateStore = config.otaStateStore ?: OgsInMemoryOtaStateStore()
    ),
    private val telemetryExecutor: Executor = createDefaultTelemetryExecutor(),
    private val retrySleepFn: (Long) -> Unit = { Thread.sleep(it) },
    private val onBootRollback: ((OgsOtaRollbackEvent) -> Unit)? = null
) {
    private val applyBlockedFlag = AtomicBoolean(false)
    private val jitterRng = Random()

    @Volatile
    private var deferredBytesUpdate: DeferredBytesHolder? = null

    @Volatile
    private var deferredFileUpdate: DeferredFileHolder? = null

    @Volatile
    private var lastAppliedManifest: OgsOtaManifest? = null

    @Volatile
    private var lastDeviceIdHash: String? = null

    @Volatile
    var lastBootRecoveryEvent: OgsOtaRollbackEvent? = null
        private set

    init {
        lastBootRecoveryEvent = watchdog.checkBootCrashRecovery { rollbackEvent ->
            onBootRollback?.invoke(rollbackEvent)
            val marker = rollbackEvent.marker
            emitTelemetryBestEffort(
                OgsOtaTelemetryEvent(
                    tenantId = marker?.tenantId ?: config.tenantId.ifEmpty { "unknown" },
                    appId = marker?.appId ?: config.appId,
                    platform = marker?.platform ?: "android",
                    channel = marker?.channel ?: "prod",
                    bundleType = marker?.bundleType ?: "WEB_BUNDLE_ZIP",
                    buildProfile = billingBridge.buildProfile(),
                    releaseId = rollbackEvent.fromReleaseId,
                    currentVersion = rollbackEvent.toVersion,
                    targetVersion = rollbackEvent.fromVersion,
                    nativeVersion = config.version,
                    event = "ROLLBACK_TRIGGERED",
                    rollbackReason = rollbackEvent.reason,
                    watchdogElapsedMs = rollbackEvent.elapsedMs,
                    deviceIdHash = lastDeviceIdHash
                )
            )
        }
    }

    fun allowedBundleTypes(): List<String> = billingBridge.allowedOtaBundleTypes()

    fun assertBundleTypeAllowed(bundleType: String) {
        if (bundleType !in allowedBundleTypes()) {
            throw OgsPolicyException(
                "OTA bundle_type '$bundleType' is forbidden under build profile '${billingBridge.buildProfile()}'."
            )
        }
    }

    fun setApplyBlocked(blocked: Boolean) {
        applyBlockedFlag.set(blocked)
    }

    fun isApplyBlocked(): Boolean = applyBlockedFlag.get()

    fun hasDeferredUpdate(): Boolean = deferredBytesUpdate != null || deferredFileUpdate != null

    fun checkForUpdate(request: OgsOtaCheckRequest): OgsOtaCheckResult {
        if (config.tenantId.isEmpty()) {
            throw OgsValidationException("tenantId is required for OTA manifest check.")
        }
        assertBundleTypeAllowed(request.bundleType)
        OgsOtaCanonical.parseSemver(request.nativeVersion)
        OgsOtaCanonical.parseSemver(request.bundleVersion)
        lastDeviceIdHash = request.deviceIdHash

        val path = if (request.compatLegacyMobile) "/api/v1/mobile/ota/manifest" else "/v1/ota/manifest"
        val query = if (request.compatLegacyMobile) {
            mapOf(
                "platform" to request.platform,
                "nativeVersion" to request.nativeVersion,
                "bundleVersion" to request.bundleVersion,
                "channel" to request.channel,
                "appId" to config.appId,
                "deviceId" to request.deviceId
            )
        } else {
            mapOf(
                "tenant_id" to config.tenantId,
                "app_id" to config.appId,
                "game_slug" to request.gameSlug?.takeIf { it.isNotEmpty() },
                "platform" to request.platform,
                "channel" to request.channel,
                "bundle_type" to request.bundleType,
                "build_profile" to billingBridge.buildProfile(),
                "native_version" to request.nativeVersion,
                "bundle_version" to request.bundleVersion,
                "device_id" to request.deviceId,
                "openid" to request.openid
            )
        }

        // Canonical GET /v1/ota/manifest ALWAYS requires X-OGS-App-Key (Sev-1 #1).
        val includeAppKey = !request.compatLegacyMobile || config.appKey.length >= 8

        val response = http.requestRaw(
            method = "GET",
            path = path,
            query = query,
            includeAppKey = includeAppKey,
            extraHeaders = mapOf(
                "Cache-Control" to "no-store",
                "Pragma" to "no-cache"
            )
        )

        if (response.statusCode == 204) {
            emitTelemetryBestEffort(
                OgsOtaTelemetryEvent(
                    tenantId = config.tenantId,
                    appId = config.appId,
                    platform = request.platform,
                    channel = request.channel,
                    bundleType = request.bundleType,
                    buildProfile = billingBridge.buildProfile(),
                    currentVersion = request.bundleVersion,
                    nativeVersion = request.nativeVersion,
                    event = "CHECKED",
                    deviceIdHash = request.deviceIdHash
                )
            )
            return OgsOtaCheckResult.UpToDate
        }

        val json = JSONObject(response.body)
        val manifest = if (request.compatLegacyMobile) {
            parseLegacyMobileManifest(
                json = json,
                tenantId = config.tenantId,
                appId = config.appId,
                platform = request.platform,
                buildProfile = billingBridge.buildProfile(),
                bundleType = request.bundleType,
                keyIdFallback = request.keyIdFallback
            )
        } else {
            parseCanonicalManifest(json)
        }

        assertBundleTypeAllowed(manifest.bundleType)
        if (manifest.buildProfile != billingBridge.buildProfile()) {
            throw OgsPolicyException(
                "Manifest build_profile '${manifest.buildProfile}' does not match '${billingBridge.buildProfile()}'."
            )
        }
        validateScopeBinding(manifest, request)
        enforcePointerVersionNotReplayed(manifest)

        if (manifest.forceStoreUpdate || OgsOtaCanonical.compareSemver(request.nativeVersion, manifest.minNativeVersion) < 0) {
            OgsUrlValidator.validateStoreUrl(manifest.storeUrl, billingBridge.buildProfile())

            val isProdForceStore = request.channel == "prod" || manifest.channel == "prod"
            val mustVerifyForceStore = isProdForceStore || isV2Manifest(manifest) || request.requireSignature
            var forceSigVerified = false
            var forceSigVersion = if (isV2Manifest(manifest)) 2 else 1

            if (mustVerifyForceStore) {
                if (!hasConfiguredPublicKeys()) {
                    emitVerifyFailed(manifest, "OTA_PUBLIC_KEY_MISSING")
                    throw OgsOtaVerificationException(
                        "OTA_PUBLIC_KEY_MISSING",
                        "Ed25519 public key is required for force_store_update release '${manifest.releaseId}'."
                    )
                }
                if (isProdForceStore && manifest.ed25519SigV2B64.isNullOrEmpty()) {
                    emitVerifyFailed(manifest, "OTA_ED25519_INVALID")
                    throw OgsOtaVerificationException(
                        "OTA_ED25519_INVALID",
                        "Ed25519 v2 signature is mandatory for prod force_store_update release '${manifest.releaseId}'."
                    )
                }
                val detail = verifyManifestSignatureDetailed(manifest)
                forceSigVerified = detail.verified
                forceSigVersion = detail.signatureVersion
                if (!forceSigVerified || forceSigVersion != 2) {
                    emitVerifyFailed(manifest, "OTA_ED25519_INVALID")
                    throw OgsOtaVerificationException(
                        "OTA_ED25519_INVALID",
                        "Ed25519 v2 signature verification failed for force_store_update release '${manifest.releaseId}'."
                    )
                }
            }

            recordAcceptedPointerVersion(manifest, forceSigVerified, forceSigVersion)
            emitTelemetryBestEffort(
                OgsOtaTelemetryEvent(
                    tenantId = manifest.tenantId,
                    appId = manifest.appId,
                    platform = manifest.platform,
                    channel = manifest.channel,
                    bundleType = manifest.bundleType,
                    buildProfile = billingBridge.buildProfile(),
                    releaseId = manifest.releaseId,
                    currentVersion = request.bundleVersion,
                    targetVersion = manifest.version,
                    nativeVersion = request.nativeVersion,
                    event = "STORE_REDIRECT",
                    deviceIdHash = request.deviceIdHash
                )
            )
            return OgsOtaCheckResult.ForceStoreUpdate(manifest, manifest.storeUrl, forceSigVerified)
        }

        validateManifest(manifest)

        val mustVerify = request.channel == "prod" ||
            manifest.channel == "prod" ||
            request.requireSignature ||
            manifest.signatureVersion == 2 ||
            !manifest.ed25519SigV2B64.isNullOrEmpty() ||
            !manifest.ed25519SigB64.isNullOrEmpty()
        var sigVerified = false
        var sigVersion = if (isV2Manifest(manifest)) 2 else 1
        if (mustVerify) {
            val detail = verifyManifestSignatureDetailed(manifest)
            sigVerified = detail.verified
            sigVersion = detail.signatureVersion
            if (!sigVerified) {
                emitTelemetryBestEffort(
                    OgsOtaTelemetryEvent(
                        tenantId = manifest.tenantId,
                        appId = manifest.appId,
                        platform = manifest.platform,
                        channel = manifest.channel,
                        bundleType = manifest.bundleType,
                        buildProfile = billingBridge.buildProfile(),
                        releaseId = manifest.releaseId,
                        currentVersion = request.bundleVersion,
                        targetVersion = manifest.version,
                        nativeVersion = request.nativeVersion,
                        event = "VERIFY_FAILED",
                        errorCode = "OTA_ED25519_INVALID",
                        deviceIdHash = request.deviceIdHash
                    )
                )
                throw OgsOtaVerificationException(
                    "OTA_ED25519_INVALID",
                    "Ed25519 signature verification failed for release '${manifest.releaseId}'."
                )
            }
        }

        recordAcceptedPointerVersion(manifest, sigVerified, sigVersion)
        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = request.bundleVersion,
                targetVersion = manifest.version,
                nativeVersion = request.nativeVersion,
                event = "CHECKED",
                deviceIdHash = request.deviceIdHash
            )
        )
        return OgsOtaCheckResult.UpdateAvailable(manifest, sigVerified)
    }

    private data class SignatureVerificationDetail(
        val verified: Boolean,
        val signatureVersion: Int
    )

    private fun isV2Manifest(manifest: OgsOtaManifest): Boolean =
        manifest.signatureVersion == 2 || !manifest.ed25519SigV2B64.isNullOrEmpty()

    private fun hasConfiguredPublicKeys(): Boolean =
        !config.otaDefaultPublicKeyB64.isNullOrEmpty() || config.otaPublicKeys.isNotEmpty()

    private fun verifyManifestSignatureDetailed(manifest: OgsOtaManifest): SignatureVerificationDetail {
        val useV2 = isV2Manifest(manifest)
        val pubKey = (manifest.ed25519KeyId?.let { config.otaPublicKeys[it] })
            ?: config.otaDefaultPublicKeyB64
            ?: return SignatureVerificationDetail(false, if (useV2) 2 else 1)

        if (useV2) {
            val sigV2 = manifest.ed25519SigV2B64
            if (sigV2.isNullOrEmpty() || manifest.pointerVersion < 0L) {
                return SignatureVerificationDetail(false, 2)
            }
            val ok = try {
                OgsOtaCanonical.verifyEd25519Signature(pubKey, manifest.canonicalSigningStringV2(), sigV2)
            } catch (_: Exception) {
                false
            }
            return SignatureVerificationDetail(ok, 2)
        }

        if (manifest.forceStoreUpdate) {
            return SignatureVerificationDetail(false, 1)
        }
        val sigV1 = manifest.ed25519SigB64 ?: return SignatureVerificationDetail(false, 1)
        if (manifest.sha256.isNullOrEmpty() || (manifest.sizeBytes ?: 0L) < 1L) {
            return SignatureVerificationDetail(false, 1)
        }
        val ok = try {
            OgsOtaCanonical.verifyEd25519Signature(pubKey, manifest.canonicalSigningString(), sigV1)
        } catch (_: Exception) {
            false
        }
        return SignatureVerificationDetail(ok, 1)
    }

    /**
     * Verifies Ed25519 signature over canonical v2 (when ed25519SigV2B64 or signatureVersion == 2 is present)
     * or canonical v1. Fail-closed: never silently falls back from v2 to v1.
     */
    fun verifyManifestSignature(manifest: OgsOtaManifest): Boolean =
        verifyManifestSignatureDetailed(manifest).verified

    /**
     * Re-verifies full manifest security posture (policy, tenant/app/channel/platform/bundleType/buildProfile
     * binding, strict HTTPS URL, executable denylist, monotonic pointer_version, and Ed25519 signature).
     * Invoked in downloadBundleToFile, downloadBundleResumable, applyUpdate, and OgsDirectPackageInstaller.
     */
    @JvmOverloads
    fun verifyManifestForExecution(
        manifest: OgsOtaManifest,
        requireSignature: Boolean = false,
        commitPointerVersion: Boolean = true
    ): Triple<String, String, Long> {
        assertBundleTypeAllowed(manifest.bundleType)
        if (manifest.buildProfile != billingBridge.buildProfile()) {
            throw OgsPolicyException(
                "Manifest build_profile '${manifest.buildProfile}' does not match '${billingBridge.buildProfile()}'."
            )
        }
        if (config.tenantId.isNotEmpty() && manifest.tenantId != config.tenantId) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest tenant_id '${manifest.tenantId}' does not match configured '${config.tenantId}'."
            )
        }
        if (manifest.appId != config.appId) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest app_id '${manifest.appId}' does not match configured '${config.appId}'."
            )
        }
        if (manifest.channel !in ALLOWED_CHANNELS) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Invalid manifest channel '${manifest.channel}'."
            )
        }
        if (manifest.platform !in ALLOWED_PLATFORMS || manifest.effectiveSignedPlatform() !in ALLOWED_PLATFORMS) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Invalid manifest platform '${manifest.platform}'."
            )
        }
        if (manifest.forceStoreUpdate) {
            throw OgsValidationException("Cannot download or apply a force_store_update manifest.")
        }
        enforcePointerVersionNotReplayed(manifest)
        val validated = validateManifest(manifest)

        val mustVerify = manifest.channel == "prod" ||
            requireSignature ||
            manifest.signatureVersion == 2 ||
            !manifest.ed25519SigV2B64.isNullOrEmpty() ||
            !manifest.ed25519SigB64.isNullOrEmpty()
        var sigVerified = false
        var sigVersion = if (isV2Manifest(manifest)) 2 else 1
        if (mustVerify) {
            val detail = verifyManifestSignatureDetailed(manifest)
            sigVerified = detail.verified
            sigVersion = detail.signatureVersion
            if (!sigVerified) {
                emitVerifyFailed(manifest, "OTA_ED25519_INVALID")
                throw OgsOtaVerificationException(
                    "OTA_ED25519_INVALID",
                    "Ed25519 signature re-verification failed for release '${manifest.releaseId}'."
                )
            }
        }
        if (commitPointerVersion) {
            recordAcceptedPointerVersion(manifest, sigVerified, sigVersion)
        }
        return validated
    }

    internal fun verifyExternalManifest(
        manifest: OgsOtaManifest,
        expectedGameSlug: String,
        expectedPlatform: String,
        expectedChannel: String,
        expectedBundleType: String,
        requireSignature: Boolean = true
    ): Pair<Boolean, Int> {
        assertBundleTypeAllowed(manifest.bundleType)
        if (manifest.buildProfile != billingBridge.buildProfile()) {
            throw OgsPolicyException(
                "Manifest build_profile '${manifest.buildProfile}' does not match '${billingBridge.buildProfile()}'."
            )
        }
        if (config.tenantId.isNotEmpty() && manifest.tenantId != config.tenantId) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest tenant_id '${manifest.tenantId}' does not match configured '${config.tenantId}'."
            )
        }
        if (manifest.appId != config.appId) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest app_id '${manifest.appId}' does not match configured '${config.appId}'."
            )
        }
        val actualSlug = manifest.gameSlug?.trim().orEmpty()
        if (actualSlug != expectedGameSlug) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest game_slug '$actualSlug' does not match expected '$expectedGameSlug'."
            )
        }
        if (manifest.channel != expectedChannel) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest channel '${manifest.channel}' does not match expected '$expectedChannel'."
            )
        }
        if (manifest.bundleType != expectedBundleType) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest bundle_type '${manifest.bundleType}' does not match expected '$expectedBundleType'."
            )
        }
        if (manifest.platform != expectedPlatform && manifest.platform != "all") {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest platform '${manifest.platform}' does not match expected '$expectedPlatform'."
            )
        }
        OgsOtaCanonical.parseSemver(manifest.version)
        OgsOtaCanonical.parseSemver(manifest.minNativeVersion)
        enforcePointerVersionNotReplayed(manifest)
        if (!manifest.forceStoreUpdate) {
            validateManifest(manifest)
        }
        val mustVerify = manifest.channel == "prod" ||
            requireSignature ||
            manifest.signatureVersion == 2 ||
            !manifest.ed25519SigV2B64.isNullOrEmpty() ||
            !manifest.ed25519SigB64.isNullOrEmpty()
        if (mustVerify) {
            val detail = verifyManifestSignatureDetailed(manifest)
            if (!detail.verified) {
                emitVerifyFailed(manifest, "OTA_ED25519_INVALID")
                throw OgsOtaVerificationException(
                    "OTA_ED25519_INVALID",
                    "Ed25519 signature verification failed for release '${manifest.releaseId}'."
                )
            }
            return Pair(true, detail.signatureVersion)
        }
        return Pair(false, if (isV2Manifest(manifest)) 2 else 1)
    }

    internal fun commitVerifiedPointerVersion(
        manifest: OgsOtaManifest,
        signatureVerified: Boolean,
        signatureVersion: Int
    ) {
        recordAcceptedPointerVersion(manifest, signatureVerified, signatureVersion)
    }

    /**
     * Streams OTA bundle directly to a .part file on disk with zero whole-bundle ByteArray heap buffering.
     * Supports Range + If-Range resume, Content-Range validation, hard manifest.sizeBytes cap,
     * oversized/corrupt .part auto-reset, and jittered exponential backoff retries.
     */
    @JvmOverloads
    fun downloadBundleToFile(
        manifest: OgsOtaManifest,
        destinationFile: File,
        maxRetries: Int = 3,
        onProgress: ((Long, Long) -> Unit)? = null,
        commitPointerVersion: Boolean = true
    ): OgsOtaFileDownloadResult {
        val (bundleUrl, expectedSha, expectedSize) = verifyManifestForExecution(
            manifest = manifest,
            commitPointerVersion = commitPointerVersion
        )
        destinationFile.parentFile?.mkdirs()

        val partFile = File(destinationFile.parentFile, "${destinationFile.name}.part")
        val validatorFile = File(destinationFile.parentFile, "${destinationFile.name}.etag")

        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = watchdog.activeVersion,
                targetVersion = manifest.version,
                nativeVersion = config.version,
                event = "DOWNLOAD_STARTED",
                deviceIdHash = lastDeviceIdHash
            )
        )

        // Auto-reset oversized or corrupt pre-existing .part file
        if (partFile.exists()) {
            val existingLen = partFile.length()
            if (existingLen > expectedSize) {
                partFile.delete()
                validatorFile.delete()
            } else if (existingLen == expectedSize) {
                val existingSha = OgsOtaCanonical.sha256FileHex(partFile)
                if (existingSha.equals(expectedSha, ignoreCase = true)) {
                    movePartToDestination(partFile, destinationFile, validatorFile)
                    emitDownloadCompletedAndVerified(manifest)
                    return OgsOtaFileDownloadResult(
                        manifest = manifest,
                        file = destinationFile,
                        sha256 = existingSha,
                        resumedFromBytes = expectedSize
                    )
                } else {
                    partFile.delete()
                    validatorFile.delete()
                }
            }
        }

        val initialOffset = if (partFile.exists()) partFile.length() else 0L
        var offset = initialOffset
        var savedValidator = if (offset > 0L && validatorFile.exists()) {
            validatorFile.readText(Charsets.UTF_8).trim().ifEmpty { null }
        } else {
            null
        }
        var transientRetries = 0
        var rangeChunks = 0
        val buffer = ByteArray(8192)

        while (offset < expectedSize) {
            val headers = LinkedHashMap<String, String>()
            if (offset > 0L) {
                headers["Range"] = "bytes=$offset-"
                if (!savedValidator.isNullOrEmpty()) {
                    headers["If-Range"] = savedValidator
                }
            }

            try {
                binaryTransport.openStream(bundleUrl, headers).use { resp ->
                    when {
                        resp.statusCode == 206 -> {
                            val acceptRanges = resp.header("Accept-Ranges")
                            if (acceptRanges != null && acceptRanges.equals("none", ignoreCase = true)) {
                                throw OgsOtaVerificationException(
                                    "OTA_RANGE_NOT_SUPPORTED",
                                    "Server returned 206 with Accept-Ranges: none."
                                )
                            }
                            val contentRangeHeader = resp.header("Content-Range")
                            if (contentRangeHeader != null) {
                                val parsedRange = parseContentRange(contentRangeHeader)
                                    ?: throw OgsOtaVerificationException(
                                        "OTA_CONTENT_RANGE_MISMATCH",
                                        "Malformed Content-Range header '$contentRangeHeader'."
                                    )
                                if (parsedRange.start != offset) {
                                    partFile.delete()
                                    validatorFile.delete()
                                    throw OgsOtaVerificationException(
                                        "OTA_CONTENT_RANGE_MISMATCH",
                                        "Content-Range start ${parsedRange.start} does not match requested offset $offset."
                                    )
                                }
                                if (parsedRange.total != null && parsedRange.total != expectedSize) {
                                    partFile.delete()
                                    validatorFile.delete()
                                    throw OgsOtaVerificationException(
                                        "OTA_CONTENT_RANGE_MISMATCH",
                                        "Content-Range total ${parsedRange.total} does not match manifest size_bytes $expectedSize."
                                    )
                                }
                                if (parsedRange.end >= expectedSize) {
                                    partFile.delete()
                                    validatorFile.delete()
                                    throw OgsOtaVerificationException(
                                        "OTA_SIZE_EXCEEDED",
                                        "Content-Range end ${parsedRange.end} exceeds manifest size_bytes $expectedSize."
                                    )
                                }
                            }
                            val newValidator = extractRangeValidator(resp)
                            if (newValidator != null) {
                                savedValidator = newValidator
                                validatorFile.writeText(newValidator, Charsets.UTF_8)
                            }
                            val written = streamChunkToPart(
                                input = resp.stream,
                                partFile = partFile,
                                append = true,
                                currentOffset = offset,
                                expectedSize = expectedSize,
                                buffer = buffer,
                                manifest = manifest,
                                validatorFile = validatorFile,
                                onProgress = onProgress
                            )
                            if (written == 0L) {
                                throw OgsOtaVerificationException(
                                    "OTA_EMPTY_RANGE_CHUNK",
                                    "Empty 206 partial content chunk."
                                )
                            }
                            offset += written
                            transientRetries = 0
                            rangeChunks += 1
                        }

                        resp.statusCode == 200 -> {
                            val newValidator = extractRangeValidator(resp)
                            if (newValidator != null) {
                                savedValidator = newValidator
                                validatorFile.writeText(newValidator, Charsets.UTF_8)
                            } else {
                                validatorFile.delete()
                            }
                            offset = 0L
                            val written = streamChunkToPart(
                                input = resp.stream,
                                partFile = partFile,
                                append = false,
                                currentOffset = 0L,
                                expectedSize = expectedSize,
                                buffer = buffer,
                                manifest = manifest,
                                validatorFile = validatorFile,
                                onProgress = onProgress
                            )
                            offset = written
                            transientRetries = 0
                            if (offset < expectedSize) {
                                // Mid-stream EOF on HTTP 200; keep .part and resume with Range on next loop!
                                transientRetries += 1
                                if (transientRetries > maxRetries) {
                                    emitVerifyFailed(manifest, "OTA_SIZE_MISMATCH")
                                    throw OgsOtaVerificationException(
                                        "OTA_SIZE_MISMATCH",
                                        "Expected $expectedSize bytes, got $offset."
                                    )
                                }
                                sleepWithJitteredBackoff(transientRetries)
                            }
                        }

                        resp.statusCode == 416 -> {
                            // Range not satisfiable: reset corrupt/oversized .part and restart from 0.
                            partFile.delete()
                            validatorFile.delete()
                            savedValidator = null
                            offset = 0L
                            transientRetries += 1
                            if (transientRetries > maxRetries) {
                                throw OgsOtaVerificationException(
                                    "OTA_RANGE_NOT_SATISFIABLE",
                                    "HTTP 416 persisted after resetting .part file."
                                )
                            }
                        }

                        resp.statusCode == 429 || resp.statusCode >= 500 -> {
                            transientRetries += 1
                            if (transientRetries > maxRetries) {
                                throw OgsException(
                                    code = "OTA_DOWNLOAD_HTTP_${resp.statusCode}",
                                    message = "Failed to download OTA bundle: HTTP ${resp.statusCode}",
                                    httpStatus = resp.statusCode
                                )
                            }
                            sleepWithJitteredBackoff(transientRetries)
                        }

                        else -> throw OgsException(
                            code = "OTA_DOWNLOAD_HTTP_${resp.statusCode}",
                            message = "Failed to download OTA bundle: HTTP ${resp.statusCode}",
                            httpStatus = resp.statusCode
                        )
                    }
                }
            } catch (e: OgsNetworkException) {
                // Keep .part file intact and sync offset so next retry resumes cleanly with Range + If-Range!
                offset = if (partFile.exists()) partFile.length() else 0L
                transientRetries += 1
                if (transientRetries > maxRetries) {
                    throw e
                }
                sleepWithJitteredBackoff(transientRetries)
                continue
            } catch (e: IOException) {
                offset = if (partFile.exists()) partFile.length() else 0L
                transientRetries += 1
                if (transientRetries > maxRetries) {
                    throw OgsNetworkException(e.message ?: "Binary stream I/O failure", e)
                }
                sleepWithJitteredBackoff(transientRetries)
                continue
            }

            if (rangeChunks > maxRetries + 64) {
                throw OgsOtaVerificationException(
                    "OTA_DOWNLOAD_INCOMPLETE",
                    "Exceeded maximum resumable download chunks."
                )
            }
        }

        if (partFile.length() != expectedSize) {
            partFile.delete()
            validatorFile.delete()
            emitVerifyFailed(manifest, "OTA_SIZE_MISMATCH")
            throw OgsOtaVerificationException(
                "OTA_SIZE_MISMATCH",
                "Expected $expectedSize bytes, got ${partFile.length()}."
            )
        }

        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = watchdog.activeVersion,
                targetVersion = manifest.version,
                nativeVersion = config.version,
                event = "DOWNLOAD_COMPLETED",
                deviceIdHash = lastDeviceIdHash
            )
        )

        val digest = OgsOtaCanonical.sha256FileHex(partFile)
        if (!digest.equals(expectedSha, ignoreCase = true)) {
            partFile.delete()
            validatorFile.delete()
            emitVerifyFailed(manifest, "OTA_SHA256_MISMATCH")
            throw OgsOtaVerificationException(
                "OTA_SHA256_MISMATCH",
                "Expected sha256 $expectedSha, got $digest."
            )
        }

        movePartToDestination(partFile, destinationFile, validatorFile)

        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = watchdog.activeVersion,
                targetVersion = manifest.version,
                nativeVersion = config.version,
                event = "VERIFIED",
                deviceIdHash = lastDeviceIdHash
            )
        )
        return OgsOtaFileDownloadResult(
            manifest = manifest,
            file = destinationFile,
            sha256 = digest,
            resumedFromBytes = initialOffset
        )
    }

    /**
     * Backward-compatible resumable download API delegating to file-streaming downloadBundleToFile.
     */
    @JvmOverloads
    fun downloadBundleResumable(
        manifest: OgsOtaManifest,
        existingBytes: ByteArray = ByteArray(0),
        maxRetries: Int = 3,
        onProgress: ((Long, Long) -> Unit)? = null
    ): OgsOtaDownloadResult {
        val baseDir = config.otaCacheDir ?: File(System.getProperty("java.io.tmpdir"), "ogs_ota_cache")
        baseDir.mkdirs()
        val destFile = File.createTempFile("ogs_bundle_", ".bin", baseDir)
        val partFile = File(destFile.parentFile, "${destFile.name}.part")
        val validatorFile = File(destFile.parentFile, "${destFile.name}.etag")
        try {
            destFile.delete()
            if (existingBytes.isNotEmpty()) {
                partFile.writeBytes(existingBytes)
            }
            val fileResult = downloadBundleToFile(
                manifest = manifest,
                destinationFile = destFile,
                maxRetries = maxRetries,
                onProgress = onProgress
            )
            return OgsOtaDownloadResult(
                manifest = fileResult.manifest,
                data = fileResult.file.readBytes(),
                sha256 = fileResult.sha256,
                resumedFromBytes = fileResult.resumedFromBytes
            )
        } finally {
            destFile.delete()
            partFile.delete()
            validatorFile.delete()
        }
    }

    /**
     * Streaming file-based applyUpdate (zero whole-bundle ByteArray in RAM).
     * Re-verifies manifest & Ed25519 signature, verifies streaming SHA-256 & ZIP security,
     * persists watchdog pending marker BEFORE calling applyFn, and fires telemetry off-main-thread.
     */
    @JvmOverloads
    fun applyUpdateFromFile(
        manifest: OgsOtaManifest,
        bundleFile: File,
        applyFn: (OgsOtaManifest, File) -> Unit,
        onRollback: ((OgsOtaRollbackEvent) -> Unit)? = null
    ): OgsOtaApplyResult {
        val (_, expectedSha, expectedSize) = verifyManifestForExecution(manifest)
        if (!bundleFile.exists() || !bundleFile.isFile) {
            throw OgsValidationException("Bundle file does not exist: '${bundleFile.path}'.")
        }
        if (bundleFile.length() != expectedSize) {
            throw OgsOtaVerificationException(
                "OTA_SIZE_MISMATCH",
                "Bundle file size ${bundleFile.length()} does not match expected $expectedSize before apply."
            )
        }
        val actualSha = OgsOtaCanonical.sha256FileHex(bundleFile)
        if (!actualSha.equals(expectedSha, ignoreCase = true)) {
            throw OgsOtaVerificationException("OTA_SHA256_MISMATCH", "Bundle SHA-256 mismatch before apply.")
        }

        if (shouldValidateAsZip(manifest)) {
            OgsAssetPackValidator.validateZipFile(
                zipFile = bundleFile,
                expectedFiles = manifest.files,
                blockExecutables = manifest.bundleType == "ASSET_PACK_ZIP",
                maxInflatedBytes = config.otaMaxZipInflatedBytes
            )
        }

        if (applyBlockedFlag.get()) {
            deferredFileUpdate = DeferredFileHolder(manifest, bundleFile, applyFn, onRollback)
            deferredBytesUpdate = null
            return OgsOtaApplyResult.Deferred(manifest.version, "apply_blocked_in_game_guard")
        }

        deferredFileUpdate = null
        deferredBytesUpdate = null
        lastAppliedManifest = manifest
        val previousVersion = watchdog.activeVersion

        // Persist pending boot marker BEFORE calling applyFn() so crashes during apply recover on next boot!
        watchdog.recordPendingApply(
            pendingReleaseId = manifest.releaseId,
            pendingVersion = manifest.version,
            tenantId = manifest.tenantId,
            appId = manifest.appId,
            platform = manifest.platform,
            channel = manifest.channel,
            bundleType = manifest.bundleType
        )
        try {
            applyFn(manifest, bundleFile)
        } catch (t: Throwable) {
            watchdog.clearPendingOnApplyFailure()
            throw t
        }

        armWatchdogForManifest(manifest, onRollback)
        emitAppliedTelemetry(manifest, previousVersion)
        return OgsOtaApplyResult.Applied(manifest.version)
    }

    @JvmOverloads
    fun applyUpdate(
        manifest: OgsOtaManifest,
        bundleBytes: ByteArray,
        applyFn: (OgsOtaManifest, ByteArray) -> Unit,
        onRollback: ((OgsOtaRollbackEvent) -> Unit)? = null
    ): OgsOtaApplyResult {
        val (_, expectedSha, expectedSize) = verifyManifestForExecution(manifest)
        if (bundleBytes.size.toLong() != expectedSize) {
            throw OgsOtaVerificationException("OTA_SIZE_MISMATCH", "Bundle byte size mismatch before apply.")
        }
        if (!OgsOtaCanonical.sha256Hex(bundleBytes).equals(expectedSha, ignoreCase = true)) {
            throw OgsOtaVerificationException("OTA_SHA256_MISMATCH", "Bundle SHA-256 mismatch before apply.")
        }

        if (shouldValidateAsZip(manifest)) {
            OgsAssetPackValidator.validateZipBytes(
                zipBytes = bundleBytes,
                expectedFiles = manifest.files,
                blockExecutables = manifest.bundleType == "ASSET_PACK_ZIP",
                maxInflatedBytes = config.otaMaxZipInflatedBytes
            )
        }

        if (applyBlockedFlag.get()) {
            deferredBytesUpdate = DeferredBytesHolder(manifest, bundleBytes, applyFn, onRollback)
            deferredFileUpdate = null
            return OgsOtaApplyResult.Deferred(manifest.version, "apply_blocked_in_game_guard")
        }

        deferredBytesUpdate = null
        deferredFileUpdate = null
        lastAppliedManifest = manifest
        val previousVersion = watchdog.activeVersion

        // Persist pending boot marker BEFORE calling applyFn() so crashes during apply recover on next boot!
        watchdog.recordPendingApply(
            pendingReleaseId = manifest.releaseId,
            pendingVersion = manifest.version,
            tenantId = manifest.tenantId,
            appId = manifest.appId,
            platform = manifest.platform,
            channel = manifest.channel,
            bundleType = manifest.bundleType
        )
        try {
            applyFn(manifest, bundleBytes)
        } catch (t: Throwable) {
            watchdog.clearPendingOnApplyFailure()
            throw t
        }

        armWatchdogForManifest(manifest, onRollback)
        emitAppliedTelemetry(manifest, previousVersion)
        return OgsOtaApplyResult.Applied(manifest.version)
    }

    fun applyDeferredUpdateIfReady(): OgsOtaApplyResult? {
        if (applyBlockedFlag.get()) return null
        val pendingFile = deferredFileUpdate
        if (pendingFile != null) {
            deferredFileUpdate = null
            return applyUpdateFromFile(pendingFile.manifest, pendingFile.bundleFile, pendingFile.applyFn, pendingFile.onRollback)
        }
        val pendingBytes = deferredBytesUpdate ?: return null
        deferredBytesUpdate = null
        return applyUpdate(pendingBytes.manifest, pendingBytes.bundleBytes, pendingBytes.applyFn, pendingBytes.onRollback)
    }

    fun markReady(): OgsOtaReadyResult {
        val result = watchdog.markReady()
        if (result.confirmed) {
            lastAppliedManifest?.let { m ->
                emitTelemetryBestEffort(
                    OgsOtaTelemetryEvent(
                        tenantId = m.tenantId,
                        appId = m.appId,
                        platform = m.platform,
                        channel = m.channel,
                        bundleType = m.bundleType,
                        buildProfile = billingBridge.buildProfile(),
                        releaseId = m.releaseId,
                        currentVersion = result.confirmedVersion,
                        targetVersion = m.version,
                        nativeVersion = config.version,
                        event = "MARKED_READY",
                        watchdogElapsedMs = result.elapsedMs,
                        deviceIdHash = lastDeviceIdHash
                    )
                )
            }
        }
        return result
    }

    fun markReadyConfirmed(): Boolean = markReady().confirmed

    fun reportTelemetry(event: OgsOtaTelemetryEvent): Boolean {
        val res = http.requestJson(
            method = "POST",
            path = "/v1/ota/telemetry",
            body = event.toJson(),
            includeAppKey = config.appKey.length >= 8
        )
        return res.optBoolean("accepted", true)
    }

    private fun shouldValidateAsZip(manifest: OgsOtaManifest): Boolean =
        manifest.bundleType == "ASSET_PACK_ZIP" ||
            manifest.bundleType == "WEB_BUNDLE_ZIP" ||
            manifest.files.isNotEmpty()

    private fun armWatchdogForManifest(
        manifest: OgsOtaManifest,
        onRollback: ((OgsOtaRollbackEvent) -> Unit)?
    ) {
        watchdog.arm(manifest.version, manifest.releaseId) { rollbackEvent ->
            onRollback?.invoke(rollbackEvent)
            emitTelemetryBestEffort(
                OgsOtaTelemetryEvent(
                    tenantId = manifest.tenantId,
                    appId = manifest.appId,
                    platform = manifest.platform,
                    channel = manifest.channel,
                    bundleType = manifest.bundleType,
                    buildProfile = billingBridge.buildProfile(),
                    releaseId = manifest.releaseId,
                    currentVersion = rollbackEvent.toVersion,
                    targetVersion = rollbackEvent.fromVersion,
                    nativeVersion = config.version,
                    event = "ROLLBACK_TRIGGERED",
                    rollbackReason = rollbackEvent.reason,
                    watchdogElapsedMs = rollbackEvent.elapsedMs,
                    deviceIdHash = lastDeviceIdHash
                )
            )
        }
    }

    private fun emitAppliedTelemetry(manifest: OgsOtaManifest, previousVersion: String) {
        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = previousVersion,
                targetVersion = manifest.version,
                nativeVersion = config.version,
                event = "APPLIED",
                deviceIdHash = lastDeviceIdHash
            )
        )
    }

    private fun emitDownloadCompletedAndVerified(manifest: OgsOtaManifest) {
        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = watchdog.activeVersion,
                targetVersion = manifest.version,
                nativeVersion = config.version,
                event = "DOWNLOAD_COMPLETED",
                deviceIdHash = lastDeviceIdHash
            )
        )
        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = watchdog.activeVersion,
                targetVersion = manifest.version,
                nativeVersion = config.version,
                event = "VERIFIED",
                deviceIdHash = lastDeviceIdHash
            )
        )
    }

    private fun streamChunkToPart(
        input: InputStream,
        partFile: File,
        append: Boolean,
        currentOffset: Long,
        expectedSize: Long,
        buffer: ByteArray,
        manifest: OgsOtaManifest,
        validatorFile: File,
        onProgress: ((Long, Long) -> Unit)?
    ): Long {
        var written = 0L
        FileOutputStream(partFile, append).use { fos ->
            try {
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    if (read > 0) {
                        val nextTotal = currentOffset + written + read.toLong()
                        if (nextTotal > expectedSize) {
                            fos.close()
                            partFile.delete()
                            validatorFile.delete()
                            emitVerifyFailed(manifest, "OTA_SIZE_EXCEEDED")
                            throw OgsOtaVerificationException(
                                "OTA_SIZE_EXCEEDED",
                                "Downloaded bytes ($nextTotal) exceed manifest size_bytes ($expectedSize)."
                            )
                        }
                        fos.write(buffer, 0, read)
                        written += read.toLong()
                        onProgress?.invoke(currentOffset + written, expectedSize)
                    }
                }
                fos.flush()
            } catch (e: OgsException) {
                throw e
            } catch (e: IOException) {
                // Flush already-received bytes to .part so subsequent retry resumes cleanly!
                try {
                    fos.flush()
                } catch (_: Exception) {
                }
                throw OgsNetworkException(e.message ?: "Interrupted during OTA stream download", e)
            }
        }
        return written
    }

    private fun movePartToDestination(partFile: File, destinationFile: File, validatorFile: File) {
        if (destinationFile.exists()) {
            destinationFile.delete()
        }
        if (!partFile.renameTo(destinationFile)) {
            partFile.copyTo(destinationFile, overwrite = true)
            partFile.delete()
        }
        validatorFile.delete()
    }

    private fun extractRangeValidator(resp: OgsStreamingHttpResponse): String? {
        val etag = resp.header("ETag")?.trim()
        if (!etag.isNullOrEmpty() && !etag.startsWith("W/", ignoreCase = true)) {
            return etag
        }
        return resp.header("Last-Modified")?.trim()?.ifEmpty { null }
    }

    private fun sleepWithJitteredBackoff(attempt: Int) {
        val expShift = (attempt - 1).coerceIn(0, 6)
        val baseMs = 150L shl expShift
        val jitterMs = (jitterRng.nextInt(100)).toLong()
        try {
            retrySleepFn(baseMs + jitterMs)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun pointerVersionStorageKey(manifest: OgsOtaManifest): String {
        val slug = manifest.gameSlug?.trim().orEmpty()
        return if (slug.isNotEmpty()) {
            "ogs_ota_ptr_${manifest.tenantId}_${manifest.appId}_g_${slug}_${manifest.channel}_${manifest.bundleType}"
        } else {
            "ogs_ota_ptr_${manifest.tenantId}_${manifest.appId}_${manifest.channel}_${manifest.bundleType}"
        }
    }

    private fun enforcePointerVersionNotReplayed(manifest: OgsOtaManifest) {
        if (manifest.pointerVersion < 0L) {
            throw OgsValidationException("Invalid negative pointer_version '${manifest.pointerVersion}'.")
        }
        val storedRaw = watchdog.stateStore.get(pointerVersionStorageKey(manifest)) ?: return
        val stored = storedRaw.toLongOrNull() ?: return
        if (stored < 0L) return

        // Once a scope has verified a v2 manifest, reject ANY v1-only manifest (stripped OR forged pointer_version).
        if (!isV2Manifest(manifest) || manifest.ed25519SigV2B64.isNullOrEmpty()) {
            emitVerifyFailed(manifest, "OTA_V1_DOWNGRADE_FORBIDDEN")
            throw OgsOtaVerificationException(
                "OTA_V1_DOWNGRADE_FORBIDDEN",
                "Manifest v1 downgrade forbidden after verified v2 pointer_version ($stored)."
            )
        }
        if (manifest.pointerVersion < stored) {
            emitVerifyFailed(manifest, "OTA_POINTER_REPLAY")
            throw OgsOtaVerificationException(
                "OTA_POINTER_REPLAY",
                "Manifest pointer_version (${manifest.pointerVersion}) is older than last verified ($stored)."
            )
        }
    }

    private fun recordAcceptedPointerVersion(
        manifest: OgsOtaManifest,
        signatureVerified: Boolean,
        signatureVersion: Int
    ) {
        if (!signatureVerified || signatureVersion != 2 || manifest.pointerVersion < 0L) return
        val key = pointerVersionStorageKey(manifest)
        val stored = watchdog.stateStore.get(key)?.toLongOrNull()
        if (stored == null || manifest.pointerVersion > stored) {
            watchdog.stateStore.put(key, manifest.pointerVersion.toString())
        }
    }

    private fun emitVerifyFailed(manifest: OgsOtaManifest, code: String) {
        emitTelemetryBestEffort(
            OgsOtaTelemetryEvent(
                tenantId = manifest.tenantId,
                appId = manifest.appId,
                platform = manifest.platform,
                channel = manifest.channel,
                bundleType = manifest.bundleType,
                buildProfile = billingBridge.buildProfile(),
                releaseId = manifest.releaseId,
                currentVersion = watchdog.activeVersion,
                targetVersion = manifest.version,
                nativeVersion = config.version,
                event = "VERIFY_FAILED",
                errorCode = code,
                deviceIdHash = lastDeviceIdHash
            )
        )
    }

    private fun emitTelemetryBestEffort(event: OgsOtaTelemetryEvent) {
        try {
            telemetryExecutor.execute {
                try {
                    reportTelemetry(event)
                } catch (_: Exception) {
                    // Never interrupt OTA control flow if telemetry endpoint is unreachable.
                }
            }
        } catch (_: Exception) {
            // Ignore rejected background telemetry task.
        }
    }

    private fun validateScopeBinding(manifest: OgsOtaManifest, request: OgsOtaCheckRequest) {
        if (manifest.tenantId != config.tenantId) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest tenant_id '${manifest.tenantId}' does not match requested '${config.tenantId}'."
            )
        }
        if (manifest.appId != config.appId) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest app_id '${manifest.appId}' does not match requested '${config.appId}'."
            )
        }
        val expectedSlug = request.gameSlug?.trim().orEmpty()
        val actualSlug = manifest.gameSlug?.trim().orEmpty()
        if (actualSlug != expectedSlug) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest game_slug '$actualSlug' does not match requested '$expectedSlug'."
            )
        }
        if (manifest.channel != request.channel) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest channel '${manifest.channel}' does not match requested '${request.channel}'."
            )
        }
        if (manifest.bundleType != request.bundleType) {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest bundle_type '${manifest.bundleType}' does not match requested '${request.bundleType}'."
            )
        }
        if (manifest.platform != request.platform && manifest.platform != "all") {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest platform '${manifest.platform}' does not match requested '${request.platform}'."
            )
        }
        val signedPlat = manifest.effectiveSignedPlatform()
        if (signedPlat != request.platform && signedPlat != "all") {
            throw OgsOtaVerificationException(
                "OTA_SCOPE_MISMATCH",
                "Manifest signed_platform '$signedPlat' does not match requested '${request.platform}'."
            )
        }
    }

    private fun validateManifest(manifest: OgsOtaManifest): Triple<String, String, Long> {
        OgsOtaCanonical.parseSemver(manifest.version)
        OgsOtaCanonical.parseSemver(manifest.minNativeVersion)
        val url = manifest.url
        if (url.isNullOrEmpty()) {
            throw OgsValidationException("Invalid OTA url: missing or empty.")
        }
        // Strict HTTPS validation via java.net.URI applies to ALL bundle types (Sev-2 #17).
        OgsAssetPackValidator.validateBundleUrl(
            url = url,
            blockExecutables = manifest.bundleType == "ASSET_PACK_ZIP",
            allowInsecureLocalhost = config.allowInsecureLocalhost
        )
        val sha256 = manifest.sha256
        if (sha256.isNullOrEmpty() || !SHA256_REGEX.matches(sha256)) {
            throw OgsValidationException("Invalid OTA sha256 '${manifest.sha256}'.")
        }
        val sizeBytes = manifest.sizeBytes
        if (sizeBytes == null || sizeBytes < 1L) {
            throw OgsValidationException("Invalid OTA size_bytes '${manifest.sizeBytes}'.")
        }
        if (manifest.files.isNotEmpty()) {
            val blockExec = manifest.bundleType == "ASSET_PACK_ZIP"
            OgsAssetPackValidator.validateEntries(manifest.files.map { it.path }, blockExecutables = blockExec)
            for (f in manifest.files) {
                if (!SHA256_REGEX.matches(f.sha256)) {
                    throw OgsValidationException("Invalid delta file sha256 for '${f.path}'.")
                }
                if (f.sizeBytes < 1L) {
                    throw OgsValidationException("Invalid delta file size_bytes for '${f.path}'.")
                }
                f.url?.let { fileUrl ->
                    OgsAssetPackValidator.validateBundleUrl(
                        url = fileUrl,
                        blockExecutables = blockExec,
                        allowInsecureLocalhost = config.allowInsecureLocalhost
                    )
                }
            }
        }
        return Triple(url, sha256, sizeBytes)
    }

    companion object {
        private val SHA256_REGEX = Regex("^[0-9a-f]{64}$")
        private val CONTENT_RANGE_REGEX = Regex("^bytes\\s+(\\d+)-(\\d+)/(\\d+|\\*)$", RegexOption.IGNORE_CASE)
        private val ALLOWED_CHANNELS = setOf("dev", "staging", "prod")
        private val ALLOWED_PLATFORMS = setOf("ios", "android", "web", "unity_ios", "unity_android", "all")

        private fun createDefaultTelemetryExecutor(): Executor =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "ogs-ota-telemetry").apply { isDaemon = true }
            }

        private fun parseContentRange(headerValue: String): ParsedContentRange? {
            val match = CONTENT_RANGE_REGEX.matchEntire(headerValue.trim()) ?: return null
            val start = match.groupValues[1].toLongOrNull() ?: return null
            val end = match.groupValues[2].toLongOrNull() ?: return null
            if (end < start) return null
            val totalStr = match.groupValues[3]
            val total = if (totalStr == "*") null else (totalStr.toLongOrNull() ?: return null)
            return ParsedContentRange(start = start, end = end, total = total)
        }

        @JvmStatic
        fun parseCanonicalManifest(json: JSONObject): OgsOtaManifest {
            val filesList = mutableListOf<OgsOtaDeltaFile>()
            if (json.has("files") && !json.isNull("files")) {
                val arr: JSONArray = json.getJSONArray("files")
                for (i in 0 until arr.length()) {
                    val f = arr.getJSONObject(i)
                    filesList += OgsOtaDeltaFile(
                        path = f.getString("path"),
                        sha256 = f.getString("sha256"),
                        sizeBytes = f.getLong("size_bytes"),
                        url = f.optNullableString("url")
                    )
                }
            }
            val sigV2 = json.optNullableString("ed25519_sig_v2_b64")
            val sigVer = if (json.has("signature_version") && !json.isNull("signature_version")) {
                json.getInt("signature_version")
            } else if (sigV2 != null) {
                2
            } else {
                1
            }
            val ptrVer = if (json.has("pointer_version") && !json.isNull("pointer_version")) {
                json.getLong("pointer_version")
            } else {
                0L
            }
            return OgsOtaManifest(
                releaseId = json.getString("release_id"),
                tenantId = json.getString("tenant_id"),
                appId = json.getString("app_id"),
                platform = json.getString("platform"),
                channel = json.getString("channel"),
                bundleType = json.getString("bundle_type"),
                buildProfile = json.getString("build_profile"),
                version = json.getString("version"),
                minNativeVersion = json.getString("min_native_version"),
                url = json.optNullableString("url"),
                sha256 = json.optNullableString("sha256"),
                sizeBytes = if (json.has("size_bytes") && !json.isNull("size_bytes")) json.getLong("size_bytes") else null,
                rolloutPercent = json.getInt("rollout_percent"),
                mandatory = json.getBoolean("mandatory"),
                forceStoreUpdate = json.getBoolean("force_store_update"),
                storeUrl = json.optSafeString("store_url", ""),
                releaseNotes = json.optNullableString("release_notes"),
                ed25519SigB64 = json.optNullableString("ed25519_sig_b64"),
                ed25519KeyId = json.optNullableString("ed25519_key_id"),
                files = filesList,
                publishedAt = json.getString("published_at"),
                signatureVersion = sigVer,
                pointerVersion = ptrVer,
                ed25519SigV2B64 = sigV2,
                signedPlatform = json.optNullableString("signed_platform"),
                gameSlug = json.optNullableString("game_slug")
            )
        }

        @JvmStatic
        @JvmOverloads
        fun parseLegacyMobileManifest(
            json: JSONObject,
            tenantId: String,
            appId: String,
            platform: String,
            buildProfile: String,
            bundleType: String = "WEB_BUNDLE_ZIP",
            keyIdFallback: String? = null
        ): OgsOtaManifest {
            val sigV2 = json.optNullableString("ed25519SigV2B64")
            val sigVer = if (json.has("signatureVersion") && !json.isNull("signatureVersion")) {
                json.getInt("signatureVersion")
            } else if (sigV2 != null) {
                2
            } else {
                1
            }
            val ptrVer = if (json.has("pointerVersion") && !json.isNull("pointerVersion")) {
                json.getLong("pointerVersion")
            } else {
                0L
            }
            val signedPlat = json.optNullableString("signedPlatform")
            val keyId = json.optNullableString("ed25519KeyId") ?: keyIdFallback
            return OgsOtaManifest(
                releaseId = "legacy_mobile_${json.getString("channel")}_${json.getString("version")}",
                tenantId = tenantId,
                appId = appId,
                platform = platform,
                channel = json.getString("channel"),
                bundleType = bundleType,
                buildProfile = buildProfile,
                version = json.getString("version"),
                minNativeVersion = json.getString("minNativeVersion"),
                url = json.optNullableString("url"),
                sha256 = json.optNullableString("sha256"),
                sizeBytes = if (json.has("sizeBytes") && !json.isNull("sizeBytes")) json.getLong("sizeBytes") else null,
                rolloutPercent = 100,
                mandatory = json.getBoolean("mandatory"),
                forceStoreUpdate = json.getBoolean("forceStoreUpdate"),
                storeUrl = json.optSafeString("storeUrl", ""),
                releaseNotes = json.optSafeString("releaseNotesVi", ""),
                ed25519SigB64 = json.optNullableString("signature"),
                ed25519KeyId = keyId,
                publishedAt = json.getString("publishedAt"),
                signatureVersion = sigVer,
                pointerVersion = ptrVer,
                ed25519SigV2B64 = sigV2,
                signedPlatform = signedPlat
            )
        }
    }
}
