package com.ogsstudio.sdk

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Canonical Android Unity JNI bridge (`com.ogsstudio.sdk.OgsUnityBridge`).
 *
 * Implements the locked 1:1 22-method single-JSON-argument envelope contract:
 *   - Success: { "ok": true, "data": ... }
 *   - Failure: { "ok": false, "error": { "code": "...", "message": "..." } }
 * Also preserves backward-compatible legacy overloads called by IOgsNativeBridge.cs.
 * Strictly zero non-store profile tokens or bypass code exist in this file.
 */
object OgsUnityBridge {
    private val STORE_SAFE_PROFILE_METHOD_ALLOWLIST = setOf(
        "get_build_profile",
        "get_allowed_providers",
        "get_allowed_ota_bundle_types",
        "fetch_jwks"
    )

    private val downloadedFilesByRelease = ConcurrentHashMap<String, File>()

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var transportOverride: OgsHttpTransport? = null

    @Volatile
    private var binaryTransportOverride: OgsBinaryHttpTransport? = null

    @Volatile
    private var billingBridgeOverride: OgsBillingBridge? = null

    @Volatile
    private var otaStateStoreOverride: OgsOtaStateStore? = null

    @Volatile
    private var otaApplyHandler: ((OgsOtaManifest, File) -> Unit)? = null

    @JvmStatic
    fun setApplicationContext(context: Context) {
        appContext = context.applicationContext ?: context
    }

    private fun resolveApplicationContext(): Context? {
        appContext?.let { return it }
        return try {
            val unityPlayerCls = Class.forName("com.unity3d.player.UnityPlayer")
            val activityField = unityPlayerCls.getField("currentActivity")
            val activity = activityField.get(null) as? Context ?: return null
            val resolved = activity.applicationContext ?: activity
            appContext = resolved
            resolved
        } catch (_: Throwable) {
            null
        }
    }

    @JvmStatic
    fun setOtaApplyHandler(handler: ((OgsOtaManifest, File) -> Unit)?) {
        otaApplyHandler = handler
    }

    @JvmStatic
    internal fun configureForTesting(
        billingBridge: OgsBillingBridge? = null,
        transport: OgsHttpTransport? = null,
        binaryTransport: OgsBinaryHttpTransport? = null,
        otaStateStore: OgsOtaStateStore? = null,
        applyHandler: ((OgsOtaManifest, File) -> Unit)? = null
    ) {
        billingBridgeOverride = billingBridge
        transportOverride = transport
        binaryTransportOverride = binaryTransport
        otaStateStoreOverride = otaStateStore
        otaApplyHandler = applyHandler
        downloadedFilesByRelease.clear()
    }

    @JvmStatic
    internal fun resetForTesting() {
        billingBridgeOverride = null
        transportOverride = null
        binaryTransportOverride = null
        otaStateStoreOverride = null
        otaApplyHandler = null
        appContext = null
        downloadedFilesByRelease.clear()
        OgsSdk.setSharedInternal(null)
    }

    // ------------------------------------------------------------------------
    // 1. Initialization
    // ------------------------------------------------------------------------

    @JvmStatic
    fun initializeFromJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val requestedProfile = req.optNullableString("build_profile") ?: req.optNullableString("buildProfile")
        initializeInternal(req, requestedProfile)
    }

    @JvmStatic
    fun initializeFromJson(initOptionsJson: String, buildProfile: String): String = runEnvelope {
        val req = parseObject(initOptionsJson)
        initializeInternal(req, buildProfile.ifBlank { null })
    }

    // ------------------------------------------------------------------------
    // 2. Identity & Auth (Guest, OIDC, Refresh, Roles, Passkey)
    // ------------------------------------------------------------------------

    @JvmStatic
    fun loginGuestJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val deviceIdHash = req.optNullableString("device_id_hash")
            ?: req.optNullableString("deviceIdHash")
            ?: throw OgsValidationException("device_id_hash is required.")
        val locale = req.optNullableString("locale") ?: sdk.config.locale
        val captchaProvider = req.optNullableString("captcha_provider") ?: req.optNullableString("captchaProvider")
        val captchaToken = req.optNullableString("captcha_token") ?: req.optNullableString("captchaToken")
        val deviceProof = req.optNullableString("device_proof") ?: req.optNullableString("deviceProof")
        val deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId")
        val session = sdk.auth.loginGuest(
            deviceIdHash = deviceIdHash,
            locale = locale,
            captchaProvider = captchaProvider,
            captchaToken = captchaToken,
            deviceProof = deviceProof,
            deviceId = deviceId
        )
        OgsContractValidator.sessionToJson(session)
    }

    @JvmStatic
    fun loginGuestJson(deviceIdHash: String, locale: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val session = sdk.auth.loginGuest(deviceIdHash, locale.ifBlank { sdk.config.locale })
        OgsContractValidator.sessionToJson(session)
    }

    @JvmStatic
    fun loginOidcJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val provider = req.optNullableString("provider")
            ?: throw OgsValidationException("provider is required.")
        val idToken = req.optNullableString("id_token")
            ?: req.optNullableString("idToken")
            ?: throw OgsValidationException("id_token is required.")
        val nonce = req.optNullableString("nonce")
        val displayName = req.optNullableString("display_name") ?: req.optNullableString("displayName")
        val deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId")
        val deviceProof = req.optNullableString("device_proof") ?: req.optNullableString("deviceProof")
        val session = sdk.auth.loginOidc(provider, idToken, nonce, displayName, deviceId, deviceProof)
        OgsContractValidator.sessionToJson(session)
    }

    @JvmStatic
    fun loginOidcJson(provider: String, idToken: String, nonce: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val session = sdk.auth.loginOidc(provider, idToken, nonce.ifBlank { null })
        OgsContractValidator.sessionToJson(session)
    }

    @JvmStatic
    fun loginWithPartnerJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val partnerSlug = req.optNullableString("partner_slug")
            ?: req.optNullableString("partnerSlug")
            ?: throw OgsValidationException("partner_slug is required.")
        val session = sdk.auth.loginWithPartner(
            partnerSlug = partnerSlug,
            token = req.optNullableString("token"),
            partnerUid = req.optNullableString("partner_uid") ?: req.optNullableString("partnerUid"),
            timestamp = if (req.has("timestamp") && !req.isNull("timestamp")) req.getLong("timestamp") else null,
            nonce = req.optNullableString("nonce"),
            signature = req.optNullableString("signature"),
            deviceIdHash = req.optNullableString("device_id_hash") ?: req.optNullableString("deviceIdHash"),
            displayName = req.optNullableString("display_name") ?: req.optNullableString("displayName"),
            captchaProvider = req.optNullableString("captcha_provider") ?: req.optNullableString("captchaProvider"),
            captchaToken = req.optNullableString("captcha_token") ?: req.optNullableString("captchaToken"),
            deviceProof = req.optNullableString("device_proof") ?: req.optNullableString("deviceProof"),
            deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId")
        )
        OgsContractValidator.sessionToJson(session)
    }

    @JvmStatic
    fun refreshTokenJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val trimmed = requestJson.trim()
        val tokenOverride = if (trimmed.startsWith("{")) {
            val req = parseObject(trimmed)
            req.optNullableString("refresh_token") ?: req.optNullableString("refreshToken")
        } else {
            trimmed.ifEmpty { null }
        }
        val session = sdk.auth.refreshToken(tokenOverride)
        OgsContractValidator.sessionToJson(session)
    }

    @JvmStatic
    fun upsertRoleJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val role = OgsPlayerRole(
            appId = req.optNullableString("app_id") ?: sdk.config.appId,
            serverId = req.optSafeString("server_id", "default"),
            serverName = req.optSafeString("server_name", ""),
            roleId = req.getString("role_id"),
            roleName = req.optSafeString("role_name", ""),
            roleLevel = req.getInt("role_level"),
            vipLevel = if (req.has("vip_level") && !req.isNull("vip_level")) req.getInt("vip_level") else null
        )
        val recorded = sdk.auth.upsertPlayerRole(role)
        JSONObject().put("recorded", recorded)
    }

    @JvmStatic
    fun upsertPlayerRoleJson(roleReportJson: String): String = upsertRoleJson(roleReportJson)

    @JvmStatic
    fun passkeyRegisterBeginJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val label = req.optNullableString("label")
        sdk.auth.passkeyRegisterBegin(label).toJson()
    }

    @JvmStatic
    fun passkeyRegisterFinishJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val finishReq = parsePasskeyFinishRequest(req)
        sdk.auth.passkeyRegisterFinish(finishReq).toJson()
    }

    @JvmStatic
    fun passkeyLoginBeginJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val username = req.optNullableString("username")
        sdk.auth.passkeyLoginBegin(username).toJson()
    }

    @JvmStatic
    fun passkeyLoginFinishJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val finishReq = parsePasskeyFinishRequest(req)
        val session = sdk.auth.passkeyLoginFinish(finishReq)
        OgsContractValidator.sessionToJson(session)
    }

    // ------------------------------------------------------------------------
    // 3. Config & Manifest
    // ------------------------------------------------------------------------

    @JvmStatic
    fun fetchRuntimeConfigJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val trimmed = requestJson.trim()
        val locale: String
        val platform: String
        if (trimmed.startsWith("{")) {
            val req = parseObject(trimmed)
            locale = req.optNullableString("locale") ?: sdk.config.locale
            platform = req.optNullableString("platform") ?: "ANDROID"
        } else {
            locale = trimmed.ifEmpty { sdk.config.locale }
            platform = "ANDROID"
        }
        val res = sdk.manifest.fetchRuntimeConfig(platform = platform, locale = locale)
        res.data.toJson()
    }

    @JvmStatic
    fun fetchManifestJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val gameSlug = req.optNullableString("game_slug")
            ?: req.optNullableString("gameSlug")
            ?: throw OgsValidationException("game_slug is required.")
        val locale = req.optNullableString("locale") ?: sdk.config.locale
        val platform = req.optNullableString("platform") ?: "ANDROID"
        val cachedETag = req.optNullableString("cached_etag") ?: req.optNullableString("cachedETag")
        val res = sdk.manifest.fetchManifest(
            gameSlug = gameSlug,
            locale = locale,
            platform = platform,
            cachedETag = cachedETag
        )
        res.data.toJson()
    }

    @JvmStatic
    fun fetchManifestJson(gameSlug: String, locale: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val res = sdk.manifest.fetchManifest(gameSlug = gameSlug, locale = locale.ifBlank { sdk.config.locale })
        res.data.toJson()
    }

    // ------------------------------------------------------------------------
    // 4. Billing & Ads
    // ------------------------------------------------------------------------

    @JvmStatic
    fun getCheckoutSheetJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val skuId = req.getString("sku_id")
        val countryCode = req.getString("country_code")
        val scope = OgsTargetScope.fromJson(req.optJSONObject("target_scope"))
        sdk.billing.getCheckoutSheet(skuId = skuId, countryCode = countryCode, targetScope = scope).toJson()
    }

    @JvmStatic
    fun createOrderJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val skuId = req.getString("sku_id")
        val provider = req.getString("provider")
        val idempotencyKey = req.optNullableString("idempotency_key")
            ?: req.optNullableString("idempotencyKey")
            ?: throw OgsValidationException("idempotency_key is required.")
        val scope = OgsTargetScope.fromJson(req.optJSONObject("target_scope"))
        val outOrderNo = req.optNullableString("out_order_no")
        val returnUrl = req.optNullableString("return_url")
        sdk.billing.createOrder(
            skuId = skuId,
            provider = provider,
            idempotencyKey = idempotencyKey,
            targetScope = scope,
            outOrderNo = outOrderNo,
            returnUrl = returnUrl
        ).toJson()
    }

    @JvmStatic
    fun verifyIapJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val idempotencyKey = req.optNullableString("idempotency_key")
            ?: req.optNullableString("idempotencyKey")
            ?: throw OgsValidationException("idempotency_key is required.")
        verifyIapInternal(req, idempotencyKey)
    }

    @JvmStatic
    fun verifyIapJson(requestJson: String, idempotencyKey: String): String = runEnvelope {
        val req = parseObject(requestJson)
        verifyIapInternal(req, idempotencyKey)
    }

    @JvmStatic
    fun createAdIntentJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val placementId = req.getString("placement_id")
        val scope = OgsTargetScope.fromJson(req.optJSONObject("target_scope"))
        sdk.ads.createAdIntent(placementId = placementId, targetScope = scope).toJson()
    }

    // ------------------------------------------------------------------------
    // 5. OTA Hot Update Lifecycle
    // ------------------------------------------------------------------------

    @JvmStatic
    fun otaCheckForUpdateJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val checkReq = OgsOtaCheckRequest(
            platform = req.optSafeString("platform", "unity_android"),
            channel = req.optSafeString("channel", "prod"),
            bundleType = req.optSafeString("bundle_type", "UNITY_ADDRESSABLES"),
            nativeVersion = req.optNullableString("native_version") ?: sdk.config.version,
            bundleVersion = req.optNullableString("bundle_version") ?: sdk.ota.watchdog.activeVersion,
            deviceId = req.optNullableString("device_id"),
            openid = req.optNullableString("openid"),
            deviceIdHash = req.optNullableString("device_id_hash"),
            compatLegacyMobile = req.optBoolean("compat_legacy_mobile", false),
            requireSignature = req.optBoolean("require_signature", false),
            keyIdFallback = req.optNullableString("key_id_fallback"),
            gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug")
        )
        when (val result = sdk.ota.checkForUpdate(checkReq)) {
            is OgsOtaCheckResult.UpToDate -> JSONObject().apply {
                put("status", "UP_TO_DATE")
                put("signature_verified", false)
            }
            is OgsOtaCheckResult.ForceStoreUpdate -> JSONObject().apply {
                put("status", "FORCE_STORE_UPDATE")
                put("store_url", result.storeUrl)
                put("manifest", result.manifest.toJson())
                put("signature_verified", result.signatureVerified)
            }
            is OgsOtaCheckResult.UpdateAvailable -> JSONObject().apply {
                put("status", "UPDATE_AVAILABLE")
                put("manifest", result.manifest.toJson())
                put("signature_verified", result.signatureVerified)
            }
        }
    }

    @JvmStatic
    fun otaDownloadUpdateJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val manifestObj = req.optJSONObject("manifest") ?: req
        val manifest = OgsOtaClient.parseCanonicalManifest(manifestObj)
        val maxRetries = req.optInt("max_retries", 3)

        val destPath = req.optNullableString("destination_path")
        val destFile = if (destPath != null) {
            File(destPath)
        } else {
            val cacheDir = sdk.config.otaCacheDir
                ?: resolveApplicationContext()?.cacheDir?.let { File(it, "ogs_ota") }
                ?: File(System.getProperty("java.io.tmpdir"), "ogs_ota_bridge")
            cacheDir.mkdirs()
            val safeReleaseId = manifest.releaseId.replace(Regex("[^A-Za-z0-9._-]"), "_")
            File(cacheDir, "${safeReleaseId}.bundle")
        }

        val downloaded = sdk.ota.downloadBundleToFile(
            manifest = manifest,
            destinationFile = destFile,
            maxRetries = maxRetries
        )
        downloadedFilesByRelease[manifest.releaseId] = downloaded.file
        JSONObject().apply {
            put("release_id", manifest.releaseId)
            put("version", manifest.version)
            put("file_path", downloaded.file.absolutePath)
            put("sha256", downloaded.sha256)
            put("size_bytes", downloaded.file.length())
            put("resumed_from_bytes", downloaded.resumedFromBytes)
        }
    }

    @JvmStatic
    fun otaApplyUpdateJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val manifestObj = req.optJSONObject("manifest") ?: req
        val manifest = OgsOtaClient.parseCanonicalManifest(manifestObj)
        val filePath = req.optNullableString("file_path")
            ?: downloadedFilesByRelease[manifest.releaseId]?.absolutePath
            ?: throw OgsValidationException("file_path is required (or call otaDownloadUpdateJson first).")
        val bundleFile = File(filePath)
        val handler = otaApplyHandler ?: throw OgsOtaVerificationException(
            "OTA_APPLY_HANDLER_NOT_CONFIGURED",
            "No native OTA apply handler is registered on OgsUnityBridge. Call OgsUnityBridge.setOtaApplyHandler(...) first."
        )
        when (val result = sdk.ota.applyUpdateFromFile(manifest, bundleFile, handler)) {
            is OgsOtaApplyResult.Applied -> JSONObject().apply {
                put("status", "APPLIED")
                put("version", result.version)
            }
            is OgsOtaApplyResult.Deferred -> JSONObject().apply {
                put("status", "DEFERRED")
                put("version", result.version)
                put("reason", result.reason)
            }
        }
    }

    @JvmStatic
    fun otaMarkReadyJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val res = sdk.ota.markReady()
        JSONObject().apply {
            put("confirmed", res.confirmed)
            put("confirmed_version", res.confirmedVersion)
            put("elapsed_ms", res.elapsedMs)
        }
    }

    @JvmStatic
    fun otaMarkReady() {
        runEnvelope {
            val sdk = OgsSdk.shared()
            sdk.ota.markReady()
            JSONObject()
        }
    }

    @JvmStatic
    fun otaSetApplyBlockedJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        if (!req.has("blocked") || req.isNull("blocked")) {
            throw OgsValidationException("blocked boolean field is required.")
        }
        val blocked = req.getBoolean("blocked")
        sdk.ota.setApplyBlocked(blocked)
        JSONObject().put("blocked", sdk.ota.isApplyBlocked())
    }

    @JvmStatic
    fun otaSetApplyBlocked(blocked: Boolean) {
        runEnvelope {
            val sdk = OgsSdk.shared()
            sdk.ota.setApplyBlocked(blocked)
            JSONObject()
        }
    }

    @JvmStatic
    fun otaReportTelemetryJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val event = OgsOtaTelemetryEvent(
            tenantId = req.optNullableString("tenant_id") ?: sdk.config.tenantId,
            appId = req.optNullableString("app_id") ?: sdk.config.appId,
            platform = req.optSafeString("platform", "unity_android"),
            channel = req.optSafeString("channel", "prod"),
            bundleType = req.optSafeString("bundle_type", "UNITY_ADDRESSABLES"),
            buildProfile = req.optNullableString("build_profile") ?: sdk.buildProfile(),
            currentVersion = req.optNullableString("current_version") ?: sdk.ota.watchdog.activeVersion,
            nativeVersion = req.optNullableString("native_version") ?: sdk.config.version,
            event = req.getString("event"),
            releaseId = req.optNullableString("release_id"),
            targetVersion = req.optNullableString("target_version"),
            errorCode = req.optNullableString("error_code"),
            rollbackReason = req.optNullableString("rollback_reason"),
            watchdogElapsedMs = if (req.has("watchdog_elapsed_ms") && !req.isNull("watchdog_elapsed_ms")) {
                req.getLong("watchdog_elapsed_ms")
            } else null,
            deviceIdHash = req.optNullableString("device_id_hash")
        )
        val accepted = sdk.ota.reportTelemetry(event)
        JSONObject().put("accepted", accepted)
    }

    // ------------------------------------------------------------------------
    // 6. Profile Method Dispatch (Strict STORE_SAFE Allowlist, Fail-Closed)
    // ------------------------------------------------------------------------

    @JvmStatic
    fun invokeProfileMethodJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val methodName = req.optNullableString("method_name")
            ?: req.optNullableString("methodName")
            ?: throw OgsValidationException("method_name is required.")
        val payloadObj = req.optJSONObject("payload")
        val payloadJson = payloadObj?.toString()
            ?: req.optNullableString("payload_json")
            ?: "{}"
        val idempotencyKey = req.optNullableString("idempotency_key")
            ?: req.optNullableString("idempotencyKey")
        invokeProfileMethodInternal(methodName, payloadJson, idempotencyKey)
    }

    @JvmStatic
    fun invokeProfileMethodJson(methodName: String, payloadJson: String, idempotencyKey: String): String =
        runEnvelope {
            invokeProfileMethodInternal(methodName, payloadJson, idempotencyKey.ifBlank { null })
        }

    // ------------------------------------------------------------------------
    // Internal Helpers
    // ------------------------------------------------------------------------

    private fun initializeInternal(req: JSONObject, requestedProfile: String?): JSONObject {
        val appId = req.optNullableString("app_id")
            ?: req.optNullableString("appId")
            ?: req.optNullableString("AppId")
            ?: throw OgsValidationException("app_id is required.")
        val version = req.optNullableString("version")
            ?: req.optNullableString("Version")
            ?: throw OgsValidationException("version is required.")
        val tenantId = req.optNullableString("tenant_id")
            ?: req.optNullableString("tenantId")
            ?: req.optNullableString("TenantId")
            ?: ""
        val tenantHint = req.optNullableString("tenant_hint")
            ?: req.optNullableString("tenantHint")
            ?: req.optNullableString("TenantHint")
            ?: ""
        val locale = req.optNullableString("locale")
            ?: req.optNullableString("Locale")
            ?: "en"
        val baseUrl = req.optNullableString("base_url")
            ?: req.optNullableString("baseUrl")
            ?: req.optNullableString("BaseUrl")
            ?: "https://api.ogs.example.com"
        val appKey = req.optNullableString("app_key")
            ?: req.optNullableString("appKey")
            ?: req.optNullableString("AppKey")
            ?: ""
        val timeoutMs = when {
            req.has("timeout_ms") && !req.isNull("timeout_ms") -> req.getInt("timeout_ms")
            req.has("timeoutMs") && !req.isNull("timeoutMs") -> req.getInt("timeoutMs")
            req.has("TimeoutMs") && !req.isNull("TimeoutMs") -> req.getInt("TimeoutMs")
            else -> 10_000
        }
        val allowInsecureLocalhost = req.optBoolean("allow_insecure_localhost", false) ||
            req.optBoolean("allowInsecureLocalhost", false)
        val initialBundleVersion = req.optNullableString("initial_bundle_version")
            ?: req.optNullableString("initialBundleVersion")
            ?: version
        val otaWatchdogTimeoutMs = when {
            req.has("ota_watchdog_timeout_ms") && !req.isNull("ota_watchdog_timeout_ms") ->
                req.getLong("ota_watchdog_timeout_ms")
            req.has("otaWatchdogTimeoutMs") && !req.isNull("otaWatchdogTimeoutMs") ->
                req.getLong("otaWatchdogTimeoutMs")
            else -> OgsOtaWatchdog.DEFAULT_TIMEOUT_MS
        }
        val otaDefaultPubKey = req.optNullableString("ota_default_public_key_b64")
            ?: req.optNullableString("otaDefaultPublicKeyB64")
        val otaKeys = LinkedHashMap<String, String>()
        val keysObj = req.optJSONObject("ota_public_keys") ?: req.optJSONObject("otaPublicKeys")
        if (keysObj != null) {
            val iter = keysObj.keys()
            while (iter.hasNext()) {
                val k = iter.next()
                val v = keysObj.optNullableString(k)
                if (v != null) otaKeys[k] = v
            }
        }

        val bridge = resolveCompiledBillingBridge()
        if (requestedProfile != null && requestedProfile != bridge.buildProfile()) {
            throw OgsPolicyException(
                "Requested build_profile '$requestedProfile' does not match compiled flavor '${bridge.buildProfile()}'."
            )
        }

        val deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId")
        val gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug") ?: ""

        val config = OgsConfig(
            appId = appId,
            tenantHint = tenantHint,
            locale = locale,
            version = version,
            baseUrl = baseUrl,
            appKey = appKey,
            tenantId = tenantId,
            timeoutMs = timeoutMs,
            otaPublicKeys = otaKeys,
            otaDefaultPublicKeyB64 = otaDefaultPubKey,
            otaWatchdogTimeoutMs = otaWatchdogTimeoutMs,
            allowInsecureLocalhost = allowInsecureLocalhost,
            initialBundleVersion = initialBundleVersion,
            otaStateStore = otaStateStoreOverride,
            deviceId = deviceId,
            gameSlug = gameSlug
        )

        val sdk = OgsSdk.initialize(
            config = config,
            billingBridge = bridge,
            transport = transportOverride ?: OgsUrlConnectionTransport(config.timeoutMs),
            binaryTransport = binaryTransportOverride ?: OgsUrlConnectionBinaryTransport(config.timeoutMs),
            otaStateStore = otaStateStoreOverride,
            context = resolveApplicationContext()
        )

        return JSONObject().apply {
            put("initialized", true)
            put("app_id", sdk.config.appId)
            put("build_profile", sdk.buildProfile())
            put("allowed_providers", JSONArray(sdk.allowedProviders()))
            put("allowed_ota_bundle_types", JSONArray(sdk.allowedOtaBundleTypes()))
        }
    }

    private fun verifyIapInternal(req: JSONObject, idempotencyKey: String): JSONObject {
        val sdk = OgsSdk.shared()
        val verifyReq = OgsIapVerifyRequest(
            provider = req.getString("provider"),
            skuId = req.getString("sku_id"),
            productId = req.getString("product_id"),
            purchaseToken = req.optNullableString("purchase_token"),
            signedTransactionJws = req.optNullableString("signed_transaction_jws"),
            targetScope = OgsTargetScope.fromJson(req.optJSONObject("target_scope")),
            outOrderNo = req.optNullableString("out_order_no"),
            extrasParams = req.optNullableString("extras_params")
        )
        return sdk.billing.verifyIap(verifyReq, idempotencyKey).toJson()
    }

    private fun invokeProfileMethodInternal(
        methodName: String,
        payloadJson: String,
        idempotencyKey: String?
    ): JSONObject {
        val sdk = OgsSdk.shared()
        when (methodName) {
            "get_build_profile" -> return JSONObject().put("build_profile", sdk.buildProfile())
            "get_allowed_providers" -> return JSONObject().put("providers", JSONArray(sdk.allowedProviders()))
            "get_allowed_ota_bundle_types" -> return JSONObject().put(
                "bundle_types",
                JSONArray(sdk.allowedOtaBundleTypes())
            )
            "fetch_jwks" -> return sdk.auth.fetchJwks().toJson()
        }
        if (sdk.buildProfile() == "STORE_SAFE") {
            throw OgsPolicyException(
                "Profile method '$methodName' is forbidden under STORE_SAFE allowlist."
            )
        }
        return try {
            val dispatcherCls = Class.forName("com.ogsstudio.sdk.profile.OgsFlavorProfileDispatcher")
            val invokeMethod = dispatcherCls.getMethod(
                "invokeProfileMethod",
                OgsSdk::class.java,
                String::class.java,
                String::class.java,
                String::class.java
            )
            invokeMethod.invoke(null, sdk, methodName, payloadJson, idempotencyKey) as JSONObject
        } catch (ite: java.lang.reflect.InvocationTargetException) {
            throw (ite.targetException ?: ite)
        } catch (_: ClassNotFoundException) {
            sdk.billingBridge.invokeProfileMethod(sdk, methodName, payloadJson, idempotencyKey)
        }
    }

    // ------------------------------------------------------------------------
    // Wave 6B Security, Account Lifecycle, ALTCHA & Telemetry JNI Methods
    // ------------------------------------------------------------------------

    @JvmStatic
    fun logoutJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val rt = req.optNullableString("refresh_token") ?: req.optNullableString("refreshToken")
        JSONObject().put("revoked", sdk.auth.logout(rt))
    }

    @JvmStatic
    fun logoutAllJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val stepUp = req.optNullableString("step_up_token") ?: req.optNullableString("stepUpToken")
        sdk.auth.logoutAll(stepUp).toJson()
    }

    @JvmStatic
    fun deleteAccountJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val reason = req.optNullableString("reason")
        val stepUp = req.optNullableString("step_up_token") ?: req.optNullableString("stepUpToken")
        sdk.auth.deleteAccount(reason, stepUp).toJson()
    }

    @JvmStatic
    fun listSessionsJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val arr = JSONArray()
        for (s in sdk.auth.listSessions()) arr.put(s.toJson())
        JSONObject().put("sessions", arr)
    }

    @JvmStatic
    fun enrollTotpJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        sdk.auth.enrollTotp(
            issuer = req.optNullableString("issuer"),
            stepUpToken = req.optNullableString("step_up_token") ?: req.optNullableString("stepUpToken")
        ).toJson()
    }

    @JvmStatic
    fun activateTotpJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        sdk.auth.activateTotp(req.getString("code")).toJson()
    }

    @JvmStatic
    fun disableTotpJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val stepUp = req.optNullableString("step_up_token") ?: req.optNullableString("stepUpToken") ?: ""
        JSONObject().put("disabled", sdk.auth.disableTotp(stepUp))
    }

    @JvmStatic
    fun regenerateRecoveryCodesJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val stepUp = req.optNullableString("step_up_token") ?: req.optNullableString("stepUpToken") ?: ""
        JSONObject().put("recovery_codes", JSONArray(sdk.auth.regenerateRecoveryCodes(stepUp)))
    }

    @JvmStatic
    fun verifyStepUpJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        sdk.auth.verifyStepUp(
            OgsStepUpVerifyRequest(
                challengeId = req.optSafeString("challenge_id", req.optSafeString("challengeId", "")),
                method = req.optSafeString("method", "totp"),
                code = req.optNullableString("code"),
                recoveryCode = req.optNullableString("recovery_code") ?: req.optNullableString("recoveryCode"),
                passkeyChallengeId = req.optNullableString("passkey_challenge_id"),
                passkeyCredentialJson = req.optJSONObject("passkey_credential")?.toString()
            )
        ).toJson()
    }

    @JvmStatic
    fun trustDeviceJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        sdk.auth.trustDevice(
            deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId"),
            deviceName = req.optNullableString("device_name") ?: req.optNullableString("deviceName"),
            platform = req.optNullableString("platform") ?: "ANDROID",
            trustDays = if (req.has("trust_days") && !req.isNull("trust_days")) req.getInt("trust_days") else null,
            stepUpToken = req.optNullableString("step_up_token") ?: req.optNullableString("stepUpToken")
        ).toJson()
    }

    @JvmStatic
    fun listDevicesJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val arr = JSONArray()
        for (d in sdk.auth.listDevices()) arr.put(d.toJson())
        JSONObject().put("devices", arr)
    }

    @JvmStatic
    fun revokeDeviceJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val devId = req.optNullableString("device_id") ?: req.optNullableString("deviceId") ?: ""
        val stepUp = req.optNullableString("step_up_token") ?: req.optNullableString("stepUpToken")
        sdk.auth.revokeDevice(devId, stepUp).toJson()
    }

    @JvmStatic
    fun signDeviceProofJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val nonce = req.getString("nonce")
        val proof = sdk.auth.signDeviceProof(
            nonce = nonce,
            tenantId = req.optNullableString("tenant_id") ?: req.optNullableString("tenantId"),
            deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId")
        )
        JSONObject().put("device_proof", proof)
    }

    @JvmStatic
    fun fetchCaptchaChallengeJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        sdk.auth.fetchCaptchaChallenge(
            action = req.optSafeString("action", "login"),
            tenantId = req.optNullableString("tenant_id") ?: req.optNullableString("tenantId")
        ).toJson()
    }

    @JvmStatic
    fun solveAltchaJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val sol = OgsAltchaSolver.solve(OgsAltchaChallenge.fromJson(req))
        JSONObject().put("token", sol.token).put("number", sol.number)
    }

    @JvmStatic
    fun trackEventJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val event = req.getString("event")
        val propsObj = req.optJSONObject("props")
        val props = LinkedHashMap<String, Any?>()
        if (propsObj != null) {
            val keys = propsObj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                props[k] = propsObj.opt(k)
            }
        }
        val tracked = sdk.telemetry.track(event, props) != null
        JSONObject().put("tracked", tracked)
    }

    // ------------------------------------------------------------------------
    // Wave 7B Game Services JNI Methods
    // ------------------------------------------------------------------------

    @JvmStatic
    fun getProfileJson(requestJson: String): String = runEnvelope {
        OgsSdk.shared().players.getProfile().toJson()
    }

    @JvmStatic
    fun updateProfileJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val avatarUrl = when {
            req.has("avatar_url") && !req.isNull("avatar_url") -> req.getString("avatar_url")
            req.has("avatarUrl") && !req.isNull("avatarUrl") -> req.getString("avatarUrl")
            else -> null
        }
        OgsSdk.shared().players.updateProfile(
            OgsUpdateProfileRequest(
                displayName = req.optNullableString("display_name") ?: req.optNullableString("displayName"),
                avatarUrl = avatarUrl,
                locale = req.optNullableString("locale"),
                metadataJson = req.optJSONObject("metadata")?.toString()
            )
        ).toJson()
    }

    @JvmStatic
    fun listRolesJson(requestJson: String): String = runEnvelope {
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val serverId = req.optNullableString("server_id") ?: req.optNullableString("serverId")
        OgsSdk.shared().players.listRoles(serverId).toJson()
    }

    @JvmStatic
    fun savesListJson(requestJson: String): String = runEnvelope {
        val arr = JSONArray()
        for (s in OgsSdk.shared().saves.list()) arr.put(s.toJson())
        JSONObject().put("slots", arr)
    }

    @JvmStatic
    fun savesGetJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val slotKey = req.optNullableString("slot_key") ?: req.optNullableString("slotKey")
            ?: throw OgsValidationException("slot_key is required.")
        OgsSdk.shared().saves.get(slotKey).toJson()
    }

    @JvmStatic
    fun savesPutJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val slotKey = req.optNullableString("slot_key") ?: req.optNullableString("slotKey")
            ?: throw OgsValidationException("slot_key is required.")
        val payloadStr = req.optNullableString("payload_json")
            ?: req.optJSONObject("payload")?.toString()
            ?: throw OgsValidationException("payload JSON object is required.")
        val expRev = when {
            req.has("expected_revision") && !req.isNull("expected_revision") -> req.getLong("expected_revision")
            req.has("expectedRevision") && !req.isNull("expectedRevision") -> req.getLong("expectedRevision")
            else -> null
        }
        OgsSdk.shared().saves.put(slotKey, payloadStr, expRev).toJson()
    }

    @JvmStatic
    fun savesDeleteJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val slotKey = req.optNullableString("slot_key") ?: req.optNullableString("slotKey")
            ?: throw OgsValidationException("slot_key is required.")
        OgsSdk.shared().saves.delete(slotKey)
        JSONObject().put("deleted", true)
    }

    @JvmStatic
    fun catalogListItemsJson(requestJson: String): String = runEnvelope {
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val locale = req.optNullableString("locale")
        val bp = req.optNullableString("build_profile") ?: req.optNullableString("buildProfile")
        OgsSdk.shared().catalog.listItems(locale, bp).toJson()
    }

    @JvmStatic
    fun liveopsGetOffersJson(requestJson: String): String = runEnvelope {
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val locale = req.optNullableString("locale")
        val bp = req.optNullableString("build_profile") ?: req.optNullableString("buildProfile")
        OgsSdk.shared().liveops.getOffers(locale, bp).toJson()
    }

    @JvmStatic
    fun liveopsClaimCheckinJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val day = req.getInt("day")
        val cycleKey = req.optNullableString("cycle_key") ?: req.optNullableString("cycleKey")
        OgsSdk.shared().liveops.claimCheckin(day, cycleKey).toJson()
    }

    @JvmStatic
    fun liveopsRedeemPromoJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        OgsSdk.shared().liveops.redeemPromo(req.getString("code")).toJson()
    }

    @JvmStatic
    fun mailListJson(requestJson: String): String = runEnvelope {
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val limit = if (req.has("limit") && !req.isNull("limit")) req.getInt("limit") else null
        val arr = JSONArray()
        for (m in OgsSdk.shared().mail.list(limit)) arr.put(m.toJson())
        JSONObject().put("items", arr)
    }

    @JvmStatic
    fun mailMarkReadJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val mailId = req.optNullableString("mail_id") ?: req.optNullableString("mailId")
            ?: throw OgsValidationException("mail_id is required.")
        OgsSdk.shared().mail.markRead(mailId).toJson()
    }

    @JvmStatic
    fun mailClaimJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val mailId = req.optNullableString("mail_id") ?: req.optNullableString("mailId")
            ?: throw OgsValidationException("mail_id is required.")
        OgsSdk.shared().mail.claim(mailId).toJson()
    }

    @JvmStatic
    fun leaderboardsSubmitJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val boardKey = req.optNullableString("board_key") ?: req.optNullableString("boardKey")
            ?: throw OgsValidationException("board_key is required.")
        val score = req.getLong("score")
        val durationSec = if (req.has("duration_sec")) req.getInt("duration_sec") else req.getInt("durationSec")
        OgsSdk.shared().leaderboards.submit(
            boardKey = boardKey,
            score = score,
            durationSec = durationSec,
            seasonId = req.optNullableString("season_id") ?: req.optNullableString("seasonId"),
            nonce = req.optNullableString("nonce"),
            proofHmac = req.optNullableString("proof_hmac") ?: req.optNullableString("proofHmac"),
            metadataJson = req.optJSONObject("metadata")?.toString()
        ).toJson()
    }

    @JvmStatic
    fun leaderboardsGetJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val boardKey = req.optNullableString("board_key") ?: req.optNullableString("boardKey")
            ?: throw OgsValidationException("board_key is required.")
        val season = req.optNullableString("season")
        val limit = if (req.has("limit") && !req.isNull("limit")) req.getInt("limit") else null
        val aroundMe = req.optBoolean("aroundMe", req.optBoolean("around_me", false))
        OgsSdk.shared().leaderboards.get(boardKey, season, limit, aroundMe).toJson()
    }

    @JvmStatic
    fun artGetActiveManifestJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        sdk.art.getActiveManifest(
            gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug"),
            locale = req.optNullableString("locale") ?: sdk.config.locale,
            platform = req.optNullableString("platform") ?: "ANDROID",
            cachedETag = req.optNullableString("cached_etag") ?: req.optNullableString("cachedETag")
        ).toJson()
    }

    @JvmStatic
    fun fontsGetLocaleFontJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        sdk.fonts.getLocaleFont(
            locale = req.optNullableString("locale") ?: sdk.config.locale,
            gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug"),
            platform = req.optNullableString("platform") ?: "ANDROID",
            cachedETag = req.optNullableString("cached_etag") ?: req.optNullableString("cachedETag")
        ).toJson()
    }

    @JvmStatic
    fun i18nLoadBundleJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        sdk.i18n.loadBundle(
            locale = req.optNullableString("locale") ?: sdk.config.locale,
            gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug"),
            platform = req.optNullableString("platform") ?: "ANDROID",
            cachedETag = req.optNullableString("cached_etag") ?: req.optNullableString("cachedETag")
        ).toJson()
    }

    @JvmStatic
    fun analyticsFlushJson(requestJson: String): String = runEnvelope {
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val sessionId = req.optNullableString("session_id") ?: req.optNullableString("sessionId")
        OgsSdk.shared().analytics.flush(sessionId).toJson()
    }

    @JvmStatic
    fun configGetPublicFlagsJson(requestJson: String): String = runEnvelope {
        val flags = OgsSdk.shared().config.getPublicFlags()
        val obj = JSONObject()
        for ((k, v) in flags) obj.put(k, OgsGameServicesParser.toJsonValue(v))
        JSONObject().put("flags", obj)
    }

    // ------------------------------------------------------------------------
    // 15. Multi-Release Lobby & Per-Game OTA
    // ------------------------------------------------------------------------

    @JvmStatic
    fun lobbyGetCatalogJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val platform = req.optNullableString("platform") ?: "UNITY_ANDROID"
        val locale = req.optNullableString("locale") ?: sdk.config.locale
        val cachedETag = req.optNullableString("cached_etag") ?: req.optNullableString("cachedETag")
        sdk.lobby.getCatalog(platform = platform, locale = locale, cachedETag = cachedETag).toJson()
    }

    @JvmStatic
    fun lobbyGetLaunchSpecJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug")
            ?: throw OgsValidationException("game_slug is required.")
        sdk.lobby.getLaunchSpec(
            gameSlug = gameSlug,
            platform = req.optNullableString("platform") ?: "UNITY_ANDROID",
            locale = req.optNullableString("locale") ?: sdk.config.locale,
            channel = req.optNullableString("channel"),
            bundleType = req.optNullableString("bundle_type") ?: req.optNullableString("bundleType"),
            bundleVersion = req.optNullableString("bundle_version") ?: req.optNullableString("bundleVersion"),
            nativeVersion = req.optNullableString("native_version") ?: req.optNullableString("nativeVersion"),
            deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId"),
            openid = req.optNullableString("openid")
        ).toJson()
    }

    @JvmStatic
    fun lobbyPrepareGameJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug")
            ?: throw OgsValidationException("game_slug is required.")
        sdk.lobby.prepareGame(
            gameSlug = gameSlug,
            platform = req.optNullableString("platform") ?: "UNITY_ANDROID",
            channel = req.optNullableString("channel") ?: "prod",
            bundleType = req.optNullableString("bundle_type") ?: req.optNullableString("bundleType") ?: "WEB_BUNDLE_ZIP",
            nativeVersion = req.optNullableString("native_version") ?: req.optNullableString("nativeVersion") ?: sdk.config.version,
            locale = req.optNullableString("locale") ?: sdk.config.locale,
            requireSignature = req.optBoolean("require_signature", req.optBoolean("requireSignature", true)),
            deviceId = req.optNullableString("device_id") ?: req.optNullableString("deviceId"),
            openid = req.optNullableString("openid")
        ).toJson()
    }

    @JvmStatic
    fun lobbyGetInstalledGamesJson(requestJson: String): String = runEnvelope {
        val games = OgsSdk.shared().lobby.getInstalledGames()
        val arr = JSONArray()
        for (g in games) arr.put(g.toJson())
        JSONObject().put("games", arr)
    }

    @JvmStatic
    fun lobbyClearGameCacheJson(requestJson: String): String = runEnvelope {
        val req = parseObject(requestJson)
        val gameSlug = req.optNullableString("game_slug") ?: req.optNullableString("gameSlug")
            ?: throw OgsValidationException("game_slug is required.")
        OgsSdk.shared().lobby.clearGameCache(gameSlug)
        JSONObject().put("cleared", true).put("game_slug", gameSlug)
    }

    private fun parsePasskeyFinishRequest(req: JSONObject): OgsPasskeyFinishRequest {
        val challengeId = req.getString("challenge_id")
        val credObj = req.optJSONObject("credential")
            ?: throw OgsValidationException("credential JSON object is required.")
        return OgsPasskeyFinishRequest(
            challengeId = challengeId,
            credentialJson = credObj.toString(),
            tenantId = req.optNullableString("tenant_id"),
            appId = req.optNullableString("app_id"),
            label = req.optNullableString("label")
        )
    }

    // ------------------------------------------------------------------------
    // Wave 10B-2 v2.1.0 Multi-CDN Assets JNI Methods
    // ------------------------------------------------------------------------

    @JvmStatic
    fun assetsListJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = if (requestJson.isBlank()) JSONObject() else parseObject(requestJson)
        val kind = req.optNullableString("kind") ?: req.optNullableString("asset_kind")
        val cursor = req.optNullableString("cursor")
        val limit = if (req.has("limit") && !req.isNull("limit")) req.getInt("limit") else null
        sdk.assets.listAssets(kind = kind, cursor = cursor, limit = limit).toJson()
    }

    @JvmStatic
    fun assetsResolveJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val assetId = req.optNullableString("asset_id") ?: req.optNullableString("assetId") ?: ""
        val ttl = if (req.has("ttl_seconds") && !req.isNull("ttl_seconds")) req.getInt("ttl_seconds") else null
        sdk.assets.resolveAsset(assetId = assetId, ttlSeconds = ttl).toJson()
    }

    @JvmStatic
    fun assetsDownloadJson(requestJson: String): String = runEnvelope {
        val sdk = OgsSdk.shared()
        val req = parseObject(requestJson)
        val assetId = req.optNullableString("asset_id") ?: req.optNullableString("assetId") ?: ""
        val ttl = if (req.has("ttl_seconds") && !req.isNull("ttl_seconds")) req.getInt("ttl_seconds") else null
        val resumeB64 = req.optNullableString("resume_bytes_b64") ?: req.optNullableString("resumeBytesB64")
        val resumeBytes = if (!resumeB64.isNullOrEmpty()) OgsBase64.decode(resumeB64) else null
        sdk.assets.downloadAsset(assetId = assetId, ttlSeconds = ttl, resumeBytes = resumeBytes).toJson()
    }

    private fun resolveCompiledBillingBridge(): OgsBillingBridge {
        billingBridgeOverride?.let { return it }
        return try {
            val cls = Class.forName("com.ogsstudio.sdk.profile.OgsFlavorProfileFactory")
            val method = cls.getMethod("createBillingBridge")
            method.invoke(null) as OgsBillingBridge
        } catch (_: Throwable) {
            DefaultStoreSafeBridge()
        }
    }

    private class DefaultStoreSafeBridge : OgsBillingBridge {
        override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
        override fun buildProfile(): String = "STORE_SAFE"
    }

    private fun parseObject(raw: String): JSONObject {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            throw OgsValidationException("JSON request payload must not be empty.")
        }
        return try {
            JSONObject(trimmed)
        } catch (e: Exception) {
            throw OgsValidationException("Malformed JSON request: ${e.message}")
        }
    }

    private fun runEnvelope(block: () -> Any): String {
        return try {
            val data = block()
            JSONObject().apply {
                put("ok", true)
                put("data", data)
            }.toString()
        } catch (e: OgsException) {
            JSONObject().apply {
                put("ok", false)
                put("error", JSONObject().apply {
                    put("code", e.code)
                    put("message", e.message)
                    put("http_status", e.httpStatus)
                    e.requestId?.let { put("request_id", it) }
                    if (e is OgsSaveConflictException) {
                        e.current?.let { put("current", it.toJson()) }
                    } else if (e is OgsStepUpRequiredException) {
                        put("challenge_id", e.challengeId)
                        put("scope", e.scope)
                        put("allowed_methods", JSONArray(e.allowedMethods))
                        put("expires_in", e.expiresIn)
                    } else if (e is OgsCaptchaRequiredException) {
                        put("provider", e.provider)
                        put("captcha_provider", e.provider)
                        put("risk_tier", e.riskTier)
                        e.challenge?.let { put("challenge", it.toJson()) }
                    }
                })
            }.toString()
        } catch (t: Throwable) {
            JSONObject().apply {
                put("ok", false)
                put("error", JSONObject().apply {
                    put("code", "OGS_INTERNAL_ERROR")
                    put("message", t.message ?: t.javaClass.simpleName)
                    put("http_status", 0)
                })
            }.toString()
        }
    }
}
