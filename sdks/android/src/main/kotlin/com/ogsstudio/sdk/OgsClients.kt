package com.ogsstudio.sdk

import android.content.Context
import org.json.JSONObject
import java.util.concurrent.Executor
import java.util.concurrent.Future

class OgsManifestClient @JvmOverloads constructor(
    private val config: OgsConfig,
    private val billingBridge: OgsBillingBridge,
    private val http: OgsHttpClient,
    private val configCacheStore: OgsConfigCacheStore? = config.configCacheStore
) {
    private val cacheKey = "runtime_cfg_${config.appId}_${billingBridge.buildProfile()}"
    private val lock = Any()
    @Volatile
    private var cachedRuntimeConfig: OgsRuntimeConfig? = null
    private val maintenanceListeners = mutableListOf<(OgsMaintenanceInfo) -> Unit>()
    private val forceUpdateListeners = mutableListOf<(String, String) -> Unit>()
    private val killSwitchListeners = mutableListOf<(String, String) -> Unit>()

    init {
        loadCachedRuntimeConfig()
    }

    fun onMaintenance(listener: (OgsMaintenanceInfo) -> Unit) {
        synchronized(lock) { maintenanceListeners.add(listener) }
    }

    fun onForceUpdate(listener: (minVersion: String, storeUrl: String) -> Unit) {
        synchronized(lock) { forceUpdateListeners.add(listener) }
    }

    fun onKillSwitch(listener: (module: String, reason: String) -> Unit) {
        synchronized(lock) { killSwitchListeners.add(listener) }
    }

    fun getCachedRuntimeConfig(): OgsRuntimeConfig? = cachedRuntimeConfig

    @JvmOverloads
    fun getFlagBool(key: String, defaultValue: Boolean = false): Boolean {
        val v = cachedRuntimeConfig?.featureFlags?.get(key) ?: return defaultValue
        return when (v) {
            is Boolean -> v
            is Number -> v.toInt() != 0
            is String -> when (v.lowercase()) {
                "true", "1" -> true
                "false", "0" -> false
                else -> defaultValue
            }
            else -> defaultValue
        }
    }

    @JvmOverloads
    fun getFlagString(key: String, defaultValue: String = ""): String {
        val v = cachedRuntimeConfig?.featureFlags?.get(key) ?: return defaultValue
        return v.toString()
    }

    @JvmOverloads
    fun getFlagInt(key: String, defaultValue: Int = 0): Int {
        val v = cachedRuntimeConfig?.featureFlags?.get(key) ?: return defaultValue
        return when (v) {
            is Number -> v.toInt()
            is String -> v.toIntOrNull() ?: defaultValue
            else -> defaultValue
        }
    }

    private fun parseRuntimeConfigJson(json: JSONObject): OgsRuntimeConfig {
        val policyObj = json.getJSONObject("paymentPolicy")
        val rawMethods = OgsContractValidator.jsonArrayToStringList(policyObj.getJSONArray("allowedMethods"))
        val filtered = OgsContractValidator.filterAllowedProviders(rawMethods, billingBridge.allowedStoreProviders())
        val urlsObj = json.getJSONObject("manifestUrls")
        val placementsArr = json.getJSONArray("adPlacements")
        val placements = mutableListOf<OgsAdPlacement>()
        for (i in 0 until placementsArr.length()) {
            val p = placementsArr.getJSONObject(i)
            placements += OgsAdPlacement(
                placementId = p.getString("placementId"),
                network = p.getString("network"),
                dailyCap = p.getInt("dailyCap")
            )
        }
        val flagsObj = json.getJSONObject("featureFlags")
        val flags = LinkedHashMap<String, Any>()
        val keys = flagsObj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            flags[k] = flagsObj.get(k)
        }
        return OgsRuntimeConfig(
            tenantId = json.getString("tenantId"),
            appId = json.getString("appId"),
            configHash = json.getString("configHash"),
            buildProfile = json.getString("buildProfile"),
            authMethods = OgsContractValidator.jsonArrayToStringList(json.getJSONArray("authMethods")),
            paymentPolicy = OgsPaymentPolicy(
                allowedMethods = filtered,
                walletOwnershipMode = policyObj.getString("walletOwnershipMode")
            ),
            adPlacements = placements,
            manifestUrls = OgsManifestUrls(
                i18n = urlsObj.getString("i18n"),
                fonts = urlsObj.getString("fonts"),
                art = urlsObj.getString("art"),
                audio = urlsObj.getString("audio")
            ),
            maintenance = json.getBoolean("maintenance"),
            minVersion = json.getString("minVersion"),
            forceUpdate = json.getBoolean("forceUpdate"),
            featureFlags = flags
        )
    }

    private fun loadCachedRuntimeConfig() {
        val raw = configCacheStore?.load(cacheKey) ?: return
        try {
            cachedRuntimeConfig = parseRuntimeConfigJson(JSONObject(raw))
        } catch (_: Exception) {
            // Ignore corrupt non-sensitive cache cleanly.
        }
    }

    private fun persistAndNotifyLiveOps(cfg: OgsRuntimeConfig) {
        cachedRuntimeConfig = cfg
        try {
            configCacheStore?.save(cacheKey, cfg.toJson().toString())
        } catch (_: Exception) {
            // Best-effort non-sensitive disk cache.
        }
        val (maintList, updateList, killList) = synchronized(lock) {
            Triple(maintenanceListeners.toList(), forceUpdateListeners.toList(), killSwitchListeners.toList())
        }
        if (cfg.maintenance) {
            val msg = cfg.featureFlags["maintenance_message"] as? String
            val info = OgsMaintenanceInfo(true, cfg.configHash, msg)
            for (l in maintList) l(info)
        }
        if (cfg.forceUpdate) {
            val storeUrl = (cfg.featureFlags["store_url"] as? String) ?: ""
            for (l in updateList) l(cfg.minVersion, storeUrl)
        }
        for ((k, v) in cfg.featureFlags) {
            if (k.startsWith("kill_switch.")) {
                val enabled = v == true || v == 1 || (v is String && v.equals("true", ignoreCase = true))
                if (enabled) {
                    val mod = k.removePrefix("kill_switch.")
                    val reason = (cfg.featureFlags["kill_switch_reason.$mod"] as? String) ?: "remote_kill_switch"
                    for (l in killList) l(mod, reason)
                }
            }
        }
    }

    @JvmOverloads
    fun fetchRuntimeConfig(
        platform: String = "ANDROID",
        locale: String = config.locale
    ): OgsCachedResult<OgsRuntimeConfig> {
        val result = http.getCachedJson(
            path = "/v1/runtime-config",
            query = mapOf(
                "appId" to config.appId,
                "tenantHint" to config.tenantHint.ifEmpty { null },
                "platform" to platform,
                "buildProfile" to billingBridge.buildProfile(),
                "version" to config.version,
                "locale" to locale
            ),
            parser = ::parseRuntimeConfigJson
        )
        persistAndNotifyLiveOps(result.data)
        return result
    }

    @JvmOverloads
    fun fetchManifest(
        gameSlug: String,
        locale: String = config.locale,
        platform: String = "ANDROID",
        cachedETag: String? = null
    ): OgsCachedResult<OgsGameManifest> {
        OgsContractValidator.validateGameSlug(gameSlug)
        val extra = if (!cachedETag.isNullOrEmpty()) mapOf("If-None-Match" to cachedETag) else emptyMap()
        return http.getCachedJson(
            path = "/v1/manifest/$gameSlug",
            query = mapOf(
                "tenant" to config.tenantHint.ifEmpty { config.tenantId.ifEmpty { null } },
                "appId" to config.appId,
                "buildProfile" to billingBridge.buildProfile(),
                "locale" to locale,
                "platform" to platform
            ),
            includeAppKey = true,
            extraHeaders = extra,
            parser = OgsContractValidator::parseGameManifest
        )
    }

    @JvmOverloads
    fun fetchGameManifest(
        gameSlug: String,
        cachedETag: String? = null,
        locale: String = config.locale,
        platform: String = "ANDROID"
    ): OgsCachedResult<OgsGameManifest> = fetchManifest(gameSlug, locale, platform, cachedETag)
}

class OgsAuthClient @JvmOverloads constructor(
    private val config: OgsConfig,
    private val http: OgsHttpClient,
    private val sessionStore: OgsSessionStore,
    val sessionClock: OgsMonotonicSessionClock = OgsMonotonicSessionClock(
        config.monotonicNowMs ?: { OgsMonotonicSessionClock.defaultMonotonicMs() }
    ),
    val refreshLock: OgsSingleFlightRefreshLock = OgsSingleFlightRefreshLock(),
    val trustedDeviceCrypto: OgsTrustedDeviceCrypto = OgsTrustedDeviceCrypto(),
    private val onKeystoreError: ((Throwable) -> Unit)? = null
) {
    private fun persistSession(session: OgsSession, boundDeviceId: String? = null): OgsSession {
        val resolvedDeviceId = boundDeviceId?.takeIf { it.isNotBlank() } ?: session.deviceId
        val stored = if (resolvedDeviceId != session.deviceId) {
            session.copy(deviceId = resolvedDeviceId)
        } else {
            session
        }
        sessionStore.set(stored)
        sessionClock.recordSessionIssued(stored.expiresIn)
        return stored
    }

    private fun extractDeviceIdFromProof(deviceProof: String?): String? {
        if (deviceProof.isNullOrBlank()) return null
        val parts = deviceProof.split(".")
        return if (parts.size == 4 && parts[0].isNotBlank()) parts[0] else null
    }

    private fun securityHeaders(
        stepUpToken: String? = null,
        captchaProvider: String? = null,
        captchaToken: String? = null,
        deviceProof: String? = null
    ): Map<String, String> {
        val h = LinkedHashMap<String, String>()
        if (!stepUpToken.isNullOrEmpty()) h["X-OGS-Step-Up-Token"] = stepUpToken
        if (!captchaProvider.isNullOrEmpty()) h["X-OGS-Captcha-Provider"] = captchaProvider
        if (!captchaToken.isNullOrEmpty()) h["X-OGS-Captcha-Token"] = captchaToken
        if (!deviceProof.isNullOrEmpty()) h["X-OGS-Device-Proof"] = deviceProof
        return h
    }

    fun fetchJwks(): OgsJwksDocument {
        val json = http.requestJson("GET", "/.well-known/jwks.json")
        val arr = json.getJSONArray("keys")
        val keys = mutableListOf<OgsJwkEd25519>()
        for (i in 0 until arr.length()) {
            val k = arr.getJSONObject(i)
            keys += OgsJwkEd25519(
                kty = k.getString("kty"),
                crv = k.getString("crv"),
                alg = k.getString("alg"),
                use = k.getString("use"),
                kid = k.getString("kid"),
                x = k.getString("x")
            )
        }
        return OgsJwksDocument(keys)
    }

    @JvmOverloads
    fun loginGuest(
        deviceIdHash: String,
        locale: String = config.locale,
        captchaProvider: String? = null,
        captchaToken: String? = null,
        deviceProof: String? = null,
        deviceId: String? = null
    ): OgsSession {
        if (deviceIdHash.length !in 16..128) {
            throw OgsValidationException("device_id_hash must be between 16 and 128 characters.")
        }
        if (config.tenantId.isEmpty()) {
            throw OgsValidationException("tenantId is required for guest login.")
        }
        val boundDeviceId = deviceId?.takeIf { it.isNotBlank() }
            ?: extractDeviceIdFromProof(deviceProof)
            ?: config.deviceId
        val body = JSONObject().apply {
            put("tenant_id", config.tenantId)
            put("app_id", config.appId)
            put("device_id_hash", deviceIdHash)
            boundDeviceId?.let { put("device_id", it) }
            put("locale", locale)
            captchaProvider?.let { put("captcha_provider", it) }
            captchaToken?.let { put("captcha_token", it) }
        }
        val session = OgsContractValidator.parseSession(
            http.requestJson(
                method = "POST",
                path = "/v1/auth/guest",
                body = body,
                extraHeaders = securityHeaders(
                    captchaProvider = captchaProvider,
                    captchaToken = captchaToken,
                    deviceProof = deviceProof
                )
            )
        )
        return persistSession(session, boundDeviceId)
    }

    @JvmOverloads
    fun loginOidc(
        provider: String,
        idToken: String,
        nonce: String? = null,
        displayName: String? = null,
        deviceId: String? = null,
        deviceProof: String? = null
    ): OgsSession {
        if (provider != "google" && provider != "apple") {
            throw OgsValidationException("OIDC provider must be 'google' or 'apple'.")
        }
        if (idToken.isEmpty() || config.tenantId.isEmpty()) {
            throw OgsValidationException("tenantId and id_token are required.")
        }
        val boundDeviceId = deviceId?.takeIf { it.isNotBlank() }
            ?: extractDeviceIdFromProof(deviceProof)
            ?: config.deviceId
        val body = JSONObject().apply {
            put("tenant_id", config.tenantId)
            put("app_id", config.appId)
            put("id_token", idToken)
            boundDeviceId?.let { put("device_id", it) }
            nonce?.let { put("nonce", it) }
            displayName?.let { put("display_name", it) }
        }
        val session = OgsContractValidator.parseSession(
            http.requestJson(
                method = "POST",
                path = "/v1/auth/oauth/$provider",
                body = body,
                extraHeaders = securityHeaders(deviceProof = deviceProof)
            )
        )
        return persistSession(session, boundDeviceId)
    }

    @JvmOverloads
    fun loginWithPartner(
        partnerSlug: String,
        token: String? = null,
        partnerUid: String? = null,
        timestamp: Long? = null,
        nonce: String? = null,
        signature: String? = null,
        deviceIdHash: String? = null,
        displayName: String? = null,
        captchaProvider: String? = null,
        captchaToken: String? = null,
        deviceProof: String? = null,
        deviceId: String? = null
    ): OgsSession {
        val slug = partnerSlug.trim()
        if (!Regex("^[a-z0-9_-]{2,48}$").matches(slug)) {
            throw OgsValidationException("partnerSlug must match ^[a-z0-9_-]{2,48}$.")
        }
        val boundDeviceId = deviceId?.takeIf { it.isNotBlank() }
            ?: extractDeviceIdFromProof(deviceProof)
            ?: config.deviceId
        val body = JSONObject().apply {
            put("partner_slug", slug)
            token?.let { put("token", it) }
            partnerUid?.let { put("partner_uid", it) }
            timestamp?.let { put("timestamp", it) }
            nonce?.let { put("nonce", it) }
            signature?.let { put("signature", it) }
            deviceIdHash?.let { put("device_id_hash", it) }
            displayName?.let { put("display_name", it) }
        }
        val session = OgsContractValidator.parseSession(
            http.requestJson(
                method = "POST",
                path = "/v1/auth/partner/exchange",
                body = body,
                includeAppKey = true,
                extraHeaders = securityHeaders(
                    captchaProvider = captchaProvider,
                    captchaToken = captchaToken,
                    deviceProof = deviceProof
                )
            )
        )
        return persistSession(session, boundDeviceId)
    }

    @JvmOverloads
    fun refreshToken(
        refreshTokenOverride: String? = null,
        deviceIdOverride: String? = null
    ): OgsSession = refreshLock.runSingleFlight {
        val current = sessionStore.get()
        val token = refreshTokenOverride ?: current?.refreshToken ?: ""
        if (token.length < 16) {
            throw OgsValidationException("Valid refresh_token (>= 16 chars) is required.")
        }
        val boundDeviceId = deviceIdOverride?.takeIf { it.isNotBlank() }
            ?: current?.deviceId?.takeIf { it.isNotBlank() }
            ?: config.deviceId
        val body = JSONObject().apply {
            put("refresh_token", token)
            boundDeviceId?.let { put("device_id", it) }
        }
        val session = OgsContractValidator.parseSession(
            http.requestJson(
                method = "POST",
                path = "/v1/auth/refresh",
                body = body,
                skipAutoRefresh = true,
                retrySafe = false
            )
        )
        persistSession(session, boundDeviceId)
    }

    // --- Wave 6B Session Lifecycle, 2FA/TOTP, Step-Up, Trusted Device & ALTCHA PoW ---

    @JvmOverloads
    fun logout(refreshTokenOverride: String? = null): Boolean {
        val current = sessionStore.get()
        val rt = refreshTokenOverride ?: current?.refreshToken
        val body = JSONObject().apply { rt?.let { put("refresh_token", it) } }
        return try {
            val json = http.requestJson(
                method = "POST",
                path = "/v1/auth/logout",
                body = body,
                authenticated = current != null,
                skipAutoRefresh = true
            )
            json.optBoolean("revoked", true)
        } finally {
            sessionStore.clear()
            sessionClock.clearSession()
        }
    }

    @JvmOverloads
    fun logoutAll(stepUpToken: String? = null): OgsLogoutAllResult {
        var keepSessionForStepUpRetry = false
        try {
            val json = http.requestJson(
                method = "POST",
                path = "/v1/auth/logout-all",
                body = JSONObject(),
                authenticated = true,
                extraHeaders = securityHeaders(stepUpToken = stepUpToken)
            )
            return OgsLogoutAllResult(
                revoked = json.optBoolean("revoked", true),
                revokedSessions = json.optInt("revoked_sessions", 0),
                sessionVersion = json.optLong("session_version", 0L)
            )
        } catch (e: Throwable) {
            if (e is OgsStepUpRequiredException ||
                (e is OgsException && (e.httpStatus == 403 || e.httpStatus == 428 || e.httpStatus == 429))
            ) {
                keepSessionForStepUpRetry = true
            }
            throw e
        } finally {
            if (!keepSessionForStepUpRetry) {
                sessionStore.clear()
                sessionClock.clearSession()
            }
        }
    }

    @JvmOverloads
    fun deleteAccount(reason: String? = null, stepUpToken: String? = null): OgsAccountDeleteResult {
        val body = JSONObject().apply { reason?.let { put("reason", it) } }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/account-delete",
            body = body,
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        sessionStore.clear()
        sessionClock.clearSession()
        return OgsAccountDeleteResult(
            deleted = json.optBoolean("deleted", true),
            sessionVersion = json.optLong("session_version", 0L)
        )
    }

    fun listSessions(): List<OgsSessionSummary> {
        val json = http.requestJson("GET", "/v1/auth/sessions", authenticated = true)
        val arr = json.getJSONArray("sessions")
        val out = ArrayList<OgsSessionSummary>(arr.length())
        for (i in 0 until arr.length()) {
            val s = arr.getJSONObject(i)
            out += OgsSessionSummary(
                familyId = s.getString("family_id"),
                deviceId = s.optNullableString("device_id"),
                platform = s.optNullableString("platform"),
                createdAt = s.getString("created_at"),
                lastUsedAt = s.getString("last_used_at"),
                current = s.optBoolean("current", false)
            )
        }
        return out
    }

    @JvmOverloads
    fun enrollTotp(issuer: String? = null, stepUpToken: String? = null): OgsTotpEnrollResult {
        val body = JSONObject().apply { issuer?.let { put("issuer", it) } }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/mfa/totp/enroll",
            body = body,
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        return OgsTotpEnrollResult(
            otpauthUri = json.getString("otpauth_uri"),
            secret = json.getString("secret"),
            issuer = json.getString("issuer"),
            accountName = json.getString("account_name"),
            digits = json.getInt("digits"),
            period = json.getInt("period")
        )
    }

    fun activateTotp(code: String): OgsTotpActivateResult {
        val trimmed = code.trim()
        if (trimmed.length < 6) throw OgsValidationException("6-digit TOTP code is required.")
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/mfa/totp/activate",
            body = JSONObject().put("code", trimmed),
            authenticated = true
        )
        return OgsTotpActivateResult(
            activated = json.getBoolean("activated"),
            recoveryCodes = OgsContractValidator.jsonArrayToStringList(json.getJSONArray("recovery_codes"))
        )
    }

    fun disableTotp(stepUpToken: String): Boolean {
        if (stepUpToken.isEmpty()) throw OgsValidationException("stepUpToken is required.")
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/mfa/totp/disable",
            body = JSONObject(),
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        return json.optBoolean("disabled", false)
    }

    fun regenerateRecoveryCodes(stepUpToken: String): List<String> {
        if (stepUpToken.isEmpty()) throw OgsValidationException("stepUpToken is required.")
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/mfa/recovery-codes/regenerate",
            body = JSONObject(),
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        return OgsContractValidator.jsonArrayToStringList(json.getJSONArray("recovery_codes"))
    }

    fun verifyStepUp(request: OgsStepUpVerifyRequest): OgsStepUpVerifyResult {
        if (request.challengeId.isBlank()) throw OgsValidationException("challenge_id is required.")
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/mfa/step-up/verify",
            body = request.toJson(),
            authenticated = true
        )
        return OgsStepUpVerifyResult(
            stepUpToken = json.getString("step_up_token"),
            scope = json.getString("scope"),
            expiresIn = json.getInt("expires_in")
        )
    }

    @JvmOverloads
    fun trustDevice(
        deviceId: String? = null,
        deviceName: String? = null,
        platform: String = "ANDROID",
        trustDays: Int? = null,
        stepUpToken: String? = null
    ): OgsTrustedDeviceSummary {
        val resolvedId = deviceId ?: config.deviceId ?: "and_${java.util.UUID.randomUUID().toString().replace("-", "").take(16)}"
        val jwk = trustedDeviceCrypto.getOrCreatePublicKeyJwk(resolvedId)
        val body = JSONObject().apply {
            put("device_id", resolvedId)
            put("public_key_jwk", jwk)
            deviceName?.let { put("device_name", it) }
            put("platform", platform)
            trustDays?.let { put("trust_days", it) }
        }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/devices/trust",
            body = body,
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        return OgsTrustedDeviceSummary(
            deviceId = json.getString("device_id"),
            deviceName = json.optNullableString("device_name"),
            platform = json.optNullableString("platform"),
            trustedUntil = json.getString("trusted_until"),
            lastUsedAt = json.optNullableString("last_used_at"),
            createdAt = json.getString("created_at")
        )
    }

    fun listDevices(): List<OgsTrustedDeviceSummary> {
        val json = http.requestJson("GET", "/v1/auth/devices", authenticated = true)
        val arr = json.getJSONArray("devices")
        val out = ArrayList<OgsTrustedDeviceSummary>(arr.length())
        for (i in 0 until arr.length()) {
            val d = arr.getJSONObject(i)
            out += OgsTrustedDeviceSummary(
                deviceId = d.getString("device_id"),
                deviceName = d.optNullableString("device_name"),
                platform = d.optNullableString("platform"),
                trustedUntil = d.getString("trusted_until"),
                lastUsedAt = d.optNullableString("last_used_at"),
                createdAt = d.getString("created_at")
            )
        }
        return out
    }

    @JvmOverloads
    fun revokeDevice(deviceId: String, stepUpToken: String? = null): OgsRevokeDeviceResult {
        if (deviceId.length < 8) throw OgsValidationException("device_id must be at least 8 characters.")
        val json = http.requestJson(
            method = "DELETE",
            path = "/v1/auth/devices/$deviceId",
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        try {
            trustedDeviceCrypto.deleteKey(deviceId)
        } catch (e: Throwable) {
            // Server-side revocation already succeeded; surface local Keystore cleanup error without masking success.
            onKeystoreError?.invoke(e)
        }
        return OgsRevokeDeviceResult(
            revoked = json.optBoolean("revoked", true),
            revokedSessions = json.optInt("revoked_sessions", 0)
        )
    }

    @JvmOverloads
    fun signDeviceProof(nonce: String, tenantId: String? = null, deviceId: String? = null): String {
        val tid = tenantId ?: config.tenantId
        val did = deviceId ?: config.deviceId
            ?: throw OgsValidationException("deviceId is required to sign X-OGS-Device-Proof.")
        return trustedDeviceCrypto.signDeviceProof(nonce, tid, did, sessionClock.estimatedServerUnixSec())
    }

    @JvmOverloads
    fun fetchCaptchaChallenge(action: String = "login", tenantId: String? = null): OgsAltchaChallenge {
        val json = http.requestJson(
            method = "GET",
            path = "/v1/auth/captcha/challenge",
            query = mapOf(
                "tenant_id" to (tenantId ?: config.tenantId.ifEmpty { null }),
                "action" to action
            )
        )
        return OgsAltchaChallenge.fromJson(json)
    }

    fun solveAltchaChallenge(challenge: OgsAltchaChallenge): OgsAltchaSolution =
        OgsAltchaSolver.solve(challenge)

    @JvmOverloads
    fun beginPasskeyRegister(label: String? = null, stepUpToken: String? = null): OgsPasskeyBeginResponse {
        if (label != null && label.length > 64) {
            throw OgsValidationException("Passkey label exceeds maximum length 64.")
        }
        val body = JSONObject().apply {
            label?.let { put("label", it) }
        }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/passkey/register/begin",
            body = body,
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        return OgsContractValidator.parsePasskeyBegin(json)
    }

    @JvmOverloads
    fun finishPasskeyRegister(request: OgsPasskeyFinishRequest, stepUpToken: String? = null): OgsPasskeySummary {
        val body = request.toJson(defaultTenantId = config.tenantId, defaultAppId = config.appId)
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/passkey/register/finish",
            body = body,
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        return OgsContractValidator.parsePasskeySummary(json)
    }

    @JvmOverloads
    fun beginPasskeyLogin(username: String? = null): OgsPasskeyBeginResponse {
        if (config.tenantId.isEmpty()) {
            throw OgsValidationException("tenantId is required for passkey login.")
        }
        val body = JSONObject().apply {
            put("tenant_id", config.tenantId)
            put("app_id", config.appId)
            username?.takeIf { it.isNotEmpty() }?.let { put("username", it) }
        }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/passkey/login/begin",
            body = body
        )
        return OgsContractValidator.parsePasskeyBegin(json)
    }

    @JvmOverloads
    fun finishPasskeyLogin(
        request: OgsPasskeyFinishRequest,
        deviceId: String? = null,
        deviceProof: String? = null
    ): OgsSession {
        val boundDeviceId = deviceId?.takeIf { it.isNotBlank() }
            ?: extractDeviceIdFromProof(deviceProof)
            ?: config.deviceId
        val body = request.toJson(defaultTenantId = config.tenantId, defaultAppId = config.appId).apply {
            boundDeviceId?.let { put("device_id", it) }
        }
        val session = OgsContractValidator.parseSession(
            http.requestJson(
                method = "POST",
                path = "/v1/auth/passkey/login/finish",
                body = body,
                extraHeaders = securityHeaders(deviceProof = deviceProof)
            )
        )
        return persistSession(session, boundDeviceId)
    }

    fun listPasskeys(): List<OgsPasskeySummary> {
        val json = http.requestJson("GET", "/v1/auth/passkeys", authenticated = true)
        val arr = json.getJSONArray("passkeys")
        val out = ArrayList<OgsPasskeySummary>(arr.length())
        for (i in 0 until arr.length()) {
            out += OgsContractValidator.parsePasskeySummary(arr.getJSONObject(i))
        }
        return out
    }

    @JvmOverloads
    fun deletePasskey(credentialId: String, stepUpToken: String? = null): Boolean {
        if (credentialId.length < 8) {
            throw OgsValidationException("credential_id must be at least 8 characters.")
        }
        val json = http.requestJson(
            method = "DELETE",
            path = "/v1/auth/passkeys/$credentialId",
            authenticated = true,
            extraHeaders = securityHeaders(stepUpToken = stepUpToken)
        )
        return json.optBoolean("deleted", false)
    }

    // OpenAPI operationId aliases
    @JvmOverloads
    fun passkeyRegisterBegin(label: String? = null): OgsPasskeyBeginResponse = beginPasskeyRegister(label)
    fun passkeyRegisterFinish(request: OgsPasskeyFinishRequest): OgsPasskeySummary = finishPasskeyRegister(request)
    @JvmOverloads
    fun passkeyLoginBegin(username: String? = null): OgsPasskeyBeginResponse = beginPasskeyLogin(username)
    fun passkeyLoginFinish(request: OgsPasskeyFinishRequest): OgsSession = finishPasskeyLogin(request)

    fun upsertPlayerRole(role: OgsPlayerRole): Boolean {
        if (role.roleLevel < 0) {
            throw OgsValidationException("role_level must be >= 0.")
        }
        val res = http.requestJson("POST", "/v1/player/role", body = role.toJson(), authenticated = true)
        return res.getBoolean("recorded")
    }
}

class OgsBillingClient(
    private val billingBridge: OgsBillingBridge,
    private val http: OgsHttpClient
) {
    @JvmOverloads
    fun getCheckoutSheet(
        skuId: String,
        countryCode: String,
        targetScope: OgsTargetScope? = null
    ): OgsCheckoutSheet {
        OgsContractValidator.validateCountryCode(countryCode)
        targetScope?.validate()
        val body = JSONObject().apply {
            put("sku_id", skuId)
            put("build_profile", billingBridge.buildProfile())
            put("country_code", countryCode)
            targetScope?.let { put("target_scope", it.toJson()) }
        }
        val json = http.requestJson("POST", "/v1/billing/checkout-sheet", body = body, authenticated = true)
        val priceDec = json.opt("price_dec")
        if (priceDec !is String || !OgsDecimalAmount.isValid(priceDec)) {
            throw OgsValidationException("Invalid price_dec in checkout sheet response.")
        }
        val allowed = billingBridge.allowedStoreProviders().toSet()
        val methodsArr = json.getJSONArray("methods")
        val methods = mutableListOf<OgsCheckoutMethod>()
        for (i in 0 until methodsArr.length()) {
            val m = methodsArr.getJSONObject(i)
            val provider = m.getString("provider")
            if (provider in allowed) {
                methods += OgsCheckoutMethod(
                    provider = provider,
                    displayName = m.getString("display_name"),
                    flowType = m.getString("flow_type")
                )
            }
        }
        return OgsCheckoutSheet(
            skuId = json.getString("sku_id"),
            currency = json.getString("currency"),
            priceDec = priceDec,
            buildProfile = json.getString("build_profile"),
            methods = methods
        )
    }

    @JvmOverloads
    fun createOrder(
        skuId: String,
        provider: String,
        idempotencyKey: String,
        targetScope: OgsTargetScope? = null,
        outOrderNo: String? = null,
        returnUrl: String? = null
    ): OgsBillingOrder {
        if (billingBridge.buildProfile() == "STORE_SAFE") {
            throw OgsPolicyException("createOrder is forbidden under STORE_SAFE build profile.")
        }
        if (provider !in billingBridge.allowedStoreProviders()) {
            throw OgsPolicyException(
                "Provider '$provider' is forbidden under profile '${billingBridge.buildProfile()}'."
            )
        }
        OgsContractValidator.validateIdempotencyKey(idempotencyKey)
        targetScope?.validate()
        val body = JSONObject().apply {
            put("sku_id", skuId)
            put("build_profile", billingBridge.buildProfile())
            put("provider", provider)
            targetScope?.let { put("target_scope", it.toJson()) }
            outOrderNo?.let { put("out_order_no", it) }
            returnUrl?.let { put("return_url", it) }
        }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/billing/orders",
            body = body,
            authenticated = true,
            idempotencyKey = idempotencyKey
        )
        return OgsContractValidator.parseBillingOrder(json)
    }

    fun verifyIap(request: OgsIapVerifyRequest, idempotencyKey: String): OgsBillingOrder {
        if (request.provider !in billingBridge.allowedStoreProviders()) {
            throw OgsPolicyException(
                "Provider '${request.provider}' is forbidden under profile '${billingBridge.buildProfile()}'."
            )
        }
        OgsContractValidator.validateIdempotencyKey(idempotencyKey)
        request.targetScope?.validate()
        val json = http.requestJson(
            method = "POST",
            path = "/v1/billing/iap/verify",
            body = request.toJson(),
            authenticated = true,
            idempotencyKey = idempotencyKey
        )
        return OgsContractValidator.parseBillingOrder(json)
    }
}

interface OgsRewardedAdBridge {
    val networkName: String
    fun showRewardedAd(placementId: String, customData: String): Boolean
}

class OgsAdsClient(private val http: OgsHttpClient) {
    @JvmOverloads
    fun createAdIntent(placementId: String, targetScope: OgsTargetScope? = null): OgsAdIntent {
        if (placementId.isEmpty()) {
            throw OgsValidationException("placement_id is required.")
        }
        targetScope?.validate()
        val body = JSONObject().apply {
            put("placement_id", placementId)
            targetScope?.let { put("target_scope", it.toJson()) }
        }
        val json = http.requestJson("POST", "/v1/ads/intents", body = body, authenticated = true)
        return OgsAdIntent(
            intentId = json.getString("intent_id"),
            placementId = json.getString("placement_id"),
            expiresAt = json.getString("expires_at")
        )
    }

    companion object {
        const val PRIMARY_NETWORK = "ADMOB"
    }
}

/**
 * Unified Android Thin Native OGSDK facade (Java & Unity AndroidJavaClass compatible).
 * Exposes both direct Kotlin/Java APIs and @JvmStatic JSON delegators forwarding to OgsUnityBridge.
 */
class OgsSdk @JvmOverloads constructor(
    config: OgsConfig,
    val billingBridge: OgsBillingBridge,
    transport: OgsHttpTransport = OgsUrlConnectionTransport(config.timeoutMs),
    sessionStore: OgsSessionStore? = null,
    binaryTransport: OgsBinaryHttpTransport = OgsUrlConnectionBinaryTransport(config.timeoutMs),
    otaStateStore: OgsOtaStateStore? = null,
    context: Context? = null,
    telemetryExecutor: Executor? = null,
    onBootRollback: ((OgsOtaRollbackEvent) -> Unit)? = null
) {
    val initConfig: OgsConfig = config

    val sessionStore: OgsSessionStore = sessionStore
        ?: context?.let { OgsKeystoreSessionStore(it, initConfig.appId) }
        ?: OgsInMemorySessionStore()

    val http: OgsHttpClient = OgsHttpClient(
        baseUrl = initConfig.baseUrl,
        appKey = initConfig.appKey,
        transport = transport,
        sessionStore = this.sessionStore,
        allowInsecureLocalhost = initConfig.allowInsecureLocalhost,
        maxSafeRetries = initConfig.maxSafeRetries
    )
    private val resolvedConfigCacheStore: OgsConfigCacheStore? =
        initConfig.configCacheStore ?: context?.let { SharedPreferencesConfigCacheStore(it) }
    val telemetry: OgsTelemetryClient = OgsTelemetryClient(initConfig.appId, billingBridge.buildProfile())
    val manifest: OgsManifestClient = OgsManifestClient(initConfig, billingBridge, http, resolvedConfigCacheStore)
    val auth: OgsAuthClient = OgsAuthClient(
        config = initConfig,
        http = http,
        sessionStore = this.sessionStore,
        onKeystoreError = { err ->
            telemetry.reportError(err, mapOf("component" to "trusted_device_keystore", "action" to "revoke_device"))
        }
    )
    val billing: OgsBillingClient = OgsBillingClient(billingBridge, http)
    val iap: OgsBillingClient = billing
    val ads: OgsAdsClient = OgsAdsClient(http)

    // Wave 7B: All 14 ergonomic Game Services namespaces
    val players: OgsPlayersClient = OgsPlayersClient(http, auth)
    val saves: OgsSavesClient = OgsSavesClient(http)
    val catalog: OgsCatalogClient = OgsCatalogClient(initConfig, billingBridge, http)
    val liveops: OgsLiveOpsClient = OgsLiveOpsClient(initConfig, billingBridge, http)
    val mail: OgsMailClient = OgsMailClient(http)
    val leaderboards: OgsLeaderboardsClient = OgsLeaderboardsClient(http)
    val art: OgsArtClient = OgsArtClient(initConfig, manifest)
    val fonts: OgsFontsClient = OgsFontsClient(initConfig, manifest)
    val i18n: OgsI18nClient = OgsI18nClient(initConfig, manifest, http)
    val analytics: OgsAnalyticsClient = OgsAnalyticsClient(telemetry, http)
    val config: OgsConfigClient = OgsConfigClient(initConfig, manifest)

    init {
        http.configureSessionHooks(
            onServerTime = { hdr -> auth.sessionClock.observeServerTimeHeader(hdr) },
            ensureFreshSession = {
                val rt = this.sessionStore.get()?.refreshToken
                if (!rt.isNullOrEmpty() && rt.length >= 16 && auth.sessionClock.isExpiringSoon(initConfig.proactiveRefreshThresholdSec)) {
                    auth.refreshToken()
                }
            },
            refreshOnUnauthorized = {
                val rt = this.sessionStore.get()?.refreshToken
                if (rt.isNullOrEmpty() || rt.length < 16) {
                    false
                } else {
                    try {
                        auth.refreshToken()
                        true
                    } catch (_: Exception) {
                        false
                    }
                }
            }
        )
    }

    private val resolvedOtaStateStore: OgsOtaStateStore = otaStateStore
        ?: initConfig.otaStateStore
        ?: context?.let { SharedPreferencesOtaStateStore(it) }
        ?: OgsInMemoryOtaStateStore()

    val ota: OgsOtaClient = if (telemetryExecutor != null) {
        OgsOtaClient(
            config = initConfig,
            billingBridge = billingBridge,
            http = http,
            binaryTransport = binaryTransport,
            watchdog = OgsOtaWatchdog(
                timeoutMs = initConfig.otaWatchdogTimeoutMs,
                initialVersion = initConfig.initialBundleVersion,
                stateStore = resolvedOtaStateStore
            ),
            telemetryExecutor = telemetryExecutor,
            onBootRollback = onBootRollback
        )
    } else {
        OgsOtaClient(
            config = initConfig,
            billingBridge = billingBridge,
            http = http,
            binaryTransport = binaryTransport,
            watchdog = OgsOtaWatchdog(
                timeoutMs = initConfig.otaWatchdogTimeoutMs,
                initialVersion = initConfig.initialBundleVersion,
                stateStore = resolvedOtaStateStore
            ),
            onBootRollback = onBootRollback
        )
    }

    // Wave 9B: Namespace #15 — Multi-Release Lobby & Per-Game OTA
    val lobby: OgsLobbyClient = OgsLobbyClient(
        config = initConfig,
        billingBridge = billingBridge,
        http = http,
        ota = ota,
        sessionStore = this.sessionStore,
        cacheStore = initConfig.lobbyCacheStore ?: OgsFileLobbyCacheStore(
            java.io.File(initConfig.otaCacheDir ?: context?.cacheDir ?: java.io.File(System.getProperty("java.io.tmpdir") ?: "/tmp"), "ogs-lobby-cache")
        )
    )
    val assets: OgsAssetsClient = OgsAssetsClient(
        config = initConfig,
        http = http,
        binaryTransport = binaryTransport
    )

    fun buildProfile(): String = billingBridge.buildProfile()
    fun allowedProviders(): List<String> = billingBridge.allowedStoreProviders()
    fun allowedOtaBundleTypes(): List<String> = billingBridge.allowedOtaBundleTypes()

    fun <T> executeAsync(
        callback: ((OgsResult<T>) -> Unit)? = null,
        block: () -> T
    ): Future<OgsResult<T>> = http.executeAsync(callback, block)

    companion object {
        @Volatile
        private var sharedInstance: OgsSdk? = null

        @JvmStatic
        @JvmOverloads
        fun initialize(
            config: OgsConfig,
            billingBridge: OgsBillingBridge,
            transport: OgsHttpTransport = OgsUrlConnectionTransport(config.timeoutMs),
            sessionStore: OgsSessionStore? = null,
            binaryTransport: OgsBinaryHttpTransport = OgsUrlConnectionBinaryTransport(config.timeoutMs),
            otaStateStore: OgsOtaStateStore? = null,
            context: Context? = null,
            onBootRollback: ((OgsOtaRollbackEvent) -> Unit)? = null
        ): OgsSdk {
            val sdk = OgsSdk(
                config = config,
                billingBridge = billingBridge,
                transport = transport,
                sessionStore = sessionStore,
                binaryTransport = binaryTransport,
                otaStateStore = otaStateStore,
                context = context,
                onBootRollback = onBootRollback
            )
            sharedInstance = sdk
            return sdk
        }

        @JvmStatic
        @JvmOverloads
        fun initialize(
            context: Context,
            config: OgsConfig,
            billingBridge: OgsBillingBridge,
            transport: OgsHttpTransport = OgsUrlConnectionTransport(config.timeoutMs),
            sessionStore: OgsSessionStore? = null,
            binaryTransport: OgsBinaryHttpTransport = OgsUrlConnectionBinaryTransport(config.timeoutMs),
            otaStateStore: OgsOtaStateStore? = null,
            onBootRollback: ((OgsOtaRollbackEvent) -> Unit)? = null
        ): OgsSdk = initialize(
            config = config,
            billingBridge = billingBridge,
            transport = transport,
            sessionStore = sessionStore,
            binaryTransport = binaryTransport,
            otaStateStore = otaStateStore,
            context = context,
            onBootRollback = onBootRollback
        )

        @JvmStatic
        fun shared(): OgsSdk =
            sharedInstance ?: throw OgsValidationException("OgsSdk.initialize() must be called first.")

        internal fun setSharedInternal(sdk: OgsSdk?) {
            sharedInstance = sdk
        }

        // --------------------------------------------------------------------
        // Backward-compatible @JvmStatic Unity JNI delegators -> OgsUnityBridge
        // --------------------------------------------------------------------

        @JvmStatic
        fun initializeFromJson(requestJson: String): String =
            OgsUnityBridge.initializeFromJson(requestJson)

        @JvmStatic
        fun initializeFromJson(initOptionsJson: String, buildProfile: String): String =
            OgsUnityBridge.initializeFromJson(initOptionsJson, buildProfile)

        @JvmStatic
        fun loginGuestJson(requestJson: String): String =
            OgsUnityBridge.loginGuestJson(requestJson)

        @JvmStatic
        fun loginGuestJson(deviceIdHash: String, locale: String): String =
            OgsUnityBridge.loginGuestJson(deviceIdHash, locale)

        @JvmStatic
        fun loginOidcJson(requestJson: String): String =
            OgsUnityBridge.loginOidcJson(requestJson)

        @JvmStatic
        fun loginOidcJson(provider: String, idToken: String, nonce: String): String =
            OgsUnityBridge.loginOidcJson(provider, idToken, nonce)

        @JvmStatic
        fun loginWithPartnerJson(requestJson: String): String =
            OgsUnityBridge.loginWithPartnerJson(requestJson)

        @JvmStatic
        fun lobbyGetCatalogJson(requestJson: String): String =
            OgsUnityBridge.lobbyGetCatalogJson(requestJson)

        @JvmStatic
        fun lobbyGetLaunchSpecJson(requestJson: String): String =
            OgsUnityBridge.lobbyGetLaunchSpecJson(requestJson)

        @JvmStatic
        fun lobbyPrepareGameJson(requestJson: String): String =
            OgsUnityBridge.lobbyPrepareGameJson(requestJson)

        @JvmStatic
        fun lobbyGetInstalledGamesJson(requestJson: String): String =
            OgsUnityBridge.lobbyGetInstalledGamesJson(requestJson)

        @JvmStatic
        fun lobbyClearGameCacheJson(requestJson: String): String =
            OgsUnityBridge.lobbyClearGameCacheJson(requestJson)

        @JvmStatic
        fun assetsListJson(requestJson: String): String =
            OgsUnityBridge.assetsListJson(requestJson)

        @JvmStatic
        fun assetsResolveJson(requestJson: String): String =
            OgsUnityBridge.assetsResolveJson(requestJson)

        @JvmStatic
        fun assetsDownloadJson(requestJson: String): String =
            OgsUnityBridge.assetsDownloadJson(requestJson)

        @JvmStatic
        fun refreshTokenJson(requestJson: String): String =
            OgsUnityBridge.refreshTokenJson(requestJson)

        @JvmStatic
        fun fetchManifestJson(requestJson: String): String =
            OgsUnityBridge.fetchManifestJson(requestJson)

        @JvmStatic
        fun fetchManifestJson(gameSlug: String, locale: String): String =
            OgsUnityBridge.fetchManifestJson(gameSlug, locale)

        @JvmStatic
        fun fetchRuntimeConfigJson(requestJson: String): String =
            OgsUnityBridge.fetchRuntimeConfigJson(requestJson)

        @JvmStatic
        fun upsertRoleJson(requestJson: String): String =
            OgsUnityBridge.upsertRoleJson(requestJson)

        @JvmStatic
        fun upsertPlayerRoleJson(roleReportJson: String): String =
            OgsUnityBridge.upsertPlayerRoleJson(roleReportJson)

        @JvmStatic
        fun getCheckoutSheetJson(requestJson: String): String =
            OgsUnityBridge.getCheckoutSheetJson(requestJson)

        @JvmStatic
        fun createOrderJson(requestJson: String): String =
            OgsUnityBridge.createOrderJson(requestJson)

        @JvmStatic
        fun verifyIapJson(requestJson: String): String =
            OgsUnityBridge.verifyIapJson(requestJson)

        @JvmStatic
        fun verifyIapJson(requestJson: String, idempotencyKey: String): String =
            OgsUnityBridge.verifyIapJson(requestJson, idempotencyKey)

        @JvmStatic
        fun createAdIntentJson(requestJson: String): String =
            OgsUnityBridge.createAdIntentJson(requestJson)

        @JvmStatic
        fun passkeyRegisterBeginJson(requestJson: String): String =
            OgsUnityBridge.passkeyRegisterBeginJson(requestJson)

        @JvmStatic
        fun passkeyRegisterFinishJson(requestJson: String): String =
            OgsUnityBridge.passkeyRegisterFinishJson(requestJson)

        @JvmStatic
        fun passkeyLoginBeginJson(requestJson: String): String =
            OgsUnityBridge.passkeyLoginBeginJson(requestJson)

        @JvmStatic
        fun passkeyLoginFinishJson(requestJson: String): String =
            OgsUnityBridge.passkeyLoginFinishJson(requestJson)

        @JvmStatic
        fun otaCheckForUpdateJson(requestJson: String): String =
            OgsUnityBridge.otaCheckForUpdateJson(requestJson)

        @JvmStatic
        fun otaDownloadUpdateJson(requestJson: String): String =
            OgsUnityBridge.otaDownloadUpdateJson(requestJson)

        @JvmStatic
        fun otaApplyUpdateJson(requestJson: String): String =
            OgsUnityBridge.otaApplyUpdateJson(requestJson)

        @JvmStatic
        fun otaMarkReadyJson(requestJson: String): String =
            OgsUnityBridge.otaMarkReadyJson(requestJson)

        @JvmStatic
        fun otaMarkReady() = OgsUnityBridge.otaMarkReady()

        @JvmStatic
        fun otaSetApplyBlockedJson(requestJson: String): String =
            OgsUnityBridge.otaSetApplyBlockedJson(requestJson)

        @JvmStatic
        fun otaSetApplyBlocked(blocked: Boolean) = OgsUnityBridge.otaSetApplyBlocked(blocked)

        @JvmStatic
        fun otaReportTelemetryJson(requestJson: String): String =
            OgsUnityBridge.otaReportTelemetryJson(requestJson)

        @JvmStatic
        fun invokeProfileMethodJson(requestJson: String): String =
            OgsUnityBridge.invokeProfileMethodJson(requestJson)

        @JvmStatic
        fun invokeProfileMethodJson(methodName: String, payloadJson: String, idempotencyKey: String): String =
            OgsUnityBridge.invokeProfileMethodJson(methodName, payloadJson, idempotencyKey)
    }
}
