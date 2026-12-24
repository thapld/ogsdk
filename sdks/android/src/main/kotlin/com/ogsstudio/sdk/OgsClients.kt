package com.ogsstudio.sdk

import android.content.Context
import org.json.JSONObject
import java.util.concurrent.Executor
import java.util.concurrent.Future

class OgsManifestClient(
    private val config: OgsConfig,
    private val billingBridge: OgsBillingBridge,
    private val http: OgsHttpClient
) {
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
            )
        ) { json ->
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
            OgsRuntimeConfig(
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
        return result
    }

    @JvmOverloads
    fun fetchManifest(
        gameSlug: String,
        locale: String = config.locale,
        platform: String = "ANDROID"
    ): OgsCachedResult<OgsGameManifest> {
        OgsContractValidator.validateGameSlug(gameSlug)
        return http.getCachedJson(
            path = "/v1/manifest/$gameSlug",
            query = mapOf(
                "tenant" to config.tenantHint.ifEmpty { config.tenantId.ifEmpty { null } },
                "locale" to locale,
                "platform" to platform
            ),
            includeAppKey = true,
            parser = OgsContractValidator::parseGameManifest
        )
    }
}

class OgsAuthClient(
    private val config: OgsConfig,
    private val http: OgsHttpClient,
    private val sessionStore: OgsSessionStore
) {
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
    fun loginGuest(deviceIdHash: String, locale: String = config.locale): OgsSession {
        if (deviceIdHash.length !in 16..128) {
            throw OgsValidationException("device_id_hash must be between 16 and 128 characters.")
        }
        if (config.tenantId.isEmpty()) {
            throw OgsValidationException("tenantId is required for guest login.")
        }
        val body = JSONObject().apply {
            put("tenant_id", config.tenantId)
            put("app_id", config.appId)
            put("device_id_hash", deviceIdHash)
            put("locale", locale)
        }
        val session = OgsContractValidator.parseSession(http.requestJson("POST", "/v1/auth/guest", body = body))
        sessionStore.set(session)
        return session
    }

    @JvmOverloads
    fun loginOidc(
        provider: String,
        idToken: String,
        nonce: String? = null,
        displayName: String? = null
    ): OgsSession {
        if (provider != "google" && provider != "apple") {
            throw OgsValidationException("OIDC provider must be 'google' or 'apple'.")
        }
        if (idToken.isEmpty() || config.tenantId.isEmpty()) {
            throw OgsValidationException("tenantId and id_token are required.")
        }
        val body = JSONObject().apply {
            put("tenant_id", config.tenantId)
            put("app_id", config.appId)
            put("id_token", idToken)
            nonce?.let { put("nonce", it) }
            displayName?.let { put("display_name", it) }
        }
        val session = OgsContractValidator.parseSession(
            http.requestJson("POST", "/v1/auth/oauth/$provider", body = body)
        )
        sessionStore.set(session)
        return session
    }

    @JvmOverloads
    fun refreshToken(refreshTokenOverride: String? = null): OgsSession {
        val token = refreshTokenOverride ?: sessionStore.get()?.refreshToken ?: ""
        if (token.length < 16) {
            throw OgsValidationException("Valid refresh_token (>= 16 chars) is required.")
        }
        val body = JSONObject().put("refresh_token", token)
        val session = OgsContractValidator.parseSession(http.requestJson("POST", "/v1/auth/refresh", body = body))
        sessionStore.set(session)
        return session
    }

    @JvmOverloads
    fun beginPasskeyRegister(label: String? = null): OgsPasskeyBeginResponse {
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
            authenticated = true
        )
        return OgsContractValidator.parsePasskeyBegin(json)
    }

    fun finishPasskeyRegister(request: OgsPasskeyFinishRequest): OgsPasskeySummary {
        val body = request.toJson(defaultTenantId = config.tenantId, defaultAppId = config.appId)
        val json = http.requestJson(
            method = "POST",
            path = "/v1/auth/passkey/register/finish",
            body = body,
            authenticated = true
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

    fun finishPasskeyLogin(request: OgsPasskeyFinishRequest): OgsSession {
        val body = request.toJson(defaultTenantId = config.tenantId, defaultAppId = config.appId)
        val session = OgsContractValidator.parseSession(
            http.requestJson("POST", "/v1/auth/passkey/login/finish", body = body)
        )
        sessionStore.set(session)
        return session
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

    fun deletePasskey(credentialId: String): Boolean {
        if (credentialId.length < 8) {
            throw OgsValidationException("credential_id must be at least 8 characters.")
        }
        val json = http.requestJson("DELETE", "/v1/auth/passkeys/$credentialId", authenticated = true)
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
    val config: OgsConfig,
    val billingBridge: OgsBillingBridge,
    transport: OgsHttpTransport = OgsUrlConnectionTransport(config.timeoutMs),
    val sessionStore: OgsSessionStore = OgsInMemorySessionStore(),
    binaryTransport: OgsBinaryHttpTransport = OgsUrlConnectionBinaryTransport(config.timeoutMs),
    otaStateStore: OgsOtaStateStore? = null,
    context: Context? = null,
    telemetryExecutor: Executor? = null,
    onBootRollback: ((OgsOtaRollbackEvent) -> Unit)? = null
) {
    val http: OgsHttpClient = OgsHttpClient(
        baseUrl = config.baseUrl,
        appKey = config.appKey,
        transport = transport,
        sessionStore = sessionStore,
        allowInsecureLocalhost = config.allowInsecureLocalhost
    )
    val manifest: OgsManifestClient = OgsManifestClient(config, billingBridge, http)
    val auth: OgsAuthClient = OgsAuthClient(config, http, sessionStore)
    val billing: OgsBillingClient = OgsBillingClient(billingBridge, http)
    val ads: OgsAdsClient = OgsAdsClient(http)

    private val resolvedOtaStateStore: OgsOtaStateStore = otaStateStore
        ?: config.otaStateStore
        ?: context?.let { SharedPreferencesOtaStateStore(it) }
        ?: OgsInMemoryOtaStateStore()

    val ota: OgsOtaClient = if (telemetryExecutor != null) {
        OgsOtaClient(
            config = config,
            billingBridge = billingBridge,
            http = http,
            binaryTransport = binaryTransport,
            watchdog = OgsOtaWatchdog(
                timeoutMs = config.otaWatchdogTimeoutMs,
                initialVersion = config.initialBundleVersion,
                stateStore = resolvedOtaStateStore
            ),
            telemetryExecutor = telemetryExecutor,
            onBootRollback = onBootRollback
        )
    } else {
        OgsOtaClient(
            config = config,
            billingBridge = billingBridge,
            http = http,
            binaryTransport = binaryTransport,
            watchdog = OgsOtaWatchdog(
                timeoutMs = config.otaWatchdogTimeoutMs,
                initialVersion = config.initialBundleVersion,
                stateStore = resolvedOtaStateStore
            ),
            onBootRollback = onBootRollback
        )
    }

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
            sessionStore: OgsSessionStore = OgsInMemorySessionStore(),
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
            sessionStore: OgsSessionStore = OgsInMemorySessionStore(),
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
