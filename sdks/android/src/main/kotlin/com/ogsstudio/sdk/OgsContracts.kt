package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject

data class OgsTargetScope @JvmOverloads constructor(
    val serverId: String? = null,
    val roleId: String? = null,
    val contentRef: String? = null
) {
    fun validate() {
        if (contentRef != null && contentRef.length > 64) {
            throw OgsValidationException("target_scope.content_ref exceeds maximum length 64.")
        }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        serverId?.let { put("server_id", it) }
        roleId?.let { put("role_id", it) }
        contentRef?.let { put("content_ref", it) }
    }

    companion object {
        @JvmStatic
        fun fromJson(json: JSONObject?): OgsTargetScope? {
            if (json == null) return null
            val serverId = json.optNullableString("server_id")
            val roleId = json.optNullableString("role_id")
            val contentRef = json.optNullableString("content_ref")
            if (serverId == null && roleId == null && contentRef == null) return null
            return OgsTargetScope(serverId = serverId, roleId = roleId, contentRef = contentRef)
        }
    }
}

data class OgsPlayerRole @JvmOverloads constructor(
    val appId: String,
    val serverId: String,
    val serverName: String,
    val roleId: String,
    val roleName: String,
    val roleLevel: Int,
    val vipLevel: Int? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("app_id", appId)
        put("server_id", serverId)
        put("server_name", serverName)
        put("role_id", roleId)
        put("role_name", roleName)
        put("role_level", roleLevel)
        vipLevel?.let { put("vip_level", it) }
    }
}

data class OgsPasskeyBeginResponse(
    val challengeId: String,
    val optionsJson: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("challenge_id", challengeId)
        put("options", if (optionsJson.isBlank()) JSONObject() else JSONObject(optionsJson))
    }
}

data class OgsPasskeyFinishRequest @JvmOverloads constructor(
    val challengeId: String,
    val credentialJson: String,
    val tenantId: String? = null,
    val appId: String? = null,
    val label: String? = null
) {
    fun toJson(defaultTenantId: String? = null, defaultAppId: String? = null): JSONObject {
        if (challengeId.isBlank()) {
            throw OgsValidationException("challenge_id is required.")
        }
        if (credentialJson.isBlank()) {
            throw OgsValidationException("credential JSON is required.")
        }
        if (label != null && label.length > 64) {
            throw OgsValidationException("Passkey label exceeds maximum length 64.")
        }
        return JSONObject().apply {
            put("challenge_id", challengeId)
            (tenantId ?: defaultTenantId)?.takeIf { it.isNotEmpty() }?.let { put("tenant_id", it) }
            (appId ?: defaultAppId)?.takeIf { it.isNotEmpty() }?.let { put("app_id", it) }
            label?.let { put("label", it) }
            put("credential", JSONObject(credentialJson))
        }
    }
}

data class OgsPasskeySummary @JvmOverloads constructor(
    val credentialId: String,
    val label: String,
    val transports: List<String>,
    val backupEligible: Boolean,
    val backupState: Boolean,
    val createdAt: String,
    val lastUsedAt: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("credential_id", credentialId)
        put("label", label)
        put("transports", JSONArray(transports))
        put("backup_eligible", backupEligible)
        put("backup_state", backupState)
        put("created_at", createdAt)
        lastUsedAt?.let { put("last_used_at", it) }
    }
}

data class OgsManifestUrls(
    val i18n: String,
    val fonts: String,
    val art: String,
    val audio: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("i18n", i18n)
        put("fonts", fonts)
        put("art", art)
        put("audio", audio)
    }
}

data class OgsPaymentPolicy(
    val allowedMethods: List<String>,
    val walletOwnershipMode: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("allowedMethods", JSONArray(allowedMethods))
        put("walletOwnershipMode", walletOwnershipMode)
    }
}

data class OgsAdPlacement(
    val placementId: String,
    val network: String,
    val dailyCap: Int
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("placementId", placementId)
        put("network", network)
        put("dailyCap", dailyCap)
    }
}

data class OgsRuntimeConfig(
    val tenantId: String,
    val appId: String,
    val configHash: String,
    val buildProfile: String,
    val authMethods: List<String>,
    val paymentPolicy: OgsPaymentPolicy,
    val adPlacements: List<OgsAdPlacement>,
    val manifestUrls: OgsManifestUrls,
    val maintenance: Boolean,
    val minVersion: String,
    val forceUpdate: Boolean,
    val featureFlags: Map<String, Any>
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("tenantId", tenantId)
        put("appId", appId)
        put("configHash", configHash)
        put("buildProfile", buildProfile)
        put("authMethods", JSONArray(authMethods))
        put("paymentPolicy", paymentPolicy.toJson())
        val placementsArr = JSONArray()
        for (p in adPlacements) placementsArr.put(p.toJson())
        put("adPlacements", placementsArr)
        put("manifestUrls", manifestUrls.toJson())
        put("maintenance", maintenance)
        put("minVersion", minVersion)
        put("forceUpdate", forceUpdate)
        val flagsObj = JSONObject()
        for ((k, v) in featureFlags) flagsObj.put(k, v)
        put("featureFlags", flagsObj)
    }
}

data class OgsGameManifestFont(
    val family: String,
    val url: String,
    val sha256: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("family", family)
        put("url", url)
        put("sha256", sha256)
    }
}

data class OgsGameManifestSku(
    val skuId: String,
    val currency: String,
    val priceDec: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("sku_id", skuId)
        put("currency", currency)
        put("price_dec", priceDec)
    }
}

data class OgsGameManifest(
    val gameSlug: String,
    val tenantId: String,
    val locale: String,
    val configHash: String,
    val fonts: List<OgsGameManifestFont>,
    val i18n: String,
    val art: Map<String, String>,
    val audio: Map<String, String>,
    val skus: List<OgsGameManifestSku>
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("game_slug", gameSlug)
        put("tenant_id", tenantId)
        put("locale", locale)
        put("config_hash", configHash)
        val fontsArr = JSONArray()
        for (f in fonts) fontsArr.put(f.toJson())
        put("fonts", fontsArr)
        put("i18n", i18n)
        put("art", JSONObject(art))
        put("audio", JSONObject(audio))
        val skusArr = JSONArray()
        for (s in skus) skusArr.put(s.toJson())
        put("skus", skusArr)
    }
}

data class OgsJwkEd25519(
    val kty: String,
    val crv: String,
    val alg: String,
    val use: String,
    val kid: String,
    val x: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("kty", kty)
        put("crv", crv)
        put("alg", alg)
        put("use", use)
        put("kid", kid)
        put("x", x)
    }
}

data class OgsJwksDocument(val keys: List<OgsJwkEd25519>) {
    fun toJson(): JSONObject = JSONObject().apply {
        val arr = JSONArray()
        for (k in keys) arr.put(k.toJson())
        put("keys", arr)
    }
}

data class OgsJwtClaims @JvmOverloads constructor(
    val iss: String,
    val aud: List<String>,
    val sub: String,
    val tenantId: String,
    val appId: String,
    val role: String,
    val sv: Int,
    val iat: Long,
    val exp: Long,
    val isGuest: Boolean? = null,
    val age: Int? = null,
    val legacyUid: String? = null
)

data class OgsCheckoutMethod(
    val provider: String,
    val displayName: String,
    val flowType: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("provider", provider)
        put("display_name", displayName)
        put("flow_type", flowType)
    }
}

data class OgsCheckoutSheet(
    val skuId: String,
    val currency: String,
    val priceDec: String,
    val buildProfile: String,
    val methods: List<OgsCheckoutMethod>
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("sku_id", skuId)
        put("currency", currency)
        put("price_dec", priceDec)
        put("build_profile", buildProfile)
        val arr = JSONArray()
        for (m in methods) arr.put(m.toJson())
        put("methods", arr)
    }
}

data class OgsIapVerifyRequest @JvmOverloads constructor(
    val provider: String,
    val skuId: String,
    val productId: String,
    val purchaseToken: String? = null,
    val signedTransactionJws: String? = null,
    val targetScope: OgsTargetScope? = null,
    val outOrderNo: String? = null,
    val extrasParams: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("provider", provider)
        put("sku_id", skuId)
        put("product_id", productId)
        purchaseToken?.let { put("purchase_token", it) }
        signedTransactionJws?.let { put("signed_transaction_jws", it) }
        targetScope?.let { put("target_scope", it.toJson()) }
        outOrderNo?.let { put("out_order_no", it) }
        extrasParams?.let { put("extras_params", it) }
    }
}

data class OgsBillingOrder @JvmOverloads constructor(
    val externalOrderId: String,
    val status: String,
    val skuId: String,
    val currency: String,
    val grossFiatDec: String,
    val walletOwnershipMode: String,
    val checkoutUrl: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("external_order_id", externalOrderId)
        put("status", status)
        put("sku_id", skuId)
        put("currency", currency)
        put("gross_fiat_dec", grossFiatDec)
        put("wallet_ownership_mode", walletOwnershipMode)
        checkoutUrl?.let { put("checkout_url", it) }
    }
}

data class OgsAdIntent(
    val intentId: String,
    val placementId: String,
    val expiresAt: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("intent_id", intentId)
        put("placement_id", placementId)
        put("expires_at", expiresAt)
    }
}

data class OgsCachedResult<T>(
    val data: T,
    val etag: String?,
    val configHash: String?,
    val notModified: Boolean
)

object OgsContractValidator {
    private val GAME_SLUG_REGEX = Regex("^[a-z0-9-]+$")
    private val CONFIG_HASH_REGEX = Regex("^[a-f0-9]{16,64}$")
    private val COUNTRY_CODE_REGEX = Regex("^[A-Z]{2}$")
    private val ALLOWED_AD_NETWORKS = setOf("ADMOB", "APPLOVIN_MAX", "IRONSOURCE", "UNITY_ADS")
    const val MAX_ACCESS_TOKEN_TTL_SECONDS = 900L

    @JvmStatic
    fun validateGameSlug(slug: String) {
        if (!GAME_SLUG_REGEX.matches(slug)) {
            throw OgsValidationException("Invalid gameSlug '$slug'.")
        }
    }

    @JvmStatic
    fun validateConfigHash(hash: String) {
        if (!CONFIG_HASH_REGEX.matches(hash)) {
            throw OgsValidationException("Invalid config_hash '$hash'.")
        }
    }

    @JvmStatic
    fun validateCountryCode(code: String) {
        if (!COUNTRY_CODE_REGEX.matches(code)) {
            throw OgsValidationException("Invalid country_code '$code'.")
        }
    }

    @JvmStatic
    fun validateIdempotencyKey(key: String) {
        if (key.length !in 8..128) {
            throw OgsValidationException("Idempotency-Key must be between 8 and 128 characters.")
        }
    }

    @JvmStatic
    fun validateJwtClaims(claims: OgsJwtClaims) {
        if (claims.iss.isEmpty()) throw OgsValidationException("JWT claims missing iss.")
        if (claims.aud.isEmpty()) throw OgsValidationException("JWT claims require non-empty aud.")
        if (!claims.sub.startsWith("ogs_")) throw OgsValidationException("JWT claims sub must start with 'ogs_'.")
        if (claims.tenantId.isEmpty() || claims.appId.isEmpty() || claims.role.isEmpty()) {
            throw OgsValidationException("JWT claims require tenant_id, app_id, and role.")
        }
        if (claims.sv < 1) throw OgsValidationException("JWT claims sv must be >= 1.")
        val ttl = claims.exp - claims.iat
        if (ttl <= 0 || ttl > MAX_ACCESS_TOKEN_TTL_SECONDS) {
            throw OgsValidationException("JWT claims TTL (${ttl}s) exceeds 900s maximum.")
        }
    }

    @JvmStatic
    fun validateAdSsvCallback(json: JSONObject) {
        val network = json.optSafeString("network", "")
        if (network !in ALLOWED_AD_NETWORKS) {
            throw OgsValidationException("Unsupported ad network '$network'.")
        }
        for (required in listOf("ssv_tx_id", "intent_id", "placement_id", "signature")) {
            val v = json.opt(required)
            if (v !is String || v.isEmpty()) {
                throw OgsValidationException("Missing required SSV callback field '$required'.")
            }
        }
        if (json.has("reward_amount_dec")) {
            val raw = json.get("reward_amount_dec")
            if (raw !is String || !OgsDecimalAmount.isValid(raw)) {
                throw OgsValidationException("reward_amount_dec must be a canonical decimal string.")
            }
        }
    }

    @JvmStatic
    fun mergeConfig3Tier(
        platformDefault: Map<String, Any>,
        tenantOverride: Map<String, Any>,
        appChannelOverride: Map<String, Any>,
        allowPlatformDefaultFallback: Boolean
    ): Map<String, Any> {
        val merged = LinkedHashMap<String, Any>()
        if (allowPlatformDefaultFallback) {
            merged.putAll(platformDefault)
        }
        merged.putAll(tenantOverride)
        merged.putAll(appChannelOverride)
        return merged
    }

    @JvmStatic
    fun filterAllowedProviders(
        configuredProviders: List<String>,
        allowedProviders: List<String>
    ): List<String> {
        val allowedSet = allowedProviders.toSet()
        val seen = LinkedHashSet<String>()
        for (provider in configuredProviders) {
            if (provider in allowedSet) {
                seen.add(provider)
            }
        }
        return seen.toList()
    }

    internal fun parseSession(json: JSONObject): OgsSession = OgsSession(
        accessToken = json.getString("access_token"),
        refreshToken = json.getString("refresh_token"),
        tokenType = json.optSafeString("token_type", "Bearer"),
        expiresIn = json.getInt("expires_in"),
        openid = json.getString("openid"),
        legacyUid = json.optNullableString("legacy_uid"),
        deviceId = json.optNullableString("device_id")
    )

    internal fun sessionToJson(session: OgsSession): JSONObject = JSONObject().apply {
        put("access_token", session.accessToken)
        put("refresh_token", session.refreshToken)
        put("token_type", session.tokenType)
        put("expires_in", session.expiresIn)
        put("openid", session.openid)
        session.legacyUid?.let { put("legacy_uid", it) }
        session.deviceId?.let { put("device_id", it) }
    }

    internal fun parsePasskeyBegin(json: JSONObject): OgsPasskeyBeginResponse = OgsPasskeyBeginResponse(
        challengeId = json.getString("challenge_id"),
        optionsJson = json.getJSONObject("options").toString()
    )

    internal fun parsePasskeySummary(json: JSONObject): OgsPasskeySummary = OgsPasskeySummary(
        credentialId = json.getString("credential_id"),
        label = json.optSafeString("label", ""),
        transports = if (json.has("transports") && !json.isNull("transports")) {
            jsonArrayToStringList(json.getJSONArray("transports"))
        } else {
            emptyList()
        },
        backupEligible = json.optBoolean("backup_eligible", false),
        backupState = json.optBoolean("backup_state", false),
        createdAt = json.getString("created_at"),
        lastUsedAt = json.optNullableString("last_used_at")
    )

    internal fun parseBillingOrder(json: JSONObject): OgsBillingOrder {
        val gross = json.opt("gross_fiat_dec")
        if (gross !is String || !OgsDecimalAmount.isValid(gross)) {
            throw OgsValidationException("Invalid gross_fiat_dec in billing order response.")
        }
        return OgsBillingOrder(
            externalOrderId = json.getString("external_order_id"),
            status = json.getString("status"),
            skuId = json.getString("sku_id"),
            currency = json.getString("currency"),
            grossFiatDec = gross,
            walletOwnershipMode = json.getString("wallet_ownership_mode"),
            checkoutUrl = json.optNullableString("checkout_url")
        )
    }

    internal fun parseGameManifest(json: JSONObject): OgsGameManifest {
        val configHash = json.getString("config_hash")
        validateConfigHash(configHash)
        val fonts = mutableListOf<OgsGameManifestFont>()
        val fontsArr = json.getJSONArray("fonts")
        for (i in 0 until fontsArr.length()) {
            val f = fontsArr.getJSONObject(i)
            fonts += OgsGameManifestFont(
                family = f.getString("family"),
                url = f.getString("url"),
                sha256 = f.getString("sha256")
            )
        }
        val skus = mutableListOf<OgsGameManifestSku>()
        val skusArr = json.getJSONArray("skus")
        for (i in 0 until skusArr.length()) {
            val s = skusArr.getJSONObject(i)
            val price = s.opt("price_dec")
            if (price !is String || !OgsDecimalAmount.isValid(price)) {
                throw OgsValidationException("Invalid SKU price_dec in game manifest.")
            }
            skus += OgsGameManifestSku(
                skuId = s.getString("sku_id"),
                currency = s.getString("currency"),
                priceDec = price
            )
        }
        return OgsGameManifest(
            gameSlug = json.getString("game_slug"),
            tenantId = json.getString("tenant_id"),
            locale = json.getString("locale"),
            configHash = configHash,
            fonts = fonts,
            i18n = json.getString("i18n"),
            art = jsonObjectToStringMap(json.getJSONObject("art")),
            audio = jsonObjectToStringMap(json.getJSONObject("audio")),
            skus = skus
        )
    }

    internal fun jsonArrayToStringList(arr: JSONArray): List<String> {
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            out += arr.getString(i)
        }
        return out
    }

    internal fun jsonObjectToStringMap(obj: JSONObject): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            out[k] = obj.getString(k)
        }
        return out
    }
}
