package com.ogsstudio.sdk.profile

import com.ogsstudio.sdk.OgsBillingBridge
import com.ogsstudio.sdk.OgsBillingOrder
import com.ogsstudio.sdk.OgsContractValidator
import com.ogsstudio.sdk.OgsPolicyException
import com.ogsstudio.sdk.OgsSdk
import com.ogsstudio.sdk.OgsTargetScope
import com.ogsstudio.sdk.OgsValidationException
import org.json.JSONObject

class QuickSdkShimBillingBridge : OgsBillingBridge {
    override fun allowedStoreProviders(): List<String> =
        listOf("GOOGLE_IAP", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN")

    override fun buildProfile(): String = "QUICKSDK_SHIM"

    override fun allowedOtaBundleTypes(): List<String> =
        OgsDirectPackageInstaller.NON_STORE_BUNDLE_TYPES

    override fun invokeProfileMethod(
        sdk: OgsSdk,
        methodName: String,
        payloadJson: String,
        idempotencyKey: String?
    ): JSONObject = OgsFlavorProfileDispatcher.invokeProfileMethod(sdk, methodName, payloadJson, idempotencyKey)
}

object OgsFlavorProfileFactory {
    @JvmStatic
    fun createBillingBridge(): OgsBillingBridge = QuickSdkShimBillingBridge()
}

object OgsFlavorProfileDispatcher {
    @JvmStatic
    fun invokeProfileMethod(
        sdk: OgsSdk,
        methodName: String,
        payloadJson: String,
        idempotencyKey: String?
    ): JSONObject {
        val payload = if (payloadJson.isBlank()) JSONObject() else JSONObject(payloadJson)
        val compat = QuickSdkCompatBridge(sdk)
        return when (methodName) {
            "checkUserInfo", "check_user_info" -> {
                val uid = payload.optString("uid", "")
                val token = payload.optString("token", "")
                val productCode = payload.optString("product_code", payload.optString("productCode", "")).ifEmpty { null }
                val useGet = payload.optBoolean("use_get", payload.optBoolean("useGet", false))
                val res = compat.checkUserInfo(uid, token, productCode, useGet)
                JSONObject().apply {
                    put("status", res.status)
                    put("message", res.message)
                    put(
                        "data",
                        JSONObject()
                            .put("uid", res.data.uid)
                            .put("isGuest", res.data.isGuest)
                            .put("age", res.data.age)
                    )
                }
            }
            "linkLegacyUid", "link_legacy_uid" -> {
                val legacyProvider = payload.optString("legacy_provider", payload.optString("legacyProvider", ""))
                val legacyUid = payload.optString("legacy_uid", payload.optString("legacyUid", ""))
                val proofToken = payload.optString("proof_token", payload.optString("proofToken", ""))
                val res = compat.linkLegacyUid(legacyProvider, legacyUid, proofToken)
                JSONObject()
                    .put("openid", res.openid)
                    .put("app_id", res.appId)
                    .put("legacy_uid", res.legacyUid)
            }
            "submitQuickSdkCallback", "submit_quicksdk_callback" -> {
                val ntData = payload.optString("nt_data", payload.optString("ntData", ""))
                val sign = payload.optString("sign", "")
                val md5Sign = payload.optString("md5Sign", payload.optString("md5_sign", ""))
                if (ntData.isEmpty() || sign.isEmpty() || md5Sign.isEmpty()) {
                    throw OgsValidationException("nt_data, sign, and md5Sign are required for QuickSDK callback.")
                }
                val body = JSONObject()
                    .put("nt_data", ntData)
                    .put("sign", sign)
                    .put("md5Sign", md5Sign)
                val resp = sdk.http.requestRaw(method = "POST", path = "/compat/quicksdk/callback", body = body)
                JSONObject().put("status_code", resp.statusCode).put("body", resp.body)
            }
            "createOrder", "create_order", "createCheckoutOrder", "create_checkout_order" -> {
                val skuId = payload.optString("sku_id", payload.optString("skuId", ""))
                val provider = payload.optString("provider", "")
                val key = idempotencyKey ?: payload.optString("idempotency_key", payload.optString("idempotencyKey", ""))
                val scope = OgsTargetScope.fromJson(payload.optJSONObject("target_scope"))
                compat.createCheckoutOrder(skuId, provider, key, scope).toJson()
            }
            else -> throw OgsPolicyException(
                "Unsupported profile method '$methodName' for build profile 'QUICKSDK_SHIM'."
            )
        }
    }
}

data class QuickSdkUserInfo(val uid: String, val isGuest: Boolean, val age: Int)
data class QuickSdkCheckUserResponse(val status: Boolean, val message: String, val data: QuickSdkUserInfo)
data class LegacyUidLinkResult(val openid: String, val appId: String, val legacyUid: String)

class QuickSdkCompatBridge(private val sdk: OgsSdk) {
    @JvmOverloads
    fun checkUserInfo(
        uid: String,
        token: String,
        productCode: String? = null,
        useGet: Boolean = false
    ): QuickSdkCheckUserResponse {
        if (uid.isEmpty() || token.isEmpty()) {
            throw OgsValidationException("uid and token are required for QuickSDK checkUserInfo.")
        }
        val json = if (useGet) {
            sdk.http.requestJson(
                method = "GET",
                path = "/compat/quicksdk/checkUserInfo",
                query = mapOf("uid" to uid, "token" to token, "product_code" to productCode)
            )
        } else {
            val body = JSONObject().apply {
                put("uid", uid)
                put("token", token)
                productCode?.let { put("product_code", it) }
            }
            sdk.http.requestJson("POST", "/compat/quicksdk/checkUserInfo", body = body)
        }
        val dataObj = json.getJSONObject("data")
        return QuickSdkCheckUserResponse(
            status = json.getBoolean("status"),
            message = json.getString("message"),
            data = QuickSdkUserInfo(
                uid = dataObj.getString("uid"),
                isGuest = dataObj.getBoolean("isGuest"),
                age = dataObj.getInt("age")
            )
        )
    }

    fun linkLegacyUid(
        legacyProvider: String,
        legacyUid: String,
        proofToken: String
    ): LegacyUidLinkResult {
        val body = JSONObject().apply {
            put("app_id", sdk.config.appId)
            put("legacy_provider", legacyProvider)
            put("legacy_uid", legacyUid)
            put("proof_token", proofToken)
        }
        val json = sdk.http.requestJson("POST", "/v1/auth/legacy/link", body = body, authenticated = true)
        return LegacyUidLinkResult(
            openid = json.getString("openid"),
            appId = json.getString("app_id"),
            legacyUid = json.getString("legacy_uid")
        )
    }

    @JvmOverloads
    fun createCheckoutOrder(
        skuId: String,
        provider: String,
        idempotencyKey: String,
        targetScope: OgsTargetScope? = null
    ): OgsBillingOrder {
        if (provider !in sdk.allowedProviders()) {
            throw OgsPolicyException("Provider '$provider' is forbidden under profile '${sdk.buildProfile()}'.")
        }
        OgsContractValidator.validateIdempotencyKey(idempotencyKey)
        targetScope?.validate()
        val body = JSONObject().apply {
            put("sku_id", skuId)
            put("build_profile", sdk.buildProfile())
            put("provider", provider)
            targetScope?.let { put("target_scope", it.toJson()) }
        }
        return OgsContractValidator.parseBillingOrder(
            sdk.http.requestJson(
                method = "POST",
                path = "/v1/billing/orders",
                body = body,
                authenticated = true,
                idempotencyKey = idempotencyKey
            )
        )
    }
}
