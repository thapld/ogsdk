package com.ogsstudio.sdk.profile

import com.ogsstudio.sdk.OgsBillingBridge
import com.ogsstudio.sdk.OgsBillingOrder
import com.ogsstudio.sdk.OgsContractValidator
import com.ogsstudio.sdk.OgsPolicyException
import com.ogsstudio.sdk.OgsSdk
import com.ogsstudio.sdk.OgsTargetScope
import org.json.JSONObject

class WhitelabelCasinoBillingBridge : OgsBillingBridge {
    override fun allowedStoreProviders(): List<String> =
        listOf("EXTERNAL_SEAMLESS", "USDT", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN")

    override fun buildProfile(): String = "WHITELABEL_CASINO"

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
    fun createBillingBridge(): OgsBillingBridge = WhitelabelCasinoBillingBridge()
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
        return when (methodName) {
            "openCheckoutSheet", "open_checkout_sheet" -> {
                val skuId = payload.optString("sku_id", payload.optString("skuId", ""))
                val countryCode = payload.optString("country_code", payload.optString("countryCode", ""))
                val scope = OgsTargetScope.fromJson(payload.optJSONObject("target_scope"))
                sdk.billing.getCheckoutSheet(skuId, countryCode, scope).toJson()
            }
            "createOrder", "create_order", "createCheckoutOrder", "create_checkout_order" -> {
                val skuId = payload.optString("sku_id", payload.optString("skuId", ""))
                val provider = payload.optString("provider", "")
                val key = idempotencyKey ?: payload.optString("idempotency_key", payload.optString("idempotencyKey", ""))
                val scope = OgsTargetScope.fromJson(payload.optJSONObject("target_scope"))
                WhitelabelDynamicCheckoutSheet(sdk).createOrder(skuId, provider, key, scope).toJson()
            }
            else -> throw OgsPolicyException(
                "Unsupported profile method '$methodName' for build profile 'WHITELABEL_CASINO'."
            )
        }
    }
}

class WhitelabelDynamicCheckoutSheet(private val sdk: OgsSdk) {
    @JvmOverloads
    fun createOrder(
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
        val json = sdk.http.requestJson(
            method = "POST",
            path = "/v1/billing/orders",
            body = body,
            authenticated = true,
            idempotencyKey = idempotencyKey
        )
        return OgsContractValidator.parseBillingOrder(json)
    }
}
