package com.ogsstudio.sdk.profile

import com.ogsstudio.sdk.OgsBillingBridge
import com.ogsstudio.sdk.OgsBillingOrder
import com.ogsstudio.sdk.OgsConfig
import com.ogsstudio.sdk.OgsHttpTransport
import com.ogsstudio.sdk.OgsIapVerifyRequest
import com.ogsstudio.sdk.OgsInMemorySessionStore
import com.ogsstudio.sdk.OgsPolicyException
import com.ogsstudio.sdk.OgsRewardedAdBridge
import com.ogsstudio.sdk.OgsSdk
import com.ogsstudio.sdk.OgsSessionStore
import com.ogsstudio.sdk.OgsTargetScope
import com.ogsstudio.sdk.OgsUrlConnectionTransport
import org.json.JSONArray
import org.json.JSONObject

data class GooglePlayPurchasePayload(
    val productId: String,
    val purchaseToken: String,
    val orderId: String? = null
)

/**
 * Thin native adapter interface wrapping Google Play Billing Library purchase flow.
 */
interface GooglePlayBillingAdapter {
    fun launchBillingFlow(productId: String, obfuscatedAccountId: String?): GooglePlayPurchasePayload
}

/**
 * Store-compliant Android flavor implementation.
 * Only Google Play Billing and store-compliant rewarded ad adapters are compiled into this artifact.
 */
class StoreSafeBillingBridge : OgsBillingBridge {
    override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
    override fun buildProfile(): String = "STORE_SAFE"

    override fun invokeProfileMethod(
        sdk: OgsSdk,
        methodName: String,
        payloadJson: String,
        idempotencyKey: String?
    ): JSONObject = OgsFlavorProfileDispatcher.invokeProfileMethod(sdk, methodName, payloadJson, idempotencyKey)
}

object OgsFlavorProfileFactory {
    @JvmStatic
    fun createBillingBridge(): OgsBillingBridge = StoreSafeBillingBridge()
}

/**
 * Fail-closed STORE_SAFE flavor profile dispatcher containing strictly store-compliant allowlist methods.
 */
object OgsFlavorProfileDispatcher {
    @JvmStatic
    fun invokeProfileMethod(
        sdk: OgsSdk,
        methodName: String,
        payloadJson: String,
        idempotencyKey: String?
    ): JSONObject = when (methodName) {
        "get_build_profile", "getBuildProfile" -> JSONObject().put("build_profile", sdk.buildProfile())
        "get_allowed_providers", "getAllowedProviders" -> JSONObject().put("providers", JSONArray(sdk.allowedProviders()))
        "get_allowed_ota_bundle_types", "getAllowedOtaBundleTypes" -> JSONObject().put("bundle_types", JSONArray(sdk.allowedOtaBundleTypes()))
        "fetch_jwks", "fetchJwks" -> sdk.auth.fetchJwks().toJson()
        else -> throw OgsPolicyException(
            "Profile method '$methodName' is forbidden under STORE_SAFE allowlist."
        )
    }
}

class OgsStoreSafeSdk @JvmOverloads constructor(
    config: OgsConfig,
    transport: OgsHttpTransport = OgsUrlConnectionTransport(config.timeoutMs),
    sessionStore: OgsSessionStore = OgsInMemorySessionStore()
) {
    val sdk: OgsSdk = OgsSdk(config, StoreSafeBillingBridge(), transport, sessionStore)

    @JvmOverloads
    fun purchaseAndVerifyWithGooglePlay(
        skuId: String,
        productId: String,
        playBilling: GooglePlayBillingAdapter,
        idempotencyKey: String,
        targetScope: OgsTargetScope? = null
    ): OgsBillingOrder {
        val openid = sdk.sessionStore.get()?.openid
        val purchase = playBilling.launchBillingFlow(productId, openid)
        return sdk.billing.verifyIap(
            OgsIapVerifyRequest(
                provider = "GOOGLE_IAP",
                skuId = skuId,
                productId = purchase.productId,
                purchaseToken = purchase.purchaseToken,
                targetScope = targetScope,
                outOrderNo = purchase.orderId
            ),
            idempotencyKey = idempotencyKey
        )
    }

    fun showRewardedAdWithIntent(
        placementId: String,
        adBridge: OgsRewardedAdBridge,
        targetScope: OgsTargetScope? = null
    ): Boolean {
        val intent = sdk.ads.createAdIntent(placementId, targetScope)
        return adBridge.showRewardedAd(placementId, intent.intentId)
    }

    companion object {
        @JvmStatic
        @JvmOverloads
        fun create(
            config: OgsConfig,
            transport: OgsHttpTransport = OgsUrlConnectionTransport(config.timeoutMs),
            sessionStore: OgsSessionStore = OgsInMemorySessionStore()
        ): OgsStoreSafeSdk = OgsStoreSafeSdk(config, transport, sessionStore)
    }
}
