package com.ogsstudio.sdk.profile

import com.ogsstudio.sdk.OgsBillingBridge
import com.ogsstudio.sdk.OgsBillingOrder
import com.ogsstudio.sdk.OgsContractValidator
import com.ogsstudio.sdk.OgsPolicyException
import com.ogsstudio.sdk.OgsSdk
import com.ogsstudio.sdk.OgsSession
import com.ogsstudio.sdk.OgsTargetScope
import com.ogsstudio.sdk.OgsValidationException
import org.json.JSONObject

class WebPortalMiniappBillingBridge : OgsBillingBridge {
    override fun allowedStoreProviders(): List<String> =
        listOf("VNPAY", "MOMO", "VIETQR", "STRIPE", "USDT", "SCRATCH_CARD", "OGS_PLATFORM_COIN")

    override fun buildProfile(): String = "WEB_PORTAL_MINIAPP"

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
    fun createBillingBridge(): OgsBillingBridge = WebPortalMiniappBillingBridge()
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
            "createCheckoutOrder", "create_checkout_order", "createOrder", "create_order" -> {
                val skuId = payload.optString("sku_id", payload.optString("skuId", ""))
                val provider = payload.optString("provider", "")
                val key = idempotencyKey ?: payload.optString("idempotency_key", payload.optString("idempotencyKey", ""))
                val scope = OgsTargetScope.fromJson(payload.optJSONObject("target_scope"))
                val outOrderNo = payload.optString("out_order_no", "").ifEmpty { null }
                val returnUrl = payload.optString("return_url", "").ifEmpty { null }
                DynamicCheckoutSheet(sdk)
                    .createCheckoutOrder(skuId, provider, key, scope, outOrderNo, returnUrl)
                    .toJson()
            }
            "loginTelegramMiniApp", "login_telegram_miniapp" -> {
                val initData = payload.optString("init_data", payload.optString("initData", ""))
                val startParam = payload.optString("start_param", payload.optString("startParam", "")).ifEmpty { null }
                val session = TelegramMiniAppBridge(sdk).loginWithInitData(initData, startParam)
                OgsContractValidator.sessionToJson(session)
            }
            "sendSmsOtp", "send_sms_otp" -> {
                val cc = payload.optString("country_code", payload.optString("countryCode", ""))
                val phone = payload.optString("phone_e164", payload.optString("phoneE164", ""))
                val purpose = payload.optString("purpose", "")
                val key = idempotencyKey ?: payload.optString("idempotency_key", payload.optString("idempotencyKey", ""))
                val res = TelegramMiniAppBridge(sdk).sendSmsOtp(cc, phone, purpose, key)
                JSONObject().put("dispatch_id", res.dispatchId).put("cooldown_sec", res.cooldownSec)
            }
            "verifySmsOtp", "verify_sms_otp" -> {
                val dispatchId = payload.optString("dispatch_id", payload.optString("dispatchId", ""))
                val otpCode = payload.optString("otp_code", payload.optString("otpCode", ""))
                val res = TelegramMiniAppBridge(sdk).verifySmsOtp(dispatchId, otpCode)
                JSONObject().apply {
                    put("verified", res.verified)
                    res.auth?.let { put("auth", OgsContractValidator.sessionToJson(it)) }
                }
            }
            "sendTelegramOtp", "send_telegram_otp" -> {
                val tgUserId = payload.optString("telegram_user_id", payload.optString("telegramUserId", ""))
                val purpose = payload.optString("purpose", "")
                val key = idempotencyKey ?: payload.optString("idempotency_key", payload.optString("idempotencyKey", ""))
                val res = TelegramMiniAppBridge(sdk).sendTelegramOtp(tgUserId, purpose, key)
                JSONObject().put("dispatch_id", res.dispatchId).put("cooldown_sec", res.cooldownSec)
            }
            else -> throw OgsPolicyException(
                "Unsupported profile method '$methodName' for build profile 'WEB_PORTAL_MINIAPP'."
            )
        }
    }
}

data class OgsOtpDispatchResult(val dispatchId: String, val cooldownSec: Int)
data class OgsVerifyOtpResult(val verified: Boolean, val auth: OgsSession?)

class DynamicCheckoutSheet(private val sdk: OgsSdk) {
    @JvmOverloads
    fun createCheckoutOrder(
        skuId: String,
        provider: String,
        idempotencyKey: String,
        targetScope: OgsTargetScope? = null,
        outOrderNo: String? = null,
        returnUrl: String? = null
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
            outOrderNo?.let { put("out_order_no", it) }
            returnUrl?.let { put("return_url", it) }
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

class TelegramMiniAppBridge(private val sdk: OgsSdk) {
    @JvmOverloads
    fun loginWithInitData(initData: String, startParam: String? = null): OgsSession {
        if (initData.isEmpty()) throw OgsValidationException("init_data is required.")
        val body = JSONObject().apply {
            put("tenant_id", sdk.config.tenantId)
            put("app_id", sdk.config.appId)
            put("init_data", initData)
            startParam?.let { put("start_param", it) }
        }
        val session = OgsContractValidator.parseSession(
            sdk.http.requestJson("POST", "/v1/auth/telegram/miniapp", body = body)
        )
        sdk.sessionStore.set(session)
        return session
    }

    fun sendSmsOtp(
        countryCode: String,
        phoneE164: String,
        purpose: String,
        idempotencyKey: String
    ): OgsOtpDispatchResult {
        OgsContractValidator.validateCountryCode(countryCode)
        if (!Regex("^\\+[1-9][0-9]{6,14}$").matches(phoneE164)) {
            throw OgsValidationException("phone_e164 must be a valid E.164 phone number.")
        }
        val body = JSONObject().apply {
            put("tenant_id", sdk.config.tenantId)
            put("app_id", sdk.config.appId)
            put("country_code", countryCode)
            put("phone_e164", phoneE164)
            put("purpose", purpose)
        }
        val json = sdk.http.requestJson(
            method = "POST",
            path = "/v1/messaging/sms/otp",
            body = body,
            idempotencyKey = idempotencyKey
        )
        return OgsOtpDispatchResult(json.getString("dispatch_id"), json.getInt("cooldown_sec"))
    }

    fun verifySmsOtp(dispatchId: String, otpCode: String): OgsVerifyOtpResult {
        if (!Regex("^[0-9]{6}$").matches(otpCode)) {
            throw OgsValidationException("otp_code must be 6 numeric digits.")
        }
        val body = JSONObject().apply {
            put("tenant_id", sdk.config.tenantId)
            put("app_id", sdk.config.appId)
            put("dispatch_id", dispatchId)
            put("otp_code", otpCode)
        }
        val json = sdk.http.requestJson("POST", "/v1/messaging/sms/otp/verify", body = body)
        val verified = json.getBoolean("verified")
        val auth = if (json.has("auth") && !json.isNull("auth")) {
            OgsContractValidator.parseSession(json.getJSONObject("auth")).also {
                if (verified) sdk.sessionStore.set(it)
            }
        } else null
        return OgsVerifyOtpResult(verified, auth)
    }

    fun sendTelegramOtp(
        telegramUserId: String,
        purpose: String,
        idempotencyKey: String
    ): OgsOtpDispatchResult {
        val body = JSONObject().apply {
            put("tenant_id", sdk.config.tenantId)
            put("app_id", sdk.config.appId)
            put("telegram_user_id", telegramUserId)
            put("purpose", purpose)
        }
        val json = sdk.http.requestJson(
            method = "POST",
            path = "/v1/messaging/telegram/otp",
            body = body,
            idempotencyKey = idempotencyKey
        )
        return OgsOtpDispatchResult(json.getString("dispatch_id"), json.getInt("cooldown_sec"))
    }
}
