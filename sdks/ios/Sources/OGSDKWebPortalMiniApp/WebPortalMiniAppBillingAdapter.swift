import Foundation
import OGSDKCore

@objc public final class WebPortalMiniAppBillingAdapter: NSObject, OgsBillingAdapter {
    @objc public let buildProfile = "WEB_PORTAL_MINIAPP"
    @objc public let allowedProviders = [
        "VNPAY",
        "MOMO",
        "VIETQR",
        "STRIPE",
        "USDT",
        "SCRATCH_CARD",
        "OGS_PLATFORM_COIN"
    ]

    @objc public override init() {
        super.init()
    }
}

public struct OGSOtpDispatchResponse: Sendable, Codable, Equatable {
    public let dispatchId: String
    public let cooldownSec: Int

    enum CodingKeys: String, CodingKey {
        case dispatchId = "dispatch_id"
        case cooldownSec = "cooldown_sec"
    }
}

public struct OGSVerifySmsOtpResponse: Sendable, Codable, Equatable {
    public let verified: Bool
    public let auth: OGSSession?
}

@objc public final class OGSWebPortalMiniAppSDK: NSObject, Sendable {
    @objc public let sdk: OGSDK

    public init(
        config: OGSConfig,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore = OGSInMemorySessionStore()
    ) throws {
        self.sdk = try OGSDK(
            config: config,
            adapter: WebPortalMiniAppBillingAdapter(),
            transport: transport,
            sessionStore: sessionStore
        )
        super.init()
    }

    public func loginTelegramMiniApp(initData: String, startParam: String? = nil) async throws -> OGSSession {
        guard !initData.isEmpty else {
            throw OGSSdkError.validation("init_data is required.")
        }
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let init_data: String
            let start_param: String?
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: sdk.config.tenantId,
                app_id: sdk.config.appId,
                init_data: initData,
                start_param: startParam
            )
        )
        let session: OGSSession = try await sdk.http.requestJSON(
            method: "POST",
            path: "/v1/auth/telegram/miniapp",
            bodyData: body
        )
        sdk.sessionStore.save(session)
        return session
    }

    public func createCheckoutOrder(
        skuId: String,
        provider: String,
        idempotencyKey: String,
        targetScope: OGSTargetScope? = nil,
        outOrderNo: String? = nil,
        returnUrl: String? = nil
    ) async throws -> OGSBillingOrderResponse {
        guard sdk.adapter.allowedProviders.contains(provider) else {
            throw OGSSdkError.policyDenied(
                "Provider '\(provider)' is forbidden under profile '\(sdk.adapter.buildProfile)'."
            )
        }
        try OGSContractValidator.validateIdempotencyKey(idempotencyKey)
        try targetScope?.validate()
        struct Payload: Encodable {
            let sku_id: String
            let build_profile: String
            let provider: String
            let target_scope: OGSTargetScope?
            let out_order_no: String?
            let return_url: String?
        }
        let body = try JSONEncoder().encode(
            Payload(
                sku_id: skuId,
                build_profile: sdk.adapter.buildProfile,
                provider: provider,
                target_scope: targetScope,
                out_order_no: outOrderNo,
                return_url: returnUrl
            )
        )
        let order: OGSBillingOrderResponse = try await sdk.http.requestJSON(
            method: "POST",
            path: "/v1/billing/orders",
            bodyData: body,
            authenticated: true,
            idempotencyKey: idempotencyKey
        )
        guard OGSDecimalAmount.isValid(order.grossFiatDec) else {
            throw OGSSdkError.validation("Invalid gross_fiat_dec '\(order.grossFiatDec)'.")
        }
        return order
    }

    public func sendSmsOtp(
        countryCode: String,
        phoneE164: String,
        purpose: String,
        idempotencyKey: String
    ) async throws -> OGSOtpDispatchResponse {
        try OGSContractValidator.validateCountryCode(countryCode)
        guard phoneE164.range(of: "^\\+[1-9][0-9]{6,14}$", options: .regularExpression) != nil else {
            throw OGSSdkError.validation("Invalid E.164 phone number.")
        }
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let country_code: String
            let phone_e164: String
            let purpose: String
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: sdk.config.tenantId,
                app_id: sdk.config.appId,
                country_code: countryCode,
                phone_e164: phoneE164,
                purpose: purpose
            )
        )
        return try await sdk.http.requestJSON(
            method: "POST",
            path: "/v1/messaging/sms/otp",
            bodyData: body,
            idempotencyKey: idempotencyKey
        )
    }

    public func verifySmsOtp(dispatchId: String, otpCode: String) async throws -> OGSVerifySmsOtpResponse {
        guard otpCode.range(of: "^[0-9]{6}$", options: .regularExpression) != nil else {
            throw OGSSdkError.validation("otp_code must be 6 digits.")
        }
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let dispatch_id: String
            let otp_code: String
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: sdk.config.tenantId,
                app_id: sdk.config.appId,
                dispatch_id: dispatchId,
                otp_code: otpCode
            )
        )
        let res: OGSVerifySmsOtpResponse = try await sdk.http.requestJSON(
            method: "POST",
            path: "/v1/messaging/sms/otp/verify",
            bodyData: body
        )
        if res.verified, let auth = res.auth {
            sdk.sessionStore.save(auth)
        }
        return res
    }

    public func sendTelegramOtp(
        telegramUserId: String,
        purpose: String,
        idempotencyKey: String
    ) async throws -> OGSOtpDispatchResponse {
        guard !telegramUserId.isEmpty else {
            throw OGSSdkError.validation("telegram_user_id is required.")
        }
        guard !purpose.isEmpty else {
            throw OGSSdkError.validation("purpose is required.")
        }
        try OGSContractValidator.validateIdempotencyKey(idempotencyKey)
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let telegram_user_id: String
            let purpose: String
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: sdk.config.tenantId,
                app_id: sdk.config.appId,
                telegram_user_id: telegramUserId,
                purpose: purpose
            )
        )
        return try await sdk.http.requestJSON(
            method: "POST",
            path: "/v1/messaging/telegram/otp",
            bodyData: body,
            idempotencyKey: idempotencyKey
        )
    }

    /// Registers WEB_PORTAL_MINIAPP adapter, order creator, and profile method handlers with OGSUnityBridgeRuntime
    /// without creating any dependency from OGSDKCore or OGSDKStoreSafe on this non-store target.
    public static func registerWithUnityBridge() {
        let adapter = WebPortalMiniAppBillingAdapter()
        OGSUnityBridgeRuntime.shared.registerAdapter(
            adapter,
            createOrderHandler: { sdk, payload, idempotencyKey in
                try await Self.handleCreateOrder(sdk: sdk, payload: payload, idempotencyKey: idempotencyKey)
            },
            profileMethodHandler: { sdk, methodName, payload, idempotencyKey in
                try await Self.handleProfileMethod(
                    sdk: sdk,
                    methodName: methodName,
                    payload: payload,
                    idempotencyKey: idempotencyKey
                )
            }
        )
    }

    private static func decodeTargetScope(_ payload: [String: OGSJSONValue]) -> OGSTargetScope? {
        guard let obj = (payload["target_scope"] ?? payload["targetScope"])?.objectValue else {
            return nil
        }
        return OGSTargetScope(
            serverId: (obj["server_id"] ?? obj["serverId"])?.stringValue,
            roleId: (obj["role_id"] ?? obj["roleId"])?.stringValue,
            contentRef: (obj["content_ref"] ?? obj["contentRef"])?.stringValue
        )
    }

    private static func encodeToJSONValue<T: Encodable>(_ value: T) throws -> OGSJSONValue {
        let data = try JSONEncoder().encode(value)
        return try JSONDecoder().decode(OGSJSONValue.self, from: data)
    }

    private static func handleCreateOrder(
        sdk: OGSDK,
        payload: [String: OGSJSONValue],
        idempotencyKey: String?
    ) async throws -> OGSBillingOrderResponse {
        guard let skuId = (payload["sku_id"] ?? payload["skuId"])?.stringValue, !skuId.isEmpty else {
            throw OGSSdkError.validation("sku_id is required.")
        }
        guard let provider = payload["provider"]?.stringValue, !provider.isEmpty else {
            throw OGSSdkError.validation("provider is required.")
        }
        guard sdk.adapter.allowedProviders.contains(provider) else {
            throw OGSSdkError.policyDenied(
                "Provider '\(provider)' is forbidden under profile '\(sdk.adapter.buildProfile)'."
            )
        }
        let key = idempotencyKey ?? (payload["idempotency_key"] ?? payload["idempotencyKey"])?.stringValue ?? ""
        try OGSContractValidator.validateIdempotencyKey(key)
        let targetScope = decodeTargetScope(payload)
        try targetScope?.validate()

        struct OrderBody: Encodable {
            let sku_id: String
            let build_profile: String
            let provider: String
            let target_scope: OGSTargetScope?
            let out_order_no: String?
            let return_url: String?
        }
        let body = try JSONEncoder().encode(
            OrderBody(
                sku_id: skuId,
                build_profile: sdk.adapter.buildProfile,
                provider: provider,
                target_scope: targetScope,
                out_order_no: (payload["out_order_no"] ?? payload["outOrderNo"])?.stringValue,
                return_url: (payload["return_url"] ?? payload["returnUrl"])?.stringValue
            )
        )
        let order: OGSBillingOrderResponse = try await sdk.http.requestJSON(
            method: "POST",
            path: "/v1/billing/orders",
            bodyData: body,
            authenticated: true,
            idempotencyKey: key
        )
        guard OGSDecimalAmount.isValid(order.grossFiatDec) else {
            throw OGSSdkError.validation("Invalid gross_fiat_dec '\(order.grossFiatDec)'.")
        }
        return order
    }

    private static func handleProfileMethod(
        sdk: OGSDK,
        methodName: String,
        payload: [String: OGSJSONValue],
        idempotencyKey: String?
    ) async throws -> OGSJSONValue {
        switch methodName {
        case "loginTelegramMiniApp", "login_telegram_miniapp":
            guard let initData = (payload["init_data"] ?? payload["initData"])?.stringValue, !initData.isEmpty else {
                throw OGSSdkError.validation("init_data is required.")
            }
            struct Body: Encodable {
                let tenant_id: String
                let app_id: String
                let init_data: String
                let start_param: String?
            }
            let body = try JSONEncoder().encode(
                Body(
                    tenant_id: (payload["tenant_id"] ?? payload["tenantId"])?.stringValue ?? sdk.config.tenantId,
                    app_id: (payload["app_id"] ?? payload["appId"])?.stringValue ?? sdk.config.appId,
                    init_data: initData,
                    start_param: (payload["start_param"] ?? payload["startParam"])?.stringValue
                )
            )
            let session: OGSSession = try await sdk.http.requestJSON(
                method: "POST",
                path: "/v1/auth/telegram/miniapp",
                bodyData: body
            )
            sdk.sessionStore.save(session)
            return try encodeToJSONValue(session)

        case "openCheckoutSheet", "open_checkout_sheet":
            guard let skuId = (payload["sku_id"] ?? payload["skuId"])?.stringValue, !skuId.isEmpty else {
                throw OGSSdkError.validation("sku_id is required.")
            }
            guard let countryCode = (payload["country_code"] ?? payload["countryCode"])?.stringValue, !countryCode.isEmpty else {
                throw OGSSdkError.validation("country_code is required.")
            }
            let sheet = try await sdk.billing.getCheckoutSheet(
                skuId: skuId,
                countryCode: countryCode,
                targetScope: decodeTargetScope(payload)
            )
            return try encodeToJSONValue(sheet)

        case "createCheckoutOrder", "create_checkout_order":
            let order = try await handleCreateOrder(sdk: sdk, payload: payload, idempotencyKey: idempotencyKey)
            return try encodeToJSONValue(order)

        case "sendSmsOtp", "send_sms_otp":
            guard let countryCode = (payload["country_code"] ?? payload["countryCode"])?.stringValue else {
                throw OGSSdkError.validation("country_code is required.")
            }
            guard let phoneE164 = (payload["phone_e164"] ?? payload["phoneE164"])?.stringValue else {
                throw OGSSdkError.validation("phone_e164 is required.")
            }
            guard let purpose = payload["purpose"]?.stringValue, !purpose.isEmpty else {
                throw OGSSdkError.validation("purpose is required.")
            }
            let key = idempotencyKey ?? (payload["idempotency_key"] ?? payload["idempotencyKey"])?.stringValue ?? ""
            try OGSContractValidator.validateIdempotencyKey(key)
            try OGSContractValidator.validateCountryCode(countryCode)
            guard phoneE164.range(of: "^\\+[1-9][0-9]{6,14}$", options: .regularExpression) != nil else {
                throw OGSSdkError.validation("Invalid E.164 phone number.")
            }
            struct SmsBody: Encodable {
                let tenant_id: String
                let app_id: String
                let country_code: String
                let phone_e164: String
                let purpose: String
            }
            let body = try JSONEncoder().encode(
                SmsBody(
                    tenant_id: sdk.config.tenantId,
                    app_id: sdk.config.appId,
                    country_code: countryCode,
                    phone_e164: phoneE164,
                    purpose: purpose
                )
            )
            let res: OGSOtpDispatchResponse = try await sdk.http.requestJSON(
                method: "POST",
                path: "/v1/messaging/sms/otp",
                bodyData: body,
                idempotencyKey: key
            )
            return try encodeToJSONValue(res)

        case "verifySmsOtp", "verify_sms_otp":
            guard let dispatchId = (payload["dispatch_id"] ?? payload["dispatchId"])?.stringValue, !dispatchId.isEmpty else {
                throw OGSSdkError.validation("dispatch_id is required.")
            }
            guard let otpCode = (payload["otp_code"] ?? payload["otpCode"])?.stringValue,
                  otpCode.range(of: "^[0-9]{6}$", options: .regularExpression) != nil else {
                throw OGSSdkError.validation("otp_code must be 6 digits.")
            }
            struct VerifyBody: Encodable {
                let tenant_id: String
                let app_id: String
                let dispatch_id: String
                let otp_code: String
            }
            let body = try JSONEncoder().encode(
                VerifyBody(
                    tenant_id: sdk.config.tenantId,
                    app_id: sdk.config.appId,
                    dispatch_id: dispatchId,
                    otp_code: otpCode
                )
            )
            let res: OGSVerifySmsOtpResponse = try await sdk.http.requestJSON(
                method: "POST",
                path: "/v1/messaging/sms/otp/verify",
                bodyData: body
            )
            if res.verified, let auth = res.auth {
                sdk.sessionStore.save(auth)
            }
            return try encodeToJSONValue(res)

        case "sendTelegramOtp", "send_telegram_otp":
            guard let telegramUserId = (payload["telegram_user_id"] ?? payload["telegramUserId"])?.stringValue,
                  !telegramUserId.isEmpty else {
                throw OGSSdkError.validation("telegram_user_id is required.")
            }
            guard let purpose = payload["purpose"]?.stringValue, !purpose.isEmpty else {
                throw OGSSdkError.validation("purpose is required.")
            }
            let key = idempotencyKey ?? (payload["idempotency_key"] ?? payload["idempotencyKey"])?.stringValue ?? ""
            try OGSContractValidator.validateIdempotencyKey(key)
            struct TgOtpBody: Encodable {
                let tenant_id: String
                let app_id: String
                let telegram_user_id: String
                let purpose: String
            }
            let body = try JSONEncoder().encode(
                TgOtpBody(
                    tenant_id: sdk.config.tenantId,
                    app_id: sdk.config.appId,
                    telegram_user_id: telegramUserId,
                    purpose: purpose
                )
            )
            let res: OGSOtpDispatchResponse = try await sdk.http.requestJSON(
                method: "POST",
                path: "/v1/messaging/telegram/otp",
                bodyData: body,
                idempotencyKey: key
            )
            return try encodeToJSONValue(res)

        default:
            throw OGSSdkError.policyDenied(
                "Unsupported profile method '\(methodName)' for build profile 'WEB_PORTAL_MINIAPP'."
            )
        }
    }
}

@_cdecl("ogsdk_ios_register_web_portal_miniapp_profile")
public func ogsdk_ios_register_web_portal_miniapp_profile() -> Bool {
    OGSWebPortalMiniAppSDK.registerWithUnityBridge()
    return true
}
