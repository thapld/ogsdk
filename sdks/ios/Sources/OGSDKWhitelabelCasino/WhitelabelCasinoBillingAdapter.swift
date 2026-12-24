import Foundation
import OGSDKCore

@objc public final class WhitelabelCasinoBillingAdapter: NSObject, OgsBillingAdapter {
    @objc public let buildProfile = "WHITELABEL_CASINO"
    @objc public let allowedProviders = [
        "EXTERNAL_SEAMLESS",
        "USDT",
        "VNPAY",
        "MOMO",
        "VIETQR",
        "OGS_PLATFORM_COIN"
    ]

    @objc public override init() {
        super.init()
    }
}

@objc public final class OGSWhitelabelCasinoSDK: NSObject, Sendable {
    @objc public let sdk: OGSDK

    public init(
        config: OGSConfig,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore = OGSInMemorySessionStore()
    ) throws {
        self.sdk = try OGSDK(
            config: config,
            adapter: WhitelabelCasinoBillingAdapter(),
            transport: transport,
            sessionStore: sessionStore
        )
        super.init()
    }

    public func createOrder(
        skuId: String,
        provider: String,
        idempotencyKey: String,
        targetScope: OGSTargetScope? = nil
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
        }
        let body = try JSONEncoder().encode(
            Payload(
                sku_id: skuId,
                build_profile: sdk.adapter.buildProfile,
                provider: provider,
                target_scope: targetScope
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

    /// Registers WHITELABEL_CASINO adapter, order creator, and profile method handlers with OGSUnityBridgeRuntime
    /// without creating any dependency from OGSDKCore or OGSDKStoreSafe on this non-store target.
    public static func registerWithUnityBridge() {
        let adapter = WhitelabelCasinoBillingAdapter()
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
        }
        let body = try JSONEncoder().encode(
            OrderBody(
                sku_id: skuId,
                build_profile: sdk.adapter.buildProfile,
                provider: provider,
                target_scope: targetScope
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

        case "createOrder", "create_order", "createCheckoutOrder", "create_checkout_order":
            let order = try await handleCreateOrder(sdk: sdk, payload: payload, idempotencyKey: idempotencyKey)
            return try encodeToJSONValue(order)

        default:
            throw OGSSdkError.policyDenied(
                "Unsupported profile method '\(methodName)' for build profile 'WHITELABEL_CASINO'."
            )
        }
    }
}

@_cdecl("ogsdk_ios_register_whitelabel_casino_profile")
public func ogsdk_ios_register_whitelabel_casino_profile() -> Bool {
    OGSWhitelabelCasinoSDK.registerWithUnityBridge()
    return true
}
