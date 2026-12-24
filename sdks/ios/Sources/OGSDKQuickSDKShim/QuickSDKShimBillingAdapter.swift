import Foundation
import OGSDKCore

@objc public final class QuickSDKShimBillingAdapter: NSObject, OgsBillingAdapter {
    @objc public let buildProfile = "QUICKSDK_SHIM"
    @objc public let allowedProviders = [
        "APPLE_IAP",
        "VNPAY",
        "MOMO",
        "VIETQR",
        "OGS_PLATFORM_COIN"
    ]

    @objc public override init() {
        super.init()
    }
}

public struct OGSQuickSDKUserData: Sendable, Codable, Equatable {
    public let uid: String
    public let isGuest: Bool
    public let age: Int
}

public struct OGSQuickSDKCheckUserResponse: Sendable, Codable, Equatable {
    public let status: Bool
    public let message: String
    public let data: OGSQuickSDKUserData
}

public struct OGSLegacyUidLinkResponse: Sendable, Codable, Equatable {
    public let openid: String
    public let appId: String
    public let legacyUid: String

    enum CodingKeys: String, CodingKey {
        case openid
        case appId = "app_id"
        case legacyUid = "legacy_uid"
    }
}

@objc public final class OGSQuickSDKShimSDK: NSObject, Sendable {
    @objc public let sdk: OGSDK

    public init(
        config: OGSConfig,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore = OGSInMemorySessionStore()
    ) throws {
        self.sdk = try OGSDK(
            config: config,
            adapter: QuickSDKShimBillingAdapter(),
            transport: transport,
            sessionStore: sessionStore
        )
        super.init()
    }

    public func checkUserInfo(
        uid: String,
        token: String,
        productCode: String? = nil,
        useGet: Bool = false
    ) async throws -> OGSQuickSDKCheckUserResponse {
        guard !uid.isEmpty, !token.isEmpty else {
            throw OGSSdkError.validation("uid and token are required.")
        }
        if useGet {
            return try await sdk.http.requestJSON(
                method: "GET",
                path: "/compat/quicksdk/checkUserInfo",
                query: ["uid": uid, "token": token, "product_code": productCode]
            )
        }
        struct Payload: Encodable {
            let uid: String
            let token: String
            let product_code: String?
        }
        let body = try JSONEncoder().encode(Payload(uid: uid, token: token, product_code: productCode))
        return try await sdk.http.requestJSON(
            method: "POST",
            path: "/compat/quicksdk/checkUserInfo",
            bodyData: body
        )
    }

    public func linkLegacyUid(
        legacyProvider: String,
        legacyUid: String,
        proofToken: String
    ) async throws -> OGSLegacyUidLinkResponse {
        struct Payload: Encodable {
            let app_id: String
            let legacy_provider: String
            let legacy_uid: String
            let proof_token: String
        }
        let body = try JSONEncoder().encode(
            Payload(
                app_id: sdk.config.appId,
                legacy_provider: legacyProvider,
                legacy_uid: legacyUid,
                proof_token: proofToken
            )
        )
        return try await sdk.http.requestJSON(
            method: "POST",
            path: "/v1/auth/legacy/link",
            bodyData: body,
            authenticated: true
        )
    }

    /// Registers QUICKSDK_SHIM adapter, order creator, and profile method handlers with OGSUnityBridgeRuntime
    /// without creating any dependency from OGSDKCore or OGSDKStoreSafe on this non-store target.
    public static func registerWithUnityBridge() {
        let adapter = QuickSDKShimBillingAdapter()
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
        case "checkUserInfo", "check_user_info":
            guard let uid = payload["uid"]?.stringValue, !uid.isEmpty,
                  let token = payload["token"]?.stringValue, !token.isEmpty else {
                throw OGSSdkError.validation("uid and token are required.")
            }
            let productCode = (payload["product_code"] ?? payload["productCode"])?.stringValue
            let useGet = (payload["use_get"] ?? payload["useGet"])?.boolValue ?? false
            let res: OGSQuickSDKCheckUserResponse
            if useGet {
                res = try await sdk.http.requestJSON(
                    method: "GET",
                    path: "/compat/quicksdk/checkUserInfo",
                    query: ["uid": uid, "token": token, "product_code": productCode]
                )
            } else {
                struct Body: Encodable {
                    let uid: String
                    let token: String
                    let product_code: String?
                }
                let body = try JSONEncoder().encode(Body(uid: uid, token: token, product_code: productCode))
                res = try await sdk.http.requestJSON(
                    method: "POST",
                    path: "/compat/quicksdk/checkUserInfo",
                    bodyData: body
                )
            }
            return try encodeToJSONValue(res)

        case "linkLegacyUid", "link_legacy_uid":
            guard let legacyProvider = (payload["legacy_provider"] ?? payload["legacyProvider"])?.stringValue, !legacyProvider.isEmpty,
                  let legacyUid = (payload["legacy_uid"] ?? payload["legacyUid"])?.stringValue, !legacyUid.isEmpty,
                  let proofToken = (payload["proof_token"] ?? payload["proofToken"])?.stringValue, !proofToken.isEmpty else {
                throw OGSSdkError.validation("legacy_provider, legacy_uid, and proof_token are required.")
            }
            struct Body: Encodable {
                let app_id: String
                let legacy_provider: String
                let legacy_uid: String
                let proof_token: String
            }
            let body = try JSONEncoder().encode(
                Body(
                    app_id: sdk.config.appId,
                    legacy_provider: legacyProvider,
                    legacy_uid: legacyUid,
                    proof_token: proofToken
                )
            )
            let res: OGSLegacyUidLinkResponse = try await sdk.http.requestJSON(
                method: "POST",
                path: "/v1/auth/legacy/link",
                bodyData: body,
                authenticated: true
            )
            return try encodeToJSONValue(res)

        case "submitQuickSdkCallback", "submit_quicksdk_callback":
            guard let ntData = (payload["nt_data"] ?? payload["ntData"])?.stringValue, !ntData.isEmpty,
                  let sign = payload["sign"]?.stringValue, !sign.isEmpty,
                  let md5Sign = (payload["md5Sign"] ?? payload["md5_sign"])?.stringValue, !md5Sign.isEmpty else {
                throw OGSSdkError.validation("nt_data, sign, and md5Sign are required for QuickSDK callback.")
            }
            struct CallbackBody: Encodable {
                let nt_data: String
                let sign: String
                let md5Sign: String
            }
            let body = try JSONEncoder().encode(CallbackBody(nt_data: ntData, sign: sign, md5Sign: md5Sign))
            let resp = try await sdk.http.requestRaw(
                method: "POST",
                path: "/compat/quicksdk/callback",
                bodyData: body
            )
            let text = String(data: resp.body, encoding: .utf8) ?? ""
            return .object(["status_code": .int(resp.statusCode), "body": .string(text)])

        case "createOrder", "create_order", "createCheckoutOrder", "create_checkout_order":
            let order = try await handleCreateOrder(sdk: sdk, payload: payload, idempotencyKey: idempotencyKey)
            return try encodeToJSONValue(order)

        default:
            throw OGSSdkError.policyDenied(
                "Unsupported profile method '\(methodName)' for build profile 'QUICKSDK_SHIM'."
            )
        }
    }
}

@_cdecl("ogsdk_ios_register_quicksdk_shim_profile")
public func ogsdk_ios_register_quicksdk_shim_profile() -> Bool {
    OGSQuickSDKShimSDK.registerWithUnityBridge()
    return true
}
