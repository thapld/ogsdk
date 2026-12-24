import Foundation
import OGSDKCore

public struct OGSStoreKit2TransactionPayload: Sendable, Equatable {
    public let productId: String
    public let signedTransactionJws: String

    public init(productId: String, signedTransactionJws: String) {
        self.productId = productId
        self.signedTransactionJws = signedTransactionJws
    }
}

/// Thin native bridge interface wrapping Apple StoreKit 2 purchase execution.
public protocol OGSStoreKit2Adapter: Sendable {
    func purchase(productId: String, appAccountToken: UUID?) async throws -> OGSStoreKit2TransactionPayload
}

@objc public final class StoreSafeBillingAdapter: NSObject, OgsBillingAdapter, OGSObjCBillingAdapter {
    @objc public let buildProfile = "STORE_SAFE"
    @objc public let allowedProviders = ["APPLE_IAP"]

    @objc public override init() {
        super.init()
    }
}

public typealias OGSStoreSafeBillingAdapter = StoreSafeBillingAdapter

/// App Store compliant OGSDK entrypoint locked strictly to STORE_SAFE + StoreKit 2 + Rewarded Ads.
@objc public final class OGSStoreSafeSDK: NSObject, Sendable {
    @objc public let sdk: OGSDK

    public init(
        config: OGSConfig,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore = OGSInMemorySessionStore(),
        otaStateStore: OGSOTAStateStore? = nil,
        onBootRollback: (@Sendable (OGSOTARollbackEvent) -> Void)? = nil
    ) throws {
        self.sdk = try OGSDK(
            config: config,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: sessionStore,
            otaStateStore: otaStateStore,
            onBootRollback: onBootRollback
        )
        super.init()
    }

    @objc public convenience init(config: OGSConfig) throws {
        try self.init(
            config: config,
            transport: nil,
            sessionStore: OGSInMemorySessionStore(),
            otaStateStore: config.otaStateStore,
            onBootRollback: nil
        )
    }

    public func purchaseAndVerifyWithStoreKit2(
        skuId: String,
        productId: String,
        storeKit2: OGSStoreKit2Adapter,
        idempotencyKey: String,
        targetScope: OGSTargetScope? = nil,
        appAccountToken: UUID? = nil
    ) async throws -> OGSBillingOrderResponse {
        let tx = try await storeKit2.purchase(productId: productId, appAccountToken: appAccountToken)
        let req = OGSIapVerifyRequest(
            provider: "APPLE_IAP",
            skuId: skuId,
            productId: tx.productId,
            signedTransactionJws: tx.signedTransactionJws,
            targetScope: targetScope
        )
        return try await sdk.billing.verifyIap(req, idempotencyKey: idempotencyKey)
    }

    // MARK: - Objective-C Completion-Handler Wrappers

    @objc public func verifyAppleIapJSON(
        skuId: String,
        productId: String,
        signedTransactionJws: String,
        idempotencyKey: String,
        targetScope: OGSTargetScope?,
        completion: @escaping @Sendable (String?, NSError?) -> Void
    ) {
        sdk.billing.verifyIapJSON(
            provider: "APPLE_IAP",
            skuId: skuId,
            productId: productId,
            signedTransactionJws: signedTransactionJws,
            idempotencyKey: idempotencyKey,
            targetScope: targetScope,
            completion: completion
        )
    }

    @objc public func signInWithApple(
        idToken: String,
        nonce: String?,
        displayName: String?,
        completion: @escaping @Sendable (OGSSession?, NSError?) -> Void
    ) {
        sdk.auth.loginWithApple(
            idToken: idToken,
            nonce: nonce,
            displayName: displayName,
            completion: completion
        )
    }
}
