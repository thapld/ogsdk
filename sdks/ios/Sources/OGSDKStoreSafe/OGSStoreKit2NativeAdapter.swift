import Foundation
import OGSDKCore

#if canImport(StoreKit)
import StoreKit

/// Built-in Apple StoreKit 2 adapter compiling cleanly on iOS 15+ and macOS 13+.
/// Verifies StoreKit 2 cryptographic transaction status before returning the signed JWS for OGS server verification.
@available(iOS 15.0, macOS 13.0, *)
@objc public final class OGSNativeStoreKit2Adapter: NSObject, OGSStoreKit2Adapter, Sendable {
    @objc public let finishTransactionAfterVerify: Bool

    @objc public init(finishTransactionAfterVerify: Bool = false) {
        self.finishTransactionAfterVerify = finishTransactionAfterVerify
        super.init()
    }

    public func purchase(productId: String, appAccountToken: UUID?) async throws -> OGSStoreKit2TransactionPayload {
        guard !productId.isEmpty else {
            throw OGSSdkError.validation("StoreKit 2 productId is required.")
        }
        let products: [Product]
        do {
            products = try await Product.products(for: [productId])
        } catch {
            throw OGSSdkError.network("Failed to load StoreKit 2 product '\(productId)': \(error.localizedDescription)")
        }
        guard let product = products.first else {
            throw OGSSdkError.validation("StoreKit 2 product '\(productId)' not found.")
        }

        var options: Set<Product.PurchaseOption> = []
        if let appAccountToken {
            options.insert(.appAccountToken(appAccountToken))
        }

        let result: Product.PurchaseResult
        do {
            result = try await product.purchase(options: options)
        } catch {
            throw OGSSdkError.network("StoreKit 2 purchase failed for '\(productId)': \(error.localizedDescription)")
        }

        switch result {
        case .success(let verification):
            switch verification {
            case .verified(let transaction):
                let jws = verification.jwsRepresentation
                guard !jws.isEmpty else {
                    throw OGSSdkError.validation("StoreKit 2 verified transaction missing JWS representation.")
                }
                if finishTransactionAfterVerify {
                    await transaction.finish()
                }
                return OGSStoreKit2TransactionPayload(
                    productId: transaction.productID,
                    signedTransactionJws: jws
                )
            case .unverified(_, let verificationError):
                throw OGSSdkError.validation(
                    "StoreKit 2 transaction verification failed: \(verificationError.localizedDescription)"
                )
            }
        case .userCancelled:
            throw OGSSdkError.validation("StoreKit 2 purchase was cancelled by the user.")
        case .pending:
            throw OGSSdkError.validation("StoreKit 2 purchase is pending external approval.")
        @unknown default:
            throw OGSSdkError.validation("StoreKit 2 returned an unknown purchase result.")
        }
    }
}

@available(iOS 15.0, macOS 13.0, *)
extension OGSStoreSafeSDK {
    /// Objective-C completion wrapper using the built-in StoreKit 2 adapter and verifying the signed JWS via OGS.
    @objc public func purchaseWithStoreKit2JSON(
        skuId: String,
        productId: String,
        idempotencyKey: String,
        targetScope: OGSTargetScope?,
        appAccountToken: UUID?,
        completion: @escaping @Sendable (String?, NSError?) -> Void
    ) {
        Task {
            do {
                let adapter = OGSNativeStoreKit2Adapter(finishTransactionAfterVerify: false)
                let order = try await self.purchaseAndVerifyWithStoreKit2(
                    skuId: skuId,
                    productId: productId,
                    storeKit2: adapter,
                    idempotencyKey: idempotencyKey,
                    targetScope: targetScope,
                    appAccountToken: appAccountToken
                )
                let data = try JSONEncoder().encode(order)
                completion(String(data: data, encoding: .utf8), nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }
}
#endif
