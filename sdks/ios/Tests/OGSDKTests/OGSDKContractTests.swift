import CryptoKit
import Foundation

@testable import OGSDKCore
@testable import OGSDKStoreSafe
@testable import OGSDKWebPortalMiniApp

private actor MockTransport: OGSHttpTransport {
    private var recordedRequests: [OGSHttpRequest] = []
    private let handler: @Sendable (OGSHttpRequest) throws -> OGSHttpResponse

    init(handler: @escaping @Sendable (OGSHttpRequest) throws -> OGSHttpResponse) {
        self.handler = handler
    }

    var requests: [OGSHttpRequest] {
        recordedRequests
    }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        recordedRequests.append(request)
        return try handler(request)
    }
}

private struct MockStoreKit2: OGSStoreKit2Adapter {
    func purchase(productId: String, appAccountToken: UUID?) async throws -> OGSStoreKit2TransactionPayload {
        OGSStoreKit2TransactionPayload(
            productId: productId,
            signedTransactionJws: "eyJhbGciOiJFUzI1NiJ9.payload.sig"
        )
    }
}

private func buildStoredZip(entries: [(name: String, content: Data, externalAttrs: UInt32)]) -> Data {
    func append16(_ d: inout Data, _ v: UInt16) {
        d.append(UInt8(v & 0xFF))
        d.append(UInt8((v >> 8) & 0xFF))
    }
    func append32(_ d: inout Data, _ v: UInt32) {
        d.append(UInt8(v & 0xFF))
        d.append(UInt8((v >> 8) & 0xFF))
        d.append(UInt8((v >> 16) & 0xFF))
        d.append(UInt8((v >> 24) & 0xFF))
    }
    var out = Data()
    var cd = Data()
    for e in entries {
        let off = UInt32(out.count)
        let nameBytes = Array(e.name.utf8)
        let sz = UInt32(e.content.count)
        append32(&out, 0x04034b50)
        append16(&out, 20)
        append16(&out, 0x0800)
        append16(&out, 0)
        append16(&out, 0)
        append16(&out, 0)
        append32(&out, 0)
        append32(&out, sz)
        append32(&out, sz)
        append16(&out, UInt16(nameBytes.count))
        append16(&out, 0)
        out.append(contentsOf: nameBytes)
        out.append(e.content)

        append32(&cd, 0x02014b50)
        append16(&cd, (3 << 8) | 20)
        append16(&cd, 20)
        append16(&cd, 0x0800)
        append16(&cd, 0)
        append16(&cd, 0)
        append16(&cd, 0)
        append32(&cd, 0)
        append32(&cd, sz)
        append32(&cd, sz)
        append16(&cd, UInt16(nameBytes.count))
        append16(&cd, 0)
        append16(&cd, 0)
        append16(&cd, 0)
        append16(&cd, 0)
        append32(&cd, e.externalAttrs)
        append32(&cd, off)
        cd.append(contentsOf: nameBytes)
    }
    let cdOff = UInt32(out.count)
    let cdSz = UInt32(cd.count)
    out.append(cd)
    append32(&out, 0x06054b50)
    append16(&out, 0)
    append16(&out, 0)
    append16(&out, UInt16(entries.count))
    append16(&out, UInt16(entries.count))
    append32(&out, cdSz)
    append32(&out, cdOff)
    append16(&out, 0)
    return out
}

private enum OGSDKContractTestRunner {
    static func repoRootURL() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    static func loadVectorData(_ relativePath: String) throws -> Data {
        try Data(contentsOf: repoRootURL().appendingPathComponent(relativePath))
    }

    static func verifyCheckoutSkuDecimalVectors() throws {
        struct Vector: Decodable {
            let valid_decimals: [String]
            let invalid_decimals: [String]
        }
        let vector = try JSONDecoder().decode(
            Vector.self,
            from: loadVectorData("contracts/test-vectors/checkout-sku-decimal.json")
        )
        for valid in vector.valid_decimals {
            guard OGSDecimalAmount.isValid(valid) else {
                throw OGSSdkError.validation("Expected valid decimal: \(valid)")
            }
            let parsed = try OGSDecimalAmount.parse(valid)
            guard parsed.rawValue == valid else {
                throw OGSSdkError.validation("Parsed mismatch for \(valid)")
            }
        }
        for invalid in vector.invalid_decimals {
            guard !OGSDecimalAmount.isValid(invalid) else {
                throw OGSSdkError.validation("Expected invalid decimal: \(invalid)")
            }
            do {
                _ = try OGSDecimalAmount.parse(invalid)
                throw OGSSdkError.validation("Expected throw for invalid decimal: \(invalid)")
            } catch OGSSdkError.validation {
                // expected
            }
        }
    }

    static func verifyAuthJwksClaimsVectors() throws {
        struct ClaimCase: Decodable {
            let name: String
            let claims: OGSJwtClaims
        }
        struct Vector: Decodable {
            let valid_claims: [ClaimCase]
            let invalid_claims: [ClaimCase]
        }
        let vector = try JSONDecoder().decode(
            Vector.self,
            from: loadVectorData("contracts/test-vectors/auth-jwks-claims.json")
        )
        for valid in vector.valid_claims {
            try OGSContractValidator.validateJwtClaims(valid.claims)
        }
        for invalid in vector.invalid_claims {
            do {
                try OGSContractValidator.validateJwtClaims(invalid.claims)
                throw OGSSdkError.validation("Expected invalid JWT claims to throw: \(invalid.name)")
            } catch OGSSdkError.validation {
                // expected
            }
        }
    }

    static func verifyConfig3TierAndProfileVectors() throws {
        let mergedWithFallback = OGSContractValidator.mergeConfig3Tier(
            platformDefault: ["timeout_ms": .int(5000), "retry": .int(3), "provider": .string("DEFAULT")],
            tenantOverride: ["timeout_ms": .int(3000), "brand_locale": .string("vi")],
            appChannelOverride: ["retry": .int(1), "provider": .string("CUSTOM")],
            allowPlatformDefaultFallback: true
        )
        guard mergedWithFallback == [
            "timeout_ms": .int(3000),
            "retry": .int(1),
            "provider": .string("CUSTOM"),
            "brand_locale": .string("vi"),
        ] else {
            throw OGSSdkError.validation("Merge mismatch with fallback")
        }
        let mergedNoFallback = OGSContractValidator.mergeConfig3Tier(
            platformDefault: ["timeout_ms": .int(5000), "retry": .int(3)],
            tenantOverride: ["brand_locale": .string("en")],
            appChannelOverride: ["retry": .int(2)],
            allowPlatformDefaultFallback: false
        )
        guard mergedNoFallback == ["brand_locale": .string("en"), "retry": .int(2)] else {
            throw OGSSdkError.validation("Merge mismatch without fallback")
        }
        let configured = ["APPLE_IAP", "GOOGLE_IAP", "STRIPE", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN"]
        let storeSafeFiltered = OGSContractValidator.filterAllowedProviders(
            configured: configured,
            allowed: StoreSafeBillingAdapter().allowedProviders
        )
        guard storeSafeFiltered == ["APPLE_IAP"] else {
            throw OGSSdkError.validation("STORE_SAFE filter mismatch: \(storeSafeFiltered)")
        }
        let webFiltered = OGSContractValidator.filterAllowedProviders(
            configured: configured,
            allowed: WebPortalMiniAppBillingAdapter().allowedProviders
        )
        guard webFiltered == ["STRIPE", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN"] else {
            throw OGSSdkError.validation("WEB_PORTAL_MINIAPP filter mismatch: \(webFiltered)")
        }
    }

    static func verifyAdsSsvCallbackVectors() throws {
        let data = try loadVectorData("contracts/test-vectors/ads-ssv-callback.json")
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let validList = root["valid_callbacks"] as? [[String: Any]],
              let invalidList = root["invalid_callbacks"] as? [[String: Any]] else {
            throw OGSSdkError.validation("Malformed ads-ssv-callback.json")
        }
        for item in validList {
            try OGSContractValidator.validateAdSsvCallbackJSON(item)
        }
        for item in invalidList {
            guard let payload = item["payload"] as? [String: Any] else {
                throw OGSSdkError.validation("Missing payload in invalid_callbacks")
            }
            do {
                try OGSContractValidator.validateAdSsvCallbackJSON(payload)
                throw OGSSdkError.validation("Expected invalid Ad SSV callback to fail")
            } catch OGSSdkError.validation {
                // expected
            }
        }
    }

    static func verifyS2sSigningCanonicalVector() throws {
        struct Vector: Decodable {
            let timestamp: String
            let event_id: String
            let raw_body: String
            let hmac_secret_utf8: String
            let expected_body_sha256_hex: String
            let expected_canonical_message: String
            let expected_hmac_sha256_hex: String
        }
        let v = try JSONDecoder().decode(
            Vector.self,
            from: loadVectorData("contracts/test-vectors/s2s-signing-canonical.json")
        )
        let bodyHex = SHA256.hash(data: Data(v.raw_body.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        guard bodyHex == v.expected_body_sha256_hex else {
            throw OGSSdkError.validation("Body SHA-256 mismatch")
        }
        let canonical = "\(v.timestamp).\(v.event_id).\(bodyHex)"
        guard canonical == v.expected_canonical_message else {
            throw OGSSdkError.validation("Canonical message mismatch")
        }
        let key = SymmetricKey(data: Data(v.hmac_secret_utf8.utf8))
        let macHex = HMAC<SHA256>.authenticationCode(for: Data(canonical.utf8), using: key)
            .map { String(format: "%02x", $0) }
            .joined()
        guard macHex == v.expected_hmac_sha256_hex else {
            throw OGSSdkError.validation("HMAC-SHA256 mismatch")
        }
    }

    static func verifyStoreSafeEndToEndFlow() async throws {
        let transport = MockTransport { req in
            let path = req.url.path
            if path == "/v1/manifest/demo-main" {
                if req.headers["If-None-Match"] == "W/\"man-1\"" {
                    return OGSHttpResponse(statusCode: 304)
                }
                let body = """
                {
                  "game_slug": "demo-main",
                  "tenant_id": "550e8400-e29b-41d4-a716-446655440000",
                  "locale": "vi",
                  "config_hash": "0123456789abcdef0123456789abcdef",
                  "fonts": [{"family": "Inter", "url": "https://cdn.ogs.example.com/f.woff2?v=12345678", "sha256": "12345678"}],
                  "i18n": "https://cdn.ogs.example.com/vi.json?v=12345678",
                  "art": {},
                  "audio": {},
                  "skus": [{"sku_id": "demo_coin_500_vip", "currency": "VND", "price_dec": "100000.0000"}]
                }
                """
                return OGSHttpResponse(statusCode: 200, headers: ["ETag": "W/\"man-1\""], body: Data(body.utf8))
            }
            if path == "/v1/auth/oauth/apple" {
                return OGSHttpResponse(
                    statusCode: 200,
                    body: Data(#"{"access_token":"jwt.apple.1","refresh_token":"refresh_apple_123456","token_type":"Bearer","expires_in":900,"openid":"ogs_ios_001"}"#.utf8)
                )
            }
            if path == "/v1/billing/checkout-sheet" {
                return OGSHttpResponse(
                    statusCode: 200,
                    body: Data(#"{"sku_id":"demo_coin_500_vip","currency":"VND","price_dec":"100000.0000","build_profile":"STORE_SAFE","methods":[{"provider":"APPLE_IAP","display_name":"App Store","flow_type":"STORE_IAP"},{"provider":"VNPAY","display_name":"VNPay","flow_type":"REDIRECT_WEBVIEW"}]}"#.utf8)
                )
            }
            if path == "/v1/billing/iap/verify" {
                return OGSHttpResponse(
                    statusCode: 201,
                    body: Data(#"{"external_order_id":"ord_ios_001","status":"FULFILLMENT_PENDING","sku_id":"demo_coin_500_vip","currency":"VND","gross_fiat_dec":"100000.0000","wallet_ownership_mode":"APP_OWNED_LEDGER"}"#.utf8)
                )
            }
            if path == "/v1/ads/intents" {
                return OGSHttpResponse(
                    statusCode: 201,
                    body: Data(#"{"intent_id":"intent_ios_1","placement_id":"unlock_ep","expires_at":"2026-12-23T17:00:00Z"}"#.utf8)
                )
            }
            return OGSHttpResponse(statusCode: 404)
        }

        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: "demo_app",
            appKey: "ogs_ios_app_key_01",
            tenantId: "550e8400-e29b-41d4-a716-446655440000",
            locale: "vi",
            version: "1.0.0",
            otaStateStore: OGSInMemoryOTAStateStore()
        )
        let storeSafe = try OGSStoreSafeSDK(config: config, transport: transport)
        guard storeSafe.sdk.buildProfile == "STORE_SAFE", storeSafe.sdk.allowedProviders == ["APPLE_IAP"] else {
            throw OGSSdkError.validation("Unexpected STORE_SAFE profile config")
        }

        let m1 = try await storeSafe.sdk.manifest.fetchManifest(gameSlug: "demo-main")
        guard !m1.notModified, m1.data.skus.first?.priceDec == "100000.0000" else {
            throw OGSSdkError.validation("Manifest fetch mismatch")
        }
        let m2 = try await storeSafe.sdk.manifest.fetchManifest(gameSlug: "demo-main")
        guard m2.notModified else {
            throw OGSSdkError.validation("Expected 304 Not Modified on second manifest fetch")
        }

        let session = try await storeSafe.sdk.auth.loginWithApple(idToken: "apple.id.token")
        guard session.openid == "ogs_ios_001", !session.description.contains("jwt.apple.1") else {
            throw OGSSdkError.validation("Session mismatch or token leak")
        }

        let sheet = try await storeSafe.sdk.billing.getCheckoutSheet(skuId: "demo_coin_500_vip", countryCode: "VN")
        guard sheet.methods.map(\.provider) == ["APPLE_IAP"] else {
            throw OGSSdkError.validation("Checkout sheet fail-closed filter failed")
        }

        let order = try await storeSafe.purchaseAndVerifyWithStoreKit2(
            skuId: "demo_coin_500_vip",
            productId: "com.demo.coin500",
            storeKit2: MockStoreKit2(),
            idempotencyKey: "idem_ios_iap_0001",
            targetScope: OGSTargetScope(contentRef: "story:42:ch:12")
        )
        guard order.grossFiatDec == "100000.0000" else {
            throw OGSSdkError.validation("IAP order gross_fiat_dec mismatch")
        }

        let intent = try await storeSafe.sdk.ads.createAdIntent(placementId: "unlock_ep")
        guard intent.intentId == "intent_ios_1", OGSAdsClient.primaryNetwork == "ADMOB" else {
            throw OGSSdkError.validation("Ad intent mismatch")
        }
    }

    static func verifyNonStoreProfile() async throws {
        let transport = MockTransport { req in
            if req.url.path == "/v1/auth/telegram/miniapp" {
                return OGSHttpResponse(
                    statusCode: 200,
                    body: Data(#"{"access_token":"jwt.tg","refresh_token":"refresh_tg_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_tg_1"}"#.utf8)
                )
            }
            if req.url.path == "/v1/billing/orders" {
                return OGSHttpResponse(
                    statusCode: 201,
                    body: Data(#"{"external_order_id":"ord_w1","status":"PENDING","sku_id":"sku1","currency":"VND","gross_fiat_dec":"50000.00","wallet_ownership_mode":"APP_OWNED_LEDGER"}"#.utf8)
                )
            }
            return OGSHttpResponse(statusCode: 404)
        }

        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: "demo_app",
            tenantId: "550e8400-e29b-41d4-a716-446655440000",
            version: "1.0.0",
            otaStateStore: OGSInMemoryOTAStateStore()
        )

        let webMini = try OGSWebPortalMiniAppSDK(config: config, transport: transport)
        _ = try await webMini.loginTelegramMiniApp(initData: "query_id=1&hash=abc")
        do {
            _ = try await webMini.createCheckoutOrder(
                skuId: "sku1",
                provider: "EXTERNAL_SEAMLESS",
                idempotencyKey: "idem_deny_0001"
            )
            throw OGSSdkError.validation("Expected policyDenied for EXTERNAL_SEAMLESS")
        } catch OGSSdkError.policyDenied {
            // expected
        }
        let order = try await webMini.createCheckoutOrder(
            skuId: "sku1",
            provider: "VNPAY",
            idempotencyKey: "idem_web_0001"
        )
        guard order.grossFiatDec == "50000.00" else {
            throw OGSSdkError.validation("WebPortalMiniApp order mismatch")
        }
    }

    static func verifyOTACanonicalVectorsAndStoreSafeIsolation() async throws {
        struct SigningKey: Decodable {
            let key_id: String
            let public_key_b64: String
        }
        struct SigVec: Decodable {
            let name: String
            let tenant_id: String
            let app_id: String
            let platform: String
            let channel: String
            let bundle_type: String
            let version: String
            let min_native_version: String
            let sha256: String
            let size_bytes: Int64
            let expected_canonical_string: String
            let expected_ed25519_sig_b64: String
        }
        struct SigV2Vec: Decodable {
            let name: String
            let tenant_id: String
            let app_id: String
            let platform: String
            let channel: String
            let bundle_type: String
            let version: String
            let min_native_version: String
            let sha256: String
            let size_bytes: Int64
            let force_store_update: Bool
            let store_url: String
            let files: [OGSOTADeltaFile]
            let pointer_version: Int64
            let expected_files_sha256: String
            let expected_canonical_string: String
            let expected_ed25519_sig_b64: String
        }
        struct TamperVec: Decodable {
            let name: String
            let tampered_canonical_string: String
            let ed25519_sig_b64: String
            let expected_valid: Bool
        }
        struct CanaryVec: Decodable {
            let name: String
            let tenant_id: String
            let app_id: String
            let channel: String
            let bundle_type: String
            let version: String
            let subject: String
            let rollout_percent: Int
            let expected_hash_input: String
            let expected_sha256_hex: String
            let expected_bucket: Int
            let expected_eligible: Bool
        }
        struct VectorFile: Decodable {
            let test_signing_key: SigningKey
            let test_signing_key_v2: SigningKey
            let signature_vectors: [SigVec]
            let tamper_vectors: [TamperVec]
            let signature_v2_vectors: [SigV2Vec]
            let tamper_v2_vectors: [TamperVec]
            let canary_hash_vectors: [CanaryVec]
        }

        let vectors = try JSONDecoder().decode(
            VectorFile.self,
            from: loadVectorData("contracts/test-vectors/ota-ed25519-canonical.json")
        )
        let pubKeyB64 = vectors.test_signing_key.public_key_b64
        let pubKeyV2B64 = vectors.test_signing_key_v2.public_key_b64

        for sv in vectors.signature_vectors {
            let canonical = OGSOTACanonical.buildCanonicalString(
                tenantId: sv.tenant_id,
                appId: sv.app_id,
                platform: sv.platform,
                channel: sv.channel,
                bundleType: sv.bundle_type,
                version: sv.version,
                minNativeVersion: sv.min_native_version,
                sha256: sv.sha256,
                sizeBytes: sv.size_bytes
            )
            guard canonical == sv.expected_canonical_string else {
                throw OGSSdkError.validation("OTA canonical mismatch for \(sv.name)")
            }
            guard OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubKeyB64,
                canonicalString: canonical,
                signatureB64: sv.expected_ed25519_sig_b64
            ) else {
                throw OGSSdkError.validation("OTA Ed25519 verification failed for \(sv.name)")
            }
        }

        for tv in vectors.tamper_vectors {
            let valid = OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubKeyB64,
                canonicalString: tv.tampered_canonical_string,
                signatureB64: tv.ed25519_sig_b64
            )
            guard valid == tv.expected_valid else {
                throw OGSSdkError.validation("OTA tamper check failed for \(tv.name)")
            }
        }

        // Canonical v2 golden vectors
        for sv in vectors.signature_v2_vectors {
            guard OGSOTACanonical.computeFilesSha256(sv.files) == sv.expected_files_sha256 else {
                throw OGSSdkError.validation("OTA v2 files_sha256 mismatch for \(sv.name)")
            }
            let canonical = OGSOTACanonical.buildCanonicalStringV2(
                tenantId: sv.tenant_id,
                appId: sv.app_id,
                platform: sv.platform,
                channel: sv.channel,
                bundleType: sv.bundle_type,
                version: sv.version,
                minNativeVersion: sv.min_native_version,
                sha256: sv.sha256,
                sizeBytes: sv.size_bytes,
                forceStoreUpdate: sv.force_store_update,
                storeUrl: sv.store_url,
                files: sv.files,
                pointerVersion: sv.pointer_version
            )
            guard canonical == sv.expected_canonical_string else {
                throw OGSSdkError.validation("OTA v2 canonical mismatch for \(sv.name)")
            }
            guard OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubKeyV2B64,
                canonicalString: canonical,
                signatureB64: sv.expected_ed25519_sig_b64
            ) else {
                throw OGSSdkError.validation("OTA v2 Ed25519 verification failed for \(sv.name)")
            }
        }

        for tv in vectors.tamper_v2_vectors {
            let valid = OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubKeyV2B64,
                canonicalString: tv.tampered_canonical_string,
                signatureB64: tv.ed25519_sig_b64
            )
            guard valid == tv.expected_valid else {
                throw OGSSdkError.validation("OTA v2 tamper check failed for \(tv.name)")
            }
        }

        for cv in vectors.canary_hash_vectors {
            guard OGSOTACanonical.sha256Hex(cv.expected_hash_input) == cv.expected_sha256_hex else {
                throw OGSSdkError.validation("Canary SHA-256 mismatch for \(cv.name)")
            }
            let bucket = OGSOTACanonical.computeCanaryBucket(
                tenantId: cv.tenant_id,
                appId: cv.app_id,
                channel: cv.channel,
                bundleType: cv.bundle_type,
                version: cv.version,
                subject: cv.subject
            )
            guard bucket == cv.expected_bucket else {
                throw OGSSdkError.validation("Canary bucket mismatch for \(cv.name)")
            }
            let eligible = OGSOTACanonical.isCanaryEligible(
                tenantId: cv.tenant_id,
                appId: cv.app_id,
                channel: cv.channel,
                bundleType: cv.bundle_type,
                version: cv.version,
                subject: cv.subject,
                rolloutPercent: cv.rollout_percent
            )
            guard eligible == cv.expected_eligible else {
                throw OGSSdkError.validation("Canary eligibility mismatch for \(cv.name)")
            }
        }

        // ASSET_PACK_ZIP validator blocks zip-slip (including Unicode combining marks) and executable entries
        try OGSAssetPackValidator.validateEntries(["i18n/vi.json", "fonts/inter.woff2", "art/bg.webp"])
        try OGSAssetPackValidator.validateBundleURL("https://cdn.ogs.example.com/ota/demo-1.2.3.zip")

        for bad in [
            "../escape.json",
            "../\u{0301}evil",
            "/\u{0301}etc/passwd",
            "lib.dylib/\u{0301}x",
            "/etc/passwd",
            "classes.dex",
            "libhook.so",
            "libfoo.so.1",
            "a.dex ",
            "a.dex.",
            "Foo.xcframework/x",
            "sdk.aar",
            "app.aab",
            "split.apks",
            "ext.appex/bin",
            "plugin.bundle/x",
            "Inject.dylib",
            "Frameworks/Evil.framework",
            "Frameworks/Evil.framework/Evil",
            "dropper.apk"
        ] {
            do {
                try OGSAssetPackValidator.validateEntryPath(bad)
                throw OGSSdkError.validation("Expected policyDenied for ASSET_PACK_ZIP entry \(bad)")
            } catch OGSSdkError.policyDenied {
                // expected
            }
        }
        do {
            try OGSAssetPackValidator.validateBundleURL("https://cdn.ogs.example.com/ota/Evil.framework/Evil?v=1")
            throw OGSSdkError.validation("Expected policyDenied for .framework URL segment")
        } catch OGSSdkError.policyDenied {
            // expected
        }

        // Resumable Range download (with valid ZIP payload & RFC 9110 Content-Range) + In-game guard + Watchdog rollback & markReady
        let payload = buildStoredZip(entries: [
            (name: "assets/i18n/vi.json", content: Data("{\"v\":2}".utf8), externalAttrs: (0o100644 << 16))
        ])
        let sha = OGSOTACanonical.sha256Hex(payload)
        let splitAt = payload.count / 2
        let part1 = payload.prefix(splitAt)
        let part2 = payload.dropFirst(splitAt)

        let transport = MockTransport { req in
            if req.url.path == "/v1/ota/telemetry" {
                return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
            }
            if req.url.path == "/v1/ota/manifest" {
                guard req.headers["Cache-Control"] == "no-store" else {
                    throw OGSSdkError.validation("Missing Cache-Control: no-store header")
                }
                guard req.headers["X-OGS-App-Key"] == "ogs_ios_app_key_01" else {
                    throw OGSSdkError.validation("Missing X-OGS-App-Key header")
                }
                return OGSHttpResponse(statusCode: 204, headers: ["Cache-Control": "no-store"])
            }
            if req.url.absoluteString == "https://cdn.ogs.example.com/ota/ios-v2.zip" {
                guard req.headers["Range"] == "bytes=\(splitAt)-" else {
                    throw OGSSdkError.validation("Missing Range resume header")
                }
                return OGSHttpResponse(
                    statusCode: 206,
                    headers: [
                        "Accept-Ranges": "bytes",
                        "Content-Range": "bytes \(splitAt)-\(payload.count - 1)/\(payload.count)"
                    ],
                    body: Data(part2)
                )
            }
            return OGSHttpResponse(statusCode: 404)
        }

        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: "demo_app",
            appKey: "ogs_ios_app_key_01",
            tenantId: "550e8400-e29b-41d4-a716-446655440000",
            version: "1.0.0",
            otaPublicKeys: [vectors.test_signing_key.key_id: pubKeyB64],
            otaWatchdogTimeoutSeconds: 0.05,
            otaStateStore: OGSInMemoryOTAStateStore()
        )
        let storeSafe = try OGSStoreSafeSDK(config: config, transport: transport)

        // Fail-closed: STORE_SAFE rejects DIRECT_APK
        do {
            _ = try await storeSafe.sdk.ota.checkForUpdate(
                OGSOTACheckRequest(
                    platform: "android",
                    channel: "prod",
                    bundleType: "DIRECT_APK",
                    nativeVersion: "1.0.0",
                    bundleVersion: "1.0.0"
                )
            )
            throw OGSSdkError.validation("Expected policyDenied for DIRECT_APK under STORE_SAFE")
        } catch OGSSdkError.policyDenied {
            // expected
        }

        // 204 Up-To-Date check
        let checkRes = try await storeSafe.sdk.ota.checkForUpdate(
            OGSOTACheckRequest(
                platform: "ios",
                channel: "prod",
                bundleType: "ASSET_PACK_ZIP",
                nativeVersion: "1.0.0",
                bundleVersion: "1.0.0"
            )
        )
        guard case .upToDate = checkRes else {
            throw OGSSdkError.validation("Expected .upToDate for 204 response")
        }

        // Resumable Range download
        let manifest = OGSOTAManifest(
            releaseId: "rel_ios_2",
            tenantId: "550e8400-e29b-41d4-a716-446655440000",
            appId: "demo_app",
            platform: "ios",
            channel: "staging",
            bundleType: "ASSET_PACK_ZIP",
            buildProfile: "STORE_SAFE",
            version: "2.0.0",
            minNativeVersion: "1.0.0",
            url: "https://cdn.ogs.example.com/ota/ios-v2.zip",
            sha256: sha,
            sizeBytes: Int64(payload.count),
            rolloutPercent: 100,
            mandatory: false,
            forceStoreUpdate: false,
            storeUrl: "",
            publishedAt: "2026-12-23T09:00:00Z"
        )
        let downloaded = try await storeSafe.sdk.ota.downloadBundle(manifest, existingData: Data(part1))
        guard downloaded.resumedFromBytes == Int64(splitAt), downloaded.data == payload else {
            throw OGSSdkError.validation("Resumable Range download mismatch")
        }

        // In-game guard defers apply
        storeSafe.sdk.ota.setApplyBlocked(true)
        let deferred = try await storeSafe.sdk.ota.applyUpdate(manifest, bundleData: payload) { _, _ in }
        guard case .deferred(version: "2.0.0", reason: _) = deferred else {
            throw OGSSdkError.validation("Expected deferred apply when blocked")
        }

        // Unblock and verify auto-rollback when markReady() is omitted
        storeSafe.sdk.ota.setApplyBlocked(false)
        let applied = try await storeSafe.sdk.ota.applyDeferredUpdateIfReady()
        guard case .applied(version: "2.0.0") = applied else {
            throw OGSSdkError.validation("Expected applied after unblocking")
        }
        try await Task.sleep(nanoseconds: 150_000_000)
        guard storeSafe.sdk.ota.watchdog.state == .rolledBack,
              storeSafe.sdk.ota.watchdog.activeVersion == "1.0.0",
              storeSafe.sdk.ota.markReady() == false else {
            throw OGSSdkError.validation("Expected watchdog auto-rollback to 1.0.0 and markReady()==false")
        }

        // Apply again and call markReadyAsync() to promote lastKnownGood
        _ = try await storeSafe.sdk.ota.applyUpdate(manifest, bundleData: payload) { _, _ in }
        let ready = await storeSafe.sdk.ota.markReadyAsync()
        guard ready.confirmed,
              ready.confirmedVersion == "2.0.0",
              storeSafe.sdk.ota.watchdog.state == .ready,
              storeSafe.sdk.ota.watchdog.lastKnownGoodVersion == "2.0.0" else {
            throw OGSSdkError.validation("Expected markReadyAsync to confirm 2.0.0")
        }

        // Real Go/Rust signed v2 force_store_update payload (no url/sha256/size_bytes) + prod downgrade & cross-app replay guards
        guard let unityVec = vectors.signature_vectors.first(where: { $0.bundle_type == "UNITY_ADDRESSABLES" }) else {
            throw OGSSdkError.validation("Missing UNITY_ADDRESSABLES vector")
        }
        guard let forceV2Vec = vectors.signature_v2_vectors.first(where: { $0.force_store_update && $0.bundle_type == "WEB_BUNDLE_ZIP" }) else {
            throw OGSSdkError.validation("Missing signed v2 force_store_update WEB_BUNDLE_ZIP vector")
        }

        let forceAndReplayTransport = MockTransport { req in
            if req.url.path == "/v1/ota/telemetry" {
                return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
            }
            if req.url.path == "/api/v1/mobile/ota/manifest" {
                let body = """
                {"version":"\(forceV2Vec.version)","channel":"prod","minNativeVersion":"\(forceV2Vec.min_native_version)","mandatory":true,"forceStoreUpdate":true,"storeUrl":"\(forceV2Vec.store_url)","releaseNotesVi":"Cap nhat Store","signedPlatform":"\(forceV2Vec.platform)","signatureVersion":2,"pointerVersion":\(forceV2Vec.pointer_version),"ed25519SigV2B64":"\(forceV2Vec.expected_ed25519_sig_b64)","ed25519KeyId":"\(vectors.test_signing_key_v2.key_id)","publishedAt":"2026-12-23T09:00:00.000Z"}
                """
                return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: Data(body.utf8))
            }
            let q = req.url.query ?? ""
            if q.contains("native_version=0.0.9") {
                let body = """
                {"release_id":"rel_force_ios","tenant_id":"\(forceV2Vec.tenant_id)","app_id":"\(forceV2Vec.app_id)","platform":"\(forceV2Vec.platform)","channel":"prod","bundle_type":"\(forceV2Vec.bundle_type)","build_profile":"STORE_SAFE","version":"\(forceV2Vec.version)","min_native_version":"\(forceV2Vec.min_native_version)","rollout_percent":0,"mandatory":true,"force_store_update":true,"store_url":"\(forceV2Vec.store_url)","signature_version":2,"pointer_version":\(forceV2Vec.pointer_version),"ed25519_sig_v2_b64":"\(forceV2Vec.expected_ed25519_sig_b64)","ed25519_key_id":"\(vectors.test_signing_key_v2.key_id)","published_at":"2026-12-23T09:00:00Z"}
                """
                return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: Data(body.utf8))
            }
            if q.contains("bundle_version=0.1.0") {
                let body = """
                {"release_id":"rel_down","tenant_id":"\(forceV2Vec.tenant_id)","app_id":"\(forceV2Vec.app_id)","platform":"ios","channel":"staging","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"0.2.0","min_native_version":"0.1.0","url":"https://cdn.ogs.example.com/ota/down.zip","sha256":"\(unityVec.sha256)","size_bytes":1024,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","published_at":"2026-12-23T09:00:00Z"}
                """
                return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: Data(body.utf8))
            }
            let replayBody = """
            {"release_id":"rel_arcade_replay","tenant_id":"\(unityVec.tenant_id)","app_id":"\(unityVec.app_id)","platform":"\(unityVec.platform)","channel":"\(unityVec.channel)","bundle_type":"\(unityVec.bundle_type)","build_profile":"STORE_SAFE","version":"\(unityVec.version)","min_native_version":"\(unityVec.min_native_version)","url":"https://cdn.ogs.example.com/ota/arcade.json","sha256":"\(unityVec.sha256)","size_bytes":\(unityVec.size_bytes),"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","ed25519_sig_b64":"\(unityVec.expected_ed25519_sig_b64)","ed25519_key_id":"\(vectors.test_signing_key.key_id)","published_at":"2026-12-23T09:00:00Z"}
            """
            return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: Data(replayBody.utf8))
        }

        let demoConfig = OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: forceV2Vec.app_id,
            appKey: "ogs_demo_app_key_01",
            tenantId: forceV2Vec.tenant_id,
            version: "0.1.0",
            otaPublicKeys: [
                vectors.test_signing_key.key_id: pubKeyB64,
                vectors.test_signing_key_v2.key_id: vectors.test_signing_key_v2.public_key_b64
            ],
            otaStateStore: OGSInMemoryOTAStateStore()
        )
        let demoSdk = try OGSStoreSafeSDK(config: demoConfig, transport: forceAndReplayTransport)

        let forceCanon = try await demoSdk.sdk.ota.checkForUpdate(
            OGSOTACheckRequest(platform: "android", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "0.0.9", bundleVersion: "0.0.9")
        )
        guard case .forceStoreUpdate(manifest: let fm, storeUrl: forceV2Vec.store_url, signatureVerified: true) = forceCanon,
              fm.url == nil, fm.sha256 == nil, fm.sizeBytes == nil else {
            throw OGSSdkError.validation("Expected real Go/Rust signed v2 force_store_update payload to decode cleanly without bundle fields")
        }

        let forceCompat = try await demoSdk.sdk.ota.checkForUpdate(
            OGSOTACheckRequest(platform: "android", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "0.0.9", bundleVersion: "0.0.9", compatLegacyMobile: true)
        )
        guard case .forceStoreUpdate(manifest: _, storeUrl: forceV2Vec.store_url, signatureVerified: true) = forceCompat else {
            throw OGSSdkError.validation("Expected legacy mobile compat signed v2 forceStoreUpdate payload to decode cleanly")
        }

        do {
            _ = try await demoSdk.sdk.ota.checkForUpdate(
                OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "0.1.0", bundleVersion: "0.1.0")
            )
            throw OGSSdkError.validation("Expected prod->staging downgrade to be rejected")
        } catch OGSSdkError.validation {
            // expected
        }

        do {
            _ = try await demoSdk.sdk.ota.checkForUpdate(
                OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "2.3.0", bundleVersion: "0.1.1")
            )
            throw OGSSdkError.validation("Expected cross-tenant/cross-app replay to be rejected")
        } catch OGSSdkError.validation {
            // expected
        }
    }

    static func verifyHardenedSecurityVectorsAndUnityBridge() throws {
        // SemVer & Zip Security vectors
        struct PathCase: Decodable { let name: String; let path: String }
        struct UrlCase: Decodable { let name: String; let url: String; let context: String; let build_profile: String; let expected_allowed: Bool }
        struct SemverCmp: Decodable { let name: String; let a: String; let b: String; let expected_cmp: Int }
        struct SemverBad: Decodable { let name: String; let version: String }
        struct SecVec: Decodable {
            let zip_slip_and_unicode_reject_paths: [PathCase]
            let executable_denylist_reject_paths: [PathCase]
            let safe_asset_pass_paths: [PathCase]
            let url_and_store_url_vectors: [UrlCase]
            let semver_valid_comparisons: [SemverCmp]
            let semver_invalid_versions: [SemverBad]
        }
        let sec = try JSONDecoder().decode(
            SecVec.self,
            from: loadVectorData("contracts/test-vectors/semver-and-zip-security.json")
        )
        for p in sec.zip_slip_and_unicode_reject_paths + sec.executable_denylist_reject_paths {
            do {
                try OGSAssetPackValidator.validateEntryPath(p.path)
                throw OGSSdkError.validation("Expected rejection for \(p.name)")
            } catch is OGSSdkError {}
        }
        for p in sec.safe_asset_pass_paths {
            try OGSAssetPackValidator.validateEntryPath(p.path)
        }
        for u in sec.url_and_store_url_vectors {
            var ok = true
            do {
                if u.context == "store_url" {
                    try OGSURLValidator.validateStoreURL(u.url, buildProfile: u.build_profile)
                } else {
                    _ = try OGSURLValidator.validateHTTPSURL(u.url, allowInsecureLocalhost: false)
                }
            } catch {
                ok = false
            }
            guard ok == u.expected_allowed else {
                throw OGSSdkError.validation("URL vector mismatch for \(u.name)")
            }
        }
        for sc in sec.semver_valid_comparisons {
            guard try OGSOTACanonical.compareSemver(sc.a, sc.b) == sc.expected_cmp else {
                throw OGSSdkError.validation("SemVer compare mismatch for \(sc.name)")
            }
        }
        for sb in sec.semver_invalid_versions {
            do {
                _ = try OGSOTACanonical.parseSemver(sb.version)
                throw OGSSdkError.validation("Expected invalid SemVer \(sb.name) to fail")
            } catch OGSSdkError.validation {}
        }

        // Small-order Ed25519 keys rejected
        for key in OGSOTACanonical.smallOrderEd25519PublicKeys {
            guard OGSOTACanonical.isSmallOrderOrInvalidEd25519PublicKey(key) else {
                throw OGSSdkError.validation("Small-order Ed25519 key was not rejected")
            }
        }

        // Unity C-ABI init + fail-closed invoke_profile_method smoke test
        try OGSUnityBridgeTestLock.withLock {
            OGSUnityBridgeRuntime.shared.reset()
            defer { OGSUnityBridgeRuntime.shared.reset() }
            let initPtr = #"{"base_url":"https://api.ogs.example.com","app_id":"demo_app","tenant_id":"tnt_1","version":"1.0.0","build_profile":"STORE_SAFE"}"#.withCString {
                ogsdk_ios_initialize($0)
            }
            guard let initPtr else { throw OGSSdkError.validation("nil initPtr") }
            let initStr = String(cString: initPtr)
            ogsdk_ios_free_string(initPtr)
            guard initStr.contains(#""ok":true"#) else {
                throw OGSSdkError.validation("Expected Unity bridge initialize ok:true, got \(initStr)")
            }
        }
    }

    public static func verifyNonStoreUnityBridgeRegistration() throws {
        try OGSUnityBridgeTestLock.withLock {
            OGSUnityBridgeRuntime.shared.reset()
            defer { OGSUnityBridgeRuntime.shared.reset() }

            let transport = MockTransport { req in
                switch req.url.path {
                case "/v1/auth/telegram/miniapp":
                    return OGSHttpResponse(
                        statusCode: 200,
                        body: Data(#"{"access_token":"jwt.tg.1","refresh_token":"refresh_tg_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_tg_1"}"#.utf8)
                    )
                case "/v1/billing/orders":
                    return OGSHttpResponse(
                        statusCode: 201,
                        body: Data(#"{"external_order_id":"ord_ns_1","status":"PENDING","sku_id":"sku_1","currency":"USD","gross_fiat_dec":"9.99","wallet_ownership_mode":"APP_OWNED_LEDGER"}"#.utf8)
                    )
                case "/v1/messaging/telegram/otp":
                    return OGSHttpResponse(
                        statusCode: 200,
                        body: Data(#"{"dispatch_id":"dsp_tg_1","cooldown_sec":60}"#.utf8)
                    )
                default:
                    return OGSHttpResponse(statusCode: 404)
                }
            }
            OGSUnityBridgeRuntime.shared.setTransportOverride(transport)
            OGSUnityBridgeRuntime.shared.setSessionStoreOverride(OGSInMemorySessionStore())

            func invoke(_ fn: (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?, _ json: String) throws -> String {
                let ptr = json.withCString { fn($0) }
                guard let ptr else { throw OGSSdkError.validation("nil bridge response") }
                defer { ogsdk_ios_free_string(ptr) }
                return String(cString: ptr)
            }

            // 1. WEB_PORTAL_MINIAPP registration + loginTelegramMiniApp + createOrder
            OGSWebPortalMiniAppSDK.registerWithUnityBridge()
            let wpInit = try invoke(ogsdk_ios_initialize, #"{"base_url":"https://api.ogs.example.com","app_id":"portal","tenant_id":"tnt_1","version":"1.0.0","build_profile":"WEB_PORTAL_MINIAPP"}"#)
            guard wpInit.contains(#""ok":true"#) else { throw OGSSdkError.validation("WEB_PORTAL_MINIAPP init failed: \(wpInit)") }
            let tgRes = try invoke(ogsdk_ios_invoke_profile_method, #"{"method_name":"loginTelegramMiniApp","payload":{"init_data":"query_id=1&hash=abc"}}"#)
            guard tgRes.contains(#""ok":true"#) && tgRes.contains("ogs_tg_1") else { throw OGSSdkError.validation("loginTelegramMiniApp failed: \(tgRes)") }
            let wpOrd = try invoke(ogsdk_ios_create_order, #"{"sku_id":"sku_1","provider":"STRIPE","idempotency_key":"idem_wp_12345678"}"#)
            guard wpOrd.contains(#""ok":true"#) && wpOrd.contains("ord_ns_1") else { throw OGSSdkError.validation("WEB_PORTAL_MINIAPP createOrder failed: \(wpOrd)") }
            let tgOtp = try invoke(ogsdk_ios_invoke_profile_method, #"{"method_name":"sendTelegramOtp","payload":{"telegram_user_id":"123456789","purpose":"LOGIN"},"idempotency_key":"idem_tgotp_001"}"#)
            guard tgOtp.contains(#""ok":true"#) && tgOtp.contains("dsp_tg_1") else { throw OGSSdkError.validation("WEB_PORTAL_MINIAPP sendTelegramOtp failed: \(tgOtp)") }
        }
    }
}

#if canImport(XCTest)
import XCTest

final class OGSDKContractXCTests: XCTestCase {
    func testCheckoutSkuDecimalVectors() throws {
        try OGSDKContractTestRunner.verifyCheckoutSkuDecimalVectors()
    }
    func testAuthJwksClaimsVectors() throws {
        try OGSDKContractTestRunner.verifyAuthJwksClaimsVectors()
    }
    func testConfig3TierAndProfileVectors() throws {
        try OGSDKContractTestRunner.verifyConfig3TierAndProfileVectors()
    }
    func testAdsSsvCallbackVectors() throws {
        try OGSDKContractTestRunner.verifyAdsSsvCallbackVectors()
    }
    func testS2sSigningCanonicalVector() throws {
        try OGSDKContractTestRunner.verifyS2sSigningCanonicalVector()
    }
    func testStoreSafeEndToEndFlow() async throws {
        try await OGSDKContractTestRunner.verifyStoreSafeEndToEndFlow()
    }
    func testNonStoreProfile() async throws {
        try await OGSDKContractTestRunner.verifyNonStoreProfile()
    }
    func testOTACanonicalVectorsAndStoreSafeIsolation() async throws {
        try await OGSDKContractTestRunner.verifyOTACanonicalVectorsAndStoreSafeIsolation()
    }
    func testHardenedSecurityVectorsAndUnityBridge() throws {
        try OGSDKContractTestRunner.verifyHardenedSecurityVectorsAndUnityBridge()
    }
    func testNonStoreUnityBridgeRegistration() throws {
        try OGSDKContractTestRunner.verifyNonStoreUnityBridgeRegistration()
    }
}
#endif

#if canImport(Testing)
import Testing

@Suite("OGSDK iOS Contract & Profile Suite", .serialized)
struct OGSDKSwiftTestingSuite {
    @Test func checkoutSkuDecimalVectors() throws {
        try OGSDKContractTestRunner.verifyCheckoutSkuDecimalVectors()
    }
    @Test func authJwksClaimsVectors() throws {
        try OGSDKContractTestRunner.verifyAuthJwksClaimsVectors()
    }
    @Test func config3TierAndProfileVectors() throws {
        try OGSDKContractTestRunner.verifyConfig3TierAndProfileVectors()
    }
    @Test func adsSsvCallbackVectors() throws {
        try OGSDKContractTestRunner.verifyAdsSsvCallbackVectors()
    }
    @Test func s2sSigningCanonicalVector() throws {
        try OGSDKContractTestRunner.verifyS2sSigningCanonicalVector()
    }
    @Test func storeSafeEndToEndFlow() async throws {
        try await OGSDKContractTestRunner.verifyStoreSafeEndToEndFlow()
    }
    @Test func nonStoreProfile() async throws {
        try await OGSDKContractTestRunner.verifyNonStoreProfile()
    }
    @Test func otaCanonicalVectorsAndStoreSafeIsolation() async throws {
        try await OGSDKContractTestRunner.verifyOTACanonicalVectorsAndStoreSafeIsolation()
    }
    @Test func hardenedSecurityVectorsAndUnityBridge() throws {
        try OGSDKContractTestRunner.verifyHardenedSecurityVectorsAndUnityBridge()
    }
    @Test func nonStoreUnityBridgeRegistration() throws {
        try OGSDKContractTestRunner.verifyNonStoreUnityBridgeRegistration()
    }
}
#endif
