import CryptoKit
import Foundation
import Testing
@testable import OGSDKCore
@testable import OGSDKStoreSafe

private final class MockAssetsTransport: OGSHttpTransport, @unchecked Sendable {
    let payload: Data
    let shaHex: String
    let corruptAll: Bool
    private let lock = NSLock()
    var lastRangeHeader: String = ""

    init(payload: Data, corruptAll: Bool = false) {
        self.payload = payload
        self.shaHex = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        self.corruptAll = corruptAll
    }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        let urlStr = request.url.absoluteString
        if urlStr.contains("/v1/cdn/assets/ast_1/access") {
            let body = """
            {
              "asset_id": "ast_1",
              "asset_kind": "ART",
              "visibility": "PUBLIC_CACHEABLE",
              "sha256": "\(shaHex)",
              "size_bytes": \(payload.count),
              "mime_type": "image/webp",
              "original_filename": "hero.webp",
              "cdn_url": "https://cdn1.example.com/public/a/studio-a/app1/art/ab/hero.webp",
              "fallback_cdn_urls": [
                "https://cdn2-bad.example.com/public/a/studio-a/app1/art/ab/hero.webp",
                "https://cdn3-ok.example.com/public/a/studio-a/app1/art/ab/hero.webp"
              ],
              "cache_control": "public, max-age=31536000, immutable"
            }
            """
            return OGSHttpResponse(statusCode: 200, headers: ["content-type": "application/json"], body: Data(body.utf8))
        }
        if urlStr.contains("/v1/cdn/assets") {
            let body = """
            {
              "items": [{
                "asset_id": "ast_1",
                "asset_kind": "ART",
                "visibility": "PUBLIC_CACHEABLE",
                "sha256": "\(shaHex)",
                "size_bytes": \(payload.count),
                "mime_type": "image/webp",
                "original_filename": "hero.webp",
                "cdn_url": "https://cdn1.example.com/public/a/studio-a/app1/art/ab/hero.webp",
                "fallback_cdn_urls": [],
                "cache_control": "public, max-age=31536000, immutable",
                "created_at": "2026-12-26T00:00:00Z"
              }]
            }
            """
            return OGSHttpResponse(statusCode: 200, headers: ["content-type": "application/json"], body: Data(body.utf8))
        }
        if corruptAll {
            return OGSHttpResponse(statusCode: 200, headers: [:], body: Data("tampered".utf8))
        }
        if urlStr.hasPrefix("https://cdn1.example.com/") {
            return OGSHttpResponse(statusCode: 503, headers: [:], body: Data())
        }
        if urlStr.hasPrefix("https://cdn2-bad.example.com/") {
            return OGSHttpResponse(statusCode: 200, headers: [:], body: Data("corrupted".utf8))
        }
        let rangeHdr = request.headers["Range"] ?? ""
        lock.withLock { lastRangeHeader = rangeHdr }
        if rangeHdr == "bytes=8-" {
            return OGSHttpResponse(statusCode: 206, headers: [:], body: payload.subdata(in: 8..<payload.count))
        }
        return OGSHttpResponse(statusCode: 200, headers: [:], body: payload)
    }
}

@Suite("Wave 10B-2 v2.1.0 Multi-CDN Assets Tests")
struct OGSDKWave10B2AssetsTests {
    @Test("Multi-CDN failover, Range resume, and fail-closed SHA-256 verification")
    func multiCdnFailoverRangeResumeAndSha256() async throws {
        let payload = Data("ogs-ios-multi-cdn-verified-asset-v2.1.0".utf8)
        let transport = MockAssetsTransport(payload: payload)
        let cfg = OGSConfig(
            baseUrl: "https://api.example.com",
            appId: "app1",
            appKey: "ogs_live_ios_store_safe_1234",
            tenantId: "studio-a",
            version: "2.1.0"
        )
        let sdk = try OGSDK.initialize(
            config: cfg,
            adapter: OGSStoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore()
        )

        let listed = try await sdk.assets.listAssets(kind: "ART", limit: 10)
        #expect(listed.items.count == 1)
        #expect(listed.items[0].assetId == "ast_1")

        let dl = try await sdk.assets.downloadAsset(
            assetId: "ast_1",
            resumeData: payload.subdata(in: 0..<8)
        )
        #expect(dl.assetId == "ast_1")
        #expect(dl.sha256 == transport.shaHex)
        #expect(dl.attempts == 3)
        #expect(dl.data == payload)
        #expect(transport.lastRangeHeader == "bytes=8-")

        // Fail-closed CDN_SHA256_MISMATCH when every CDN serves tampered bytes
        let badTransport = MockAssetsTransport(payload: payload, corruptAll: true)
        let badSdk = try OGSDK.initialize(
            config: cfg,
            adapter: OGSStoreSafeBillingAdapter(),
            transport: badTransport,
            sessionStore: OGSInMemorySessionStore()
        )
        do {
            _ = try await badSdk.assets.downloadAsset(assetId: "ast_1")
            Issue.record("expected CDN_SHA256_MISMATCH")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "CDN_SHA256_MISMATCH")
        }
    }

    @Test("Golden vector metadata, incremental streaming progress (Sev-3 #13), and 416/stale-resume auto full retry (Sev-3 #11)")
    func goldenMetadataIncrementalProgressAndResumeRecovery() async throws {
        let goldenPayload = Data("ogs-golden-cdn-asset-v2.1.0".utf8)
        let goldenSha = SHA256.hash(data: goldenPayload).map { String(format: "%02x", $0) }.joined()
        let goldenAccessJSON = """
        {
          "asset_id": "ast_golden_cover_01",
          "asset_kind": "COVER",
          "visibility": "PUBLIC_CACHEABLE",
          "sha256": "\(goldenSha)",
          "size_bytes": \(goldenPayload.count),
          "mime_type": "image/webp",
          "original_filename": "hero-cover.webp",
          "metadata": {
            "animated": true,
            "height": 512,
            "locale": "en",
            "tag": "season-1",
            "width": 1024
          },
          "cdn_url": "https://cdn.your-domain.com/public/a/studio-demo/app-demo/cover/e0/\(goldenSha)-hero-cover.webp",
          "fallback_cdn_urls": [
            "https://cdn-fb.your-domain.com/public/a/studio-demo/app-demo/cover/e0/\(goldenSha)-hero-cover.webp"
          ],
          "cache_control": "public, max-age=31536000, immutable"
        }
        """

        // Sev-2 #6: Verify metadata survives Codable decode & re-encode identically
        let decodedAccess = try JSONDecoder().decode(OGSCdnAssetAccess.self, from: Data(goldenAccessJSON.utf8))
        #expect(decodedAccess.metadata?["locale"] == .string("en"))
        #expect(decodedAccess.metadata?["animated"] == .bool(true))
        #expect(decodedAccess.metadata?["width"] == .int(1024))
        let reencoded = try JSONEncoder().encode(decodedAccess)
        let roundTripped = try JSONDecoder().decode(OGSCdnAssetAccess.self, from: reencoded)
        #expect(roundTripped.metadata == decodedAccess.metadata)

        // Sev-3 #13 + #11: Streaming transport reporting 3 incremental chunks AND recovering from 416/stale resume
        final class StreamingResumeTransport: OGSHttpStreamingTransport, @unchecked Sendable {
            let accessJSON: String
            let payload: Data
            let mode: String
            private let lock = NSLock()
            var ranges: [String?] = []

            init(accessJSON: String, payload: Data, mode: String) {
                self.accessJSON = accessJSON
                self.payload = payload
                self.mode = mode
            }

            func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
                OGSHttpResponse(statusCode: 200, headers: ["content-type": "application/json"], body: Data(accessJSON.utf8))
            }

            func stream(
                _ request: OGSHttpRequest,
                maxBytes: Int64,
                onHeader: @Sendable (OGSHttpStreamHeader) throws -> Void,
                onChunk: @Sendable (Data) throws -> Void
            ) async throws -> OGSHttpStreamHeader {
                let range = request.headers["Range"]
                lock.withLock { ranges.append(range) }
                if range != nil {
                    if mode == "416" {
                        let hdr = OGSHttpStreamHeader(statusCode: 416)
                        try onHeader(hdr)
                        return hdr
                    }
                    let hdr = OGSHttpStreamHeader(statusCode: 206)
                    try onHeader(hdr)
                    try onChunk(payload.subdata(in: 5..<payload.count))
                    return hdr
                }
                let hdr = OGSHttpStreamHeader(statusCode: 200, headers: ["content-length": "\(payload.count)"])
                try onHeader(hdr)
                try onChunk(payload.subdata(in: 0..<9))
                try onChunk(payload.subdata(in: 9..<18))
                try onChunk(payload.subdata(in: 18..<payload.count))
                return hdr
            }
        }

        let cfg = OGSConfig(
            baseUrl: "https://api.example.com",
            appId: "app-demo",
            appKey: "ogs_live_ios_store_safe_1234",
            tenantId: "studio-demo",
            version: "2.1.0"
        )

        for mode in ["416", "stale"] {
            let tr = StreamingResumeTransport(accessJSON: goldenAccessJSON, payload: goldenPayload, mode: mode)
            let sdk = try OGSDK.initialize(
                config: cfg,
                adapter: OGSStoreSafeBillingAdapter(),
                transport: tr,
                sessionStore: OGSInMemorySessionStore()
            )
            final class ProgressBox: @unchecked Sendable {
                private let lock = NSLock()
                var loaded: [Int64] = []
                func record(_ v: Int64) { lock.withLock { loaded.append(v) } }
                func values() -> [Int64] { lock.withLock { loaded } }
            }
            let box = ProgressBox()
            let dl = try await sdk.assets.downloadAsset(
                assetId: "ast_golden_cover_01",
                resumeData: Data("STALE".utf8),
                onProgress: { p in box.record(p.loadedBytes) }
            )
            #expect(dl.data == goldenPayload)
            #expect(dl.attempts == 2)
            #expect(tr.ranges == ["bytes=5-", nil])
            #expect(dl.access.metadata?["tag"] == .string("season-1"))
            let progressSteps = box.values()
            #expect(progressSteps.count >= 3)
            #expect(progressSteps.suffix(3) == [9, 18, Int64(goldenPayload.count)])
        }
    }
}
