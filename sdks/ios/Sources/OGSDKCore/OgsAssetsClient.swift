import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

public struct OGSCdnAssetAccess: Codable, Sendable, Equatable {
    public let assetId: String
    public let assetKind: String
    public let visibility: String
    public let sha256: String
    public let sizeBytes: Int64
    public let mimeType: String
    public let originalFilename: String
    public let metadata: [String: OGSJSONValue]?
    public let cdnUrl: String
    public let fallbackCdnUrls: [String]
    public let cacheControl: String
    public let expiresAt: String?

    enum CodingKeys: String, CodingKey {
        case assetId = "asset_id"
        case assetKind = "asset_kind"
        case visibility
        case sha256
        case sizeBytes = "size_bytes"
        case mimeType = "mime_type"
        case originalFilename = "original_filename"
        case metadata
        case cdnUrl = "cdn_url"
        case fallbackCdnUrls = "fallback_cdn_urls"
        case cacheControl = "cache_control"
        case expiresAt = "expires_at"
    }

    public init(
        assetId: String,
        assetKind: String,
        visibility: String,
        sha256: String,
        sizeBytes: Int64,
        mimeType: String,
        originalFilename: String,
        cdnUrl: String,
        fallbackCdnUrls: [String],
        cacheControl: String,
        expiresAt: String? = nil,
        metadata: [String: OGSJSONValue]? = nil
    ) {
        self.assetId = assetId
        self.assetKind = assetKind
        self.visibility = visibility
        self.sha256 = sha256
        self.sizeBytes = sizeBytes
        self.mimeType = mimeType
        self.originalFilename = originalFilename
        self.metadata = metadata
        self.cdnUrl = cdnUrl
        self.fallbackCdnUrls = fallbackCdnUrls
        self.cacheControl = cacheControl
        self.expiresAt = expiresAt
    }
}

public struct OGSCdnAssetSummary: Codable, Sendable, Equatable {
    public let assetId: String
    public let assetKind: String
    public let visibility: String
    public let sha256: String
    public let sizeBytes: Int64
    public let mimeType: String
    public let originalFilename: String
    public let metadata: [String: OGSJSONValue]?
    public let cdnUrl: String
    public let fallbackCdnUrls: [String]
    public let cacheControl: String
    public let createdAt: String

    enum CodingKeys: String, CodingKey {
        case assetId = "asset_id"
        case assetKind = "asset_kind"
        case visibility
        case sha256
        case sizeBytes = "size_bytes"
        case mimeType = "mime_type"
        case originalFilename = "original_filename"
        case metadata
        case cdnUrl = "cdn_url"
        case fallbackCdnUrls = "fallback_cdn_urls"
        case cacheControl = "cache_control"
        case createdAt = "created_at"
    }

    public init(
        assetId: String,
        assetKind: String,
        visibility: String,
        sha256: String,
        sizeBytes: Int64,
        mimeType: String,
        originalFilename: String,
        cdnUrl: String,
        fallbackCdnUrls: [String],
        cacheControl: String,
        createdAt: String,
        metadata: [String: OGSJSONValue]? = nil
    ) {
        self.assetId = assetId
        self.assetKind = assetKind
        self.visibility = visibility
        self.sha256 = sha256
        self.sizeBytes = sizeBytes
        self.mimeType = mimeType
        self.originalFilename = originalFilename
        self.metadata = metadata
        self.cdnUrl = cdnUrl
        self.fallbackCdnUrls = fallbackCdnUrls
        self.cacheControl = cacheControl
        self.createdAt = createdAt
    }
}

public struct OGSCdnAssetListResponse: Codable, Sendable, Equatable {
    public let items: [OGSCdnAssetSummary]
    public let nextCursor: String?

    enum CodingKeys: String, CodingKey {
        case items
        case nextCursor = "next_cursor"
    }
}

public struct OGSCdnAssetDownloadProgress: Sendable, Equatable {
    public let loadedBytes: Int64
    public let totalBytes: Int64
    public let percent: Int
    public let url: String
}

public struct OGSCdnAssetDownloadResult: Sendable, Equatable {
    public let assetId: String
    public let sha256: String
    public let sizeBytes: Int64
    public let mimeType: String
    public let data: Data
    public let resolvedUrl: String
    public let attempts: Int
    public let access: OGSCdnAssetAccess
}

public struct OGSCdnAssetDownloadBridgePayload: Encodable, Sendable {
    public let assetId: String
    public let sha256: String
    public let sizeBytes: Int64
    public let mimeType: String
    public let bytesB64: String
    public let resolvedUrl: String
    public let attempts: Int
    public let access: OGSCdnAssetAccess

    enum CodingKeys: String, CodingKey {
        case assetId = "asset_id"
        case sha256
        case sizeBytes = "size_bytes"
        case mimeType = "mime_type"
        case bytesB64 = "bytes_b64"
        case resolvedUrl = "resolved_url"
        case attempts
        case access
    }
}

/// Multi-Bucket / Multi-CDN asset client (`ogsdk.assets`, v2.1.0, STORE_SAFE clean):
/// lists public assets, resolves dynamic Multi-CDN & signed URLs, and downloads with
/// automatic Multi-CDN failover, Range resume, progress callback, and fail-closed SHA-256 verification.
@objc public final class OGSAssetsClient: NSObject, @unchecked Sendable {
    private let config: OGSConfig
    private let http: OGSHttpClient

    public init(config: OGSConfig, http: OGSHttpClient) {
        self.config = config
        self.http = http
        super.init()
    }

    private func tenantHeaders() throws -> [String: String] {
        let tid = (!config.tenantId.isEmpty ? config.tenantId : config.tenantHint)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tid.isEmpty else {
            throw OGSSdkError.validation("tenantId must be configured in OGSConfig to use ogsdk.assets.")
        }
        return ["X-OGS-Tenant-Id": tid]
    }

    public func listAssets(
        kind: String? = nil,
        cursor: String? = nil,
        limit: Int? = nil
    ) async throws -> OGSCdnAssetListResponse {
        var query: [String: String?] = [:]
        if let k = kind?.trimmingCharacters(in: .whitespacesAndNewlines), !k.isEmpty {
            query["kind"] = k
        }
        if let c = cursor?.trimmingCharacters(in: .whitespacesAndNewlines), !c.isEmpty {
            query["cursor"] = c
        }
        if let l = limit, l > 0 {
            query["limit"] = String(l)
        }
        return try await http.requestJSON(
            method: "GET",
            path: "/v1/cdn/assets",
            query: query,
            includeAppKey: true,
            extraHeaders: try tenantHeaders()
        )
    }

    public func resolveAsset(
        assetId: String,
        ttlSeconds: Int? = nil
    ) async throws -> OGSCdnAssetAccess {
        let cleanId = assetId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else {
            throw OGSSdkError.validation("assetId must not be empty.")
        }
        var query: [String: String?] = [:]
        if let ttl = ttlSeconds, ttl > 0 {
            query["ttl_seconds"] = String(ttl)
        }
        let encoded = cleanId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? cleanId
        return try await http.requestJSON(
            method: "GET",
            path: "/v1/cdn/assets/\(encoded)/access",
            query: query,
            includeAppKey: true,
            extraHeaders: try tenantHeaders()
        )
    }

    public func downloadAsset(
        assetId: String,
        ttlSeconds: Int? = nil,
        resumeData: Data? = nil,
        onProgress: (@Sendable (OGSCdnAssetDownloadProgress) -> Void)? = nil
    ) async throws -> OGSCdnAssetDownloadResult {
        let access = try await resolveAsset(assetId: assetId, ttlSeconds: ttlSeconds)
        let expectedSha = access.sha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard Self.isValidSha256Hex(expectedSha) else {
            throw OGSSdkError.api(OGSApiErrorPayload(
                httpStatus: 0,
                code: "CDN_INVALID_MANIFEST",
                message: "Resolved CDN asset descriptor is missing a valid 64-hex sha256 digest."
            ))
        }

        var candidates: [String] = []
        let primary = access.cdnUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        if !primary.isEmpty {
            candidates.append(primary)
        }
        for fb in access.fallbackCdnUrls {
            let trimmed = fb.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !candidates.contains(trimmed) {
                candidates.append(trimmed)
            }
        }
        guard !candidates.isEmpty else {
            throw OGSSdkError.api(OGSApiErrorPayload(
                httpStatus: 0,
                code: "CDN_NO_URLS",
                message: "Resolved CDN asset descriptor contains no download URLs."
            ))
        }

        final class StreamCollector: @unchecked Sendable {
            private let lock = NSLock()
            var data = Data()
            var statusCode: Int = 0
            var usedResumePrefix = false
            var totalBytes: Int64 = 0

            func configure(header: OGSHttpStreamHeader, resume: Data?, declaredSize: Int64) {
                lock.lock()
                defer { lock.unlock() }
                statusCode = header.statusCode
                if header.statusCode == 206, let existing = resume, !existing.isEmpty {
                    data.append(existing)
                    usedResumePrefix = true
                }
                if declaredSize > 0 {
                    totalBytes = declaredSize
                } else if let clRaw = header.header("content-length"), let cl = Int64(clRaw), cl > 0 {
                    totalBytes = Int64(data.count) + cl
                }
            }

            func append(_ chunk: Data) -> (loaded: Int64, total: Int64) {
                lock.lock()
                defer { lock.unlock() }
                data.append(chunk)
                return (Int64(data.count), totalBytes)
            }

            func snapshot() -> (data: Data, statusCode: Int, usedResumePrefix: Bool) {
                lock.lock()
                defer { lock.unlock() }
                return (data, statusCode, usedResumePrefix)
            }
        }

        var activeResume: Data? = (resumeData?.isEmpty == false) ? resumeData : nil
        var attempts = 0
        var shaMismatchSeen = false
        var lastStatus = 0
        var lastMessage = "All CDN endpoints failed."

        for candidateStr in candidates {
            guard let url = URL(string: candidateStr),
                  Self.isAllowedDownloadURL(url, allowInsecureLocalhost: config.allowInsecureLocalhost) else {
                lastMessage = "CDN URL rejected by HTTPS safety policy."
                continue
            }

            for pass in 0..<2 {
                attempts += 1
                var reqHeaders: [String: String] = [:]
                let curResume = activeResume
                let hasResume = (curResume?.isEmpty == false)
                if hasResume, let existing = curResume {
                    reqHeaders["Range"] = "bytes=\(existing.count)-"
                }

                let collector = StreamCollector()
                do {
                    let header = try await http.streamAbsolute(
                        OGSHttpRequest(method: "GET", url: url, headers: reqHeaders),
                        maxBytes: -1,
                        onHeader: { hdr in
                            collector.configure(header: hdr, resume: curResume, declaredSize: access.sizeBytes)
                        },
                        onChunk: { chunk in
                            let (loaded, total) = collector.append(chunk)
                            if let cb = onProgress {
                                let effTotal = total > 0 ? total : loaded
                                let pct = effTotal > 0 ? min(100, Int((loaded * 100) / effTotal)) : 100
                                cb(OGSCdnAssetDownloadProgress(
                                    loadedBytes: loaded,
                                    totalBytes: effTotal,
                                    percent: pct,
                                    url: candidateStr
                                ))
                            }
                        }
                    )

                    let status = header.statusCode
                    if status != 200 && status != 206 {
                        if status == 416 && hasResume && pass == 0 {
                            activeResume = nil
                            continue
                        }
                        lastStatus = status
                        lastMessage = "CDN returned HTTP \(status)"
                        break
                    }

                    let snap = collector.snapshot()
                    let assembled = snap.data
                    let actualSha = Self.sha256Hex(assembled)
                    if actualSha != expectedSha {
                        if snap.usedResumePrefix && hasResume && pass == 0 {
                            activeResume = nil
                            continue
                        }
                        shaMismatchSeen = true
                        lastMessage = "SHA-256 mismatch from \(candidateStr): expected \(expectedSha), got \(actualSha)"
                        break
                    }

                    return OGSCdnAssetDownloadResult(
                        assetId: access.assetId,
                        sha256: expectedSha,
                        sizeBytes: Int64(assembled.count),
                        mimeType: access.mimeType,
                        data: assembled,
                        resolvedUrl: candidateStr,
                        attempts: attempts,
                        access: access
                    )
                } catch {
                    lastMessage = error.localizedDescription
                    break
                }
            }
        }

        if shaMismatchSeen {
            throw OGSSdkError.api(OGSApiErrorPayload(httpStatus: 0, code: "CDN_SHA256_MISMATCH", message: lastMessage))
        }
        throw OGSSdkError.api(OGSApiErrorPayload(httpStatus: lastStatus, code: "CDN_DOWNLOAD_FAILED", message: lastMessage))
    }

    private static func isValidSha256Hex(_ s: String) -> Bool {
        guard s.count == 64 else { return false }
        for b in s.utf8 {
            let isDigit = (b >= 48 && b <= 57)
            let isLowerHex = (b >= 97 && b <= 102)
            if !isDigit && !isLowerHex { return false }
        }
        return true
    }

    private static func isAllowedDownloadURL(_ url: URL, allowInsecureLocalhost: Bool) -> Bool {
        let scheme = (url.scheme ?? "").lowercased()
        let host = (url.host ?? "").lowercased()
        if scheme == "https" {
            return !host.isEmpty
        }
        return allowInsecureLocalhost && scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1")
    }

    private static func sha256Hex(_ data: Data) -> String {
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
        #else
        return ogsSHA256Hex(data)
        #endif
    }
}
