import CryptoKit
import Foundation

// MARK: - Canonical Signing (v1 + v2), Canary Bucketing, Small-Order Ed25519 Guard & SemVer 2.0.0

public enum OGSOTACanonical {
    public static let storeSafeBundleTypes: [String] = [
        "WEB_BUNDLE_ZIP",
        "UNITY_ADDRESSABLES",
        "COCOS_MANIFEST",
        "RN_JS_BUNDLE",
        "ASSET_PACK_ZIP"
    ]

    public static let validPlatforms: Set<String> = [
        "ios", "android", "web", "unity_ios", "unity_android", "all"
    ]

    public static let validChannels: Set<String> = ["dev", "staging", "prod"]

    public static let emptyFilesSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    /// RFC 8032 / Curve25519 cofactor-8 small-order torsion points (orders 1, 2, 4, 8) in compressed 32-byte LE encoding.
    /// Plus non-canonical sign-bit variants of identity & order-2 points.
    public static let smallOrderEd25519PublicKeys: [[UInt8]] = [
        // Order 1: identity (0, 1) with sign=0 and non-canonical sign=1
        [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
        // Order 2: (0, -1) = (0, p-1) with sign=0 and non-canonical sign=1
        [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        // Order 4: (+/-sqrt(-1), 0) — includes all-zero key
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
        // Order 8: all 4 canonical order-8 torsion points
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
         0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a],
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
         0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa],
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
         0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05],
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
         0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85]
    ]

    /// Returns `true` if the 32-byte raw Ed25519 public key is malformed, non-canonical (`y >= 2^255 - 19`),
    /// or encodes any RFC 8032 small-order torsion point (order 1, 2, 4, or 8).
    public static func isSmallOrderOrInvalidEd25519PublicKey(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 32 else { return true }
        // Reject non-canonical y >= p = 2^255 - 19 (0xed, 0xff..0xff, 0x7f).
        if (bytes[31] & 0x7f) == 0x7f {
            var middleAllFF = true
            for i in 1..<31 where bytes[i] != 0xff {
                middleAllFF = false
                break
            }
            if middleAllFF && bytes[0] >= 0xed {
                return true
            }
        }
        // Constant-time-style full scan across all small-order encodings.
        var matched: UInt8 = 0
        for bad in smallOrderEd25519PublicKeys {
            var diff: UInt8 = 0
            for i in 0..<32 {
                diff |= bytes[i] ^ bad[i]
            }
            if diff == 0 {
                matched = 1
            }
        }
        return matched != 0
    }

    public static func buildCanonicalString(
        tenantId: String,
        appId: String,
        platform: String,
        channel: String,
        bundleType: String,
        version: String,
        minNativeVersion: String,
        sha256: String,
        sizeBytes: Int64,
        gameSlug: String? = nil
    ) -> String {
        let slug = (gameSlug ?? "").trimmingCharacters(in: .whitespaces)
        if !slug.isEmpty {
            return [
                "v1g",
                slug,
                tenantId,
                appId,
                platform,
                channel,
                bundleType,
                version,
                minNativeVersion,
                sha256,
                String(sizeBytes)
            ].joined(separator: "|")
        }
        return [
            "v1",
            tenantId,
            appId,
            platform,
            channel,
            bundleType,
            version,
            minNativeVersion,
            sha256,
            String(sizeBytes)
        ].joined(separator: "|")
    }

    public static func computeFilesSha256(_ files: [OGSOTADeltaFile]?) -> String {
        guard let files, !files.isEmpty else {
            return emptyFilesSha256
        }
        let sorted = files.sorted { lhs, rhs in
            lhs.path.utf8.lexicographicallyPrecedes(rhs.path.utf8)
        }
        var payload = Data()
        for f in sorted {
            payload.append(contentsOf: f.path.utf8)
            payload.append(0x00)
            payload.append(contentsOf: f.sha256.utf8)
            payload.append(0x00)
            payload.append(contentsOf: String(f.sizeBytes).utf8)
            payload.append(0x0A)
        }
        return sha256Hex(payload)
    }

    public static func buildCanonicalStringV2(
        tenantId: String,
        appId: String,
        platform: String,
        channel: String,
        bundleType: String,
        version: String,
        minNativeVersion: String,
        sha256: String,
        sizeBytes: Int64,
        forceStoreUpdate: Bool,
        storeUrl: String,
        files: [OGSOTADeltaFile]? = nil,
        filesSha256: String? = nil,
        pointerVersion: Int64,
        gameSlug: String? = nil
    ) -> String {
        let effectiveSha = forceStoreUpdate ? "" : sha256
        let effectiveSize: Int64 = forceStoreUpdate ? 0 : sizeBytes
        let effectiveFilesHash: String = forceStoreUpdate
            ? emptyFilesSha256
            : (filesSha256 ?? computeFilesSha256(files))
        let slug = (gameSlug ?? "").trimmingCharacters(in: .whitespaces)
        if !slug.isEmpty {
            return [
                "v2g",
                slug,
                tenantId,
                appId,
                platform,
                channel,
                bundleType,
                version,
                minNativeVersion,
                effectiveSha,
                String(effectiveSize),
                forceStoreUpdate ? "true" : "false",
                storeUrl,
                effectiveFilesHash,
                String(pointerVersion)
            ].joined(separator: "|")
        }
        return [
            "v2",
            tenantId,
            appId,
            platform,
            channel,
            bundleType,
            version,
            minNativeVersion,
            effectiveSha,
            String(effectiveSize),
            forceStoreUpdate ? "true" : "false",
            storeUrl,
            effectiveFilesHash,
            String(pointerVersion)
        ].joined(separator: "|")
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public static func sha256Hex(_ string: String) -> String {
        sha256Hex(Data(string.utf8))
    }

    public static func computeCanaryBucket(
        tenantId: String,
        appId: String,
        channel: String,
        bundleType: String,
        version: String,
        subject: String
    ) -> Int {
        let input = [
            "v1",
            tenantId,
            appId,
            channel,
            bundleType,
            version,
            subject
        ].joined(separator: "|")
        let digest = Array(SHA256.hash(data: Data(input.utf8)))
        let uint32Be: UInt32 = (UInt32(digest[0]) << 24)
            | (UInt32(digest[1]) << 16)
            | (UInt32(digest[2]) << 8)
            | UInt32(digest[3])
        return Int(uint32Be % 100)
    }

    public static func isCanaryEligible(
        tenantId: String,
        appId: String,
        channel: String,
        bundleType: String,
        version: String,
        subject: String,
        rolloutPercent: Int
    ) -> Bool {
        if rolloutPercent <= 0 { return false }
        if rolloutPercent >= 100 { return true }
        return computeCanaryBucket(
            tenantId: tenantId,
            appId: appId,
            channel: channel,
            bundleType: bundleType,
            version: version,
            subject: subject
        ) < rolloutPercent
    }

    public static func verifyEd25519Signature(
        publicKeyB64: String,
        canonicalString: String,
        signatureB64: String
    ) -> Bool {
        guard let pubData = Data(base64Encoded: publicKeyB64),
              let sigData = Data(base64Encoded: signatureB64),
              pubData.count == 32,
              sigData.count == 64 else {
            return false
        }
        let pubBytes = Array(pubData)
        guard !isSmallOrderOrInvalidEd25519PublicKey(pubBytes) else {
            return false
        }
        do {
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubData)
            return publicKey.isValidSignature(sigData, for: Data(canonicalString.utf8))
        } catch {
            return false
        }
    }

    public struct ParsedSemver: Sendable, Equatable {
        public let major: UInt64
        public let minor: UInt64
        public let patch: UInt64
        public let prerelease: [String]
    }

    public static func parseSemver(_ value: String) throws -> ParsedSemver {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty else {
            throw OGSSdkError.validation("Invalid SemVer string: empty.")
        }
        // Reject any non-ASCII or control characters or '+' build metadata (strict contract pattern).
        for b in bytes {
            let ok = (b >= 0x30 && b <= 0x39) // 0-9
                || (b >= 0x41 && b <= 0x5A) // A-Z
                || (b >= 0x61 && b <= 0x7A) // a-z
                || b == 0x2E // .
                || b == 0x2D // -
            guard ok else {
                throw OGSSdkError.validation("Invalid SemVer character in '\(value)'.")
            }
        }

        let coreString: String
        let prerelease: [String]
        if let dashIndex = bytes.firstIndex(of: 0x2D) {
            coreString = String(decoding: bytes[..<dashIndex], as: UTF8.self)
            let preBytes = Array(bytes[(dashIndex + 1)...])
            guard !preBytes.isEmpty else {
                throw OGSSdkError.validation("Empty SemVer prerelease in '\(value)'.")
            }
            let rawSegments = preBytes.split(separator: 0x2E, omittingEmptySubsequences: false)
            var parsedPre: [String] = []
            parsedPre.reserveCapacity(rawSegments.count)
            for seg in rawSegments {
                guard !seg.isEmpty else {
                    throw OGSSdkError.validation("Empty SemVer prerelease segment in '\(value)'.")
                }
                let segStr = String(decoding: seg, as: UTF8.self)
                if isAllAsciiDigits(seg) && seg.count > 1 && seg.first == 0x30 {
                    throw OGSSdkError.validation("Leading zero in numeric SemVer prerelease '\(segStr)'.")
                }
                parsedPre.append(segStr)
            }
            prerelease = parsedPre
        } else {
            coreString = value
            prerelease = []
        }

        let coreParts = coreString.split(separator: ".", omittingEmptySubsequences: false)
        guard coreParts.count == 3 else {
            throw OGSSdkError.validation("Invalid SemVer core '\(value)': expected MAJOR.MINOR.PATCH.")
        }
        func parseCoreComponent(_ part: Substring) throws -> UInt64 {
            let pBytes = Array(part.utf8)
            guard !pBytes.isEmpty, isAllAsciiDigits(pBytes) else {
                throw OGSSdkError.validation("Non-numeric SemVer component '\(part)' in '\(value)'.")
            }
            if pBytes.count > 1 && pBytes[0] == 0x30 {
                throw OGSSdkError.validation("Leading zero in SemVer component '\(part)' in '\(value)'.")
            }
            guard let num = UInt64(part) else {
                throw OGSSdkError.validation("SemVer component overflow '\(part)' in '\(value)'.")
            }
            return num
        }

        let major = try parseCoreComponent(coreParts[0])
        let minor = try parseCoreComponent(coreParts[1])
        let patch = try parseCoreComponent(coreParts[2])
        return ParsedSemver(major: major, minor: minor, patch: patch, prerelease: prerelease)
    }

    public static func compareSemver(_ lhs: String, _ rhs: String) throws -> Int {
        let parsedA = try parseSemver(lhs)
        let parsedB = try parseSemver(rhs)
        if parsedA.major != parsedB.major { return parsedA.major < parsedB.major ? -1 : 1 }
        if parsedA.minor != parsedB.minor { return parsedA.minor < parsedB.minor ? -1 : 1 }
        if parsedA.patch != parsedB.patch { return parsedA.patch < parsedB.patch ? -1 : 1 }
        if parsedA.prerelease == parsedB.prerelease { return 0 }
        if parsedA.prerelease.isEmpty { return 1 }
        if parsedB.prerelease.isEmpty { return -1 }

        let maxLen = max(parsedA.prerelease.count, parsedB.prerelease.count)
        for idx in 0..<maxLen {
            if idx >= parsedA.prerelease.count { return -1 }
            if idx >= parsedB.prerelease.count { return 1 }
            let pa = parsedA.prerelease[idx]
            let pb = parsedB.prerelease[idx]
            if pa == pb { continue }
            let numA = isAllAsciiDigits(Array(pa.utf8))
            let numB = isAllAsciiDigits(Array(pb.utf8))
            switch (numA, numB) {
            case (true, true):
                if let na = UInt64(pa), let nb = UInt64(pb) {
                    return na < nb ? -1 : 1
                }
                if pa.utf8.count != pb.utf8.count {
                    return pa.utf8.count < pb.utf8.count ? -1 : 1
                }
                return pa.utf8.lexicographicallyPrecedes(pb.utf8) ? -1 : 1
            case (true, false):
                return -1
            case (false, true):
                return 1
            case (false, false):
                return pa.utf8.lexicographicallyPrecedes(pb.utf8) ? -1 : 1
            }
        }
        return 0
    }

    private static func isAllAsciiDigits<C: Collection>(_ bytes: C) -> Bool where C.Element == UInt8 {
        guard !bytes.isEmpty else { return false }
        for b in bytes where b < 0x30 || b > 0x39 {
            return false
        }
        return true
    }
}

// MARK: - ASSET_PACK_ZIP Validator (100% UTF-8 Byte Zip-Slip & Hardened Executable Guard)

@objc public final class OGSAssetPackValidator: NSObject, Sendable {
    public static let maxPathUtf8Bytes = 512

    private static let forbiddenExtensions: Set<String> = [
        "dex", "so", "dylib", "dll", "exe",
        "apk", "apks", "aar", "aab", "ipa",
        "odex", "vdex", "jar",
        "framework", "xcframework", "appex", "bundle"
    ]

    /// Checks a single path segment strictly on raw UTF-8 bytes (never Swift grapheme clusters).
    /// Strips trailing ASCII spaces, tabs, and dots, lowercases ASCII, and blocks both direct forbidden
    /// extensions and versioned shared libraries (`.so.<n>` / `.so.<n>.<m>`).
    public static func segmentBytesHaveForbiddenExtension(_ segmentBytes: [UInt8]) -> Bool {
        var norm = segmentBytes.map { byte -> UInt8 in
            (byte >= 0x41 && byte <= 0x5A) ? (byte + 32) : byte
        }
        while let last = norm.last, last == 0x20 || last == 0x09 || last == 0x2E {
            norm.removeLast()
        }
        guard !norm.isEmpty else { return false }

        if hasVersionedSharedObjectSuffix(norm) {
            return true
        }
        guard let lastDot = norm.lastIndex(of: 0x2E) else {
            return false
        }
        let extStart = norm.index(after: lastDot)
        guard extStart < norm.endIndex else {
            return false
        }
        let extBytes = norm[extStart...]
        let ext = String(decoding: extBytes, as: UTF8.self)
        return forbiddenExtensions.contains(ext)
    }

    /// Detects `\.so(\.[0-9]+)+$` purely on lowercased ASCII bytes.
    private static func hasVersionedSharedObjectSuffix(_ normBytes: [UInt8]) -> Bool {
        // Need at least ".so.0" (5 bytes).
        guard normBytes.count >= 5 else { return false }
        let count = normBytes.count
        var i = 0
        while i + 4 < count {
            if normBytes[i] == 0x2E // '.'
                && normBytes[i + 1] == 0x73 // 's'
                && normBytes[i + 2] == 0x6F // 'o'
                && normBytes[i + 3] == 0x2E // '.'
            {
                var pos = i + 4
                var inDigits = false
                var valid = true
                while pos < count {
                    let b = normBytes[pos]
                    if b >= 0x30 && b <= 0x39 {
                        inDigits = true
                    } else if b == 0x2E {
                        if !inDigits {
                            valid = false
                            break
                        }
                        inDigits = false
                    } else {
                        valid = false
                        break
                    }
                    pos += 1
                }
                if valid && inDigits {
                    return true
                }
            }
            i += 1
        }
        return false
    }

    /// Validates an archive entry path purely on its raw UTF-8 byte sequence so Unicode combining marks
    /// (e.g. `../\u{0301}evil`, `/\u{0301}etc/passwd`, `lib.dylib/\u{0301}x`) can NEVER coalesce with `/`
    /// into a single Swift grapheme cluster and evade splitting or prefix checks.
    public static func validateEntryPathBytes(
        _ rawBytes: [UInt8],
        allowDirectorySuffix: Bool = false,
        enforceExecutableDenylist: Bool = true
    ) throws {
        guard !rawBytes.isEmpty else {
            throw OGSSdkError.validation("Invalid OTA entry path: empty.")
        }
        guard rawBytes.count <= maxPathUtf8Bytes else {
            throw OGSSdkError.validation(
                "Invalid OTA entry path: UTF-8 byte length \(rawBytes.count) exceeds limit \(maxPathUtf8Bytes)."
            )
        }
        for b in rawBytes {
            if b == 0x00 || b < 0x20 || b == 0x7F {
                throw OGSSdkError.validation("Invalid OTA entry path: forbidden control/NUL byte 0x\(String(format: "%02x", b)).")
            }
        }
        guard String(bytes: rawBytes, encoding: .utf8) != nil else {
            throw OGSSdkError.validation("Invalid OTA entry path: malformed UTF-8 byte sequence.")
        }

        // Absolute POSIX path (leading 0x2F '/')
        if rawBytes[0] == 0x2F {
            throw OGSSdkError.policyDenied("Zip-slip absolute path blocked in OTA archive.")
        }
        // Any backslash (0x5C '\') — rejects Windows separators and traversal such as `a\..\b`
        if rawBytes.contains(0x5C) {
            throw OGSSdkError.policyDenied("Backslash path separator blocked in OTA archive.")
        }
        // Windows drive prefix `[A-Za-z]:`
        if rawBytes.count >= 2
            && ((rawBytes[0] >= 0x41 && rawBytes[0] <= 0x5A) || (rawBytes[0] >= 0x61 && rawBytes[0] <= 0x7A))
            && rawBytes[1] == 0x3A
        {
            throw OGSSdkError.policyDenied("Zip-slip drive-prefixed path blocked in OTA archive.")
        }

        var working = rawBytes
        if allowDirectorySuffix && working.last == 0x2F {
            working.removeLast()
            guard !working.isEmpty else {
                throw OGSSdkError.policyDenied("Root directory entry blocked in OTA archive.")
            }
        }

        // Split strictly on raw ASCII byte 0x2F ('/').
        let rawSegments = working.split(separator: 0x2F, omittingEmptySubsequences: false)
        for segSlice in rawSegments {
            let seg = Array(segSlice)
            if seg.isEmpty {
                throw OGSSdkError.policyDenied("Empty path segment blocked in OTA archive.")
            }
            // Trim ASCII spaces/tabs to defeat `a/.. /b` or `a/ ./b`.
            var trimmedStart = 0
            var trimmedEnd = seg.count
            while trimmedStart < trimmedEnd && (seg[trimmedStart] == 0x20 || seg[trimmedStart] == 0x09) {
                trimmedStart += 1
            }
            while trimmedEnd > trimmedStart && (seg[trimmedEnd - 1] == 0x20 || seg[trimmedEnd - 1] == 0x09) {
                trimmedEnd -= 1
            }
            let trimmed = Array(seg[trimmedStart..<trimmedEnd])
            if trimmed.isEmpty
                || trimmed == [0x2E] // "."
                || trimmed == [0x2E, 0x2E] // ".."
                || trimmed.allSatisfy({ $0 == 0x2E || $0 == 0x20 || $0 == 0x09 })
            {
                throw OGSSdkError.policyDenied("Zip-slip traversal segment blocked in OTA archive.")
            }
            if enforceExecutableDenylist && segmentBytesHaveForbiddenExtension(seg) {
                let display = String(decoding: rawBytes, as: UTF8.self)
                throw OGSSdkError.policyDenied("Executable entry forbidden inside ASSET_PACK_ZIP: '\(display)'.")
            }
        }
    }

    @objc public static func validateEntryPath(_ entryPath: String) throws {
        try validateEntryPathBytes(Array(entryPath.utf8), allowDirectorySuffix: false, enforceExecutableDenylist: true)
    }

    @objc public static func validateBundleURL(_ urlString: String) throws {
        try validateBundleURL(urlString, allowInsecureLocalhost: false)
    }

    public static func validateBundleURL(_ urlString: String, allowInsecureLocalhost: Bool) throws {
        let components = try OGSURLValidator.validateHTTPSURL(
            urlString,
            allowInsecureLocalhost: allowInsecureLocalhost,
            context: "OTA bundle URL"
        )
        let pathBytes = Array(components.path.utf8)
        let rawSegments = pathBytes.split(separator: 0x2F, omittingEmptySubsequences: true)
        for segSlice in rawSegments where segmentBytesHaveForbiddenExtension(Array(segSlice)) {
            throw OGSSdkError.policyDenied("Executable bundle URL forbidden inside ASSET_PACK_ZIP: '\(urlString)'.")
        }
    }

    @objc public static func validateEntries(_ entryPaths: [String]) throws {
        for path in entryPaths {
            try validateEntryPath(path)
        }
    }
}

// MARK: - Pure Swift ZIP Central Directory Inspector (Anti Zip-Slip, Symlink, Duplicate, Undeclared & Zip-Bomb)

public struct OGSZipEntrySummary: Sendable, Equatable {
    public let path: String
    public let compressedSize: UInt32
    public let uncompressedSize: UInt32
    public let isDirectory: Bool
    public let externalAttributes: UInt32
}

public enum OGSZipCentralDirectoryInspector {
    public static let defaultMaxUncompressedBytes: UInt64 = 256 * 1024 * 1024 // 256 MiB
    public static let defaultMaxEntries: Int = 10_000
    public static let defaultMaxCompressionRatio: UInt64 = 100

    private static let eocdSignature: UInt32 = 0x06054b50
    private static let cdSignature: UInt32 = 0x02014b50
    private static let localHeaderSignature: UInt32 = 0x04034b50

    public static func hasZipMagic(_ data: Data) -> Bool {
        data.count >= 4 && data[0] == 0x50 && data[1] == 0x4B
    }

    /// Parses and validates a ZIP archive's End of Central Directory (EOCD), Central Directory (CD),
    /// and corresponding Local File Headers without extracting anything to disk.
    @discardableResult
    public static func validateArchive(
        _ data: Data,
        bundleType: String,
        declaredFiles: [OGSOTADeltaFile]? = nil,
        maxUncompressedBytes: UInt64 = defaultMaxUncompressedBytes,
        maxEntries: Int = defaultMaxEntries,
        maxCompressionRatio: UInt64 = defaultMaxCompressionRatio
    ) throws -> [OGSZipEntrySummary] {
        let bytes = Array(data)
        let totalLen = bytes.count
        guard totalLen >= 22 else {
            throw OGSSdkError.validation("Invalid ZIP archive: file too small (\(totalLen) bytes).")
        }

        // 1. Locate End of Central Directory (EOCD) scanning backwards within max comment window (65535 + 22).
        let minEocdPos = max(0, totalLen - 22 - 65535)
        var eocdPos: Int?
        var pos = totalLen - 22
        while pos >= minEocdPos {
            if readUInt32LE(bytes, pos) == eocdSignature {
                let commentLen = Int(readUInt16LE(bytes, pos + 20))
                if pos + 22 + commentLen == totalLen {
                    eocdPos = pos
                    break
                }
            }
            if pos == 0 { break }
            pos -= 1
        }
        guard let eocdOffset = eocdPos else {
            throw OGSSdkError.validation("Invalid ZIP archive: End of Central Directory (EOCD) record not found.")
        }

        let diskNumber = readUInt16LE(bytes, eocdOffset + 4)
        let cdStartDisk = readUInt16LE(bytes, eocdOffset + 6)
        let entriesOnDisk = readUInt16LE(bytes, eocdOffset + 8)
        let totalEntries = readUInt16LE(bytes, eocdOffset + 10)
        let cdSize = readUInt32LE(bytes, eocdOffset + 12)
        let cdOffset = readUInt32LE(bytes, eocdOffset + 16)

        guard diskNumber == 0 && cdStartDisk == 0 && entriesOnDisk == totalEntries else {
            throw OGSSdkError.validation("Invalid ZIP archive: multi-disk archives are unsupported.")
        }
        guard totalEntries != 0xFFFF && cdSize != 0xFFFF_FFFF && cdOffset != 0xFFFF_FFFF else {
            throw OGSSdkError.validation("Invalid ZIP archive: ZIP64 sentinel headers are unsupported in OTA bundles.")
        }
        guard Int(totalEntries) <= maxEntries else {
            throw OGSSdkError.policyDenied("ZIP archive entry count \(totalEntries) exceeds cap \(maxEntries).")
        }

        let cdStart = Int(cdOffset)
        let cdEnd = cdStart + Int(cdSize)
        guard cdStart >= 0 && cdEnd >= cdStart && cdEnd <= eocdOffset else {
            throw OGSSdkError.validation("Invalid ZIP archive: Central Directory bounds out of range.")
        }

        let enforceExecutableDenylist = (bundleType == "ASSET_PACK_ZIP")
        var entries: [OGSZipEntrySummary] = []
        entries.reserveCapacity(Int(totalEntries))
        var seenExact = Set<String>()
        var seenFolded = Set<String>()
        var totalUncompressed: UInt64 = 0

        // 2. Walk Central Directory entries.
        var cursor = cdStart
        for idx in 0..<Int(totalEntries) {
            guard cursor + 46 <= cdEnd else {
                throw OGSSdkError.validation("Invalid ZIP archive: truncated Central Directory header at entry \(idx).")
            }
            guard readUInt32LE(bytes, cursor) == cdSignature else {
                throw OGSSdkError.validation("Invalid ZIP archive: bad Central Directory signature at entry \(idx).")
            }

            let compressedSize = readUInt32LE(bytes, cursor + 20)
            let uncompressedSize = readUInt32LE(bytes, cursor + 24)
            let nameLen = Int(readUInt16LE(bytes, cursor + 28))
            let extraLen = Int(readUInt16LE(bytes, cursor + 30))
            let commentLen = Int(readUInt16LE(bytes, cursor + 32))
            let externalAttrs = readUInt32LE(bytes, cursor + 38)
            let localOffset = Int(readUInt32LE(bytes, cursor + 42))

            let nameStart = cursor + 46
            let nameEnd = nameStart + nameLen
            let nextCursor = nameEnd + extraLen + commentLen
            guard nameLen > 0 && nextCursor <= cdEnd else {
                throw OGSSdkError.validation("Invalid ZIP archive: Central Directory entry \(idx) bounds invalid.")
            }

            let nameBytes = Array(bytes[nameStart..<nameEnd])
            let isDir = (nameBytes.last == 0x2F)

            // Reject Unix symlinks unconditionally (S_IFLNK = 0o120000 = 0xA000 in upper 16 bits of externalFileAttributes).
            let unixMode = (externalAttrs >> 16) & 0xFFFF
            if (unixMode & 0xF000) == 0xA000 {
                throw OGSSdkError.policyDenied("Unix symlink entry forbidden in OTA ZIP archive.")
            }

            // Validate raw UTF-8 path bytes against zip-slip, Unicode combining attacks, and executable denylist.
            try OGSAssetPackValidator.validateEntryPathBytes(
                nameBytes,
                allowDirectorySuffix: isDir,
                enforceExecutableDenylist: enforceExecutableDenylist
            )

            let pathStr = String(decoding: nameBytes, as: UTF8.self)
            let folded = pathStr.lowercased()
            if seenExact.contains(pathStr) || seenFolded.contains(folded) {
                throw OGSSdkError.policyDenied("Duplicate ZIP entry detected: '\(pathStr)'.")
            }
            seenExact.insert(pathStr)
            seenFolded.insert(folded)

            // Verify corresponding Local File Header matches Central Directory filename (prevents LFH/CD desync).
            guard localOffset >= 0 && localOffset + 30 <= cdStart else {
                throw OGSSdkError.validation("Invalid ZIP archive: local file header offset out of range for '\(pathStr)'.")
            }
            guard readUInt32LE(bytes, localOffset) == localHeaderSignature else {
                throw OGSSdkError.validation("Invalid ZIP archive: bad local file header signature for '\(pathStr)'.")
            }
            let localNameLen = Int(readUInt16LE(bytes, localOffset + 26))
            let localNameStart = localOffset + 30
            let localNameEnd = localNameStart + localNameLen
            guard localNameEnd <= cdStart else {
                throw OGSSdkError.validation("Invalid ZIP archive: truncated local file header for '\(pathStr)'.")
            }
            let localNameBytes = Array(bytes[localNameStart..<localNameEnd])
            guard localNameBytes == nameBytes else {
                throw OGSSdkError.policyDenied("ZIP Local File Header filename mismatch with Central Directory for '\(pathStr)'.")
            }

            // Zip-bomb protection: cumulative uncompressed size cap + extreme compression ratio check.
            let (newTotal, overflow) = totalUncompressed.addingReportingOverflow(UInt64(uncompressedSize))
            if overflow || newTotal > maxUncompressedBytes {
                throw OGSSdkError.policyDenied(
                    "ZIP archive inflated size exceeds safety limit (\(maxUncompressedBytes) bytes)."
                )
            }
            totalUncompressed = newTotal
            if uncompressedSize > 1_048_576 {
                if compressedSize == 0 || (UInt64(uncompressedSize) / UInt64(compressedSize)) > maxCompressionRatio {
                    throw OGSSdkError.policyDenied(
                        "ZIP archive compression ratio for '\(pathStr)' exceeds safety limit (\(maxCompressionRatio)x)."
                    )
                }
            }

            entries.append(
                OGSZipEntrySummary(
                    path: pathStr,
                    compressedSize: compressedSize,
                    uncompressedSize: uncompressedSize,
                    isDirectory: isDir,
                    externalAttributes: externalAttrs
                )
            )
            cursor = nextCursor
        }

        guard cursor == cdEnd else {
            throw OGSSdkError.validation("Invalid ZIP archive: Central Directory trailing bytes detected.")
        }

        // 3. If manifest declares files[], reject undeclared file entries and verify declared sizes/presence.
        if let declaredFiles, !declaredFiles.isEmpty {
            var declaredByPath: [String: OGSOTADeltaFile] = [:]
            for df in declaredFiles {
                declaredByPath[df.path] = df
            }
            var foundDeclared = Set<String>()
            for entry in entries {
                if entry.isDirectory && entry.uncompressedSize == 0 {
                    continue
                }
                guard let declared = declaredByPath[entry.path] else {
                    throw OGSSdkError.policyDenied(
                        "Undeclared ZIP entry '\(entry.path)' not present in signed manifest files[]."
                    )
                }
                guard Int64(entry.uncompressedSize) == declared.sizeBytes else {
                    throw OGSSdkError.policyDenied(
                        "ZIP entry '\(entry.path)' uncompressed size \(entry.uncompressedSize) does not match manifest size \(declared.sizeBytes)."
                    )
                }
                foundDeclared.insert(entry.path)
            }
            for df in declaredFiles where !foundDeclared.contains(df.path) {
                throw OGSSdkError.validation("Declared manifest file '\(df.path)' is missing from ZIP archive.")
            }
        }

        return entries
    }

    private static func readUInt16LE(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    private static func readUInt32LE(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }
}

// MARK: - OTA Manifest & Telemetry DTOs

public struct OGSOTADeltaFile: Sendable, Codable, Equatable {
    public let path: String
    public let sha256: String
    public let sizeBytes: Int64
    public let url: String?

    enum CodingKeys: String, CodingKey {
        case path, sha256, url
        case sizeBytes = "size_bytes"
    }

    public init(path: String, sha256: String, sizeBytes: Int64, url: String? = nil) {
        self.path = path
        self.sha256 = sha256
        self.sizeBytes = sizeBytes
        self.url = url
    }
}

@objc public final class OGSOTAManifest: NSObject, Sendable, Codable {
    @objc public let releaseId: String
    @objc public let tenantId: String
    @objc public let appId: String
    @objc public let gameSlug: String?
    @objc public let platform: String
    @objc public let channel: String
    @objc public let bundleType: String
    @objc public let buildProfile: String
    @objc public let version: String
    @objc public let minNativeVersion: String
    @objc public let url: String?
    @objc public let sha256: String?
    public let sizeBytes: Int64?
    @objc public var sizeBytesValue: Int64 { sizeBytes ?? 0 }
    @objc public let rolloutPercent: Int
    @objc public let mandatory: Bool
    @objc public let forceStoreUpdate: Bool
    @objc public let storeUrl: String
    @objc public let releaseNotes: String?
    public let signatureVersion: Int?
    public let pointerVersion: Int64?
    @objc public var pointerVersionValue: Int64 { pointerVersion ?? 0 }
    @objc public let ed25519SigB64: String?
    @objc public let ed25519SigV2B64: String?
    @objc public let ed25519KeyId: String?
    public let files: [OGSOTADeltaFile]?
    @objc public let publishedAt: String

    enum CodingKeys: String, CodingKey {
        case platform, channel, version, url, sha256, mandatory, files
        case releaseId = "release_id"
        case tenantId = "tenant_id"
        case appId = "app_id"
        case gameSlug = "game_slug"
        case bundleType = "bundle_type"
        case buildProfile = "build_profile"
        case minNativeVersion = "min_native_version"
        case sizeBytes = "size_bytes"
        case rolloutPercent = "rollout_percent"
        case forceStoreUpdate = "force_store_update"
        case storeUrl = "store_url"
        case releaseNotes = "release_notes"
        case signatureVersion = "signature_version"
        case pointerVersion = "pointer_version"
        case ed25519SigB64 = "ed25519_sig_b64"
        case ed25519SigV2B64 = "ed25519_sig_v2_b64"
        case ed25519KeyId = "ed25519_key_id"
        case publishedAt = "published_at"
    }

    public init(
        releaseId: String,
        tenantId: String,
        appId: String,
        platform: String,
        channel: String,
        bundleType: String,
        buildProfile: String,
        version: String,
        minNativeVersion: String,
        url: String? = nil,
        sha256: String? = nil,
        sizeBytes: Int64? = nil,
        rolloutPercent: Int,
        mandatory: Bool,
        forceStoreUpdate: Bool,
        storeUrl: String,
        releaseNotes: String? = nil,
        signatureVersion: Int? = nil,
        pointerVersion: Int64? = nil,
        ed25519SigB64: String? = nil,
        ed25519SigV2B64: String? = nil,
        ed25519KeyId: String? = nil,
        files: [OGSOTADeltaFile]? = nil,
        publishedAt: String,
        gameSlug: String? = nil
    ) {
        self.releaseId = releaseId
        self.tenantId = tenantId
        self.appId = appId
        self.gameSlug = gameSlug
        self.platform = platform
        self.channel = channel
        self.bundleType = bundleType
        self.buildProfile = buildProfile
        self.version = version
        self.minNativeVersion = minNativeVersion
        self.url = url
        self.sha256 = sha256
        self.sizeBytes = sizeBytes
        self.rolloutPercent = rolloutPercent
        self.mandatory = mandatory
        self.forceStoreUpdate = forceStoreUpdate
        self.storeUrl = storeUrl
        self.releaseNotes = releaseNotes
        self.signatureVersion = signatureVersion
        self.pointerVersion = pointerVersion
        self.ed25519SigB64 = ed25519SigB64
        self.ed25519SigV2B64 = ed25519SigV2B64
        self.ed25519KeyId = ed25519KeyId
        self.files = files
        self.publishedAt = publishedAt
        super.init()
    }

    @objc public func canonicalSigningString() -> String {
        OGSOTACanonical.buildCanonicalString(
            tenantId: tenantId,
            appId: appId,
            platform: platform,
            channel: channel,
            bundleType: bundleType,
            version: version,
            minNativeVersion: minNativeVersion,
            sha256: sha256 ?? "",
            sizeBytes: sizeBytes ?? 0,
            gameSlug: gameSlug
        )
    }

    @objc public func canonicalSigningStringV2() -> String {
        OGSOTACanonical.buildCanonicalStringV2(
            tenantId: tenantId,
            appId: appId,
            platform: platform,
            channel: channel,
            bundleType: bundleType,
            version: version,
            minNativeVersion: minNativeVersion,
            sha256: sha256 ?? "",
            sizeBytes: sizeBytes ?? 0,
            forceStoreUpdate: forceStoreUpdate,
            storeUrl: storeUrl,
            files: files,
            pointerVersion: pointerVersion ?? 0,
            gameSlug: gameSlug
        )
    }
}

public struct OGSLegacyMobileOTAManifestCompat: Sendable, Codable, Equatable {
    public let version: String
    public let channel: String
    public let url: String?
    public let sha256: String?
    public let sizeBytes: Int64?
    public let minNativeVersion: String
    public let mandatory: Bool
    public let forceStoreUpdate: Bool
    public let storeUrl: String
    public let releaseNotesVi: String
    public let signature: String?
    public let signedPlatform: String?
    public let pointerVersion: Int64?
    public let signatureVersion: Int?
    public let ed25519SigV2B64: String?
    public let ed25519KeyId: String?
    public let publishedAt: String

    public func toCanonicalManifest(
        tenantId: String,
        appId: String,
        platform: String,
        buildProfile: String,
        bundleType: String = "WEB_BUNDLE_ZIP",
        keyIdFallback: String? = nil
    ) -> OGSOTAManifest {
        OGSOTAManifest(
            releaseId: "legacy_mobile_\(channel)_\(version)",
            tenantId: tenantId,
            appId: appId,
            platform: signedPlatform ?? platform,
            channel: channel,
            bundleType: bundleType,
            buildProfile: buildProfile,
            version: version,
            minNativeVersion: minNativeVersion,
            url: url,
            sha256: sha256,
            sizeBytes: sizeBytes,
            rolloutPercent: 100,
            mandatory: mandatory,
            forceStoreUpdate: forceStoreUpdate,
            storeUrl: storeUrl,
            releaseNotes: releaseNotesVi,
            signatureVersion: signatureVersion,
            pointerVersion: pointerVersion,
            ed25519SigB64: signature,
            ed25519SigV2B64: ed25519SigV2B64,
            ed25519KeyId: ed25519KeyId ?? keyIdFallback,
            files: nil,
            publishedAt: publishedAt
        )
    }
}

public struct OGSOTATelemetryRequest: Sendable, Codable, Equatable {
    public let tenantId: String
    public let appId: String
    public let platform: String
    public let channel: String
    public let bundleType: String
    public let buildProfile: String
    public let releaseId: String?
    public let currentVersion: String
    public let targetVersion: String?
    public let nativeVersion: String
    public let event: String
    public let errorCode: String?
    public let rollbackReason: String?
    public let watchdogElapsedMs: Int?
    public let deviceIdHash: String?

    enum CodingKeys: String, CodingKey {
        case platform, channel, event
        case tenantId = "tenant_id"
        case appId = "app_id"
        case bundleType = "bundle_type"
        case buildProfile = "build_profile"
        case releaseId = "release_id"
        case currentVersion = "current_version"
        case targetVersion = "target_version"
        case nativeVersion = "native_version"
        case errorCode = "error_code"
        case rollbackReason = "rollback_reason"
        case watchdogElapsedMs = "watchdog_elapsed_ms"
        case deviceIdHash = "device_id_hash"
    }

    public init(
        tenantId: String,
        appId: String,
        platform: String,
        channel: String,
        bundleType: String,
        buildProfile: String,
        releaseId: String? = nil,
        currentVersion: String,
        targetVersion: String? = nil,
        nativeVersion: String,
        event: String,
        errorCode: String? = nil,
        rollbackReason: String? = nil,
        watchdogElapsedMs: Int? = nil,
        deviceIdHash: String? = nil
    ) {
        self.tenantId = tenantId
        self.appId = appId
        self.platform = platform
        self.channel = channel
        self.bundleType = bundleType
        self.buildProfile = buildProfile
        self.releaseId = releaseId
        self.currentVersion = currentVersion
        self.targetVersion = targetVersion
        self.nativeVersion = nativeVersion
        self.event = event
        self.errorCode = errorCode
        self.rollbackReason = rollbackReason
        self.watchdogElapsedMs = watchdogElapsedMs
        self.deviceIdHash = deviceIdHash
    }
}

public struct OGSOTACheckRequest: Sendable {
    public let platform: String
    public let channel: String
    public let bundleType: String
    public let nativeVersion: String
    public let bundleVersion: String
    public let deviceId: String?
    public let openid: String?
    public let deviceIdHash: String?
    public let compatLegacyMobile: Bool
    public let requireSignature: Bool
    public let keyIdFallback: String?
    public let gameSlug: String?

    public init(
        platform: String = "ios",
        channel: String = "prod",
        bundleType: String = "WEB_BUNDLE_ZIP",
        nativeVersion: String,
        bundleVersion: String,
        deviceId: String? = nil,
        openid: String? = nil,
        deviceIdHash: String? = nil,
        compatLegacyMobile: Bool = false,
        requireSignature: Bool = false,
        keyIdFallback: String? = nil,
        gameSlug: String? = nil
    ) {
        self.platform = platform
        self.channel = channel
        self.bundleType = bundleType
        self.nativeVersion = nativeVersion
        self.bundleVersion = bundleVersion
        self.deviceId = deviceId
        self.openid = openid
        self.deviceIdHash = deviceIdHash
        self.compatLegacyMobile = compatLegacyMobile
        self.requireSignature = requireSignature
        self.keyIdFallback = keyIdFallback
        self.gameSlug = gameSlug
    }
}

public enum OGSOTACheckResult: Sendable {
    case upToDate
    case forceStoreUpdate(manifest: OGSOTAManifest, storeUrl: String, signatureVerified: Bool)
    case updateAvailable(manifest: OGSOTAManifest, signatureVerified: Bool)
}

public struct OGSOTADownloadResult: Sendable {
    public let manifest: OGSOTAManifest
    public let data: Data
    public let sha256: String
    public let resumedFromBytes: Int64
    public let etag: String?

    public init(
        manifest: OGSOTAManifest,
        data: Data,
        sha256: String,
        resumedFromBytes: Int64,
        etag: String? = nil
    ) {
        self.manifest = manifest
        self.data = data
        self.sha256 = sha256
        self.resumedFromBytes = resumedFromBytes
        self.etag = etag
    }
}

public enum OGSOTAApplyResult: Sendable, Equatable {
    case applied(version: String)
    case deferred(version: String, reason: String)
}

// MARK: - Crash-Surviving 10s Auto-Rollback Watchdog

public enum OGSOTAWatchdogState: String, Sendable {
    case idle = "IDLE"
    case awaitingReady = "AWAITING_READY"
    case ready = "READY"
    case rolledBack = "ROLLED_BACK"
}

public struct OGSOTARollbackEvent: Sendable, Equatable {
    public let fromVersion: String
    public let toVersion: String
    public let reason: String
    public let elapsedMs: Int
    public let pendingReleaseId: String?
    public let lastKnownGoodReleaseId: String?

    public init(
        fromVersion: String,
        toVersion: String,
        reason: String,
        elapsedMs: Int,
        pendingReleaseId: String? = nil,
        lastKnownGoodReleaseId: String? = nil
    ) {
        self.fromVersion = fromVersion
        self.toVersion = toVersion
        self.reason = reason
        self.elapsedMs = elapsedMs
        self.pendingReleaseId = pendingReleaseId
        self.lastKnownGoodReleaseId = lastKnownGoodReleaseId
    }
}

public struct OGSOTAReadyResult: Sendable, Equatable {
    public let confirmed: Bool
    public let confirmedVersion: String
    public let elapsedMs: Int

    public init(confirmed: Bool = true, confirmedVersion: String, elapsedMs: Int) {
        self.confirmed = confirmed
        self.confirmedVersion = confirmedVersion
        self.elapsedMs = elapsedMs
    }
}

public protocol OGSOTAStateStore: Sendable {
    func getValue(forKey key: String) -> String?
    func setValue(_ value: String, forKey key: String)
    func removeValue(forKey key: String)
}

public final class OGSInMemoryOTAStateStore: OGSOTAStateStore, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: String] = [:]

    public init() {}

    public func getValue(forKey key: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return values[key]
    }

    public func setValue(_ value: String, forKey key: String) {
        lock.lock()
        defer { lock.unlock() }
        values[key] = value
    }

    public func removeValue(forKey key: String) {
        lock.lock()
        defer { lock.unlock() }
        values.removeValue(forKey: key)
    }
}

/// Persistent `UserDefaults`-backed OTA state store that survives process crashes and cold restarts.
public final class OGSUserDefaultsOTAStateStore: OGSOTAStateStore, @unchecked Sendable {
    private let defaults: UserDefaults
    private let keyPrefix: String

    public init(suiteName: String? = nil, keyPrefix: String = "com.ogsstudio.sdk.ota.") {
        if let suiteName, let suite = UserDefaults(suiteName: suiteName) {
            self.defaults = suite
        } else {
            self.defaults = UserDefaults.standard
        }
        self.keyPrefix = keyPrefix
    }

    public func getValue(forKey key: String) -> String? {
        defaults.string(forKey: keyPrefix + key)
    }

    public func setValue(_ value: String, forKey key: String) {
        defaults.set(value, forKey: keyPrefix + key)
        defaults.synchronize()
    }

    public func removeValue(forKey key: String) {
        defaults.removeObject(forKey: keyPrefix + key)
        defaults.synchronize()
    }
}

public typealias UserDefaultsOtaStateStore = OGSUserDefaultsOTAStateStore

public struct OGSOTAPendingBootMarker: Sendable, Codable, Equatable {
    public let pendingReleaseId: String
    public let pendingVersion: String
    public let lastKnownGoodReleaseId: String
    public let lastKnownGoodVersion: String
    public let bootAttempts: Int
    public let appliedAtMs: Int64
    public let tenantId: String?
    public let appId: String?
    public let platform: String?
    public let channel: String?
    public let bundleType: String?
    public let deviceIdHash: String?
}

@objc public final class OGSOTAWatchdog: NSObject, @unchecked Sendable {
    @objc public static let defaultTimeoutSeconds: TimeInterval = 10.0

    @objc public let timeoutSeconds: TimeInterval
    private let storage: OGSOTAStateStore
    private let storageKey: String
    private let lock = NSLock()

    private var _state: OGSOTAWatchdogState = .idle
    private var _lastKnownGoodVersion: String
    private var _lastKnownGoodReleaseId: String
    private var _activeVersion: String
    private var pendingVersion: String?
    private var pendingReleaseId: String?
    private var armedAtMs: Int64 = 0
    private var timerTask: Task<Void, Never>?

    public var state: OGSOTAWatchdogState {
        lock.lock()
        defer { lock.unlock() }
        return _state
    }

    @objc public var lastKnownGoodVersion: String {
        lock.lock()
        defer { lock.unlock() }
        return _lastKnownGoodVersion
    }

    @objc public var lastKnownGoodReleaseId: String {
        lock.lock()
        defer { lock.unlock() }
        return _lastKnownGoodReleaseId
    }

    @objc public var activeVersion: String {
        lock.lock()
        defer { lock.unlock() }
        return _activeVersion
    }

    public init(
        timeoutSeconds: TimeInterval = defaultTimeoutSeconds,
        initialVersion: String = "0.0.0",
        initialReleaseId: String = "",
        storage: OGSOTAStateStore = OGSUserDefaultsOTAStateStore(),
        storageKey: String = "ogs_ota_pending_boot"
    ) {
        self.timeoutSeconds = timeoutSeconds
        self.storage = storage
        self.storageKey = storageKey
        self._lastKnownGoodVersion = initialVersion
        self._lastKnownGoodReleaseId = initialReleaseId
        self._activeVersion = initialVersion
        super.init()
    }

    /// Reads the persisted pending boot marker, if any.
    public func currentPendingMarker() -> OGSOTAPendingBootMarker? {
        guard let raw = storage.getValue(forKey: storageKey),
              let data = raw.data(using: .utf8) else {
            return nil
        }
        return try? JSONDecoder().decode(OGSOTAPendingBootMarker.self, from: data)
    }

    /// Persists the pending boot marker (`bootAttempts: 0`) BEFORE `apply()` executes so even a crash
    /// inside `apply()` or immediately after restart is caught by `checkBootCrashRecovery()`.
    public func persistPendingBeforeApply(
        pendingReleaseId newReleaseId: String,
        pendingVersion newVersion: String,
        tenantId: String? = nil,
        appId: String? = nil,
        platform: String? = nil,
        channel: String? = nil,
        bundleType: String? = nil,
        deviceIdHash: String? = nil
    ) {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        lock.lock()
        let stableVersion = _lastKnownGoodVersion
        let stableReleaseId = _lastKnownGoodReleaseId
        let marker = OGSOTAPendingBootMarker(
            pendingReleaseId: newReleaseId,
            pendingVersion: newVersion,
            lastKnownGoodReleaseId: stableReleaseId,
            lastKnownGoodVersion: stableVersion,
            bootAttempts: 0,
            appliedAtMs: nowMs,
            tenantId: tenantId,
            appId: appId,
            platform: platform,
            channel: channel,
            bundleType: bundleType,
            deviceIdHash: deviceIdHash
        )
        persistMarkerLocked(marker)
        lock.unlock()
    }

    /// Clears a pre-apply marker when `apply()` threw a handled error before committing.
    public func clearPendingAfterApplyFailure() {
        lock.lock()
        storage.removeValue(forKey: storageKey)
        lock.unlock()
    }

    /// Crash-surviving two-boot recovery protocol:
    /// - Boot 1 (`bootAttempts == 0`): increments `bootAttempts = 1`, persists, and re-arms the 10s timer.
    /// - Boot 2+ (`bootAttempts >= 1`): automatically rolls back to `lastKnownGood` and invokes `onRollback`.
    @discardableResult
    public func checkBootCrashRecovery(
        onRollback: @escaping @Sendable (OGSOTARollbackEvent) -> Void
    ) -> OGSOTARollbackEvent? {
        guard let marker = currentPendingMarker() else { return nil }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        let elapsed = max(0, Int(nowMs - marker.appliedAtMs))

        if marker.bootAttempts == 0 {
            // Boot 1 after apply: increment bootAttempts -> 1, persist, and re-arm the 10s watchdog timer.
            let nextMarker = OGSOTAPendingBootMarker(
                pendingReleaseId: marker.pendingReleaseId,
                pendingVersion: marker.pendingVersion,
                lastKnownGoodReleaseId: marker.lastKnownGoodReleaseId,
                lastKnownGoodVersion: marker.lastKnownGoodVersion,
                bootAttempts: 1,
                appliedAtMs: marker.appliedAtMs,
                tenantId: marker.tenantId,
                appId: marker.appId,
                platform: marker.platform,
                channel: marker.channel,
                bundleType: marker.bundleType,
                deviceIdHash: marker.deviceIdHash
            )
            lock.lock()
            timerTask?.cancel()
            _lastKnownGoodVersion = marker.lastKnownGoodVersion
            _lastKnownGoodReleaseId = marker.lastKnownGoodReleaseId
            _activeVersion = marker.pendingVersion
            pendingVersion = marker.pendingVersion
            pendingReleaseId = marker.pendingReleaseId
            _state = .awaitingReady
            armedAtMs = nowMs
            persistMarkerLocked(nextMarker)
            scheduleTimerLocked(onRollback: onRollback)
            lock.unlock()
            return nil
        }

        // Boot 2+ without markReady(): crash loop detected -> roll back to lastKnownGood immediately.
        lock.lock()
        timerTask?.cancel()
        timerTask = nil
        storage.removeValue(forKey: storageKey)
        _lastKnownGoodVersion = marker.lastKnownGoodVersion
        _lastKnownGoodReleaseId = marker.lastKnownGoodReleaseId
        _activeVersion = marker.lastKnownGoodVersion
        pendingVersion = nil
        pendingReleaseId = nil
        _state = .rolledBack
        lock.unlock()

        let evt = OGSOTARollbackEvent(
            fromVersion: marker.pendingVersion,
            toVersion: marker.lastKnownGoodVersion,
            reason: "boot_crash_unconfirmed",
            elapsedMs: elapsed,
            pendingReleaseId: marker.pendingReleaseId,
            lastKnownGoodReleaseId: marker.lastKnownGoodReleaseId
        )
        onRollback(evt)
        return evt
    }

    public func arm(
        pendingVersion newVersion: String,
        pendingReleaseId newReleaseId: String = "",
        tenantId: String? = nil,
        appId: String? = nil,
        platform: String? = nil,
        channel: String? = nil,
        bundleType: String? = nil,
        deviceIdHash: String? = nil,
        onRollback: @escaping @Sendable (OGSOTARollbackEvent) -> Void
    ) {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        lock.lock()
        timerTask?.cancel()
        pendingVersion = newVersion
        pendingReleaseId = newReleaseId
        _activeVersion = newVersion
        _state = .awaitingReady
        armedAtMs = nowMs

        let marker = OGSOTAPendingBootMarker(
            pendingReleaseId: newReleaseId,
            pendingVersion: newVersion,
            lastKnownGoodReleaseId: _lastKnownGoodReleaseId,
            lastKnownGoodVersion: _lastKnownGoodVersion,
            bootAttempts: 0,
            appliedAtMs: nowMs,
            tenantId: tenantId,
            appId: appId,
            platform: platform,
            channel: channel,
            bundleType: bundleType,
            deviceIdHash: deviceIdHash
        )
        persistMarkerLocked(marker)
        scheduleTimerLocked(onRollback: onRollback)
        lock.unlock()
    }

    private func persistMarkerLocked(_ marker: OGSOTAPendingBootMarker) {
        if let encoded = try? JSONEncoder().encode(marker),
           let str = String(data: encoded, encoding: .utf8) {
            storage.setValue(str, forKey: storageKey)
        }
    }

    private func scheduleTimerLocked(onRollback: @escaping @Sendable (OGSOTARollbackEvent) -> Void) {
        let delayNs = UInt64(max(0.001, timeoutSeconds) * 1_000_000_000.0)
        timerTask = Task.detached { [weak self] in
            try? await Task.sleep(nanoseconds: delayNs)
            guard !Task.isCancelled, let self else { return }
            let evt: OGSOTARollbackEvent? = self.triggerTimeoutRollbackIfAwaiting()
            if let evt {
                onRollback(evt)
            }
        }
    }

    private func triggerTimeoutRollbackIfAwaiting() -> OGSOTARollbackEvent? {
        lock.lock()
        defer { lock.unlock() }
        guard _state == .awaitingReady else { return nil }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        let elapsed = max(0, Int(nowMs - armedAtMs))
        let failedVer = pendingVersion ?? _activeVersion
        let failedRel = pendingReleaseId
        _activeVersion = _lastKnownGoodVersion
        pendingVersion = nil
        pendingReleaseId = nil
        _state = .rolledBack
        timerTask = nil
        storage.removeValue(forKey: storageKey)
        return OGSOTARollbackEvent(
            fromVersion: failedVer,
            toVersion: _lastKnownGoodVersion,
            reason: "watchdog_timeout_mark_ready_missing",
            elapsedMs: elapsed,
            pendingReleaseId: failedRel,
            lastKnownGoodReleaseId: _lastKnownGoodReleaseId
        )
    }

    /// Confirms the pending OTA bundle as healthy.
    /// Returns `confirmed == false` if the watchdog has already rolled back (never resurrects a rolled-back bundle).
    public func markReady() -> OGSOTAReadyResult {
        lock.lock()
        defer { lock.unlock() }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        let elapsed = armedAtMs > 0 ? max(0, Int(nowMs - armedAtMs)) : 0
        if _state == .rolledBack {
            return OGSOTAReadyResult(confirmed: false, confirmedVersion: _activeVersion, elapsedMs: elapsed)
        }
        timerTask?.cancel()
        timerTask = nil
        if let pending = pendingVersion {
            _lastKnownGoodVersion = pending
            _activeVersion = pending
            pendingVersion = nil
        }
        if let pendingRel = pendingReleaseId {
            _lastKnownGoodReleaseId = pendingRel
            pendingReleaseId = nil
        }
        _state = .ready
        storage.removeValue(forKey: storageKey)
        return OGSOTAReadyResult(confirmed: true, confirmedVersion: _activeVersion, elapsedMs: elapsed)
    }
}

// MARK: - Touchpoint 6: OGSDK.ota Client

private struct DeferredUpdateBox: Sendable {
    let manifest: OGSOTAManifest
    let data: Data
    let apply: @Sendable (OGSOTAManifest, Data) async throws -> Void
    let onRollback: (@Sendable (OGSOTARollbackEvent) -> Void)?
}

private struct ParsedContentRange {
    let start: Int64
    let end: Int64
    let total: Int64?
}

@objc public final class OGSOTAClient: NSObject, @unchecked Sendable {
    private let config: OGSConfig
    private let adapter: OgsBillingAdapter
    private let http: OGSHttpClient
    private let stateStore: OGSOTAStateStore
    @objc public let watchdog: OGSOTAWatchdog

    private let lock = NSLock()
    private var _applyBlocked = false
    private var deferredUpdate: DeferredUpdateBox?
    private var lastAppliedManifest: OGSOTAManifest?
    private var lastDeviceIdHash: String?
    private var _lastBootRollbackEvent: OGSOTARollbackEvent?

    public var lastBootRollbackEvent: OGSOTARollbackEvent? {
        lock.lock()
        defer { lock.unlock() }
        return _lastBootRollbackEvent
    }

    public init(
        config: OGSConfig,
        adapter: OgsBillingAdapter,
        http: OGSHttpClient,
        watchdog: OGSOTAWatchdog? = nil,
        stateStore: OGSOTAStateStore? = nil,
        onBootRollback: (@Sendable (OGSOTARollbackEvent) -> Void)? = nil
    ) {
        let resolvedStore = stateStore ?? config.otaStateStore ?? OGSUserDefaultsOTAStateStore()
        let initialBundleVer = config.initialBundleVersion ?? config.version
        let bootKey = "ogs_ota_pending_boot_\(config.tenantId)_\(config.appId)"
        let resolvedWatchdog = watchdog ?? OGSOTAWatchdog(
            timeoutSeconds: config.otaWatchdogTimeoutSeconds,
            initialVersion: initialBundleVer,
            storage: resolvedStore,
            storageKey: bootKey
        )
        self.config = config
        self.adapter = adapter
        self.http = http
        self.stateStore = resolvedStore
        self.watchdog = resolvedWatchdog
        super.init()

        // Capture pending marker metadata before recovery mutates/removes it so rollback telemetry carries context.
        let markerSnapshot = resolvedWatchdog.currentPendingMarker()
        let buildProfile = adapter.buildProfile
        let nativeVer = config.version
        let fallbackTenant = config.tenantId
        let fallbackApp = config.appId

        let bootEvt = resolvedWatchdog.checkBootCrashRecovery { [weak self] evt in
            onBootRollback?(evt)
            guard let self else { return }
            self.emitTelemetryNonBlocking(
                OGSOTATelemetryRequest(
                    tenantId: markerSnapshot?.tenantId ?? fallbackTenant,
                    appId: markerSnapshot?.appId ?? fallbackApp,
                    platform: markerSnapshot?.platform ?? "ios",
                    channel: markerSnapshot?.channel ?? "prod",
                    bundleType: markerSnapshot?.bundleType ?? "WEB_BUNDLE_ZIP",
                    buildProfile: buildProfile,
                    releaseId: evt.pendingReleaseId ?? markerSnapshot?.pendingReleaseId,
                    currentVersion: evt.toVersion,
                    targetVersion: evt.fromVersion,
                    nativeVersion: nativeVer,
                    event: "ROLLBACK_TRIGGERED",
                    rollbackReason: evt.reason,
                    watchdogElapsedMs: evt.elapsedMs,
                    deviceIdHash: markerSnapshot?.deviceIdHash
                )
            )
        }
        if let bootEvt {
            lock.lock()
            _lastBootRollbackEvent = bootEvt
            lock.unlock()
        }
    }

    @objc public var allowedBundleTypes: [String] {
        adapter.allowedOtaBundleTypes
    }

    public func assertBundleTypeAllowed(_ bundleType: String) throws {
        guard allowedBundleTypes.contains(bundleType) else {
            throw OGSSdkError.policyDenied(
                "OTA bundle_type '\(bundleType)' is forbidden under build profile '\(adapter.buildProfile)'."
            )
        }
    }

    @objc public func setApplyBlocked(_ blocked: Bool) {
        lock.lock()
        _applyBlocked = blocked
        lock.unlock()
    }

    @objc public func isApplyBlocked() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return _applyBlocked
    }

    @objc public func hasDeferredUpdate() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return deferredUpdate != nil
    }

    public func checkForUpdate(_ request: OGSOTACheckRequest) async throws -> OGSOTACheckResult {
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for OTA manifest check.")
        }
        try assertBundleTypeAllowed(request.bundleType)
        setLastDeviceIdHash(request.deviceIdHash)

        let path = request.compatLegacyMobile ? "/api/v1/mobile/ota/manifest" : "/v1/ota/manifest"
        let query: [String: String?] = request.compatLegacyMobile
            ? [
                "platform": request.platform,
                "nativeVersion": request.nativeVersion,
                "bundleVersion": request.bundleVersion,
                "channel": request.channel,
                "appId": config.appId,
                "deviceId": request.deviceId
            ]
            : [
                "tenant_id": config.tenantId,
                "app_id": config.appId,
                "game_slug": (request.gameSlug?.isEmpty == false ? request.gameSlug : nil),
                "platform": request.platform,
                "channel": request.channel,
                "bundle_type": request.bundleType,
                "build_profile": adapter.buildProfile,
                "native_version": request.nativeVersion,
                "bundle_version": request.bundleVersion,
                "device_id": request.deviceId,
                "openid": request.openid
            ]

        // Canonical GET /v1/ota/manifest ALWAYS requires X-OGS-App-Key (OpenAPI contract).
        let response = try await http.requestRaw(
            method: "GET",
            path: path,
            query: query,
            includeAppKey: !request.compatLegacyMobile,
            extraHeaders: [
                "Cache-Control": "no-store",
                "Pragma": "no-cache"
            ]
        )

        if response.statusCode == 204 {
            emitTelemetryNonBlocking(
                OGSOTATelemetryRequest(
                    tenantId: config.tenantId,
                    appId: config.appId,
                    platform: request.platform,
                    channel: request.channel,
                    bundleType: request.bundleType,
                    buildProfile: adapter.buildProfile,
                    currentVersion: request.bundleVersion,
                    nativeVersion: request.nativeVersion,
                    event: "CHECKED",
                    deviceIdHash: request.deviceIdHash
                )
            )
            return .upToDate
        }

        let manifest: OGSOTAManifest
        do {
            if request.compatLegacyMobile {
                let compat = try JSONDecoder().decode(OGSLegacyMobileOTAManifestCompat.self, from: response.body)
                manifest = compat.toCanonicalManifest(
                    tenantId: config.tenantId,
                    appId: config.appId,
                    platform: request.platform,
                    buildProfile: adapter.buildProfile,
                    bundleType: request.bundleType,
                    keyIdFallback: request.keyIdFallback
                )
            } else {
                manifest = try JSONDecoder().decode(OGSOTAManifest.self, from: response.body)
            }
        } catch {
            throw OGSSdkError.validation("Failed to decode OTA manifest: \(error.localizedDescription)")
        }

        try assertBundleTypeAllowed(manifest.bundleType)
        guard manifest.buildProfile == adapter.buildProfile else {
            throw OGSSdkError.policyDenied(
                "Manifest build_profile '\(manifest.buildProfile)' does not match '\(adapter.buildProfile)'."
            )
        }
        try validateScopeBinding(manifest, request: request)
        try assertPointerVersionNotReplayed(manifest)

        let nativeCmp = try OGSOTACanonical.compareSemver(request.nativeVersion, manifest.minNativeVersion)
        if manifest.forceStoreUpdate || nativeCmp < 0 {
            try OGSURLValidator.validateStoreURL(
                manifest.storeUrl,
                buildProfile: adapter.buildProfile,
                allowInsecureLocalhost: config.allowInsecureLocalhost
            )

            let isProdForceStore = request.channel == "prod" || manifest.channel == "prod"
            let mustVerifyForceStore = isProdForceStore || isV2Manifest(manifest) || request.requireSignature
            var forceSigVerified = false
            var forceSigVersion = isV2Manifest(manifest) ? 2 : 1

            if mustVerifyForceStore {
                guard hasConfiguredPublicKeys() else {
                    emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_PUBLIC_KEY_MISSING")
                    throw OGSSdkError.validation(
                        "OTA_PUBLIC_KEY_MISSING: Ed25519 public key is required for force_store_update release '\(manifest.releaseId)'."
                    )
                }
                if isProdForceStore && (manifest.ed25519SigV2B64 ?? "").isEmpty {
                    emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_ED25519_INVALID")
                    throw OGSSdkError.validation(
                        "OTA_ED25519_INVALID: Ed25519 v2 signature is mandatory for prod force_store_update release '\(manifest.releaseId)'."
                    )
                }
                let sigDetail = verifyManifestSignatureDetailed(manifest)
                forceSigVerified = sigDetail.verified
                forceSigVersion = sigDetail.signatureVersion
                guard forceSigVerified && forceSigVersion == 2 else {
                    emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_ED25519_INVALID")
                    throw OGSSdkError.validation(
                        "OTA_ED25519_INVALID: Ed25519 v2 signature verification failed for force_store_update release '\(manifest.releaseId)'."
                    )
                }
            }

            recordVerifiedV2PointerVersion(
                manifest,
                signatureVerified: forceSigVerified,
                signatureVersion: forceSigVersion
            )

            emitTelemetryNonBlocking(
                OGSOTATelemetryRequest(
                    tenantId: manifest.tenantId,
                    appId: manifest.appId,
                    platform: manifest.platform,
                    channel: manifest.channel,
                    bundleType: manifest.bundleType,
                    buildProfile: adapter.buildProfile,
                    releaseId: manifest.releaseId,
                    currentVersion: request.bundleVersion,
                    targetVersion: manifest.version,
                    nativeVersion: request.nativeVersion,
                    event: "STORE_REDIRECT",
                    deviceIdHash: request.deviceIdHash
                )
            )
            return .forceStoreUpdate(
                manifest: manifest,
                storeUrl: manifest.storeUrl,
                signatureVerified: forceSigVerified
            )
        }

        _ = try validateManifest(manifest)

        let mustVerify = shouldRequireSignature(manifest, forceRequire: request.requireSignature || request.channel == "prod")
        var sigVerified = false
        var sigVersion = isV2Manifest(manifest) ? 2 : 1
        if mustVerify {
            let sigDetail = verifyManifestSignatureDetailed(manifest)
            sigVerified = sigDetail.verified
            sigVersion = sigDetail.signatureVersion
            if !sigVerified {
                emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_ED25519_INVALID")
                throw OGSSdkError.validation("OTA_ED25519_INVALID: Ed25519 signature verification failed for release '\(manifest.releaseId)'.")
            }
        }
        recordVerifiedV2PointerVersion(
            manifest,
            signatureVerified: sigVerified,
            signatureVersion: sigVersion
        )

        emitTelemetryNonBlocking(
            OGSOTATelemetryRequest(
                tenantId: manifest.tenantId,
                appId: manifest.appId,
                platform: manifest.platform,
                channel: manifest.channel,
                bundleType: manifest.bundleType,
                buildProfile: adapter.buildProfile,
                releaseId: manifest.releaseId,
                currentVersion: request.bundleVersion,
                targetVersion: manifest.version,
                nativeVersion: request.nativeVersion,
                event: "CHECKED",
                deviceIdHash: request.deviceIdHash
            )
        )
        return .updateAvailable(manifest: manifest, signatureVerified: sigVerified)
    }

    @objc public func verifyManifestSignature(_ manifest: OGSOTAManifest) -> Bool {
        verifyManifestSignatureDetailed(manifest).verified
    }

    private func isV2Manifest(_ manifest: OGSOTAManifest) -> Bool {
        manifest.signatureVersion == 2 || !(manifest.ed25519SigV2B64 ?? "").isEmpty
    }

    private func hasConfiguredPublicKeys() -> Bool {
        if let def = config.otaDefaultPublicKeyB64, !def.isEmpty {
            return true
        }
        return !config.otaPublicKeys.isEmpty
    }

    private func verifyManifestSignatureDetailed(_ manifest: OGSOTAManifest) -> (verified: Bool, signatureVersion: Int) {
        let useV2 = isV2Manifest(manifest)
        let pubKey = (manifest.ed25519KeyId.flatMap { config.otaPublicKeys[$0] })
            ?? config.otaDefaultPublicKeyB64
        guard let resolvedKey = pubKey, !resolvedKey.isEmpty else {
            return (false, useV2 ? 2 : 1)
        }

        // Canonical v2 signature takes precedence and NEVER silently falls back to v1 if present.
        if useV2 {
            guard let sigV2 = manifest.ed25519SigV2B64, !sigV2.isEmpty else {
                return (false, 2)
            }
            if let pv = manifest.pointerVersion, pv < 0 {
                return (false, 2)
            }
            if !manifest.forceStoreUpdate {
                guard let sha = manifest.sha256, !sha.isEmpty,
                      let size = manifest.sizeBytes, size >= 1 else {
                    return (false, 2)
                }
            }
            let ok = OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: resolvedKey,
                canonicalString: manifest.canonicalSigningStringV2(),
                signatureB64: sigV2
            )
            return (ok, 2)
        }

        // Legacy v1 signature verification.
        if manifest.forceStoreUpdate {
            return (false, 1)
        }
        guard let sig = manifest.ed25519SigB64, !sig.isEmpty,
              let sha = manifest.sha256, !sha.isEmpty,
              let size = manifest.sizeBytes, size >= 1 else {
            return (false, 1)
        }
        let ok = OGSOTACanonical.verifyEd25519Signature(
            publicKeyB64: resolvedKey,
            canonicalString: manifest.canonicalSigningString(),
            signatureB64: sig
        )
        return (ok, 1)
    }

    /// Alias for `downloadBundle` supporting full resumable streaming, byte cap, `Content-Range`, `If-Range`, and re-verification.
    public func downloadUpdate(
        _ manifest: OGSOTAManifest,
        existingData: Data = Data(),
        partialFileURL: URL? = nil,
        ifRange: String? = nil,
        maxRetries: Int = 3,
        retryBaseDelaySeconds: TimeInterval = 0.05,
        requireSignature: Bool = false,
        onProgress: (@Sendable (Int64, Int64) -> Void)? = nil
    ) async throws -> OGSOTADownloadResult {
        try await downloadBundle(
            manifest,
            existingData: existingData,
            partialFileURL: partialFileURL,
            ifRange: ifRange,
            maxRetries: maxRetries,
            retryBaseDelaySeconds: retryBaseDelaySeconds,
            requireSignature: requireSignature,
            onProgress: onProgress
        )
    }

    public func downloadBundle(
        _ manifest: OGSOTAManifest,
        existingData: Data = Data(),
        partialFileURL: URL? = nil,
        ifRange: String? = nil,
        maxRetries: Int = 3,
        retryBaseDelaySeconds: TimeInterval = 0.05,
        requireSignature: Bool = false,
        commitPointerVersion: Bool = true,
        onProgress: (@Sendable (Int64, Int64) -> Void)? = nil
    ) async throws -> OGSOTADownloadResult {
        // Re-verify full scope binding, policy, bundle URL, and Ed25519 signature before downloading.
        try reverifyManifestForExecution(
            manifest,
            requireSignature: requireSignature,
            commitPointerVersion: commitPointerVersion
        )
        let (bundleUrlString, expectedSha, expectedSize) = try validateManifest(manifest)
        guard let downloadURL = URL(string: bundleUrlString) else {
            throw OGSSdkError.validation("Invalid OTA download URL '\(bundleUrlString)'.")
        }

        let deviceHash = getLastDeviceIdHash()
        emitTelemetryNonBlocking(
            OGSOTATelemetryRequest(
                tenantId: manifest.tenantId,
                appId: manifest.appId,
                platform: manifest.platform,
                channel: manifest.channel,
                bundleType: manifest.bundleType,
                buildProfile: adapter.buildProfile,
                releaseId: manifest.releaseId,
                currentVersion: watchdog.activeVersion,
                targetVersion: manifest.version,
                nativeVersion: config.version,
                event: "DOWNLOAD_STARTED",
                deviceIdHash: deviceHash
            )
        )

        // Prepare resumable sink (either file-backed or in-memory) with immediate chunk-by-chunk persistence
        // so mid-stream network drops at 90% keep 90% of bytes on disk for Range/If-Range resume.
        let sink = StreamDownloadSink(
            partialFileURL: partialFileURL,
            existingData: existingData,
            initialIfRange: ifRange,
            expectedSize: expectedSize,
            onProgress: onProgress
        )
        try sink.prepareInitialState()
        let resumedFrom = sink.currentOffset()

        var retryCount = 0
        var totalChunks = 0
        let maxTotalChunks = max(16, maxRetries + 16)

        while sink.currentOffset() < expectedSize {
            totalChunks += 1
            if totalChunks > maxTotalChunks {
                throw OGSSdkError.validation("Exceeded maximum resumable range download attempts.")
            }

            let requestOffset = sink.currentOffset()
            var headers: [String: String] = [:]
            if requestOffset > 0 {
                headers["Range"] = "bytes=\(requestOffset)-"
                if let token = sink.currentIfRange(), !token.isEmpty {
                    headers["If-Range"] = token
                }
            }

            let remainingAllowed = expectedSize - requestOffset
            sink.beginAttempt()

            let streamHeader: OGSHttpStreamHeader
            do {
                streamHeader = try await http.streamAbsolute(
                    OGSHttpRequest(method: "GET", url: downloadURL, headers: headers),
                    maxBytes: requestOffset > 0 ? expectedSize : remainingAllowed,
                    onHeader: { header in
                        let responseValidator = header.header("ETag") ?? header.header("Last-Modified")
                        if header.statusCode == 206 {
                            if let acceptRanges = header.header("Accept-Ranges"),
                               acceptRanges.lowercased() == "none" {
                                throw OGSSdkError.validation("Server returned 206 with Accept-Ranges: none.")
                            }
                            if let cr = header.header("Content-Range") {
                                let parsed = try Self.parseContentRange(cr)
                                guard parsed.start == requestOffset else {
                                    throw OGSSdkError.validation(
                                        "Content-Range start \(parsed.start) does not match requested offset \(requestOffset)."
                                    )
                                }
                                if let total = parsed.total, total != expectedSize {
                                    throw OGSSdkError.validation(
                                        "Content-Range total \(total) does not match manifest size_bytes \(expectedSize)."
                                    )
                                }
                                if parsed.end >= expectedSize {
                                    throw OGSSdkError.validation(
                                        "Content-Range end \(parsed.end) exceeds manifest size_bytes \(expectedSize)."
                                    )
                                }
                                sink.recordHeader(
                                    statusCode: 206,
                                    expectedSpan: parsed.end - parsed.start + 1,
                                    validator: responseValidator
                                )
                            } else {
                                throw OGSSdkError.validation("Missing required Content-Range header on 206 Partial Content.")
                            }
                        } else if header.statusCode == 200 {
                            if let clStr = header.header("Content-Length"),
                               let cl = Int64(clStr), cl > expectedSize {
                                throw OGSSdkError.validation(
                                    "OTA response Content-Length \(cl) exceeds expected size_bytes \(expectedSize)."
                                )
                            }
                            if requestOffset > 0 {
                                sink.resetPartial()
                            }
                            sink.recordHeader(
                                statusCode: 200,
                                expectedSpan: expectedSize,
                                validator: responseValidator
                            )
                        } else {
                            sink.recordHeader(
                                statusCode: header.statusCode,
                                expectedSpan: nil,
                                validator: responseValidator
                            )
                        }
                    },
                    onChunk: { chunk in
                        do {
                            try sink.writeChunkImmediately(chunk)
                        } catch let err as OGSSdkError {
                            if case .validation(let msg) = err, msg.contains("exceeded expected size_bytes") {
                                self.emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_SIZE_EXCEEDED")
                            }
                            throw err
                        }
                    }
                )
            } catch let err as OGSSdkError {
                sink.finishAttempt()
                // Transient network error: chunks already received before drop are ALREADY flushed to disk/sink!
                // Preserve current offset + If-Range and retry with jittered exponential backoff.
                if case .network = err, retryCount < maxRetries {
                    retryCount += 1
                    await sleepJitteredBackoff(attempt: retryCount, baseSeconds: retryBaseDelaySeconds)
                    continue
                }
                // If Content-Range mismatch on a resumed offset, auto-reset partial once and retry from 0.
                if case .validation(let msg) = err,
                   requestOffset > 0,
                   msg.contains("Content-Range"),
                   retryCount < maxRetries {
                    retryCount += 1
                    sink.resetPartial()
                    continue
                }
                throw err
            }

            let attemptStats = sink.finishAttempt()

            if streamHeader.statusCode == 206 {
                guard attemptStats.writtenBytes > 0 else {
                    if retryCount < maxRetries {
                        retryCount += 1
                        sink.resetPartial()
                        continue
                    }
                    throw OGSSdkError.validation("Received empty 206 Partial Content chunk.")
                }
                if let expectedSpan = attemptStats.expectedSpan, attemptStats.writtenBytes != expectedSpan {
                    if retryCount < maxRetries {
                        retryCount += 1
                        sink.resetPartial()
                        continue
                    }
                    throw OGSSdkError.validation(
                        "206 chunk length \(attemptStats.writtenBytes) does not match Content-Range span \(expectedSpan)."
                    )
                }
                retryCount = 0
            } else if streamHeader.statusCode == 200 {
                if sink.currentOffset() < expectedSize && retryCount < maxRetries {
                    // Server closed 200 stream early without error; resume from exact bytes already persisted!
                    retryCount += 1
                    await sleepJitteredBackoff(attempt: retryCount, baseSeconds: retryBaseDelaySeconds)
                    continue
                }
                break
            } else if streamHeader.statusCode == 416 && requestOffset > 0 && retryCount < maxRetries {
                // Range Not Satisfiable -> auto-reset corrupt/stale partial and retry from byte 0.
                retryCount += 1
                sink.resetPartial()
                continue
            } else if (streamHeader.statusCode == 429 || streamHeader.statusCode >= 500) && retryCount < maxRetries {
                retryCount += 1
                await sleepJitteredBackoff(attempt: retryCount, baseSeconds: retryBaseDelaySeconds)
                continue
            } else {
                throw OGSSdkError.api(
                    OGSApiErrorPayload(
                        httpStatus: streamHeader.statusCode,
                        code: "OTA_DOWNLOAD_HTTP_\(streamHeader.statusCode)",
                        message: "Failed to download OTA bundle: HTTP \(streamHeader.statusCode)"
                    )
                )
            }
        }

        let finalData = try sink.readFinalData()

        guard Int64(finalData.count) == expectedSize else {
            sink.resetPartial()
            emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_SIZE_MISMATCH")
            throw OGSSdkError.validation(
                "OTA bundle size mismatch: expected \(expectedSize), got \(finalData.count)."
            )
        }

        emitTelemetryNonBlocking(
            OGSOTATelemetryRequest(
                tenantId: manifest.tenantId,
                appId: manifest.appId,
                platform: manifest.platform,
                channel: manifest.channel,
                bundleType: manifest.bundleType,
                buildProfile: adapter.buildProfile,
                releaseId: manifest.releaseId,
                currentVersion: watchdog.activeVersion,
                targetVersion: manifest.version,
                nativeVersion: config.version,
                event: "DOWNLOAD_COMPLETED",
                deviceIdHash: deviceHash
            )
        )

        let actualSha = OGSOTACanonical.sha256Hex(finalData)
        guard actualSha.lowercased() == expectedSha.lowercased() else {
            sink.resetPartial()
            emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_SHA256_MISMATCH")
            throw OGSSdkError.validation(
                "OTA_SHA256_MISMATCH: OTA bundle SHA-256 mismatch: expected \(expectedSha), got \(actualSha)."
            )
        }

        sink.cleanupMetadataOnly()

        emitTelemetryNonBlocking(
            OGSOTATelemetryRequest(
                tenantId: manifest.tenantId,
                appId: manifest.appId,
                platform: manifest.platform,
                channel: manifest.channel,
                bundleType: manifest.bundleType,
                buildProfile: adapter.buildProfile,
                releaseId: manifest.releaseId,
                currentVersion: watchdog.activeVersion,
                targetVersion: manifest.version,
                nativeVersion: config.version,
                event: "VERIFIED",
                deviceIdHash: deviceHash
            )
        )

        return OGSOTADownloadResult(
            manifest: manifest,
            data: finalData,
            sha256: actualSha,
            resumedFromBytes: resumedFrom,
            etag: sink.currentIfRange()
        )
    }

    public func applyUpdate(
        _ manifest: OGSOTAManifest,
        bundleData: Data,
        requireSignature: Bool = false,
        maxZipUncompressedBytes: UInt64 = OGSZipCentralDirectoryInspector.defaultMaxUncompressedBytes,
        apply: @escaping @Sendable (OGSOTAManifest, Data) async throws -> Void,
        onRollback: (@Sendable (OGSOTARollbackEvent) -> Void)? = nil
    ) async throws -> OGSOTAApplyResult {
        // Re-verify full scope binding, build_profile, bundle_type, monotonic pointer_version, and Ed25519 signature!
        try reverifyManifestForExecution(manifest, requireSignature: requireSignature)
        let (_, expectedSha, expectedSize) = try validateManifest(manifest)
        guard Int64(bundleData.count) == expectedSize else {
            emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_SIZE_MISMATCH")
            throw OGSSdkError.validation("OTA_SIZE_MISMATCH: OTA bundle byte size mismatch before apply.")
        }
        guard OGSOTACanonical.sha256Hex(bundleData).lowercased() == expectedSha.lowercased() else {
            emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_SHA256_MISMATCH")
            throw OGSSdkError.validation("OTA_SHA256_MISMATCH: OTA bundle SHA-256 mismatch before apply.")
        }

        // Pure Swift ZIP Central Directory inspection (zip-slip, symlinks, duplicates, undeclared files, zip bomb).
        if manifest.bundleType == "ASSET_PACK_ZIP"
            || manifest.bundleType == "WEB_BUNDLE_ZIP"
            || OGSZipCentralDirectoryInspector.hasZipMagic(bundleData) {
            _ = try OGSZipCentralDirectoryInspector.validateArchive(
                bundleData,
                bundleType: manifest.bundleType,
                declaredFiles: manifest.files,
                maxUncompressedBytes: maxZipUncompressedBytes
            )
        }

        if isApplyBlocked() {
            lock.withLock {
                deferredUpdate = DeferredUpdateBox(
                    manifest: manifest,
                    data: bundleData,
                    apply: apply,
                    onRollback: onRollback
                )
            }
            return .deferred(version: manifest.version, reason: "apply_blocked_in_game_guard")
        }

        let deviceHash: String? = lock.withLock {
            deferredUpdate = nil
            lastAppliedManifest = manifest
            return lastDeviceIdHash
        }

        let previousVersion = watchdog.activeVersion

        // Persist pending boot marker BEFORE calling apply() so a crash during apply() is recovered on next boot!
        watchdog.persistPendingBeforeApply(
            pendingReleaseId: manifest.releaseId,
            pendingVersion: manifest.version,
            tenantId: manifest.tenantId,
            appId: manifest.appId,
            platform: manifest.platform,
            channel: manifest.channel,
            bundleType: manifest.bundleType,
            deviceIdHash: deviceHash
        )

        do {
            try await apply(manifest, bundleData)
        } catch {
            watchdog.clearPendingAfterApplyFailure()
            throw error
        }

        let buildProfile = adapter.buildProfile
        let nativeVer = config.version
        watchdog.arm(
            pendingVersion: manifest.version,
            pendingReleaseId: manifest.releaseId,
            tenantId: manifest.tenantId,
            appId: manifest.appId,
            platform: manifest.platform,
            channel: manifest.channel,
            bundleType: manifest.bundleType,
            deviceIdHash: deviceHash
        ) { [weak self] rollbackEvent in
            onRollback?(rollbackEvent)
            guard let self else { return }
            self.emitTelemetryNonBlocking(
                OGSOTATelemetryRequest(
                    tenantId: manifest.tenantId,
                    appId: manifest.appId,
                    platform: manifest.platform,
                    channel: manifest.channel,
                    bundleType: manifest.bundleType,
                    buildProfile: buildProfile,
                    releaseId: manifest.releaseId,
                    currentVersion: rollbackEvent.toVersion,
                    targetVersion: rollbackEvent.fromVersion,
                    nativeVersion: nativeVer,
                    event: "ROLLBACK_TRIGGERED",
                    rollbackReason: rollbackEvent.reason,
                    watchdogElapsedMs: rollbackEvent.elapsedMs,
                    deviceIdHash: deviceHash
                )
            )
        }

        // Fire-and-forget non-blocking telemetry so applyUpdate NEVER stalls on telemetry network latency.
        emitTelemetryNonBlocking(
            OGSOTATelemetryRequest(
                tenantId: manifest.tenantId,
                appId: manifest.appId,
                platform: manifest.platform,
                channel: manifest.channel,
                bundleType: manifest.bundleType,
                buildProfile: adapter.buildProfile,
                releaseId: manifest.releaseId,
                currentVersion: previousVersion,
                targetVersion: manifest.version,
                nativeVersion: config.version,
                event: "APPLIED",
                deviceIdHash: deviceHash
            )
        )
        return .applied(version: manifest.version)
    }

    public func applyDeferredUpdateIfReady() async throws -> OGSOTAApplyResult? {
        if isApplyBlocked() { return nil }
        let pending: DeferredUpdateBox? = lock.withLock {
            let current = deferredUpdate
            deferredUpdate = nil
            return current
        }
        guard let pending else { return nil }
        return try await applyUpdate(
            pending.manifest,
            bundleData: pending.data,
            apply: pending.apply,
            onRollback: pending.onRollback
        )
    }

    /// Marks the currently active OTA bundle as ready.
    /// Returns `false` if the watchdog has already rolled back (never confirms after rollback).
    @objc @discardableResult public func markReady() -> Bool {
        let ready = watchdog.markReady()
        guard ready.confirmed else {
            return false
        }
        lock.lock()
        let manifest = lastAppliedManifest
        let deviceHash = lastDeviceIdHash
        lock.unlock()
        if let manifest {
            emitTelemetryNonBlocking(
                OGSOTATelemetryRequest(
                    tenantId: manifest.tenantId,
                    appId: manifest.appId,
                    platform: manifest.platform,
                    channel: manifest.channel,
                    bundleType: manifest.bundleType,
                    buildProfile: adapter.buildProfile,
                    releaseId: manifest.releaseId,
                    currentVersion: ready.confirmedVersion,
                    targetVersion: manifest.version,
                    nativeVersion: config.version,
                    event: "MARKED_READY",
                    watchdogElapsedMs: ready.elapsedMs,
                    deviceIdHash: deviceHash
                )
            )
        }
        return true
    }

    public func markReadyAsync() async -> OGSOTAReadyResult {
        let ready = watchdog.markReady()
        guard ready.confirmed else {
            return ready
        }
        let (manifest, deviceHash): (OGSOTAManifest?, String?) = lock.withLock {
            (lastAppliedManifest, lastDeviceIdHash)
        }
        if let manifest {
            await emitTelemetryBestEffort(
                OGSOTATelemetryRequest(
                    tenantId: manifest.tenantId,
                    appId: manifest.appId,
                    platform: manifest.platform,
                    channel: manifest.channel,
                    bundleType: manifest.bundleType,
                    buildProfile: adapter.buildProfile,
                    releaseId: manifest.releaseId,
                    currentVersion: ready.confirmedVersion,
                    targetVersion: manifest.version,
                    nativeVersion: config.version,
                    event: "MARKED_READY",
                    watchdogElapsedMs: ready.elapsedMs,
                    deviceIdHash: deviceHash
                )
            )
        }
        return ready
    }

    public func reportTelemetry(_ event: OGSOTATelemetryRequest) async throws -> Bool {
        struct TelemetryAck: Decodable { let accepted: Bool }
        let body = try JSONEncoder().encode(event)
        let ack: TelemetryAck = try await http.requestJSON(
            method: "POST",
            path: "/v1/ota/telemetry",
            bodyData: body,
            includeAppKey: config.appKey.count >= 8
        )
        return ack.accepted
    }

    // MARK: - Internal Verification Helpers

    private func shouldRequireSignature(_ manifest: OGSOTAManifest, forceRequire: Bool) -> Bool {
        forceRequire
            || manifest.channel == "prod"
            || manifest.signatureVersion == 2
            || !(manifest.ed25519SigB64 ?? "").isEmpty
            || !(manifest.ed25519SigV2B64 ?? "").isEmpty
    }

    internal func verifyExternalManifest(
        _ manifest: OGSOTAManifest,
        expectedGameSlug: String,
        expectedPlatform: String,
        expectedChannel: String,
        expectedBundleType: String,
        requireSignature: Bool = true
    ) throws -> (verified: Bool, signatureVersion: Int) {
        try assertBundleTypeAllowed(manifest.bundleType)
        guard manifest.buildProfile == adapter.buildProfile else {
            throw OGSSdkError.policyDenied(
                "Manifest build_profile '\(manifest.buildProfile)' does not match '\(adapter.buildProfile)'."
            )
        }
        if !config.tenantId.isEmpty && manifest.tenantId != config.tenantId {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest tenant_id '\(manifest.tenantId)' does not match configured '\(config.tenantId)'."
            )
        }
        guard manifest.appId == config.appId else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest app_id '\(manifest.appId)' does not match configured '\(config.appId)'."
            )
        }
        let actualSlug = (manifest.gameSlug ?? "").trimmingCharacters(in: .whitespaces)
        guard actualSlug == expectedGameSlug else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest game_slug '\(actualSlug)' does not match expected '\(expectedGameSlug)'."
            )
        }
        guard manifest.channel == expectedChannel else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest channel '\(manifest.channel)' does not match expected '\(expectedChannel)'."
            )
        }
        guard manifest.bundleType == expectedBundleType else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest bundle_type '\(manifest.bundleType)' does not match expected '\(expectedBundleType)'."
            )
        }
        guard manifest.platform == expectedPlatform || manifest.platform == "all" else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest platform '\(manifest.platform)' does not match expected '\(expectedPlatform)'."
            )
        }
        _ = try OGSOTACanonical.parseSemver(manifest.version)
        _ = try OGSOTACanonical.parseSemver(manifest.minNativeVersion)
        try assertPointerVersionNotReplayed(manifest)
        if !manifest.forceStoreUpdate {
            _ = try validateManifest(manifest)
        }
        if shouldRequireSignature(manifest, forceRequire: requireSignature) {
            let detail = verifyManifestSignatureDetailed(manifest)
            guard detail.verified else {
                emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_ED25519_INVALID")
                throw OGSSdkError.validation(
                    "OTA_ED25519_INVALID: Ed25519 signature verification failed for release '\(manifest.releaseId)'."
                )
            }
            return (true, detail.signatureVersion)
        }
        return (false, isV2Manifest(manifest) ? 2 : 1)
    }

    internal func commitVerifiedPointerVersion(
        _ manifest: OGSOTAManifest,
        signatureVerified: Bool,
        signatureVersion: Int
    ) {
        recordVerifiedV2PointerVersion(
            manifest,
            signatureVerified: signatureVerified,
            signatureVersion: signatureVersion
        )
    }

    private func reverifyManifestForExecution(
        _ manifest: OGSOTAManifest,
        requireSignature: Bool,
        commitPointerVersion: Bool = true
    ) throws {
        try assertBundleTypeAllowed(manifest.bundleType)
        guard manifest.buildProfile == adapter.buildProfile else {
            throw OGSSdkError.policyDenied(
                "Manifest build_profile '\(manifest.buildProfile)' does not match '\(adapter.buildProfile)'."
            )
        }
        guard manifest.tenantId == config.tenantId else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest tenant_id '\(manifest.tenantId)' does not match configured '\(config.tenantId)'."
            )
        }
        guard manifest.appId == config.appId else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest app_id '\(manifest.appId)' does not match configured '\(config.appId)'."
            )
        }
        guard OGSOTACanonical.validChannels.contains(manifest.channel) else {
            throw OGSSdkError.validation("Invalid OTA manifest channel '\(manifest.channel)'.")
        }
        guard OGSOTACanonical.validPlatforms.contains(manifest.platform) else {
            throw OGSSdkError.validation("Invalid OTA manifest platform '\(manifest.platform)'.")
        }
        _ = try OGSOTACanonical.parseSemver(manifest.version)
        _ = try OGSOTACanonical.parseSemver(manifest.minNativeVersion)

        try assertPointerVersionNotReplayed(manifest)

        var sigVerified = false
        var sigVersion = isV2Manifest(manifest) ? 2 : 1
        if shouldRequireSignature(manifest, forceRequire: requireSignature) {
            let detail = verifyManifestSignatureDetailed(manifest)
            sigVerified = detail.verified
            sigVersion = detail.signatureVersion
            guard sigVerified else {
                emitVerifyFailedNonBlocking(manifest: manifest, errorCode: "OTA_ED25519_INVALID")
                throw OGSSdkError.validation(
                    "OTA_ED25519_INVALID: Ed25519 signature re-verification failed for release '\(manifest.releaseId)'."
                )
            }
        }
        if commitPointerVersion {
            recordVerifiedV2PointerVersion(
                manifest,
                signatureVerified: sigVerified,
                signatureVersion: sigVersion
            )
        }
    }

    private func pointerVersionKey(_ manifest: OGSOTAManifest) -> String {
        let slug = (manifest.gameSlug ?? "").trimmingCharacters(in: .whitespaces)
        if !slug.isEmpty {
            return "ogs_ota_pointer_ver_\(manifest.tenantId)_\(manifest.appId)_g_\(slug)_\(manifest.channel)_\(manifest.bundleType)"
        }
        return "ogs_ota_pointer_ver_\(manifest.tenantId)_\(manifest.appId)_\(manifest.channel)_\(manifest.bundleType)"
    }

    private func assertPointerVersionNotReplayed(_ manifest: OGSOTAManifest) throws {
        if let pv = manifest.pointerVersion, pv < 0 {
            throw OGSSdkError.validation("Invalid negative pointer_version \(pv).")
        }
        let key = pointerVersionKey(manifest)
        lock.lock()
        let prevRaw = stateStore.getValue(forKey: key)
        lock.unlock()

        guard let prevRaw, let prev = Int64(prevRaw), prev >= 0 else {
            return
        }
        // Once a scope has verified a v2 manifest, reject ANY v1-only manifest (stripped OR forged pointer_version).
        guard isV2Manifest(manifest), !(manifest.ed25519SigV2B64 ?? "").isEmpty else {
            throw OGSSdkError.validation(
                "OTA_V1_DOWNGRADE_FORBIDDEN: v1-only manifest rejected after verified v2 pointer_version \(prev)."
            )
        }
        guard let pv = manifest.pointerVersion else {
            throw OGSSdkError.validation(
                "OTA_V1_DOWNGRADE_FORBIDDEN: missing pointer_version on v2 manifest after verified v2 pointer_version \(prev)."
            )
        }
        if pv < prev {
            throw OGSSdkError.validation(
                "OTA_POINTER_VERSION_REPLAY: Stale OTA manifest replay blocked: pointer_version \(pv) < last verified \(prev)."
            )
        }
    }

    private func recordVerifiedV2PointerVersion(
        _ manifest: OGSOTAManifest,
        signatureVerified: Bool,
        signatureVersion: Int
    ) {
        guard signatureVerified, signatureVersion == 2, let pv = manifest.pointerVersion, pv >= 0 else {
            return
        }
        let key = pointerVersionKey(manifest)
        lock.lock()
        let prev = stateStore.getValue(forKey: key).flatMap { Int64($0) }
        if prev == nil || pv > prev! {
            stateStore.setValue(String(pv), forKey: key)
        }
        lock.unlock()
    }

    private func validateScopeBinding(_ manifest: OGSOTAManifest, request: OGSOTACheckRequest) throws {
        guard manifest.tenantId == config.tenantId else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest tenant_id '\(manifest.tenantId)' does not match requested '\(config.tenantId)'."
            )
        }
        guard manifest.appId == config.appId else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest app_id '\(manifest.appId)' does not match requested '\(config.appId)'."
            )
        }
        let expectedSlug = (request.gameSlug ?? "").trimmingCharacters(in: .whitespaces)
        let actualSlug = (manifest.gameSlug ?? "").trimmingCharacters(in: .whitespaces)
        guard actualSlug == expectedSlug else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest game_slug '\(actualSlug)' does not match requested '\(expectedSlug)'."
            )
        }
        guard manifest.channel == request.channel else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest channel '\(manifest.channel)' does not match requested '\(request.channel)'."
            )
        }
        guard manifest.bundleType == request.bundleType else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest bundle_type '\(manifest.bundleType)' does not match requested '\(request.bundleType)'."
            )
        }
        guard manifest.platform == request.platform || manifest.platform == "all" else {
            throw OGSSdkError.validation(
                "OTA_SCOPE_MISMATCH: Manifest platform '\(manifest.platform)' does not match requested '\(request.platform)'."
            )
        }
    }

    private func validateManifest(_ manifest: OGSOTAManifest) throws -> (url: String, sha256: String, sizeBytes: Int64) {
        guard let bundleUrl = manifest.url, !bundleUrl.isEmpty else {
            throw OGSSdkError.validation("Invalid OTA manifest url: missing or empty.")
        }
        // Strict HTTPS URL check applies to ALL bundle_types (not only ASSET_PACK_ZIP).
        _ = try OGSURLValidator.validateHTTPSURL(
            bundleUrl,
            allowInsecureLocalhost: config.allowInsecureLocalhost,
            context: "OTA bundle URL"
        )
        guard let digest = manifest.sha256,
              digest.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw OGSSdkError.validation("Invalid OTA manifest sha256 '\(manifest.sha256 ?? "")'.")
        }
        guard let size = manifest.sizeBytes, size >= 1 else {
            throw OGSSdkError.validation("Invalid OTA manifest size_bytes '\(String(describing: manifest.sizeBytes))'.")
        }
        if manifest.bundleType == "ASSET_PACK_ZIP" {
            try OGSAssetPackValidator.validateBundleURL(
                bundleUrl,
                allowInsecureLocalhost: config.allowInsecureLocalhost
            )
            if let files = manifest.files {
                try OGSAssetPackValidator.validateEntries(files.map(\.path))
            }
        } else if let files = manifest.files {
            // Even for non-ASSET_PACK_ZIP bundles, block zip-slip & control bytes on declared file paths.
            for f in files {
                try OGSAssetPackValidator.validateEntryPathBytes(
                    Array(f.path.utf8),
                    allowDirectorySuffix: false,
                    enforceExecutableDenylist: false
                )
            }
        }
        return (bundleUrl, digest, size)
    }

    private static func parseContentRange(_ header: String) throws -> ParsedContentRange {
        let trimmed = header.trimmingCharacters(in: .whitespaces)
        guard trimmed.lowercased().hasPrefix("bytes ") else {
            throw OGSSdkError.validation("Invalid Content-Range header '\(header)'.")
        }
        let spec = String(trimmed.dropFirst(6)).trimmingCharacters(in: .whitespaces)
        let slashParts = spec.split(separator: "/", omittingEmptySubsequences: false)
        guard slashParts.count == 2 else {
            throw OGSSdkError.validation("Invalid Content-Range header '\(header)'.")
        }
        let rangeParts = slashParts[0].split(separator: "-", omittingEmptySubsequences: false)
        guard rangeParts.count == 2,
              let start = Int64(rangeParts[0]),
              let end = Int64(rangeParts[1]),
              start >= 0,
              end >= start else {
            throw OGSSdkError.validation("Invalid Content-Range byte range '\(header)'.")
        }
        let total: Int64?
        if slashParts[1] == "*" {
            total = nil
        } else {
            guard let t = Int64(slashParts[1]), t > end else {
                throw OGSSdkError.validation("Invalid Content-Range total '\(header)'.")
            }
            total = t
        }
        return ParsedContentRange(start: start, end: end, total: total)
    }

    private func sleepJitteredBackoff(attempt: Int, baseSeconds: TimeInterval) async {
        let clampedBase = max(0.001, baseSeconds)
        let expFactor = pow(2.0, Double(max(0, attempt - 1)))
        let jitter = Double.random(in: 0.5...1.0)
        let delaySec = min(5.0, clampedBase * expFactor * jitter)
        try? await Task.sleep(nanoseconds: UInt64(delaySec * 1_000_000_000.0))
    }

    private func emitVerifyFailedNonBlocking(manifest: OGSOTAManifest, errorCode: String) {
        emitTelemetryNonBlocking(
            OGSOTATelemetryRequest(
                tenantId: manifest.tenantId,
                appId: manifest.appId,
                platform: manifest.platform,
                channel: manifest.channel,
                bundleType: manifest.bundleType,
                buildProfile: adapter.buildProfile,
                releaseId: manifest.releaseId,
                currentVersion: watchdog.activeVersion,
                targetVersion: manifest.version,
                nativeVersion: config.version,
                event: "VERIFY_FAILED",
                errorCode: errorCode,
                deviceIdHash: getLastDeviceIdHash()
            )
        )
    }

    private func emitTelemetryNonBlocking(_ event: OGSOTATelemetryRequest) {
        Task.detached { [weak self] in
            guard let self else { return }
            _ = try? await self.reportTelemetry(event)
        }
    }

    private func emitTelemetryBestEffort(_ event: OGSOTATelemetryRequest) async {
        _ = try? await reportTelemetry(event)
    }

    private func setLastDeviceIdHash(_ value: String?) {
        lock.lock()
        lastDeviceIdHash = value
        lock.unlock()
    }

    private func getLastDeviceIdHash() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return lastDeviceIdHash
    }
}

private struct StreamAttemptStats: Sendable {
    let statusCode: Int?
    let expectedSpan: Int64?
    let writtenBytes: Int64
}

/// Thread-safe streaming sink that writes every received chunk IMMEDIATELY to `partialFileURL`
/// (or in-memory buffer when `partialFileURL == nil`) and persists `If-Range` validators
/// so mid-stream connection drops at 90% keep 90% of bytes on disk for immediate Range resume.
private final class StreamDownloadSink: @unchecked Sendable {
    private let lock = NSLock()
    private let partialFileURL: URL?
    private let metaFileURL: URL?
    private let existingData: Data
    private let expectedSize: Int64
    private let onProgress: (@Sendable (Int64, Int64) -> Void)?

    private var assembled = Data()
    private var offset: Int64 = 0
    private var ifRangeToken: String?
    private var fileHandle: FileHandle?

    private var attemptStatusCode: Int?
    private var attemptExpectedSpan: Int64?
    private var attemptWrittenBytes: Int64 = 0

    init(
        partialFileURL: URL?,
        existingData: Data,
        initialIfRange: String?,
        expectedSize: Int64,
        onProgress: (@Sendable (Int64, Int64) -> Void)?
    ) {
        self.partialFileURL = partialFileURL
        self.metaFileURL = partialFileURL?.appendingPathExtension("etag")
        self.existingData = existingData
        self.ifRangeToken = initialIfRange
        self.expectedSize = expectedSize
        self.onProgress = onProgress
    }

    deinit {
        closeHandleLocked()
    }

    func prepareInitialState() throws {
        lock.lock()
        defer { lock.unlock() }

        if let partialFileURL {
            let fm = FileManager.default
            if fm.fileExists(atPath: partialFileURL.path) {
                if let attrs = try? fm.attributesOfItem(atPath: partialFileURL.path),
                   let fileSize = (attrs[.size] as? NSNumber)?.int64Value {
                    if fileSize > expectedSize {
                        try? fm.removeItem(at: partialFileURL)
                        if let metaFileURL { try? fm.removeItem(at: metaFileURL) }
                        offset = 0
                    } else {
                        offset = fileSize
                        if ifRangeToken == nil, let metaFileURL,
                           let saved = try? String(contentsOf: metaFileURL, encoding: .utf8),
                           !saved.isEmpty {
                            ifRangeToken = saved
                        }
                    }
                }
            } else if !existingData.isEmpty {
                if Int64(existingData.count) <= expectedSize {
                    try existingData.write(to: partialFileURL, options: .atomic)
                    offset = Int64(existingData.count)
                }
            }
        } else {
            if Int64(existingData.count) <= expectedSize {
                assembled = existingData
                offset = Int64(existingData.count)
            } else {
                assembled = Data()
                offset = 0
            }
        }
    }

    func currentOffset() -> Int64 {
        lock.lock()
        defer { lock.unlock() }
        return offset
    }

    func currentIfRange() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return ifRangeToken
    }

    func beginAttempt() {
        lock.lock()
        defer { lock.unlock() }
        attemptStatusCode = nil
        attemptExpectedSpan = nil
        attemptWrittenBytes = 0
    }

    func recordHeader(statusCode: Int, expectedSpan: Int64?, validator: String?) {
        lock.lock()
        defer { lock.unlock() }
        attemptStatusCode = statusCode
        attemptExpectedSpan = expectedSpan
        if (statusCode == 200 || statusCode == 206), let validator, !validator.isEmpty {
            ifRangeToken = validator
            if let metaFileURL {
                try? validator.write(to: metaFileURL, atomically: true, encoding: .utf8)
            }
        }
    }

    func writeChunkImmediately(_ chunk: Data) throws {
        guard !chunk.isEmpty else { return }
        var progressOffset: Int64 = 0
        lock.lock()
        do {
            let newOffset = offset + Int64(chunk.count)
            guard newOffset <= expectedSize else {
                resetPartialLocked()
                lock.unlock()
                throw OGSSdkError.validation(
                    "OTA bundle download exceeded expected size_bytes (\(expectedSize))."
                )
            }
            if let partialFileURL {
                let handle = try openOrReuseHandleLocked(for: partialFileURL)
                try handle.seekToEnd()
                try handle.write(contentsOf: chunk)
            } else {
                assembled.append(chunk)
            }
            offset = newOffset
            attemptWrittenBytes += Int64(chunk.count)
            progressOffset = newOffset
            lock.unlock()
        } catch {
            if error is OGSSdkError {
                throw error
            }
            lock.unlock()
            throw OGSSdkError.network("Failed writing OTA partial chunk: \(error.localizedDescription)")
        }
        onProgress?(progressOffset, expectedSize)
    }

    @discardableResult
    func finishAttempt() -> StreamAttemptStats {
        lock.lock()
        defer { lock.unlock() }
        closeHandleLocked()
        return StreamAttemptStats(
            statusCode: attemptStatusCode,
            expectedSpan: attemptExpectedSpan,
            writtenBytes: attemptWrittenBytes
        )
    }

    func resetPartial() {
        lock.lock()
        defer { lock.unlock() }
        resetPartialLocked()
    }

    func readFinalData() throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        closeHandleLocked()
        if let partialFileURL {
            return try Data(contentsOf: partialFileURL)
        }
        return assembled
    }

    func cleanupMetadataOnly() {
        lock.lock()
        defer { lock.unlock() }
        if let metaFileURL {
            try? FileManager.default.removeItem(at: metaFileURL)
        }
    }

    private func openOrReuseHandleLocked(for url: URL) throws -> FileHandle {
        if let existing = fileHandle {
            return existing
        }
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) {
            fm.createFile(atPath: url.path, contents: nil)
        }
        let handle = try FileHandle(forWritingTo: url)
        fileHandle = handle
        return handle
    }

    private func closeHandleLocked() {
        if let handle = fileHandle {
            try? handle.synchronize()
            try? handle.close()
            fileHandle = nil
        }
    }

    private func resetPartialLocked() {
        closeHandleLocked()
        offset = 0
        ifRangeToken = nil
        assembled.removeAll(keepingCapacity: true)
        if let partialFileURL {
            try? FileManager.default.removeItem(at: partialFileURL)
        }
        if let metaFileURL {
            try? FileManager.default.removeItem(at: metaFileURL)
        }
    }
}
