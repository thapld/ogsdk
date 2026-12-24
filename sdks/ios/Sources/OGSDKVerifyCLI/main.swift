import CryptoKit
import Foundation
import OGSDKCore
import OGSDKStoreSafe

// MARK: - Deterministic Helpers & Test Doubles

private struct VerificationFailure: Error, CustomStringConvertible {
    let message: String
    var description: String { message }
}

private func check(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
    if !(try condition()) {
        throw VerificationFailure(message: message)
    }
}

private actor MockTransport: OGSHttpTransport {
    private var recordedRequests: [OGSHttpRequest] = []
    private let handler: @Sendable (OGSHttpRequest, Int) throws -> OGSHttpResponse

    init(handler: @escaping @Sendable (OGSHttpRequest) throws -> OGSHttpResponse) {
        self.handler = { req, _ in try handler(req) }
    }

    init(countedHandler: @escaping @Sendable (OGSHttpRequest, Int) throws -> OGSHttpResponse) {
        self.handler = countedHandler
    }

    var requests: [OGSHttpRequest] { recordedRequests }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        recordedRequests.append(request)
        return try handler(request, recordedRequests.count)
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

private struct ZipSpecEntry {
    let nameBytes: [UInt8]
    let content: Data
    let externalAttributes: UInt32
    let claimedUncompressedSize: UInt32?
    let localNameOverride: [UInt8]?

    init(
        name: String,
        content: Data = Data(),
        externalAttributes: UInt32 = (0o100644 << 16),
        claimedUncompressedSize: UInt32? = nil,
        localNameOverride: [UInt8]? = nil
    ) {
        self.nameBytes = Array(name.utf8)
        self.content = content
        self.externalAttributes = externalAttributes
        self.claimedUncompressedSize = claimedUncompressedSize
        self.localNameOverride = localNameOverride
    }
}

/// Pure Swift stored-ZIP builder for adversarial ZIP Central Directory verification.
private func buildSyntheticZip(_ entries: [ZipSpecEntry]) -> Data {
    func appendUInt16LE(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }
    func appendUInt32LE(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }

    var out = Data()
    var centralDir = Data()

    for entry in entries {
        let localOffset = UInt32(out.count)
        let localName = entry.localNameOverride ?? entry.nameBytes
        let compSize = UInt32(entry.content.count)
        let uncompSize = entry.claimedUncompressedSize ?? compSize

        // Local file header (30 bytes + filename + content)
        appendUInt32LE(&out, 0x04034b50)
        appendUInt16LE(&out, 20) // version needed
        appendUInt16LE(&out, 0x0800) // UTF-8 flag
        appendUInt16LE(&out, 0) // store
        appendUInt16LE(&out, 0) // mod time
        appendUInt16LE(&out, 0) // mod date
        appendUInt32LE(&out, 0) // crc32 (unused by CD validator)
        appendUInt32LE(&out, compSize)
        appendUInt32LE(&out, uncompSize)
        appendUInt16LE(&out, UInt16(localName.count))
        appendUInt16LE(&out, 0) // extra len
        out.append(contentsOf: localName)
        out.append(entry.content)

        // Central Directory header (46 bytes + filename)
        appendUInt32LE(&centralDir, 0x02014b50)
        appendUInt16LE(&centralDir, (3 << 8) | 20) // Unix + v2.0
        appendUInt16LE(&centralDir, 20)
        appendUInt16LE(&centralDir, 0x0800)
        appendUInt16LE(&centralDir, 0)
        appendUInt16LE(&centralDir, 0)
        appendUInt16LE(&centralDir, 0)
        appendUInt32LE(&centralDir, 0)
        appendUInt32LE(&centralDir, compSize)
        appendUInt32LE(&centralDir, uncompSize)
        appendUInt16LE(&centralDir, UInt16(entry.nameBytes.count))
        appendUInt16LE(&centralDir, 0) // extra
        appendUInt16LE(&centralDir, 0) // comment
        appendUInt16LE(&centralDir, 0) // disk
        appendUInt16LE(&centralDir, 0) // internal attrs
        appendUInt32LE(&centralDir, entry.externalAttributes)
        appendUInt32LE(&centralDir, localOffset)
        centralDir.append(contentsOf: entry.nameBytes)
    }

    let cdOffset = UInt32(out.count)
    let cdSize = UInt32(centralDir.count)
    out.append(centralDir)

    // EOCD (22 bytes)
    appendUInt32LE(&out, 0x06054b50)
    appendUInt16LE(&out, 0)
    appendUInt16LE(&out, 0)
    appendUInt16LE(&out, UInt16(entries.count))
    appendUInt16LE(&out, UInt16(entries.count))
    appendUInt32LE(&out, cdSize)
    appendUInt32LE(&out, cdOffset)
    appendUInt16LE(&out, 0)
    return out
}

private func repoRootURL() -> URL {
    URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // OGSDKVerifyCLI
        .deletingLastPathComponent() // Sources
        .deletingLastPathComponent() // ios
        .deletingLastPathComponent() // sdks
        .deletingLastPathComponent() // repo root
}

private func loadVectorData(_ relativePath: String) throws -> Data {
    try Data(contentsOf: repoRootURL().appendingPathComponent(relativePath))
}

// MARK: - Verification Suite

private func verifyEd25519V1V2AndSmallOrderKeys() async throws {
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
    struct CompatV2Fixture: Decodable {
        let expected_200_body: OGSLegacyMobileOTAManifestCompat
    }

    let rawVectorData = try loadVectorData("contracts/test-vectors/ota-ed25519-canonical.json")
    let vectors = try JSONDecoder().decode(VectorFile.self, from: rawVectorData)
    let rawRoot = try JSONSerialization.jsonObject(with: rawVectorData) as? [String: Any] ?? [:]
    guard let compatV2Key = rawRoot.keys.first(where: { $0.hasSuffix("_ogs_compat_v2_all_platform_fixture") }),
          let compatV2Obj = rawRoot[compatV2Key],
          let compatV2Data = try? JSONSerialization.data(withJSONObject: compatV2Obj) else {
        throw VerificationFailure(message: "Missing *_ogs_compat_v2_all_platform_fixture in ota-ed25519-canonical.json")
    }
    let compatV2Fixture = try JSONDecoder().decode(CompatV2Fixture.self, from: compatV2Data)

    // v1 signatures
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
        try check(canonical == sv.expected_canonical_string, "v1 canonical mismatch for \(sv.name)")
        try check(
            OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: vectors.test_signing_key.public_key_b64,
                canonicalString: canonical,
                signatureB64: sv.expected_ed25519_sig_b64
            ),
            "v1 signature verification failed for \(sv.name)"
        )
    }

    for tv in vectors.tamper_vectors {
        let valid = OGSOTACanonical.verifyEd25519Signature(
            publicKeyB64: vectors.test_signing_key.public_key_b64,
            canonicalString: tv.tampered_canonical_string,
            signatureB64: tv.ed25519_sig_b64
        )
        try check(valid == tv.expected_valid, "v1 tamper vector mismatch for \(tv.name)")
    }

    // v2 signatures
    for sv in vectors.signature_v2_vectors {
        let filesHash = OGSOTACanonical.computeFilesSha256(sv.files)
        try check(filesHash == sv.expected_files_sha256, "v2 files_sha256 mismatch for \(sv.name)")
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
        try check(canonical == sv.expected_canonical_string, "v2 canonical mismatch for \(sv.name)")
        try check(
            OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: vectors.test_signing_key_v2.public_key_b64,
                canonicalString: canonical,
                signatureB64: sv.expected_ed25519_sig_b64
            ),
            "v2 signature verification failed for \(sv.name)"
        )
    }

    for tv in vectors.tamper_v2_vectors {
        let valid = OGSOTACanonical.verifyEd25519Signature(
            publicKeyB64: vectors.test_signing_key_v2.public_key_b64,
            canonicalString: tv.tampered_canonical_string,
            signatureB64: tv.ed25519_sig_b64
        )
        try check(valid == tv.expected_valid, "v2 tamper vector mismatch for \(tv.name)")
    }

    // Canary vectors
    for cv in vectors.canary_hash_vectors {
        try check(OGSOTACanonical.sha256Hex(cv.expected_hash_input) == cv.expected_sha256_hex, "Canary SHA mismatch")
        let bucket = OGSOTACanonical.computeCanaryBucket(
            tenantId: cv.tenant_id,
            appId: cv.app_id,
            channel: cv.channel,
            bundleType: cv.bundle_type,
            version: cv.version,
            subject: cv.subject
        )
        try check(bucket == cv.expected_bucket, "Canary bucket mismatch for \(cv.name)")
        let eligible = OGSOTACanonical.isCanaryEligible(
            tenantId: cv.tenant_id,
            appId: cv.app_id,
            channel: cv.channel,
            bundleType: cv.bundle_type,
            version: cv.version,
            subject: cv.subject,
            rolloutPercent: cv.rollout_percent
        )
        try check(eligible == cv.expected_eligible, "Canary eligibility mismatch for \(cv.name)")
    }

    // #14: Legacy mobile compat v2 with signedPlatform == "all" requested from iOS
    guard let compatVec = vectors.signature_v2_vectors.first(where: { $0.platform == "all" && $0.bundle_type == "WEB_BUNDLE_ZIP" }) else {
        throw VerificationFailure(message: "Missing platform=all WEB_BUNDLE_ZIP v2 vector")
    }
    let compatBodyData = try JSONEncoder().encode(compatV2Fixture.expected_200_body)
    let compatTransport = MockTransport { req in
        if req.url.path == "/v1/ota/telemetry" {
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        }
        return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: compatBodyData)
    }
    let compatCfg = OGSConfig(
        baseUrl: "https://api.ogs.example.com",
        appId: compatVec.app_id,
        appKey: "ogs_demo_app_key_01",
        tenantId: compatVec.tenant_id,
        version: "0.1.0",
        otaPublicKeys: [vectors.test_signing_key_v2.key_id: vectors.test_signing_key_v2.public_key_b64],
        otaStateStore: OGSInMemoryOTAStateStore()
    )
    let compatSdk = try OGSStoreSafeSDK(config: compatCfg, transport: compatTransport)
    let compatRes = try await compatSdk.sdk.ota.checkForUpdate(
        OGSOTACheckRequest(
            platform: "ios",
            channel: "prod",
            bundleType: "WEB_BUNDLE_ZIP",
            nativeVersion: "0.1.0",
            bundleVersion: "0.1.0",
            compatLegacyMobile: true
        )
    )
    guard case .updateAvailable(let manifest, let verified) = compatRes else {
        throw VerificationFailure(message: "Expected updateAvailable for legacy mobile v2 signedPlatform=all fixture")
    }
    try check(verified, "Expected v2 signatureVerified == true for legacy mobile signedPlatform=all")
    try check(manifest.platform == "all", "Expected manifest.platform == 'all'")
    try check(manifest.pointerVersion == 4, "Expected pointerVersion == 4")

    // #21: Reject ALL small-order Ed25519 public keys (orders 1, 2, 4, 8, all-zero, identity, non-canonical y >= p)
    let dummySig = Data(repeating: 0x00, count: 64).base64EncodedString()
    for (idx, badKeyBytes) in OGSOTACanonical.smallOrderEd25519PublicKeys.enumerated() {
        try check(
            OGSOTACanonical.isSmallOrderOrInvalidEd25519PublicKey(badKeyBytes),
            "Small-order key index \(idx) was not flagged"
        )
        let badKeyB64 = Data(badKeyBytes).base64EncodedString()
        try check(
            !OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: badKeyB64,
                canonicalString: "v2|test",
                signatureB64: dummySig
            ),
            "Small-order key index \(idx) must fail verification"
        )
    }
    // Non-canonical y = p = 2^255 - 19
    var nonCanonP = [UInt8](repeating: 0xff, count: 32)
    nonCanonP[0] = 0xed
    nonCanonP[31] = 0x7f
    try check(OGSOTACanonical.isSmallOrderOrInvalidEd25519PublicKey(nonCanonP), "Non-canonical y=p must be rejected")
    // Valid key must NOT be flagged
    let validKeyBytes = Array(Data(base64Encoded: vectors.test_signing_key_v2.public_key_b64)!)
    try check(!OGSOTACanonical.isSmallOrderOrInvalidEd25519PublicKey(validKeyBytes), "Valid Ed25519 key wrongly flagged")
}

private func verifySecurityVectorsZipSlipDenylistUrlsAndSemver() throws {
    struct PathCase: Decodable { let name: String; let path: String }
    struct UrlCase: Decodable {
        let name: String
        let url: String
        let context: String
        let build_profile: String
        let expected_allowed: Bool
    }
    struct SemverCmpCase: Decodable {
        let name: String
        let a: String
        let b: String
        let expected_cmp: Int
    }
    struct SemverInvalidCase: Decodable {
        let name: String
        let version: String
    }
    struct SecurityVectors: Decodable {
        let zip_slip_and_unicode_reject_paths: [PathCase]
        let executable_denylist_reject_paths: [PathCase]
        let safe_asset_pass_paths: [PathCase]
        let url_and_store_url_vectors: [UrlCase]
        let semver_valid_comparisons: [SemverCmpCase]
        let semver_invalid_versions: [SemverInvalidCase]
    }

    let sec = try JSONDecoder().decode(
        SecurityVectors.self,
        from: loadVectorData("contracts/test-vectors/semver-and-zip-security.json")
    )

    // #6: UTF-8 byte zip-slip & Unicode combining-char attacks
    for c in sec.zip_slip_and_unicode_reject_paths {
        var rejected = false
        do {
            try OGSAssetPackValidator.validateEntryPath(c.path)
        } catch is OGSSdkError {
            rejected = true
        }
        try check(rejected, "zip_slip_and_unicode vector '\(c.name)' was NOT rejected!")
    }

    // #10: Hardened executable denylist
    for c in sec.executable_denylist_reject_paths {
        var rejected = false
        do {
            try OGSAssetPackValidator.validateEntryPath(c.path)
        } catch OGSSdkError.policyDenied {
            rejected = true
        }
        try check(rejected, "executable_denylist vector '\(c.name)' ('\(c.path)') was NOT rejected with policyDenied!")
    }

    // Safe asset paths pass
    for c in sec.safe_asset_pass_paths {
        try OGSAssetPackValidator.validateEntryPath(c.path)
    }

    // #17: Strict URLComponents & STORE_SAFE store_url allowlist
    for u in sec.url_and_store_url_vectors {
        var allowed = true
        do {
            if u.context == "store_url" {
                try OGSURLValidator.validateStoreURL(u.url, buildProfile: u.build_profile)
            } else {
                _ = try OGSURLValidator.validateHTTPSURL(u.url, allowInsecureLocalhost: false)
            }
        } catch {
            allowed = false
        }
        try check(allowed == u.expected_allowed, "URL vector '\(u.name)' expected allowed=\(u.expected_allowed), got \(allowed)")
    }

    // Explicit localhost allowInsecureLocalhost toggle + trailing slashes strip (#17, #26)
    let store = OGSInMemorySessionStore()
    let dummyTransport = MockTransport { _ in OGSHttpResponse(statusCode: 200) }
    do {
        _ = try OGSHttpClient(baseUrl: "http://localhost:8080", transport: dummyTransport, sessionStore: store, allowInsecureLocalhost: false)
        throw VerificationFailure(message: "Expected http://localhost to fail when allowInsecureLocalhost=false")
    } catch OGSSdkError.validation {
        // expected
    }
    do {
        _ = try OGSHttpClient(baseUrl: "http://localhost.evil.com", transport: dummyTransport, sessionStore: store, allowInsecureLocalhost: true)
        throw VerificationFailure(message: "Expected http://localhost.evil.com to fail even when allowInsecureLocalhost=true")
    } catch OGSSdkError.validation {
        // expected
    }
    let localClient = try OGSHttpClient(
        baseUrl: "http://localhost:8080///",
        transport: dummyTransport,
        sessionStore: store,
        allowInsecureLocalhost: true
    )
    try check(localClient.baseUrl == "http://localhost:8080", "Expected all trailing slashes stripped, got '\(localClient.baseUrl)'")

    // #24: SemVer 2.0.0 comparisons & invalid rejection
    for sc in sec.semver_valid_comparisons {
        let got = try OGSOTACanonical.compareSemver(sc.a, sc.b)
        try check(got == sc.expected_cmp, "SemVer compare '\(sc.name)': expected \(sc.expected_cmp), got \(got)")
    }
    for inv in sec.semver_invalid_versions {
        var failed = false
        do {
            _ = try OGSOTACanonical.parseSemver(inv.version)
        } catch OGSSdkError.validation {
            failed = true
        }
        try check(failed, "SemVer invalid vector '\(inv.name)' ('\(inv.version)') did NOT fail validation")
    }
}

private func verifyZipCentralDirectoryInspector() async throws {
    // Valid archive matching declared files[]
    let f1 = Data("{\"hello\":\"world\"}".utf8)
    let f2 = Data("font-bytes-0123456789".utf8)
    let validZip = buildSyntheticZip([
        ZipSpecEntry(name: "assets/i18n/vi.json", content: f1),
        ZipSpecEntry(name: "fonts/inter.woff2", content: f2)
    ])
    let declared = [
        OGSOTADeltaFile(path: "assets/i18n/vi.json", sha256: OGSOTACanonical.sha256Hex(f1), sizeBytes: Int64(f1.count)),
        OGSOTADeltaFile(path: "fonts/inter.woff2", sha256: OGSOTACanonical.sha256Hex(f2), sizeBytes: Int64(f2.count))
    ]
    let parsed = try OGSZipCentralDirectoryInspector.validateArchive(
        validZip,
        bundleType: "ASSET_PACK_ZIP",
        declaredFiles: declared
    )
    try check(parsed.count == 2, "Expected 2 valid ZIP entries")

    // 1. Unicode combining-char zip-slip inside ZIP CD
    let unicodeSlipZip = buildSyntheticZip([
        ZipSpecEntry(name: "../\u{0301}evil.json", content: f1)
    ])
    do {
        _ = try OGSZipCentralDirectoryInspector.validateArchive(unicodeSlipZip, bundleType: "ASSET_PACK_ZIP")
        throw VerificationFailure(message: "Expected Unicode zip-slip ZIP to be rejected")
    } catch OGSSdkError.policyDenied {}

    // 2. Unix symlink entry inside ZIP CD
    let symlinkZip = buildSyntheticZip([
        ZipSpecEntry(name: "assets/link.json", content: Data("/etc/passwd".utf8), externalAttributes: (0o120777 << 16))
    ])
    do {
        _ = try OGSZipCentralDirectoryInspector.validateArchive(symlinkZip, bundleType: "ASSET_PACK_ZIP")
        throw VerificationFailure(message: "Expected Unix symlink ZIP to be rejected")
    } catch OGSSdkError.policyDenied {}

    // 3. Duplicate entry (including APFS case-collision)
    let dupZip = buildSyntheticZip([
        ZipSpecEntry(name: "assets/i18n/vi.json", content: f1),
        ZipSpecEntry(name: "assets/i18n/VI.json", content: f1)
    ])
    do {
        _ = try OGSZipCentralDirectoryInspector.validateArchive(dupZip, bundleType: "ASSET_PACK_ZIP")
        throw VerificationFailure(message: "Expected duplicate/case-collision ZIP to be rejected")
    } catch OGSSdkError.policyDenied {}

    // 4. Undeclared entry not in manifest.files[]
    let undeclaredZip = buildSyntheticZip([
        ZipSpecEntry(name: "assets/i18n/vi.json", content: f1),
        ZipSpecEntry(name: "fonts/inter.woff2", content: f2),
        ZipSpecEntry(name: "assets/sneaky.json", content: f1)
    ])
    do {
        _ = try OGSZipCentralDirectoryInspector.validateArchive(
            undeclaredZip,
            bundleType: "ASSET_PACK_ZIP",
            declaredFiles: declared
        )
        throw VerificationFailure(message: "Expected undeclared ZIP entry to be rejected")
    } catch OGSSdkError.policyDenied {}

    // 5. Zip bomb (claimed inflated size exceeds cap)
    let bombZip = buildSyntheticZip([
        ZipSpecEntry(name: "assets/huge.bin", content: Data(repeating: 0x41, count: 64), claimedUncompressedSize: 512 * 1024 * 1024)
    ])
    do {
        _ = try OGSZipCentralDirectoryInspector.validateArchive(bombZip, bundleType: "ASSET_PACK_ZIP")
        throw VerificationFailure(message: "Expected zip-bomb archive to be rejected")
    } catch OGSSdkError.policyDenied {}

    // 6. Executable entry (.dylib) inside ASSET_PACK_ZIP
    let dylibZip = buildSyntheticZip([
        ZipSpecEntry(name: "lib.dylib/\u{0301}x", content: f1)
    ])
    do {
        _ = try OGSZipCentralDirectoryInspector.validateArchive(dylibZip, bundleType: "ASSET_PACK_ZIP")
        throw VerificationFailure(message: "Expected executable dylib ZIP entry to be rejected")
    } catch OGSSdkError.policyDenied {}
}

private func verifyOtaAppKeyReverifyResumableDownloadAndWatchdog() async throws {
    // Generate ephemeral Ed25519 key pair for signing live test manifests
    let privKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privKey.publicKey.rawRepresentation.base64EncodedString()

    let bundleContent = Data("{\"locale\":\"vi\",\"ok\":true}".utf8)
    let validZip = buildSyntheticZip([
        ZipSpecEntry(name: "assets/i18n/vi.json", content: bundleContent)
    ])
    let zipSha = OGSOTACanonical.sha256Hex(validZip)
    let zipSize = Int64(validZip.count)
    let deltaFiles = [
        OGSOTADeltaFile(path: "assets/i18n/vi.json", sha256: OGSOTACanonical.sha256Hex(bundleContent), sizeBytes: Int64(bundleContent.count))
    ]

    let canonV2 = OGSOTACanonical.buildCanonicalStringV2(
        tenantId: "tnt_ios_h3",
        appId: "demo_app",
        platform: "ios",
        channel: "prod",
        bundleType: "ASSET_PACK_ZIP",
        version: "2.1.0",
        minNativeVersion: "1.0.0",
        sha256: zipSha,
        sizeBytes: zipSize,
        forceStoreUpdate: false,
        storeUrl: "",
        files: deltaFiles,
        pointerVersion: 3
    )
    let sigV2 = try privKey.signature(for: Data(canonV2.utf8)).base64EncodedString()

    let signedManifest = OGSOTAManifest(
        releaseId: "rel_h3_210",
        tenantId: "tnt_ios_h3",
        appId: "demo_app",
        platform: "ios",
        channel: "prod",
        bundleType: "ASSET_PACK_ZIP",
        buildProfile: "STORE_SAFE",
        version: "2.1.0",
        minNativeVersion: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/demo-2.1.0.zip",
        sha256: zipSha,
        sizeBytes: zipSize,
        rolloutPercent: 100,
        mandatory: false,
        forceStoreUpdate: false,
        storeUrl: "",
        signatureVersion: 2,
        pointerVersion: 3,
        ed25519SigV2B64: sigV2,
        ed25519KeyId: "k_v2",
        files: deltaFiles,
        publishedAt: "2026-12-24T00:00:00Z"
    )

    // #1: Missing X-OGS-App-Key must fail closed on GET /v1/ota/manifest
    let noKeyCfg = OGSConfig(
        baseUrl: "https://api.ogs.example.com",
        appId: "demo_app",
        appKey: "",
        tenantId: "tnt_ios_h3",
        version: "1.0.0",
        otaPublicKeys: ["k_v2": pubKeyB64],
        otaStateStore: OGSInMemoryOTAStateStore()
    )
    let noKeySdk = try OGSStoreSafeSDK(config: noKeyCfg, transport: MockTransport { _ in OGSHttpResponse(statusCode: 204) })
    do {
        _ = try await noKeySdk.sdk.ota.checkForUpdate(
            OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "ASSET_PACK_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.0.0")
        )
        throw VerificationFailure(message: "Expected missing X-OGS-App-Key to fail closed on GET /v1/ota/manifest")
    } catch OGSSdkError.validation {}

    // #1 + #11 + #12 + #25: Verify X-OGS-App-Key sent, resumable chunked download with network retry, If-Range, Content-Range & DOWNLOAD_COMPLETED telemetry
    let splitPoint = validZip.count / 2
    let part1 = Data(validZip.prefix(splitPoint))
    let part2 = Data(validZip.dropFirst(splitPoint))
    let manifestJSON = try JSONEncoder().encode(signedManifest)
    let telemetryCollector = LockedTelemetryCollector()

    let dlAttemptCounter = LockedCounter()
    let transport = MockTransport { req in
        if req.url.path == "/v1/ota/telemetry" {
            if let evt = try? JSONDecoder().decode(OGSOTATelemetryRequest.self, from: req.body ?? Data()) {
                telemetryCollector.add(evt.event)
            }
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        }
        if req.url.path == "/v1/ota/manifest" {
            guard req.headers["X-OGS-App-Key"] == "ogs_ios_valid_key_01" else {
                throw OGSSdkError.validation("Missing X-OGS-App-Key header on GET /v1/ota/manifest")
            }
            return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: manifestJSON)
        }
        if req.url.absoluteString == "https://cdn.ogs.example.com/ota/demo-2.1.0.zip" {
            let n = dlAttemptCounter.next()
            if n == 1 {
                // First chunk (206 Partial Content with ETag + Content-Range)
                return OGSHttpResponse(
                    statusCode: 206,
                    headers: [
                        "ETag": "\"zip-etag-210\"",
                        "Accept-Ranges": "bytes",
                        "Content-Range": "bytes 0-\(splitPoint - 1)/\(validZip.count)"
                    ],
                    body: part1
                )
            }
            if n == 2 {
                // Simulate transient network drop on resume — offset MUST be preserved!
                throw OGSSdkError.network("Simulated transient socket reset")
            }
            // Attempt 3: must send Range + If-Range from saved ETag!
            guard req.headers["Range"] == "bytes=\(splitPoint)-" else {
                throw OGSSdkError.validation("Expected Range: bytes=\(splitPoint)-, got \(req.headers["Range"] ?? "nil")")
            }
            guard req.headers["If-Range"] == "\"zip-etag-210\"" else {
                throw OGSSdkError.validation("Expected If-Range: \"zip-etag-210\", got \(req.headers["If-Range"] ?? "nil")")
            }
            return OGSHttpResponse(
                statusCode: 206,
                headers: [
                    "ETag": "\"zip-etag-210\"",
                    "Accept-Ranges": "bytes",
                    "Content-Range": "bytes \(splitPoint)-\(validZip.count - 1)/\(validZip.count)"
                ],
                body: part2
            )
        }
        return OGSHttpResponse(statusCode: 404)
    }

    let tmpPartial = FileManager.default.temporaryDirectory
        .appendingPathComponent("ogs-ios-partial-\(UUID().uuidString).zip")
    defer {
        try? FileManager.default.removeItem(at: tmpPartial)
        try? FileManager.default.removeItem(at: tmpPartial.appendingPathExtension("etag"))
    }

    let suiteName = "com.ogsstudio.verify.\(UUID().uuidString)"
    let udStore = UserDefaultsOtaStateStore(suiteName: suiteName)
    defer { UserDefaults(suiteName: suiteName)?.removePersistentDomain(forName: suiteName) }

    let cfg = OGSConfig(
        baseUrl: "https://api.ogs.example.com",
        appId: "demo_app",
        appKey: "ogs_ios_valid_key_01",
        tenantId: "tnt_ios_h3",
        version: "1.0.0",
        initialBundleVersion: "1.0.5",
        otaPublicKeys: ["k_v2": pubKeyB64],
        otaWatchdogTimeoutSeconds: 0.08,
        otaStateStore: udStore
    )
    let sdk = try OGSStoreSafeSDK(config: cfg, transport: transport, otaStateStore: udStore)
    try check(sdk.sdk.ota.watchdog.activeVersion == "1.0.5", "Expected initialBundleVersion 1.0.5")

    let checkRes = try await sdk.sdk.ota.checkForUpdate(
        OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "ASSET_PACK_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.0.5")
    )
    guard case .updateAvailable(let checkedManifest, let sigOk) = checkRes, sigOk else {
        throw VerificationFailure(message: "Expected verified updateAvailable from GET /v1/ota/manifest")
    }

    let dlRes = try await sdk.sdk.ota.downloadUpdate(
        checkedManifest,
        partialFileURL: tmpPartial,
        maxRetries: 3,
        retryBaseDelaySeconds: 0.005
    )
    try check(dlRes.data == validZip, "Resumed file download content mismatch")
    try check(dlRes.sha256 == zipSha, "Resumed download SHA mismatch")
    try check(dlRes.etag == "\"zip-etag-210\"", "Expected captured ETag")

    // #11: Byte cap abort when server sends oversized body
    let oversizeTransport = MockTransport { _ in
        OGSHttpResponse(statusCode: 200, body: validZip + Data(repeating: 0x58, count: 64))
    }
    let oversizeSdk = try OGSStoreSafeSDK(
        config: OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: "demo_app",
            appKey: "ogs_ios_valid_key_01",
            tenantId: "tnt_ios_h3",
            version: "1.0.0",
            otaPublicKeys: ["k_v2": pubKeyB64],
            otaStateStore: OGSInMemoryOTAStateStore()
        ),
        transport: oversizeTransport
    )
    do {
        _ = try await oversizeSdk.sdk.ota.downloadUpdate(signedManifest)
        throw VerificationFailure(message: "Expected oversized download response to be aborted immediately")
    } catch OGSSdkError.validation {}

    // #7: Tampered manifest MUST be rejected on BOTH downloadUpdate AND applyUpdate!
    let tamperedManifest = OGSOTAManifest(
        releaseId: signedManifest.releaseId,
        tenantId: signedManifest.tenantId,
        appId: signedManifest.appId,
        platform: signedManifest.platform,
        channel: "prod",
        bundleType: signedManifest.bundleType,
        buildProfile: signedManifest.buildProfile,
        version: "2.1.1", // tampered version breaks Ed25519 v2 signature
        minNativeVersion: signedManifest.minNativeVersion,
        url: signedManifest.url,
        sha256: signedManifest.sha256,
        sizeBytes: signedManifest.sizeBytes,
        rolloutPercent: 100,
        mandatory: false,
        forceStoreUpdate: false,
        storeUrl: "",
        signatureVersion: 2,
        pointerVersion: 3,
        ed25519SigV2B64: sigV2,
        ed25519KeyId: "k_v2",
        files: deltaFiles,
        publishedAt: signedManifest.publishedAt
    )
    do {
        _ = try await sdk.sdk.ota.downloadUpdate(tamperedManifest)
        throw VerificationFailure(message: "Expected tampered signature to be rejected in downloadUpdate")
    } catch OGSSdkError.validation {}
    do {
        _ = try await sdk.sdk.ota.applyUpdate(tamperedManifest, bundleData: validZip) { _, _ in }
        throw VerificationFailure(message: "Expected tampered signature to be rejected in applyUpdate")
    } catch OGSSdkError.validation {}

    // #5: Crash-Surviving 10s Watchdog across UserDefaults cold restarts!
    // Verify pending marker is persisted BEFORE apply() runs.
    let markerSeenInsideApply = LockedBoolBox()
    let applyRes = try await sdk.sdk.ota.applyUpdate(signedManifest, bundleData: validZip) { _, _ in
        if let m = sdk.sdk.ota.watchdog.currentPendingMarker(),
           m.pendingReleaseId == "rel_h3_210",
           m.lastKnownGoodVersion == "1.0.5",
           m.bootAttempts == 0 {
            markerSeenInsideApply.set(true)
        }
    }
    try check(applyRes == .applied(version: "2.1.0"), "Expected applyUpdate to succeed")
    try check(markerSeenInsideApply.get(), "Pending boot marker MUST be persisted in store BEFORE apply() executes!")

    // Simulate process crash right after apply() (before timer or markReady):
    // Boot 1: fresh OGSStoreSafeSDK reading same UserDefaults suite -> bootAttempts increments 0 -> 1, re-arms timer, does NOT rollback yet!
    let boot1Cfg = OGSConfig(
        baseUrl: "https://api.ogs.example.com",
        appId: "demo_app",
        appKey: "ogs_ios_valid_key_01",
        tenantId: "tnt_ios_h3",
        version: "1.0.0",
        initialBundleVersion: "1.0.5",
        otaPublicKeys: ["k_v2": pubKeyB64],
        otaWatchdogTimeoutSeconds: 5.0,
        otaStateStore: udStore
    )
    let boot1Sdk = try OGSStoreSafeSDK(config: boot1Cfg, transport: transport, otaStateStore: udStore)
    try check(boot1Sdk.sdk.ota.lastBootRollbackEvent == nil, "Boot 1 should NOT immediately rollback; should re-arm timer")
    try check(boot1Sdk.sdk.ota.watchdog.state == .awaitingReady, "Boot 1 state should be awaitingReady")
    try check(boot1Sdk.sdk.ota.watchdog.currentPendingMarker()?.bootAttempts == 1, "Boot 1 must persist bootAttempts == 1")

    // Simulate second crash before markReady():
    // Boot 2: fresh OGSStoreSafeSDK reading same UserDefaults suite -> MUST auto-rollback to lastKnownGood (1.0.5) & fire ROLLBACK_TRIGGERED!
    let boot2RollbackReceived = LockedBoolBox()
    let boot2Sdk = try OGSStoreSafeSDK(
        config: boot1Cfg,
        transport: transport,
        otaStateStore: udStore,
        onBootRollback: { evt in
            if evt.fromVersion == "2.1.0" && evt.toVersion == "1.0.5" {
                boot2RollbackReceived.set(true)
            }
        }
    )
    try check(boot2RollbackReceived.get(), "Boot 2 MUST invoke onBootRollback from 2.1.0 -> 1.0.5")
    try check(boot2Sdk.sdk.ota.lastBootRollbackEvent?.toVersion == "1.0.5", "Boot 2 lastBootRollbackEvent mismatch")
    try check(boot2Sdk.sdk.ota.watchdog.state == .rolledBack, "Boot 2 state must be .rolledBack")
    try check(boot2Sdk.sdk.ota.watchdog.activeVersion == "1.0.5", "Boot 2 activeVersion must revert to 1.0.5")
    try check(boot2Sdk.sdk.ota.watchdog.currentPendingMarker() == nil, "Boot 2 must clear pending marker after rollback")

    // #13: markReady() MUST return false after rollback and NEVER resurrect rolled-back state!
    try check(boot2Sdk.sdk.ota.markReady() == false, "markReady() MUST return false after rollback")
    try check(boot2Sdk.sdk.ota.watchdog.state == .rolledBack, "Watchdog state must remain .rolledBack after late markReady()")

    // Wait briefly for fire-and-forget telemetry tasks to deliver
    try await Task.sleep(nanoseconds: 100_000_000)
    let events = telemetryCollector.snapshot()
    try check(events.contains("DOWNLOAD_COMPLETED"), "Expected DOWNLOAD_COMPLETED telemetry event, got \(events)")
    try check(events.contains("VERIFIED"), "Expected VERIFIED telemetry event, got \(events)")
    try check(events.contains("APPLIED"), "Expected APPLIED telemetry event, got \(events)")
    try check(events.contains("ROLLBACK_TRIGGERED"), "Expected ROLLBACK_TRIGGERED telemetry event from boot 2 crash recovery, got \(events)")
}

private func verifyRuntimeConfigFullJsonAndPasskeysAndObjC() async throws {
    let transport = MockTransport { req in
        if req.method == "DELETE" {
            if req.url.absoluteString.contains("/v1/auth/passkeys/cred%2Fabc%2Bdef%3D123") {
                return OGSHttpResponse(statusCode: 200, body: Data(#"{"deleted":true}"#.utf8))
            }
            return OGSHttpResponse(statusCode: 500, body: Data(#"{"code":"UNENCODED_PATH","message":"credential_id was not percent-encoded"}"#.utf8))
        }
        switch req.url.path {
        case "/v1/runtime-config":
            let body = """
            {
              "tenantId": "tnt_1",
              "appId": "demo_app",
              "configHash": "0123456789abcdef0123456789abcdef",
              "buildProfile": "STORE_SAFE",
              "authMethods": ["APPLE", "PASSKEY", "GUEST"],
              "paymentPolicy": {"allowedMethods": ["APPLE_IAP"], "walletOwnershipMode": "APP_OWNED_LEDGER"},
              "adPlacements": [{"placementId": "unlock_ep", "network": "ADMOB", "dailyCap": 5}],
              "manifestUrls": {
                "i18n": "https://cdn.ogs.example.com/i18n.json",
                "fonts": "https://cdn.ogs.example.com/fonts.json",
                "art": "https://cdn.ogs.example.com/art.json",
                "audio": "https://cdn.ogs.example.com/audio.json"
              },
              "maintenance": false,
              "minVersion": "1.0.0",
              "forceUpdate": false,
              "featureFlags": {
                "strFlag": "enabled",
                "intFlag": 42,
                "doubleFlag": 3.14159,
                "boolFlag": true,
                "nullFlag": null,
                "arrFlag": [1, "two", 3.5, false, null],
                "objFlag": {"nested": {"rate": 0.75, "tags": ["vip", "beta"]}}
              }
            }
            """
            return OGSHttpResponse(statusCode: 200, headers: ["ETag": "\"rc-1\""], body: Data(body.utf8))
        case "/v1/auth/passkey/register/begin":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"challenge_id":"chg_reg_1","options":{"rp":{"id":"ogs.example.com"},"timeout":60000}}"#.utf8)
            )
        case "/v1/auth/passkey/register/finish":
            return OGSHttpResponse(
                statusCode: 201,
                body: Data(#"{"credential_id":"cred/abc+def=123","label":"iPhone 16","transports":["internal"],"backup_eligible":true,"backup_state":true,"created_at":"2026-12-24T00:00:00Z"}"#.utf8)
            )
        case "/v1/auth/passkey/login/begin":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"challenge_id":"chg_log_1","options":{"rpId":"ogs.example.com"}}"#.utf8)
            )
        case "/v1/auth/passkey/login/finish":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"access_token":"jwt.pk.1","refresh_token":"refresh_pk_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_pk_001"}"#.utf8)
            )
        default:
            return OGSHttpResponse(statusCode: 404)
        }
    }

    let cfg = OGSConfig(
        baseUrl: "https://api.ogs.example.com///",
        appId: "demo_app",
        appKey: "ogs_ios_app_key_01",
        tenantId: "tnt_1",
        version: "1.0.0",
        otaStateStore: OGSInMemoryOTAStateStore()
    )
    let sdk = try OGSStoreSafeSDK(config: cfg, transport: transport)

    // #15: Full JSON feature flags decode without crashing
    let rc = try await sdk.sdk.manifest.fetchRuntimeConfig()
    try check(rc.data.featureFlags["strFlag"]?.stringValue == "enabled", "strFlag mismatch")
    try check(rc.data.featureFlags["intFlag"]?.intValue == 42, "intFlag mismatch")
    try check(abs((rc.data.featureFlags["doubleFlag"]?.doubleValue ?? 0) - 3.14159) < 1e-6, "doubleFlag mismatch")
    try check(rc.data.featureFlags["boolFlag"]?.boolValue == true, "boolFlag mismatch")
    try check(rc.data.featureFlags["nullFlag"]?.isNull == true, "nullFlag mismatch")
    try check(rc.data.featureFlags["arrFlag"]?.arrayValue?.count == 5, "arrFlag mismatch")
    try check(
        rc.data.featureFlags["objFlag"]?.objectValue?["nested"]?.objectValue?["rate"]?.doubleValue == 0.75,
        "objFlag nested mismatch"
    )

    // #25 + #26: Passkey register/login begin/finish + percent-encoded credentialId in deletePasskey
    let loginBegin = try await sdk.sdk.auth.beginPasskeyLogin(username: "player1")
    try check(loginBegin.challengeId == "chg_log_1", "passkey login begin mismatch")
    let pkSession = try await sdk.sdk.auth.finishPasskeyLogin(
        challengeId: "chg_log_1",
        credential: ["id": .string("cred/abc+def=123")]
    )
    try check(pkSession.openid == "ogs_pk_001", "passkey login finish mismatch")

    let regBegin = try await sdk.sdk.auth.beginPasskeyRegister(label: "iPhone 16")
    try check(regBegin.challengeId == "chg_reg_1", "passkey register begin mismatch")
    let regSummary = try await sdk.sdk.auth.finishPasskeyRegister(
        challengeId: "chg_reg_1",
        credential: ["id": .string("cred/abc+def=123")],
        label: "iPhone 16"
    )
    try check(regSummary.credentialId == "cred/abc+def=123", "passkey register finish mismatch")

    let deleted = try await sdk.sdk.auth.deletePasskey(credentialId: "cred/abc+def=123")
    try check(deleted, "deletePasskey must percent-encode credentialId in URL path")

    // #19: @objc convenience init + StoreKit 2 & Sign in with Apple adapters compile & initialize cleanly
    let objcCfg = OGSConfig(baseUrl: "https://api.ogs.example.com", appId: "demo_app", appKey: "ogs_key_001", tenantId: "tnt_1", version: "1.0.0")
    let objcAdapter = OGSStoreSafeBillingAdapter()
    let objcSdk = try OGSDK(config: objcCfg, objcAdapter: objcAdapter)
    try check(objcSdk.buildProfile == "STORE_SAFE", "ObjC init buildProfile mismatch")
    let (rawNonce, shaNonce) = try OGSAppleSignInNonce.generate()
    try check(rawNonce.count == 32 && shaNonce.count == 64, "Apple Sign-In nonce generation mismatch")
    #if canImport(StoreKit)
    let sk2 = OGSNativeStoreKit2Adapter(finishTransactionAfterVerify: false)
    try check(sk2.finishTransactionAfterVerify == false, "StoreKit 2 adapter init check")
    #endif
}

private func verifyUnityCAbiBridge() throws {
    OGSUnityBridgeRuntime.shared.reset()
    defer { OGSUnityBridgeRuntime.shared.reset() }

    let bundleContent = Data("{\"unity\":true}".utf8)
    let validZip = buildSyntheticZip([ZipSpecEntry(name: "assets/data.json", content: bundleContent)])
    let zipSha = OGSOTACanonical.sha256Hex(validZip)
    let privKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privKey.publicKey.rawRepresentation.base64EncodedString()
    let canonV2 = OGSOTACanonical.buildCanonicalStringV2(
        tenantId: "tnt_u",
        appId: "arcade",
        platform: "unity_ios",
        channel: "prod",
        bundleType: "ASSET_PACK_ZIP",
        version: "1.2.0",
        minNativeVersion: "1.0.0",
        sha256: zipSha,
        sizeBytes: Int64(validZip.count),
        forceStoreUpdate: false,
        storeUrl: "",
        files: [],
        pointerVersion: 1
    )
    let sigV2 = try privKey.signature(for: Data(canonV2.utf8)).base64EncodedString()

    let transport = MockTransport { req in
        switch req.url.path {
        case "/v1/runtime-config":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"tenantId":"tnt_u","appId":"arcade","configHash":"0123456789abcdef","buildProfile":"STORE_SAFE","authMethods":["APPLE","GUEST"],"paymentPolicy":{"allowedMethods":["APPLE_IAP"],"walletOwnershipMode":"APP_OWNED_LEDGER"},"adPlacements":[],"manifestUrls":{"i18n":"https://cdn.ogs.example.com/i","fonts":"https://cdn.ogs.example.com/f","art":"https://cdn.ogs.example.com/a","audio":"https://cdn.ogs.example.com/u"},"maintenance":false,"minVersion":"1.0.0","forceUpdate":false,"featureFlags":{"pi":3.14,"empty":null}}"#.utf8)
            )
        case "/v1/manifest/arcade-main":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"game_slug":"arcade-main","tenant_id":"tnt_u","locale":"en","config_hash":"0123456789abcdef","fonts":[],"i18n":"https://cdn.ogs.example.com/i.json","art":{},"audio":{},"skus":[{"sku_id":"pack1","currency":"USD","price_dec":"0.99"}]}"#.utf8)
            )
        case "/v1/auth/guest":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"access_token":"jwt.guest.u","refresh_token":"refresh_guest_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_u_guest"}"#.utf8)
            )
        case "/v1/auth/oauth/apple":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"access_token":"jwt.apple.u","refresh_token":"refresh_apple_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_u_apple"}"#.utf8)
            )
        case "/v1/auth/refresh":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"access_token":"jwt.ref.u","refresh_token":"refresh_next_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_u_apple"}"#.utf8)
            )
        case "/v1/player/role":
            return OGSHttpResponse(statusCode: 200, body: Data(#"{"recorded":true}"#.utf8))
        case "/v1/billing/checkout-sheet":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"sku_id":"pack1","currency":"USD","price_dec":"0.99","build_profile":"STORE_SAFE","methods":[{"provider":"APPLE_IAP","display_name":"App Store","flow_type":"STORE_IAP"}]}"#.utf8)
            )
        case "/v1/billing/iap/verify":
            return OGSHttpResponse(
                statusCode: 201,
                body: Data(#"{"external_order_id":"ord_u_1","status":"FULFILLMENT_PENDING","sku_id":"pack1","currency":"USD","gross_fiat_dec":"0.99","wallet_ownership_mode":"APP_OWNED_LEDGER"}"#.utf8)
            )
        case "/v1/ads/intents":
            return OGSHttpResponse(
                statusCode: 201,
                body: Data(#"{"intent_id":"int_u_1","placement_id":"reward_1","expires_at":"2026-12-24T12:00:00Z"}"#.utf8)
            )
        case "/v1/auth/passkey/register/begin":
            return OGSHttpResponse(statusCode: 200, body: Data(#"{"challenge_id":"c_r1","options":{}}"#.utf8))
        case "/v1/auth/passkey/register/finish":
            return OGSHttpResponse(statusCode: 201, body: Data(#"{"credential_id":"cred_u_123456","label":"iOS","transports":["internal"],"backup_eligible":true,"backup_state":true,"created_at":"2026-12-24T00:00:00Z"}"#.utf8))
        case "/v1/auth/passkey/login/begin":
            return OGSHttpResponse(statusCode: 200, body: Data(#"{"challenge_id":"c_l1","options":{}}"#.utf8))
        case "/v1/auth/passkey/login/finish":
            return OGSHttpResponse(statusCode: 200, body: Data(#"{"access_token":"jwt.pk.u","refresh_token":"refresh_pk_12345678","token_type":"Bearer","expires_in":900,"openid":"ogs_u_pk"}"#.utf8))
        case "/v1/ota/manifest":
            let body = """
            {"release_id":"rel_u_120","tenant_id":"tnt_u","app_id":"arcade","platform":"unity_ios","channel":"prod","bundle_type":"ASSET_PACK_ZIP","build_profile":"STORE_SAFE","version":"1.2.0","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/u-1.2.0.zip","sha256":"\(zipSha)","size_bytes":\(validZip.count),"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":1,"ed25519_sig_v2_b64":"\(sigV2)","ed25519_key_id":"k_u","published_at":"2026-12-24T00:00:00Z"}
            """
            return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: Data(body.utf8))
        case "/v1/ota/telemetry":
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        default:
            if req.url.absoluteString == "https://cdn.ogs.example.com/ota/u-1.2.0.zip" {
                return OGSHttpResponse(statusCode: 200, body: validZip)
            }
            return OGSHttpResponse(statusCode: 404)
        }
    }

    OGSUnityBridgeRuntime.shared.setTransportOverride(transport)
    OGSUnityBridgeRuntime.shared.setSessionStoreOverride(OGSInMemorySessionStore())
    OGSUnityBridgeRuntime.shared.setOtaStateStoreOverride(OGSInMemoryOTAStateStore())

    func callBridge(
        _ fn: (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?,
        _ json: String
    ) throws -> [String: OGSJSONValue] {
        let ptr: UnsafeMutablePointer<CChar>? = json.withCString { cStr in
            fn(cStr)
        }
        guard let ptr else {
            throw VerificationFailure(message: "Bridge returned nil C string")
        }
        defer { ogsdk_ios_free_string(ptr) }
        let str = String(cString: ptr)
        let decoded = try JSONDecoder().decode(OGSJSONValue.self, from: Data(str.utf8))
        guard case .object(let dict) = decoded else {
            throw VerificationFailure(message: "Bridge response not a JSON object: \(str)")
        }
        return dict
    }

    // 1. Initialize STORE_SAFE
    let initRes = try callBridge(
        ogsdk_ios_initialize,
        #"{"base_url":"https://api.ogs.example.com","app_id":"arcade","app_key":"ogs_unity_key_01","tenant_id":"tnt_u","version":"1.0.0","build_profile":"STORE_SAFE","ota_public_keys":{"k_u":"\#(pubKeyB64)"}}"#
    )
    try check(initRes["ok"]?.boolValue == true, "ogsdk_ios_initialize failed: \(initRes)")

    // 2. Fetch runtime config & manifest
    let rcRes = try callBridge(ogsdk_ios_fetch_runtime_config, #"{"locale":"en"}"#)
    try check(rcRes["ok"]?.boolValue == true, "ogsdk_ios_fetch_runtime_config failed")
    let manRes = try callBridge(ogsdk_ios_fetch_manifest, #"{"game_slug":"arcade-main","locale":"en"}"#)
    try check(manRes["ok"]?.boolValue == true, "ogsdk_ios_fetch_manifest failed")

    // 3. Auth flows (guest, oidc, refresh, passkey register/login, upsert role + compat alias)
    try check(try callBridge(ogsdk_ios_login_guest, #"{"device_id_hash":"dev_hash_0123456789"}"#)["ok"]?.boolValue == true, "login_guest failed")
    try check(try callBridge(ogsdk_ios_login_oidc, #"{"provider":"apple","id_token":"tok.apple"}"#)["ok"]?.boolValue == true, "login_oidc failed")
    try check(try callBridge(ogsdk_ios_refresh_token, #"{}"#)["ok"]?.boolValue == true, "refresh_token failed")
    try check(try callBridge(ogsdk_ios_upsert_role, #"{"server_id":"s1","server_name":"S1","role_id":"r1","role_name":"Hero","role_level":10}"#)["ok"]?.boolValue == true, "upsert_role failed")
    try check(try callBridge(ogsdk_ios_upsert_player_role, #"{"server_id":"s1","server_name":"S1","role_id":"r1","role_name":"Hero","role_level":11}"#)["ok"]?.boolValue == true, "upsert_player_role compat failed")
    try check(try callBridge(ogsdk_ios_passkey_register_begin, #"{"label":"iOS"}"#)["ok"]?.boolValue == true, "passkey_register_begin failed")
    try check(try callBridge(ogsdk_ios_passkey_register_finish, #"{"challenge_id":"c_r1","credential":{"id":"cred_u_123456"}}"#)["ok"]?.boolValue == true, "passkey_register_finish failed")
    try check(try callBridge(ogsdk_ios_passkey_login_begin, #"{}"#)["ok"]?.boolValue == true, "passkey_login_begin failed")
    try check(try callBridge(ogsdk_ios_passkey_login_finish, #"{"challenge_id":"c_l1","credential":{"id":"cred_u_123456"}}"#)["ok"]?.boolValue == true, "passkey_login_finish failed")

    // 4. Billing & Ads (checkout sheet, verify IAP, create ad intent, fail-closed create_order & invoke_profile_method)
    try check(try callBridge(ogsdk_ios_get_checkout_sheet, #"{"sku_id":"pack1","country_code":"US"}"#)["ok"]?.boolValue == true, "get_checkout_sheet failed")
    try check(try callBridge(ogsdk_ios_verify_iap, #"{"provider":"APPLE_IAP","sku_id":"pack1","product_id":"com.arcade.pack1","signed_transaction_jws":"jws.1","idempotency_key":"idem_unity_0001"}"#)["ok"]?.boolValue == true, "verify_iap failed")
    try check(try callBridge(ogsdk_ios_create_ad_intent, #"{"placement_id":"reward_1"}"#)["ok"]?.boolValue == true, "create_ad_intent failed")

    // Fail-closed under STORE_SAFE: create_order and unknown invoke_profile_method MUST return ok=false + OGS_POLICY_DENIED
    let createOrderRes = try callBridge(ogsdk_ios_create_order, #"{"sku_id":"pack1","provider":"UNKNOWN"}"#)
    try check(createOrderRes["ok"]?.boolValue == false, "create_order must fail closed under STORE_SAFE")
    try check(createOrderRes["error"]?.objectValue?["code"]?.stringValue == "OGS_POLICY_DENIED", "create_order must return OGS_POLICY_DENIED")

    let deniedMethodRes = try callBridge(ogsdk_ios_invoke_profile_method, #"{"method_name":"unauthorizedOp"}"#)
    try check(deniedMethodRes["ok"]?.boolValue == false, "unknown profile method must fail closed under STORE_SAFE")
    try check(deniedMethodRes["error"]?.objectValue?["code"]?.stringValue == "OGS_POLICY_DENIED", "unknown profile method must return OGS_POLICY_DENIED")

    let allowedMethodRes = try callBridge(ogsdk_ios_invoke_profile_method, #"{"method_name":"getBuildProfile"}"#)
    try check(allowedMethodRes["ok"]?.boolValue == true, "allowed STORE_SAFE profile method failed")

    // 5. OTA bridge: check -> download -> fail-closed without apply handler (#10) -> register handler -> defer -> apply -> mark_ready -> telemetry
    let otaCheck = try callBridge(ogsdk_ios_ota_check_for_update, #"{"platform":"unity_ios","channel":"prod","bundle_type":"ASSET_PACK_ZIP","native_version":"1.0.0","bundle_version":"1.0.0"}"#)
    try check(otaCheck["ok"]?.boolValue == true, "ota_check_for_update failed")
    try check(otaCheck["data"]?.objectValue?["status"]?.stringValue == "UPDATE_AVAILABLE", "Expected UPDATE_AVAILABLE")

    let otaDl = try callBridge(ogsdk_ios_ota_download_update, #"{}"#)
    try check(otaDl["ok"]?.boolValue == true, "ota_download_update failed: \(otaDl)")

    // Finding #10: WITHOUT a registered apply handler, ogsdk_ios_ota_apply_update MUST fail closed!
    let otaNoHandler = try callBridge(ogsdk_ios_ota_apply_update, #"{"release_id":"rel_u_120"}"#)
    try check(otaNoHandler["ok"]?.boolValue == false, "Expected ota_apply_update to fail closed when no apply handler is registered")
    try check(
        otaNoHandler["error"]?.objectValue?["code"]?.stringValue == "OTA_APPLY_HANDLER_NOT_CONFIGURED",
        "Expected OTA_APPLY_HANDLER_NOT_CONFIGURED, got \(otaNoHandler)"
    )

    let applyExecuted = LockedBoolBox()
    OGSUnityBridgeRuntime.shared.setOtaApplyHandler { _, data in
        if data == validZip {
            applyExecuted.set(true)
        }
    }

    try check(try callBridge(ogsdk_ios_ota_set_apply_blocked, #"{"blocked":true}"#)["ok"]?.boolValue == true, "ota_set_apply_blocked(true) failed")
    let otaDef = try callBridge(ogsdk_ios_ota_apply_update, #"{"release_id":"rel_u_120"}"#)
    try check(otaDef["ok"]?.boolValue == true && otaDef["data"]?.objectValue?["status"]?.stringValue == "DEFERRED", "Expected DEFERRED apply")

    try check(try callBridge(ogsdk_ios_ota_set_apply_blocked, #"{"blocked":false}"#)["ok"]?.boolValue == true, "ota_set_apply_blocked(false) failed")
    let otaApp = try callBridge(ogsdk_ios_ota_apply_update, #"{"release_id":"rel_u_120"}"#)
    try check(otaApp["ok"]?.boolValue == true && otaApp["data"]?.objectValue?["status"]?.stringValue == "APPLIED", "Expected APPLIED")
    try check(applyExecuted.get(), "Expected real registered apply handler to be invoked")

    let otaReady = try callBridge(ogsdk_ios_ota_mark_ready, #"{}"#)
    try check(otaReady["ok"]?.boolValue == true && otaReady["data"]?.objectValue?["confirmed"]?.boolValue == true, "Expected confirmed mark_ready")

    let otaTel = try callBridge(
        ogsdk_ios_ota_report_telemetry,
        #"{"tenant_id":"tnt_u","app_id":"arcade","platform":"unity_ios","channel":"prod","bundle_type":"ASSET_PACK_ZIP","build_profile":"STORE_SAFE","current_version":"1.2.0","native_version":"1.0.0","event":"CHECKED"}"#
    )
    try check(otaTel["ok"]?.boolValue == true, "ota_report_telemetry failed")

    // Finding #5: FORCE_STORE_UPDATE JSON from ogsdk_ios_ota_check_for_update MUST include signature_verified: true!
    let forceCanonV2 = OGSOTACanonical.buildCanonicalStringV2(
        tenantId: "tnt_u",
        appId: "arcade",
        platform: "unity_ios",
        channel: "prod",
        bundleType: "ASSET_PACK_ZIP",
        version: "2.0.0",
        minNativeVersion: "2.0.0",
        sha256: "",
        sizeBytes: 0,
        forceStoreUpdate: true,
        storeUrl: "https://itunes.apple.com/app/id123456",
        files: [],
        pointerVersion: 2
    )
    let forceSigV2 = try privKey.signature(for: Data(forceCanonV2.utf8)).base64EncodedString()
    let forceTransport = MockTransport { req in
        if req.url.path == "/v1/ota/telemetry" {
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        }
        let body = """
        {"release_id":"rel_u_force","tenant_id":"tnt_u","app_id":"arcade","platform":"unity_ios","channel":"prod","bundle_type":"ASSET_PACK_ZIP","build_profile":"STORE_SAFE","version":"2.0.0","min_native_version":"2.0.0","rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"https://itunes.apple.com/app/id123456","signature_version":2,"pointer_version":2,"ed25519_sig_v2_b64":"\(forceSigV2)","ed25519_key_id":"k_u","published_at":"2026-12-24T00:00:00Z"}
        """
        return OGSHttpResponse(statusCode: 200, headers: ["Cache-Control": "no-store"], body: Data(body.utf8))
    }
    OGSUnityBridgeRuntime.shared.setTransportOverride(forceTransport)
    OGSUnityBridgeRuntime.shared.setSessionStoreOverride(OGSInMemorySessionStore())
    let reInit = try callBridge(
        ogsdk_ios_initialize,
        #"{"base_url":"https://api.ogs.example.com","app_id":"arcade","app_key":"ogs_unity_key_01","tenant_id":"tnt_u","version":"1.0.0","build_profile":"STORE_SAFE","ota_public_keys":{"k_u":"\#(pubKeyB64)"}}"#
    )
    try check(reInit["ok"]?.boolValue == true, "re-init for force_store_update bridge test failed")
    let forceCheck = try callBridge(
        ogsdk_ios_ota_check_for_update,
        #"{"platform":"unity_ios","channel":"prod","bundle_type":"ASSET_PACK_ZIP","native_version":"1.0.0","bundle_version":"1.0.0"}"#
    )
    try check(forceCheck["ok"]?.boolValue == true, "force_store_update bridge check failed: \(forceCheck)")
    try check(forceCheck["data"]?.objectValue?["status"]?.stringValue == "FORCE_STORE_UPDATE", "Expected FORCE_STORE_UPDATE")
    try check(
        forceCheck["data"]?.objectValue?["signature_verified"]?.boolValue == true,
        "Finding #5: FORCE_STORE_UPDATE bridge payload MUST include signature_verified: true, got \(forceCheck)"
    )
}

// MARK: - Round 2 Hardening Regression Suites (Findings #2, #3, #7, #16)

private final class MidStreamDroppingTransport: OGSHttpStreamingTransport, @unchecked Sendable {
    private let fullPayload: Data
    private let dropAfterBytesPerAttempt: [Int]
    private let lock = NSLock()
    private var attempt = 0
    private var recordedRanges: [String?] = []
    private var recordedIfRanges: [String?] = []
    private var diskSizesAtDrop: [Int64] = []
    private let partialFileURL: URL

    init(fullPayload: Data, dropAfterBytesPerAttempt: [Int], partialFileURL: URL) {
        self.fullPayload = fullPayload
        self.dropAfterBytesPerAttempt = dropAfterBytesPerAttempt
        self.partialFileURL = partialFileURL
    }

    func snapshotLogs() -> (ranges: [String?], ifRanges: [String?], diskSizesAtDrop: [Int64]) {
        lock.lock()
        defer { lock.unlock() }
        return (recordedRanges, recordedIfRanges, diskSizesAtDrop)
    }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        if request.url.path == "/v1/ota/telemetry" {
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        }
        return OGSHttpResponse(statusCode: 404)
    }

    func stream(
        _ request: OGSHttpRequest,
        maxBytes: Int64,
        onHeader: @Sendable (OGSHttpStreamHeader) throws -> Void,
        onChunk: @Sendable (Data) throws -> Void
    ) async throws -> OGSHttpStreamHeader {
        let idx: Int = lock.withLock {
            let cur = attempt
            attempt += 1
            recordedRanges.append(request.headers["Range"])
            recordedIfRanges.append(request.headers["If-Range"])
            return cur
        }

        let startOffset: Int
        if let range = request.headers["Range"], range.hasPrefix("bytes="), range.hasSuffix("-") {
            let numStr = String(range.dropFirst(6).dropLast(1))
            startOffset = Int(numStr) ?? 0
        } else {
            startOffset = 0
        }

        let total = fullPayload.count
        let header: OGSHttpStreamHeader
        if startOffset > 0 {
            header = OGSHttpStreamHeader(
                statusCode: 206,
                headers: [
                    "ETag": "\"stream-etag-90\"",
                    "Accept-Ranges": "bytes",
                    "Content-Range": "bytes \(startOffset)-\(total - 1)/\(total)"
                ]
            )
        } else {
            header = OGSHttpStreamHeader(
                statusCode: 200,
                headers: [
                    "ETag": "\"stream-etag-90\"",
                    "Accept-Ranges": "bytes",
                    "Content-Length": "\(total)"
                ]
            )
        }
        try onHeader(header)

        let remaining = fullPayload.subdata(in: startOffset..<total)
        let dropLimit = idx < dropAfterBytesPerAttempt.count ? dropAfterBytesPerAttempt[idx] : remaining.count
        let toSend = min(dropLimit, remaining.count)

        let step = 4096
        var sent = 0
        while sent < toSend {
            let end = min(sent + step, toSend)
            let chunk = remaining.subdata(in: sent..<end)
            try onChunk(chunk)
            sent = end
        }

        if toSend < remaining.count {
            let diskSize = ((try? FileManager.default.attributesOfItem(atPath: partialFileURL.path)[.size]) as? NSNumber)?.int64Value ?? 0
            lock.withLock {
                diskSizesAtDrop.append(diskSize)
            }
            throw OGSSdkError.network("Simulated mid-stream TCP reset after \(sent) bytes")
        }
        return header
    }
}

private func verifyRound2V1DowngradeForceStoreAndMidStreamResume() async throws {
    // 1. Finding #16: itunes.apple.com allowed under STORE_SAFE
    try OGSURLValidator.validateStoreURL("https://itunes.apple.com/app/id123456", buildProfile: "STORE_SAFE")

    // 2. Finding #2: Block v1 downgrade (stripped & forged Int64.max pointer_version) after verified v2; never store unsigned pointer_version
    let privKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privKey.publicKey.rawRepresentation.base64EncodedString()
    let sha5 = String(repeating: "11", count: 32)
    let shaOld = String(repeating: "22", count: 32)
    let sha6 = String(repeating: "33", count: 32)

    func signV2(version: String, sha: String, size: Int64, ptr: Int64) throws -> String {
        let canon = OGSOTACanonical.buildCanonicalStringV2(
            tenantId: "tnt_r2",
            appId: "app_r2",
            platform: "ios",
            channel: "prod",
            bundleType: "WEB_BUNDLE_ZIP",
            version: version,
            minNativeVersion: "1.0.0",
            sha256: sha,
            sizeBytes: size,
            forceStoreUpdate: false,
            storeUrl: "",
            files: [],
            pointerVersion: ptr
        )
        return try privKey.signature(for: Data(canon.utf8)).base64EncodedString()
    }

    func signV1(version: String, sha: String, size: Int64) throws -> String {
        let canon = OGSOTACanonical.buildCanonicalString(
            tenantId: "tnt_r2",
            appId: "app_r2",
            platform: "ios",
            channel: "prod",
            bundleType: "WEB_BUNDLE_ZIP",
            version: version,
            minNativeVersion: "1.0.0",
            sha256: sha,
            sizeBytes: size
        )
        return try privKey.signature(for: Data(canon.utf8)).base64EncodedString()
    }

    let sigV2Ptr5 = try signV2(version: "1.5.0", sha: sha5, size: 2048, ptr: 5)
    let sigV1Old = try signV1(version: "1.1.0", sha: shaOld, size: 1024)
    let sigV2Ptr6 = try signV2(version: "1.6.0", sha: sha6, size: 2048, ptr: 6)

    let modeBox = LockedStringBox("unsigned_staging")
    let downgradeTransport = MockTransport { req in
        if req.url.path == "/v1/ota/telemetry" {
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        }
        switch modeBox.get() {
        case "unsigned_staging":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"release_id":"rel_stg","tenant_id":"tnt_r2","app_id":"app_r2","platform":"ios","channel":"staging","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"1.0.1","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/stg.zip","sha256":"\#(sha5)","size_bytes":1024,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","pointer_version":999999,"published_at":"2026-12-24T00:00:00Z"}"#.utf8)
            )
        case "v2_ptr5":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"release_id":"rel_v2_5","tenant_id":"tnt_r2","app_id":"app_r2","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"1.5.0","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/v5.zip","sha256":"\#(sha5)","size_bytes":2048,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":5,"ed25519_sig_v2_b64":"\#(sigV2Ptr5)","ed25519_key_id":"k_r2","published_at":"2026-12-24T00:00:00Z"}"#.utf8)
            )
        case "v1_stripped":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"release_id":"rel_v1_strip","tenant_id":"tnt_r2","app_id":"app_r2","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"1.1.0","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/v1.zip","sha256":"\#(shaOld)","size_bytes":1024,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":1,"ed25519_sig_b64":"\#(sigV1Old)","ed25519_key_id":"k_r2","published_at":"2026-12-24T00:00:00Z"}"#.utf8)
            )
        case "v1_forged_max":
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"release_id":"rel_v1_max","tenant_id":"tnt_r2","app_id":"app_r2","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"1.1.0","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/v1.zip","sha256":"\#(shaOld)","size_bytes":1024,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":1,"pointer_version":9223372036854775807,"ed25519_sig_b64":"\#(sigV1Old)","ed25519_key_id":"k_r2","published_at":"2026-12-24T00:00:00Z"}"#.utf8)
            )
        default:
            return OGSHttpResponse(
                statusCode: 200,
                body: Data(#"{"release_id":"rel_v2_6","tenant_id":"tnt_r2","app_id":"app_r2","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"1.6.0","min_native_version":"1.0.0","url":"https://cdn.ogs.example.com/ota/v6.zip","sha256":"\#(sha6)","size_bytes":2048,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":6,"ed25519_sig_v2_b64":"\#(sigV2Ptr6)","ed25519_key_id":"k_r2","published_at":"2026-12-24T00:00:00Z"}"#.utf8)
            )
        }
    }

    let r2Store = OGSInMemoryOTAStateStore()
    let r2Sdk = try OGSStoreSafeSDK(
        config: OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: "app_r2",
            appKey: "ogs_r2_app_key_01",
            tenantId: "tnt_r2",
            version: "1.0.0",
            otaPublicKeys: ["k_r2": pubKeyB64],
            otaStateStore: r2Store
        ),
        transport: downgradeTransport,
        otaStateStore: r2Store
    )

    // Unsigned staging high pointer_version MUST NOT be persisted
    _ = try await r2Sdk.sdk.ota.checkForUpdate(
        OGSOTACheckRequest(platform: "ios", channel: "staging", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.0.0")
    )
    try check(r2Store.getValue(forKey: "ogs_ota_pointer_ver_tnt_r2_app_r2_staging_WEB_BUNDLE_ZIP") == nil, "Unsigned staging pointer_version must NOT be stored")

    // Genuine v2 ptr=5 accepted & persisted
    modeBox.set("v2_ptr5")
    _ = try await r2Sdk.sdk.ota.checkForUpdate(
        OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.0.0")
    )
    try check(r2Store.getValue(forKey: "ogs_ota_pointer_ver_tnt_r2_app_r2_prod_WEB_BUNDLE_ZIP") == "5", "Verified v2 pointer_version=5 must be stored")

    // Reject v1 stripped pointer
    modeBox.set("v1_stripped")
    do {
        _ = try await r2Sdk.sdk.ota.checkForUpdate(
            OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.5.0")
        )
        throw VerificationFailure(message: "Expected v1-only manifest with stripped pointer_version to be rejected after v2")
    } catch let err as OGSSdkError {
        try check(err.errorCode == "OTA_V1_DOWNGRADE_FORBIDDEN", "Expected OTA_V1_DOWNGRADE_FORBIDDEN, got \(err.errorCode)")
    }

    // Reject v1 forged Int64.max pointer without poisoning storage
    modeBox.set("v1_forged_max")
    do {
        _ = try await r2Sdk.sdk.ota.checkForUpdate(
            OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.5.0")
        )
        throw VerificationFailure(message: "Expected v1-only manifest with forged Int64.max pointer_version to be rejected")
    } catch let err as OGSSdkError {
        try check(err.errorCode == "OTA_V1_DOWNGRADE_FORBIDDEN", "Expected OTA_V1_DOWNGRADE_FORBIDDEN, got \(err.errorCode)")
    }
    try check(r2Store.getValue(forKey: "ogs_ota_pointer_ver_tnt_r2_app_r2_prod_WEB_BUNDLE_ZIP") == "5", "Forged v1 pointer must NOT poison storage")

    // Genuine v2 ptr=6 accepted cleanly!
    modeBox.set("v2_ptr6")
    let res6 = try await r2Sdk.sdk.ota.checkForUpdate(
        OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.5.0")
    )
    guard case .updateAvailable(_, let verified6) = res6, verified6 else {
        throw VerificationFailure(message: "Expected genuine v2 ptr=6 to succeed after rejected v1 downgrade attempts")
    }
    try check(r2Store.getValue(forKey: "ogs_ota_pointer_ver_tnt_r2_app_r2_prod_WEB_BUNDLE_ZIP") == "6", "Expected stored pointer_version=6")

    // 3. Finding #3: Reject unsigned prod force_store_update (no public key AND configured key / non-store evil APK URL)
    let unsignedForceTransport = MockTransport { req in
        if req.url.path == "/v1/ota/telemetry" {
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        }
        return OGSHttpResponse(
            statusCode: 200,
            body: Data(#"{"release_id":"rel_evil_force","tenant_id":"tnt_r2","app_id":"app_r2","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"2.0.0","min_native_version":"2.0.0","rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"https://apps.apple.com/app/id123456","pointer_version":99,"published_at":"2026-12-24T00:00:00Z"}"#.utf8)
        )
    }
    let noKeyStore = OGSInMemoryOTAStateStore()
    let noKeySdk = try OGSStoreSafeSDK(
        config: OGSConfig(baseUrl: "https://api.ogs.example.com", appId: "app_r2", appKey: "ogs_r2_app_key_01", tenantId: "tnt_r2", version: "1.0.0", otaStateStore: noKeyStore),
        transport: unsignedForceTransport,
        otaStateStore: noKeyStore
    )
    do {
        _ = try await noKeySdk.sdk.ota.checkForUpdate(
            OGSOTACheckRequest(platform: "ios", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.0.0")
        )
        throw VerificationFailure(message: "Expected unsigned prod force_store_update without public key to fail closed")
    } catch let err as OGSSdkError {
        try check(err.errorCode == "OTA_PUBLIC_KEY_MISSING", "Expected OTA_PUBLIC_KEY_MISSING, got \(err.errorCode)")
    }
    try check(noKeyStore.getValue(forKey: "ogs_ota_pointer_ver_tnt_r2_app_r2_prod_WEB_BUNDLE_ZIP") == nil, "Rejected force_store_update must NOT store pointer_version")

    // Custom non-store adapter check: unsigned prod force_store_update with https://evil.example.net/x.apk MUST reject!
    struct NonStoreProbeAdapter: OgsBillingAdapter {
        let buildProfile = "NON_STORE_PROBE"
        let allowedProviders = ["VNPAY"]
    }
    let evilForceTransport = MockTransport { req in
        if req.url.path == "/v1/ota/telemetry" {
            return OGSHttpResponse(statusCode: 202, body: Data(#"{"accepted":true}"#.utf8))
        }
        return OGSHttpResponse(
            statusCode: 200,
            body: Data(#"{"release_id":"rel_evil_apk","tenant_id":"tnt_r2","app_id":"app_r2","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"NON_STORE_PROBE","version":"2.0.0","min_native_version":"2.0.0","rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"https://evil.example.net/x.apk","pointer_version":77,"published_at":"2026-12-24T00:00:00Z"}"#.utf8)
        )
    }
    let nonStoreSdk = try OGSDK(
        config: OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: "app_r2",
            appKey: "ogs_r2_app_key_01",
            tenantId: "tnt_r2",
            version: "1.0.0",
            otaPublicKeys: ["k_r2": pubKeyB64],
            otaStateStore: OGSInMemoryOTAStateStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        ),
        adapter: NonStoreProbeAdapter(),
        transport: evilForceTransport,
        sessionStore: OGSInMemorySessionStore()
    )
    do {
        _ = try await nonStoreSdk.ota.checkForUpdate(
            OGSOTACheckRequest(platform: "android", channel: "prod", bundleType: "WEB_BUNDLE_ZIP", nativeVersion: "1.0.0", bundleVersion: "1.0.0")
        )
        throw VerificationFailure(message: "Expected unsigned non-store prod force_store_update with evil.example.net/x.apk to fail closed")
    } catch let err as OGSSdkError {
        try check(err.errorCode == "OTA_ED25519_INVALID", "Expected OTA_ED25519_INVALID, got \(err.errorCode)")
    }

    // 4. Finding #7: Live mid-stream download drops twice at ~90% with partialFileURL -> disk keeps bytes, retries send Range + If-Range, SHA-256 matches 100%!
    var rawBytes = Data(count: 100_000)
    for i in 0..<rawBytes.count {
        rawBytes[i] = UInt8((i * 31 + 17) & 0xFF)
    }
    let bigZip = buildSyntheticZip([ZipSpecEntry(name: "assets/large.bin", content: rawBytes)])
    let bigSha = OGSOTACanonical.sha256Hex(bigZip)
    let bigSize = Int64(bigZip.count)
    let firstDropAt = Int(Double(bigZip.count) * 0.90) // 90%
    let secondDropAt = max(1, (bigZip.count - firstDropAt) / 2) // half of remaining 10%

    let partialURL = FileManager.default.temporaryDirectory
        .appendingPathComponent("ogs-ios-midstream-r2-\(UUID().uuidString).zip")
    defer {
        try? FileManager.default.removeItem(at: partialURL)
        try? FileManager.default.removeItem(at: partialURL.appendingPathExtension("etag"))
    }

    let dropTransport = MidStreamDroppingTransport(
        fullPayload: bigZip,
        dropAfterBytesPerAttempt: [firstDropAt, secondDropAt],
        partialFileURL: partialURL
    )
    let streamSdk = try OGSStoreSafeSDK(
        config: OGSConfig(
            baseUrl: "https://api.ogs.example.com",
            appId: "app_r2",
            appKey: "ogs_r2_app_key_01",
            tenantId: "tnt_r2",
            version: "1.0.0",
            otaStateStore: OGSInMemoryOTAStateStore()
        ),
        transport: dropTransport
    )
    let streamManifest = OGSOTAManifest(
        releaseId: "rel_stream_r2",
        tenantId: "tnt_r2",
        appId: "app_r2",
        platform: "ios",
        channel: "staging",
        bundleType: "WEB_BUNDLE_ZIP",
        buildProfile: "STORE_SAFE",
        version: "1.8.0",
        minNativeVersion: "1.0.0",
        url: "https://cdn.ogs.example.com/ota/big-1.8.0.zip",
        sha256: bigSha,
        sizeBytes: bigSize,
        rolloutPercent: 100,
        mandatory: false,
        forceStoreUpdate: false,
        storeUrl: "",
        publishedAt: "2026-12-24T00:00:00Z"
    )

    let streamRes = try await streamSdk.sdk.ota.downloadUpdate(
        streamManifest,
        partialFileURL: partialURL,
        maxRetries: 4,
        retryBaseDelaySeconds: 0.002
    )
    try check(streamRes.sha256 == bigSha, "Mid-stream resumed download SHA-256 mismatch")
    try check(streamRes.data == bigZip, "Mid-stream resumed download byte content mismatch")

    let logs = dropTransport.snapshotLogs()
    try check(logs.ranges.count == 3, "Expected exactly 3 attempts (initial + 2 mid-stream drop resumes), got \(logs.ranges.count)")
    try check(logs.ranges[0] == nil, "First attempt should not send Range header")
    try check(logs.diskSizesAtDrop.count == 2, "Expected 2 recorded drop disk sizes")
    try check(logs.diskSizesAtDrop[0] == Int64(firstDropAt), "Expected \(firstDropAt) bytes ALREADY on disk at drop #1, got \(logs.diskSizesAtDrop[0])")
    try check(logs.ranges[1] == "bytes=\(firstDropAt)-", "Retry #1 MUST send Range: bytes=\(firstDropAt)-, got \(logs.ranges[1] ?? "nil")")
    try check(logs.ifRanges[1] == "\"stream-etag-90\"", "Retry #1 MUST send If-Range validator")
    let expectedSecondOffset = firstDropAt + secondDropAt
    try check(logs.diskSizesAtDrop[1] == Int64(expectedSecondOffset), "Expected \(expectedSecondOffset) bytes ALREADY on disk at drop #2, got \(logs.diskSizesAtDrop[1])")
    try check(logs.ranges[2] == "bytes=\(expectedSecondOffset)-", "Retry #2 MUST send Range: bytes=\(expectedSecondOffset)-, got \(logs.ranges[2] ?? "nil")")
    try check(logs.ifRanges[2] == "\"stream-etag-90\"", "Retry #2 MUST send If-Range validator")
}

private final class LockedStringBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: String
    init(_ initial: String) { self.value = initial }
    func set(_ v: String) { lock.lock(); value = v; lock.unlock() }
    func get() -> String { lock.lock(); defer { lock.unlock() }; return value }
}

// MARK: - Concurrency Test Utilities

private final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func next() -> Int {
        lock.lock()
        defer { lock.unlock() }
        value += 1
        return value
    }
}

private final class LockedBoolBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set(_ v: Bool) {
        lock.lock()
        value = v
        lock.unlock()
    }
    func get() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private final class LockedTelemetryCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [String] = []
    func add(_ event: String) {
        lock.lock()
        events.append(event)
        lock.unlock()
    }
    func snapshot() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return events
    }
}

// MARK: - CLI Entrypoint

@main
struct OGSDKVerifyCLI {
    static func main() async {
        let checks: [(String, @Sendable () async throws -> Void)] = [
            ("Ed25519 v1/v2 Golden Vectors, Legacy Mobile signedPlatform=all & Small-Order Key Rejection (#7/#8/#14/#21)", verifyEd25519V1V2AndSmallOrderKeys),
            ("UTF-8 Byte Zip-Slip, Hardened Executable Denylist, Strict URLs & SemVer 2.0.0 (#6/#10/#17/#24/#26)", {
                try verifySecurityVectorsZipSlipDenylistUrlsAndSemver()
            }),
            ("Pure Swift ZIP Central Directory Inspector (#9)", verifyZipCentralDirectoryInspector),
            ("OTA X-OGS-App-Key, Resumable Range/If-Range/ByteCap, Re-Verify & Crash-Surviving Watchdog (#1/#5/#7/#11/#12/#13/#25)", verifyOtaAppKeyReverifyResumableDownloadAndWatchdog),
            ("Full JSON Feature Flags, Passkey Flows, Path Encoding & @objc/Native Adapters (#15/#19/#25/#26)", verifyRuntimeConfigFullJsonAndPasskeysAndObjC),
            ("Unity iOS @_cdecl C-ABI Bridge 22+ Symbols & STORE_SAFE Fail-Closed Guard (#2/#5/#10)", {
                try verifyUnityCAbiBridge()
            }),
            ("Round 2: v1 Downgrade Guard, Unsigned Prod force_store_update Fail-Closed & Live Mid-Stream Disk Resume (#2/#3/#7/#16)", verifyRound2V1DowngradeForceStoreAndMidStreamResume)
        ]

        var passed = 0
        for (label, fn) in checks {
            do {
                try await fn()
                passed += 1
                print("PASS [\(passed)/\(checks.count)]: \(label)")
            } catch {
                fputs("FAIL: \(label)\n  -> \(error)\n", stderr)
                exit(1)
            }
        }
        print("ALL \(passed)/\(checks.count) OGSDK iOS HARDENING VERIFICATION SUITES PASSED.")
    }
}
