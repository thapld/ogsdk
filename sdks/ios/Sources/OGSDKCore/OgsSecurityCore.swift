import CryptoKit
import Foundation
#if canImport(Security)
import Security
#endif
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

// MARK: - Wave 6B Security, Session, 2FA/Step-Up, Trusted Device & ALTCHA Models

public struct OGSStepUpChallenge: Sendable, Codable, Equatable {
    public let code: String
    public let message: String
    public let challengeId: String
    public let scope: String
    public let allowedMethods: [String]
    public let expiresIn: Int
    public let requestId: String?

    enum CodingKeys: String, CodingKey {
        case code
        case message
        case challengeId = "challenge_id"
        case scope
        case allowedMethods = "allowed_methods"
        case expiresIn = "expires_in"
        case requestId = "request_id"
    }

    public init(
        code: String = "STEP_UP_REQUIRED",
        message: String = "Step-up verification required",
        challengeId: String,
        scope: String,
        allowedMethods: [String],
        expiresIn: Int,
        requestId: String? = nil
    ) {
        self.code = code
        self.message = message
        self.challengeId = challengeId
        self.scope = scope
        self.allowedMethods = allowedMethods
        self.expiresIn = expiresIn
        self.requestId = requestId
    }
}

public struct OGSAltchaChallenge: Sendable, Codable, Equatable {
    public let algorithm: String
    public let challenge: String
    public let salt: String
    public let maxnumber: Int64
    public let signature: String
    public let riskTier: String?
    public let expiresAt: Int64?

    enum CodingKeys: String, CodingKey {
        case algorithm
        case challenge
        case salt
        case maxnumber
        case signature
        case riskTier = "risk_tier"
        case expiresAt = "expires_at"
    }

    public init(
        algorithm: String = "SHA-256",
        challenge: String,
        salt: String,
        maxnumber: Int64,
        signature: String,
        riskTier: String? = nil,
        expiresAt: Int64? = nil
    ) {
        self.algorithm = algorithm
        self.challenge = challenge
        self.salt = salt
        self.maxnumber = maxnumber
        self.signature = signature
        self.riskTier = riskTier
        self.expiresAt = expiresAt
    }
}

public struct OGSAltchaPayload: Sendable, Codable, Equatable {
    public let algorithm: String
    public let challenge: String
    public let number: Int64
    public let salt: String
    public let signature: String
}

public struct OGSCaptchaChallengeError: Sendable, Codable, Equatable {
    public let code: String
    public let message: String
    public let provider: String
    public let riskTier: String
    public let challenge: OGSAltchaChallenge?
    public let requestId: String?

    public init(
        code: String = "CAPTCHA_REQUIRED",
        message: String = "CAPTCHA verification required",
        provider: String,
        riskTier: String,
        challenge: OGSAltchaChallenge? = nil,
        requestId: String? = nil
    ) {
        self.code = code
        self.message = message
        self.provider = provider
        self.riskTier = riskTier
        self.challenge = challenge
        self.requestId = requestId
    }
}

public struct OGSSessionSummary: Sendable, Codable, Equatable {
    public let familyId: String
    public let deviceId: String?
    public let platform: String?
    public let createdAt: String
    public let lastUsedAt: String
    public let current: Bool

    enum CodingKeys: String, CodingKey {
        case familyId = "family_id"
        case deviceId = "device_id"
        case platform
        case createdAt = "created_at"
        case lastUsedAt = "last_used_at"
        case current
    }
}

public struct OGSLogoutResponse: Sendable, Codable, Equatable {
    public let revoked: Bool
}

public struct OGSLogoutAllResponse: Sendable, Codable, Equatable {
    public let revoked: Bool
    public let revokedSessions: Int
    public let sessionVersion: Int64

    enum CodingKeys: String, CodingKey {
        case revoked
        case revokedSessions = "revoked_sessions"
        case sessionVersion = "session_version"
    }
}

public struct OGSAccountDeleteResponse: Sendable, Codable, Equatable {
    public let deleted: Bool
    public let sessionVersion: Int64

    enum CodingKeys: String, CodingKey {
        case deleted
        case sessionVersion = "session_version"
    }
}

public struct OGSTotpEnrollResponse: Sendable, Codable, Equatable {
    public let otpauthUri: String
    public let secret: String
    public let issuer: String
    public let accountName: String
    public let digits: Int
    public let period: Int

    enum CodingKeys: String, CodingKey {
        case otpauthUri = "otpauth_uri"
        case secret
        case issuer
        case accountName = "account_name"
        case digits
        case period
    }
}

public struct OGSTotpActivateResponse: Sendable, Codable, Equatable {
    public let activated: Bool
    public let recoveryCodes: [String]

    enum CodingKeys: String, CodingKey {
        case activated
        case recoveryCodes = "recovery_codes"
    }
}

public struct OGSTotpDisableResponse: Sendable, Codable, Equatable {
    public let disabled: Bool
}

public struct OGSRecoveryCodesResponse: Sendable, Codable, Equatable {
    public let recoveryCodes: [String]

    enum CodingKeys: String, CodingKey {
        case recoveryCodes = "recovery_codes"
    }
}

public struct OGSStepUpVerifyRequest: Sendable, Codable, Equatable {
    public let challengeId: String
    public let method: String
    public let code: String?
    public let recoveryCode: String?
    public let passkeyChallengeId: String?
    public let passkeyCredential: [String: OGSJSONValue]?

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case method
        case code
        case recoveryCode = "recovery_code"
        case passkeyChallengeId = "passkey_challenge_id"
        case passkeyCredential = "passkey_credential"
    }

    public init(
        challengeId: String,
        method: String,
        code: String? = nil,
        recoveryCode: String? = nil,
        passkeyChallengeId: String? = nil,
        passkeyCredential: [String: OGSJSONValue]? = nil
    ) {
        self.challengeId = challengeId
        self.method = method
        self.code = code
        self.recoveryCode = recoveryCode
        self.passkeyChallengeId = passkeyChallengeId
        self.passkeyCredential = passkeyCredential
    }
}

public struct OGSStepUpVerifyResponse: Sendable, Codable, Equatable {
    public let stepUpToken: String
    public let scope: String
    public let expiresIn: Int

    enum CodingKeys: String, CodingKey {
        case stepUpToken = "step_up_token"
        case scope
        case expiresIn = "expires_in"
    }
}

public struct OGSEcP256PublicKeyJwk: Sendable, Codable, Equatable {
    public let kty: String
    public let crv: String
    public let x: String
    public let y: String

    public init(x: String, y: String) {
        self.kty = "EC"
        self.crv = "P-256"
        self.x = x
        self.y = y
    }
}

public struct OGSTrustedDeviceSummary: Sendable, Codable, Equatable {
    public let deviceId: String
    public let deviceName: String?
    public let platform: String?
    public let trustedUntil: String
    public let lastUsedAt: String?
    public let createdAt: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case deviceName = "device_name"
        case platform
        case trustedUntil = "trusted_until"
        case lastUsedAt = "last_used_at"
        case createdAt = "created_at"
    }
}

public struct OGSRevokeDeviceResponse: Sendable, Codable, Equatable {
    public let revoked: Bool
    public let revokedSessions: Int

    enum CodingKeys: String, CodingKey {
        case revoked
        case revokedSessions = "revoked_sessions"
    }
}

// MARK: - Monotonic Session Clock & X-OGS-Server-Time Skew Compensation

/// Tracks access-token expiration strictly via monotonic `ProcessInfo.processInfo.systemUptime`
/// (never comparing wall-clock `Date()` against JWT `exp`) and captures `X-OGS-Server-Time`.
public final class OGSMonotonicSessionClock: @unchecked Sendable {
    private let lock = NSLock()
    private let uptimeProvider: @Sendable () -> TimeInterval
    private var expiresAtUptime: TimeInterval?
    private var lastServerUnixSec: Int64?
    private var lastServerObservedUptime: TimeInterval?

    public init(uptimeProvider: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.uptimeProvider = uptimeProvider
    }

    public func recordSessionIssued(expiresInSeconds: Int) {
        lock.lock()
        defer { lock.unlock() }
        let safe = max(0, expiresInSeconds)
        expiresAtUptime = uptimeProvider() + TimeInterval(safe)
    }

    public func clearSession() {
        lock.lock()
        defer { lock.unlock() }
        expiresAtUptime = nil
    }

    public func remainingSeconds() -> TimeInterval? {
        lock.lock()
        defer { lock.unlock() }
        guard let expiresAtUptime else { return nil }
        return expiresAtUptime - uptimeProvider()
    }

    public func isExpiringSoon(thresholdSeconds: TimeInterval = 60.0) -> Bool {
        guard let rem = remainingSeconds() else { return false }
        return rem <= thresholdSeconds
    }

    public func observeServerTimeHeader(_ value: String?) {
        guard let raw = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              let parsed = Int64(raw), parsed > 0 else {
            return
        }
        lock.lock()
        defer { lock.unlock() }
        lastServerUnixSec = parsed
        lastServerObservedUptime = uptimeProvider()
    }

    public func estimatedServerUnixSec() -> Int64 {
        lock.lock()
        defer { lock.unlock() }
        if let base = lastServerUnixSec, let observed = lastServerObservedUptime {
            let elapsed = max(0, uptimeProvider() - observed)
            return base + Int64(elapsed)
        }
        return Int64(Date().timeIntervalSince1970)
    }
}

// MARK: - Actor Single-Flight Refresh Coordinator

/// Serializes and deduplicates concurrent refresh requests across tasks using a Swift actor.
public actor OGSTokenRefreshCoordinator {
    private var inFlightTask: Task<OGSSession, Error>?

    public init() {}

    public func runSingleFlight(
        _ operation: @escaping @Sendable () async throws -> OGSSession
    ) async throws -> OGSSession {
        if let existing = inFlightTask {
            return try await existing.value
        }
        let task = Task<OGSSession, Error> {
            try await operation()
        }
        inFlightTask = task
        defer { inFlightTask = nil }
        return try await task.value
    }
}

// MARK: - Secure Keychain Session Storage (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)

/// Injectable Keychain operations wrapper so unit tests can verify OSStatus error handling
/// deterministically on macOS CI without modifying the login Keychain.
public struct OGSKeychainOperations: Sendable {
    public let add: @Sendable ([String: Any]) -> Int32
    public let update: @Sendable ([String: Any], [String: Any]) -> Int32
    public let copyMatching: @Sendable ([String: Any]) -> (status: Int32, result: AnyObject?)
    public let delete: @Sendable ([String: Any]) -> Int32

    public init(
        add: @escaping @Sendable ([String: Any]) -> Int32,
        update: @escaping @Sendable ([String: Any], [String: Any]) -> Int32,
        copyMatching: @escaping @Sendable ([String: Any]) -> (status: Int32, result: AnyObject?),
        delete: @escaping @Sendable ([String: Any]) -> Int32
    ) {
        self.add = add
        self.update = update
        self.copyMatching = copyMatching
        self.delete = delete
    }

    public static let live = OGSKeychainOperations(
        add: { query in
            #if canImport(Security)
            return Int32(SecItemAdd(query as CFDictionary, nil))
            #else
            return -4 // errSecUnimplemented
            #endif
        },
        update: { query, attrs in
            #if canImport(Security)
            return Int32(SecItemUpdate(query as CFDictionary, attrs as CFDictionary))
            #else
            return -4 // errSecUnimplemented
            #endif
        },
        copyMatching: { query in
            #if canImport(Security)
            var result: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            return (Int32(status), result)
            #else
            return (-4, nil)
            #endif
        },
        delete: { query in
            #if canImport(Security)
            return Int32(SecItemDelete(query as CFDictionary))
            #else
            return -4 // errSecUnimplemented
            #endif
        }
    )
}

/// Stores OGSSession securely in Apple Keychain with:
/// - `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (never synced to iCloud)
/// - `kSecAttrSynchronizable = kCFBooleanFalse`
/// - `UserDefaults` `ogs_install_marker` fresh-reinstall Keychain wipe so stale tokens never survive reinstalls.
public final class OGSKeychainSessionStore: OGSSessionStore, @unchecked Sendable {
    public static let installMarkerKey = "ogs_install_marker"

    private let service: String
    private let account: String
    private let keychainOps: OGSKeychainOperations
    private let onKeychainError: (@Sendable (OGSSdkError) -> Void)?
    private let lock = NSLock()
    private var cachedSession: OGSSession?
    private var _lastKeychainStatus: Int32 = 0

    public var lastKeychainStatus: Int32 {
        lock.withLock { _lastKeychainStatus }
    }

    public init(
        service: String = "com.ogsstudio.ogsdk.session",
        account: String = "current_session",
        userDefaults: UserDefaults = .standard,
        keychainOps: OGSKeychainOperations = .live,
        onKeychainError: (@Sendable (OGSSdkError) -> Void)? = nil
    ) {
        self.service = service
        self.account = account
        self.keychainOps = keychainOps
        self.onKeychainError = onKeychainError

        // Fresh-reinstall guard: UserDefaults is wiped on uninstall while Keychain survives.
        // If `ogs_install_marker` is missing, purge any orphaned Keychain item immediately.
        if userDefaults.string(forKey: Self.installMarkerKey) == nil {
            _ = try? Self.deleteFromKeychain(service: service, account: account, ops: keychainOps)
            userDefaults.set(UUID().uuidString, forKey: Self.installMarkerKey)
        } else {
            self.cachedSession = Self.readFromKeychain(service: service, account: account, ops: keychainOps)
        }
    }

    public func currentSession() -> OGSSession? {
        lock.lock()
        defer { lock.unlock() }
        if let cached = cachedSession {
            return cached
        }
        let loaded = Self.readFromKeychain(service: service, account: account, ops: keychainOps)
        cachedSession = loaded
        return loaded
    }

    public func save(_ session: OGSSession) {
        do {
            try saveThrowing(session)
        } catch let err as OGSSdkError {
            onKeychainError?(err)
        } catch {
            onKeychainError?(OGSSdkError.validation("KEYCHAIN_WRITE_FAILED: \(error.localizedDescription)"))
        }
    }

    public func saveThrowing(_ session: OGSSession) throws {
        lock.lock()
        defer { lock.unlock() }
        cachedSession = session
        do {
            try Self.writeToKeychain(session, service: service, account: account, ops: keychainOps)
            _lastKeychainStatus = 0
        } catch let err as OGSSdkError {
            _lastKeychainStatus = Self.extractStatus(from: err) ?? -1
            throw err
        }
    }

    public func clear() {
        do {
            try clearThrowing()
        } catch let err as OGSSdkError {
            onKeychainError?(err)
        } catch {
            onKeychainError?(OGSSdkError.validation("KEYCHAIN_DELETE_FAILED: \(error.localizedDescription)"))
        }
    }

    public func clearThrowing() throws {
        lock.lock()
        defer { lock.unlock() }
        cachedSession = nil
        do {
            try Self.deleteFromKeychain(service: service, account: account, ops: keychainOps)
            _lastKeychainStatus = 0
        } catch let err as OGSSdkError {
            _lastKeychainStatus = Self.extractStatus(from: err) ?? -1
            throw err
        }
    }

    private static func extractStatus(from err: OGSSdkError) -> Int32? {
        guard let msg = err.errorDescription,
              let range = msg.range(of: "OSStatus ") else { return nil }
        let suffix = msg[range.upperBound...].prefix { $0 == "-" || $0.isNumber }
        return Int32(suffix)
    }

    private static func writeToKeychain(
        _ session: OGSSession,
        service: String,
        account: String,
        ops: OGSKeychainOperations
    ) throws {
        #if canImport(Security)
        let data = try JSONEncoder().encode(session)
        let matchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any
        ]
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let updateStatus = ops.update(matchQuery, updateAttrs)
        if updateStatus == Int32(errSecSuccess) {
            return
        }
        if updateStatus != Int32(errSecItemNotFound) {
            throw OGSSdkError.validation(
                "KEYCHAIN_WRITE_FAILED: SecItemUpdate failed with OSStatus \(updateStatus)."
            )
        }
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecValueData as String: data
        ]
        let addStatus = ops.add(addQuery)
        guard addStatus == Int32(errSecSuccess) else {
            throw OGSSdkError.validation(
                "KEYCHAIN_WRITE_FAILED: SecItemAdd failed with OSStatus \(addStatus)."
            )
        }
        #endif
    }

    private static func readFromKeychain(
        service: String,
        account: String,
        ops: OGSKeychainOperations
    ) -> OGSSession? {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        let (status, result) = ops.copyMatching(query)
        guard status == Int32(errSecSuccess), let data = result as? Data else {
            return nil
        }
        return try? JSONDecoder().decode(OGSSession.self, from: data)
        #else
        return nil
        #endif
    }

    private static func deleteFromKeychain(
        service: String,
        account: String,
        ops: OGSKeychainOperations
    ) throws {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any
        ]
        let status = ops.delete(query)
        guard status == Int32(errSecSuccess) || status == Int32(errSecItemNotFound) else {
            throw OGSSdkError.validation(
                "KEYCHAIN_DELETE_FAILED: SecItemDelete failed with OSStatus \(status)."
            )
        }
        #endif
    }
}

// MARK: - Native ALTCHA SHA-256 PoW Solver (Zero WebView, Zero Third-Party Deps)

public enum OGSAltchaSolver {
    /// Solves an ALTCHA SHA-256 Proof-of-Work challenge natively using CryptoKit SHA-256
    /// and returns the base64-encoded JSON payload string.
    public static func solve(_ challenge: OGSAltchaChallenge) throws -> (token: String, payload: OGSAltchaPayload) {
        guard challenge.algorithm == "SHA-256" else {
            throw OGSSdkError.validation("Unsupported ALTCHA algorithm '\(challenge.algorithm)'.")
        }
        guard !challenge.challenge.isEmpty, !challenge.salt.isEmpty, !challenge.signature.isEmpty else {
            throw OGSSdkError.validation("ALTCHA challenge missing required fields.")
        }
        let target = challenge.challenge.lowercased()
        let maxNum = max(Int64(0), challenge.maxnumber)

        for n in Int64(0)...maxNum {
            let candidate = "\(challenge.salt)\(n)"
            let digest = SHA256.hash(data: Data(candidate.utf8))
            let hex = digest.map { String(format: "%02x", $0) }.joined()
            if hex == target {
                let payload = OGSAltchaPayload(
                    algorithm: "SHA-256",
                    challenge: challenge.challenge,
                    number: n,
                    salt: challenge.salt,
                    signature: challenge.signature
                )
                let encoded = try JSONEncoder().encode(payload)
                return (encoded.base64EncodedString(), payload)
            }
        }
        throw OGSSdkError.validation("Failed to solve ALTCHA challenge within maxnumber=\(maxNum).")
    }
}

// MARK: - Trusted Device ES256 P-256 Keychain / CryptoKit Signer

public final class OGSTrustedDeviceCrypto: @unchecked Sendable {
    private let lock = NSLock()
    public let useKeychain: Bool
    private let keyTagPrefix: String
    private let keychainOps: OGSKeychainOperations
    private var memoryKeys: [String: P256.Signing.PrivateKey] = [:]
    private var _lastKeychainStatus: Int32 = 0

    public var lastKeychainStatus: Int32 {
        lock.withLock { _lastKeychainStatus }
    }

    public init(
        useKeychain: Bool = true,
        keyTagPrefix: String = "com.ogsstudio.ogsdk.trusted_device.",
        keychainOps: OGSKeychainOperations = .live
    ) {
        self.useKeychain = useKeychain
        self.keyTagPrefix = keyTagPrefix
        self.keychainOps = keychainOps
    }

    public static func canonicalDeviceProofMessage(
        nonce: String,
        timestampUnixSec: Int64,
        tenantId: String,
        deviceId: String
    ) -> String {
        "\(nonce)|\(timestampUnixSec)|\(tenantId)|\(deviceId)"
    }

    public func getOrCreatePublicKeyJwk(deviceId: String) throws -> OGSEcP256PublicKeyJwk {
        guard (8...128).contains(deviceId.count) else {
            throw OGSSdkError.validation("device_id must be between 8 and 128 characters.")
        }
        if useKeychain {
            #if canImport(Security)
            let secKey = try loadOrCreateSecKey(deviceId: deviceId)
            guard let pubKey = SecKeyCopyPublicKey(secKey),
                  let external = SecKeyCopyExternalRepresentation(pubKey, nil) as Data?,
                  external.count == 65, external[0] == 0x04 else {
                throw OGSSdkError.validation(
                    "DEVICE_KEYCHAIN_UNAVAILABLE: Failed to export P-256 public key from Keychain."
                )
            }
            let x = Self.base64UrlEncode(external.subdata(in: 1..<33))
            let y = Self.base64UrlEncode(external.subdata(in: 33..<65))
            return OGSEcP256PublicKeyJwk(x: x, y: y)
            #else
            throw OGSSdkError.validation(
                "DEVICE_KEYCHAIN_UNAVAILABLE: Apple Security framework unavailable on this platform."
            )
            #endif
        }
        let priv = getOrCreateMemoryKey(deviceId: deviceId)
        let raw = priv.publicKey.x963Representation
        guard raw.count == 65, raw[0] == 0x04 else {
            throw OGSSdkError.validation("Unexpected P-256 public key representation.")
        }
        let x = Self.base64UrlEncode(raw.subdata(in: 1..<33))
        let y = Self.base64UrlEncode(raw.subdata(in: 33..<65))
        return OGSEcP256PublicKeyJwk(x: x, y: y)
    }

    /// Signs "<nonce>|<timestamp>|<tenant_id>|<device_id>" with ECDSA P-256 SHA-256
    /// and returns "<device_id>.<timestamp>.<nonce>.<sig_b64url>".
    public func signDeviceProof(
        nonce: String,
        tenantId: String,
        deviceId: String,
        timestampUnixSec: Int64
    ) throws -> String {
        guard (8...128).contains(nonce.count) else {
            throw OGSSdkError.validation("Device proof nonce must be between 8 and 128 characters.")
        }
        guard !tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for signDeviceProof.")
        }
        let canonical = Self.canonicalDeviceProofMessage(
            nonce: nonce,
            timestampUnixSec: timestampUnixSec,
            tenantId: tenantId,
            deviceId: deviceId
        )
        let messageData = Data(canonical.utf8)

        if useKeychain {
            #if canImport(Security)
            guard let secKey = try loadSecKey(deviceId: deviceId) else {
                throw OGSSdkError.validation("No trusted device keypair found for '\(deviceId)'. Call trustDevice() first.")
            }
            var error: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(
                secKey,
                .ecdsaSignatureMessageX962SHA256,
                messageData as CFData,
                &error
            ) as Data? else {
                let reason = (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "unknown error"
                throw OGSSdkError.validation("DEVICE_KEYCHAIN_UNAVAILABLE: SecKeyCreateSignature failed: \(reason)")
            }
            return "\(deviceId).\(timestampUnixSec).\(nonce).\(Self.base64UrlEncode(sig))"
            #else
            throw OGSSdkError.validation(
                "DEVICE_KEYCHAIN_UNAVAILABLE: Apple Security framework unavailable on this platform."
            )
            #endif
        }

        let priv: P256.Signing.PrivateKey? = lock.withLock { memoryKeys[deviceId] }
        guard let priv else {
            throw OGSSdkError.validation("No trusted device keypair found for '\(deviceId)'. Call trustDevice() first.")
        }
        let sig = try priv.signature(for: messageData)
        return "\(deviceId).\(timestampUnixSec).\(nonce).\(Self.base64UrlEncode(sig.rawRepresentation))"
    }

    public func deleteKey(deviceId: String) {
        _ = try? deleteKeyThrowing(deviceId: deviceId)
    }

    public func deleteKeyThrowing(deviceId: String) throws {
        lock.lock()
        memoryKeys.removeValue(forKey: deviceId)
        lock.unlock()
        #if canImport(Security)
        if useKeychain {
            let tag = Data("\(keyTagPrefix)\(deviceId)".utf8)
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tag,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
            ]
            let status = keychainOps.delete(query)
            lock.withLock { _lastKeychainStatus = status }
            guard status == Int32(errSecSuccess) || status == Int32(errSecItemNotFound) else {
                throw OGSSdkError.validation(
                    "DEVICE_KEYCHAIN_UNAVAILABLE: SecItemDelete failed with OSStatus \(status)."
                )
            }
        }
        #endif
    }

    private func getOrCreateMemoryKey(deviceId: String) -> P256.Signing.PrivateKey {
        lock.lock()
        defer { lock.unlock() }
        if let existing = memoryKeys[deviceId] {
            return existing
        }
        let fresh = P256.Signing.PrivateKey()
        memoryKeys[deviceId] = fresh
        return fresh
    }

    #if canImport(Security)
    private func loadSecKey(deviceId: String) throws -> SecKey? {
        let tag = Data("\(keyTagPrefix)\(deviceId)".utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        let (status, item) = keychainOps.copyMatching(query)
        lock.withLock { _lastKeychainStatus = status }
        if status == Int32(errSecItemNotFound) {
            return nil
        }
        guard status == Int32(errSecSuccess), let item else {
            throw OGSSdkError.validation(
                "DEVICE_KEYCHAIN_UNAVAILABLE: SecItemCopyMatching failed with OSStatus \(status)."
            )
        }
        return (item as! SecKey)
    }

    private func loadOrCreateSecKey(deviceId: String) throws -> SecKey {
        if let existing = try loadSecKey(deviceId: deviceId) {
            return existing
        }
        let tag = Data("\(keyTagPrefix)\(deviceId)".utf8)
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any
            ]
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            let reason = (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "unknown error"
            throw OGSSdkError.validation(
                "DEVICE_KEYCHAIN_UNAVAILABLE: SecKeyCreateRandomKey failed for trusted device: \(reason)"
            )
        }
        return key
    }
    #endif

    public static func base64UrlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

// MARK: - Native Passkey Provider Hook (AuthenticationServices)

public protocol OGSPasskeyProvider: Sendable {
    func createPasskeyCredential(
        relyingPartyIdentifier: String,
        challenge: Data,
        userName: String,
        userID: Data
    ) async throws -> [String: OGSJSONValue]

    func assertPasskeyCredential(
        relyingPartyIdentifier: String,
        challenge: Data
    ) async throws -> [String: OGSJSONValue]
}

#if canImport(AuthenticationServices)
@available(iOS 16.0, macOS 13.0, *)
public final class OGSApplePasskeyRequestFactory: Sendable {
    public init() {}

    public func makeRegistrationRequest(
        relyingPartyIdentifier: String,
        challenge: Data,
        name: String,
        userID: Data
    ) -> ASAuthorizationPlatformPublicKeyCredentialRegistrationRequest {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
            relyingPartyIdentifier: relyingPartyIdentifier
        )
        return provider.createCredentialRegistrationRequest(
            challenge: challenge,
            name: name,
            userID: userID
        )
    }

    public func makeAssertionRequest(
        relyingPartyIdentifier: String,
        challenge: Data
    ) -> ASAuthorizationPlatformPublicKeyCredentialAssertionRequest {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
            relyingPartyIdentifier: relyingPartyIdentifier
        )
        return provider.createCredentialAssertionRequest(challenge: challenge)
    }
}
#endif

// MARK: - LiveOps Callbacks & Non-Sensitive Config Disk Cache

public struct OGSMaintenanceInfo: Sendable, Equatable {
    public let maintenance: Bool
    public let configHash: String
    public let message: String?

    public init(maintenance: Bool, configHash: String, message: String? = nil) {
        self.maintenance = maintenance
        self.configHash = configHash
        self.message = message
    }
}

public protocol OGSConfigCacheStore: Sendable {
    func load(key: String) -> Data?
    func save(key: String, data: Data)
    func remove(key: String)
}

/// Non-sensitive disk cache for Runtime Config & Feature Flags only (NEVER stores tokens/secrets).
public final class OGSUserDefaultsConfigCacheStore: OGSConfigCacheStore, @unchecked Sendable {
    private let defaults: UserDefaults
    private let prefix: String

    public init(defaults: UserDefaults = .standard, prefix: String = "ogs_cfg_cache_") {
        self.defaults = defaults
        self.prefix = prefix
    }

    public func load(key: String) -> Data? {
        defaults.data(forKey: prefix + key)
    }

    public func save(key: String, data: Data) {
        defaults.set(data, forKey: prefix + key)
    }

    public func remove(key: String) {
        defaults.removeObject(forKey: prefix + key)
    }
}

// MARK: - Lightweight Zero-PII Telemetry & Error Hook

public struct OGSTelemetryEvent: Sendable, Codable, Equatable {
    internal let queueId: UUID
    public let event: String
    public let timestampMs: Int64
    public let appId: String
    public let buildProfile: String
    public let props: [String: OGSJSONValue]

    public init(
        event: String,
        timestampMs: Int64,
        appId: String,
        buildProfile: String,
        props: [String: OGSJSONValue]
    ) {
        self.queueId = UUID()
        self.event = event
        self.timestampMs = timestampMs
        self.appId = appId
        self.buildProfile = buildProfile
        self.props = props
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.queueId = UUID()
        self.event = try container.decode(String.self, forKey: .event)
        self.timestampMs = try container.decode(Int64.self, forKey: .timestampMs)
        self.appId = try container.decode(String.self, forKey: .appId)
        self.buildProfile = try container.decode(String.self, forKey: .buildProfile)
        self.props = try container.decode([String: OGSJSONValue].self, forKey: .props)
    }

    public static func == (lhs: OGSTelemetryEvent, rhs: OGSTelemetryEvent) -> Bool {
        lhs.event == rhs.event
            && lhs.timestampMs == rhs.timestampMs
            && lhs.appId == rhs.appId
            && lhs.buildProfile == rhs.buildProfile
            && lhs.props == rhs.props
    }

    enum CodingKeys: String, CodingKey {
        case event
        case timestampMs = "timestamp_ms"
        case appId = "app_id"
        case buildProfile = "build_profile"
        case props
    }
}

public struct OGSErrorReport: Sendable, Equatable {
    public let code: String
    public let message: String
    public let httpStatus: Int
    public let context: [String: OGSJSONValue]
    public let timestampMs: Int64
}

public final class OGSTelemetryClient: @unchecked Sendable {
    private static let eventNamePattern = "^[a-zA-Z0-9._:-]{1,64}$"
    private static let sensitiveKeyPattern =
        "(?i)(token|secret|password|passwd|otp|phone|email|authorization|cookie|credential|private_key|init_data|recovery_code|step_up|api_key|app_key|jwt|session|(?:^|[._-])ip(?:$|[._-])|(?:client|remote|user|source|src|peer)_?ip|ip_?addr(?:ess)?)"
    private static let phoneValuePattern = "^\\+[1-9][0-9]{6,14}$"

    private let appId: String
    private let buildProfile: String
    private let maxQueueSize: Int
    private let batchSize: Int
    private let lock = NSLock()
    private var queue: [OGSTelemetryEvent] = []
    private var errorHandlers: [@Sendable (OGSErrorReport) -> Void] = []
    private var flushHandler: (@Sendable ([OGSTelemetryEvent]) async throws -> Void)?

    public init(
        appId: String,
        buildProfile: String,
        maxQueueSize: Int = 200,
        batchSize: Int = 20,
        onFlush: (@Sendable ([OGSTelemetryEvent]) async throws -> Void)? = nil
    ) {
        self.appId = appId
        self.buildProfile = buildProfile
        self.maxQueueSize = max(1, maxQueueSize)
        self.batchSize = max(1, batchSize)
        self.flushHandler = onFlush
    }

    @discardableResult
    public func track(_ event: String, props: [String: OGSJSONValue] = [:]) -> OGSTelemetryEvent? {
        guard !event.unicodeScalars.contains(where: { $0.value == 0 }) else {
            return nil
        }
        let cleanName = event.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty,
              cleanName.range(of: Self.eventNamePattern, options: .regularExpression) != nil else {
            return nil
        }
        if Self.containsNulByte(props) {
            return nil
        }
        let redacted = Self.redactDictionary(props)
        if Self.containsNulByte(redacted) {
            return nil
        }
        let entry = OGSTelemetryEvent(
            event: cleanName,
            timestampMs: Int64(Date().timeIntervalSince1970 * 1000),
            appId: appId,
            buildProfile: buildProfile,
            props: redacted
        )
        lock.lock()
        if queue.count >= maxQueueSize {
            queue.removeFirst()
        }
        queue.append(entry)
        lock.unlock()
        return entry
    }

    private static func containsNulByte(_ dict: [String: OGSJSONValue], depth: Int = 0) -> Bool {
        guard depth <= 8 else { return false }
        for (k, v) in dict {
            if k.unicodeScalars.contains(where: { $0.value == 0 }) || containsNulByte(v, depth: depth + 1) {
                return true
            }
        }
        return false
    }

    private static func containsNulByte(_ value: OGSJSONValue, depth: Int = 0) -> Bool {
        guard depth <= 8 else { return false }
        switch value {
        case .string(let s):
            return s.unicodeScalars.contains(where: { $0.value == 0 })
        case .array(let arr):
            return arr.contains { containsNulByte($0, depth: depth + 1) }
        case .object(let obj):
            return containsNulByte(obj, depth: depth + 1)
        case .bool, .int, .double, .null:
            return false
        }
    }

    public func pendingCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return queue.count
    }

    public func takeBatch(maxCount: Int = 50) -> [OGSTelemetryEvent] {
        lock.withLock {
            let cap = max(1, min(maxCount, 50))
            let count = min(cap, queue.count)
            let taken = Array(queue.prefix(count))
            queue.removeFirst(count)
            return taken
        }
    }

    public func requeueFront(_ events: [OGSTelemetryEvent]) {
        guard !events.isEmpty else { return }
        lock.withLock {
            let available = max(0, maxQueueSize - queue.count)
            if available > 0 {
                queue.insert(contentsOf: events.prefix(available), at: 0)
            }
        }
    }

    public func flush() async -> [OGSTelemetryEvent] {
        let (batch, handler): ([OGSTelemetryEvent], (@Sendable ([OGSTelemetryEvent]) async throws -> Void)?) = lock.withLock {
            let count = min(batchSize, queue.count)
            let taken = Array(queue.prefix(count))
            queue.removeFirst(count)
            return (taken, flushHandler)
        }

        guard !batch.isEmpty else { return [] }
        if let handler {
            do {
                try await handler(batch)
            } catch {
                lock.withLock {
                    let available = max(0, maxQueueSize - queue.count)
                    if available > 0 {
                        queue.insert(contentsOf: batch.prefix(available), at: 0)
                    }
                }
                return []
            }
        }
        return batch
    }

    public func onError(_ handler: @escaping @Sendable (OGSErrorReport) -> Void) {
        lock.lock()
        errorHandlers.append(handler)
        lock.unlock()
    }

    @discardableResult
    public func reportError(_ error: Error, context: [String: OGSJSONValue] = [:]) -> OGSErrorReport {
        let code: String
        let status: Int
        if let sdkErr = error as? OGSSdkError {
            code = sdkErr.errorCode
            if case .api(let p) = sdkErr { status = p.httpStatus }
            else if case .stepUpRequired = sdkErr { status = 428 }
            else if case .captchaRequired = sdkErr { status = 403 }
            else { status = 0 }
        } else {
            code = "OGS_UNEXPECTED_ERROR"
            status = 0
        }
        let safeCtx = Self.redactDictionary(context)
        let report = OGSErrorReport(
            code: code,
            message: Self.redactString(error.localizedDescription),
            httpStatus: status,
            context: safeCtx,
            timestampMs: Int64(Date().timeIntervalSince1970 * 1000)
        )
        var eventProps = safeCtx
        eventProps["code"] = .string(code)
        eventProps["http_status"] = .int(status)
        _ = track("sdk_error", props: eventProps)

        let handlers: [@Sendable (OGSErrorReport) -> Void] = lock.withLock { errorHandlers }
        for h in handlers {
            h(report)
        }
        return report
    }

    public static func redactDictionary(_ input: [String: OGSJSONValue]) -> [String: OGSJSONValue] {
        var out: [String: OGSJSONValue] = [:]
        for (k, v) in input {
            if k.range(of: sensitiveKeyPattern, options: .regularExpression) != nil {
                out[k] = .string("[REDACTED]")
            } else {
                out[k] = redactValue(v)
            }
        }
        return out
    }

    private static func redactValue(_ v: OGSJSONValue) -> OGSJSONValue {
        switch v {
        case .string(let s): return .string(redactString(s))
        case .object(let o): return .object(redactDictionary(o))
        case .array(let a): return .array(a.prefix(32).map { redactValue($0) })
        default: return v
        }
    }

    private static func redactString(_ s: String) -> String {
        let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("Bearer ") ||
            trimmed.range(of: phoneValuePattern, options: .regularExpression) != nil ||
            (trimmed.hasPrefix("eyJ") && trimmed.split(separator: ".").count == 3) {
            return "[REDACTED]"
        }
        return String(s.prefix(256))
    }
}
