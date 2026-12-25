import Foundation

// MARK: - Core Configuration & Compatibility

public struct OgsInitConfig: Sendable {
    public let baseUrl: String
    public let appId: String
    public let appKey: String
    public let tenantId: String
    public let tenantHint: String
    public let locale: String
    public let version: String
    public let initialBundleVersion: String?
    public let allowInsecureLocalhost: Bool

    public init(
        baseUrl: String = "https://api.ogs.example.com",
        appId: String,
        appKey: String = "",
        tenantId: String = "",
        tenantHint: String = "",
        locale: String = "en",
        version: String,
        initialBundleVersion: String? = nil,
        allowInsecureLocalhost: Bool = false
    ) {
        self.baseUrl = baseUrl
        self.appId = appId
        self.appKey = appKey
        self.tenantId = tenantId
        self.tenantHint = tenantHint
        self.locale = locale
        self.version = version
        self.initialBundleVersion = initialBundleVersion
        self.allowInsecureLocalhost = allowInsecureLocalhost
    }
}

@objc public final class OGSConfig: NSObject, Sendable {
    @objc public let baseUrl: String
    @objc public let appId: String
    @objc public let appKey: String
    @objc public let tenantId: String
    @objc public let tenantHint: String
    @objc public let locale: String
    @objc public let version: String
    @objc public let initialBundleVersion: String?
    @objc public let allowInsecureLocalhost: Bool
    @objc public let timeoutSeconds: TimeInterval
    @objc public let otaPublicKeys: [String: String]
    @objc public let otaDefaultPublicKeyB64: String?
    @objc public let otaWatchdogTimeoutSeconds: TimeInterval
    public let otaStateStore: OGSOTAStateStore?
    @objc public let deviceId: String?
    @objc public let proactiveRefreshThresholdSeconds: TimeInterval
    @objc public let maxSafeRetries: Int
    public let configCacheStore: OGSConfigCacheStore?
    public let uptimeProvider: (@Sendable () -> TimeInterval)?
    public let trustedDeviceCrypto: OGSTrustedDeviceCrypto?
    @objc public let gameSlug: String
    public let lobbyCacheStore: OGSLobbyCacheStore?

    public init(
        baseUrl: String,
        appId: String,
        appKey: String = "",
        tenantId: String = "",
        tenantHint: String = "",
        locale: String = "en",
        version: String,
        initialBundleVersion: String? = nil,
        allowInsecureLocalhost: Bool = false,
        timeoutSeconds: TimeInterval = 10.0,
        otaPublicKeys: [String: String] = [:],
        otaDefaultPublicKeyB64: String? = nil,
        otaWatchdogTimeoutSeconds: TimeInterval = OGSOTAWatchdog.defaultTimeoutSeconds,
        otaStateStore: OGSOTAStateStore? = nil,
        deviceId: String? = nil,
        proactiveRefreshThresholdSeconds: TimeInterval = 60.0,
        maxSafeRetries: Int = 2,
        configCacheStore: OGSConfigCacheStore? = nil,
        uptimeProvider: (@Sendable () -> TimeInterval)? = nil,
        trustedDeviceCrypto: OGSTrustedDeviceCrypto? = nil,
        gameSlug: String = "",
        lobbyCacheStore: OGSLobbyCacheStore? = nil
    ) {
        self.baseUrl = baseUrl
        self.appId = appId
        self.appKey = appKey
        self.tenantId = tenantId
        self.tenantHint = tenantHint
        self.locale = locale
        self.version = version
        self.initialBundleVersion = initialBundleVersion
        self.allowInsecureLocalhost = allowInsecureLocalhost
        self.timeoutSeconds = timeoutSeconds
        self.otaPublicKeys = otaPublicKeys
        self.otaDefaultPublicKeyB64 = otaDefaultPublicKeyB64
        self.otaWatchdogTimeoutSeconds = otaWatchdogTimeoutSeconds
        self.otaStateStore = otaStateStore
        self.deviceId = deviceId
        self.proactiveRefreshThresholdSeconds = proactiveRefreshThresholdSeconds
        self.maxSafeRetries = max(0, min(5, maxSafeRetries))
        self.configCacheStore = configCacheStore
        self.uptimeProvider = uptimeProvider
        self.trustedDeviceCrypto = trustedDeviceCrypto
        self.gameSlug = gameSlug
        self.lobbyCacheStore = lobbyCacheStore
        super.init()
    }

    @objc public convenience init(
        baseUrl: String,
        appId: String,
        appKey: String,
        tenantId: String,
        version: String
    ) {
        self.init(
            baseUrl: baseUrl,
            appId: appId,
            appKey: appKey,
            tenantId: tenantId,
            tenantHint: "",
            locale: "en",
            version: version
        )
    }

    @objc public convenience init(
        baseUrl: String,
        appId: String,
        appKey: String,
        tenantId: String,
        tenantHint: String,
        locale: String,
        version: String,
        initialBundleVersion: String?,
        allowInsecureLocalhost: Bool,
        timeoutSeconds: TimeInterval,
        otaPublicKeys: [String: String],
        otaDefaultPublicKeyB64: String?,
        otaWatchdogTimeoutSeconds: TimeInterval
    ) {
        self.init(
            baseUrl: baseUrl,
            appId: appId,
            appKey: appKey,
            tenantId: tenantId,
            tenantHint: tenantHint,
            locale: locale,
            version: version,
            initialBundleVersion: initialBundleVersion,
            allowInsecureLocalhost: allowInsecureLocalhost,
            timeoutSeconds: timeoutSeconds,
            otaPublicKeys: otaPublicKeys,
            otaDefaultPublicKeyB64: otaDefaultPublicKeyB64,
            otaWatchdogTimeoutSeconds: otaWatchdogTimeoutSeconds,
            otaStateStore: nil
        )
    }
}

public protocol OgsBillingAdapter: Sendable {
    var buildProfile: String { get }
    var allowedProviders: [String] { get }
    var allowedOtaBundleTypes: [String] { get }
}

public extension OgsBillingAdapter {
    var allowedOtaBundleTypes: [String] {
        OGSOTACanonical.storeSafeBundleTypes
    }
}

@objc public protocol OGSObjCBillingAdapter: AnyObject {
    var buildProfile: String { get }
    var allowedProviders: [String] { get }
}

// MARK: - Strict URL & Store URL Validator

public enum OGSURLValidator {
    private static let allowedLocalhostHosts: Set<String> = ["localhost", "127.0.0.1", "::1"]
    private static let storeSafeAllowedStoreHosts: Set<String> = ["apps.apple.com", "itunes.apple.com", "play.google.com"]

    /// Strips all trailing ASCII '/' characters from a base URL string.
    public static func stripTrailingSlashes(_ value: String) -> String {
        var trimmed = value
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        return trimmed
    }

    /// Validates an API or bundle URL strictly via `URLComponents`.
    /// Rejects cleartext HTTP (including `http://localhost.evil.com`), embedded credentials, and empty hosts.
    /// Permits `http://localhost` / `http://127.0.0.1` / `http://[::1]` ONLY when `allowInsecureLocalhost == true`.
    @discardableResult
    public static func validateHTTPSURL(
        _ urlString: String,
        allowInsecureLocalhost: Bool = false,
        context: String = "URL"
    ) throws -> URLComponents {
        guard !urlString.isEmpty,
              !urlString.utf8.contains(where: { $0 <= 0x20 || $0 == 0x7F }),
              let components = URLComponents(string: urlString),
              let scheme = components.scheme?.lowercased(),
              let rawHost = components.host,
              !rawHost.isEmpty else {
            throw OGSSdkError.validation("Invalid \(context) '\(urlString)': malformed URL.")
        }
        guard components.user == nil && components.password == nil else {
            throw OGSSdkError.validation("Invalid \(context) '\(urlString)': credentials in URL are forbidden.")
        }
        let host = rawHost.lowercased()
        if scheme == "https" {
            return components
        }
        if scheme == "http" && allowInsecureLocalhost && allowedLocalhostHosts.contains(host) {
            return components
        }
        throw OGSSdkError.validation("\(context) must use https:// (got '\(urlString)').")
    }

    /// Validates a force_store_update `store_url`.
    /// Under `STORE_SAFE`, strictly permits only `https://apps.apple.com/...`, `https://play.google.com/...`,
    /// or `market:` deep links (e.g. `market://details?id=...`).
    public static func validateStoreURL(
        _ urlString: String,
        buildProfile: String,
        allowInsecureLocalhost: Bool = false
    ) throws {
        guard !urlString.isEmpty,
              !urlString.utf8.contains(where: { $0 <= 0x20 || $0 == 0x7F }),
              let components = URLComponents(string: urlString),
              let scheme = components.scheme?.lowercased() else {
            throw OGSSdkError.validation("Invalid store_url '\(urlString)'.")
        }
        guard components.user == nil && components.password == nil else {
            throw OGSSdkError.validation("store_url must not contain credentials: '\(urlString)'.")
        }

        if buildProfile == "STORE_SAFE" {
            if scheme == "market" {
                let hasTarget = !(components.host ?? "").isEmpty || !components.path.isEmpty
                guard hasTarget else {
                    throw OGSSdkError.policyDenied("Invalid market: store_url '\(urlString)'.")
                }
                return
            }
            guard scheme == "https",
                  let host = components.host?.lowercased(),
                  storeSafeAllowedStoreHosts.contains(host) else {
                throw OGSSdkError.policyDenied(
                    "STORE_SAFE store_url must use https://apps.apple.com, https://itunes.apple.com, https://play.google.com, or market: (got '\(urlString)')."
                )
            }
            return
        }

        if scheme == "market" {
            let hasTarget = !(components.host ?? "").isEmpty || !components.path.isEmpty
            guard hasTarget else {
                throw OGSSdkError.validation("Invalid market: store_url '\(urlString)'.")
            }
            return
        }
        _ = try validateHTTPSURL(
            urlString,
            allowInsecureLocalhost: allowInsecureLocalhost,
            context: "store_url"
        )
    }

    /// Percent-encodes a single URL path segment using RFC 3986 unreserved characters only
    /// (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) so `/`, `?`, `#`, `%`, etc. cannot alter path routing.
    public static func percentEncodePathSegment(_ segment: String) -> String {
        var encoded = ""
        encoded.reserveCapacity(segment.utf8.count)
        for byte in segment.utf8 {
            let isUnreserved = (byte >= 0x41 && byte <= 0x5A)
                || (byte >= 0x61 && byte <= 0x7A)
                || (byte >= 0x30 && byte <= 0x39)
                || byte == 0x2D // -
                || byte == 0x2E // .
                || byte == 0x5F // _
                || byte == 0x7E // ~
            if isUnreserved {
                encoded.append(Character(UnicodeScalar(byte)))
            } else {
                encoded.append(String(format: "%%%02X", byte))
            }
        }
        return encoded
    }
}

// MARK: - Canonical Decimal Amount (Money String)

@objc public final class OGSDecimalAmount: NSObject, Sendable {
    @objc public static let canonicalPattern = "^(0|[1-9][0-9]*)(\\.[0-9]{1,8})?$"

    @objc public let rawValue: String

    @objc public static func isValid(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }
        return value.range(of: canonicalPattern, options: .regularExpression) != nil
    }

    public init(rawValue: String) throws {
        guard Self.isValid(rawValue) else {
            throw OGSSdkError.validation("Invalid decimal string '\(rawValue)': expected non-negative decimal with scale <= 8.")
        }
        self.rawValue = rawValue
        super.init()
    }

    @objc public static func parse(_ value: String) throws -> OGSDecimalAmount {
        try OGSDecimalAmount(rawValue: value)
    }

    public override func isEqual(_ object: Any?) -> Bool {
        guard let other = object as? OGSDecimalAmount else { return false }
        return rawValue == other.rawValue
    }

    public override var hash: Int { rawValue.hashValue }
}

// MARK: - Structured Error Model (RFC 7807 + OGS ErrorResponse)

public struct OGSApiErrorPayload: Sendable, Equatable {
    public let httpStatus: Int
    public let code: String
    public let message: String
    public let requestId: String?
    public let type: String?
    public let title: String?
    public let detail: String?
    public let instance: String?

    public var isRetryable: Bool {
        httpStatus == 429 || (500...599).contains(httpStatus)
    }

    public init(
        httpStatus: Int,
        code: String,
        message: String,
        requestId: String? = nil,
        type: String? = nil,
        title: String? = nil,
        detail: String? = nil,
        instance: String? = nil
    ) {
        self.httpStatus = httpStatus
        self.code = code
        self.message = message
        self.requestId = requestId
        self.type = type
        self.title = title
        self.detail = detail
        self.instance = instance
    }
}

public struct OGSSaveRevisionConflictError: Sendable, Equatable, Codable {
    public let code: String
    public let message: String
    public let current: OGSCloudSaveSlot?
    public let requestId: String?

    enum CodingKeys: String, CodingKey {
        case code
        case message
        case current
        case requestId = "request_id"
    }

    public init(
        code: String = "SAVE_REVISION_CONFLICT",
        message: String = "Cloud save expected_revision does not match current server revision.",
        current: OGSCloudSaveSlot? = nil,
        requestId: String? = nil
    ) {
        self.code = code
        self.message = message
        self.current = current
        self.requestId = requestId
    }
}

public enum OGSSdkError: Error, Sendable, Equatable, LocalizedError {
    case validation(String)
    case policyDenied(String)
    case network(String)
    case api(OGSApiErrorPayload)
    case stepUpRequired(OGSStepUpChallenge)
    case captchaRequired(OGSCaptchaChallengeError)
    case saveRevisionConflict(OGSSaveRevisionConflictError)

    public var errorCode: String {
        switch self {
        case .validation(let msg):
            if let colon = msg.firstIndex(of: ":") {
                let prefix = String(msg[..<colon])
                if (prefix.hasPrefix("OTA_") || prefix.hasPrefix("DEVICE_KEYCHAIN_") || prefix.hasPrefix("KEYCHAIN_"))
                    && prefix.allSatisfy({ $0.isUppercase || $0.isNumber || $0 == "_" }) {
                    return prefix
                }
            }
            return "OGS_VALIDATION_ERROR"
        case .policyDenied: return "OGS_POLICY_DENIED"
        case .network: return "OGS_NETWORK_ERROR"
        case .api(let payload): return payload.code
        case .stepUpRequired(let ch): return ch.code
        case .captchaRequired(let ch): return ch.code
        case .saveRevisionConflict(let conflict): return conflict.code
        }
    }

    public var errorDescription: String? {
        switch self {
        case .validation(let msg): return msg
        case .policyDenied(let msg): return msg
        case .network(let msg): return msg
        case .api(let payload): return payload.message
        case .stepUpRequired(let ch): return ch.message
        case .captchaRequired(let ch): return ch.message
        case .saveRevisionConflict(let conflict): return conflict.message
        }
    }

    public func toNSError() -> NSError {
        var userInfo: [String: Any] = [
            NSLocalizedDescriptionKey: errorDescription ?? errorCode,
            "ogs_error_code": errorCode
        ]
        if case .api(let payload) = self {
            userInfo["http_status"] = payload.httpStatus
            if let reqId = payload.requestId {
                userInfo["request_id"] = reqId
            }
        } else if case .stepUpRequired(let ch) = self {
            userInfo["http_status"] = 428
            userInfo["challenge_id"] = ch.challengeId
            userInfo["scope"] = ch.scope
            userInfo["allowed_methods"] = ch.allowedMethods
        } else if case .captchaRequired(let ch) = self {
            userInfo["http_status"] = 403
            userInfo["provider"] = ch.provider
            userInfo["risk_tier"] = ch.riskTier
        } else if case .saveRevisionConflict(let conflict) = self {
            userInfo["http_status"] = 409
            if let reqId = conflict.requestId {
                userInfo["request_id"] = reqId
            }
        }
        let codeInt: Int
        switch self {
        case .validation: codeInt = 1001
        case .policyDenied: codeInt = 1003
        case .network: codeInt = 1004
        case .api(let payload): codeInt = payload.httpStatus
        case .stepUpRequired: codeInt = 428
        case .captchaRequired: codeInt = 403
        case .saveRevisionConflict: codeInt = 409
        }
        return NSError(domain: "com.ogsstudio.sdk", code: codeInt, userInfo: userInfo)
    }
}

// MARK: - Core Models

@objc public final class OGSTargetScope: NSObject, Sendable, Codable {
    @objc public let serverId: String?
    @objc public let roleId: String?
    @objc public let contentRef: String?

    enum CodingKeys: String, CodingKey {
        case serverId = "server_id"
        case roleId = "role_id"
        case contentRef = "content_ref"
    }

    @objc public init(serverId: String? = nil, roleId: String? = nil, contentRef: String? = nil) {
        self.serverId = serverId
        self.roleId = roleId
        self.contentRef = contentRef
        super.init()
    }

    public func validate() throws {
        if let ref = contentRef, ref.count > 64 {
            throw OGSSdkError.validation("target_scope.content_ref exceeds max length 64.")
        }
    }
}

@objc public final class OGSPlayerRole: NSObject, Sendable, Codable {
    @objc public let appId: String
    @objc public let serverId: String
    @objc public let serverName: String
    @objc public let roleId: String
    @objc public let roleName: String
    @objc public let roleLevel: Int
    public let vipLevel: Int?

    enum CodingKeys: String, CodingKey {
        case appId = "app_id"
        case serverId = "server_id"
        case serverName = "server_name"
        case roleId = "role_id"
        case roleName = "role_name"
        case roleLevel = "role_level"
        case vipLevel = "vip_level"
    }

    public init(
        appId: String,
        serverId: String,
        serverName: String,
        roleId: String,
        roleName: String,
        roleLevel: Int,
        vipLevel: Int? = nil
    ) {
        self.appId = appId
        self.serverId = serverId
        self.serverName = serverName
        self.roleId = roleId
        self.roleName = roleName
        self.roleLevel = roleLevel
        self.vipLevel = vipLevel
        super.init()
    }

    @objc public convenience init(
        appId: String,
        serverId: String,
        serverName: String,
        roleId: String,
        roleName: String,
        roleLevel: Int,
        vipLevelNumber: NSNumber?
    ) {
        self.init(
            appId: appId,
            serverId: serverId,
            serverName: serverName,
            roleId: roleId,
            roleName: roleName,
            roleLevel: roleLevel,
            vipLevel: vipLevelNumber?.intValue
        )
    }
}

@objc public final class OGSSession: NSObject, Sendable, Codable {
    @objc public let accessToken: String
    @objc public let refreshToken: String
    @objc public let tokenType: String
    @objc public let expiresIn: Int
    @objc public let openid: String
    @objc public let legacyUid: String?
    @objc public let deviceId: String?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
        case openid
        case legacyUid = "legacy_uid"
        case deviceId = "device_id"
    }

    @objc public init(
        accessToken: String,
        refreshToken: String,
        tokenType: String = "Bearer",
        expiresIn: Int = 900,
        openid: String,
        legacyUid: String? = nil,
        deviceId: String? = nil
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.tokenType = tokenType
        self.expiresIn = expiresIn
        self.openid = openid
        self.legacyUid = legacyUid
        self.deviceId = deviceId
        super.init()
    }

    internal func withDeviceId(_ boundDeviceId: String?) -> OGSSession {
        guard let boundDeviceId, !boundDeviceId.isEmpty, boundDeviceId != deviceId else {
            return self
        }
        return OGSSession(
            accessToken: accessToken,
            refreshToken: refreshToken,
            tokenType: tokenType,
            expiresIn: expiresIn,
            openid: openid,
            legacyUid: legacyUid,
            deviceId: boundDeviceId
        )
    }

    public override var description: String {
        "OGSSession(openid=\(openid), tokenType=\(tokenType), expiresIn=\(expiresIn))"
    }
}

public protocol OGSSessionStore: Sendable {
    func currentSession() -> OGSSession?
    func save(_ session: OGSSession)
    func clear()
}

public final class OGSInMemorySessionStore: OGSSessionStore, @unchecked Sendable {
    private let lock = NSLock()
    private var session: OGSSession?

    public init() {}

    public func currentSession() -> OGSSession? {
        lock.lock()
        defer { lock.unlock() }
        return session
    }

    public func save(_ session: OGSSession) {
        lock.lock()
        defer { lock.unlock() }
        self.session = session
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        session = nil
    }
}

// MARK: - Full Recursive JSON Value (Feature Flags & WebAuthn Payloads)

public enum OGSJSONValue: Sendable, Codable, Equatable {
    case null
    case bool(Bool)
    case int(Int)
    case double(Double)
    case string(String)
    case array([OGSJSONValue])
    case object([String: OGSJSONValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int.self) {
            self = .int(i)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([OGSJSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: OGSJSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let b): try container.encode(b)
        case .int(let i): try container.encode(i)
        case .double(let d): try container.encode(d)
        case .string(let s): try container.encode(s)
        case .array(let arr): try container.encode(arr)
        case .object(let obj): try container.encode(obj)
        }
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var intValue: Int? {
        if case .int(let i) = self { return i }
        return nil
    }

    public var doubleValue: Double? {
        switch self {
        case .double(let d): return d
        case .int(let i): return Double(i)
        default: return nil
        }
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    public var isNull: Bool {
        if case .null = self { return true }
        return false
    }

    public var arrayValue: [OGSJSONValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var objectValue: [String: OGSJSONValue]? {
        if case .object(let o) = self { return o }
        return nil
    }
}

public typealias OGSAnyCodable = OGSJSONValue
public typealias OGSFeatureFlagValue = OGSJSONValue

// MARK: - API Response DTOs (aligned with ogsdk-v1.yaml)

public struct OGSManifestUrls: Sendable, Codable, Equatable {
    public let i18n: String
    public let fonts: String
    public let art: String
    public let audio: String
}

public struct OGSPaymentPolicy: Sendable, Codable, Equatable {
    public let allowedMethods: [String]
    public let walletOwnershipMode: String
}

public struct OGSAdPlacement: Sendable, Codable, Equatable {
    public let placementId: String
    public let network: String
    public let dailyCap: Int
}

public struct OGSRuntimeConfigResponse: Sendable, Codable, Equatable {
    public let tenantId: String
    public let appId: String
    public let configHash: String
    public let buildProfile: String
    public let authMethods: [String]
    public let paymentPolicy: OGSPaymentPolicy
    public let adPlacements: [OGSAdPlacement]
    public let manifestUrls: OGSManifestUrls
    public let maintenance: Bool
    public let minVersion: String
    public let forceUpdate: Bool
    public let featureFlags: [String: OGSFeatureFlagValue]
}

public struct OGSGameManifestFont: Sendable, Codable, Equatable {
    public let family: String
    public let url: String
    public let sha256: String
}

public struct OGSGameManifestSku: Sendable, Codable, Equatable {
    public let skuId: String
    public let currency: String
    public let priceDec: String

    enum CodingKeys: String, CodingKey {
        case skuId = "sku_id"
        case currency
        case priceDec = "price_dec"
    }
}

public struct OGSGameManifestResponse: Sendable, Codable, Equatable {
    public let gameSlug: String
    public let tenantId: String
    public let locale: String
    public let configHash: String
    public let fonts: [OGSGameManifestFont]
    public let i18n: String
    public let art: [String: String]
    public let audio: [String: String]
    public let skus: [OGSGameManifestSku]

    enum CodingKeys: String, CodingKey {
        case gameSlug = "game_slug"
        case tenantId = "tenant_id"
        case locale
        case configHash = "config_hash"
        case fonts
        case i18n
        case art
        case audio
        case skus
    }
}

public struct OGSJwkEd25519: Sendable, Codable, Equatable {
    public let kty: String
    public let crv: String
    public let alg: String
    public let use: String
    public let kid: String
    public let x: String
}

public struct OGSJwksDocument: Sendable, Codable, Equatable {
    public let keys: [OGSJwkEd25519]
}

public struct OGSJwtClaims: Sendable, Codable, Equatable {
    public let iss: String
    public let aud: [String]
    public let sub: String
    public let tenantId: String
    public let appId: String
    public let role: String
    public let sv: Int
    public let isGuest: Bool?
    public let age: Int?
    public let legacyUid: String?
    public let iat: Int
    public let exp: Int

    enum CodingKeys: String, CodingKey {
        case iss, aud, sub, role, sv, age, iat, exp
        case tenantId = "tenant_id"
        case appId = "app_id"
        case isGuest = "is_guest"
        case legacyUid = "legacy_uid"
    }
}

public struct OGSPasskeyBeginResponse: Sendable, Codable, Equatable {
    public let challengeId: String
    public let options: [String: OGSJSONValue]

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case options
    }

    public init(challengeId: String, options: [String: OGSJSONValue]) {
        self.challengeId = challengeId
        self.options = options
    }
}

public struct OGSPasskeyFinishRequest: Sendable, Codable, Equatable {
    public let challengeId: String
    public let tenantId: String?
    public let appId: String?
    public let label: String?
    public let deviceId: String?
    public let credential: [String: OGSJSONValue]

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case tenantId = "tenant_id"
        case appId = "app_id"
        case label
        case deviceId = "device_id"
        case credential
    }

    public init(
        challengeId: String,
        tenantId: String? = nil,
        appId: String? = nil,
        label: String? = nil,
        deviceId: String? = nil,
        credential: [String: OGSJSONValue]
    ) {
        self.challengeId = challengeId
        self.tenantId = tenantId
        self.appId = appId
        self.label = label
        self.deviceId = deviceId
        self.credential = credential
    }
}

public struct OGSPasskeySummary: Sendable, Codable, Equatable {
    public let credentialId: String
    public let label: String
    public let transports: [String]
    public let backupEligible: Bool
    public let backupState: Bool
    public let createdAt: String
    public let lastUsedAt: String?

    enum CodingKeys: String, CodingKey {
        case label, transports
        case credentialId = "credential_id"
        case backupEligible = "backup_eligible"
        case backupState = "backup_state"
        case createdAt = "created_at"
        case lastUsedAt = "last_used_at"
    }
}

public struct OGSCheckoutMethod: Sendable, Codable, Equatable {
    public let provider: String
    public let displayName: String
    public let flowType: String

    enum CodingKeys: String, CodingKey {
        case provider
        case displayName = "display_name"
        case flowType = "flow_type"
    }
}

public struct OGSCheckoutSheetResponse: Sendable, Codable, Equatable {
    public let skuId: String
    public let currency: String
    public let priceDec: String
    public let buildProfile: String
    public let methods: [OGSCheckoutMethod]

    enum CodingKeys: String, CodingKey {
        case currency, methods
        case skuId = "sku_id"
        case priceDec = "price_dec"
        case buildProfile = "build_profile"
    }
}

public struct OGSIapVerifyRequest: Sendable, Codable, Equatable {
    public let provider: String
    public let skuId: String
    public let productId: String
    public let signedTransactionJws: String?
    public let purchaseToken: String?
    public let targetScope: OGSTargetScope?
    public let outOrderNo: String?
    public let extrasParams: String?

    enum CodingKeys: String, CodingKey {
        case provider
        case skuId = "sku_id"
        case productId = "product_id"
        case signedTransactionJws = "signed_transaction_jws"
        case purchaseToken = "purchase_token"
        case targetScope = "target_scope"
        case outOrderNo = "out_order_no"
        case extrasParams = "extras_params"
    }

    public init(
        provider: String,
        skuId: String,
        productId: String,
        signedTransactionJws: String? = nil,
        purchaseToken: String? = nil,
        targetScope: OGSTargetScope? = nil,
        outOrderNo: String? = nil,
        extrasParams: String? = nil
    ) {
        self.provider = provider
        self.skuId = skuId
        self.productId = productId
        self.signedTransactionJws = signedTransactionJws
        self.purchaseToken = purchaseToken
        self.targetScope = targetScope
        self.outOrderNo = outOrderNo
        self.extrasParams = extrasParams
    }
}

public struct OGSBillingOrderResponse: Sendable, Codable, Equatable {
    public let externalOrderId: String
    public let status: String
    public let skuId: String
    public let currency: String
    public let grossFiatDec: String
    public let walletOwnershipMode: String
    public let checkoutUrl: String?

    enum CodingKeys: String, CodingKey {
        case status, currency
        case externalOrderId = "external_order_id"
        case skuId = "sku_id"
        case grossFiatDec = "gross_fiat_dec"
        case walletOwnershipMode = "wallet_ownership_mode"
        case checkoutUrl = "checkout_url"
    }
}

public struct OGSAdIntentResponse: Sendable, Codable, Equatable {
    public let intentId: String
    public let placementId: String
    public let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case intentId = "intent_id"
        case placementId = "placement_id"
        case expiresAt = "expires_at"
    }
}

// MARK: - Contract Validators

public enum OGSContractValidator {
    public static let maxAccessTokenTTLSeconds = 900
    public static let allowedAdNetworks: Set<String> = ["ADMOB", "APPLOVIN_MAX", "IRONSOURCE", "UNITY_ADS"]

    public static func validateGameSlug(_ slug: String) throws {
        guard slug.range(of: "^[a-z0-9-]+$", options: .regularExpression) != nil else {
            throw OGSSdkError.validation("Invalid gameSlug '\(slug)'.")
        }
    }

    public static func validateConfigHash(_ hash: String) throws {
        guard hash.range(of: "^[a-f0-9]{16,64}$", options: .regularExpression) != nil else {
            throw OGSSdkError.validation("Invalid config_hash '\(hash)'.")
        }
    }

    public static func validateCountryCode(_ code: String) throws {
        guard code.range(of: "^[A-Z]{2}$", options: .regularExpression) != nil else {
            throw OGSSdkError.validation("Invalid ISO-3166 country_code '\(code)'.")
        }
    }

    public static func validateIdempotencyKey(_ key: String) throws {
        guard (8...128).contains(key.count) else {
            throw OGSSdkError.validation("Idempotency-Key must be between 8 and 128 characters.")
        }
    }

    public static func validateJwtClaims(_ claims: OGSJwtClaims) throws {
        guard !claims.iss.isEmpty else {
            throw OGSSdkError.validation("JWT claims missing iss.")
        }
        guard !claims.aud.isEmpty else {
            throw OGSSdkError.validation("JWT claims require non-empty aud.")
        }
        guard claims.sub.hasPrefix("ogs_") else {
            throw OGSSdkError.validation("JWT claims sub must start with 'ogs_'.")
        }
        guard !claims.tenantId.isEmpty, !claims.appId.isEmpty, !claims.role.isEmpty else {
            throw OGSSdkError.validation("JWT claims require tenant_id, app_id, and role.")
        }
        guard claims.sv >= 1 else {
            throw OGSSdkError.validation("JWT claims sv must be >= 1.")
        }
        let ttl = claims.exp - claims.iat
        guard ttl > 0 && ttl <= maxAccessTokenTTLSeconds else {
            throw OGSSdkError.validation("JWT claims TTL (\(ttl)s) exceeds maximum 900s.")
        }
    }

    public static func validateGameManifest(_ manifest: OGSGameManifestResponse) throws {
        try validateConfigHash(manifest.configHash)
        for sku in manifest.skus {
            guard OGSDecimalAmount.isValid(sku.priceDec) else {
                throw OGSSdkError.validation("Invalid SKU price_dec '\(sku.priceDec)' for '\(sku.skuId)'.")
            }
        }
    }

    public static func validateAdSsvCallbackJSON(_ jsonObject: [String: Any]) throws {
        guard let network = jsonObject["network"] as? String, allowedAdNetworks.contains(network) else {
            throw OGSSdkError.validation("Unsupported ad network in SSV callback.")
        }
        for key in ["ssv_tx_id", "intent_id", "placement_id", "signature"] {
            guard let val = jsonObject[key] as? String, !val.isEmpty else {
                throw OGSSdkError.validation("Missing required SSV callback field '\(key)'.")
            }
        }
        if let rawReward = jsonObject["reward_amount_dec"] {
            guard let rewardStr = rawReward as? String, OGSDecimalAmount.isValid(rewardStr) else {
                throw OGSSdkError.validation("reward_amount_dec must be a canonical decimal string.")
            }
        }
    }

    public static func mergeConfig3Tier(
        platformDefault: [String: OGSAnyCodable],
        tenantOverride: [String: OGSAnyCodable],
        appChannelOverride: [String: OGSAnyCodable],
        allowPlatformDefaultFallback: Bool
    ) -> [String: OGSAnyCodable] {
        var merged: [String: OGSAnyCodable] = allowPlatformDefaultFallback ? platformDefault : [:]
        for (k, v) in tenantOverride { merged[k] = v }
        for (k, v) in appChannelOverride { merged[k] = v }
        return merged
    }

    public static func filterAllowedProviders(
        configured: [String],
        allowed: [String]
    ) -> [String] {
        let allowedSet = Set(allowed)
        var seen = Set<String>()
        var result: [String] = []
        for provider in configured where allowedSet.contains(provider) && !seen.contains(provider) {
            seen.insert(provider)
            result.append(provider)
        }
        return result
    }
}
