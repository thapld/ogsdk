import Foundation

// MARK: - Touchpoint 1: Runtime Config & Manifest Client

@objc public final class OGSManifestClient: NSObject, @unchecked Sendable {
    private let config: OGSConfig
    private let adapter: OgsBillingAdapter
    private let http: OGSHttpClient
    private let configCacheStore: OGSConfigCacheStore?
    private let cacheKey: String
    private let lock = NSLock()
    private var cachedRuntimeConfig: OGSRuntimeConfigResponse?
    private var maintenanceListeners: [@Sendable (OGSMaintenanceInfo) -> Void] = []
    private var forceUpdateListeners: [@Sendable (String, String) -> Void] = []
    private var killSwitchListeners: [@Sendable (String, String) -> Void] = []

    public init(
        config: OGSConfig,
        adapter: OgsBillingAdapter,
        http: OGSHttpClient,
        configCacheStore: OGSConfigCacheStore? = nil
    ) {
        self.config = config
        self.adapter = adapter
        self.http = http
        self.configCacheStore = configCacheStore ?? config.configCacheStore
        self.cacheKey = "runtime_cfg_\(config.appId)_\(adapter.buildProfile)"
        super.init()
        if let raw = self.configCacheStore?.load(key: self.cacheKey),
           let decoded = try? JSONDecoder().decode(OGSRuntimeConfigResponse.self, from: raw) {
            self.cachedRuntimeConfig = decoded
        }
    }

    public func onMaintenance(_ listener: @escaping @Sendable (OGSMaintenanceInfo) -> Void) {
        lock.withLock { maintenanceListeners.append(listener) }
    }

    public func onForceUpdate(_ listener: @escaping @Sendable (_ minVersion: String, _ storeUrl: String) -> Void) {
        lock.withLock { forceUpdateListeners.append(listener) }
    }

    public func onKillSwitch(_ listener: @escaping @Sendable (_ module: String, _ reason: String) -> Void) {
        lock.withLock { killSwitchListeners.append(listener) }
    }

    public func getCachedRuntimeConfig() -> OGSRuntimeConfigResponse? {
        lock.withLock { cachedRuntimeConfig }
    }

    public func getFlagBool(_ key: String, defaultValue: Bool = false) -> Bool {
        guard let val = lock.withLock({ cachedRuntimeConfig?.featureFlags[key] }) else {
            return defaultValue
        }
        if let b = val.boolValue { return b }
        if let i = val.intValue { return i != 0 }
        if let s = val.stringValue?.lowercased() {
            if s == "true" || s == "1" { return true }
            if s == "false" || s == "0" { return false }
        }
        return defaultValue
    }

    public func getFlagString(_ key: String, defaultValue: String = "") -> String {
        guard let val = lock.withLock({ cachedRuntimeConfig?.featureFlags[key] }) else {
            return defaultValue
        }
        if let s = val.stringValue { return s }
        if let b = val.boolValue { return b ? "true" : "false" }
        if let i = val.intValue { return String(i) }
        return defaultValue
    }

    public func getFlagInt(_ key: String, defaultValue: Int = 0) -> Int {
        guard let val = lock.withLock({ cachedRuntimeConfig?.featureFlags[key] }) else {
            return defaultValue
        }
        if let i = val.intValue { return i }
        if let s = val.stringValue, let parsed = Int(s) { return parsed }
        return defaultValue
    }

    private func persistAndNotifyLiveOps(_ cfg: OGSRuntimeConfigResponse) {
        lock.withLock { cachedRuntimeConfig = cfg }
        if let store = configCacheStore, let encoded = try? JSONEncoder().encode(cfg) {
            store.save(key: cacheKey, data: encoded)
        }
        let (maintListeners, updateListeners, killListeners) = lock.withLock {
            (maintenanceListeners, forceUpdateListeners, killSwitchListeners)
        }
        if cfg.maintenance {
            let info = OGSMaintenanceInfo(
                maintenance: true,
                configHash: cfg.configHash,
                message: cfg.featureFlags["maintenance_message"]?.stringValue
            )
            for l in maintListeners { l(info) }
        }
        if cfg.forceUpdate {
            let storeUrl = cfg.featureFlags["store_url"]?.stringValue ?? ""
            for l in updateListeners { l(cfg.minVersion, storeUrl) }
        }
        for (k, v) in cfg.featureFlags where k.hasPrefix("kill_switch.") {
            let isOn = v.boolValue == true || v.intValue == 1 || v.stringValue?.lowercased() == "true"
            if isOn {
                let mod = String(k.dropFirst("kill_switch.".count))
                let reason = cfg.featureFlags["kill_switch_reason.\(mod)"]?.stringValue ?? "remote_kill_switch"
                for l in killListeners { l(mod, reason) }
            }
        }
    }

    public func fetchRuntimeConfig(
        platform: String = "IOS",
        locale: String? = nil
    ) async throws -> OGSCachedResult<OGSRuntimeConfigResponse> {
        let result: OGSCachedResult<OGSRuntimeConfigResponse> = try await http.getCachedJSON(
            path: "/v1/runtime-config",
            query: [
                "appId": config.appId,
                "tenantHint": config.tenantHint.isEmpty ? nil : config.tenantHint,
                "platform": platform,
                "buildProfile": adapter.buildProfile,
                "version": config.version,
                "locale": locale ?? config.locale
            ]
        )

        let filteredProviders = OGSContractValidator.filterAllowedProviders(
            configured: result.data.paymentPolicy.allowedMethods,
            allowed: adapter.allowedProviders
        )
        let filteredConfig = OGSRuntimeConfigResponse(
            tenantId: result.data.tenantId,
            appId: result.data.appId,
            configHash: result.data.configHash,
            buildProfile: result.data.buildProfile,
            authMethods: result.data.authMethods,
            paymentPolicy: OGSPaymentPolicy(
                allowedMethods: filteredProviders,
                walletOwnershipMode: result.data.paymentPolicy.walletOwnershipMode
            ),
            adPlacements: result.data.adPlacements,
            manifestUrls: result.data.manifestUrls,
            maintenance: result.data.maintenance,
            minVersion: result.data.minVersion,
            forceUpdate: result.data.forceUpdate,
            featureFlags: result.data.featureFlags
        )

        persistAndNotifyLiveOps(filteredConfig)

        return OGSCachedResult(
            data: filteredConfig,
            etag: result.etag,
            configHash: result.configHash,
            notModified: result.notModified
        )
    }

    public func fetchManifest(
        gameSlug: String,
        locale: String? = nil,
        platform: String = "IOS",
        cachedETag: String? = nil
    ) async throws -> OGSCachedResult<OGSGameManifestResponse> {
        try OGSContractValidator.validateGameSlug(gameSlug)
        var extra: [String: String] = [:]
        if let cachedETag, !cachedETag.isEmpty {
            extra["If-None-Match"] = cachedETag
        }
        return try await http.getCachedJSON(
            path: "/v1/manifest/\(gameSlug)",
            query: [
                "tenant": config.tenantHint.isEmpty ? (config.tenantId.isEmpty ? nil : config.tenantId) : config.tenantHint,
                "appId": config.appId,
                "buildProfile": adapter.buildProfile,
                "locale": locale ?? config.locale,
                "platform": platform
            ],
            includeAppKey: true,
            extraHeaders: extra,
            validate: OGSContractValidator.validateGameManifest
        )
    }

    public func fetchGameManifest(
        gameSlug: String,
        cachedETag: String? = nil,
        locale: String? = nil,
        platform: String = "IOS"
    ) async throws -> OGSCachedResult<OGSGameManifestResponse> {
        try await fetchManifest(gameSlug: gameSlug, locale: locale, platform: platform, cachedETag: cachedETag)
    }

    // MARK: - Objective-C Completion-Handler Wrappers

    @objc public func fetchRuntimeConfigJSON(
        platform: String,
        locale: String?,
        completion: @escaping @Sendable (String?, NSError?) -> Void
    ) {
        Task {
            do {
                let res = try await self.fetchRuntimeConfig(platform: platform, locale: locale)
                let data = try JSONEncoder().encode(res.data)
                completion(String(data: data, encoding: .utf8), nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }

    @objc public func fetchManifestJSON(
        gameSlug: String,
        locale: String?,
        platform: String,
        completion: @escaping @Sendable (String?, NSError?) -> Void
    ) {
        Task {
            do {
                let res = try await self.fetchManifest(gameSlug: gameSlug, locale: locale, platform: platform)
                let data = try JSONEncoder().encode(res.data)
                completion(String(data: data, encoding: .utf8), nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }
}

// MARK: - Touchpoint 2: Auth / Identity / Passkey / Player Roles Client

@objc public final class OGSAuthClient: NSObject, Sendable {
    private let config: OGSConfig
    private let http: OGSHttpClient
    private let sessionStore: OGSSessionStore
    public let sessionClock: OGSMonotonicSessionClock
    public let refreshCoordinator: OGSTokenRefreshCoordinator
    public let trustedDeviceCrypto: OGSTrustedDeviceCrypto
    private let onKeychainError: (@Sendable (OGSSdkError) -> Void)?

    public init(
        config: OGSConfig,
        http: OGSHttpClient,
        sessionStore: OGSSessionStore,
        sessionClock: OGSMonotonicSessionClock? = nil,
        refreshCoordinator: OGSTokenRefreshCoordinator = OGSTokenRefreshCoordinator(),
        trustedDeviceCrypto: OGSTrustedDeviceCrypto? = nil,
        onKeychainError: (@Sendable (OGSSdkError) -> Void)? = nil
    ) {
        self.config = config
        self.http = http
        self.sessionStore = sessionStore
        self.sessionClock = sessionClock ?? OGSMonotonicSessionClock(
            uptimeProvider: config.uptimeProvider ?? { ProcessInfo.processInfo.systemUptime }
        )
        self.refreshCoordinator = refreshCoordinator
        self.trustedDeviceCrypto = trustedDeviceCrypto ?? config.trustedDeviceCrypto ?? OGSTrustedDeviceCrypto(useKeychain: true)
        self.onKeychainError = onKeychainError
        super.init()
    }

    @discardableResult
    private func persistSession(_ session: OGSSession, boundDeviceId: String? = nil) -> OGSSession {
        let stored = session.withDeviceId(boundDeviceId)
        sessionStore.save(stored)
        sessionClock.recordSessionIssued(expiresInSeconds: stored.expiresIn)
        return stored
    }

    private func extractDeviceIdFromProof(_ deviceProof: String?) -> String? {
        guard let deviceProof, !deviceProof.isEmpty else { return nil }
        let parts = deviceProof.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4, !parts[0].isEmpty else { return nil }
        return String(parts[0])
    }

    private func securityHeaders(
        stepUpToken: String? = nil,
        captchaProvider: String? = nil,
        captchaToken: String? = nil,
        deviceProof: String? = nil
    ) -> [String: String] {
        var h: [String: String] = [:]
        if let s = stepUpToken, !s.isEmpty { h["X-OGS-Step-Up-Token"] = s }
        if let p = captchaProvider, !p.isEmpty { h["X-OGS-Captcha-Provider"] = p }
        if let t = captchaToken, !t.isEmpty { h["X-OGS-Captcha-Token"] = t }
        if let d = deviceProof, !d.isEmpty { h["X-OGS-Device-Proof"] = d }
        return h
    }

    public func fetchJwks() async throws -> OGSJwksDocument {
        try await http.requestJSON(method: "GET", path: "/.well-known/jwks.json")
    }

    public func loginGuest(
        deviceIdHash: String,
        locale: String? = nil,
        captchaProvider: String? = nil,
        captchaToken: String? = nil,
        deviceProof: String? = nil,
        deviceId: String? = nil
    ) async throws -> OGSSession {
        guard (16...128).contains(deviceIdHash.count) else {
            throw OGSSdkError.validation("device_id_hash must be between 16 and 128 characters.")
        }
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for guest login.")
        }
        let resolvedDeviceId = (deviceId?.isEmpty == false ? deviceId : nil)
            ?? extractDeviceIdFromProof(deviceProof)
            ?? config.deviceId
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let device_id_hash: String
            let device_id: String?
            let locale: String
            let captcha_provider: String?
            let captcha_token: String?
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: config.tenantId,
                app_id: config.appId,
                device_id_hash: deviceIdHash,
                device_id: resolvedDeviceId,
                locale: locale ?? config.locale,
                captcha_provider: captchaProvider,
                captcha_token: captchaToken
            )
        )
        let session: OGSSession = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/guest",
            bodyData: body,
            extraHeaders: securityHeaders(
                captchaProvider: captchaProvider,
                captchaToken: captchaToken,
                deviceProof: deviceProof
            )
        )
        return persistSession(session, boundDeviceId: resolvedDeviceId)
    }

    public func loginWithApple(
        idToken: String,
        nonce: String? = nil,
        displayName: String? = nil,
        deviceId: String? = nil,
        deviceProof: String? = nil
    ) async throws -> OGSSession {
        try await loginOidc(
            providerPath: "apple",
            idToken: idToken,
            nonce: nonce,
            displayName: displayName,
            deviceId: deviceId,
            deviceProof: deviceProof
        )
    }

    public func loginWithGoogle(
        idToken: String,
        nonce: String? = nil,
        displayName: String? = nil,
        deviceId: String? = nil,
        deviceProof: String? = nil
    ) async throws -> OGSSession {
        try await loginOidc(
            providerPath: "google",
            idToken: idToken,
            nonce: nonce,
            displayName: displayName,
            deviceId: deviceId,
            deviceProof: deviceProof
        )
    }

    public func loginWithPartner(
        partnerSlug: String,
        token: String? = nil,
        partnerUid: String? = nil,
        timestamp: Int64? = nil,
        nonce: String? = nil,
        signature: String? = nil,
        deviceIdHash: String? = nil,
        displayName: String? = nil,
        captchaProvider: String? = nil,
        captchaToken: String? = nil,
        deviceProof: String? = nil,
        deviceId: String? = nil
    ) async throws -> OGSSession {
        let slug = partnerSlug.trimmingCharacters(in: .whitespaces)
        guard slug.range(of: "^[a-z0-9_-]{2,48}$", options: .regularExpression) != nil else {
            throw OGSSdkError.validation("partnerSlug must match ^[a-z0-9_-]{2,48}$.")
        }
        let resolvedDeviceId = (deviceId?.isEmpty == false ? deviceId : nil)
            ?? extractDeviceIdFromProof(deviceProof)
            ?? config.deviceId
        struct Payload: Encodable {
            let partner_slug: String
            let token: String?
            let partner_uid: String?
            let timestamp: Int64?
            let nonce: String?
            let signature: String?
            let device_id_hash: String?
            let display_name: String?
        }
        let body = try JSONEncoder().encode(
            Payload(
                partner_slug: slug,
                token: token,
                partner_uid: partnerUid,
                timestamp: timestamp,
                nonce: nonce,
                signature: signature,
                device_id_hash: deviceIdHash,
                display_name: displayName
            )
        )
        let session: OGSSession = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/partner/exchange",
            bodyData: body,
            includeAppKey: true,
            extraHeaders: securityHeaders(
                captchaProvider: captchaProvider,
                captchaToken: captchaToken,
                deviceProof: deviceProof
            )
        )
        return persistSession(session, boundDeviceId: resolvedDeviceId)
    }

    private func loginOidc(
        providerPath: String,
        idToken: String,
        nonce: String?,
        displayName: String?,
        deviceId: String? = nil,
        deviceProof: String? = nil
    ) async throws -> OGSSession {
        guard !idToken.isEmpty else {
            throw OGSSdkError.validation("id_token is required.")
        }
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for OIDC login.")
        }
        let resolvedDeviceId = (deviceId?.isEmpty == false ? deviceId : nil)
            ?? extractDeviceIdFromProof(deviceProof)
            ?? config.deviceId
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let id_token: String
            let device_id: String?
            let nonce: String?
            let display_name: String?
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: config.tenantId,
                app_id: config.appId,
                id_token: idToken,
                device_id: resolvedDeviceId,
                nonce: nonce,
                display_name: displayName
            )
        )
        let session: OGSSession = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/oauth/\(providerPath)",
            bodyData: body,
            extraHeaders: securityHeaders(deviceProof: deviceProof)
        )
        return persistSession(session, boundDeviceId: resolvedDeviceId)
    }

    public func refreshToken(
        refreshTokenOverride: String? = nil,
        deviceIdOverride: String? = nil
    ) async throws -> OGSSession {
        try await refreshCoordinator.runSingleFlight {
            let current = self.sessionStore.currentSession()
            let token = refreshTokenOverride ?? current?.refreshToken ?? ""
            guard token.count >= 16 else {
                throw OGSSdkError.validation("Valid refresh_token (>= 16 chars) is required.")
            }
            let resolvedDeviceId = (deviceIdOverride?.isEmpty == false ? deviceIdOverride : nil)
                ?? (current?.deviceId?.isEmpty == false ? current?.deviceId : nil)
                ?? self.config.deviceId
            struct RefreshBody: Encodable {
                let refresh_token: String
                let device_id: String?
            }
            let body = try JSONEncoder().encode(RefreshBody(refresh_token: token, device_id: resolvedDeviceId))
            let session: OGSSession = try await self.http.requestJSON(
                method: "POST",
                path: "/v1/auth/refresh",
                bodyData: body,
                skipAutoRefresh: true,
                retrySafe: false
            )
            return self.persistSession(session, boundDeviceId: resolvedDeviceId)
        }
    }

    // MARK: - Wave 6B Session Lifecycle, 2FA/TOTP, Step-Up, Trusted Device & ALTCHA PoW

    public func logout(refreshTokenOverride: String? = nil) async throws -> OGSLogoutResponse {
        let current = sessionStore.currentSession()
        let rt = refreshTokenOverride ?? current?.refreshToken
        let body: Data? = rt != nil ? try JSONEncoder().encode(["refresh_token": rt!]) : nil
        defer {
            sessionStore.clear()
            sessionClock.clearSession()
        }
        let res: OGSLogoutResponse = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/logout",
            bodyData: body,
            authenticated: current != nil,
            skipAutoRefresh: true
        )
        return res
    }

    public func logoutAll(stepUpToken: String? = nil) async throws -> OGSLogoutAllResponse {
        var keepSessionForStepUpRetry = false
        defer {
            if !keepSessionForStepUpRetry {
                sessionStore.clear()
                sessionClock.clearSession()
            }
        }
        do {
            let res: OGSLogoutAllResponse = try await http.requestJSON(
                method: "POST",
                path: "/v1/auth/logout-all",
                bodyData: Data("{}".utf8),
                authenticated: true,
                extraHeaders: securityHeaders(stepUpToken: stepUpToken)
            )
            return res
        } catch let err as OGSSdkError {
            switch err {
            case .stepUpRequired, .captchaRequired:
                keepSessionForStepUpRetry = true
            case .api(let payload) where payload.httpStatus == 403 || payload.httpStatus == 428 || payload.httpStatus == 429:
                keepSessionForStepUpRetry = true
            default:
                break
            }
            throw err
        }
    }

    public func deleteAccount(reason: String? = nil, stepUpToken: String? = nil) async throws -> OGSAccountDeleteResponse {
        struct Body: Encodable { let reason: String? }
        let body = try JSONEncoder().encode(Body(reason: reason))
        let res: OGSAccountDeleteResponse = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/account-delete",
            bodyData: body,
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
        sessionStore.clear()
        sessionClock.clearSession()
        return res
    }

    public func listSessions() async throws -> [OGSSessionSummary] {
        struct Wrapper: Decodable { let sessions: [OGSSessionSummary] }
        let res: Wrapper = try await http.requestJSON(method: "GET", path: "/v1/auth/sessions", authenticated: true)
        return res.sessions
    }

    public func enrollTotp(issuer: String? = nil, stepUpToken: String? = nil) async throws -> OGSTotpEnrollResponse {
        struct Body: Encodable { let issuer: String? }
        let body = try JSONEncoder().encode(Body(issuer: issuer))
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/mfa/totp/enroll",
            bodyData: body,
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
    }

    public func activateTotp(code: String) async throws -> OGSTotpActivateResponse {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 6 else {
            throw OGSSdkError.validation("6-digit TOTP code is required.")
        }
        let body = try JSONEncoder().encode(["code": trimmed])
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/mfa/totp/activate",
            bodyData: body,
            authenticated: true
        )
    }

    public func disableTotp(stepUpToken: String) async throws -> OGSTotpDisableResponse {
        guard !stepUpToken.isEmpty else {
            throw OGSSdkError.validation("stepUpToken is required to disable TOTP.")
        }
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/mfa/totp/disable",
            bodyData: Data("{}".utf8),
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
    }

    public func regenerateRecoveryCodes(stepUpToken: String) async throws -> OGSRecoveryCodesResponse {
        guard !stepUpToken.isEmpty else {
            throw OGSSdkError.validation("stepUpToken is required to regenerate recovery codes.")
        }
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/mfa/recovery-codes/regenerate",
            bodyData: Data("{}".utf8),
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
    }

    public func verifyStepUp(_ request: OGSStepUpVerifyRequest) async throws -> OGSStepUpVerifyResponse {
        guard !request.challengeId.isEmpty else {
            throw OGSSdkError.validation("challenge_id is required for step-up verification.")
        }
        let body = try JSONEncoder().encode(request)
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/mfa/step-up/verify",
            bodyData: body,
            authenticated: true
        )
    }

    public func trustDevice(
        deviceId: String? = nil,
        deviceName: String? = nil,
        platform: String = "IOS",
        trustDays: Int? = nil,
        stepUpToken: String? = nil
    ) async throws -> OGSTrustedDeviceSummary {
        let resolvedId = deviceId ?? config.deviceId ?? "ios_\(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16))"
        let jwk = try trustedDeviceCrypto.getOrCreatePublicKeyJwk(deviceId: resolvedId)
        struct Body: Encodable {
            let device_id: String
            let public_key_jwk: OGSEcP256PublicKeyJwk
            let device_name: String?
            let platform: String
            let trust_days: Int?
        }
        let body = try JSONEncoder().encode(
            Body(
                device_id: resolvedId,
                public_key_jwk: jwk,
                device_name: deviceName,
                platform: platform,
                trust_days: trustDays
            )
        )
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/devices/trust",
            bodyData: body,
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
    }

    public func listDevices() async throws -> [OGSTrustedDeviceSummary] {
        struct Wrapper: Decodable { let devices: [OGSTrustedDeviceSummary] }
        let res: Wrapper = try await http.requestJSON(method: "GET", path: "/v1/auth/devices", authenticated: true)
        return res.devices
    }

    public func revokeDevice(deviceId: String, stepUpToken: String? = nil) async throws -> OGSRevokeDeviceResponse {
        guard deviceId.count >= 8 else {
            throw OGSSdkError.validation("device_id must be at least 8 characters.")
        }
        let encoded = OGSURLValidator.percentEncodePathSegment(deviceId)
        let res: OGSRevokeDeviceResponse = try await http.requestJSON(
            method: "DELETE",
            path: "/v1/auth/devices/\(encoded)",
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
        do {
            try trustedDeviceCrypto.deleteKeyThrowing(deviceId: deviceId)
        } catch let err as OGSSdkError {
            // Server-side revocation already succeeded; surface Keychain cleanup error without masking success.
            onKeychainError?(err)
        } catch {
            onKeychainError?(OGSSdkError.validation("DEVICE_KEYCHAIN_UNAVAILABLE: \(error.localizedDescription)"))
        }
        return res
    }

    public func signDeviceProof(nonce: String, tenantId: String? = nil, deviceId: String? = nil) throws -> String {
        let tid = tenantId ?? config.tenantId
        guard let did = deviceId ?? config.deviceId, !did.isEmpty else {
            throw OGSSdkError.validation("deviceId is required to sign X-OGS-Device-Proof.")
        }
        let ts = sessionClock.estimatedServerUnixSec()
        return try trustedDeviceCrypto.signDeviceProof(nonce: nonce, tenantId: tid, deviceId: did, timestampUnixSec: ts)
    }

    public func fetchCaptchaChallenge(action: String = "login", tenantId: String? = nil) async throws -> OGSAltchaChallenge {
        try await http.requestJSON(
            method: "GET",
            path: "/v1/auth/captcha/challenge",
            query: [
                "tenant_id": tenantId ?? (config.tenantId.isEmpty ? nil : config.tenantId),
                "action": action
            ]
        )
    }

    public func solveAltchaChallenge(_ challenge: OGSAltchaChallenge) throws -> (token: String, payload: OGSAltchaPayload) {
        try OGSAltchaSolver.solve(challenge)
    }

    // MARK: - Passkey Registration, Login & CRUD

    public func beginPasskeyRegister(label: String? = nil, stepUpToken: String? = nil) async throws -> OGSPasskeyBeginResponse {
        if let label, label.count > 64 {
            throw OGSSdkError.validation("Passkey label exceeds max length 64.")
        }
        struct Payload: Encodable {
            let label: String?
        }
        let body = try JSONEncoder().encode(Payload(label: label))
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/passkey/register/begin",
            bodyData: body,
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
    }

    public func finishPasskeyRegister(
        challengeId: String,
        credential: [String: OGSJSONValue],
        label: String? = nil,
        stepUpToken: String? = nil
    ) async throws -> OGSPasskeySummary {
        guard !challengeId.isEmpty else {
            throw OGSSdkError.validation("challenge_id is required for passkey registration.")
        }
        if let label, label.count > 64 {
            throw OGSSdkError.validation("Passkey label exceeds max length 64.")
        }
        let payload = OGSPasskeyFinishRequest(
            challengeId: challengeId,
            tenantId: config.tenantId.isEmpty ? nil : config.tenantId,
            appId: config.appId,
            label: label,
            credential: credential
        )
        let body = try JSONEncoder().encode(payload)
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/passkey/register/finish",
            bodyData: body,
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
    }

    public func beginPasskeyLogin(username: String? = nil) async throws -> OGSPasskeyBeginResponse {
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for passkey login.")
        }
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let username: String?
        }
        let body = try JSONEncoder().encode(
            Payload(tenant_id: config.tenantId, app_id: config.appId, username: username)
        )
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/passkey/login/begin",
            bodyData: body
        )
    }

    public func finishPasskeyLogin(
        challengeId: String,
        credential: [String: OGSJSONValue],
        deviceId: String? = nil,
        deviceProof: String? = nil
    ) async throws -> OGSSession {
        guard !challengeId.isEmpty else {
            throw OGSSdkError.validation("challenge_id is required for passkey login.")
        }
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for passkey login.")
        }
        let resolvedDeviceId = (deviceId?.isEmpty == false ? deviceId : nil)
            ?? extractDeviceIdFromProof(deviceProof)
            ?? config.deviceId
        let payload = OGSPasskeyFinishRequest(
            challengeId: challengeId,
            tenantId: config.tenantId,
            appId: config.appId,
            label: nil,
            deviceId: resolvedDeviceId,
            credential: credential
        )
        let body = try JSONEncoder().encode(payload)
        let session: OGSSession = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/passkey/login/finish",
            bodyData: body,
            extraHeaders: securityHeaders(deviceProof: deviceProof)
        )
        return persistSession(session, boundDeviceId: resolvedDeviceId)
    }

    public func listPasskeys() async throws -> [OGSPasskeySummary] {
        struct Wrapper: Decodable { let passkeys: [OGSPasskeySummary] }
        let res: Wrapper = try await http.requestJSON(method: "GET", path: "/v1/auth/passkeys", authenticated: true)
        return res.passkeys
    }

    public func deletePasskey(credentialId: String, stepUpToken: String? = nil) async throws -> Bool {
        guard credentialId.count >= 8 else {
            throw OGSSdkError.validation("credential_id must be at least 8 characters.")
        }
        let encodedId = OGSURLValidator.percentEncodePathSegment(credentialId)
        struct Wrapper: Decodable { let deleted: Bool }
        let res: Wrapper = try await http.requestJSON(
            method: "DELETE",
            path: "/v1/auth/passkeys/\(encodedId)",
            authenticated: true,
            extraHeaders: securityHeaders(stepUpToken: stepUpToken)
        )
        return res.deleted
    }

    public func upsertPlayerRole(_ role: OGSPlayerRole) async throws -> Bool {
        guard role.roleLevel >= 0 else {
            throw OGSSdkError.validation("role_level must be >= 0.")
        }
        struct Wrapper: Decodable { let recorded: Bool }
        let body = try JSONEncoder().encode(role)
        let res: Wrapper = try await http.requestJSON(
            method: "POST",
            path: "/v1/player/role",
            bodyData: body,
            authenticated: true
        )
        return res.recorded
    }

    // MARK: - Objective-C Completion-Handler Wrappers

    @objc public func loginGuest(
        deviceIdHash: String,
        locale: String?,
        completion: @escaping @Sendable (OGSSession?, NSError?) -> Void
    ) {
        Task {
            do {
                let session = try await self.loginGuest(deviceIdHash: deviceIdHash, locale: locale)
                completion(session, nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }

    @objc public func loginWithApple(
        idToken: String,
        nonce: String?,
        displayName: String?,
        completion: @escaping @Sendable (OGSSession?, NSError?) -> Void
    ) {
        Task {
            do {
                let session = try await self.loginWithApple(idToken: idToken, nonce: nonce, displayName: displayName)
                completion(session, nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }

    @objc public func loginWithGoogle(
        idToken: String,
        nonce: String?,
        displayName: String?,
        completion: @escaping @Sendable (OGSSession?, NSError?) -> Void
    ) {
        Task {
            do {
                let session = try await self.loginWithGoogle(idToken: idToken, nonce: nonce, displayName: displayName)
                completion(session, nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }

    @objc public func refreshToken(
        _ refreshTokenOverride: String?,
        completion: @escaping @Sendable (OGSSession?, NSError?) -> Void
    ) {
        Task {
            do {
                let session = try await self.refreshToken(refreshTokenOverride: refreshTokenOverride)
                completion(session, nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }

    @objc public func upsertPlayerRole(
        _ role: OGSPlayerRole,
        completion: @escaping @Sendable (Bool, NSError?) -> Void
    ) {
        Task {
            do {
                let ok = try await self.upsertPlayerRole(role)
                completion(ok, nil)
            } catch let err as OGSSdkError {
                completion(false, err.toNSError())
            } catch {
                completion(false, error as NSError)
            }
        }
    }
}

// MARK: - Touchpoint 3: Store Billing Client

@objc public final class OGSBillingClient: NSObject, Sendable {
    private let adapter: OgsBillingAdapter
    private let http: OGSHttpClient

    public init(adapter: OgsBillingAdapter, http: OGSHttpClient) {
        self.adapter = adapter
        self.http = http
        super.init()
    }

    public func getCheckoutSheet(
        skuId: String,
        countryCode: String,
        targetScope: OGSTargetScope? = nil
    ) async throws -> OGSCheckoutSheetResponse {
        try OGSContractValidator.validateCountryCode(countryCode)
        try targetScope?.validate()
        struct Payload: Encodable {
            let sku_id: String
            let build_profile: String
            let country_code: String
            let target_scope: OGSTargetScope?
        }
        let body = try JSONEncoder().encode(
            Payload(
                sku_id: skuId,
                build_profile: adapter.buildProfile,
                country_code: countryCode,
                target_scope: targetScope
            )
        )
        let raw: OGSCheckoutSheetResponse = try await http.requestJSON(
            method: "POST",
            path: "/v1/billing/checkout-sheet",
            bodyData: body,
            authenticated: true
        )
        guard OGSDecimalAmount.isValid(raw.priceDec) else {
            throw OGSSdkError.validation("Invalid checkout sheet price_dec '\(raw.priceDec)'.")
        }
        let allowed = Set(adapter.allowedProviders)
        return OGSCheckoutSheetResponse(
            skuId: raw.skuId,
            currency: raw.currency,
            priceDec: raw.priceDec,
            buildProfile: raw.buildProfile,
            methods: raw.methods.filter { allowed.contains($0.provider) }
        )
    }

    public func verifyIap(
        _ request: OGSIapVerifyRequest,
        idempotencyKey: String
    ) async throws -> OGSBillingOrderResponse {
        guard adapter.allowedProviders.contains(request.provider) else {
            throw OGSSdkError.policyDenied(
                "Provider '\(request.provider)' is forbidden under profile '\(adapter.buildProfile)'."
            )
        }
        try OGSContractValidator.validateIdempotencyKey(idempotencyKey)
        try request.targetScope?.validate()
        let body = try JSONEncoder().encode(request)
        let order: OGSBillingOrderResponse = try await http.requestJSON(
            method: "POST",
            path: "/v1/billing/iap/verify",
            bodyData: body,
            authenticated: true,
            idempotencyKey: idempotencyKey
        )
        guard OGSDecimalAmount.isValid(order.grossFiatDec) else {
            throw OGSSdkError.validation("Invalid gross_fiat_dec '\(order.grossFiatDec)'.")
        }
        return order
    }

    // MARK: - Objective-C Completion-Handler Wrappers

    @objc public func getCheckoutSheetJSON(
        skuId: String,
        countryCode: String,
        targetScope: OGSTargetScope?,
        completion: @escaping @Sendable (String?, NSError?) -> Void
    ) {
        Task {
            do {
                let sheet = try await self.getCheckoutSheet(
                    skuId: skuId,
                    countryCode: countryCode,
                    targetScope: targetScope
                )
                let data = try JSONEncoder().encode(sheet)
                completion(String(data: data, encoding: .utf8), nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }

    @objc public func verifyIapJSON(
        provider: String,
        skuId: String,
        productId: String,
        signedTransactionJws: String?,
        idempotencyKey: String,
        targetScope: OGSTargetScope?,
        completion: @escaping @Sendable (String?, NSError?) -> Void
    ) {
        Task {
            do {
                let req = OGSIapVerifyRequest(
                    provider: provider,
                    skuId: skuId,
                    productId: productId,
                    signedTransactionJws: signedTransactionJws,
                    targetScope: targetScope
                )
                let order = try await self.verifyIap(req, idempotencyKey: idempotencyKey)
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

// MARK: - Touchpoint 4: Rewarded Ads SSV Client (AdMob Priority #1)

public protocol OGSRewardedAdNetworkBridge: Sendable {
    var networkName: String { get }
    func presentRewardedAd(placementId: String, customData: String) async throws -> Bool
}

@objc public final class OGSAdsClient: NSObject, Sendable {
    @objc public static let primaryNetwork = "ADMOB"

    private let http: OGSHttpClient

    public init(http: OGSHttpClient) {
        self.http = http
        super.init()
    }

    public func createAdIntent(
        placementId: String,
        targetScope: OGSTargetScope? = nil
    ) async throws -> OGSAdIntentResponse {
        guard !placementId.isEmpty else {
            throw OGSSdkError.validation("placement_id is required.")
        }
        try targetScope?.validate()
        struct Payload: Encodable {
            let placement_id: String
            let target_scope: OGSTargetScope?
        }
        let body = try JSONEncoder().encode(Payload(placement_id: placementId, target_scope: targetScope))
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/ads/intents",
            bodyData: body,
            authenticated: true
        )
    }

    @objc public func createAdIntentJSON(
        placementId: String,
        targetScope: OGSTargetScope?,
        completion: @escaping @Sendable (String?, NSError?) -> Void
    ) {
        Task {
            do {
                let res = try await self.createAdIntent(placementId: placementId, targetScope: targetScope)
                let data = try JSONEncoder().encode(res)
                completion(String(data: data, encoding: .utf8), nil)
            } catch let err as OGSSdkError {
                completion(nil, err.toNSError())
            } catch {
                completion(nil, error as NSError)
            }
        }
    }
}

// MARK: - Unified Facade (@objc compatible)

private struct OGSObjCBillingAdapterBridge: OgsBillingAdapter {
    let buildProfile: String
    let allowedProviders: [String]
}

@objc public final class OGSDK: NSObject, Sendable {
    @objc public let initConfig: OGSConfig
    @objc public let config: OGSConfigClient
    public let adapter: OgsBillingAdapter
    public let sessionStore: OGSSessionStore
    public let http: OGSHttpClient
    @objc public let manifest: OGSManifestClient
    @objc public let auth: OGSAuthClient
    @objc public let billing: OGSBillingClient
    @objc public let iap: OGSBillingClient
    @objc public let ads: OGSAdsClient
    @objc public let ota: OGSOTAClient
    public let telemetry: OGSTelemetryClient
    // Wave 7B: All 14 ergonomic Game Services namespaces
    @objc public let players: OGSPlayersClient
    @objc public let saves: OGSSavesClient
    @objc public let catalog: OGSCatalogClient
    @objc public let liveops: OGSLiveOpsClient
    @objc public let mail: OGSMailClient
    @objc public let leaderboards: OGSLeaderboardsClient
    @objc public let art: OGSArtClient
    @objc public let fonts: OGSFontsClient
    @objc public let i18n: OGSI18nClient
    @objc public let analytics: OGSAnalyticsClient
    // Wave 9B: Namespace #15 — Multi-Release Lobby & Per-Game OTA
    @objc public let lobby: OGSLobbyClient
    // Wave 10B-2: Namespace #16 — Multi-Bucket / Multi-CDN Assets
    @objc public let assets: OGSAssetsClient

    @objc public var buildProfile: String { adapter.buildProfile }
    @objc public var allowedProviders: [String] { adapter.allowedProviders }
    @objc public var allowedOtaBundleTypes: [String] { adapter.allowedOtaBundleTypes }

    public init(
        config: OGSConfig,
        adapter: OgsBillingAdapter,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore? = nil,
        otaStateStore: OGSOTAStateStore? = nil,
        trustedDeviceCrypto: OGSTrustedDeviceCrypto? = nil,
        onBootRollback: (@Sendable (OGSOTARollbackEvent) -> Void)? = nil
    ) throws {
        let telemetryClient = OGSTelemetryClient(appId: config.appId, buildProfile: adapter.buildProfile)
        let resolvedSessionStore: OGSSessionStore
        if let injectedStore = sessionStore {
            resolvedSessionStore = injectedStore
        } else {
            #if canImport(Security)
            resolvedSessionStore = OGSKeychainSessionStore(
                service: "com.ogsstudio.ogsdk.session.\(config.appId)",
                onKeychainError: { err in
                    telemetryClient.reportError(err, context: ["component": .string("keychain_session_store")])
                }
            )
            #else
            resolvedSessionStore = OGSInMemorySessionStore()
            #endif
        }
        let resolvedTransport = transport ?? OGSURLSessionTransport(timeoutSeconds: config.timeoutSeconds)
        let httpClient = try OGSHttpClient(
            baseUrl: config.baseUrl,
            appKey: config.appKey,
            transport: resolvedTransport,
            sessionStore: resolvedSessionStore,
            allowInsecureLocalhost: config.allowInsecureLocalhost,
            maxSafeRetries: config.maxSafeRetries
        )
        let authClient = OGSAuthClient(
            config: config,
            http: httpClient,
            sessionStore: resolvedSessionStore,
            trustedDeviceCrypto: trustedDeviceCrypto,
            onKeychainError: { err in
                telemetryClient.reportError(
                    err,
                    context: ["component": .string("trusted_device_keychain"), "action": .string("revoke_device")]
                )
            }
        )
        let proactiveThreshold = config.proactiveRefreshThresholdSeconds
        httpClient.configureSessionHooks(
            onServerTime: { headerValue in
                authClient.sessionClock.observeServerTimeHeader(headerValue)
            },
            ensureFreshSession: {
                guard let rt = resolvedSessionStore.currentSession()?.refreshToken, rt.count >= 16 else {
                    return
                }
                if authClient.sessionClock.isExpiringSoon(thresholdSeconds: proactiveThreshold) {
                    _ = try await authClient.refreshToken()
                }
            },
            refreshOnUnauthorized: {
                guard let rt = resolvedSessionStore.currentSession()?.refreshToken, rt.count >= 16 else {
                    return false
                }
                do {
                    _ = try await authClient.refreshToken()
                    return true
                } catch {
                    return false
                }
            }
        )
        let manifestClient = OGSManifestClient(config: config, adapter: adapter, http: httpClient)
        let billingClient = OGSBillingClient(adapter: adapter, http: httpClient)

        self.initConfig = config
        self.config = OGSConfigClient(initConfig: config, manifest: manifestClient)
        self.adapter = adapter
        self.sessionStore = resolvedSessionStore
        self.http = httpClient
        self.manifest = manifestClient
        self.auth = authClient
        self.billing = billingClient
        self.iap = billingClient
        self.ads = OGSAdsClient(http: httpClient)
        self.telemetry = telemetryClient
        self.players = OGSPlayersClient(http: httpClient, auth: authClient)
        self.saves = OGSSavesClient(http: httpClient)
        self.catalog = OGSCatalogClient(config: config, adapter: adapter, http: httpClient)
        self.liveops = OGSLiveOpsClient(config: config, adapter: adapter, http: httpClient)
        self.mail = OGSMailClient(http: httpClient)
        self.leaderboards = OGSLeaderboardsClient(http: httpClient)
        self.art = OGSArtClient(config: config, manifest: manifestClient)
        self.fonts = OGSFontsClient(config: config, manifest: manifestClient)
        self.i18n = OGSI18nClient(config: config, manifest: manifestClient, http: httpClient)
        self.analytics = OGSAnalyticsClient(telemetry: telemetryClient, http: httpClient)
        let otaClient = OGSOTAClient(
            config: config,
            adapter: adapter,
            http: httpClient,
            stateStore: otaStateStore ?? config.otaStateStore,
            onBootRollback: onBootRollback
        )
        self.ota = otaClient
        self.lobby = OGSLobbyClient(
            config: config,
            adapter: adapter,
            http: httpClient,
            ota: otaClient,
            sessionStore: resolvedSessionStore,
            cacheStore: config.lobbyCacheStore
        )
        self.assets = OGSAssetsClient(config: config, http: httpClient)
        super.init()
    }

    /// Objective-C convenience initializer accepting an `@objc` billing adapter.
    @objc public convenience init(config: OGSConfig, objcAdapter: OGSObjCBillingAdapter) throws {
        let bridge = OGSObjCBillingAdapterBridge(
            buildProfile: objcAdapter.buildProfile,
            allowedProviders: objcAdapter.allowedProviders
        )
        try self.init(config: config, adapter: bridge)
    }

    /// Static factory supporting custom `otaStateStore`, `sessionStore`, `trustedDeviceCrypto`, and `onBootRollback` injection.
    public static func initialize(
        config: OGSConfig,
        adapter: OgsBillingAdapter,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore? = nil,
        otaStateStore: OGSOTAStateStore? = nil,
        trustedDeviceCrypto: OGSTrustedDeviceCrypto? = nil,
        onBootRollback: (@Sendable (OGSOTARollbackEvent) -> Void)? = nil
    ) throws -> OGSDK {
        try OGSDK(
            config: config,
            adapter: adapter,
            transport: transport,
            sessionStore: sessionStore,
            otaStateStore: otaStateStore,
            trustedDeviceCrypto: trustedDeviceCrypto,
            onBootRollback: onBootRollback
        )
    }
}
