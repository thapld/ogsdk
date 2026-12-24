import Foundation

// MARK: - Touchpoint 1: Runtime Config & Manifest Client

@objc public final class OGSManifestClient: NSObject, Sendable {
    private let config: OGSConfig
    private let adapter: OgsBillingAdapter
    private let http: OGSHttpClient

    public init(config: OGSConfig, adapter: OgsBillingAdapter, http: OGSHttpClient) {
        self.config = config
        self.adapter = adapter
        self.http = http
        super.init()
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
        platform: String = "IOS"
    ) async throws -> OGSCachedResult<OGSGameManifestResponse> {
        try OGSContractValidator.validateGameSlug(gameSlug)
        return try await http.getCachedJSON(
            path: "/v1/manifest/\(gameSlug)",
            query: [
                "tenant": config.tenantHint.isEmpty ? (config.tenantId.isEmpty ? nil : config.tenantId) : config.tenantHint,
                "locale": locale ?? config.locale,
                "platform": platform
            ],
            includeAppKey: true,
            validate: OGSContractValidator.validateGameManifest
        )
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

    public init(config: OGSConfig, http: OGSHttpClient, sessionStore: OGSSessionStore) {
        self.config = config
        self.http = http
        self.sessionStore = sessionStore
        super.init()
    }

    public func fetchJwks() async throws -> OGSJwksDocument {
        try await http.requestJSON(method: "GET", path: "/.well-known/jwks.json")
    }

    public func loginGuest(deviceIdHash: String, locale: String? = nil) async throws -> OGSSession {
        guard (16...128).contains(deviceIdHash.count) else {
            throw OGSSdkError.validation("device_id_hash must be between 16 and 128 characters.")
        }
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for guest login.")
        }
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let device_id_hash: String
            let locale: String
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: config.tenantId,
                app_id: config.appId,
                device_id_hash: deviceIdHash,
                locale: locale ?? config.locale
            )
        )
        let session: OGSSession = try await http.requestJSON(method: "POST", path: "/v1/auth/guest", bodyData: body)
        sessionStore.save(session)
        return session
    }

    public func loginWithApple(idToken: String, nonce: String? = nil, displayName: String? = nil) async throws -> OGSSession {
        try await loginOidc(providerPath: "apple", idToken: idToken, nonce: nonce, displayName: displayName)
    }

    public func loginWithGoogle(idToken: String, nonce: String? = nil, displayName: String? = nil) async throws -> OGSSession {
        try await loginOidc(providerPath: "google", idToken: idToken, nonce: nonce, displayName: displayName)
    }

    private func loginOidc(
        providerPath: String,
        idToken: String,
        nonce: String?,
        displayName: String?
    ) async throws -> OGSSession {
        guard !idToken.isEmpty else {
            throw OGSSdkError.validation("id_token is required.")
        }
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for OIDC login.")
        }
        struct Payload: Encodable {
            let tenant_id: String
            let app_id: String
            let id_token: String
            let nonce: String?
            let display_name: String?
        }
        let body = try JSONEncoder().encode(
            Payload(
                tenant_id: config.tenantId,
                app_id: config.appId,
                id_token: idToken,
                nonce: nonce,
                display_name: displayName
            )
        )
        let session: OGSSession = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/oauth/\(providerPath)",
            bodyData: body
        )
        sessionStore.save(session)
        return session
    }

    public func refreshToken(refreshTokenOverride: String? = nil) async throws -> OGSSession {
        let token = refreshTokenOverride ?? sessionStore.currentSession()?.refreshToken ?? ""
        guard token.count >= 16 else {
            throw OGSSdkError.validation("Valid refresh_token (>= 16 chars) is required.")
        }
        let body = try JSONEncoder().encode(["refresh_token": token])
        let session: OGSSession = try await http.requestJSON(method: "POST", path: "/v1/auth/refresh", bodyData: body)
        sessionStore.save(session)
        return session
    }

    // MARK: - Passkey Registration, Login & CRUD

    public func beginPasskeyRegister(label: String? = nil) async throws -> OGSPasskeyBeginResponse {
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
            authenticated: true
        )
    }

    public func finishPasskeyRegister(
        challengeId: String,
        credential: [String: OGSJSONValue],
        label: String? = nil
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
            authenticated: true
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
        credential: [String: OGSJSONValue]
    ) async throws -> OGSSession {
        guard !challengeId.isEmpty else {
            throw OGSSdkError.validation("challenge_id is required for passkey login.")
        }
        guard !config.tenantId.isEmpty else {
            throw OGSSdkError.validation("tenantId is required for passkey login.")
        }
        let payload = OGSPasskeyFinishRequest(
            challengeId: challengeId,
            tenantId: config.tenantId,
            appId: config.appId,
            label: nil,
            credential: credential
        )
        let body = try JSONEncoder().encode(payload)
        let session: OGSSession = try await http.requestJSON(
            method: "POST",
            path: "/v1/auth/passkey/login/finish",
            bodyData: body
        )
        sessionStore.save(session)
        return session
    }

    public func listPasskeys() async throws -> [OGSPasskeySummary] {
        struct Wrapper: Decodable { let passkeys: [OGSPasskeySummary] }
        let res: Wrapper = try await http.requestJSON(method: "GET", path: "/v1/auth/passkeys", authenticated: true)
        return res.passkeys
    }

    public func deletePasskey(credentialId: String) async throws -> Bool {
        guard credentialId.count >= 8 else {
            throw OGSSdkError.validation("credential_id must be at least 8 characters.")
        }
        let encodedId = OGSURLValidator.percentEncodePathSegment(credentialId)
        struct Wrapper: Decodable { let deleted: Bool }
        let res: Wrapper = try await http.requestJSON(
            method: "DELETE",
            path: "/v1/auth/passkeys/\(encodedId)",
            authenticated: true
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
    @objc public let config: OGSConfig
    public let adapter: OgsBillingAdapter
    public let sessionStore: OGSSessionStore
    public let http: OGSHttpClient
    @objc public let manifest: OGSManifestClient
    @objc public let auth: OGSAuthClient
    @objc public let billing: OGSBillingClient
    @objc public let ads: OGSAdsClient
    @objc public let ota: OGSOTAClient

    @objc public var buildProfile: String { adapter.buildProfile }
    @objc public var allowedProviders: [String] { adapter.allowedProviders }
    @objc public var allowedOtaBundleTypes: [String] { adapter.allowedOtaBundleTypes }

    public init(
        config: OGSConfig,
        adapter: OgsBillingAdapter,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore = OGSInMemorySessionStore(),
        otaStateStore: OGSOTAStateStore? = nil,
        onBootRollback: (@Sendable (OGSOTARollbackEvent) -> Void)? = nil
    ) throws {
        let resolvedTransport = transport ?? OGSURLSessionTransport(timeoutSeconds: config.timeoutSeconds)
        let httpClient = try OGSHttpClient(
            baseUrl: config.baseUrl,
            appKey: config.appKey,
            transport: resolvedTransport,
            sessionStore: sessionStore,
            allowInsecureLocalhost: config.allowInsecureLocalhost
        )
        self.config = config
        self.adapter = adapter
        self.sessionStore = sessionStore
        self.http = httpClient
        self.manifest = OGSManifestClient(config: config, adapter: adapter, http: httpClient)
        self.auth = OGSAuthClient(config: config, http: httpClient, sessionStore: sessionStore)
        self.billing = OGSBillingClient(adapter: adapter, http: httpClient)
        self.ads = OGSAdsClient(http: httpClient)
        self.ota = OGSOTAClient(
            config: config,
            adapter: adapter,
            http: httpClient,
            stateStore: otaStateStore ?? config.otaStateStore,
            onBootRollback: onBootRollback
        )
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

    /// Static factory supporting custom `otaStateStore` and `onBootRollback` injection.
    public static func initialize(
        config: OGSConfig,
        adapter: OgsBillingAdapter,
        transport: OGSHttpTransport? = nil,
        sessionStore: OGSSessionStore = OGSInMemorySessionStore(),
        otaStateStore: OGSOTAStateStore? = nil,
        onBootRollback: (@Sendable (OGSOTARollbackEvent) -> Void)? = nil
    ) throws -> OGSDK {
        try OGSDK(
            config: config,
            adapter: adapter,
            transport: transport,
            sessionStore: sessionStore,
            otaStateStore: otaStateStore,
            onBootRollback: onBootRollback
        )
    }
}
