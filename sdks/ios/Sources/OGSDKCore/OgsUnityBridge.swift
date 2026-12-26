import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Unity iOS C-ABI Bridge State & Profile Registry (0 non-store tokens in OGSDKCore)

public typealias OGSUnityProfileMethodHandler = @Sendable (
    _ sdk: OGSDK,
    _ methodName: String,
    _ payload: [String: OGSJSONValue],
    _ idempotencyKey: String?
) async throws -> OGSJSONValue

public typealias OGSUnityCreateOrderHandler = @Sendable (
    _ sdk: OGSDK,
    _ payload: [String: OGSJSONValue],
    _ idempotencyKey: String?
) async throws -> OGSBillingOrderResponse

public typealias OGSUnityOtaApplyHandler = @Sendable (
    _ manifest: OGSOTAManifest,
    _ bundleData: Data
) async throws -> Void

private struct BuiltInStoreSafeBridgeAdapter: OgsBillingAdapter {
    let buildProfile = "STORE_SAFE"
    let allowedProviders = ["APPLE_IAP"]
}

public final class OGSUnityBridgeRuntime: @unchecked Sendable {
    public static let shared = OGSUnityBridgeRuntime()

    private let lock = NSLock()
    private var activeSdk: OGSDK?
    private var initError: OGSSdkError?
    private var registeredAdapters: [String: OgsBillingAdapter] = [
        "STORE_SAFE": BuiltInStoreSafeBridgeAdapter()
    ]
    private var profileMethodHandlers: [String: OGSUnityProfileMethodHandler] = [:]
    private var createOrderHandlers: [String: OGSUnityCreateOrderHandler] = [:]
    private var transportOverride: OGSHttpTransport?
    private var sessionStoreOverride: OGSSessionStore?
    private var otaStateStoreOverride: OGSOTAStateStore?
    private var otaApplyHandler: OGSUnityOtaApplyHandler?
    private var lastCheckedManifest: OGSOTAManifest?
    private var downloadedBundles: [String: (manifest: OGSOTAManifest, data: Data)] = [:]

    private init() {}

    public func registerAdapter(
        _ adapter: OgsBillingAdapter,
        createOrderHandler: OGSUnityCreateOrderHandler? = nil,
        profileMethodHandler: OGSUnityProfileMethodHandler? = nil
    ) {
        lock.lock()
        defer { lock.unlock() }
        registeredAdapters[adapter.buildProfile] = adapter
        if let createOrderHandler {
            createOrderHandlers[adapter.buildProfile] = createOrderHandler
        }
        if let profileMethodHandler {
            profileMethodHandlers[adapter.buildProfile] = profileMethodHandler
        }
    }

    public func setTransportOverride(_ transport: OGSHttpTransport?) {
        lock.lock()
        defer { lock.unlock() }
        transportOverride = transport
    }

    public func setSessionStoreOverride(_ store: OGSSessionStore?) {
        lock.lock()
        defer { lock.unlock() }
        sessionStoreOverride = store
    }

    public func setOtaStateStoreOverride(_ store: OGSOTAStateStore?) {
        lock.lock()
        defer { lock.unlock() }
        otaStateStoreOverride = store
    }

    public func setOtaApplyHandler(_ handler: OGSUnityOtaApplyHandler?) {
        lock.lock()
        defer { lock.unlock() }
        otaApplyHandler = handler
    }

    public func reset() {
        lock.lock()
        defer { lock.unlock() }
        activeSdk = nil
        initError = nil
        transportOverride = nil
        sessionStoreOverride = nil
        otaStateStoreOverride = nil
        otaApplyHandler = nil
        lastCheckedManifest = nil
        downloadedBundles.removeAll()
        registeredAdapters = ["STORE_SAFE": BuiltInStoreSafeBridgeAdapter()]
        profileMethodHandlers.removeAll()
        createOrderHandlers.removeAll()
    }

    fileprivate func requireSDK() throws -> OGSDK {
        lock.lock()
        defer { lock.unlock() }
        if let sdk = activeSdk {
            return sdk
        }
        if let err = initError {
            throw err
        }
        throw OGSSdkError.validation("OGSDK iOS bridge is not initialized. Call ogsdk_ios_initialize first.")
    }

    fileprivate func initialize(request: [String: OGSJSONValue]) throws -> OGSJSONValue {
        let profile = stringField(request, "build_profile", "buildProfile") ?? "STORE_SAFE"
        let baseUrl = stringField(request, "base_url", "baseUrl") ?? "https://api.ogs.example.com"
        guard let appId = stringField(request, "app_id", "appId"), !appId.isEmpty else {
            throw OGSSdkError.validation("app_id is required for ogsdk_ios_initialize.")
        }
        let appKey = stringField(request, "app_key", "appKey") ?? ""
        let tenantId = stringField(request, "tenant_id", "tenantId") ?? ""
        let tenantHint = stringField(request, "tenant_hint", "tenantHint") ?? ""
        let locale = stringField(request, "locale") ?? "en"
        let version = stringField(request, "version", "native_version", "nativeVersion") ?? "1.0.0"
        let initialBundleVersion = stringField(request, "initial_bundle_version", "initialBundleVersion")
        let allowInsecureLocalhost = boolField(request, "allow_insecure_localhost", "allowInsecureLocalhost") ?? false
        let timeoutSeconds: TimeInterval
        if let timeoutMs = doubleField(request, "timeout_ms", "timeoutMs"), timeoutMs > 0 {
            timeoutSeconds = timeoutMs / 1000.0
        } else if let timeoutSec = doubleField(request, "timeout_seconds", "timeoutSeconds"), timeoutSec > 0 {
            timeoutSeconds = timeoutSec
        } else {
            timeoutSeconds = 10.0
        }
        let watchdogTimeout: TimeInterval
        if let watchdogMs = doubleField(request, "ota_watchdog_timeout_ms", "otaWatchdogTimeoutMs"), watchdogMs > 0 {
            watchdogTimeout = watchdogMs / 1000.0
        } else if let watchdogSec = doubleField(request, "ota_watchdog_timeout_seconds", "otaWatchdogTimeoutSeconds"), watchdogSec > 0 {
            watchdogTimeout = watchdogSec
        } else {
            watchdogTimeout = OGSOTAWatchdog.defaultTimeoutSeconds
        }
        let deviceId = stringField(request, "device_id", "deviceId")
        let gameSlug = stringField(request, "game_slug", "gameSlug") ?? ""
        let otaDefaultKey = stringField(request, "ota_default_public_key_b64", "otaDefaultPublicKeyB64")
        var otaPublicKeys: [String: String] = [:]
        if let keysObj = (request["ota_public_keys"] ?? request["otaPublicKeys"])?.objectValue {
            for (k, v) in keysObj {
                if let s = v.stringValue {
                    otaPublicKeys[k] = s
                }
            }
        }

        let (adapter, transport, sessionStore, otaStore): (
            OgsBillingAdapter?, OGSHttpTransport?, OGSSessionStore?, OGSOTAStateStore?
        ) = lock.withLock {
            (registeredAdapters[profile], transportOverride, sessionStoreOverride, otaStateStoreOverride)
        }

        guard let resolvedAdapter = adapter else {
            let err = OGSSdkError.policyDenied(
                "Build profile '\(profile)' is not permitted or not linked in this iOS binary."
            )
            lock.withLock {
                activeSdk = nil
                initError = err
            }
            throw err
        }

        let config = OGSConfig(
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
            otaDefaultPublicKeyB64: otaDefaultKey,
            otaWatchdogTimeoutSeconds: watchdogTimeout,
            otaStateStore: otaStore,
            deviceId: deviceId,
            gameSlug: gameSlug
        )

        do {
            let sdk = try OGSDK(
                config: config,
                adapter: resolvedAdapter,
                transport: transport,
                sessionStore: sessionStore,
                otaStateStore: otaStore
            )
            lock.withLock {
                activeSdk = sdk
                initError = nil
                lastCheckedManifest = nil
                downloadedBundles.removeAll()
            }
            return .object([
                "initialized": .bool(true),
                "build_profile": .string(sdk.buildProfile),
                "allowed_providers": .array(sdk.allowedProviders.map { .string($0) }),
                "allowed_ota_bundle_types": .array(sdk.allowedOtaBundleTypes.map { .string($0) })
            ])
        } catch let err as OGSSdkError {
            lock.withLock {
                activeSdk = nil
                initError = err
            }
            throw err
        }
    }

    fileprivate func createOrderHandler(for buildProfile: String) -> OGSUnityCreateOrderHandler? {
        lock.withLock { createOrderHandlers[buildProfile] }
    }

    fileprivate func profileMethodHandler(for buildProfile: String) -> OGSUnityProfileMethodHandler? {
        lock.withLock { profileMethodHandlers[buildProfile] }
    }

    fileprivate func setLastCheckedManifest(_ manifest: OGSOTAManifest) {
        lock.withLock { lastCheckedManifest = manifest }
    }

    fileprivate func getLastCheckedManifest() -> OGSOTAManifest? {
        lock.withLock { lastCheckedManifest }
    }

    fileprivate func storeDownloadedBundle(manifest: OGSOTAManifest, data: Data) {
        lock.withLock { downloadedBundles[manifest.releaseId] = (manifest, data) }
    }

    fileprivate func takeDownloadedBundle(releaseId: String) -> (manifest: OGSOTAManifest, data: Data)? {
        lock.withLock { downloadedBundles[releaseId] }
    }

    fileprivate func getOtaApplyHandler() -> OGSUnityOtaApplyHandler? {
        lock.withLock { otaApplyHandler }
    }
}

// MARK: - Synchronous Async Bridge & JSON Envelope Helpers

private final class SyncResultBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<T, Error>?

    func set(_ value: Result<T, Error>) {
        lock.lock()
        result = value
        lock.unlock()
    }

    func get() -> Result<T, Error> {
        lock.lock()
        defer { lock.unlock() }
        return result ?? .failure(OGSSdkError.network("Async bridge terminated without result."))
    }
}

private func runBlocking<T: Sendable>(_ work: @escaping @Sendable () async throws -> T) throws -> T {
    let semaphore = DispatchSemaphore(value: 0)
    let box = SyncResultBox<T>()
    Task.detached {
        do {
            let value = try await work()
            box.set(.success(value))
        } catch {
            box.set(.failure(error))
        }
        semaphore.signal()
    }
    semaphore.wait()
    return try box.get().get()
}

private func allocCString(_ text: String) -> UnsafeMutablePointer<CChar>? {
    text.withCString { cStr in
        strdup(cStr)
    }
}

private func decodeRequestObject(_ ptr: UnsafePointer<CChar>?) throws -> [String: OGSJSONValue] {
    guard let ptr else {
        return [:]
    }
    let raw = String(cString: ptr).trimmingCharacters(in: .whitespacesAndNewlines)
    if raw.isEmpty {
        return [:]
    }
    guard let data = raw.data(using: .utf8) else {
        throw OGSSdkError.validation("Request JSON is not valid UTF-8.")
    }
    let decoded: OGSJSONValue
    do {
        decoded = try JSONDecoder().decode(OGSJSONValue.self, from: data)
    } catch {
        throw OGSSdkError.validation("Invalid request JSON: \(error.localizedDescription)")
    }
    guard case .object(let dict) = decoded else {
        throw OGSSdkError.validation("Request JSON must be a JSON object.")
    }
    return dict
}

private struct BridgeSuccessEnvelope<Payload: Encodable>: Encodable {
    let ok: Bool
    let data: Payload
}

private func encodeSuccessEnvelope<T: Encodable>(_ dataValue: T) -> UnsafeMutablePointer<CChar>? {
    do {
        let encoded = try JSONEncoder().encode(BridgeSuccessEnvelope(ok: true, data: dataValue))
        guard let str = String(data: encoded, encoding: .utf8) else {
            return encodeErrorEnvelope(OGSSdkError.validation("Failed to UTF-8 encode response."))
        }
        return allocCString(str)
    } catch {
        return encodeErrorEnvelope(OGSSdkError.validation("Failed to encode JSON response: \(error.localizedDescription)"))
    }
}

private func encodeErrorEnvelope(_ error: Error) -> UnsafeMutablePointer<CChar>? {
    struct ErrorDetail: Encodable {
        let code: String
        let message: String
        let httpStatus: Int?
        let requestId: String?
        let challengeId: String?
        let scope: String?
        let allowedMethods: [String]?
        let expiresIn: Int?
        let provider: String?
        let captchaProvider: String?
        let riskTier: String?
        let challenge: OGSAltchaChallenge?
        let current: OGSCloudSaveSlot?

        enum CodingKeys: String, CodingKey {
            case code
            case message
            case httpStatus = "http_status"
            case requestId = "request_id"
            case challengeId = "challenge_id"
            case scope
            case allowedMethods = "allowed_methods"
            case expiresIn = "expires_in"
            case provider
            case captchaProvider = "captcha_provider"
            case riskTier = "risk_tier"
            case challenge
            case current
        }
    }
    struct ErrorEnvelope: Encodable {
        let ok: Bool
        let error: ErrorDetail
    }
    let detail: ErrorDetail
    if let sdkErr = error as? OGSSdkError {
        switch sdkErr {
        case .api(let payload):
            detail = ErrorDetail(
                code: payload.code,
                message: payload.message,
                httpStatus: payload.httpStatus,
                requestId: payload.requestId,
                challengeId: nil,
                scope: nil,
                allowedMethods: nil,
                expiresIn: nil,
                provider: nil,
                captchaProvider: nil,
                riskTier: nil,
                challenge: nil,
                current: nil
            )
        case .saveRevisionConflict(let conflict):
            detail = ErrorDetail(
                code: conflict.code,
                message: conflict.message,
                httpStatus: 409,
                requestId: conflict.requestId,
                challengeId: nil,
                scope: nil,
                allowedMethods: nil,
                expiresIn: nil,
                provider: nil,
                captchaProvider: nil,
                riskTier: nil,
                challenge: nil,
                current: conflict.current
            )
        case .stepUpRequired(let stepUp):
            detail = ErrorDetail(
                code: "STEP_UP_REQUIRED",
                message: sdkErr.errorDescription ?? "Step-up verification required.",
                httpStatus: 428,
                requestId: nil,
                challengeId: stepUp.challengeId,
                scope: stepUp.scope,
                allowedMethods: stepUp.allowedMethods,
                expiresIn: stepUp.expiresIn,
                provider: nil,
                captchaProvider: nil,
                riskTier: nil,
                challenge: nil,
                current: nil
            )
        case .captchaRequired(let captcha):
            detail = ErrorDetail(
                code: "CAPTCHA_REQUIRED",
                message: sdkErr.errorDescription ?? "CAPTCHA verification required.",
                httpStatus: 403,
                requestId: nil,
                challengeId: nil,
                scope: nil,
                allowedMethods: nil,
                expiresIn: nil,
                provider: captcha.provider,
                captchaProvider: captcha.provider,
                riskTier: captcha.riskTier,
                challenge: captcha.challenge,
                current: nil
            )
        default:
            detail = ErrorDetail(
                code: sdkErr.errorCode,
                message: sdkErr.errorDescription ?? sdkErr.errorCode,
                httpStatus: nil,
                requestId: nil,
                challengeId: nil,
                scope: nil,
                allowedMethods: nil,
                expiresIn: nil,
                provider: nil,
                captchaProvider: nil,
                riskTier: nil,
                challenge: nil,
                current: nil
            )
        }
    } else {
        detail = ErrorDetail(
            code: "OGS_INTERNAL_ERROR",
            message: error.localizedDescription,
            httpStatus: nil,
            requestId: nil,
            challengeId: nil,
            scope: nil,
            allowedMethods: nil,
            expiresIn: nil,
            provider: nil,
            captchaProvider: nil,
            riskTier: nil,
            challenge: nil,
            current: nil
        )
    }
    if let encoded = try? JSONEncoder().encode(ErrorEnvelope(ok: false, error: detail)),
       let str = String(data: encoded, encoding: .utf8) {
        return allocCString(str)
    }
    return allocCString(#"{"ok":false,"error":{"code":"OGS_INTERNAL_ERROR","message":"Encoding failure"}}"#)
}

private func bridgeCall<T: Encodable & Sendable>(
    _ requestPtr: UnsafePointer<CChar>?,
    _ handler: @escaping @Sendable ([String: OGSJSONValue]) async throws -> T
) -> UnsafeMutablePointer<CChar>? {
    do {
        let request = try decodeRequestObject(requestPtr)
        let result = try runBlocking {
            try await handler(request)
        }
        return encodeSuccessEnvelope(result)
    } catch {
        return encodeErrorEnvelope(error)
    }
}

private func bridgeSyncCall<T: Encodable>(
    _ requestPtr: UnsafePointer<CChar>?,
    _ handler: ([String: OGSJSONValue]) throws -> T
) -> UnsafeMutablePointer<CChar>? {
    do {
        let request = try decodeRequestObject(requestPtr)
        let result = try handler(request)
        return encodeSuccessEnvelope(result)
    } catch {
        return encodeErrorEnvelope(error)
    }
}

// MARK: - Request Field Helpers

private func stringField(_ obj: [String: OGSJSONValue], _ keys: String...) -> String? {
    for k in keys {
        if let v = obj[k]?.stringValue {
            return v
        }
    }
    return nil
}

private func intField(_ obj: [String: OGSJSONValue], _ keys: String...) -> Int? {
    for k in keys {
        if let v = obj[k]?.intValue {
            return v
        }
    }
    return nil
}

private func doubleField(_ obj: [String: OGSJSONValue], _ keys: String...) -> Double? {
    for k in keys {
        if let v = obj[k]?.doubleValue {
            return v
        }
    }
    return nil
}

private func boolField(_ obj: [String: OGSJSONValue], _ keys: String...) -> Bool? {
    for k in keys {
        if let v = obj[k]?.boolValue {
            return v
        }
    }
    return nil
}

private func targetScopeField(_ obj: [String: OGSJSONValue]) -> OGSTargetScope? {
    guard let scopeObj = (obj["target_scope"] ?? obj["targetScope"])?.objectValue else {
        return nil
    }
    return OGSTargetScope(
        serverId: stringField(scopeObj, "server_id", "serverId"),
        roleId: stringField(scopeObj, "role_id", "roleId"),
        contentRef: stringField(scopeObj, "content_ref", "contentRef")
    )
}

private func decodeModel<T: Decodable>(_ type: T.Type, from value: OGSJSONValue) throws -> T {
    let raw = try JSONEncoder().encode(value)
    return try JSONDecoder().decode(T.self, from: raw)
}

private func toJSONValue<T: Encodable>(_ value: T) throws -> OGSJSONValue {
    let raw = try JSONEncoder().encode(value)
    return try JSONDecoder().decode(OGSJSONValue.self, from: raw)
}

// MARK: - Locked 22 Canonical Unity iOS @_cdecl Exports + Compat Alias + Memory Free

@_cdecl("ogsdk_ios_free_string")
public func ogsdk_ios_free_string(_ ptr: UnsafeMutablePointer<CChar>?) {
    if let ptr {
        free(ptr)
    }
}

@_cdecl("ogsdk_ios_initialize")
public func ogsdk_ios_initialize(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { req in
        try OGSUnityBridgeRuntime.shared.initialize(request: req)
    }
}

@_cdecl("ogsdk_ios_login_guest")
public func ogsdk_ios_login_guest(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let deviceIdHash = stringField(req, "device_id_hash", "deviceIdHash") else {
            throw OGSSdkError.validation("device_id_hash is required.")
        }
        let locale = stringField(req, "locale")
        let captchaProvider = stringField(req, "captcha_provider", "captchaProvider")
        let captchaToken = stringField(req, "captcha_token", "captchaToken")
        let deviceProof = stringField(req, "device_proof", "deviceProof")
        let deviceId = stringField(req, "device_id", "deviceId")
        return try await sdk.auth.loginGuest(
            deviceIdHash: deviceIdHash,
            locale: locale,
            captchaProvider: captchaProvider,
            captchaToken: captchaToken,
            deviceProof: deviceProof,
            deviceId: deviceId
        )
    }
}

@_cdecl("ogsdk_ios_login_oidc")
public func ogsdk_ios_login_oidc(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let provider = stringField(req, "provider")?.lowercased(), !provider.isEmpty else {
            throw OGSSdkError.validation("provider is required.")
        }
        guard let idToken = stringField(req, "id_token", "idToken"), !idToken.isEmpty else {
            throw OGSSdkError.validation("id_token is required.")
        }
        let nonce = stringField(req, "nonce")
        let displayName = stringField(req, "display_name", "displayName")
        let deviceId = stringField(req, "device_id", "deviceId")
        let deviceProof = stringField(req, "device_proof", "deviceProof")
        switch provider {
        case "apple":
            return try await sdk.auth.loginWithApple(
                idToken: idToken,
                nonce: nonce,
                displayName: displayName,
                deviceId: deviceId,
                deviceProof: deviceProof
            )
        case "google":
            return try await sdk.auth.loginWithGoogle(
                idToken: idToken,
                nonce: nonce,
                displayName: displayName,
                deviceId: deviceId,
                deviceProof: deviceProof
            )
        default:
            throw OGSSdkError.validation("Unsupported OIDC provider '\(provider)'.")
        }
    }
}

@_cdecl("ogsdk_ios_refresh_token")
public func ogsdk_ios_refresh_token(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let token = stringField(req, "refresh_token", "refreshToken")
        let deviceId = stringField(req, "device_id", "deviceId")
        return try await sdk.auth.refreshToken(refreshTokenOverride: token, deviceIdOverride: deviceId)
    }
}

@_cdecl("ogsdk_ios_fetch_manifest")
public func ogsdk_ios_fetch_manifest(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let gameSlug = stringField(req, "game_slug", "gameSlug"), !gameSlug.isEmpty else {
            throw OGSSdkError.validation("game_slug is required.")
        }
        let locale = stringField(req, "locale")
        let platform = stringField(req, "platform") ?? "UNITY"
        let cachedETag = stringField(req, "cached_etag", "cachedETag")
        let res = try await sdk.manifest.fetchManifest(
            gameSlug: gameSlug,
            locale: locale,
            platform: platform,
            cachedETag: cachedETag
        )
        return res.data
    }
}

@_cdecl("ogsdk_ios_fetch_runtime_config")
public func ogsdk_ios_fetch_runtime_config(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let locale = stringField(req, "locale")
        let platform = stringField(req, "platform") ?? "UNITY_IOS"
        let res = try await sdk.manifest.fetchRuntimeConfig(platform: platform, locale: locale)
        return res.data
    }
}

@_cdecl("ogsdk_ios_upsert_role")
public func ogsdk_ios_upsert_role(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let role = OGSPlayerRole(
            appId: stringField(req, "app_id", "appId") ?? sdk.config.appId,
            serverId: stringField(req, "server_id", "serverId") ?? "default",
            serverName: stringField(req, "server_name", "serverName") ?? "",
            roleId: stringField(req, "role_id", "roleId") ?? "",
            roleName: stringField(req, "role_name", "roleName") ?? "",
            roleLevel: intField(req, "role_level", "roleLevel") ?? 0,
            vipLevel: intField(req, "vip_level", "vipLevel")
        )
        let recorded = try await sdk.auth.upsertPlayerRole(role)
        return OGSJSONValue.object(["recorded": .bool(recorded)])
    }
}

/// Backward-compatible alias for pre-H4 `IOgsNativeBridge.cs` parity.
@_cdecl("ogsdk_ios_upsert_player_role")
public func ogsdk_ios_upsert_player_role(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    ogsdk_ios_upsert_role(requestJson)
}

@_cdecl("ogsdk_ios_get_checkout_sheet")
public func ogsdk_ios_get_checkout_sheet(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let skuId = stringField(req, "sku_id", "skuId"), !skuId.isEmpty else {
            throw OGSSdkError.validation("sku_id is required.")
        }
        guard let countryCode = stringField(req, "country_code", "countryCode"), !countryCode.isEmpty else {
            throw OGSSdkError.validation("country_code is required.")
        }
        return try await sdk.billing.getCheckoutSheet(
            skuId: skuId,
            countryCode: countryCode,
            targetScope: targetScopeField(req)
        )
    }
}

@_cdecl("ogsdk_ios_create_order")
public func ogsdk_ios_create_order(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let handler = OGSUnityBridgeRuntime.shared.createOrderHandler(for: sdk.buildProfile) else {
            throw OGSSdkError.policyDenied(
                "Order creation via this endpoint is not permitted under build profile '\(sdk.buildProfile)'."
            )
        }
        let idemKey = stringField(req, "idempotency_key", "idempotencyKey")
        return try await handler(sdk, req, idemKey)
    }
}

@_cdecl("ogsdk_ios_verify_iap")
public func ogsdk_ios_verify_iap(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let provider = stringField(req, "provider"), !provider.isEmpty else {
            throw OGSSdkError.validation("provider is required.")
        }
        guard let skuId = stringField(req, "sku_id", "skuId"), !skuId.isEmpty else {
            throw OGSSdkError.validation("sku_id is required.")
        }
        guard let productId = stringField(req, "product_id", "productId"), !productId.isEmpty else {
            throw OGSSdkError.validation("product_id is required.")
        }
        guard let idemKey = stringField(req, "idempotency_key", "idempotencyKey"), !idemKey.isEmpty else {
            throw OGSSdkError.validation("idempotency_key is required.")
        }
        let verifyReq = OGSIapVerifyRequest(
            provider: provider,
            skuId: skuId,
            productId: productId,
            signedTransactionJws: stringField(req, "signed_transaction_jws", "signedTransactionJws"),
            purchaseToken: stringField(req, "purchase_token", "purchaseToken"),
            targetScope: targetScopeField(req),
            outOrderNo: stringField(req, "out_order_no", "outOrderNo"),
            extrasParams: stringField(req, "extras_params", "extrasParams")
        )
        return try await sdk.billing.verifyIap(verifyReq, idempotencyKey: idemKey)
    }
}

@_cdecl("ogsdk_ios_create_ad_intent")
public func ogsdk_ios_create_ad_intent(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let placementId = stringField(req, "placement_id", "placementId"), !placementId.isEmpty else {
            throw OGSSdkError.validation("placement_id is required.")
        }
        return try await sdk.ads.createAdIntent(
            placementId: placementId,
            targetScope: targetScopeField(req)
        )
    }
}

@_cdecl("ogsdk_ios_passkey_register_begin")
public func ogsdk_ios_passkey_register_begin(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let label = stringField(req, "label")
        return try await sdk.auth.beginPasskeyRegister(label: label)
    }
}

@_cdecl("ogsdk_ios_passkey_register_finish")
public func ogsdk_ios_passkey_register_finish(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let challengeId = stringField(req, "challenge_id", "challengeId"), !challengeId.isEmpty else {
            throw OGSSdkError.validation("challenge_id is required.")
        }
        guard let credential = req["credential"]?.objectValue else {
            throw OGSSdkError.validation("credential object is required.")
        }
        let label = stringField(req, "label")
        return try await sdk.auth.finishPasskeyRegister(
            challengeId: challengeId,
            credential: credential,
            label: label
        )
    }
}

@_cdecl("ogsdk_ios_passkey_login_begin")
public func ogsdk_ios_passkey_login_begin(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let username = stringField(req, "username")
        return try await sdk.auth.beginPasskeyLogin(username: username)
    }
}

@_cdecl("ogsdk_ios_passkey_login_finish")
public func ogsdk_ios_passkey_login_finish(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let challengeId = stringField(req, "challenge_id", "challengeId"), !challengeId.isEmpty else {
            throw OGSSdkError.validation("challenge_id is required.")
        }
        guard let credential = req["credential"]?.objectValue else {
            throw OGSSdkError.validation("credential object is required.")
        }
        return try await sdk.auth.finishPasskeyLogin(challengeId: challengeId, credential: credential)
    }
}

@_cdecl("ogsdk_ios_ota_check_for_update")
public func ogsdk_ios_ota_check_for_update(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let checkReq = OGSOTACheckRequest(
            platform: stringField(req, "platform") ?? "unity_ios",
            channel: stringField(req, "channel") ?? "prod",
            bundleType: stringField(req, "bundle_type", "bundleType") ?? "UNITY_ADDRESSABLES",
            nativeVersion: stringField(req, "native_version", "nativeVersion") ?? sdk.config.version,
            bundleVersion: stringField(req, "bundle_version", "bundleVersion") ?? sdk.ota.watchdog.activeVersion,
            deviceId: stringField(req, "device_id", "deviceId"),
            openid: stringField(req, "openid"),
            deviceIdHash: stringField(req, "device_id_hash", "deviceIdHash"),
            compatLegacyMobile: boolField(req, "compat_legacy_mobile", "compatLegacyMobile") ?? false,
            requireSignature: boolField(req, "require_signature", "requireSignature") ?? false,
            keyIdFallback: stringField(req, "key_id_fallback", "keyIdFallback"),
            gameSlug: stringField(req, "game_slug", "gameSlug")
        )
        let res = try await sdk.ota.checkForUpdate(checkReq)
        switch res {
        case .upToDate:
            return OGSJSONValue.object(["status": .string("UP_TO_DATE")])
        case .forceStoreUpdate(let manifest, let storeUrl, let signatureVerified):
            return OGSJSONValue.object([
                "status": .string("FORCE_STORE_UPDATE"),
                "store_url": .string(storeUrl),
                "signature_verified": .bool(signatureVerified),
                "manifest": try toJSONValue(manifest)
            ])
        case .updateAvailable(let manifest, let signatureVerified):
            OGSUnityBridgeRuntime.shared.setLastCheckedManifest(manifest)
            return OGSJSONValue.object([
                "status": .string("UPDATE_AVAILABLE"),
                "signature_verified": .bool(signatureVerified),
                "manifest": try toJSONValue(manifest)
            ])
        }
    }
}

@_cdecl("ogsdk_ios_ota_download_update")
public func ogsdk_ios_ota_download_update(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let manifest: OGSOTAManifest
        if let manifestVal = req["manifest"] {
            manifest = try decodeModel(OGSOTAManifest.self, from: manifestVal)
        } else if let cached = OGSUnityBridgeRuntime.shared.getLastCheckedManifest() {
            manifest = cached
        } else {
            throw OGSSdkError.validation("manifest is required for ogsdk_ios_ota_download_update.")
        }
        let partialUrl = stringField(req, "partial_file_path", "partialFilePath").map { URL(fileURLWithPath: $0) }
        let ifRange = stringField(req, "if_range", "ifRange")
        let maxRetries = intField(req, "max_retries", "maxRetries") ?? 3
        let requireSig = boolField(req, "require_signature", "requireSignature") ?? false
        let existingData = stringField(req, "existing_data_b64", "existingDataB64")
            .flatMap { Data(base64Encoded: $0) } ?? Data()

        let downloaded = try await sdk.ota.downloadUpdate(
            manifest,
            existingData: existingData,
            partialFileURL: partialUrl,
            ifRange: ifRange,
            maxRetries: maxRetries,
            requireSignature: requireSig
        )
        OGSUnityBridgeRuntime.shared.storeDownloadedBundle(manifest: manifest, data: downloaded.data)
        return OGSJSONValue.object([
            "release_id": .string(manifest.releaseId),
            "version": .string(manifest.version),
            "sha256": .string(downloaded.sha256),
            "size_bytes": .int(downloaded.data.count),
            "resumed_from_bytes": .int(Int(downloaded.resumedFromBytes))
        ])
    }
}

@_cdecl("ogsdk_ios_ota_apply_update")
public func ogsdk_ios_ota_apply_update(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let manifest: OGSOTAManifest
        let bundleData: Data

        if let manifestVal = req["manifest"] {
            manifest = try decodeModel(OGSOTAManifest.self, from: manifestVal)
            if let b64 = stringField(req, "bundle_data_b64", "bundleDataB64"),
               let decoded = Data(base64Encoded: b64) {
                bundleData = decoded
            } else if let filePath = stringField(req, "bundle_file_path", "bundleFilePath") {
                bundleData = try Data(contentsOf: URL(fileURLWithPath: filePath))
            } else if let cached = OGSUnityBridgeRuntime.shared.takeDownloadedBundle(releaseId: manifest.releaseId) {
                bundleData = cached.data
            } else {
                throw OGSSdkError.validation("bundle_data_b64, bundle_file_path, or downloaded release_id is required.")
            }
        } else if let relId = stringField(req, "release_id", "releaseId"),
                  let cached = OGSUnityBridgeRuntime.shared.takeDownloadedBundle(releaseId: relId) {
            manifest = cached.manifest
            bundleData = cached.data
        } else {
            throw OGSSdkError.validation("manifest or downloaded release_id is required for ogsdk_ios_ota_apply_update.")
        }

        let requireSig = boolField(req, "require_signature", "requireSignature") ?? false
        guard let applyHook = OGSUnityBridgeRuntime.shared.getOtaApplyHandler() else {
            throw OGSSdkError.validation(
                "OTA_APPLY_HANDLER_NOT_CONFIGURED: No native OTA apply handler is registered on OGSUnityBridgeRuntime."
            )
        }
        let applyResult = try await sdk.ota.applyUpdate(
            manifest,
            bundleData: bundleData,
            requireSignature: requireSig,
            apply: applyHook
        )
        switch applyResult {
        case .applied(let version):
            return OGSJSONValue.object([
                "status": .string("APPLIED"),
                "version": .string(version)
            ])
        case .deferred(let version, let reason):
            return OGSJSONValue.object([
                "status": .string("DEFERRED"),
                "version": .string(version),
                "reason": .string(reason)
            ])
        }
    }
}

@_cdecl("ogsdk_ios_ota_mark_ready")
public func ogsdk_ios_ota_mark_ready(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { _ in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let confirmed = sdk.ota.markReady()
        return OGSJSONValue.object([
            "confirmed": .bool(confirmed),
            "active_version": .string(sdk.ota.watchdog.activeVersion),
            "last_known_good_version": .string(sdk.ota.watchdog.lastKnownGoodVersion),
            "state": .string(sdk.ota.watchdog.state.rawValue)
        ])
    }
}

@_cdecl("ogsdk_ios_ota_set_apply_blocked")
public func ogsdk_ios_ota_set_apply_blocked(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let blocked = boolField(req, "blocked") else {
            throw OGSSdkError.validation("blocked boolean field is required.")
        }
        sdk.ota.setApplyBlocked(blocked)
        return OGSJSONValue.object(["blocked": .bool(sdk.ota.isApplyBlocked())])
    }
}

@_cdecl("ogsdk_ios_ota_report_telemetry")
public func ogsdk_ios_ota_report_telemetry(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let telemetry = try decodeModel(OGSOTATelemetryRequest.self, from: .object(req))
        let accepted = try await sdk.ota.reportTelemetry(telemetry)
        return OGSJSONValue.object(["accepted": .bool(accepted)])
    }
}

@_cdecl("ogsdk_ios_invoke_profile_method")
public func ogsdk_ios_invoke_profile_method(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let methodName = stringField(req, "method_name", "methodName"), !methodName.isEmpty else {
            throw OGSSdkError.validation("method_name is required.")
        }
        let payload = req["payload"]?.objectValue ?? [:]
        let idemKey = stringField(req, "idempotency_key", "idempotencyKey")

        // Strict fail-closed STORE_SAFE allowlist: only explicitly permitted STORE_SAFE introspection methods
        // or registered profile handlers for non-store builds may execute.
        if sdk.buildProfile == "STORE_SAFE" {
            switch methodName {
            case "getBuildProfile":
                return OGSJSONValue.object([
                    "build_profile": .string(sdk.buildProfile),
                    "allowed_providers": .array(sdk.allowedProviders.map { .string($0) })
                ])
            default:
                throw OGSSdkError.policyDenied(
                    "Profile method '\(methodName)' is forbidden under STORE_SAFE build profile."
                )
            }
        }

        guard let handler = OGSUnityBridgeRuntime.shared.profileMethodHandler(for: sdk.buildProfile) else {
            throw OGSSdkError.policyDenied(
                "Profile method '\(methodName)' has no registered handler for build profile '\(sdk.buildProfile)'."
            )
        }
        return try await handler(sdk, methodName, payload, idemKey)
    }
}

// MARK: - Wave 6B Security, Account Lifecycle, ALTCHA & Telemetry @_cdecl Exports

@_cdecl("ogsdk_ios_logout")
public func ogsdk_ios_logout(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let rt = stringField(req, "refresh_token", "refreshToken")
        return try await sdk.auth.logout(refreshTokenOverride: rt)
    }
}

@_cdecl("ogsdk_ios_logout_all")
public func ogsdk_ios_logout_all(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let stepUp = stringField(req, "step_up_token", "stepUpToken")
        return try await sdk.auth.logoutAll(stepUpToken: stepUp)
    }
}

@_cdecl("ogsdk_ios_delete_account")
public func ogsdk_ios_delete_account(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let reason = stringField(req, "reason")
        let stepUp = stringField(req, "step_up_token", "stepUpToken")
        return try await sdk.auth.deleteAccount(reason: reason, stepUpToken: stepUp)
    }
}

@_cdecl("ogsdk_ios_list_sessions")
public func ogsdk_ios_list_sessions(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { _ in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let sessions = try await sdk.auth.listSessions()
        return OGSJSONValue.object(["sessions": try toJSONValue(sessions)])
    }
}

@_cdecl("ogsdk_ios_enroll_totp")
public func ogsdk_ios_enroll_totp(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.auth.enrollTotp(
            issuer: stringField(req, "issuer"),
            stepUpToken: stringField(req, "step_up_token", "stepUpToken")
        )
    }
}

@_cdecl("ogsdk_ios_activate_totp")
public func ogsdk_ios_activate_totp(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let code = stringField(req, "code"), !code.isEmpty else {
            throw OGSSdkError.validation("code is required.")
        }
        return try await sdk.auth.activateTotp(code: code)
    }
}

@_cdecl("ogsdk_ios_disable_totp")
public func ogsdk_ios_disable_totp(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let stepUp = stringField(req, "step_up_token", "stepUpToken"), !stepUp.isEmpty else {
            throw OGSSdkError.validation("step_up_token is required.")
        }
        return try await sdk.auth.disableTotp(stepUpToken: stepUp)
    }
}

@_cdecl("ogsdk_ios_regenerate_recovery_codes")
public func ogsdk_ios_regenerate_recovery_codes(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let stepUp = stringField(req, "step_up_token", "stepUpToken"), !stepUp.isEmpty else {
            throw OGSSdkError.validation("step_up_token is required.")
        }
        return try await sdk.auth.regenerateRecoveryCodes(stepUpToken: stepUp)
    }
}

@_cdecl("ogsdk_ios_verify_step_up")
public func ogsdk_ios_verify_step_up(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let verifyReq = OGSStepUpVerifyRequest(
            challengeId: stringField(req, "challenge_id", "challengeId") ?? "",
            method: stringField(req, "method") ?? "totp",
            code: stringField(req, "code"),
            recoveryCode: stringField(req, "recovery_code", "recoveryCode"),
            passkeyChallengeId: stringField(req, "passkey_challenge_id", "passkeyChallengeId"),
            passkeyCredential: (req["passkey_credential"] ?? req["passkeyCredential"])?.objectValue
        )
        return try await sdk.auth.verifyStepUp(verifyReq)
    }
}

@_cdecl("ogsdk_ios_trust_device")
public func ogsdk_ios_trust_device(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.auth.trustDevice(
            deviceId: stringField(req, "device_id", "deviceId"),
            deviceName: stringField(req, "device_name", "deviceName"),
            platform: stringField(req, "platform") ?? "IOS",
            trustDays: intField(req, "trust_days", "trustDays"),
            stepUpToken: stringField(req, "step_up_token", "stepUpToken")
        )
    }
}

@_cdecl("ogsdk_ios_list_devices")
public func ogsdk_ios_list_devices(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { _ in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let devs = try await sdk.auth.listDevices()
        return OGSJSONValue.object(["devices": try toJSONValue(devs)])
    }
}

@_cdecl("ogsdk_ios_revoke_device")
public func ogsdk_ios_revoke_device(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let devId = stringField(req, "device_id", "deviceId"), !devId.isEmpty else {
            throw OGSSdkError.validation("device_id is required.")
        }
        return try await sdk.auth.revokeDevice(
            deviceId: devId,
            stepUpToken: stringField(req, "step_up_token", "stepUpToken")
        )
    }
}

@_cdecl("ogsdk_ios_sign_device_proof")
public func ogsdk_ios_sign_device_proof(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let nonce = stringField(req, "nonce"), !nonce.isEmpty else {
            throw OGSSdkError.validation("nonce is required.")
        }
        let proof = try sdk.auth.signDeviceProof(
            nonce: nonce,
            tenantId: stringField(req, "tenant_id", "tenantId"),
            deviceId: stringField(req, "device_id", "deviceId")
        )
        return OGSJSONValue.object(["device_proof": .string(proof)])
    }
}

@_cdecl("ogsdk_ios_fetch_captcha_challenge")
public func ogsdk_ios_fetch_captcha_challenge(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.auth.fetchCaptchaChallenge(
            action: stringField(req, "action") ?? "login",
            tenantId: stringField(req, "tenant_id", "tenantId")
        )
    }
}

@_cdecl("ogsdk_ios_solve_altcha")
public func ogsdk_ios_solve_altcha(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { req in
        let challenge = try decodeModel(OGSAltchaChallenge.self, from: .object(req))
        let solved = try OGSAltchaSolver.solve(challenge)
        return OGSJSONValue.object([
            "token": .string(solved.token),
            "number": .int(Int(solved.payload.number))
        ])
    }
}

@_cdecl("ogsdk_ios_track_event")
public func ogsdk_ios_track_event(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let event = stringField(req, "event"), !event.isEmpty else {
            throw OGSSdkError.validation("event is required.")
        }
        let props = req["props"]?.objectValue ?? [:]
        let tracked = sdk.telemetry.track(event, props: props)
        return OGSJSONValue.object(["tracked": .bool(tracked != nil)])
    }
}

// MARK: - Wave 7B Game Services @_cdecl Exports

@_cdecl("ogsdk_ios_get_profile")
public func ogsdk_ios_get_profile(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { _ in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.players.getProfile()
    }
}

@_cdecl("ogsdk_ios_update_profile")
public func ogsdk_ios_update_profile(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let update = OGSUpdateProfileRequest(
            displayName: stringField(req, "display_name", "displayName"),
            avatarUrl: stringField(req, "avatar_url", "avatarUrl"),
            locale: stringField(req, "locale"),
            metadata: req["metadata"]?.objectValue
        )
        return try await sdk.players.updateProfile(update)
    }
}

@_cdecl("ogsdk_ios_list_roles")
public func ogsdk_ios_list_roles(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.players.listRoles(serverId: stringField(req, "server_id", "serverId"))
    }
}

@_cdecl("ogsdk_ios_saves_list")
public func ogsdk_ios_saves_list(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { _ in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let slots = try await sdk.saves.list()
        return OGSJSONValue.object(["slots": try toJSONValue(slots)])
    }
}

@_cdecl("ogsdk_ios_saves_get")
public func ogsdk_ios_saves_get(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let slotKey = stringField(req, "slot_key", "slotKey"), !slotKey.isEmpty else {
            throw OGSSdkError.validation("slot_key is required.")
        }
        return try await sdk.saves.get(slotKey)
    }
}

@_cdecl("ogsdk_ios_saves_put")
public func ogsdk_ios_saves_put(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let slotKey = stringField(req, "slot_key", "slotKey"), !slotKey.isEmpty else {
            throw OGSSdkError.validation("slot_key is required.")
        }
        let expRev: Int64? = intField(req, "expected_revision", "expectedRevision").map(Int64.init)
        if let payloadRaw = stringField(req, "payload_json", "payloadJson") {
            return try await sdk.saves.putRaw(slotKey, payloadJSON: Data(payloadRaw.utf8), expectedRevision: expRev)
        }
        if let payloadObj = req["payload"]?.objectValue {
            return try await sdk.saves.put(slotKey, payload: payloadObj, expectedRevision: expRev)
        }
        throw OGSSdkError.validation("payload JSON object is required.")
    }
}

@_cdecl("ogsdk_ios_saves_delete")
public func ogsdk_ios_saves_delete(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let slotKey = stringField(req, "slot_key", "slotKey"), !slotKey.isEmpty else {
            throw OGSSdkError.validation("slot_key is required.")
        }
        try await sdk.saves.delete(slotKey)
        return OGSJSONValue.object(["deleted": .bool(true)])
    }
}

@_cdecl("ogsdk_ios_catalog_list_items")
public func ogsdk_ios_catalog_list_items(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.catalog.listItems(
            locale: stringField(req, "locale"),
            buildProfile: stringField(req, "build_profile", "buildProfile")
        )
    }
}

@_cdecl("ogsdk_ios_liveops_get_offers")
public func ogsdk_ios_liveops_get_offers(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.liveops.getOffers(
            locale: stringField(req, "locale"),
            buildProfile: stringField(req, "build_profile", "buildProfile")
        )
    }
}

@_cdecl("ogsdk_ios_liveops_claim_checkin")
public func ogsdk_ios_liveops_claim_checkin(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let day = intField(req, "day") else {
            throw OGSSdkError.validation("day is required.")
        }
        return try await sdk.liveops.claimCheckin(
            day: day,
            cycleKey: stringField(req, "cycle_key", "cycleKey")
        )
    }
}

@_cdecl("ogsdk_ios_liveops_redeem_promo")
public func ogsdk_ios_liveops_redeem_promo(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let code = stringField(req, "code"), !code.isEmpty else {
            throw OGSSdkError.validation("code is required.")
        }
        return try await sdk.liveops.redeemPromo(code: code)
    }
}

@_cdecl("ogsdk_ios_mail_list")
public func ogsdk_ios_mail_list(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        let items = try await sdk.mail.list(limit: intField(req, "limit"))
        return OGSJSONValue.object(["items": try toJSONValue(items)])
    }
}

@_cdecl("ogsdk_ios_mail_mark_read")
public func ogsdk_ios_mail_mark_read(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let mailId = stringField(req, "mail_id", "mailId"), !mailId.isEmpty else {
            throw OGSSdkError.validation("mail_id is required.")
        }
        return try await sdk.mail.markRead(mailId)
    }
}

@_cdecl("ogsdk_ios_mail_claim")
public func ogsdk_ios_mail_claim(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let mailId = stringField(req, "mail_id", "mailId"), !mailId.isEmpty else {
            throw OGSSdkError.validation("mail_id is required.")
        }
        return try await sdk.mail.claim(mailId)
    }
}

@_cdecl("ogsdk_ios_leaderboards_submit")
public func ogsdk_ios_leaderboards_submit(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let boardKey = stringField(req, "board_key", "boardKey"), !boardKey.isEmpty else {
            throw OGSSdkError.validation("board_key is required.")
        }
        guard let score = intField(req, "score") else {
            throw OGSSdkError.validation("score is required.")
        }
        let durationSec = intField(req, "duration_sec", "durationSec") ?? 0
        let opts = OGSSubmitScoreOptions(
            seasonId: stringField(req, "season_id", "seasonId"),
            nonce: stringField(req, "nonce"),
            proofHmac: stringField(req, "proof_hmac", "proofHmac"),
            metadata: req["metadata"]?.objectValue
        )
        return try await sdk.leaderboards.submit(
            boardKey: boardKey,
            score: Int64(score),
            durationSec: durationSec,
            options: opts
        )
    }
}

@_cdecl("ogsdk_ios_leaderboards_get")
public func ogsdk_ios_leaderboards_get(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let boardKey = stringField(req, "board_key", "boardKey"), !boardKey.isEmpty else {
            throw OGSSdkError.validation("board_key is required.")
        }
        return try await sdk.leaderboards.get(
            boardKey: boardKey,
            season: stringField(req, "season"),
            limit: intField(req, "limit"),
            aroundMe: boolField(req, "aroundMe", "around_me") ?? false
        )
    }
}

@_cdecl("ogsdk_ios_art_get_active_manifest")
public func ogsdk_ios_art_get_active_manifest(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.art.getActiveManifest(
            gameSlug: stringField(req, "game_slug", "gameSlug"),
            locale: stringField(req, "locale"),
            platform: stringField(req, "platform") ?? "UNITY",
            cachedETag: stringField(req, "cached_etag", "cachedETag")
        )
    }
}

@_cdecl("ogsdk_ios_fonts_get_locale_font")
public func ogsdk_ios_fonts_get_locale_font(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.fonts.getLocaleFont(
            locale: stringField(req, "locale"),
            gameSlug: stringField(req, "game_slug", "gameSlug"),
            platform: stringField(req, "platform") ?? "UNITY",
            cachedETag: stringField(req, "cached_etag", "cachedETag")
        )
    }
}

@_cdecl("ogsdk_ios_i18n_load_bundle")
public func ogsdk_ios_i18n_load_bundle(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.i18n.loadBundle(
            locale: stringField(req, "locale"),
            gameSlug: stringField(req, "game_slug", "gameSlug"),
            platform: stringField(req, "platform") ?? "UNITY",
            cachedETag: stringField(req, "cached_etag", "cachedETag")
        )
    }
}

@_cdecl("ogsdk_ios_analytics_flush")
public func ogsdk_ios_analytics_flush(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.analytics.flush(sessionId: stringField(req, "session_id", "sessionId"))
    }
}

@_cdecl("ogsdk_ios_config_get_public_flags")
public func ogsdk_ios_config_get_public_flags(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { _ in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return OGSJSONValue.object(["flags": .object(sdk.config.getPublicFlags())])
    }
}

@_cdecl("ogsdk_ios_login_with_partner")
public func ogsdk_ios_login_with_partner(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let partnerSlug = stringField(req, "partner_slug", "partnerSlug"), !partnerSlug.isEmpty else {
            throw OGSSdkError.validation("partner_slug is required.")
        }
        let ts = intField(req, "timestamp").map { Int64($0) }
        return try await sdk.auth.loginWithPartner(
            partnerSlug: partnerSlug,
            token: stringField(req, "token"),
            partnerUid: stringField(req, "partner_uid", "partnerUid"),
            timestamp: ts,
            nonce: stringField(req, "nonce"),
            signature: stringField(req, "signature"),
            deviceIdHash: stringField(req, "device_id_hash", "deviceIdHash"),
            displayName: stringField(req, "display_name", "displayName"),
            captchaProvider: stringField(req, "captcha_provider", "captchaProvider"),
            captchaToken: stringField(req, "captcha_token", "captchaToken"),
            deviceProof: stringField(req, "device_proof", "deviceProof"),
            deviceId: stringField(req, "device_id", "deviceId")
        )
    }
}

@_cdecl("ogsdk_ios_lobby_get_catalog")
public func ogsdk_ios_lobby_get_catalog(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.lobby.getCatalog(
            platform: stringField(req, "platform") ?? "UNITY_IOS",
            locale: stringField(req, "locale"),
            cachedETag: stringField(req, "cached_etag", "cachedETag")
        )
    }
}

@_cdecl("ogsdk_ios_lobby_get_launch_spec")
public func ogsdk_ios_lobby_get_launch_spec(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let gameSlug = stringField(req, "game_slug", "gameSlug"), !gameSlug.isEmpty else {
            throw OGSSdkError.validation("game_slug is required.")
        }
        return try await sdk.lobby.getLaunchSpec(
            gameSlug: gameSlug,
            platform: stringField(req, "platform") ?? "UNITY_IOS",
            locale: stringField(req, "locale"),
            channel: stringField(req, "channel"),
            bundleType: stringField(req, "bundle_type", "bundleType"),
            bundleVersion: stringField(req, "bundle_version", "bundleVersion"),
            nativeVersion: stringField(req, "native_version", "nativeVersion"),
            deviceId: stringField(req, "device_id", "deviceId"),
            openid: stringField(req, "openid")
        )
    }
}

@_cdecl("ogsdk_ios_lobby_prepare_game")
public func ogsdk_ios_lobby_prepare_game(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let gameSlug = stringField(req, "game_slug", "gameSlug"), !gameSlug.isEmpty else {
            throw OGSSdkError.validation("game_slug is required.")
        }
        return try await sdk.lobby.prepareGame(
            gameSlug: gameSlug,
            platform: stringField(req, "platform") ?? "UNITY_IOS",
            channel: stringField(req, "channel") ?? "prod",
            bundleType: stringField(req, "bundle_type", "bundleType") ?? "WEB_BUNDLE_ZIP",
            nativeVersion: stringField(req, "native_version", "nativeVersion"),
            locale: stringField(req, "locale"),
            requireSignature: boolField(req, "require_signature", "requireSignature") ?? true,
            deviceId: stringField(req, "device_id", "deviceId"),
            openid: stringField(req, "openid")
        )
    }
}

private struct OGSInstalledGamesEnvelope: Encodable, Sendable {
    let games: [OGSInstalledGameRecord]
}

@_cdecl("ogsdk_ios_lobby_get_installed_games")
public func ogsdk_ios_lobby_get_installed_games(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { _ in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return OGSInstalledGamesEnvelope(games: sdk.lobby.getInstalledGames())
    }
}

@_cdecl("ogsdk_ios_lobby_clear_game_cache")
public func ogsdk_ios_lobby_clear_game_cache(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeSyncCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let gameSlug = stringField(req, "game_slug", "gameSlug"), !gameSlug.isEmpty else {
            throw OGSSdkError.validation("game_slug is required.")
        }
        try sdk.lobby.clearGameCache(gameSlug: gameSlug)
        return OGSJSONValue.object(["cleared": .bool(true), "game_slug": .string(gameSlug)])
    }
}

// MARK: - Wave 10B-2 v2.1.0 Multi-CDN Assets C Bridge

@_cdecl("ogsdk_ios_assets_list")
public func ogsdk_ios_assets_list(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        return try await sdk.assets.listAssets(
            kind: stringField(req, "kind", "asset_kind"),
            cursor: stringField(req, "cursor"),
            limit: intField(req, "limit")
        )
    }
}

@_cdecl("ogsdk_ios_assets_resolve")
public func ogsdk_ios_assets_resolve(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let assetId = stringField(req, "asset_id", "assetId"), !assetId.isEmpty else {
            throw OGSSdkError.validation("asset_id is required.")
        }
        return try await sdk.assets.resolveAsset(
            assetId: assetId,
            ttlSeconds: intField(req, "ttl_seconds", "ttlSeconds")
        )
    }
}

@_cdecl("ogsdk_ios_assets_download")
public func ogsdk_ios_assets_download(_ requestJson: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    bridgeCall(requestJson) { req in
        let sdk = try OGSUnityBridgeRuntime.shared.requireSDK()
        guard let assetId = stringField(req, "asset_id", "assetId"), !assetId.isEmpty else {
            throw OGSSdkError.validation("asset_id is required.")
        }
        let resumeData = stringField(req, "resume_bytes_b64", "resumeBytesB64").flatMap { Data(base64Encoded: $0) }
        let dl = try await sdk.assets.downloadAsset(
            assetId: assetId,
            ttlSeconds: intField(req, "ttl_seconds", "ttlSeconds"),
            resumeData: resumeData
        )
        return OGSCdnAssetDownloadBridgePayload(
            assetId: dl.assetId,
            sha256: dl.sha256,
            sizeBytes: dl.sizeBytes,
            mimeType: dl.mimeType,
            bytesB64: dl.data.base64EncodedString(),
            resolvedUrl: dl.resolvedUrl,
            attempts: dl.attempts,
            access: dl.access
        )
    }
}
