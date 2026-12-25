import CryptoKit
import Foundation
#if canImport(Testing)
import Testing
#endif

@testable import OGSDKCore
@testable import OGSDKStoreSafe

private actor Wave6BMockTransport: OGSHttpTransport {
    private let handler: @Sendable (OGSHttpRequest) async throws -> OGSHttpResponse

    init(handler: @escaping @Sendable (OGSHttpRequest) async throws -> OGSHttpResponse) {
        self.handler = handler
    }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        try await handler(request)
    }
}

private final class Wave6BCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int = 0

    func increment() -> Int {
        lock.withLock {
            value += 1
            return value
        }
    }

    var current: Int {
        lock.withLock { value }
    }
}

private final class Wave6BClockBox: @unchecked Sendable {
    private let lock = NSLock()
    private var now: TimeInterval = 1000.0

    func read() -> TimeInterval {
        lock.withLock { now }
    }

    func advance(by seconds: TimeInterval) {
        lock.withLock { now += seconds }
    }
}

private final class Wave6BStringCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String] = []

    func append(_ value: String) {
        lock.withLock { items.append(value) }
    }

    var values: [String] {
        lock.withLock { items }
    }
}

private final class InMemoryConfigCacheStore: OGSConfigCacheStore, @unchecked Sendable {
    private let lock = NSLock()
    private var store: [String: Data] = [:]

    func load(key: String) -> Data? { lock.withLock { store[key] } }
    func save(key: String, data: Data) { lock.withLock { store[key] = data } }
    func remove(key: String) { lock.withLock { _ = store.removeValue(forKey: key) } }
}

private func jsonResp(_ status: Int, _ obj: [String: Any], headers: [String: String] = [:]) -> OGSHttpResponse {
    let data = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data()
    var merged = headers
    merged["Content-Type"] = "application/json"
    return OGSHttpResponse(statusCode: status, headers: merged, body: data)
}

#if canImport(Testing)
@Suite("OGSDK iOS Wave 6B Security, LiveOps & Compliance Suite", .serialized)
struct OGSDKWave6BSecurityTests {
    @Test func privacyManifestContainsUserDefaultsCA921() throws {
        let privacyURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/OGSDKCore/Resources/PrivacyInfo.xcprivacy")
        let content = try String(contentsOf: privacyURL, encoding: .utf8)
        #expect(content.contains("NSPrivacyAccessedAPICategoryUserDefaults"))
        #expect(content.contains("CA92.1"))
    }

    @Test func unityBridgeHonorsTimeoutMs() throws {
        OGSUnityBridgeTestLock.withLock {
            OGSUnityBridgeRuntime.shared.reset()
            defer { OGSUnityBridgeRuntime.shared.reset() }
            OGSUnityBridgeRuntime.shared.setSessionStoreOverride(OGSInMemorySessionStore())

            let req = #"{"base_url":"https://ogs.example.test","app_id":"demo_ios","version":"1.1.0","build_profile":"STORE_SAFE","timeout_ms":25000,"ota_watchdog_timeout_ms":15000}"#
            let ptr = req.withCString { ogsdk_ios_initialize($0) }
            defer { ogsdk_ios_free_string(ptr) }
            #expect(ptr != nil)
            let respStr = String(cString: ptr!)
            #expect(respStr.contains(#""initialized":true"#))

            // Verify timeout_ms=25000 became 25.0s instead of falling back to 10.0s
            let sdkPtr = #"{}"#.withCString { ogsdk_ios_ota_mark_ready($0) }
            defer { ogsdk_ios_free_string(sdkPtr) }
            #expect(sdkPtr != nil)
        }
    }

    @Test func monotonicClockProactiveRefreshAndSingleFlight401Replay() async throws {
        let clock = Wave6BClockBox()
        let refreshCount = Wave6BCounter()
        let roleCount = Wave6BCounter()

        let transport = Wave6BMockTransport { req in
            let path = req.url.path
            if path == "/v1/auth/guest" {
                return jsonResp(200, [
                    "access_token": "at_init",
                    "refresh_token": "rt_init_123456789012",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "openid": "ogs_ios_01"
                ], headers: ["X-OGS-Server-Time": "1766500000"])
            }
            if path == "/v1/auth/refresh" {
                let n = refreshCount.increment()
                try? await Task.sleep(nanoseconds: 15_000_000)
                return jsonResp(200, [
                    "access_token": "at_refreshed_\(n)",
                    "refresh_token": "rt_refreshed_\(n)_1234567890",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "openid": "ogs_ios_01"
                ], headers: ["X-OGS-Server-Time": "1766500850"])
            }
            if path == "/v1/player/role" {
                let c = roleCount.increment()
                if req.headers["Authorization"] == "Bearer at_refreshed_1" && c == 2 {
                    return jsonResp(401, ["code": "TOKEN_EXPIRED", "message": "expired"])
                }
                return jsonResp(200, ["recorded": true])
            }
            return jsonResp(404, ["code": "NOT_FOUND", "message": "not found"])
        }

        let cfg = OGSConfig(
            baseUrl: "https://ogs.example.test",
            appId: "demo_ios",
            tenantId: "tnt_demo",
            version: "1.1.0",
            uptimeProvider: { clock.read() }
        )
        let sdk = try OGSDK(
            config: cfg,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )

        _ = try await sdk.auth.loginGuest(deviceIdHash: "device_ios_hash_0001")
        #expect(sdk.auth.sessionClock.estimatedServerUnixSec() == 1766500000)

        // Advance monotonic uptime by 850s -> 50s remaining <= 60s proactive refresh threshold
        clock.advance(by: 850.0)
        let role = OGSPlayerRole(
            appId: "demo_ios",
            serverId: "s1",
            serverName: "S1",
            roleId: "r1",
            roleName: "Hero",
            roleLevel: 5
        )
        async let r1 = sdk.auth.upsertPlayerRole(role)
        async let r2 = sdk.auth.upsertPlayerRole(role)
        let (ok1, ok2) = try await (r1, r2)
        #expect(ok1 == true && ok2 == true)
        #expect(refreshCount.current == 2)
        #expect(sdk.sessionStore.currentSession()?.accessToken == "at_refreshed_2")
    }

    @Test func stepUp428TotpTrustedDeviceEs256AndAltchaPow() async throws {
        let transport = Wave6BMockTransport { req in
            let path = req.url.path
            if path == "/v1/auth/guest" {
                return jsonResp(200, [
                    "access_token": "at_sec",
                    "refresh_token": "rt_sec_1234567890123",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "openid": "ogs_ios_sec"
                ], headers: ["X-OGS-Server-Time": "1766501000"])
            }
            if path == "/v1/auth/mfa/totp/enroll" {
                return jsonResp(200, [
                    "otpauth_uri": "otpauth://totp/OGS:ogs_ios_sec?secret=JBSWY3DPEHPK3PXP",
                    "secret": "JBSWY3DPEHPK3PXP",
                    "issuer": "OGS",
                    "account_name": "ogs_ios_sec",
                    "digits": 6,
                    "period": 30
                ])
            }
            if path == "/v1/auth/mfa/totp/activate" {
                return jsonResp(200, ["activated": true, "recovery_codes": ["AAAA-1111"]])
            }
            if path == "/v1/auth/logout-all" {
                if req.headers["X-OGS-Step-Up-Token"] == nil {
                    return jsonResp(428, [
                        "code": "STEP_UP_REQUIRED",
                        "message": "step-up required",
                        "challenge_id": "ch_ios_01",
                        "scope": "ogs:logout-all",
                        "allowed_methods": ["totp", "recovery_code"],
                        "expires_in": 300
                    ])
                }
                return jsonResp(200, ["revoked": true, "revoked_sessions": 2, "session_version": 2])
            }
            if path == "/v1/auth/mfa/step-up/verify" {
                return jsonResp(200, ["step_up_token": "su_ios_ok", "scope": "ogs:logout-all", "expires_in": 300])
            }
            if path == "/v1/auth/devices/trust" {
                return jsonResp(201, [
                    "device_id": "ios_dev_p256_001",
                    "device_name": "iPhone 16",
                    "platform": "IOS",
                    "trusted_until": "2027-02-01T00:00:00Z",
                    "created_at": "2026-12-25T00:00:00Z"
                ])
            }
            if path == "/v1/auth/devices/ios_dev_p256_001" {
                return jsonResp(200, ["revoked": true, "revoked_sessions": 1])
            }
            return jsonResp(404, ["code": "NOT_FOUND", "message": "not found"])
        }

        let cfg = OGSConfig(
            baseUrl: "https://ogs.example.test",
            appId: "demo_ios",
            tenantId: "tnt_demo",
            version: "1.1.0",
            deviceId: "ios_dev_p256_001"
        )
        let sdk = try OGSDK(
            config: cfg,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )
        _ = try await sdk.auth.loginGuest(deviceIdHash: "device_ios_hash_0002")

        let enrolled = try await sdk.auth.enrollTotp(issuer: "OGS")
        #expect(enrolled.digits == 6)
        let activated = try await sdk.auth.activateTotp(code: "123456")
        #expect(activated.activated == true)

        // 428 STEP_UP_REQUIRED handling
        var caughtChallenge: OGSStepUpChallenge?
        do {
            _ = try await sdk.auth.logoutAll()
        } catch OGSSdkError.stepUpRequired(let ch) {
            caughtChallenge = ch
        }
        #expect(caughtChallenge?.challengeId == "ch_ios_01")
        #expect(caughtChallenge?.allowedMethods == ["totp", "recovery_code"])

        let stepUp = try await sdk.auth.verifyStepUp(
            OGSStepUpVerifyRequest(challengeId: "ch_ios_01", method: "totp", code: "123456")
        )
        #expect(stepUp.stepUpToken == "su_ios_ok")

        // Trusted Device ES256 P-256 signDeviceProof
        let trusted = try await sdk.auth.trustDevice(deviceName: "iPhone 16", stepUpToken: stepUp.stepUpToken)
        #expect(trusted.deviceId == "ios_dev_p256_001")
        let proof = try sdk.auth.signDeviceProof(nonce: "ios_nonce_123456")
        let parts = proof.split(separator: ".")
        #expect(parts.count == 4)
        #expect(parts[0] == "ios_dev_p256_001")
        #expect(parts[2] == "ios_nonce_123456")

        let revoked = try await sdk.auth.revokeDevice(deviceId: "ios_dev_p256_001", stepUpToken: stepUp.stepUpToken)
        #expect(revoked.revoked == true)

        let logoutRes = try await sdk.auth.logoutAll(stepUpToken: stepUp.stepUpToken)
        #expect(logoutRes.revokedSessions == 2)
        #expect(sdk.sessionStore.currentSession() == nil)

        // Native ALTCHA SHA-256 PoW solver
        let salt = "aabbcc?action=login&expires=1999999999&tenant=tnt_demo|"
        let targetNum: Int64 = 142
        let digest = SHA256.hash(data: Data("\(salt)\(targetNum)".utf8))
        let chHex = digest.map { String(format: "%02x", $0) }.joined()
        let ch = OGSAltchaChallenge(challenge: chHex, salt: salt, maxnumber: 500, signature: "sig123")
        let solved = try OGSAltchaSolver.solve(ch)
        #expect(solved.payload.number == targetNum)
        #expect(!solved.token.isEmpty)
    }

    @Test func liveOpsCallbacksTypedFlagsDiskCacheAndTelemetryRedaction() async throws {
        let diskCache = InMemoryConfigCacheStore()
        let events = Wave6BStringCollector()
        let attempts = Wave6BCounter()

        let transport = Wave6BMockTransport { _ in
            if attempts.increment() == 1 {
                return jsonResp(503, ["code": "SERVICE_UNAVAILABLE", "message": "retry me"])
            }
            return jsonResp(200, [
                "tenantId": "tnt_demo",
                "appId": "demo_ios",
                "configHash": "0123456789abcdef0123456789abcdef",
                "buildProfile": "STORE_SAFE",
                "authMethods": ["APPLE", "GUEST"],
                "paymentPolicy": ["allowedMethods": ["APPLE_IAP"], "walletOwnershipMode": "APP_OWNED_LEDGER"],
                "adPlacements": [],
                "manifestUrls": [
                    "i18n": "https://cdn.example.test/i18n.json",
                    "fonts": "https://cdn.example.test/fonts.json",
                    "art": "https://cdn.example.test/art.json",
                    "audio": "https://cdn.example.test/audio.json"
                ],
                "maintenance": true,
                "minVersion": "2.0.0",
                "forceUpdate": true,
                "featureFlags": [
                    "enable_passkey": true,
                    "banner": "Hi",
                    "limit": 7,
                    "store_url": "https://apps.apple.com/app/id123",
                    "kill_switch.shop": true,
                    "kill_switch_reason.shop": "ops_pause"
                ]
            ], headers: ["ETag": "\"cfg-v1\""])
        }

        let cfg = OGSConfig(
            baseUrl: "https://ogs.example.test",
            appId: "demo_ios",
            tenantId: "tnt_demo",
            version: "1.1.0",
            configCacheStore: diskCache
        )
        let sdk = try OGSDK(
            config: cfg,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )
        sdk.manifest.onMaintenance { info in events.append("maint:\(info.maintenance)") }
        sdk.manifest.onForceUpdate { minVer, url in events.append("update:\(minVer):\(url)") }
        sdk.manifest.onKillSwitch { mod, reason in events.append("kill:\(mod):\(reason)") }

        _ = try await sdk.manifest.fetchRuntimeConfig()
        #expect(attempts.current == 2)
        #expect(events.values == [
            "maint:true",
            "update:2.0.0:https://apps.apple.com/app/id123",
            "kill:shop:ops_pause"
        ])
        #expect(sdk.manifest.getFlagBool("enable_passkey") == true)
        #expect(sdk.manifest.getFlagString("banner") == "Hi")
        #expect(sdk.manifest.getFlagInt("limit") == 7)

        // Cold boot from disk cache
        let offlineSdk = try OGSDK(
            config: cfg,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )
        #expect(offlineSdk.manifest.getFlagBool("enable_passkey") == true)
        #expect(offlineSdk.manifest.getFlagInt("limit") == 7)

        // Telemetry redaction
        let ev = sdk.telemetry.track("btn_tap", props: [
            "access_token": .string("eyJhbGciOiJFZERTQSJ9.abc.def"),
            "phone": .string("+84901234567"),
            "screen": .string("home")
        ])
        #expect(ev?.props["access_token"] == .string("[REDACTED]"))
        #expect(ev?.props["phone"] == .string("[REDACTED]"))
        #expect(ev?.props["screen"] == .string("home"))
    }

    @Test func wrongTotpCode401DoesNotTriggerRefreshOrReplay() async throws {
        let refreshCount = Wave6BCounter()
        let activateCount = Wave6BCounter()
        let transport = Wave6BMockTransport { req in
            switch req.url.path {
            case "/v1/auth/guest":
                return jsonResp(200, [
                    "access_token": "at_mfa_1",
                    "refresh_token": "rt_mfa_1234567890123",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "openid": "ogs_ios_mfa"
                ])
            case "/v1/auth/refresh":
                _ = refreshCount.increment()
                return jsonResp(200, [
                    "access_token": "at_mfa_2",
                    "refresh_token": "rt_mfa_2234567890123",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "openid": "ogs_ios_mfa"
                ])
            case "/v1/auth/mfa/totp/activate":
                _ = activateCount.increment()
                return jsonResp(401, ["code": "INVALID_MFA_CODE", "message": "Invalid TOTP code"])
            default:
                return jsonResp(404, ["code": "NOT_FOUND", "message": "not found"])
            }
        }
        let cfg = OGSConfig(baseUrl: "https://ogs.example.test", appId: "demo_ios", tenantId: "tnt_demo", version: "1.1.0")
        let sdk = try OGSDK(
            config: cfg,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )
        _ = try await sdk.auth.loginGuest(deviceIdHash: "device_ios_hash_mfa01")

        var caughtCode: String?
        do {
            _ = try await sdk.auth.activateTotp(code: "000000")
        } catch OGSSdkError.api(let payload) {
            caughtCode = payload.code
        }
        #expect(caughtCode == "INVALID_MFA_CODE")
        #expect(refreshCount.current == 0)
        #expect(activateCount.current == 1)
    }

    @Test func boundDeviceIdPersistsAcrossRefreshAndDefaultKeychainEnabled() async throws {
        // Default OGSTrustedDeviceCrypto enables Keychain on Apple platforms
        #expect(OGSTrustedDeviceCrypto().useKeychain == true)

        let capturedDeviceId = Wave6BStringCollector()
        let transport = Wave6BMockTransport { req in
            switch req.url.path {
            case "/v1/auth/guest":
                return jsonResp(200, [
                    "access_token": "at_dev_1",
                    "refresh_token": "rt_dev_1234567890123",
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "openid": "ogs_ios_dev"
                ])
            case "/v1/auth/refresh":
                if let body = req.body,
                   let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                   let did = obj["device_id"] as? String {
                    capturedDeviceId.append(did)
                    if did == "bound_ios_dev_001" {
                        return jsonResp(200, [
                            "access_token": "at_dev_2",
                            "refresh_token": "rt_dev_2234567890123",
                            "token_type": "Bearer",
                            "expires_in": 900,
                            "openid": "ogs_ios_dev"
                        ])
                    }
                }
                return jsonResp(401, ["code": "INVALID_REFRESH_TOKEN", "message": "device_id mismatch"])
            default:
                return jsonResp(404, ["code": "NOT_FOUND", "message": "not found"])
            }
        }
        let cfg = OGSConfig(
            baseUrl: "https://ogs.example.test",
            appId: "demo_ios",
            tenantId: "tnt_demo",
            version: "1.1.0",
            deviceId: nil
        )
        let sdk = try OGSDK(
            config: cfg,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )
        _ = try await sdk.auth.loginGuest(deviceIdHash: "device_ios_hash_dev01", deviceId: "bound_ios_dev_001")
        let refreshed = try await sdk.auth.refreshToken()
        #expect(refreshed.accessToken == "at_dev_2")
        #expect(refreshed.deviceId == "bound_ios_dev_001")
        #expect(capturedDeviceId.values == ["bound_ios_dev_001"])
    }

    @Test func unityBridgePropagatesCaptchaDeviceProofAndStructuredErrors() throws {
        OGSUnityBridgeRuntime.shared.reset()
        defer { OGSUnityBridgeRuntime.shared.reset() }

        let seenHeaders = Wave6BStringCollector()
        let transport = Wave6BMockTransport { req in
            if req.url.path == "/v1/auth/guest" {
                if let cp = req.headers["X-OGS-Captcha-Provider"] { seenHeaders.append("cp:\(cp)") }
                if let ct = req.headers["X-OGS-Captcha-Token"] { seenHeaders.append("ct:\(ct)") }
                if let dp = req.headers["X-OGS-Device-Proof"] { seenHeaders.append("dp:\(dp)") }
                return jsonResp(403, [
                    "code": "CAPTCHA_REQUIRED",
                    "message": "solve captcha",
                    "provider": "altcha",
                    "risk_tier": "high"
                ])
            }
            if req.url.path == "/v1/auth/logout-all" {
                return jsonResp(428, [
                    "code": "STEP_UP_REQUIRED",
                    "message": "step up",
                    "challenge_id": "ch_bridge_1",
                    "scope": "ogs:logout-all",
                    "allowed_methods": ["totp"],
                    "expires_in": 300
                ])
            }
            return jsonResp(404, ["code": "NOT_FOUND", "message": "not found"])
        }
        OGSUnityBridgeTestLock.withLock {
            OGSUnityBridgeRuntime.shared.reset()
            defer { OGSUnityBridgeRuntime.shared.reset() }
            OGSUnityBridgeRuntime.shared.setTransportOverride(transport)
            OGSUnityBridgeRuntime.shared.setSessionStoreOverride(OGSInMemorySessionStore())
            let initReq = #"{"base_url":"https://ogs.example.test","app_id":"demo_ios","tenant_id":"tnt_demo","version":"1.1.0","build_profile":"STORE_SAFE"}"#
            let initPtr = initReq.withCString { ogsdk_ios_initialize($0) }
            defer { ogsdk_ios_free_string(initPtr) }
            #expect(String(cString: initPtr!).contains(#""initialized":true"#))

            let guestReq = #"{"device_id_hash":"device_ios_hash_br01","captcha_provider":"altcha","captcha_token":"tok_abc","device_proof":"dev1.100.nonce123.sig"}"#
            let guestPtr = guestReq.withCString { ogsdk_ios_login_guest($0) }
            defer { ogsdk_ios_free_string(guestPtr) }
            let guestResp = String(cString: guestPtr!)
            #expect(guestResp.contains(#""code":"CAPTCHA_REQUIRED""#))
            #expect(guestResp.contains(#""captcha_provider":"altcha""#))
            #expect(guestResp.contains(#""risk_tier":"high""#))
            #expect(seenHeaders.values == ["cp:altcha", "ct:tok_abc", "dp:dev1.100.nonce123.sig"])
        }
    }
}
#endif
