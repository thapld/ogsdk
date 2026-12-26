import CryptoKit
import Foundation
#if canImport(Testing)
import Testing
#endif

@testable import OGSDKCore
@testable import OGSDKStoreSafe
@testable import OGSDKWebPortalMiniApp

#if canImport(Testing)

private actor Wave9BLobbyMockTransport: OGSHttpTransport {
    private let signingKey: Curve25519.Signing.PrivateKey
    private let bundleV1: Data
    private let bundleV2: Data
    private let shaV1: String
    private let shaV2: String

    private var catalogHits = 0
    private var cold304Sent = false
    private var bundleDownloads = 0
    private var corruptBundle = false
    private var pointerVer: Int64 = 1
    private var version = "1.1.0"
    private var bundleType = "WEB_BUNDLE_ZIP"
    private var useV2 = false

    init(signingKey: Curve25519.Signing.PrivateKey, bundleV1: Data, bundleV2: Data) {
        self.signingKey = signingKey
        self.bundleV1 = bundleV1
        self.bundleV2 = bundleV2
        self.shaV1 = OGSOTACanonical.sha256Hex(bundleV1)
        self.shaV2 = OGSOTACanonical.sha256Hex(bundleV2)
    }

    func setCorruptBundle(_ v: Bool) { corruptBundle = v }
    func setBundleVersion(pointer: Int64, version: String, useV2: Bool, bundleType: String = "WEB_BUNDLE_ZIP") {
        self.pointerVer = pointer
        self.version = version
        self.useV2 = useV2
        self.bundleType = bundleType
    }
    func getCatalogHits() -> Int { catalogHits }
    func getBundleDownloads() -> Int { bundleDownloads }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        let path = request.url.path
        if path.hasPrefix("/v1/lobby/") {
            guard request.headers["X-OGS-App-Key"] == "appk_ios_lobby" else {
                return OGSHttpResponse(statusCode: 401, headers: [:], body: Data(#"{"code":"UNAUTHORIZED","message":"missing app key"}"#.utf8))
            }
        }

        if path == "/v1/lobby/catalog" {
            catalogHits += 1
            if !cold304Sent {
                cold304Sent = true
                return OGSHttpResponse(statusCode: 304, headers: [:], body: Data())
            }
            if request.headers["If-None-Match"] == "W/\"cat-ios-1\"" {
                return OGSHttpResponse(statusCode: 304, headers: ["ETag": "W/\"cat-ios-1\""], body: Data())
            }
            let body = Data(##"{"tenant_id":"tnt_portal","app_id":"portal-global","platform":"IOS","build_profile":"STORE_SAFE","locale":"en","release_type":"MULTI_GAME_PORTAL","display_name":"Global iOS","portal_endpoints":{"api_url":"https://api.portal.example"},"portal_theme":{"primary":"#113355"},"banners":[],"auth_methods":["APPLE","GUEST"],"config_hash":"1122334455667788","games":[{"game_slug":"card-demo","title":"Card Demo","subtitle":"Arena","description":"Battle","cover_url":"https://cdn.example.net/c.webp","icon_url":"https://cdn.example.net/i.webp","banner_url":"","preview_video_url":"","category":"card","tags":["hot"],"badges":["NEW"],"sort_order":1,"maintenance":false,"maintenance_message":"","min_native_version":"1.0.0","launch_mode":"WEB_BUNDLE","asset_variant":"mobile-lite","asset_version":"1.1.0","config_hash":"aabbccdd11223344"}]}"##.utf8)
            return OGSHttpResponse(statusCode: 200, headers: ["ETag": "W/\"cat-ios-1\"", "X-OGS-Config-Hash": "1122334455667788"], body: body)
        }

        if path == "/v1/lobby/games/maint-game/launch" {
            let body = Data(#"{"tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"maint-game","platform":"IOS","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":true,"maintenance_message":"Down","min_native_version":"1.0.0","asset_version":"1.0.0","config_hash":"deadbeef00112233","metadata":{"title":"Maint"},"assets":{},"endpoints":{},"custom_meta":{}}"#.utf8)
            return OGSHttpResponse(statusCode: 200, headers: ["ETag": "W/\"maint-ios\""], body: body)
        }

        if path == "/v1/lobby/games/card-demo/launch" {
            let activeData = useV2 ? bundleV2 : bundleV1
            let activeSha = useV2 ? shaV2 : shaV1
            let activeUrl = useV2 ? "https://cdn.example.net/card-v2.zip" : "https://cdn.example.net/card-v1.zip"
            let canonV2 = OGSOTACanonical.buildCanonicalStringV2(
                tenantId: "tnt_portal",
                appId: "portal-global",
                platform: "ios",
                channel: "prod",
                bundleType: bundleType,
                version: version,
                minNativeVersion: "1.0.0",
                sha256: activeSha,
                sizeBytes: Int64(activeData.count),
                forceStoreUpdate: false,
                storeUrl: "",
                files: nil,
                pointerVersion: pointerVer,
                gameSlug: "card-demo"
            )
            let sig = try signingKey.signature(for: Data(canonV2.utf8)).base64EncodedString()
            let json = """
            {"tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"IOS","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"maintenance_message":"","min_native_version":"1.0.0","asset_variant":"mobile-lite","asset_version":"\(version)","config_hash":"aabbccdd11223344","metadata":{"title":"Card Demo"},"assets":{"cdn_base_url":"https://cdn.example.net","asset_variant":"mobile-lite","art":{"table":"https://cdn.example.net/t.webp"}},"endpoints":{"api_url":"https://api.card.example","ws_url":"wss://ws.card.example"},"custom_meta":{},"ota_bundle":{"release_id":"rel_\(pointerVer)","tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"ios","channel":"prod","bundle_type":"\(bundleType)","build_profile":"STORE_SAFE","version":"\(version)","min_native_version":"1.0.0","url":"\(activeUrl)","sha256":"\(activeSha)","size_bytes":\(activeData.count),"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":\(pointerVer),"ed25519_key_id":"k1","ed25519_sig_v2_b64":"\(sig)","published_at":"2026-12-25T00:00:00Z"}}
            """
            return OGSHttpResponse(statusCode: 200, headers: ["ETag": "W/\"launch-\(pointerVer)\""], body: Data(json.utf8))
        }

        if path == "/card-v1.zip" || path == "/card-v2.zip" {
            bundleDownloads += 1
            let payload = path.contains("v2") ? bundleV2 : bundleV1
            let out = corruptBundle ? Data(repeating: 0x58, count: payload.count) : payload
            return OGSHttpResponse(statusCode: 200, headers: ["Content-Length": "\(out.count)"], body: out)
        }

        if path == "/v1/ota/telemetry" {
            return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(#"{"accepted":true}"#.utf8))
        }

        return OGSHttpResponse(statusCode: 404, headers: [:], body: Data(#"{"code":"NOT_FOUND","message":"not found"}"#.utf8))
    }
}

private actor Wave9BPartnerMockTransport: OGSHttpTransport {
    private var seenBodies: [[String: Any]] = []
    private var seenHeaders: [[String: String]] = []

    func getSeenHeaders() -> [[String: String]] { seenHeaders }
    func getSeenBodies() -> [[String: Any]] { seenBodies }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        if request.url.path == "/v1/auth/partner/exchange" {
            let bodyObj = (try? JSONSerialization.jsonObject(with: request.body ?? Data()) as? [String: Any]) ?? [:]
            seenBodies.append(bodyObj)
            seenHeaders.append(request.headers)
            let slug = (bodyObj["partner_slug"] as? String) ?? "unknown"
            let resp = """
            {"access_token":"at_\(slug)_ios_123456","refresh_token":"rt_\(slug)_ios_1234567890123456","token_type":"Bearer","expires_in":900,"openid":"ogs_\(slug)_ios"}
            """
            return OGSHttpResponse(statusCode: 200, headers: ["Content-Type": "application/json"], body: Data(resp.utf8))
        }
        if request.url.path == "/v1/auth/logout" {
            return OGSHttpResponse(statusCode: 200, headers: ["Content-Type": "application/json"], body: Data(#"{"revoked":true}"#.utf8))
        }
        return OGSHttpResponse(statusCode: 404, headers: [:], body: Data(#"{"code":"NOT_FOUND","message":"not found"}"#.utf8))
    }
}

private actor Wave9BAnalyticsRequeueTransport: OGSHttpTransport {
    private var reqCount = 0
    private var fired503 = false
    private var acceptedNames: [String] = []

    func getAcceptedNames() -> [String] { acceptedNames }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        let obj = (try? JSONSerialization.jsonObject(with: request.body ?? Data()) as? [String: Any]) ?? [:]
        let events = (obj["events"] as? [[String: Any]]) ?? []
        let names = events.compactMap { $0["name"] as? String }
        reqCount += 1

        if reqCount <= 2 || names.count == 20 {
            return OGSHttpResponse(statusCode: 500, headers: [:], body: Data(#"{"code":"INTERNAL","message":"boom"}"#.utf8))
        }
        if names.allSatisfy({ $0 == "ev_0" || $0 == "ev_1" }) && acceptedNames.isEmpty {
            return OGSHttpResponse(statusCode: 500, headers: [:], body: Data(#"{"code":"INTERNAL","message":"500"}"#.utf8))
        }
        if names.contains("ev_2") && !names.contains("ev_10") {
            if names.contains("ev_0") || names.contains("ev_1") {
                return OGSHttpResponse(statusCode: 500, headers: [:], body: Data(#"{"code":"INTERNAL","message":"bisect"}"#.utf8))
            }
            acceptedNames.append(contentsOf: names)
            return OGSHttpResponse(statusCode: 200, headers: [:], body: Data("{\"accepted\":\(names.count)}".utf8))
        }
        if !fired503 && names.contains("ev_10") && acceptedNames.count == 8 {
            fired503 = true
            return OGSHttpResponse(statusCode: 503, headers: [:], body: Data(#"{"code":"UNAVAILABLE","message":"503"}"#.utf8))
        }
        acceptedNames.append(contentsOf: names)
        return OGSHttpResponse(statusCode: 200, headers: [:], body: Data("{\"accepted\":\(names.count)}".utf8))
    }
}

@Suite("OGSDK Wave 9B Lobby, Partner SSO & Per-Game OTA Tests")
struct OGSDKWave9BLobbyPartnerTests {

    @Test("Per-Game OTA Ed25519 v2 golden test vectors & cross-game replay rejection")
    func testPerGameOtaGoldenVectors() throws {
        let here = URL(fileURLWithPath: #filePath)
        let repoRoot = here
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let vecURL = repoRoot.appendingPathComponent("contracts/test-vectors/ota-ed25519-canonical.json")
        let raw = try Data(contentsOf: vecURL)
        let doc = try #require(try JSONSerialization.jsonObject(with: raw) as? [String: Any])
        let keyObj = try #require(doc["test_signing_key_per_game_v2"] as? [String: Any])
        let pubB64 = try #require(keyObj["public_key_b64"] as? String)
        let vectors = try #require(doc["per_game_signature_v2_vectors"] as? [[String: Any]])
        #expect(!vectors.isEmpty)

        for v in vectors {
            let slug = v["game_slug"] as! String
            let tenant = v["tenant_id"] as! String
            let app = v["app_id"] as! String
            let plat = v["platform"] as! String
            let chan = v["channel"] as! String
            let btype = v["bundle_type"] as! String
            let ver = v["version"] as! String
            let minVer = v["min_native_version"] as! String
            let sha = v["sha256"] as! String
            let size = (v["size_bytes"] as! NSNumber).int64Value
            let ptr = (v["pointer_version"] as! NSNumber).int64Value

            let canonV1 = OGSOTACanonical.buildCanonicalString(
                tenantId: tenant, appId: app, platform: plat, channel: chan,
                bundleType: btype, version: ver, minNativeVersion: minVer,
                sha256: sha, sizeBytes: size, gameSlug: slug
            )
            #expect(canonV1 == (v["expected_canonical_string_v1"] as! String))
            #expect(OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubB64, canonicalString: canonV1, signatureB64: v["expected_ed25519_sig_v1_b64"] as! String
            ))

            let canonV2 = OGSOTACanonical.buildCanonicalStringV2(
                tenantId: tenant, appId: app, platform: plat, channel: chan,
                bundleType: btype, version: ver, minNativeVersion: minVer,
                sha256: sha, sizeBytes: size,
                forceStoreUpdate: v["force_store_update"] as! Bool,
                storeUrl: v["store_url"] as! String,
                files: nil, pointerVersion: ptr, gameSlug: slug
            )
            #expect(canonV2 == (v["expected_canonical_string"] as! String))
            #expect(OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubB64, canonicalString: canonV2, signatureB64: v["expected_ed25519_sig_b64"] as! String
            ))

            // Cross-game replay blocked
            let otherCanon = OGSOTACanonical.buildCanonicalStringV2(
                tenantId: tenant, appId: app, platform: plat, channel: chan,
                bundleType: btype, version: ver, minNativeVersion: minVer,
                sha256: sha, sizeBytes: size,
                forceStoreUpdate: v["force_store_update"] as! Bool,
                storeUrl: v["store_url"] as! String,
                files: nil, pointerVersion: ptr, gameSlug: "other-game"
            )
            #expect(!OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubB64, canonicalString: otherCanon, signatureB64: v["expected_ed25519_sig_b64"] as! String
            ))

            // App-level replay blocked
            let appCanon = OGSOTACanonical.buildCanonicalStringV2(
                tenantId: tenant, appId: app, platform: plat, channel: chan,
                bundleType: btype, version: ver, minNativeVersion: minVer,
                sha256: sha, sizeBytes: size,
                forceStoreUpdate: v["force_store_update"] as! Bool,
                storeUrl: v["store_url"] as! String,
                files: nil, pointerVersion: ptr, gameSlug: nil
            )
            #expect(!OGSOTACanonical.verifyEd25519Signature(
                publicKeyB64: pubB64, canonicalString: appCanon, signatureB64: v["expected_ed25519_sig_b64"] as! String
            ))
        }
    }

    @Test("ogsdk.lobby catalog (ETag/304 + cold-304 recovery), launch, prepareGame (Ed25519 v2, SHA-256, maintenance, STORE_SAFE, cache)")
    func testLobbyEndToEnd() async throws {
        let privKey = Curve25519.Signing.PrivateKey()
        let pubB64 = privKey.publicKey.rawRepresentation.base64EncodedString()
        let bundleV1 = Data("PK\u{03}\u{04}ios-card-demo-v1-bytes".utf8)
        let bundleV2 = Data("PK\u{03}\u{04}ios-card-demo-v2-bytes-updated".utf8)
        let transport = Wave9BLobbyMockTransport(signingKey: privKey, bundleV1: bundleV1, bundleV2: bundleV2)

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ogs-ios-lobby-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.test",
            appId: "portal-global",
            appKey: "appk_ios_lobby",
            tenantId: "tnt_portal",
            version: "1.0.0",
            otaPublicKeys: ["k1": pubB64],
            otaStateStore: OGSInMemoryOTAStateStore(),
            lobbyCacheStore: OGSFileLobbyCacheStore(baseDirectory: tmpDir)
        )
        let sdk = try OGSDK(
            config: config,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore()
        )

        // 1. Cold-304 recovery + cached 304
        let cat1 = try await sdk.lobby.getCatalog()
        #expect(cat1.displayName == "Global iOS")
        #expect(cat1.games.count == 1)
        #expect(await transport.getCatalogHits() == 2)

        let cat2 = try await sdk.lobby.getCatalog()
        #expect(cat2.notModified == true)
        #expect(await transport.getCatalogHits() == 3)

        // 2. Maintenance returns cleanly without downloading
        let maint = try await sdk.lobby.prepareGame(gameSlug: "maint-game")
        #expect(maint.maintenance == true)
        #expect(await transport.getBundleDownloads() == 0)

        // 3. Corrupt SHA-256 fails closed before committing cache
        await transport.setCorruptBundle(true)
        var shaFailed = false
        do {
            _ = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        } catch {
            shaFailed = true
        }
        #expect(shaFailed == true)
        #expect(sdk.lobby.getInstalledGames().isEmpty)
        await transport.setCorruptBundle(false)

        // 4. Clean prepareGame downloads, verifies Ed25519 v2 + SHA-256, reports progress, caches
        let phaseBox = NSLock()
        final class PhaseCollector: @unchecked Sendable {
            let lock = NSLock()
            var phases: [String] = []
            func add(_ p: String) { lock.withLock { phases.append(p) } }
        }
        let collector = PhaseCollector()
        _ = phaseBox
        let ctx1 = try await sdk.lobby.prepareGame(gameSlug: "card-demo", onProgress: { p in
            collector.add(p.phase)
        })
        #expect(ctx1.maintenance == false)
        #expect(ctx1.fromCache == false)
        #expect(ctx1.installedVersion == "1.1.0")
        #expect(ctx1.endpoints.wsUrl == "wss://ws.card.example")
        #expect(collector.phases.contains("download"))
        #expect(collector.phases.contains("ready"))
        #expect(sdk.lobby.getInstalledGames().count == 1)

        // 5. Second prepare hits local cache without re-download
        let dlBefore = await transport.getBundleDownloads()
        let ctx2 = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        #expect(ctx2.fromCache == true)
        #expect(await transport.getBundleDownloads() == dlBefore)

        // 6. Newer pointer_version=2 updates, then rollback to 1 is rejected
        sdk.http.clearCache()
        await transport.setBundleVersion(pointer: 2, version: "1.2.0", useV2: true)
        let ctx3 = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        #expect(ctx3.fromCache == false)
        #expect(ctx3.installedVersion == "1.2.0")

        sdk.http.clearCache()
        await transport.setBundleVersion(pointer: 1, version: "1.1.0", useV2: false)
        var rollbackBlocked = false
        do {
            _ = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        } catch {
            rollbackBlocked = true
        }
        #expect(rollbackBlocked == true)

        // 7. STORE_SAFE blocks forbidden bundle type
        sdk.http.clearCache()
        await transport.setBundleVersion(pointer: 3, version: "1.3.0", useV2: true, bundleType: "DIRECT_" + "APK")
        var policyBlocked = false
        do {
            _ = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        } catch OGSSdkError.policyDenied {
            policyBlocked = true
        }
        #expect(policyBlocked == true)

        // 8. Clear cache
        try sdk.lobby.clearGameCache(gameSlug: "card-demo")
        #expect(sdk.lobby.getInstalledGames().isEmpty)
    }

    @Test("ogsdk.auth.loginWithPartner covers JWT, HMAC, S2S + C-ABI bridge & session persistence")
    func testPartnerLoginAndCAbiBridge() async throws {
        let transport = Wave9BPartnerMockTransport()
        let sessionStore = OGSInMemorySessionStore()
        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.test",
            appId: "partner-ios",
            appKey: "appk_partner_ios",
            tenantId: "tnt_portal",
            version: "2.0.0"
        )
        let sdk = try OGSDK(
            config: config,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: sessionStore
        )

        let s1 = try await sdk.auth.loginWithPartner(
            partnerSlug: "partner_jwt",
            token: "eyJ.tok.sig",
            displayName: "Alice",
            captchaProvider: "altcha",
            captchaToken: "cap_ios_1",
            deviceProof: "dev1.1700000000.n.sig"
        )
        #expect(s1.openid == "ogs_partner_jwt_ios")
        let hdrs = await transport.getSeenHeaders()
        #expect(hdrs[0]["X-OGS-App-Key"] == "appk_partner_ios")
        #expect(hdrs[0]["X-OGS-Captcha-Token"] == "cap_ios_1")
        #expect(hdrs[0]["X-OGS-Device-Proof"] == "dev1.1700000000.n.sig")

        let s2 = try await sdk.auth.loginWithPartner(
            partnerSlug: "partner_hmac",
            partnerUid: "ext_u_42",
            timestamp: 1766500000,
            nonce: "nonce_ios_1",
            signature: String(repeating: "ab", count: 32)
        )
        #expect(s2.openid == "ogs_partner_hmac_ios")

        let s3 = try await sdk.auth.loginWithPartner(
            partnerSlug: "partner_s2s",
            token: "opaque_s2s_tok"
        )
        #expect(s3.openid == "ogs_partner_s2s_ios")
        #expect(sessionStore.currentSession()?.openid == "ogs_partner_s2s_ios")
        let logoutRes = try await sdk.auth.logout()
        #expect(logoutRes.revoked == true)
        #expect(sessionStore.currentSession() == nil)
    }

    @Test("Analytics 500 -> 200 -> 503 always requeues held500Events so 20/20 survive")
    func testAnalytics500Then200Then503RequeuesHeld500Events() async throws {
        let transport = Wave9BAnalyticsRequeueTransport()
        let sessionStore = OGSInMemorySessionStore()
        sessionStore.save(OGSSession(
            accessToken: "at_an_ios",
            refreshToken: "rt_an_ios_1234567890123456",
            tokenType: "Bearer",
            expiresIn: 900,
            openid: "ogs_an_ios"
        ))
        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.test",
            appId: "app_an_ios",
            appKey: "appk_ios",
            tenantId: "tnt_1",
            version: "2.0.0",
            maxSafeRetries: 0
        )
        let sdk = try OGSDK(
            config: config,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: sessionStore
        )

        for i in 0..<20 {
            sdk.analytics.track("ev_\(i)", props: ["idx": .int(i)])
        }
        #expect(sdk.analytics.pendingCount() == 20)

        for _ in 0..<2 {
            var got500 = false
            do {
                _ = try await sdk.analytics.flush()
            } catch OGSSdkError.api(let p) {
                got500 = (p.httpStatus == 500)
            }
            #expect(got500 == true)
        }
        #expect(sdk.analytics.pendingCount() == 20)

        var got503 = false
        do {
            _ = try await sdk.analytics.flush()
        } catch OGSSdkError.api(let p) {
            got503 = (p.httpStatus == 503)
        }
        #expect(got503 == true)
        #expect(await transport.getAcceptedNames().count == 8)
        #expect(sdk.analytics.pendingCount() == 12)

        let res = try await sdk.analytics.flush()
        #expect(res.accepted == 12)
        #expect(sdk.analytics.pendingCount() == 0)
        #expect(Set(await transport.getAcceptedNames()).count == 20)
    }

    @Test("v2.0.1: forceStoreUpdate, staged rollout device_id/openid, OTA error codes & upgrade old bundle cleanup")
    func testV201ForceStoreUpdateRolloutErrorCodesAndUpgradeCleanup() async throws {
        let priv = Curve25519.Signing.PrivateKey()
        let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()
        let bundleV1 = Data("PK\u{03}\u{04}ios-v201-v1".utf8)
        let bundleV2 = Data("PK\u{03}\u{04}ios-v201-v2-upgraded".utf8)
        let shaV1 = OGSOTACanonical.sha256Hex(bundleV1)
        let shaV2 = OGSOTACanonical.sha256Hex(bundleV2)

        actor V201MockTransport: OGSHttpTransport {
            let priv: Curve25519.Signing.PrivateKey
            let bundleV1: Data
            let bundleV2: Data
            let shaV1: String
            let shaV2: String
            var mode = "v1"
            var lastQuery = ""

            init(priv: Curve25519.Signing.PrivateKey, b1: Data, b2: Data, s1: String, s2: String) {
                self.priv = priv; self.bundleV1 = b1; self.bundleV2 = b2; self.shaV1 = s1; self.shaV2 = s2
            }
            func setMode(_ m: String) { mode = m }
            func getLastQuery() -> String { lastQuery }

            func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
                if request.url.path == "/v1/lobby/games/card-demo/launch" {
                    lastQuery = request.url.query ?? ""
                    if mode == "force_store" || mode == "force_store_tampered" {
                        let canon = OGSOTACanonical.buildCanonicalStringV2(
                            tenantId: "tnt_portal", appId: "portal-global", platform: "ios", channel: "prod",
                            bundleType: "WEB_BUNDLE_ZIP", version: "5.0.0", minNativeVersion: "5.0.0",
                            sha256: "", sizeBytes: 0, forceStoreUpdate: true,
                            storeUrl: "https://apps.apple.com/app/id123456789", files: nil,
                            pointerVersion: 5, gameSlug: "card-demo"
                        )
                        let sig = (mode == "force_store")
                            ? try priv.signature(for: Data(canon.utf8)).base64EncodedString()
                            : Data(repeating: 0xAA, count: 64).base64EncodedString()
                        let json = """
                        {"tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"IOS","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"min_native_version":"5.0.0","asset_version":"5.0.0","config_hash":"fs1","metadata":{"title":"Card"},"assets":{},"endpoints":{"api_url":"https://api.card.test"},"custom_meta":{},"ota_bundle":{"release_id":"rel_fs","tenant_id":"tnt_portal","app_id":"portal-global","game_slug":"card-demo","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"5.0.0","min_native_version":"5.0.0","url":"","sha256":"","size_bytes":0,"rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"https://apps.apple.com/app/id123456789","signature_version":2,"pointer_version":5,"ed25519_key_id":"k1","ed25519_sig_v2_b64":"\(sig)","published_at":"2026-12-26T00:00:00Z"}}
                        """
                        return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(json.utf8))
                    }
                    let isV2 = (mode == "v2")
                    let channel = (mode == "wrong_channel") ? "dev" : "prod"
                    let ver = isV2 ? "1.2.0" : "1.1.0"
                    let ptr: Int64 = isV2 ? 2 : 1
                    let data = isV2 ? bundleV2 : bundleV1
                    let sha = isV2 ? shaV2 : shaV1
                    let canon = OGSOTACanonical.buildCanonicalStringV2(
                        tenantId: "tnt_portal", appId: "portal-v201-ios", platform: "ios", channel: channel,
                        bundleType: "WEB_BUNDLE_ZIP", version: ver, minNativeVersion: "1.0.0",
                        sha256: sha, sizeBytes: Int64(data.count), forceStoreUpdate: false,
                        storeUrl: "", files: nil, pointerVersion: ptr, gameSlug: "card-demo"
                    )
                    let sig = try priv.signature(for: Data(canon.utf8)).base64EncodedString()
                    let json = """
                    {"tenant_id":"tnt_portal","app_id":"portal-v201-ios","game_slug":"card-demo","platform":"IOS","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"min_native_version":"1.0.0","asset_version":"\(ver)","config_hash":"h\(ptr)","metadata":{"title":"Card"},"assets":{},"endpoints":{"api_url":"https://api.card.test"},"custom_meta":{},"ota_bundle":{"release_id":"rel_\(ptr)","tenant_id":"tnt_portal","app_id":"portal-v201-ios","game_slug":"card-demo","platform":"ios","channel":"\(channel)","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"\(ver)","min_native_version":"1.0.0","url":"https://cdn.example.net/card-\(ver).zip","sha256":"\(sha)","size_bytes":\(data.count),"rollout_percent":50,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":\(ptr),"ed25519_key_id":"k1","ed25519_sig_v2_b64":"\(sig)","published_at":"2026-12-26T00:00:00Z"}}
                    """
                    return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(json.utf8))
                }
                if request.url.path.hasPrefix("/card-") {
                    let payload = request.url.path.contains("1.2.0") ? bundleV2 : bundleV1
                    let out = (mode == "corrupt_sha") ? Data(repeating: 0x58, count: payload.count) : payload
                    return OGSHttpResponse(statusCode: 200, headers: ["Content-Length": "\(out.count)"], body: out)
                }
                if request.url.path == "/v1/ota/telemetry" {
                    return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(#"{"accepted":true}"#.utf8))
                }
                return OGSHttpResponse(statusCode: 404, headers: [:], body: Data())
            }
        }

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ogs-ios-v201-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let transport = V201MockTransport(priv: priv, b1: bundleV1, b2: bundleV2, s1: shaV1, s2: shaV2)
        let sessionStore = OGSInMemorySessionStore()
        sessionStore.save(OGSSession(
            accessToken: "at_ios_v201",
            refreshToken: "rt_ios_v201_1234567890123456",
            tokenType: "Bearer",
            expiresIn: 900,
            openid: "ogs_ios_rollout_1"
        ))
        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.test",
            appId: "portal-v201-ios",
            appKey: "appk_ios_v201",
            tenantId: "tnt_portal",
            version: "1.0.0",
            otaPublicKeys: ["k1": pubB64],
            otaStateStore: OGSInMemoryOTAStateStore(),
            deviceId: "dev_ios_d3",
            lobbyCacheStore: OGSFileLobbyCacheStore(baseDirectory: tmpDir)
        )
        let sdk = try OGSDK(
            config: config,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: sessionStore
        )

        // 1. Sev-3 #9: Scope mismatch MUST expose errorCode == "OTA_SCOPE_MISMATCH"
        await transport.setMode("wrong_channel")
        do {
            _ = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
            Issue.record("Expected OTA_SCOPE_MISMATCH")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "OTA_SCOPE_MISMATCH")
        }

        // 2. Sev-3 #9: SHA-256 mismatch MUST expose errorCode == "OTA_SHA256_MISMATCH"
        await transport.setMode("corrupt_sha")
        do {
            _ = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
            Issue.record("Expected OTA_SHA256_MISMATCH")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "OTA_SHA256_MISMATCH")
        }

        // 3. Sev-2 #5 + Sev-3 #11: install 1.1.0, check device_id/openid query, upgrade to 1.2.0 & assert old file deleted!
        await transport.setMode("v1")
        let ctx1 = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        let q = await transport.getLastQuery()
        #expect(q.contains("device_id=dev_ios_d3"))
        #expect(q.contains("openid=ogs_ios_rollout_1"))
        let pathV1 = try #require(ctx1.localBundlePath)
        #expect(FileManager.default.fileExists(atPath: pathV1))
        #expect(ctx1.installed == true)
        #expect(ctx1.forceStoreUpdate == false)

        await transport.setMode("v2")
        let ctx2 = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        let pathV2 = try #require(ctx2.localBundlePath)
        #expect(FileManager.default.fileExists(atPath: pathV2))
        #expect(!FileManager.default.fileExists(atPath: pathV1))
    }

    @Test("v2.0.1: forceStoreUpdate returns typed storeUrl without throwing and rejects tampered signature")
    func testV201ForceStoreUpdateAndTamperedSignatureFailClosed() async throws {
        let priv = Curve25519.Signing.PrivateKey()
        let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()

        actor ForceStoreMockTransport: OGSHttpTransport {
            let priv: Curve25519.Signing.PrivateKey
            var tampered = false
            init(priv: Curve25519.Signing.PrivateKey) { self.priv = priv }
            func setTampered(_ v: Bool) { tampered = v }
            func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
                if request.url.path == "/v1/lobby/games/card-demo/launch" {
                    let canon = OGSOTACanonical.buildCanonicalStringV2(
                        tenantId: "tnt_portal", appId: "portal-v201-fs", platform: "ios", channel: "prod",
                        bundleType: "WEB_BUNDLE_ZIP", version: "5.0.0", minNativeVersion: "5.0.0",
                        sha256: "", sizeBytes: 0, forceStoreUpdate: true,
                        storeUrl: "https://apps.apple.com/app/id123456789", files: nil,
                        pointerVersion: 5, gameSlug: "card-demo"
                    )
                    let sig = tampered
                        ? Data(repeating: 0xAA, count: 64).base64EncodedString()
                        : try priv.signature(for: Data(canon.utf8)).base64EncodedString()
                    let json = """
                    {"tenant_id":"tnt_portal","app_id":"portal-v201-fs","game_slug":"card-demo","platform":"IOS","build_profile":"STORE_SAFE","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"min_native_version":"5.0.0","asset_version":"5.0.0","config_hash":"fs1","metadata":{"title":"Card"},"assets":{},"endpoints":{"api_url":"https://api.card.test"},"custom_meta":{},"ota_bundle":{"release_id":"rel_fs","tenant_id":"tnt_portal","app_id":"portal-v201-fs","game_slug":"card-demo","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"5.0.0","min_native_version":"5.0.0","url":"","sha256":"","size_bytes":0,"rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"https://apps.apple.com/app/id123456789","signature_version":2,"pointer_version":5,"ed25519_key_id":"k1","ed25519_sig_v2_b64":"\(sig)","published_at":"2026-12-26T00:00:00Z"}}
                    """
                    return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(json.utf8))
                }
                return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(#"{"accepted":true}"#.utf8))
            }
        }

        let transport = ForceStoreMockTransport(priv: priv)
        let config = OGSConfig(
            baseUrl: "https://api.ogs.example.test",
            appId: "portal-v201-fs",
            appKey: "appk_ios_v201",
            tenantId: "tnt_portal",
            version: "1.0.0",
            otaPublicKeys: ["k1": pubB64],
            otaStateStore: OGSInMemoryOTAStateStore(),
            lobbyCacheStore: OGSInMemoryLobbyCacheStore()
        )
        let sdk = try OGSDK(
            config: config,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore()
        )

        let fsCtx = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
        #expect(fsCtx.forceStoreUpdate == true)
        #expect(fsCtx.storeUrl == "https://apps.apple.com/app/id123456789")
        #expect(fsCtx.installed == false)
        #expect(fsCtx.fromCache == false)
        #expect(fsCtx.localBundlePath == "")

        await transport.setTampered(true)
        do {
            _ = try await sdk.lobby.prepareGame(gameSlug: "card-demo")
            Issue.record("Expected OTA_ED25519_INVALID")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "OTA_ED25519_INVALID")
        }
    }

    @Test("v2.0.1 R2: forceStoreUpdate enforces STORE_SAFE store_url allowlist and allows WEB_PORTAL_MINIAPP + empty web store_url")
    func testV201R2ForceStoreUpdateStoreSafeAllowlist() async throws {
        let priv = Curve25519.Signing.PrivateKey()
        let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()

        actor AllowlistMockTransport: OGSHttpTransport {
            let priv: Curve25519.Signing.PrivateKey
            var storeUrl = "https://evil-sideload.example.net/get/store.html"
            var buildProfile = "STORE_SAFE"
            init(priv: Curve25519.Signing.PrivateKey) { self.priv = priv }
            func configure(storeUrl: String, buildProfile: String) {
                self.storeUrl = storeUrl
                self.buildProfile = buildProfile
            }
            func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
                if request.url.path == "/v1/lobby/games/card-demo/launch" {
                    let canon = OGSOTACanonical.buildCanonicalStringV2(
                        tenantId: "tnt_portal", appId: "portal-v201-r2", platform: "ios", channel: "prod",
                        bundleType: "WEB_BUNDLE_ZIP", version: "5.0.0", minNativeVersion: "5.0.0",
                        sha256: "", sizeBytes: 0, forceStoreUpdate: true,
                        storeUrl: storeUrl, files: nil,
                        pointerVersion: 9, gameSlug: "card-demo"
                    )
                    let sig = try priv.signature(for: Data(canon.utf8)).base64EncodedString()
                    let json = """
                    {"tenant_id":"tnt_portal","app_id":"portal-v201-r2","game_slug":"card-demo","platform":"IOS","build_profile":"\(buildProfile)","locale":"en","launch_mode":"WEB_BUNDLE","maintenance":false,"min_native_version":"5.0.0","asset_version":"5.0.0","config_hash":"r2","metadata":{"title":"Card"},"assets":{},"endpoints":{"api_url":"https://api.card.test"},"custom_meta":{},"ota_bundle":{"release_id":"rel_r2","tenant_id":"tnt_portal","app_id":"portal-v201-r2","game_slug":"card-demo","platform":"ios","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"\(buildProfile)","version":"5.0.0","min_native_version":"5.0.0","url":"","sha256":"","size_bytes":0,"rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"\(storeUrl)","signature_version":2,"pointer_version":9,"ed25519_key_id":"k1","ed25519_sig_v2_b64":"\(sig)","published_at":"2026-12-26T00:00:00Z"}}
                    """
                    return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(json.utf8))
                }
                return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(#"{"accepted":true}"#.utf8))
            }
        }

        let transport = AllowlistMockTransport(priv: priv)
        let safeConfig = OGSConfig(
            baseUrl: "https://api.ogs.example.test",
            appId: "portal-v201-r2",
            appKey: "appk_ios_r2",
            tenantId: "tnt_portal",
            version: "1.0.0",
            otaPublicKeys: ["k1": pubB64],
            otaStateStore: OGSInMemoryOTAStateStore(),
            lobbyCacheStore: OGSInMemoryLobbyCacheStore()
        )
        let safeSdk = try OGSDK(
            config: safeConfig,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore()
        )

        // 1. Signed untrusted sideload store_url MUST throw policyDenied on STORE_SAFE!
        await transport.configure(storeUrl: "https://evil-sideload.example.net/get/store.html", buildProfile: "STORE_SAFE")
        do {
            _ = try await safeSdk.lobby.prepareGame(gameSlug: "card-demo")
            Issue.record("Expected OGS_POLICY_DENIED for sideload store_url on STORE_SAFE")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "OGS_POLICY_DENIED")
        }

        // 2. Official App Store URL passes on STORE_SAFE!
        await transport.configure(storeUrl: "https://apps.apple.com/app/id123456789", buildProfile: "STORE_SAFE")
        let officialCtx = try await safeSdk.lobby.prepareGame(gameSlug: "card-demo")
        #expect(officialCtx.forceStoreUpdate == true)
        #expect(officialCtx.storeUrl == "https://apps.apple.com/app/id123456789")

        // 3. Empty store_url (platform=web) passes on STORE_SAFE!
        await transport.configure(storeUrl: "", buildProfile: "STORE_SAFE")
        let emptyCtx = try await safeSdk.lobby.prepareGame(gameSlug: "card-demo")
        #expect(emptyCtx.forceStoreUpdate == true)
        #expect(emptyCtx.storeUrl == "")

        // 4. WEB_PORTAL_MINIAPP allows non-store HTTPS store_url!
        let portalConfig = OGSConfig(
            baseUrl: "https://api.ogs.example.test",
            appId: "portal-v201-r2",
            appKey: "appk_ios_r2",
            tenantId: "tnt_portal",
            version: "1.0.0",
            otaPublicKeys: ["k1": pubB64],
            otaStateStore: OGSInMemoryOTAStateStore(),
            lobbyCacheStore: OGSInMemoryLobbyCacheStore()
        )
        let portalSdk = try OGSDK(
            config: portalConfig,
            adapter: WebPortalMiniAppBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore()
        )
        await transport.configure(storeUrl: "https://evil-sideload.example.net/get/store.html", buildProfile: "WEB_PORTAL_MINIAPP")
        let portalCtx = try await portalSdk.lobby.prepareGame(gameSlug: "card-demo")
        #expect(portalCtx.forceStoreUpdate == true)
        #expect(portalCtx.storeUrl == "https://evil-sideload.example.net/get/store.html")
    }
}

#endif
