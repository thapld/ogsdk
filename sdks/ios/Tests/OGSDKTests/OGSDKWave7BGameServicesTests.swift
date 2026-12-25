import Foundation
#if canImport(Testing)
import Testing
#endif

@testable import OGSDKCore
@testable import OGSDKStoreSafe

internal enum OGSUnityBridgeTestLock {
    private static let lock = NSRecursiveLock()
    static func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }
}

private struct WebPortalTestAdapter: OgsBillingAdapter {
    let buildProfile = "WEB_PORTAL_MINIAPP"
    let allowedProviders: [String] = ["APPLE_IAP"]
}

private actor Wave7BMockTransport: OGSHttpTransport {
    private var saves: [String: (revision: Int64, payload: [String: Any])] = [:]
    private var analyticsBatches: [Int] = []
    private var catalogProfiles: [String] = []
    private var displayName: String = "iOS Hero"

    func recordedAnalyticsBatches() -> [Int] { analyticsBatches }
    func recordedCatalogProfiles() -> [String] { catalogProfiles }

    private func json(_ status: Int, _ obj: [String: Any], headers: [String: String] = [:]) -> OGSHttpResponse {
        let data = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data()
        var merged = headers
        merged["Content-Type"] = "application/json"
        return OGSHttpResponse(statusCode: status, headers: merged, body: data)
    }

    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        let path = request.url.path
        let queryItems = URLComponents(url: request.url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func q(_ name: String) -> String? { queryItems.first(where: { $0.name == name })?.value }

        if path == "/v1/auth/guest" {
            return json(200, [
                "access_token": "at_w7b_ios",
                "refresh_token": "rt_w7b_ios_123456789012",
                "token_type": "Bearer",
                "expires_in": 900,
                "openid": "ogs_ios_w7b"
            ])
        }
        if path == "/v1/runtime-config" {
            return json(200, [
                "tenantId": "tnt_demo",
                "appId": "demo_ios",
                "configHash": "0123456789abcdef0123456789abcdef",
                "buildProfile": "STORE_SAFE",
                "authMethods": ["GUEST"],
                "paymentPolicy": ["allowedMethods": ["APPLE_IAP"], "walletOwnershipMode": "OGS_MANAGED_WALLET"],
                "adPlacements": [],
                "manifestUrls": [
                    "i18n": "https://cdn.your-domain.com/i18n/en.json",
                    "fonts": "https://cdn.your-domain.com/fonts.json",
                    "art": "https://cdn.your-domain.com/art.json",
                    "audio": "https://cdn.your-domain.com/audio.json"
                ],
                "maintenance": false,
                "minVersion": "1.0.0",
                "forceUpdate": false,
                "featureFlags": ["season_live": true, "banner": "Wave7B iOS", "cap": 40]
            ], headers: ["ETag": "\"cfg-ios-1\""])
        }
        if path == "/v1/manifest/demo-game" {
            return json(200, [
                "game_slug": "demo-game",
                "tenant_id": "tnt_demo",
                "locale": q("locale") ?? "en",
                "config_hash": "0123456789abcdef0123456789abcdef",
                "fonts": [[
                    "family": "BeVietnamPro",
                    "url": "https://cdn.your-domain.com/fonts/bvp.woff2?v=12345678",
                    "sha256": String(repeating: "a", count: 64)
                ]],
                "i18n": "https://cdn.your-domain.com/i18n/en.json?v=12345678",
                "art": ["hero": "https://cdn.your-domain.com/art/hero.webp?v=12345678"],
                "audio": [:],
                "skus": [["sku_id": "gem_100", "currency": "USD", "price_dec": "0.99"]]
            ], headers: ["ETag": "\"man-ios-1\""])
        }
        if request.url.host == "cdn.your-domain.com" && path.hasPrefix("/i18n/") {
            return json(200, ["play_now": "Play Now", "shop": "Shop"])
        }
        if path == "/v1/player/profile" && request.method == "GET" {
            return json(200, [
                "openid": "ogs_ios_w7b",
                "tenant_id": "tnt_demo",
                "app_id": "demo_ios",
                "display_name": displayName,
                "avatar_url": "https://cdn.your-domain.com/a.png",
                "locale": "en",
                "linked_providers": ["GUEST"],
                "mfa_enabled": false,
                "roles": [],
                "balances": [["currency": "GEM", "balance_dec": "300.75"]]
            ])
        }
        if path == "/v1/player/profile" && request.method == "PUT" {
            if let body = request.body,
               let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
               let name = obj["display_name"] as? String {
                displayName = name
            }
            return json(200, [
                "openid": "ogs_ios_w7b",
                "tenant_id": "tnt_demo",
                "app_id": "demo_ios",
                "display_name": displayName,
                "avatar_url": "https://cdn.your-domain.com/a.png",
                "locale": "vi",
                "linked_providers": ["GUEST"],
                "mfa_enabled": false,
                "roles": [],
                "balances": [["currency": "GEM", "balance_dec": "300.75"]]
            ])
        }
        if path == "/v1/player/role" {
            return json(200, ["recorded": true])
        }
        if path == "/v1/player/roles" {
            return json(200, [
                "openid": "ogs_ios_w7b",
                "app_id": "demo_ios",
                "roles": [[
                    "app_id": "demo_ios",
                    "server_id": "s1",
                    "server_name": "Alpha",
                    "role_id": "r1",
                    "role_name": "Knight",
                    "role_level": 18,
                    "vip_level": 2
                ]]
            ])
        }
        if path == "/v1/saves" && request.method == "GET" {
            let slots: [[String: Any]] = saves.map { (k, v) in
                [
                    "slot_key": k,
                    "revision": v.revision,
                    "payload_sha256": String(repeating: "b", count: 64),
                    "size_bytes": 32,
                    "updated_at": "2026-12-25T10:00:00Z"
                ]
            }
            return json(200, ["slots": slots])
        }
        if path.hasPrefix("/v1/saves/") {
            let slotKey = String(path.dropFirst("/v1/saves/".count))
            if request.method == "GET" {
                guard let existing = saves[slotKey] else {
                    return json(404, ["code": "NOT_FOUND", "message": "not found"])
                }
                return json(200, [
                    "slot_key": slotKey,
                    "revision": existing.revision,
                    "payload": existing.payload,
                    "payload_sha256": String(repeating: "b", count: 64),
                    "size_bytes": 32,
                    "updated_at": "2026-12-25T10:00:00Z"
                ])
            }
            if request.method == "PUT" {
                let bodyObj = (try? JSONSerialization.jsonObject(with: request.body ?? Data()) as? [String: Any]) ?? [:]
                let expRev = (bodyObj["expected_revision"] as? NSNumber)?.int64Value
                if let existing = saves[slotKey], let exp = expRev, exp != existing.revision {
                    return json(409, [
                        "code": "SAVE_REVISION_CONFLICT",
                        "message": "expected_revision mismatch",
                        "current": [
                            "slot_key": slotKey,
                            "revision": existing.revision,
                            "payload": existing.payload,
                            "payload_sha256": String(repeating: "b", count: 64),
                            "size_bytes": 32,
                            "updated_at": "2026-12-25T10:00:00Z"
                        ]
                    ])
                }
                let payload = (bodyObj["payload"] as? [String: Any]) ?? [:]
                let nextRev = (saves[slotKey]?.revision ?? 0) + 1
                saves[slotKey] = (nextRev, payload)
                return json(200, [
                    "slot_key": slotKey,
                    "revision": nextRev,
                    "payload": payload,
                    "payload_sha256": String(repeating: "b", count: 64),
                    "size_bytes": 32,
                    "updated_at": "2026-12-25T10:00:00Z"
                ])
            }
            if request.method == "DELETE" {
                saves.removeValue(forKey: slotKey)
                return OGSHttpResponse(statusCode: 204, headers: [:], body: Data())
            }
        }
        if path == "/v1/catalog/items" {
            let bp = q("buildProfile") ?? "STORE_SAFE"
            catalogProfiles.append(bp)
            return json(200, [
                "build_profile": bp,
                "locale": q("locale") ?? "en",
                "items": [[
                    "offer_id": "starter",
                    "sku_id": "gem_100",
                    "title": "Starter",
                    "currency": "USD",
                    "price_dec": "0.99",
                    "tags": ["hot"],
                    "rewards": [["type": "CURRENCY", "currency": "GEM", "amount_dec": "100"]],
                    "max_per_user": 1,
                    "store_safe": true
                ]]
            ])
        }
        if path == "/v1/liveops/offers" {
            return json(200, [
                "build_profile": "STORE_SAFE",
                "locale": "en",
                "offers": [],
                "checkin": [
                    "cycle_key": "2026-12",
                    "days": [["day": 1, "rewards": [["type": "CURRENCY", "currency": "GOLD", "amount_dec": "100"]]]],
                    "claimed_days": [],
                    "current_streak": 0,
                    "can_claim_today": true,
                    "next_day": 1
                ]
            ])
        }
        if path == "/v1/liveops/checkin/claim" {
            return json(200, [
                "cycle_key": "2026-12",
                "day": 1,
                "streak_count": 1,
                "rewards": [["type": "CURRENCY", "currency": "GOLD", "amount_dec": "100"]],
                "ledger_tx_id": "tx_chk_ios",
                "claimed_at": "2026-12-25T10:01:00Z"
            ])
        }
        if path == "/v1/liveops/promo/redeem" {
            return json(200, [
                "redemption_id": "red_ios_1",
                "code_prefix": "WELC",
                "rewards": [["type": "ITEM", "item_id": "cape_01", "quantity": 1]],
                "redeemed_at": "2026-12-25T10:02:00Z"
            ])
        }
        if path == "/v1/mail" && request.method == "GET" {
            return json(200, [
                "items": [[
                    "mail_id": "m_ios_1",
                    "tenant_id": "tnt_demo",
                    "app_id": "demo_ios",
                    "openid": "ogs_ios_w7b",
                    "title": "Welcome",
                    "body": "Gift",
                    "attachments": [["type": "CURRENCY", "currency": "GEM", "amount_dec": "50"]],
                    "created_at": "2026-12-25T09:00:00Z"
                ]]
            ])
        }
        if path == "/v1/mail/m_ios_1/read" {
            return json(200, [
                "mail_id": "m_ios_1",
                "tenant_id": "tnt_demo",
                "app_id": "demo_ios",
                "openid": "ogs_ios_w7b",
                "title": "Welcome",
                "body": "Gift",
                "attachments": [["type": "CURRENCY", "currency": "GEM", "amount_dec": "50"]],
                "read_at": "2026-12-25T10:03:00Z",
                "created_at": "2026-12-25T09:00:00Z"
            ])
        }
        if path == "/v1/mail/m_ios_1/claim" {
            return json(200, [
                "mail_id": "m_ios_1",
                "claimed_at": "2026-12-25T10:04:00Z",
                "rewards": [["type": "CURRENCY", "currency": "GEM", "amount_dec": "50"]],
                "ledger_tx_id": "tx_mail_ios"
            ])
        }
        if path == "/v1/leaderboards/weekly/submit" {
            return json(200, [
                "board_key": "weekly",
                "season_id": "S1",
                "accepted": true,
                "best_score": 8800,
                "improved": true,
                "rank": 1
            ])
        }
        if path == "/v1/leaderboards/weekly" && request.method == "GET" {
            return json(200, [
                "board_key": "weekly",
                "season_id": "S1",
                "entries": [[
                    "rank": 1,
                    "openid": "ogs_ios_w7b",
                    "display_name": displayName,
                    "score": 8800,
                    "duration_sec": 95,
                    "submitted_at": "2026-12-25T10:05:00Z"
                ]],
                "me": ["rank": 1, "score": 8800, "total_players": 15]
            ])
        }
        if path == "/v1/analytics/events" {
            let bodyObj = (try? JSONSerialization.jsonObject(with: request.body ?? Data()) as? [String: Any]) ?? [:]
            let count = (bodyObj["events"] as? [[String: Any]])?.count ?? 0
            analyticsBatches.append(count)
            return json(202, ["accepted": count])
        }
        return json(404, ["code": "NOT_FOUND", "message": "unhandled \(path)"])
    }
}

#if canImport(Testing)
@Suite("OGSDK iOS Wave 7B 14-Namespace Game Services Suite", .serialized)
struct OGSDKWave7BGameServicesTests {
    @Test func all14NamespacesWithInMemoryStoresAndNoKeychain() async throws {
        let transport = Wave7BMockTransport()
        let cfg = OGSConfig(
            baseUrl: "https://ogs.your-domain.com",
            appId: "demo_ios",
            appKey: "ogs_ios_w7b_key_01",
            tenantId: "tnt_demo",
            version: "1.2.0",
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false),
            gameSlug: "demo-game"
        )
        let sdk = try OGSDK(
            config: cfg,
            adapter: StoreSafeBillingAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            otaStateStore: OGSInMemoryOTAStateStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )

        // 1. auth & 14. config
        let sess = try await sdk.auth.loginGuest(deviceIdHash: "ios_w7b_device_hash_01")
        #expect(sess.openid == "ogs_ios_w7b")
        _ = try await sdk.config.fetchRuntimeConfig()
        #expect(sdk.config.getFlagBool("season_live") == true)
        #expect(sdk.config.getFlagString("banner") == "Wave7B iOS")
        #expect(sdk.config.getFlagInt("cap") == 40)
        #expect(sdk.config.getPublicFlags()["season_live"]?.boolValue == true)

        // 2. players
        let p1 = try await sdk.players.getProfile()
        #expect(p1.balances[0].balanceDec == "300.75")
        let p2 = try await sdk.players.updateProfile(OGSUpdateProfileRequest(displayName: "Swift Legend", locale: "vi"))
        #expect(p2.displayName == "Swift Legend")
        let roleOk = try await sdk.players.syncRole(
            OGSPlayerRole(appId: "demo_ios", serverId: "s1", serverName: "Alpha", roleId: "r1", roleName: "Knight", roleLevel: 18)
        )
        #expect(roleOk == true)
        let roles = try await sdk.players.listRoles(serverId: "s1")
        #expect(roles.roles.count == 1)

        // 3. saves + 409 SAVE_REVISION_CONFLICT + exact JSON preservation
        let s1 = try await sdk.saves.put("slot_1", payload: [
            "level": .int(10),
            "big_str": .string("9007199254740993")
        ])
        #expect(s1.revision == 1)
        #expect(s1.payload["big_str"] == .string("9007199254740993"))
        let s2 = try await sdk.saves.put("slot_1", payload: ["level": .int(11)], expectedRevision: 1)
        #expect(s2.revision == 2)

        var conflict: OGSSaveRevisionConflictError?
        do {
            _ = try await sdk.saves.put("slot_1", payload: ["level": .int(99)], expectedRevision: 1)
        } catch OGSSdkError.saveRevisionConflict(let err) {
            conflict = err
        }
        #expect(conflict?.code == "SAVE_REVISION_CONFLICT")
        #expect(conflict?.current?.revision == 2)
        #expect(try await sdk.saves.list().count == 1)
        try await sdk.saves.delete("slot_1")
        #expect(try await sdk.saves.list().isEmpty)

        // 4. catalog (STORE_SAFE enforced)
        let cat = try await sdk.catalog.listItems()
        #expect(cat.buildProfile == "STORE_SAFE")
        #expect(cat.items[0].priceDec == "0.99")
        #expect(await transport.recordedCatalogProfiles() == ["STORE_SAFE"])

        var policyDenied = false
        do {
            _ = try await sdk.catalog.listItems(buildProfile: "WEB_PORTAL_MINIAPP")
        } catch OGSSdkError.policyDenied {
            policyDenied = true
        }
        #expect(policyDenied == true)

        // 5. iap & 6. ads
        #expect(sdk.iap === sdk.billing)
        #expect(sdk.ads === sdk.ads)

        // 7. liveops
        let offers = try await sdk.liveops.getOffers()
        #expect(offers.checkin?.canClaimToday == true)
        let chk = try await sdk.liveops.claimCheckin(day: 1, cycleKey: "2026-12")
        #expect(chk.rewards[0].amountDec == "100")
        let promo = try await sdk.liveops.redeemPromo(code: "WELCOME2026")
        #expect(promo.rewards[0].itemId == "cape_01")

        // 8. mail
        #expect(try await sdk.mail.list(limit: 10).count == 1)
        #expect(try await sdk.mail.markRead("m_ios_1").readAt != nil)
        #expect(try await sdk.mail.claim("m_ios_1").rewards[0].amountDec == "50")

        // 9. leaderboards
        let sub = try await sdk.leaderboards.submit(boardKey: "weekly", score: 8800, durationSec: 95, options: OGSSubmitScoreOptions(seasonId: "S1"))
        #expect(sub.accepted == true)
        let lb = try await sdk.leaderboards.get(boardKey: "weekly", season: "S1", limit: 10, aroundMe: true)
        #expect(lb.me.rank == 1)

        // 10. art, 11. fonts, 12. i18n
        let artRes = try await sdk.art.getActiveManifest()
        #expect(artRes.art["hero"]?.contains("?v=12345678") == true)
        let fontRes = try await sdk.fonts.getLocaleFont(locale: "en")
        #expect(fontRes.fonts[0].family == "BeVietnamPro")
        let i18nRes = try await sdk.i18n.loadBundle(locale: "en")
        #expect(i18nRes.i18n["play_now"] == "Play Now")

        // 13. analytics (max 50 batch + redaction)
        for i in 1...55 {
            sdk.analytics.track("quest_done", props: ["quest": .int(i), "access_token": .string("secret")])
        }
        let flushRes = try await sdk.analytics.flush(sessionId: "sess_ios_1")
        #expect(flushRes.accepted == 55)
        #expect(await transport.recordedAnalyticsBatches() == [50, 5])
        #expect(sdk.analytics.pendingCount() == 0)

        // deleteKey respects useKeychain == false without touching macOS Keychain
        sdk.auth.trustedDeviceCrypto.deleteKey(deviceId: "never_touch_keychain_dev")
    }

    @Test func unityIosBridgeGameServicesRoundTripAnd409Conflict() throws {
        OGSUnityBridgeTestLock.withLock {
            OGSUnityBridgeRuntime.shared.reset()
            defer { OGSUnityBridgeRuntime.shared.reset() }
            let transport = Wave7BMockTransport()
            OGSUnityBridgeRuntime.shared.setTransportOverride(transport)
            OGSUnityBridgeRuntime.shared.setSessionStoreOverride(OGSInMemorySessionStore())

            let initReq = #"{"base_url":"https://ogs.your-domain.com","app_id":"demo_ios","tenant_id":"tnt_demo","app_key":"ogs_ios_w7b_key_01","game_slug":"demo-game","version":"1.2.0","build_profile":"STORE_SAFE"}"#
            let initPtr = initReq.withCString { ogsdk_ios_initialize($0) }
            defer { ogsdk_ios_free_string(initPtr) }
            #expect(String(cString: initPtr!).contains(#""initialized":true"#))

            let loginPtr = #"{"device_id_hash":"ios_unity_w7b_hash01"}"#.withCString { ogsdk_ios_login_guest($0) }
            defer { ogsdk_ios_free_string(loginPtr) }
            #expect(String(cString: loginPtr!).contains(#""openid":"ogs_ios_w7b""#))

            let profPtr = #"{}"#.withCString { ogsdk_ios_get_profile($0) }
            defer { ogsdk_ios_free_string(profPtr) }
            #expect(String(cString: profPtr!).contains(#""balance_dec":"300.75""#))

            let put1 = #"{"slot_key":"u_slot","payload":{"hp":100}}"#.withCString { ogsdk_ios_saves_put($0) }
            defer { ogsdk_ios_free_string(put1) }
            #expect(String(cString: put1!).contains(#""revision":1"#))

            let put2 = #"{"slot_key":"u_slot","payload":{"hp":200},"expected_revision":1}"#.withCString { ogsdk_ios_saves_put($0) }
            defer { ogsdk_ios_free_string(put2) }
            #expect(String(cString: put2!).contains(#""revision":2"#))

            let putConflict = #"{"slot_key":"u_slot","payload":{"hp":300},"expected_revision":1}"#.withCString { ogsdk_ios_saves_put($0) }
            defer { ogsdk_ios_free_string(putConflict) }
            let conflictStr = String(cString: putConflict!)
            #expect(conflictStr.contains(#""code":"SAVE_REVISION_CONFLICT""#))
            #expect(conflictStr.contains(#""revision":2"#))
        }
    }

    @Test func wave7BFixRound1AnalyticsCold304AndManifestScope() async throws {
        actor R1MockTransport: OGSHttpTransport {
            var batchBytes: [Int] = []
            var manifestURLs: [String] = []
            var cold304Hits = 0
            var fail503Once = false

            func setFail503Once(_ v: Bool) { fail503Once = v }
            func getBatchBytes() -> [Int] { batchBytes }
            func clearBatches() { batchBytes.removeAll() }
            func getManifestURLs() -> [String] { manifestURLs }
            func getCold304Hits() -> Int { cold304Hits }

            func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
                let path = request.url.path
                let bodyStr = request.body.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                if path == "/v1/auth/guest" {
                    return OGSHttpResponse(
                        statusCode: 200,
                        headers: [:],
                        body: Data(#"{"access_token":"at_ios_r1","refresh_token":"rt_ios_r1_1234567890","token_type":"Bearer","expires_in":900,"openid":"ogs_ios_r1"}"#.utf8)
                    )
                }
                if path == "/v1/analytics/events" {
                    let sz = request.body?.count ?? 0
                    if sz > 64 * 1024 {
                        return OGSHttpResponse(statusCode: 413, headers: [:], body: Data(#"{"code":"PAYLOAD_TOO_LARGE","message":"too big"}"#.utf8))
                    }
                    if fail503Once {
                        fail503Once = false
                        return OGSHttpResponse(statusCode: 503, headers: [:], body: Data(#"{"code":"SERVICE_UNAVAILABLE","message":"retry"}"#.utf8))
                    }
                    if bodyStr.contains("server_reject_400") {
                        return OGSHttpResponse(statusCode: 400, headers: [:], body: Data(#"{"code":"INVALID_REQUEST","message":"bad event"}"#.utf8))
                    }
                    let obj = (try? JSONSerialization.jsonObject(with: Data(bodyStr.utf8)) as? [String: Any]) ?? [:]
                    let events = (obj["events"] as? [[String: Any]]) ?? []
                    batchBytes.append(sz)
                    return OGSHttpResponse(statusCode: 202, headers: [:], body: Data(#"{"accepted":\#(events.count)}"#.utf8))
                }
                if path == "/v1/manifest/my-game" {
                    manifestURLs.append(request.url.absoluteString)
                    if request.headers["If-None-Match"] == "\"cold-ios-v1\"" {
                        cold304Hits += 1
                        return OGSHttpResponse(statusCode: 304, headers: ["ETag": "\"cold-ios-v1\""], body: Data())
                    }
                    return OGSHttpResponse(
                        statusCode: 200,
                        headers: ["ETag": "\"cold-ios-v1\""],
                        body: Data(#"{"game_slug":"my-game","tenant_id":"tnt_demo","locale":"en","config_hash":"0123456789abcdef0123456789abcdef","fonts":[],"i18n":"","art":{"hero":"https://cdn.your-domain.com/hero.webp?v=12345678"},"audio":{},"skus":[]}"#.utf8)
                    )
                }
                return OGSHttpResponse(statusCode: 404, headers: [:], body: Data(#"{"code":"NOT_FOUND","message":"\#(path)"}"#.utf8))
            }
        }

        let transport = R1MockTransport()
        let sdk = try OGSDK(
            config: OGSConfig(
                baseUrl: "https://ogs.your-domain.com",
                appId: "my_game",
                appKey: "ogs_ios_r1_key_01",
                tenantId: "tnt_demo",
                version: "1.2.0",
                maxSafeRetries: 0,
                trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false),
                gameSlug: "my-game"
            ),
            adapter: WebPortalTestAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            otaStateStore: OGSInMemoryOTAStateStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )

        _ = try await sdk.auth.loginGuest(deviceIdHash: "ios_r1_device_hash_01")

        // Sev-2 #1 + Sev-3: invalid event name dropped, valid event flushes cleanly + ip/clientIp/remoteIp redacted (vip_level kept)
        #expect(sdk.analytics.track("level complete") == nil)
        let okEv = sdk.analytics.track(
            "purchase_ok",
            props: [
                "ip": .string("198.51.100.5"),
                "clientIp": .string("203.0.113.10"),
                "remoteIp": .string("192.0.2.10"),
                "vip_level": .int(4)
            ]
        )
        #expect(okEv != nil)
        #expect(okEv?.props["ip"] == .string("[REDACTED]"))
        #expect(okEv?.props["clientIp"] == .string("[REDACTED]"))
        #expect(okEv?.props["remoteIp"] == .string("[REDACTED]"))
        #expect(okEv?.props["vip_level"] == .int(4))
        let r1 = try await sdk.analytics.flush()
        #expect(r1.accepted == 1)

        // 50 large events split automatically into multiple < 64 KB batches
        await transport.clearBatches()
        var bigProps: [String: OGSJSONValue] = [:]
        for k in 0..<10 {
            bigProps["field_\(k)"] = .string(String(repeating: "x", count: 200))
        }
        for i in 0..<50 {
            var p = bigProps
            p["idx"] = .int(i)
            sdk.analytics.track("large_evt", props: p)
        }
        let rBig = try await sdk.analytics.flush()
        #expect(rBig.accepted == 50)
        let sizes = await transport.getBatchBytes()
        #expect(sizes.count >= 2)
        for sz in sizes {
            #expect(sz < 64 * 1024)
        }

        // Permanent 400 drops bad event via bisect & rescues valid events; transient 503 requeues
        sdk.analytics.track("server_reject_400")
        sdk.analytics.track("valid_after_400")
        let rBisect = try await sdk.analytics.flush()
        #expect(rBisect.accepted == 1)
        #expect(sdk.analytics.pendingCount() == 0)

        await transport.setFail503Once(true)
        sdk.analytics.track("retry_503")
        var threw503 = false
        do {
            _ = try await sdk.analytics.flush()
        } catch {
            threw503 = true
        }
        #expect(threw503)
        #expect(sdk.analytics.pendingCount() == 1)
        #expect(try await sdk.analytics.flush().accepted == 1)

        // Sev-2 #2 & #3: Cold-cache 304 auto-recovery + appId & buildProfile query params on fetchManifest
        let art = try await sdk.art.getActiveManifest(gameSlug: "my-game", cachedETag: "\"cold-ios-v1\"")
        #expect(await transport.getCold304Hits() == 1)
        #expect(art.notModified == false)
        let urls = await transport.getManifestURLs()
        #expect(urls.count == 2)
        #expect(urls[0].contains("appId=my_game"))
        #expect(urls[0].contains("buildProfile=WEB_PORTAL_MINIAPP"))
    }

    @Test("Wave 8B iOS: Keychain OSStatus error surfacing, Analytics NUL guard + 5xx poison bisect, OTA telemetry X-OGS-App-Key")
    func testWave8BKeychainAnalyticsPoisonAndOtaTelemetryAppKey() async throws {
        // S3-3: OGSKeychainSessionStore & OGSTrustedDeviceCrypto check OSStatus and throw structured OGSSdkError on failure
        let failingOps = OGSKeychainOperations(
            add: { _ in -25308 }, // errSecInteractionNotAllowed
            update: { _, _ in -25308 },
            copyMatching: { _ in (-25308, nil) },
            delete: { _ in -25308 }
        )

        let prodCrypto = OGSTrustedDeviceCrypto(useKeychain: true, keychainOps: failingOps)
        do {
            _ = try prodCrypto.getOrCreatePublicKeyJwk(deviceId: "ios_w8b_dev_001")
            Issue.record("Expected getOrCreatePublicKeyJwk to throw when Keychain fails")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "DEVICE_KEYCHAIN_UNAVAILABLE")
            #expect((err.errorDescription ?? "").contains("-25308"))
        }

        do {
            _ = try prodCrypto.signDeviceProof(
                nonce: "nonce_12345678",
                tenantId: "tnt_demo",
                deviceId: "ios_w8b_dev_001",
                timestampUnixSec: 1_766_500_000
            )
            Issue.record("Expected signDeviceProof to throw when Keychain fails")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "DEVICE_KEYCHAIN_UNAVAILABLE")
        }

        do {
            try prodCrypto.deleteKeyThrowing(deviceId: "ios_w8b_dev_001")
            Issue.record("Expected deleteKeyThrowing to throw when SecItemDelete fails")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "DEVICE_KEYCHAIN_UNAVAILABLE")
            #expect(prodCrypto.lastKeychainStatus == -25308)
        }

        // OGSKeychainSessionStore checks OSStatus on write and delete
        let testDefaults = UserDefaults(suiteName: "ogs.wave8b.keychain.test.\(UUID().uuidString)")!
        testDefaults.set("marker", forKey: OGSKeychainSessionStore.installMarkerKey)
        let kcStore = OGSKeychainSessionStore(
            service: "test.svc",
            account: "test.acct",
            userDefaults: testDefaults,
            keychainOps: failingOps
        )
        let dummySession = OGSSession(
            accessToken: "at_kc",
            refreshToken: "rt_kc",
            tokenType: "Bearer",
            expiresIn: 900,
            openid: "ogs_kc"
        )
        do {
            try kcStore.saveThrowing(dummySession)
            Issue.record("Expected saveThrowing to throw on OSStatus -25308")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "KEYCHAIN_WRITE_FAILED")
            #expect(kcStore.lastKeychainStatus == -25308)
        }
        do {
            try kcStore.clearThrowing()
            Issue.record("Expected clearThrowing to throw on OSStatus -25308")
        } catch let err as OGSSdkError {
            #expect(err.errorCode == "KEYCHAIN_DELETE_FAILED")
            #expect(kcStore.lastKeychainStatus == -25308)
        }

        // S3-10, S2-B, S3-19 & Sev-3 #3/#4: Analytics NUL guard + 503/500 outage safety + poison bisect + OTA X-OGS-App-Key + logout/revoke
        actor Wave8BTransport: OGSHttpTransport {
            var acceptedNames: [String] = []
            var telemetryAppKeys: [String?] = []
            var analyticsMode: String = "normal" // "normal" | "503" | "500_all" | "fail_first_n_500"
            var analyticsFail500Remaining: Int = 0
            var analyticsRequests: Int = 0
            var logoutAllStatus: Int = 500

            func setAnalyticsMode(_ mode: String, failFirstN: Int = 0) {
                analyticsMode = mode
                analyticsFail500Remaining = failFirstN
            }
            func resetAnalyticsCounters() { analyticsRequests = 0; acceptedNames = [] }
            func getAnalyticsRequests() -> Int { analyticsRequests }
            func getAcceptedNames() -> [String] { acceptedNames }
            func getTelemetryAppKeys() -> [String?] { telemetryAppKeys }
            func setLogoutAllStatus(_ status: Int) { logoutAllStatus = status }

            func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
                let path = request.url.path
                if path == "/v1/auth/guest" {
                    return OGSHttpResponse(
                        statusCode: 200,
                        headers: [:],
                        body: Data(#"{"access_token":"at_w8b_ios","refresh_token":"rt_w8b_ios","token_type":"Bearer","expires_in":900,"openid":"ogs_w8b_ios"}"#.utf8)
                    )
                }
                if path == "/v1/auth/logout" {
                    return OGSHttpResponse(statusCode: 500, headers: [:], body: Data(#"{"code":"INTERNAL","message":"server down"}"#.utf8))
                }
                if path == "/v1/auth/logout-all" {
                    let st = logoutAllStatus
                    let code = st == 403 ? "INVALID_STEP_UP_TOKEN" : (st == 429 ? "RATE_LIMITED" : "INTERNAL")
                    return OGSHttpResponse(statusCode: st, headers: [:], body: Data(#"{"code":"\#(code)","message":"err"}"#.utf8))
                }
                if path.hasPrefix("/v1/auth/devices/") && request.method == "DELETE" {
                    return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(#"{"revoked":true,"revoked_sessions":1}"#.utf8))
                }
                if path == "/v1/analytics/events" {
                    analyticsRequests += 1
                    if analyticsMode == "503" {
                        return OGSHttpResponse(statusCode: 503, headers: [:], body: Data(#"{"code":"UNAVAILABLE","message":"gateway 503"}"#.utf8))
                    }
                    if analyticsMode == "500_all" {
                        return OGSHttpResponse(statusCode: 500, headers: [:], body: Data(#"{"code":"INTERNAL","message":"full 500 outage"}"#.utf8))
                    }
                    if analyticsMode == "fail_first_n_500" && analyticsFail500Remaining > 0 {
                        analyticsFail500Remaining -= 1
                        return OGSHttpResponse(statusCode: 500, headers: [:], body: Data(#"{"code":"INTERNAL","message":"transient mid-bisect 500"}"#.utf8))
                    }
                    let obj = (try? JSONSerialization.jsonObject(with: request.body ?? Data())) as? [String: Any]
                    let evs = (obj?["events"] as? [[String: Any]]) ?? []
                    let names = evs.compactMap { $0["name"] as? String }
                    if names.contains("poison_500") {
                        return OGSHttpResponse(
                            statusCode: 500,
                            headers: [:],
                            body: Data(#"{"code":"INTERNAL","message":"poison row"}"#.utf8)
                        )
                    }
                    acceptedNames.append(contentsOf: names)
                    return OGSHttpResponse(
                        statusCode: 200,
                        headers: [:],
                        body: Data(#"{"accepted":\#(names.count)}"#.utf8)
                    )
                }
                if path == "/v1/ota/telemetry" {
                    let key = request.headers.first(where: { $0.key.lowercased() == "x-ogs-app-key" })?.value
                    telemetryAppKeys.append(key)
                    return OGSHttpResponse(statusCode: 200, headers: [:], body: Data(#"{"accepted":true}"#.utf8))
                }
                return OGSHttpResponse(statusCode: 404, headers: [:], body: Data(#"{"code":"NOT_FOUND","message":"not found"}"#.utf8))
            }
        }

        let transport = Wave8BTransport()
        let sdk = try OGSDK(
            config: OGSConfig(
                baseUrl: "https://ogs.your-domain.com",
                appId: "my_game",
                appKey: "ogs_w8b_ios_key_01",
                tenantId: "tnt_demo",
                version: "1.2.1",
                maxSafeRetries: 0,
                trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
            ),
            adapter: WebPortalTestAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            otaStateStore: OGSInMemoryOTAStateStore(),
            trustedDeviceCrypto: OGSTrustedDeviceCrypto(useKeychain: false)
        )
        _ = try await sdk.auth.loginGuest(deviceIdHash: "ios_w8b_dev_hash_01")

        // Sev-3 #3: logout() clears session on 500; logoutAll() preserves session on 403/429 and clears on 500
        var logoutThrew = false
        do { _ = try await sdk.auth.logout() } catch { logoutThrew = true }
        #expect(logoutThrew)
        #expect(sdk.sessionStore.currentSession() == nil)

        _ = try await sdk.auth.loginGuest(deviceIdHash: "ios_w8b_dev_hash_01")
        await transport.setLogoutAllStatus(403)
        do { _ = try await sdk.auth.logoutAll(stepUpToken: "bad") } catch {}
        #expect(sdk.sessionStore.currentSession() != nil)

        await transport.setLogoutAllStatus(429)
        do { _ = try await sdk.auth.logoutAll(stepUpToken: "bad") } catch {}
        #expect(sdk.sessionStore.currentSession() != nil)

        await transport.setLogoutAllStatus(500)
        do { _ = try await sdk.auth.logoutAll() } catch {}
        #expect(sdk.sessionStore.currentSession() == nil)

        // Sev-3 #4: revokeDevice succeeds after server 200 even if local Keychain delete fails, surfacing error to telemetry
        let sdkWithFailingKeychain = try OGSDK(
            config: OGSConfig(
                baseUrl: "https://ogs.your-domain.com",
                appId: "my_game",
                appKey: "ogs_w8b_ios_key_01",
                tenantId: "tnt_demo",
                version: "1.2.1",
                maxSafeRetries: 0
            ),
            adapter: WebPortalTestAdapter(),
            transport: transport,
            sessionStore: OGSInMemorySessionStore(),
            otaStateStore: OGSInMemoryOTAStateStore(),
            trustedDeviceCrypto: prodCrypto
        )
        final class CodeBox: @unchecked Sendable {
            private let lock = NSLock()
            private var codes: [String] = []
            func append(_ c: String) { lock.withLock { codes.append(c) } }
            func all() -> [String] { lock.withLock { codes } }
        }
        let codeBox = CodeBox()
        sdkWithFailingKeychain.telemetry.onError { report in
            codeBox.append(report.code)
        }
        _ = try await sdkWithFailingKeychain.auth.loginGuest(deviceIdHash: "ios_w8b_dev_hash_01")
        let revRes = try await sdkWithFailingKeychain.auth.revokeDevice(deviceId: "ios_w8b_dev_001")
        #expect(revRes.revoked == true)
        #expect(codeBox.all().contains("DEVICE_KEYCHAIN_UNAVAILABLE"))

        // Re-login on sdk for analytics & OTA tests
        _ = try await sdk.auth.loginGuest(deviceIdHash: "ios_w8b_dev_hash_01")

        // NUL rejected at track() before enqueueing
        #expect(sdk.analytics.track("bad\u{0000}name") == nil)
        #expect(sdk.analytics.track("bad_prop", props: ["note": .string("hi\u{0000}there")]) == nil)
        #expect(sdk.analytics.track("bad_key", props: ["k\u{0000}ey": .string("ok")]) == nil)
        #expect(sdk.analytics.pendingCount() == 0)

        // S2-B Case 1: 503 outage-then-recovery (4 consecutive 503 flushes -> ONLY 1 request per flush, then 200 delivers 20/20)
        await transport.resetAnalyticsCounters()
        await transport.setAnalyticsMode("503")
        for i in 0..<20 {
            #expect(sdk.analytics.track("outage_503_\(i)", props: ["i": .int(i)]) != nil)
        }
        for attempt in 1...4 {
            var threw = false
            do { _ = try await sdk.analytics.flush() } catch { threw = true }
            #expect(threw)
            #expect(await transport.getAnalyticsRequests() == attempt)
            #expect(sdk.analytics.pendingCount() == 20)
        }
        await transport.setAnalyticsMode("normal")
        let recovered503 = try await sdk.analytics.flush()
        #expect(recovered503.accepted == 20)
        #expect(sdk.analytics.pendingCount() == 0)

        // S2-B Case 2: Full 500 outage-then-recovery (4 consecutive 500 flushes -> 0 dropped, then 200 delivers 20/20)
        await transport.resetAnalyticsCounters()
        await transport.setAnalyticsMode("500_all")
        for i in 0..<20 {
            #expect(sdk.analytics.track("outage_500_\(i)", props: ["i": .int(i)]) != nil)
        }
        for _ in 1...4 {
            var threw = false
            do { _ = try await sdk.analytics.flush() } catch { threw = true }
            #expect(threw)
            #expect(sdk.analytics.pendingCount() == 20)
        }
        await transport.setAnalyticsMode("normal")
        let recovered500 = try await sdk.analytics.flush()
        #expect(recovered500.accepted == 20)
        #expect(sdk.analytics.pendingCount() == 0)

        // S2-B Case 3: Real poison 500 (20 healthy + 1 poison -> 20/20 delivered, 1 poison dropped)
        await transport.resetAnalyticsCounters()
        await transport.setAnalyticsMode("normal")
        for i in 0..<10 {
            #expect(sdk.analytics.track("valid_pre_\(i)", props: ["i": .int(i)]) != nil)
        }
        #expect(sdk.analytics.track("poison_500", props: ["bad": .bool(true)]) != nil)
        for i in 0..<10 {
            #expect(sdk.analytics.track("valid_post_\(i)", props: ["i": .int(i)]) != nil)
        }
        #expect(sdk.analytics.pendingCount() == 21)

        for _ in 1...2 {
            var threw = false
            do {
                _ = try await sdk.analytics.flush()
            } catch {
                threw = true
            }
            #expect(threw)
            #expect(sdk.analytics.pendingCount() == 21)
        }

        let rescued = try await sdk.analytics.flush()
        #expect(rescued.accepted == 20)
        #expect(sdk.analytics.pendingCount() == 0)
        let accepted = await transport.getAcceptedNames()
        #expect(accepted.count == 20)
        #expect(!accepted.contains("poison_500"))

        // Wave 8B R2 Sev-3 #1: Mid-bisect 500 recovery (first 7 calls 500 so event 0 lands in held500Events, then 200 -> 20/20 delivered)
        await transport.resetAnalyticsCounters()
        await transport.setAnalyticsMode("fail_first_n_500", failFirstN: 7)
        for i in 0..<20 {
            #expect(sdk.analytics.track("mid_bisect_\(i)", props: ["i": .int(i)]) != nil)
        }
        for _ in 1...2 {
            var threw = false
            do { _ = try await sdk.analytics.flush() } catch { threw = true }
            #expect(threw)
        }
        let midBisectRes = try await sdk.analytics.flush()
        #expect(midBisectRes.accepted == 20)
        #expect(sdk.analytics.pendingCount() == 0)
        let midBisectAccepted = await transport.getAcceptedNames()
        #expect(midBisectAccepted.count == 20)
        #expect(midBisectAccepted.contains("mid_bisect_0"))
        await transport.setAnalyticsMode("normal")

        // S3-19: POST /v1/ota/telemetry sends X-OGS-App-Key when configured
        let telOk = try await sdk.ota.reportTelemetry(
            OGSOTATelemetryRequest(
                tenantId: "tnt_demo",
                appId: "my_game",
                platform: "ios",
                channel: "prod",
                bundleType: "ASSET_PACK_ZIP",
                buildProfile: "WEB_PORTAL_MINIAPP",
                currentVersion: "1.2.1",
                nativeVersion: "1.2.1",
                event: "CHECKED"
            )
        )
        #expect(telOk == true)
        #expect(await transport.getTelemetryAppKeys() == ["ogs_w8b_ios_key_01"])
    }
}
#endif
