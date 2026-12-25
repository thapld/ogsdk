import Foundation

// MARK: - Wave 7A / 7B Game Services DTOs (1:1 with contracts/openapi/ogsdk-v1.yaml)

public struct OGSRewardItem: Sendable, Codable, Equatable {
    public let type: String
    public let currency: String?
    public let amountDec: String?
    public let itemId: String?
    public let quantity: Int64?

    enum CodingKeys: String, CodingKey {
        case type, currency, quantity
        case amountDec = "amount_dec"
        case itemId = "item_id"
    }

    public init(
        type: String,
        currency: String? = nil,
        amountDec: String? = nil,
        itemId: String? = nil,
        quantity: Int64? = nil
    ) {
        self.type = type
        self.currency = currency
        self.amountDec = amountDec
        self.itemId = itemId
        self.quantity = quantity
    }
}

public struct OGSPlayerBalance: Sendable, Codable, Equatable {
    public let currency: String
    public let balanceDec: String

    enum CodingKeys: String, CodingKey {
        case currency
        case balanceDec = "balance_dec"
    }

    public init(currency: String, balanceDec: String) {
        self.currency = currency
        self.balanceDec = balanceDec
    }
}

public struct OGSPlayerRoleSnapshot: Sendable, Codable, Equatable {
    public let tenantId: String?
    public let appId: String
    public let openid: String?
    public let serverId: String
    public let serverName: String
    public let roleId: String
    public let roleName: String
    public let roleLevel: Int
    public let vipLevel: Int?
    public let updatedAt: String?

    enum CodingKeys: String, CodingKey {
        case openid
        case tenantId = "tenant_id"
        case appId = "app_id"
        case serverId = "server_id"
        case serverName = "server_name"
        case roleId = "role_id"
        case roleName = "role_name"
        case roleLevel = "role_level"
        case vipLevel = "vip_level"
        case updatedAt = "updated_at"
    }
}

public struct OGSPlayerProfile: Sendable, Codable, Equatable {
    public let openid: String
    public let tenantId: String
    public let appId: String
    public let displayName: String
    public let avatarUrl: String
    public let locale: String
    public let linkedProviders: [String]
    public let mfaEnabled: Bool
    public let roles: [OGSPlayerRoleSnapshot]
    public let balances: [OGSPlayerBalance]

    enum CodingKeys: String, CodingKey {
        case openid, locale, roles, balances
        case tenantId = "tenant_id"
        case appId = "app_id"
        case displayName = "display_name"
        case avatarUrl = "avatar_url"
        case linkedProviders = "linked_providers"
        case mfaEnabled = "mfa_enabled"
    }
}

public struct OGSUpdateProfileRequest: Sendable, Codable, Equatable {
    public let displayName: String?
    public let avatarUrl: String?
    public let locale: String?
    public let metadata: [String: OGSJSONValue]?

    enum CodingKeys: String, CodingKey {
        case locale, metadata
        case displayName = "display_name"
        case avatarUrl = "avatar_url"
    }

    public init(
        displayName: String? = nil,
        avatarUrl: String? = nil,
        locale: String? = nil,
        metadata: [String: OGSJSONValue]? = nil
    ) {
        self.displayName = displayName
        self.avatarUrl = avatarUrl
        self.locale = locale
        self.metadata = metadata
    }
}

public struct OGSPlayerRolesListResponse: Sendable, Codable, Equatable {
    public let openid: String
    public let appId: String
    public let roles: [OGSPlayerRoleSnapshot]

    enum CodingKeys: String, CodingKey {
        case openid, roles
        case appId = "app_id"
    }
}

public struct OGSCloudSaveSummary: Sendable, Codable, Equatable {
    public let slotKey: String
    public let revision: Int64
    public let payloadSha256: String
    public let sizeBytes: Int
    public let updatedAt: String

    enum CodingKeys: String, CodingKey {
        case revision
        case slotKey = "slot_key"
        case payloadSha256 = "payload_sha256"
        case sizeBytes = "size_bytes"
        case updatedAt = "updated_at"
    }
}

public struct OGSCloudSaveSlot: Sendable, Codable, Equatable {
    public let slotKey: String
    public let revision: Int64
    public let payload: [String: OGSJSONValue]
    public let payloadSha256: String
    public let sizeBytes: Int
    public let updatedAt: String

    enum CodingKeys: String, CodingKey {
        case revision, payload
        case slotKey = "slot_key"
        case payloadSha256 = "payload_sha256"
        case sizeBytes = "size_bytes"
        case updatedAt = "updated_at"
    }

    public init(
        slotKey: String,
        revision: Int64,
        payload: [String: OGSJSONValue],
        payloadSha256: String,
        sizeBytes: Int,
        updatedAt: String
    ) {
        self.slotKey = slotKey
        self.revision = revision
        self.payload = payload
        self.payloadSha256 = payloadSha256
        self.sizeBytes = sizeBytes
        self.updatedAt = updatedAt
    }
}

public struct OGSCatalogItemView: Sendable, Codable, Equatable {
    public let offerId: String
    public let skuId: String?
    public let title: String
    public let artSlot: String?
    public let currency: String
    public let priceDec: String
    public let tags: [String]
    public let rewards: [OGSRewardItem]
    public let maxPerUser: Int
    public let storeSafe: Bool
    public let startsAt: String?
    public let expiresAt: String?

    enum CodingKeys: String, CodingKey {
        case title, currency, tags, rewards
        case offerId = "offer_id"
        case skuId = "sku_id"
        case artSlot = "art_slot"
        case priceDec = "price_dec"
        case maxPerUser = "max_per_user"
        case storeSafe = "store_safe"
        case startsAt = "starts_at"
        case expiresAt = "expires_at"
    }
}

public struct OGSCatalogItemsResponse: Sendable, Codable, Equatable {
    public let buildProfile: String
    public let locale: String
    public let items: [OGSCatalogItemView]

    enum CodingKeys: String, CodingKey {
        case locale, items
        case buildProfile = "build_profile"
    }
}

public struct OGSCheckinDayReward: Sendable, Codable, Equatable {
    public let day: Int
    public let rewards: [OGSRewardItem]
}

public struct OGSCheckinStatusView: Sendable, Codable, Equatable {
    public let cycleKey: String
    public let days: [OGSCheckinDayReward]
    public let claimedDays: [Int]
    public let currentStreak: Int
    public let canClaimToday: Bool
    public let nextDay: Int
    public let lastClaimedAt: String?

    enum CodingKeys: String, CodingKey {
        case days
        case cycleKey = "cycle_key"
        case claimedDays = "claimed_days"
        case currentStreak = "current_streak"
        case canClaimToday = "can_claim_today"
        case nextDay = "next_day"
        case lastClaimedAt = "last_claimed_at"
    }
}

public struct OGSLiveOpsOffersResponse: Sendable, Codable, Equatable {
    public let buildProfile: String
    public let locale: String
    public let offers: [OGSCatalogItemView]
    public let checkin: OGSCheckinStatusView?

    enum CodingKeys: String, CodingKey {
        case locale, offers, checkin
        case buildProfile = "build_profile"
    }
}

public struct OGSClaimCheckinResponse: Sendable, Codable, Equatable {
    public let cycleKey: String
    public let day: Int
    public let streakCount: Int
    public let rewards: [OGSRewardItem]
    public let ledgerTxId: String?
    public let claimedAt: String

    enum CodingKeys: String, CodingKey {
        case day, rewards
        case cycleKey = "cycle_key"
        case streakCount = "streak_count"
        case ledgerTxId = "ledger_tx_id"
        case claimedAt = "claimed_at"
    }
}

public struct OGSRedeemPromoResponse: Sendable, Codable, Equatable {
    public let redemptionId: String
    public let codePrefix: String?
    public let rewards: [OGSRewardItem]
    public let ledgerTxId: String?
    public let redeemedAt: String

    enum CodingKeys: String, CodingKey {
        case rewards
        case redemptionId = "redemption_id"
        case codePrefix = "code_prefix"
        case ledgerTxId = "ledger_tx_id"
        case redeemedAt = "redeemed_at"
    }
}

public struct OGSMailMessage: Sendable, Codable, Equatable {
    public let mailId: String
    public let tenantId: String
    public let appId: String
    public let openid: String
    public let title: String
    public let body: String
    public let attachments: [OGSRewardItem]
    public let expiresAt: String?
    public let readAt: String?
    public let claimedAt: String?
    public let claimTxId: String?
    public let settlementState: String?
    public let createdAt: String

    enum CodingKeys: String, CodingKey {
        case openid, title, body, attachments
        case mailId = "mail_id"
        case tenantId = "tenant_id"
        case appId = "app_id"
        case expiresAt = "expires_at"
        case readAt = "read_at"
        case claimedAt = "claimed_at"
        case claimTxId = "claim_tx_id"
        case settlementState = "settlement_state"
        case createdAt = "created_at"
    }
}

public struct OGSClaimMailResponse: Sendable, Codable, Equatable {
    public let mailId: String
    public let claimedAt: String
    public let rewards: [OGSRewardItem]
    public let ledgerTxId: String?

    enum CodingKeys: String, CodingKey {
        case rewards
        case mailId = "mail_id"
        case claimedAt = "claimed_at"
        case ledgerTxId = "ledger_tx_id"
    }
}

public struct OGSSubmitScoreOptions: Sendable, Equatable {
    public let seasonId: String?
    public let nonce: String?
    public let proofHmac: String?
    public let metadata: [String: OGSJSONValue]?

    public init(
        seasonId: String? = nil,
        nonce: String? = nil,
        proofHmac: String? = nil,
        metadata: [String: OGSJSONValue]? = nil
    ) {
        self.seasonId = seasonId
        self.nonce = nonce
        self.proofHmac = proofHmac
        self.metadata = metadata
    }
}

public struct OGSSubmitScoreResponse: Sendable, Codable, Equatable {
    public let boardKey: String
    public let seasonId: String
    public let accepted: Bool
    public let bestScore: Int64
    public let improved: Bool
    public let rank: Int64

    enum CodingKeys: String, CodingKey {
        case accepted, improved, rank
        case boardKey = "board_key"
        case seasonId = "season_id"
        case bestScore = "best_score"
    }
}

public struct OGSLeaderboardEntryView: Sendable, Codable, Equatable {
    public let rank: Int64
    public let openid: String
    public let displayName: String
    public let score: Int64
    public let durationSec: Int
    public let submittedAt: String

    enum CodingKeys: String, CodingKey {
        case rank, openid, score
        case displayName = "display_name"
        case durationSec = "duration_sec"
        case submittedAt = "submitted_at"
    }
}

public struct OGSLeaderboardMeView: Sendable, Codable, Equatable {
    public let rank: Int64
    public let score: Int64
    public let totalPlayers: Int64

    enum CodingKeys: String, CodingKey {
        case rank, score
        case totalPlayers = "total_players"
    }
}

public struct OGSLeaderboardResponse: Sendable, Codable, Equatable {
    public let boardKey: String
    public let seasonId: String
    public let entries: [OGSLeaderboardEntryView]
    public let me: OGSLeaderboardMeView

    enum CodingKeys: String, CodingKey {
        case entries, me
        case boardKey = "board_key"
        case seasonId = "season_id"
    }
}

public struct OGSAnalyticsIngestResponse: Sendable, Codable, Equatable {
    public let accepted: Int

    public init(accepted: Int) {
        self.accepted = accepted
    }
}

public struct OGSArtManifestResult: Sendable, Codable, Equatable {
    public let art: [String: String]
    public let manifestUrls: OGSManifestUrls?
    public let configHash: String
    public let etag: String?
    public let locale: String
    public let notModified: Bool

    enum CodingKeys: String, CodingKey {
        case art, etag, locale
        case manifestUrls = "manifest_urls"
        case configHash = "config_hash"
        case notModified = "not_modified"
    }
}

public struct OGSLocaleFontsResult: Sendable, Codable, Equatable {
    public let fonts: [OGSGameManifestFont]
    public let manifestUrl: String?
    public let configHash: String
    public let etag: String?
    public let locale: String
    public let notModified: Bool

    enum CodingKeys: String, CodingKey {
        case fonts, etag, locale
        case manifestUrl = "manifest_url"
        case configHash = "config_hash"
        case notModified = "not_modified"
    }
}

public struct OGSI18nBundleResult: Sendable, Codable, Equatable {
    public let i18n: [String: String]
    public let manifestUrl: String?
    public let configHash: String
    public let etag: String?
    public let locale: String
    public let notModified: Bool

    enum CodingKeys: String, CodingKey {
        case i18n, etag, locale
        case manifestUrl = "manifest_url"
        case configHash = "config_hash"
        case notModified = "not_modified"
    }
}

// MARK: - Internal Validators

private enum OGSGameServicesValidator {
    static let keyPattern = "^[a-zA-Z0-9._-]{1,64}$"

    static func validateKey(_ key: String, label: String) throws -> String {
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed != ".", trimmed != "..",
              trimmed.range(of: keyPattern, options: .regularExpression) != nil else {
            throw OGSSdkError.validation("\(label) must match \(keyPattern) and cannot be '.' or '..'.")
        }
        return trimmed
    }

    static func validateRewards(_ rewards: [OGSRewardItem], context: String) throws {
        for (idx, rw) in rewards.enumerated() {
            if rw.type.uppercased() == "CURRENCY", let amt = rw.amountDec {
                guard OGSDecimalAmount.isValid(amt) else {
                    throw OGSSdkError.validation("Invalid \(context)[\(idx)].amount_dec '\(amt)'.")
                }
            }
        }
    }

    static func validateCatalogItems(_ items: [OGSCatalogItemView], context: String) throws {
        for (idx, item) in items.enumerated() {
            guard OGSDecimalAmount.isValid(item.priceDec) else {
                throw OGSSdkError.validation("Invalid \(context)[\(idx)].price_dec '\(item.priceDec)'.")
            }
            try validateRewards(item.rewards, context: "\(context)[\(idx)].rewards")
        }
    }

    static func resolveCatalogBuildProfile(activeProfile: String, requested: String?) throws -> String {
        let norm = requested?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""
        if activeProfile == "STORE_SAFE" {
            if !norm.isEmpty && norm != "STORE_SAFE" {
                throw OGSSdkError.policyDenied(
                    "buildProfile '\(requested ?? "")' is forbidden under STORE_SAFE build profile."
                )
            }
            return "STORE_SAFE"
        }
        return norm.isEmpty ? activeProfile : norm
    }

    static func resolveGameSlug(_ explicitSlug: String?, config: OGSConfig) throws -> String {
        let raw = (explicitSlug?.isEmpty == false ? explicitSlug! : (!config.gameSlug.isEmpty ? config.gameSlug : config.appId))
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "_", with: "-")
        try OGSContractValidator.validateGameSlug(raw)
        return raw
    }
}

// MARK: - Ergonomic Game Services Namespace Clients

@objc public final class OGSPlayersClient: NSObject, Sendable {
    private let http: OGSHttpClient
    private let auth: OGSAuthClient

    public init(http: OGSHttpClient, auth: OGSAuthClient) {
        self.http = http
        self.auth = auth
        super.init()
    }

    public func getProfile() async throws -> OGSPlayerProfile {
        let profile: OGSPlayerProfile = try await http.requestJSON(
            method: "GET",
            path: "/v1/player/profile",
            authenticated: true
        )
        for bal in profile.balances {
            guard OGSDecimalAmount.isValid(bal.balanceDec) else {
                throw OGSSdkError.validation("Invalid balance_dec '\(bal.balanceDec)'.")
            }
        }
        return profile
    }

    public func updateProfile(_ request: OGSUpdateProfileRequest) async throws -> OGSPlayerProfile {
        if let avatar = request.avatarUrl, !avatar.isEmpty {
            _ = try OGSURLValidator.validateHTTPSURL(avatar, allowInsecureLocalhost: false, context: "avatar_url")
        }
        let body = try JSONEncoder().encode(request)
        let profile: OGSPlayerProfile = try await http.requestJSON(
            method: "PUT",
            path: "/v1/player/profile",
            bodyData: body,
            authenticated: true
        )
        for bal in profile.balances {
            guard OGSDecimalAmount.isValid(bal.balanceDec) else {
                throw OGSSdkError.validation("Invalid balance_dec '\(bal.balanceDec)'.")
            }
        }
        return profile
    }

    public func syncRole(_ role: OGSPlayerRole) async throws -> Bool {
        try await auth.upsertPlayerRole(role)
    }

    public func listRoles(serverId: String? = nil) async throws -> OGSPlayerRolesListResponse {
        try await http.requestJSON(
            method: "GET",
            path: "/v1/player/roles",
            query: serverId.map { ["server_id": $0] } ?? [:],
            authenticated: true
        )
    }
}

@objc public final class OGSSavesClient: NSObject, Sendable {
    private let http: OGSHttpClient

    public init(http: OGSHttpClient) {
        self.http = http
        super.init()
    }

    public func list() async throws -> [OGSCloudSaveSummary] {
        struct Wrapper: Decodable { let slots: [OGSCloudSaveSummary] }
        let res: Wrapper = try await http.requestJSON(method: "GET", path: "/v1/saves", authenticated: true)
        return res.slots
    }

    public func get(_ slotKey: String) async throws -> OGSCloudSaveSlot {
        let safeKey = try OGSGameServicesValidator.validateKey(slotKey, label: "slotKey")
        return try await http.requestJSON(
            method: "GET",
            path: "/v1/saves/\(OGSURLValidator.percentEncodePathSegment(safeKey))",
            authenticated: true
        )
    }

    public func put(
        _ slotKey: String,
        payload: [String: OGSJSONValue],
        expectedRevision: Int64? = nil
    ) async throws -> OGSCloudSaveSlot {
        let safeKey = try OGSGameServicesValidator.validateKey(slotKey, label: "slotKey")
        if let exp = expectedRevision, exp < 0 {
            throw OGSSdkError.validation("expectedRevision must be >= 0.")
        }
        struct Body: Encodable {
            let expected_revision: Int64?
            let payload: [String: OGSJSONValue]
        }
        let body = try JSONEncoder().encode(Body(expected_revision: expectedRevision, payload: payload))
        return try await http.requestJSON(
            method: "PUT",
            path: "/v1/saves/\(OGSURLValidator.percentEncodePathSegment(safeKey))",
            bodyData: body,
            authenticated: true
        )
    }

    /// Sends raw JSON object bytes verbatim without re-encoding numbers or strings.
    public func putRaw(
        _ slotKey: String,
        payloadJSON: Data,
        expectedRevision: Int64? = nil
    ) async throws -> OGSCloudSaveSlot {
        let safeKey = try OGSGameServicesValidator.validateKey(slotKey, label: "slotKey")
        guard let rawStr = String(data: payloadJSON, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              rawStr.hasPrefix("{"), rawStr.hasSuffix("}"),
              (try? JSONSerialization.jsonObject(with: payloadJSON)) is [String: Any] else {
            throw OGSSdkError.validation("Cloud save payloadJSON must be a valid JSON object.")
        }
        if let exp = expectedRevision, exp < 0 {
            throw OGSSdkError.validation("expectedRevision must be >= 0.")
        }
        let bodyStr: String
        if let exp = expectedRevision {
            bodyStr = #"{"expected_revision":\#(exp),"payload":\#(rawStr)}"#
        } else {
            bodyStr = #"{"payload":\#(rawStr)}"#
        }
        return try await http.requestJSON(
            method: "PUT",
            path: "/v1/saves/\(OGSURLValidator.percentEncodePathSegment(safeKey))",
            bodyData: Data(bodyStr.utf8),
            authenticated: true
        )
    }

    public func delete(_ slotKey: String) async throws {
        let safeKey = try OGSGameServicesValidator.validateKey(slotKey, label: "slotKey")
        try await http.requestNoContent(
            method: "DELETE",
            path: "/v1/saves/\(OGSURLValidator.percentEncodePathSegment(safeKey))",
            authenticated: true
        )
    }
}

@objc public final class OGSCatalogClient: NSObject, Sendable {
    private let config: OGSConfig
    private let adapter: OgsBillingAdapter
    private let http: OGSHttpClient

    public init(config: OGSConfig, adapter: OgsBillingAdapter, http: OGSHttpClient) {
        self.config = config
        self.adapter = adapter
        self.http = http
        super.init()
    }

    public func listItems(locale: String? = nil, buildProfile: String? = nil) async throws -> OGSCatalogItemsResponse {
        let bp = try OGSGameServicesValidator.resolveCatalogBuildProfile(
            activeProfile: adapter.buildProfile,
            requested: buildProfile
        )
        let res: OGSCatalogItemsResponse = try await http.requestJSON(
            method: "GET",
            path: "/v1/catalog/items",
            query: [
                "locale": locale ?? config.locale,
                "buildProfile": bp
            ],
            authenticated: true
        )
        try OGSGameServicesValidator.validateCatalogItems(res.items, context: "catalog.items")
        return res
    }
}

@objc public final class OGSLiveOpsClient: NSObject, Sendable {
    private let config: OGSConfig
    private let adapter: OgsBillingAdapter
    private let http: OGSHttpClient

    public init(config: OGSConfig, adapter: OgsBillingAdapter, http: OGSHttpClient) {
        self.config = config
        self.adapter = adapter
        self.http = http
        super.init()
    }

    public func getOffers(locale: String? = nil, buildProfile: String? = nil) async throws -> OGSLiveOpsOffersResponse {
        let bp = try OGSGameServicesValidator.resolveCatalogBuildProfile(
            activeProfile: adapter.buildProfile,
            requested: buildProfile
        )
        let res: OGSLiveOpsOffersResponse = try await http.requestJSON(
            method: "GET",
            path: "/v1/liveops/offers",
            query: [
                "locale": locale ?? config.locale,
                "buildProfile": bp
            ],
            authenticated: true
        )
        try OGSGameServicesValidator.validateCatalogItems(res.offers, context: "liveops.offers")
        if let checkin = res.checkin {
            for (idx, d) in checkin.days.enumerated() {
                try OGSGameServicesValidator.validateRewards(d.rewards, context: "liveops.checkin.days[\(idx)].rewards")
            }
        }
        return res
    }

    public func claimCheckin(day: Int, cycleKey: String? = nil) async throws -> OGSClaimCheckinResponse {
        guard day >= 1 else {
            throw OGSSdkError.validation("day must be >= 1.")
        }
        struct Body: Encodable {
            let day: Int
            let cycle_key: String?
        }
        let body = try JSONEncoder().encode(Body(day: day, cycle_key: cycleKey?.isEmpty == false ? cycleKey : nil))
        let res: OGSClaimCheckinResponse = try await http.requestJSON(
            method: "POST",
            path: "/v1/liveops/checkin/claim",
            bodyData: body,
            authenticated: true
        )
        try OGSGameServicesValidator.validateRewards(res.rewards, context: "liveops.checkin.rewards")
        return res
    }

    public func redeemPromo(code: String) async throws -> OGSRedeemPromoResponse {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (3...64).contains(trimmed.count) else {
            throw OGSSdkError.validation("Promo code must be between 3 and 64 characters.")
        }
        let body = try JSONEncoder().encode(["code": trimmed])
        let res: OGSRedeemPromoResponse = try await http.requestJSON(
            method: "POST",
            path: "/v1/liveops/promo/redeem",
            bodyData: body,
            authenticated: true
        )
        try OGSGameServicesValidator.validateRewards(res.rewards, context: "liveops.promo.rewards")
        return res
    }
}

@objc public final class OGSMailClient: NSObject, Sendable {
    private let http: OGSHttpClient

    public init(http: OGSHttpClient) {
        self.http = http
        super.init()
    }

    public func list(limit: Int? = nil) async throws -> [OGSMailMessage] {
        if let limit, !(1...50).contains(limit) {
            throw OGSSdkError.validation("limit must be between 1 and 50.")
        }
        struct Wrapper: Decodable { let items: [OGSMailMessage] }
        let res: Wrapper = try await http.requestJSON(
            method: "GET",
            path: "/v1/mail",
            query: limit.map { ["limit": String($0)] } ?? [:],
            authenticated: true
        )
        for (idx, msg) in res.items.enumerated() {
            try OGSGameServicesValidator.validateRewards(msg.attachments, context: "mail[\(idx)].attachments")
        }
        return res.items
    }

    public func markRead(_ mailId: String) async throws -> OGSMailMessage {
        let trimmed = mailId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw OGSSdkError.validation("mailId is required.")
        }
        let msg: OGSMailMessage = try await http.requestJSON(
            method: "POST",
            path: "/v1/mail/\(OGSURLValidator.percentEncodePathSegment(trimmed))/read",
            authenticated: true
        )
        try OGSGameServicesValidator.validateRewards(msg.attachments, context: "mail.attachments")
        return msg
    }

    public func claim(_ mailId: String) async throws -> OGSClaimMailResponse {
        let trimmed = mailId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw OGSSdkError.validation("mailId is required.")
        }
        let res: OGSClaimMailResponse = try await http.requestJSON(
            method: "POST",
            path: "/v1/mail/\(OGSURLValidator.percentEncodePathSegment(trimmed))/claim",
            authenticated: true
        )
        try OGSGameServicesValidator.validateRewards(res.rewards, context: "mail.claim.rewards")
        return res
    }
}

@objc public final class OGSLeaderboardsClient: NSObject, Sendable {
    private let http: OGSHttpClient

    public init(http: OGSHttpClient) {
        self.http = http
        super.init()
    }

    public func submit(
        boardKey: String,
        score: Int64,
        durationSec: Int,
        options: OGSSubmitScoreOptions? = nil
    ) async throws -> OGSSubmitScoreResponse {
        let safeKey = try OGSGameServicesValidator.validateKey(boardKey, label: "boardKey")
        guard score >= 0 else {
            throw OGSSdkError.validation("score must be >= 0.")
        }
        guard durationSec >= 0 else {
            throw OGSSdkError.validation("durationSec must be >= 0.")
        }
        struct Body: Encodable {
            let score: Int64
            let duration_sec: Int
            let season_id: String?
            let nonce: String?
            let proof_hmac: String?
            let metadata: [String: OGSJSONValue]?
        }
        let body = try JSONEncoder().encode(
            Body(
                score: score,
                duration_sec: durationSec,
                season_id: options?.seasonId,
                nonce: options?.nonce,
                proof_hmac: options?.proofHmac,
                metadata: options?.metadata
            )
        )
        return try await http.requestJSON(
            method: "POST",
            path: "/v1/leaderboards/\(OGSURLValidator.percentEncodePathSegment(safeKey))/submit",
            bodyData: body,
            authenticated: true
        )
    }

    public func get(
        boardKey: String,
        season: String? = nil,
        limit: Int? = nil,
        aroundMe: Bool = false
    ) async throws -> OGSLeaderboardResponse {
        let safeKey = try OGSGameServicesValidator.validateKey(boardKey, label: "boardKey")
        if let limit, !(1...100).contains(limit) {
            throw OGSSdkError.validation("limit must be between 1 and 100.")
        }
        return try await http.requestJSON(
            method: "GET",
            path: "/v1/leaderboards/\(OGSURLValidator.percentEncodePathSegment(safeKey))",
            query: [
                "season": season,
                "limit": limit.map(String.init),
                "aroundMe": aroundMe ? "true" : nil
            ],
            authenticated: true
        )
    }
}

@objc public final class OGSArtClient: NSObject, Sendable {
    private let config: OGSConfig
    private let manifest: OGSManifestClient

    public init(config: OGSConfig, manifest: OGSManifestClient) {
        self.config = config
        self.manifest = manifest
        super.init()
    }

    public func getActiveManifest(
        gameSlug: String? = nil,
        locale: String? = nil,
        platform: String = "IOS",
        cachedETag: String? = nil
    ) async throws -> OGSArtManifestResult {
        let slug = try OGSGameServicesValidator.resolveGameSlug(gameSlug, config: config)
        let res = try await manifest.fetchManifest(
            gameSlug: slug,
            locale: locale ?? config.locale,
            platform: platform,
            cachedETag: cachedETag
        )
        return OGSArtManifestResult(
            art: res.data.art,
            manifestUrls: manifest.getCachedRuntimeConfig()?.manifestUrls,
            configHash: res.data.configHash,
            etag: res.etag,
            locale: res.data.locale,
            notModified: res.notModified
        )
    }
}

@objc public final class OGSFontsClient: NSObject, Sendable {
    private let config: OGSConfig
    private let manifest: OGSManifestClient

    public init(config: OGSConfig, manifest: OGSManifestClient) {
        self.config = config
        self.manifest = manifest
        super.init()
    }

    public func getLocaleFont(
        locale: String? = nil,
        gameSlug: String? = nil,
        platform: String = "IOS",
        cachedETag: String? = nil
    ) async throws -> OGSLocaleFontsResult {
        let slug = try OGSGameServicesValidator.resolveGameSlug(gameSlug, config: config)
        let res = try await manifest.fetchManifest(
            gameSlug: slug,
            locale: locale ?? config.locale,
            platform: platform,
            cachedETag: cachedETag
        )
        return OGSLocaleFontsResult(
            fonts: res.data.fonts,
            manifestUrl: manifest.getCachedRuntimeConfig()?.manifestUrls.fonts,
            configHash: res.data.configHash,
            etag: res.etag,
            locale: res.data.locale,
            notModified: res.notModified
        )
    }
}

@objc public final class OGSI18nClient: NSObject, Sendable {
    private let config: OGSConfig
    private let manifest: OGSManifestClient
    private let http: OGSHttpClient

    public init(config: OGSConfig, manifest: OGSManifestClient, http: OGSHttpClient) {
        self.config = config
        self.manifest = manifest
        self.http = http
        super.init()
    }

    public func loadBundle(
        locale: String? = nil,
        gameSlug: String? = nil,
        platform: String = "IOS",
        cachedETag: String? = nil
    ) async throws -> OGSI18nBundleResult {
        let slug = try OGSGameServicesValidator.resolveGameSlug(gameSlug, config: config)
        let res = try await manifest.fetchManifest(
            gameSlug: slug,
            locale: locale ?? config.locale,
            platform: platform,
            cachedETag: cachedETag
        )
        let targetUrl = !res.data.i18n.isEmpty
            ? res.data.i18n
            : (manifest.getCachedRuntimeConfig()?.manifestUrls.i18n ?? "")
        var dict: [String: String] = [:]
        if !targetUrl.isEmpty {
            if let resp = try? await http.getAbsoluteURL(targetUrl),
               (200...299).contains(resp.statusCode),
               let obj = try? JSONSerialization.jsonObject(with: resp.body) as? [String: Any] {
                for (k, v) in obj {
                    if let s = v as? String {
                        dict[k] = s
                    } else if !(v is NSNull) {
                        dict[k] = String(describing: v)
                    }
                }
            }
        }
        return OGSI18nBundleResult(
            i18n: dict,
            manifestUrl: targetUrl.isEmpty ? nil : targetUrl,
            configHash: res.data.configHash,
            etag: res.etag,
            locale: res.data.locale,
            notModified: res.notModified
        )
    }
}

@objc public final class OGSAnalyticsClient: NSObject, @unchecked Sendable {
    private let telemetry: OGSTelemetryClient
    private let http: OGSHttpClient
    private let retryLock = NSLock()
    private var consecutive500ByEventId: [UUID: Int] = [:]

    public init(telemetry: OGSTelemetryClient, http: OGSHttpClient) {
        self.telemetry = telemetry
        self.http = http
        super.init()
    }

    @discardableResult
    public func track(_ eventName: String, props: [String: OGSJSONValue] = [:]) -> OGSTelemetryEvent? {
        telemetry.track(eventName, props: props)
    }

    private struct AnalyticsEventPayload: Encodable, Sendable {
        let name: String
        let props: [String: OGSJSONValue]
        let client_ts: Int64
        let session_id: String?
    }

    private struct AnalyticsIngestBody: Encodable, Sendable {
        let events: [AnalyticsEventPayload]
    }

    private final class FlushState: @unchecked Sendable {
        var anyChunkSucceeded = false
        var countedInFlush: Set<UUID> = []
        var held500Events: [OGSTelemetryEvent] = []
        var last500Error: Error?
    }

    private static let maxAnalyticsBatchBytes = 56 * 1024
    private static let max5xxRetriesBeforeBisect = 3

    private static func isServer500PoisonCandidate(_ error: Error) -> Bool {
        guard let sdkErr = error as? OGSSdkError, case .api(let payload) = sdkErr else { return false }
        return payload.httpStatus == 500
    }

    private static func isTransientFlushError(_ error: Error) -> Bool {
        guard let sdkErr = error as? OGSSdkError else { return true }
        switch sdkErr {
        case .network:
            return true
        case .api(let payload):
            let s = payload.httpStatus
            return s == 0 || s == 401 || s == 408 || s == 429 || s >= 500
        default:
            return false
        }
    }

    private func splitAnalyticsBySize(_ items: [OGSTelemetryEvent], sessionId: String?) -> [[OGSTelemetryEvent]] {
        let encoder = JSONEncoder()
        var chunks: [[OGSTelemetryEvent]] = []
        var current: [OGSTelemetryEvent] = []
        var currentBytes = 13 // {"events":[]}
        for ev in items {
            let payload = AnalyticsEventPayload(
                name: ev.event,
                props: ev.props,
                client_ts: ev.timestampMs / 1000,
                session_id: sessionId
            )
            guard let encoded = try? encoder.encode(payload) else { continue }
            if let encodedStr = String(data: encoded, encoding: .utf8),
               encodedStr.unicodeScalars.contains(where: { $0.value == 0 }) || encodedStr.contains("\\u0000") {
                continue
            }
            let evBytes = encoded.count
            if 13 + evBytes > Self.maxAnalyticsBatchBytes {
                continue
            }
            let sep = current.isEmpty ? 0 : 1
            if current.count >= 50 || (!current.isEmpty && currentBytes + sep + evBytes > Self.maxAnalyticsBatchBytes) {
                chunks.append(current)
                current = [ev]
                currentBytes = 13 + evBytes
            } else {
                current.append(ev)
                currentBytes += sep + evBytes
            }
        }
        if !current.isEmpty {
            chunks.append(current)
        }
        return chunks
    }

    private func sendAnalyticsChunk(
        _ chunk: [OGSTelemetryEvent],
        remaining: [[OGSTelemetryEvent]],
        sessionId: String?,
        state: FlushState
    ) async throws -> Int {
        let payloads = chunk.map { ev in
            AnalyticsEventPayload(
                name: ev.event,
                props: ev.props,
                client_ts: ev.timestampMs / 1000,
                session_id: sessionId
            )
        }
        let body = try JSONEncoder().encode(AnalyticsIngestBody(events: payloads))
        do {
            let resp: OGSAnalyticsIngestResponse = try await http.requestJSON(
                method: "POST",
                path: "/v1/analytics/events",
                bodyData: body,
                authenticated: true
            )
            state.anyChunkSucceeded = true
            retryLock.withLock {
                for ev in chunk {
                    consecutive500ByEventId.removeValue(forKey: ev.queueId)
                }
            }
            return resp.accepted
        } catch {
            // NEVER bisect on 502/503/504 (gateway/outage statuses): requeue immediately with 1 request per flush.
            if Self.isServer500PoisonCandidate(error) {
                state.last500Error = error
                let maxAttempts: Int = retryLock.withLock {
                    var highest = 0
                    for ev in chunk {
                        var count = consecutive500ByEventId[ev.queueId] ?? 0
                        // Count at most ONE attempt per flush per event (never per bisect recursion level).
                        if state.countedInFlush.insert(ev.queueId).inserted {
                            count += 1
                            consecutive500ByEventId[ev.queueId] = count
                        }
                        if count > highest { highest = count }
                    }
                    return highest
                }
                if maxAttempts < Self.max5xxRetriesBeforeBisect {
                    var toRequeue = state.held500Events
                    toRequeue.append(contentsOf: chunk)
                    for rem in remaining {
                        toRequeue.append(contentsOf: rem)
                    }
                    telemetry.requeueFront(toRequeue)
                    throw error
                }
                if chunk.count > 1 {
                    let mid = chunk.count / 2
                    let left = Array(chunk[..<mid])
                    let right = Array(chunk[mid...])
                    let leftAccepted = try await sendAnalyticsChunk(left, remaining: [right] + remaining, sessionId: sessionId, state: state)
                    let rightAccepted = try await sendAnalyticsChunk(right, remaining: remaining, sessionId: sessionId, state: state)
                    return leftAccepted + rightAccepted
                }
                // Single 500-failing event: drop only if another chunk succeeded in this flush; otherwise hold.
                if let only = chunk.first {
                    if state.anyChunkSucceeded {
                        retryLock.withLock { _ = consecutive500ByEventId.removeValue(forKey: only.queueId) }
                    } else {
                        state.held500Events.append(only)
                    }
                }
                return 0
            }
            if Self.isTransientFlushError(error) {
                var toRequeue: [OGSTelemetryEvent] = state.anyChunkSucceeded ? [] : state.held500Events
                toRequeue.append(contentsOf: chunk)
                for rem in remaining {
                    toRequeue.append(contentsOf: rem)
                }
                telemetry.requeueFront(toRequeue)
                throw error
            }
            // Only bisect on payload-level client rejections (400/413/422); drop directly on 403/404 to avoid bisect storms.
            let isBisectable: Bool = {
                guard let sdkErr = error as? OGSSdkError, case .api(let payload) = sdkErr else { return false }
                return payload.httpStatus == 400 || payload.httpStatus == 413 || payload.httpStatus == 422
            }()
            if chunk.count > 1 && isBisectable {
                let mid = chunk.count / 2
                let left = Array(chunk[..<mid])
                let right = Array(chunk[mid...])
                let leftAccepted = try await sendAnalyticsChunk(left, remaining: [right] + remaining, sessionId: sessionId, state: state)
                let rightAccepted = try await sendAnalyticsChunk(right, remaining: remaining, sessionId: sessionId, state: state)
                return leftAccepted + rightAccepted
            }
            return 0
        }
    }

    public func flush(sessionId: String? = nil) async throws -> OGSAnalyticsIngestResponse {
        var totalAccepted = 0
        let state = FlushState()
        while telemetry.pendingCount() > 0 {
            let taken = telemetry.takeBatch(maxCount: 50)
            if taken.isEmpty { break }
            let chunks = splitAnalyticsBySize(taken, sessionId: sessionId)
            for idx in chunks.indices {
                let rem = idx + 1 < chunks.count ? Array(chunks[(idx + 1)...]) : []
                totalAccepted += try await sendAnalyticsChunk(chunks[idx], remaining: rem, sessionId: sessionId, state: state)
            }
        }
        if !state.held500Events.isEmpty {
            if state.anyChunkSucceeded {
                // Mid-bisect recovery guard: retry each earlier held single event ONCE while the server is healthy.
                // Deliver it if it succeeds; drop ONLY if it still returns 500 on this single-event retry.
                for idx in state.held500Events.indices {
                    let ev = state.held500Events[idx]
                    let payload = AnalyticsEventPayload(
                        name: ev.event,
                        props: ev.props,
                        client_ts: ev.timestampMs / 1000,
                        session_id: sessionId
                    )
                    guard let body = try? JSONEncoder().encode(AnalyticsIngestBody(events: [payload])) else {
                        retryLock.withLock { _ = consecutive500ByEventId.removeValue(forKey: ev.queueId) }
                        continue
                    }
                    do {
                        let resp: OGSAnalyticsIngestResponse = try await http.requestJSON(
                            method: "POST",
                            path: "/v1/analytics/events",
                            bodyData: body,
                            authenticated: true
                        )
                        retryLock.withLock { _ = consecutive500ByEventId.removeValue(forKey: ev.queueId) }
                        totalAccepted += resp.accepted
                    } catch {
                        if Self.isServer500PoisonCandidate(error) {
                            retryLock.withLock { _ = consecutive500ByEventId.removeValue(forKey: ev.queueId) }
                        } else if Self.isTransientFlushError(error) {
                            telemetry.requeueFront(Array(state.held500Events[idx...]))
                            throw error
                        } else {
                            retryLock.withLock { _ = consecutive500ByEventId.removeValue(forKey: ev.queueId) }
                        }
                    }
                }
            } else {
                // Full 500 outage (zero chunks succeeded): requeue ALL held events without dropping any and throw.
                telemetry.requeueFront(state.held500Events)
                if let err = state.last500Error {
                    throw err
                }
            }
        }
        return OGSAnalyticsIngestResponse(accepted: totalAccepted)
    }

    public func pendingCount() -> Int {
        telemetry.pendingCount()
    }

    public func onError(_ handler: @escaping @Sendable (OGSErrorReport) -> Void) {
        telemetry.onError(handler)
    }

    @discardableResult
    public func reportError(_ error: Error, context: [String: OGSJSONValue] = [:]) -> OGSErrorReport {
        telemetry.reportError(error, context: context)
    }
}

/// Ergonomic `config` namespace facade exposing runtime config, typed feature flags, LiveOps callbacks,
/// and backward-compatible forwarding properties for `OGSConfig`.
@objc public final class OGSConfigClient: NSObject, Sendable {
    @objc public let initConfig: OGSConfig
    private let manifest: OGSManifestClient

    @objc public var baseUrl: String { initConfig.baseUrl }
    @objc public var appId: String { initConfig.appId }
    @objc public var appKey: String { initConfig.appKey }
    @objc public var tenantId: String { initConfig.tenantId }
    @objc public var tenantHint: String { initConfig.tenantHint }
    @objc public var locale: String { initConfig.locale }
    @objc public var version: String { initConfig.version }
    @objc public var initialBundleVersion: String? { initConfig.initialBundleVersion }
    @objc public var allowInsecureLocalhost: Bool { initConfig.allowInsecureLocalhost }
    @objc public var timeoutSeconds: TimeInterval { initConfig.timeoutSeconds }
    @objc public var deviceId: String? { initConfig.deviceId }
    @objc public var gameSlug: String { initConfig.gameSlug }

    public init(initConfig: OGSConfig, manifest: OGSManifestClient) {
        self.initConfig = initConfig
        self.manifest = manifest
        super.init()
    }

    public func getPublicFlags() -> [String: OGSFeatureFlagValue] {
        manifest.getCachedRuntimeConfig()?.featureFlags ?? [:]
    }

    public func getFlagBool(_ key: String, defaultValue: Bool = false) -> Bool {
        manifest.getFlagBool(key, defaultValue: defaultValue)
    }

    public func getFlagString(_ key: String, defaultValue: String = "") -> String {
        manifest.getFlagString(key, defaultValue: defaultValue)
    }

    public func getFlagInt(_ key: String, defaultValue: Int = 0) -> Int {
        manifest.getFlagInt(key, defaultValue: defaultValue)
    }

    public func getCachedRuntimeConfig() -> OGSRuntimeConfigResponse? {
        manifest.getCachedRuntimeConfig()
    }

    public func fetchRuntimeConfig(
        platform: String = "IOS",
        locale: String? = nil
    ) async throws -> OGSCachedResult<OGSRuntimeConfigResponse> {
        try await manifest.fetchRuntimeConfig(platform: platform, locale: locale)
    }

    public func onMaintenance(_ listener: @escaping @Sendable (OGSMaintenanceInfo) -> Void) {
        manifest.onMaintenance(listener)
    }

    public func onForceUpdate(_ listener: @escaping @Sendable (_ minVersion: String, _ storeUrl: String) -> Void) {
        manifest.onForceUpdate(listener)
    }

    public func onKillSwitch(_ listener: @escaping @Sendable (_ module: String, _ reason: String) -> Void) {
        manifest.onKillSwitch(listener)
    }
}
