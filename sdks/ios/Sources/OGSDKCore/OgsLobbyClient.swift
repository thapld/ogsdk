import Foundation

// MARK: - Namespace #15: Multi-Release Lobby & Per-Game OTA DTOs

public struct OGSLobbyGameSummary: Sendable, Codable, Equatable {
    public let gameSlug: String
    public let title: String
    public let subtitle: String
    public let description: String
    public let coverUrl: String
    public let iconUrl: String
    public let bannerUrl: String
    public let previewVideoUrl: String
    public let category: String
    public let tags: [String]
    public let badges: [String]
    public let sortOrder: Int
    public let maintenance: Bool
    public let maintenanceMessage: String
    public let minNativeVersion: String
    public let launchMode: String
    public let assetVariant: String
    public let assetVersion: String
    public let configHash: String

    enum CodingKeys: String, CodingKey {
        case title, subtitle, description, category, tags, badges, maintenance
        case gameSlug = "game_slug"
        case coverUrl = "cover_url"
        case iconUrl = "icon_url"
        case bannerUrl = "banner_url"
        case previewVideoUrl = "preview_video_url"
        case sortOrder = "sort_order"
        case maintenanceMessage = "maintenance_message"
        case minNativeVersion = "min_native_version"
        case launchMode = "launch_mode"
        case assetVariant = "asset_variant"
        case assetVersion = "asset_version"
        case configHash = "config_hash"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.gameSlug = try c.decodeIfPresent(String.self, forKey: .gameSlug) ?? ""
        self.title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        self.subtitle = try c.decodeIfPresent(String.self, forKey: .subtitle) ?? ""
        self.description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        self.coverUrl = try c.decodeIfPresent(String.self, forKey: .coverUrl) ?? ""
        self.iconUrl = try c.decodeIfPresent(String.self, forKey: .iconUrl) ?? ""
        self.bannerUrl = try c.decodeIfPresent(String.self, forKey: .bannerUrl) ?? ""
        self.previewVideoUrl = try c.decodeIfPresent(String.self, forKey: .previewVideoUrl) ?? ""
        self.category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        self.tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        self.badges = try c.decodeIfPresent([String].self, forKey: .badges) ?? []
        self.sortOrder = try c.decodeIfPresent(Int.self, forKey: .sortOrder) ?? 0
        self.maintenance = try c.decodeIfPresent(Bool.self, forKey: .maintenance) ?? false
        self.maintenanceMessage = try c.decodeIfPresent(String.self, forKey: .maintenanceMessage) ?? ""
        self.minNativeVersion = try c.decodeIfPresent(String.self, forKey: .minNativeVersion) ?? ""
        self.launchMode = try c.decodeIfPresent(String.self, forKey: .launchMode) ?? "WEB_BUNDLE"
        self.assetVariant = try c.decodeIfPresent(String.self, forKey: .assetVariant) ?? ""
        self.assetVersion = try c.decodeIfPresent(String.self, forKey: .assetVersion) ?? ""
        self.configHash = try c.decodeIfPresent(String.self, forKey: .configHash) ?? ""
    }
}

public struct OGSLobbyCatalog: Sendable, Codable, Equatable {
    public let tenantId: String
    public let appId: String
    public let platform: String
    public let buildProfile: String
    public let locale: String
    public let releaseType: String
    public let displayName: String
    public let portalEndpoints: [String: OGSJSONValue]
    public let portalTheme: [String: OGSJSONValue]
    public let banners: [[String: OGSJSONValue]]
    public let authMethods: [String]
    public let configHash: String
    public let games: [OGSLobbyGameSummary]
    public var etag: String?
    public var notModified: Bool

    enum CodingKeys: String, CodingKey {
        case platform, locale, banners, games, etag
        case tenantId = "tenant_id"
        case appId = "app_id"
        case buildProfile = "build_profile"
        case releaseType = "release_type"
        case displayName = "display_name"
        case portalEndpoints = "portal_endpoints"
        case portalTheme = "portal_theme"
        case authMethods = "auth_methods"
        case configHash = "config_hash"
        case notModified = "not_modified"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tenantId = try c.decodeIfPresent(String.self, forKey: .tenantId) ?? ""
        self.appId = try c.decodeIfPresent(String.self, forKey: .appId) ?? ""
        self.platform = try c.decodeIfPresent(String.self, forKey: .platform) ?? ""
        self.buildProfile = try c.decodeIfPresent(String.self, forKey: .buildProfile) ?? ""
        self.locale = try c.decodeIfPresent(String.self, forKey: .locale) ?? ""
        self.releaseType = try c.decodeIfPresent(String.self, forKey: .releaseType) ?? "MULTI_GAME_PORTAL"
        self.displayName = try c.decodeIfPresent(String.self, forKey: .displayName) ?? ""
        self.portalEndpoints = try c.decodeIfPresent([String: OGSJSONValue].self, forKey: .portalEndpoints) ?? [:]
        self.portalTheme = try c.decodeIfPresent([String: OGSJSONValue].self, forKey: .portalTheme) ?? [:]
        self.banners = try c.decodeIfPresent([[String: OGSJSONValue]].self, forKey: .banners) ?? []
        self.authMethods = try c.decodeIfPresent([String].self, forKey: .authMethods) ?? []
        self.configHash = try c.decodeIfPresent(String.self, forKey: .configHash) ?? ""
        self.games = try c.decodeIfPresent([OGSLobbyGameSummary].self, forKey: .games) ?? []
        self.etag = try c.decodeIfPresent(String.self, forKey: .etag)
        self.notModified = try c.decodeIfPresent(Bool.self, forKey: .notModified) ?? false
    }
}

public struct OGSGameLaunchAssets: Sendable, Codable, Equatable {
    public let cdnBaseUrl: String?
    public let assetVariant: String?
    public let manifestUrls: [String: OGSJSONValue]?
    public let art: [String: OGSJSONValue]?
    public let fonts: OGSJSONValue?
    public let i18n: OGSJSONValue?
    public let audio: [String: OGSJSONValue]?
    public let theme: [String: OGSJSONValue]?
    public let raw: [String: OGSJSONValue]

    public init(raw: [String: OGSJSONValue]) {
        self.raw = raw
        self.cdnBaseUrl = raw["cdn_base_url"]?.stringValue ?? raw["cdnBaseUrl"]?.stringValue
        self.assetVariant = raw["asset_variant"]?.stringValue ?? raw["assetVariant"]?.stringValue
        self.manifestUrls = raw["manifest_urls"]?.objectValue ?? raw["manifestUrls"]?.objectValue
        self.art = raw["art"]?.objectValue
        self.fonts = raw["fonts"]
        self.i18n = raw["i18n"]
        self.audio = raw["audio"]?.objectValue
        self.theme = raw["theme"]?.objectValue
    }

    public init(from decoder: Decoder) throws {
        let single = try decoder.singleValueContainer()
        let obj = (try? single.decode([String: OGSJSONValue].self)) ?? [:]
        self.init(raw: obj)
    }

    public func encode(to encoder: Encoder) throws {
        var single = encoder.singleValueContainer()
        try single.encode(raw)
    }
}

public struct OGSGameLaunchEndpoints: Sendable, Codable, Equatable {
    public let apiUrl: String?
    public let wsUrl: String?
    public let eventFeedUrl: String?
    public let raw: [String: OGSJSONValue]

    public init(raw: [String: OGSJSONValue]) {
        self.raw = raw
        self.apiUrl = raw["api_url"]?.stringValue ?? raw["apiUrl"]?.stringValue
        self.wsUrl = raw["ws_url"]?.stringValue ?? raw["wsUrl"]?.stringValue
        self.eventFeedUrl = raw["event_feed_url"]?.stringValue ?? raw["eventFeedUrl"]?.stringValue
    }

    public init(from decoder: Decoder) throws {
        let single = try decoder.singleValueContainer()
        let obj = (try? single.decode([String: OGSJSONValue].self)) ?? [:]
        self.init(raw: obj)
    }

    public func encode(to encoder: Encoder) throws {
        var single = encoder.singleValueContainer()
        try single.encode(raw)
    }
}

public struct OGSGameLaunchSpec: Sendable, Codable {
    public let tenantId: String
    public let appId: String
    public let gameSlug: String
    public let platform: String
    public let buildProfile: String
    public let locale: String
    public let metadata: [String: OGSJSONValue]
    public let assets: OGSGameLaunchAssets
    public let endpoints: OGSGameLaunchEndpoints
    public let customMeta: [String: OGSJSONValue]
    public let launchMode: String
    public let maintenance: Bool
    public let maintenanceMessage: String
    public let minNativeVersion: String
    public let assetVariant: String
    public let assetVersion: String
    public let configHash: String
    public let otaBundle: OGSOTAManifest?
    public var etag: String?

    enum CodingKeys: String, CodingKey {
        case platform, locale, metadata, assets, endpoints, maintenance, etag
        case tenantId = "tenant_id"
        case appId = "app_id"
        case gameSlug = "game_slug"
        case buildProfile = "build_profile"
        case customMeta = "custom_meta"
        case launchMode = "launch_mode"
        case maintenanceMessage = "maintenance_message"
        case minNativeVersion = "min_native_version"
        case assetVariant = "asset_variant"
        case assetVersion = "asset_version"
        case configHash = "config_hash"
        case otaBundle = "ota_bundle"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tenantId = try c.decodeIfPresent(String.self, forKey: .tenantId) ?? ""
        self.appId = try c.decodeIfPresent(String.self, forKey: .appId) ?? ""
        self.gameSlug = try c.decodeIfPresent(String.self, forKey: .gameSlug) ?? ""
        self.platform = try c.decodeIfPresent(String.self, forKey: .platform) ?? ""
        self.buildProfile = try c.decodeIfPresent(String.self, forKey: .buildProfile) ?? ""
        self.locale = try c.decodeIfPresent(String.self, forKey: .locale) ?? ""
        self.metadata = try c.decodeIfPresent([String: OGSJSONValue].self, forKey: .metadata) ?? [:]
        self.assets = try c.decodeIfPresent(OGSGameLaunchAssets.self, forKey: .assets) ?? OGSGameLaunchAssets(raw: [:])
        self.endpoints = try c.decodeIfPresent(OGSGameLaunchEndpoints.self, forKey: .endpoints) ?? OGSGameLaunchEndpoints(raw: [:])
        self.customMeta = try c.decodeIfPresent([String: OGSJSONValue].self, forKey: .customMeta) ?? [:]
        self.launchMode = try c.decodeIfPresent(String.self, forKey: .launchMode) ?? "WEB_BUNDLE"
        self.maintenance = try c.decodeIfPresent(Bool.self, forKey: .maintenance) ?? false
        self.maintenanceMessage = try c.decodeIfPresent(String.self, forKey: .maintenanceMessage) ?? ""
        self.minNativeVersion = try c.decodeIfPresent(String.self, forKey: .minNativeVersion) ?? ""
        self.assetVariant = try c.decodeIfPresent(String.self, forKey: .assetVariant) ?? (self.assets.assetVariant ?? "")
        self.assetVersion = try c.decodeIfPresent(String.self, forKey: .assetVersion) ?? ""
        self.configHash = try c.decodeIfPresent(String.self, forKey: .configHash) ?? ""
        self.otaBundle = try c.decodeIfPresent(OGSOTAManifest.self, forKey: .otaBundle)
        self.etag = try c.decodeIfPresent(String.self, forKey: .etag)
    }
}

public struct OGSLobbyPrepareProgress: Sendable, Equatable {
    public let phase: String
    public let downloadedBytes: Int64
    public let totalBytes: Int64
    public let percent: Int

    public init(phase: String, downloadedBytes: Int64, totalBytes: Int64, percent: Int) {
        self.phase = phase
        self.downloadedBytes = downloadedBytes
        self.totalBytes = totalBytes
        self.percent = percent
    }
}

public struct OGSInstalledGameRecord: Sendable, Codable, Equatable {
    public let gameSlug: String
    public let appId: String
    public let version: String
    public let pointerVersion: Int64
    public let sha256: String
    public let sizeBytes: Int64
    public let localBundlePath: String
    public let installedAt: String

    enum CodingKeys: String, CodingKey {
        case version, sha256
        case gameSlug = "game_slug"
        case appId = "app_id"
        case pointerVersion = "pointer_version"
        case sizeBytes = "size_bytes"
        case localBundlePath = "local_bundle_path"
        case installedAt = "installed_at"
    }

    public init(
        gameSlug: String,
        appId: String,
        version: String,
        pointerVersion: Int64,
        sha256: String,
        sizeBytes: Int64,
        localBundlePath: String,
        installedAt: String
    ) {
        self.gameSlug = gameSlug
        self.appId = appId
        self.version = version
        self.pointerVersion = pointerVersion
        self.sha256 = sha256
        self.sizeBytes = sizeBytes
        self.localBundlePath = localBundlePath
        self.installedAt = installedAt
    }
}

public struct OGSPreparedGameContext: Sendable, Codable {
    public let gameSlug: String
    public let launchSpec: OGSGameLaunchSpec
    public let assets: OGSGameLaunchAssets
    public let endpoints: OGSGameLaunchEndpoints
    public let accessToken: String?
    public let localBundlePath: String?
    public let installedVersion: String?
    public let installed: Bool
    public let fromCache: Bool
    public let maintenance: Bool
    public let forceStoreUpdate: Bool
    public let storeUrl: String

    enum CodingKeys: String, CodingKey {
        case assets, endpoints, installed, maintenance
        case gameSlug = "game_slug"
        case launchSpec = "launch_spec"
        case accessToken = "access_token"
        case localBundlePath = "local_bundle_path"
        case installedVersion = "installed_version"
        case fromCache = "from_cache"
        case forceStoreUpdate = "force_store_update"
        case storeUrl = "store_url"
    }

    public init(
        gameSlug: String,
        launchSpec: OGSGameLaunchSpec,
        assets: OGSGameLaunchAssets,
        endpoints: OGSGameLaunchEndpoints,
        accessToken: String?,
        localBundlePath: String?,
        installedVersion: String?,
        installed: Bool = false,
        fromCache: Bool,
        maintenance: Bool,
        forceStoreUpdate: Bool = false,
        storeUrl: String = ""
    ) {
        self.gameSlug = gameSlug
        self.launchSpec = launchSpec
        self.assets = assets
        self.endpoints = endpoints
        self.accessToken = accessToken
        self.localBundlePath = localBundlePath
        self.installedVersion = installedVersion
        self.installed = installed
        self.fromCache = fromCache
        self.maintenance = maintenance
        self.forceStoreUpdate = forceStoreUpdate
        self.storeUrl = storeUrl
    }
}

// MARK: - Pluggable Per-Game Cache Store

public protocol OGSLobbyCacheStore: Sendable {
    func getRecord(appId: String, gameSlug: String) -> OGSInstalledGameRecord?
    func listRecords(appId: String) -> [OGSInstalledGameRecord]
    func saveBundle(appId: String, gameSlug: String, record: OGSInstalledGameRecord, data: Data) throws -> String
    func deleteGame(appId: String, gameSlug: String)
}

public final class OGSFileLobbyCacheStore: OGSLobbyCacheStore, @unchecked Sendable {
    private let baseDirectory: URL
    private let lock = NSLock()

    public init(baseDirectory: URL? = nil) {
        if let dir = baseDirectory {
            self.baseDirectory = dir
        } else {
            let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.baseDirectory = caches.appendingPathComponent("ogs-lobby-cache", isDirectory: true)
        }
    }

    private func sanitize(_ s: String) -> String {
        s.map { ch -> Character in
            (ch.isASCII && (ch.isLetter || ch.isNumber || ch == "." || ch == "_" || ch == "-")) ? ch : "_"
        }.reduce(into: "") { $0.append($1) }
    }

    private func appDir(_ appId: String) -> URL {
        baseDirectory.appendingPathComponent(sanitize(appId), isDirectory: true)
    }

    private func gameDir(_ appId: String, _ gameSlug: String) -> URL {
        appDir(appId).appendingPathComponent(gameSlug, isDirectory: true)
    }

    private func metaFile(_ appId: String, _ gameSlug: String) -> URL {
        gameDir(appId, gameSlug).appendingPathComponent("installed.json")
    }

    public func getRecord(appId: String, gameSlug: String) -> OGSInstalledGameRecord? {
        lock.withLock {
            let mf = metaFile(appId, gameSlug)
            guard let data = try? Data(contentsOf: mf),
                  let rec = try? JSONDecoder().decode(OGSInstalledGameRecord.self, from: data) else {
                return nil
            }
            if !rec.localBundlePath.isEmpty && !FileManager.default.fileExists(atPath: rec.localBundlePath) {
                return nil
            }
            return rec
        }
    }

    public func listRecords(appId: String) -> [OGSInstalledGameRecord] {
        lock.withLock {
            let dir = appDir(appId)
            guard let entries = try? FileManager.default.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            ) else {
                return []
            }
            var out: [OGSInstalledGameRecord] = []
            for entry in entries {
                let mf = entry.appendingPathComponent("installed.json")
                if let data = try? Data(contentsOf: mf),
                   let rec = try? JSONDecoder().decode(OGSInstalledGameRecord.self, from: data),
                   rec.localBundlePath.isEmpty || FileManager.default.fileExists(atPath: rec.localBundlePath) {
                    out.append(rec)
                }
            }
            out.sort { $0.gameSlug < $1.gameSlug }
            return out
        }
    }

    public func saveBundle(appId: String, gameSlug: String, record: OGSInstalledGameRecord, data: Data) throws -> String {
        try lock.withLock {
            let dir = gameDir(appId, gameSlug)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let mf = metaFile(appId, gameSlug)
            let previousBundlePath: String? = {
                guard let prevData = try? Data(contentsOf: mf),
                      let prevRec = try? JSONDecoder().decode(OGSInstalledGameRecord.self, from: prevData) else {
                    return nil
                }
                return prevRec.localBundlePath.isEmpty ? nil : prevRec.localBundlePath
            }()
            let bundleFile = dir.appendingPathComponent("bundle-\(sanitize(record.version)).bin")
            try data.write(to: bundleFile, options: [.atomic])
            let updated = OGSInstalledGameRecord(
                gameSlug: record.gameSlug,
                appId: record.appId,
                version: record.version,
                pointerVersion: record.pointerVersion,
                sha256: record.sha256,
                sizeBytes: Int64(data.count),
                localBundlePath: bundleFile.path,
                installedAt: record.installedAt
            )
            let encoded = try JSONEncoder().encode(updated)
            try encoded.write(to: mf, options: [.atomic])
            if let prevPath = previousBundlePath {
                let prevURL = URL(fileURLWithPath: prevPath).standardizedFileURL
                let newURL = bundleFile.standardizedFileURL
                let dirURL = dir.standardizedFileURL
                if prevURL != newURL && prevURL.deletingLastPathComponent() == dirURL {
                    try? FileManager.default.removeItem(at: prevURL)
                }
            }
            return bundleFile.path
        }
    }

    public func deleteGame(appId: String, gameSlug: String) {
        lock.withLock {
            let dir = gameDir(appId, gameSlug)
            try? FileManager.default.removeItem(at: dir)
        }
    }
}

public final class OGSInMemoryLobbyCacheStore: OGSLobbyCacheStore, @unchecked Sendable {
    private let lock = NSLock()
    private var records: [String: OGSInstalledGameRecord] = [:]
    private var blobs: [String: Data] = [:]

    public init() {}

    private func key(_ appId: String, _ gameSlug: String) -> String { "\(appId):\(gameSlug)" }

    public func getRecord(appId: String, gameSlug: String) -> OGSInstalledGameRecord? {
        lock.withLock { records[key(appId, gameSlug)] }
    }

    public func listRecords(appId: String) -> [OGSInstalledGameRecord] {
        lock.withLock {
            let prefix = "\(appId):"
            return records
                .filter { $0.key.hasPrefix(prefix) }
                .map { $0.value }
                .sorted { $0.gameSlug < $1.gameSlug }
        }
    }

    public func saveBundle(appId: String, gameSlug: String, record: OGSInstalledGameRecord, data: Data) throws -> String {
        lock.withLock {
            let path = record.localBundlePath.isEmpty ? "ogs-cache://\(appId)/\(gameSlug)/\(record.version)" : record.localBundlePath
            let stored = OGSInstalledGameRecord(
                gameSlug: record.gameSlug,
                appId: record.appId,
                version: record.version,
                pointerVersion: record.pointerVersion,
                sha256: record.sha256,
                sizeBytes: Int64(data.count),
                localBundlePath: path,
                installedAt: record.installedAt
            )
            let k = key(appId, gameSlug)
            records[k] = stored
            blobs[k] = data
            return path
        }
    }

    public func deleteGame(appId: String, gameSlug: String) {
        lock.withLock {
            let k = key(appId, gameSlug)
            records.removeValue(forKey: k)
            blobs.removeValue(forKey: k)
        }
    }
}

// MARK: - Namespace #15: OGSLobbyClient

@objc public final class OGSLobbyClient: NSObject, Sendable {
    private let config: OGSConfig
    private let adapter: OgsBillingAdapter
    private let http: OGSHttpClient
    private let ota: OGSOTAClient
    private let sessionStore: OGSSessionStore
    private let cacheStore: OGSLobbyCacheStore

    public init(
        config: OGSConfig,
        adapter: OgsBillingAdapter,
        http: OGSHttpClient,
        ota: OGSOTAClient,
        sessionStore: OGSSessionStore,
        cacheStore: OGSLobbyCacheStore? = nil
    ) {
        self.config = config
        self.adapter = adapter
        self.http = http
        self.ota = ota
        self.sessionStore = sessionStore
        self.cacheStore = cacheStore ?? config.lobbyCacheStore ?? OGSFileLobbyCacheStore()
        super.init()
    }

    public func getCatalog(
        platform: String = "IOS",
        locale: String? = nil,
        cachedETag: String? = nil
    ) async throws -> OGSLobbyCatalog {
        var extra: [String: String] = [:]
        if let cachedETag, !cachedETag.isEmpty {
            extra["If-None-Match"] = cachedETag
        }
        let cached: OGSCachedResult<OGSLobbyCatalog> = try await http.getCachedJSON(
            path: "/v1/lobby/catalog",
            query: [
                "platform": platform,
                "locale": locale ?? config.locale
            ],
            includeAppKey: true,
            extraHeaders: extra
        )
        var out = cached.data
        out.etag = cached.etag
        out.notModified = cached.notModified
        return out
    }

    public func getLaunchSpec(
        gameSlug: String,
        platform: String = "IOS",
        locale: String? = nil,
        channel: String? = nil,
        bundleType: String? = nil,
        bundleVersion: String? = nil,
        nativeVersion: String? = nil,
        deviceId: String? = nil,
        openid: String? = nil
    ) async throws -> OGSGameLaunchSpec {
        try OGSContractValidator.validateGameSlug(gameSlug)
        let session = sessionStore.currentSession()
        let resolvedDeviceId = (deviceId?.isEmpty == false ? deviceId : nil)
            ?? (session?.deviceId?.isEmpty == false ? session?.deviceId : nil)
            ?? (config.deviceId?.isEmpty == false ? config.deviceId : nil)
        let resolvedOpenId = (openid?.isEmpty == false ? openid : nil)
            ?? (session?.openid.isEmpty == false ? session?.openid : nil)
        let cached: OGSCachedResult<OGSGameLaunchSpec> = try await http.getCachedJSON(
            path: "/v1/lobby/games/\(gameSlug)/launch",
            query: [
                "platform": platform,
                "locale": locale ?? config.locale,
                "channel": channel,
                "bundle_type": bundleType,
                "bundle_version": bundleVersion,
                "native_version": nativeVersion,
                "device_id": resolvedDeviceId,
                "openid": resolvedOpenId
            ],
            includeAppKey: true
        )
        var spec = cached.data
        spec.etag = cached.etag
        if !spec.gameSlug.isEmpty && spec.gameSlug != gameSlug {
            throw OGSSdkError.validation(
                "Launch spec game_slug '\(spec.gameSlug)' does not match requested '\(gameSlug)'."
            )
        }
        return spec
    }

    public func prepareGame(
        gameSlug: String,
        platform: String = "IOS",
        channel: String = "prod",
        bundleType: String = "WEB_BUNDLE_ZIP",
        nativeVersion: String? = nil,
        locale: String? = nil,
        requireSignature: Bool = true,
        deviceId: String? = nil,
        openid: String? = nil,
        onProgress: (@Sendable (OGSLobbyPrepareProgress) -> Void)? = nil
    ) async throws -> OGSPreparedGameContext {
        try OGSContractValidator.validateGameSlug(gameSlug)
        let installed = cacheStore.getRecord(appId: config.appId, gameSlug: gameSlug)
        let effectiveNative = nativeVersion ?? config.version
        onProgress?(OGSLobbyPrepareProgress(phase: "manifest", downloadedBytes: 0, totalBytes: 0, percent: 0))

        let launchSpec = try await getLaunchSpec(
            gameSlug: gameSlug,
            platform: platform,
            locale: locale ?? config.locale,
            channel: channel,
            bundleType: bundleType,
            bundleVersion: installed?.version,
            nativeVersion: effectiveNative,
            deviceId: deviceId,
            openid: openid
        )
        let accessToken = sessionStore.currentSession()?.accessToken

        if launchSpec.maintenance {
            return OGSPreparedGameContext(
                gameSlug: gameSlug,
                launchSpec: launchSpec,
                assets: launchSpec.assets,
                endpoints: launchSpec.endpoints,
                accessToken: accessToken,
                localBundlePath: installed?.localBundlePath,
                installedVersion: installed?.version,
                installed: installed != nil,
                fromCache: installed != nil,
                maintenance: true,
                forceStoreUpdate: false,
                storeUrl: ""
            )
        }

        guard let otaBundle = launchSpec.otaBundle else {
            onProgress?(OGSLobbyPrepareProgress(phase: "ready", downloadedBytes: 0, totalBytes: 0, percent: 100))
            return OGSPreparedGameContext(
                gameSlug: gameSlug,
                launchSpec: launchSpec,
                assets: launchSpec.assets,
                endpoints: launchSpec.endpoints,
                accessToken: accessToken,
                localBundlePath: installed?.localBundlePath,
                installedVersion: installed?.version,
                installed: installed != nil,
                fromCache: installed != nil,
                maintenance: false,
                forceStoreUpdate: false,
                storeUrl: ""
            )
        }

        onProgress?(OGSLobbyPrepareProgress(
            phase: "verify",
            downloadedBytes: 0,
            totalBytes: otaBundle.sizeBytes ?? 0,
            percent: 0
        ))

        try ota.assertBundleTypeAllowed(otaBundle.bundleType)
        guard otaBundle.buildProfile == adapter.buildProfile else {
            throw OGSSdkError.policyDenied(
                "OTA bundle build_profile '\(otaBundle.buildProfile)' does not match '\(adapter.buildProfile)'."
            )
        }

        let expectedOtaPlatform = Self.mapPlatformToOtaPlatform(platform)
        let sigDetail = try ota.verifyExternalManifest(
            otaBundle,
            expectedGameSlug: gameSlug,
            expectedPlatform: expectedOtaPlatform,
            expectedChannel: channel,
            expectedBundleType: bundleType,
            requireSignature: requireSignature
        )

        if otaBundle.forceStoreUpdate {
            let trimmedStoreUrl = otaBundle.storeUrl.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedStoreUrl.isEmpty {
                try OGSURLValidator.validateStoreURL(
                    trimmedStoreUrl,
                    buildProfile: adapter.buildProfile,
                    allowInsecureLocalhost: config.allowInsecureLocalhost
                )
            }
            onProgress?(OGSLobbyPrepareProgress(phase: "ready", downloadedBytes: 0, totalBytes: 0, percent: 100))
            return OGSPreparedGameContext(
                gameSlug: gameSlug,
                launchSpec: launchSpec,
                assets: launchSpec.assets,
                endpoints: launchSpec.endpoints,
                accessToken: accessToken,
                localBundlePath: "",
                installedVersion: installed?.version,
                installed: false,
                fromCache: false,
                maintenance: false,
                forceStoreUpdate: true,
                storeUrl: trimmedStoreUrl
            )
        }

        if !Self.isNewerBundle(installed: installed, incoming: otaBundle) {
            let cachedSize = installed?.sizeBytes ?? 0
            onProgress?(OGSLobbyPrepareProgress(phase: "ready", downloadedBytes: cachedSize, totalBytes: cachedSize, percent: 100))
            return OGSPreparedGameContext(
                gameSlug: gameSlug,
                launchSpec: launchSpec,
                assets: launchSpec.assets,
                endpoints: launchSpec.endpoints,
                accessToken: accessToken,
                localBundlePath: installed?.localBundlePath,
                installedVersion: installed?.version,
                installed: true,
                fromCache: true,
                maintenance: false,
                forceStoreUpdate: false,
                storeUrl: ""
            )
        }

        let downloaded = try await ota.downloadBundle(
            otaBundle,
            requireSignature: requireSignature,
            commitPointerVersion: false,
            onProgress: { dlBytes, totalBytes in
                let pct = totalBytes > 0 ? min(100, Int((dlBytes * 100) / totalBytes)) : 0
                onProgress?(OGSLobbyPrepareProgress(
                    phase: "download",
                    downloadedBytes: dlBytes,
                    totalBytes: totalBytes,
                    percent: pct
                ))
            }
        )

        let finalSize = Int64(downloaded.data.count)
        onProgress?(OGSLobbyPrepareProgress(phase: "activate", downloadedBytes: finalSize, totalBytes: finalSize, percent: 100))

        let isoNow = ISO8601DateFormatter().string(from: Date())
        let record = OGSInstalledGameRecord(
            gameSlug: gameSlug,
            appId: config.appId,
            version: otaBundle.version,
            pointerVersion: otaBundle.pointerVersion ?? 0,
            sha256: downloaded.sha256,
            sizeBytes: finalSize,
            localBundlePath: "",
            installedAt: isoNow
        )
        let localPath = try cacheStore.saveBundle(
            appId: config.appId,
            gameSlug: gameSlug,
            record: record,
            data: downloaded.data
        )
        ota.commitVerifiedPointerVersion(
            otaBundle,
            signatureVerified: sigDetail.verified,
            signatureVersion: sigDetail.signatureVersion
        )

        onProgress?(OGSLobbyPrepareProgress(phase: "ready", downloadedBytes: finalSize, totalBytes: finalSize, percent: 100))
        return OGSPreparedGameContext(
            gameSlug: gameSlug,
            launchSpec: launchSpec,
            assets: launchSpec.assets,
            endpoints: launchSpec.endpoints,
            accessToken: accessToken,
            localBundlePath: localPath,
            installedVersion: otaBundle.version,
            installed: true,
            fromCache: false,
            maintenance: false,
            forceStoreUpdate: false,
            storeUrl: ""
        )
    }

    public func getInstalledGames() -> [OGSInstalledGameRecord] {
        cacheStore.listRecords(appId: config.appId)
    }

    public func clearGameCache(gameSlug: String) throws {
        try OGSContractValidator.validateGameSlug(gameSlug)
        cacheStore.deleteGame(appId: config.appId, gameSlug: gameSlug)
    }

    private static func mapPlatformToOtaPlatform(_ platform: String) -> String {
        switch platform.uppercased() {
        case "IOS": return "ios"
        case "ANDROID": return "android"
        case "UNITY_IOS": return "unity_ios"
        case "UNITY_ANDROID": return "unity_android"
        default: return "web"
        }
    }

    private static func isNewerBundle(installed: OGSInstalledGameRecord?, incoming: OGSOTAManifest) -> Bool {
        guard let installed else { return true }
        if (incoming.pointerVersion ?? 0) > installed.pointerVersion { return true }
        if let sha = incoming.sha256, !sha.isEmpty, sha.lowercased() != installed.sha256.lowercased() {
            return true
        }
        if let cmp = try? OGSOTACanonical.compareSemver(incoming.version, installed.version) {
            return cmp > 0
        }
        return incoming.version != installed.version
    }
}
