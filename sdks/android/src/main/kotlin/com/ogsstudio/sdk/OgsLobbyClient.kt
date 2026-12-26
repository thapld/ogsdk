package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap

data class OgsLobbyGameSummary(
    val gameSlug: String,
    val title: String,
    val subtitle: String,
    val description: String,
    val coverUrl: String,
    val iconUrl: String,
    val bannerUrl: String,
    val previewVideoUrl: String,
    val category: String,
    val tags: List<String>,
    val badges: List<String>,
    val sortOrder: Int,
    val maintenance: Boolean,
    val maintenanceMessage: String,
    val minNativeVersion: String,
    val launchMode: String,
    val assetVariant: String,
    val assetVersion: String,
    val configHash: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("game_slug", gameSlug)
        put("title", title)
        put("subtitle", subtitle)
        put("description", description)
        put("cover_url", coverUrl)
        put("icon_url", iconUrl)
        put("banner_url", bannerUrl)
        put("preview_video_url", previewVideoUrl)
        put("category", category)
        put("tags", JSONArray(tags))
        put("badges", JSONArray(badges))
        put("sort_order", sortOrder)
        put("maintenance", maintenance)
        put("maintenance_message", maintenanceMessage)
        put("min_native_version", minNativeVersion)
        put("launch_mode", launchMode)
        put("asset_variant", assetVariant)
        put("asset_version", assetVersion)
        put("config_hash", configHash)
    }
}

data class OgsLobbyCatalog(
    val tenantId: String,
    val appId: String,
    val platform: String,
    val buildProfile: String,
    val locale: String,
    val releaseType: String,
    val displayName: String,
    val portalEndpointsJson: String,
    val portalThemeJson: String,
    val bannersJson: String,
    val authMethods: List<String>,
    val configHash: String,
    val games: List<OgsLobbyGameSummary>,
    val etag: String? = null,
    val notModified: Boolean = false
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("tenant_id", tenantId)
        put("app_id", appId)
        put("platform", platform)
        put("build_profile", buildProfile)
        put("locale", locale)
        put("release_type", releaseType)
        put("display_name", displayName)
        put("portal_endpoints", JSONObject(portalEndpointsJson))
        put("portal_theme", JSONObject(portalThemeJson))
        put("banners", JSONArray(bannersJson))
        put("auth_methods", JSONArray(authMethods))
        put("config_hash", configHash)
        put("games", JSONArray().apply { games.forEach { put(it.toJson()) } })
        etag?.let { put("etag", it) }
        put("not_modified", notModified)
    }
}

data class OgsGameLaunchAssets(
    val cdnBaseUrl: String? = null,
    val assetVariant: String? = null,
    val manifestUrlsJson: String? = null,
    val artJson: String? = null,
    val fontsJson: String? = null,
    val i18nJson: String? = null,
    val audioJson: String? = null,
    val themeJson: String? = null,
    val rawJson: String = "{}"
) {
    fun toJson(): JSONObject = JSONObject(rawJson)
}

data class OgsGameLaunchEndpoints(
    val apiUrl: String? = null,
    val wsUrl: String? = null,
    val eventFeedUrl: String? = null,
    val rawJson: String = "{}"
) {
    fun toJson(): JSONObject = JSONObject(rawJson)
}

data class OgsGameLaunchSpec(
    val tenantId: String,
    val appId: String,
    val gameSlug: String,
    val platform: String,
    val buildProfile: String,
    val locale: String,
    val metadataJson: String,
    val assets: OgsGameLaunchAssets,
    val endpoints: OgsGameLaunchEndpoints,
    val customMetaJson: String,
    val launchMode: String,
    val maintenance: Boolean,
    val maintenanceMessage: String,
    val minNativeVersion: String,
    val assetVariant: String,
    val assetVersion: String,
    val configHash: String,
    val otaBundle: OgsOtaManifest? = null,
    val etag: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("tenant_id", tenantId)
        put("app_id", appId)
        put("game_slug", gameSlug)
        put("platform", platform)
        put("build_profile", buildProfile)
        put("locale", locale)
        put("metadata", JSONObject(metadataJson))
        put("assets", assets.toJson())
        put("endpoints", endpoints.toJson())
        put("custom_meta", JSONObject(customMetaJson))
        put("launch_mode", launchMode)
        put("maintenance", maintenance)
        put("maintenance_message", maintenanceMessage)
        put("min_native_version", minNativeVersion)
        put("asset_variant", assetVariant)
        put("asset_version", assetVersion)
        put("config_hash", configHash)
        otaBundle?.let { put("ota_bundle", it.toJson()) }
        etag?.let { put("etag", it) }
    }
}

data class OgsLobbyPrepareProgress(
    val phase: String,
    val downloadedBytes: Long,
    val totalBytes: Long,
    val percent: Int
)

data class OgsInstalledGameRecord(
    val gameSlug: String,
    val appId: String,
    val version: String,
    val pointerVersion: Long,
    val sha256: String,
    val sizeBytes: Long,
    val localBundlePath: String,
    val installedAt: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("game_slug", gameSlug)
        put("app_id", appId)
        put("version", version)
        put("pointer_version", pointerVersion)
        put("sha256", sha256)
        put("size_bytes", sizeBytes)
        put("local_bundle_path", localBundlePath)
        put("installed_at", installedAt)
    }

    companion object {
        @JvmStatic
        fun fromJson(json: JSONObject): OgsInstalledGameRecord {
            return OgsInstalledGameRecord(
                gameSlug = json.getString("game_slug"),
                appId = json.getString("app_id"),
                version = json.getString("version"),
                pointerVersion = json.optLong("pointer_version", 0L),
                sha256 = json.optSafeString("sha256", ""),
                sizeBytes = json.optLong("size_bytes", 0L),
                localBundlePath = json.optSafeString("local_bundle_path", ""),
                installedAt = json.optSafeString("installed_at", "")
            )
        }
    }
}

data class OgsPreparedGameContext(
    val gameSlug: String,
    val launchSpec: OgsGameLaunchSpec,
    val assets: OgsGameLaunchAssets,
    val endpoints: OgsGameLaunchEndpoints,
    val accessToken: String? = null,
    val localBundlePath: String? = null,
    val installedVersion: String? = null,
    val fromCache: Boolean,
    val maintenance: Boolean,
    val installed: Boolean = !localBundlePath.isNullOrEmpty(),
    val forceStoreUpdate: Boolean = false,
    val storeUrl: String = ""
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("game_slug", gameSlug)
        put("launch_spec", launchSpec.toJson())
        put("assets", assets.toJson())
        put("endpoints", endpoints.toJson())
        accessToken?.let { put("access_token", it) }
        localBundlePath?.let { put("local_bundle_path", it) }
        installedVersion?.let { put("installed_version", it) }
        put("installed", installed)
        put("from_cache", fromCache)
        put("maintenance", maintenance)
        put("force_store_update", forceStoreUpdate)
        put("store_url", storeUrl)
    }
}

/**
 * Pluggable per-game bundle & metadata cache store for `sdk.lobby`.
 */
interface OgsLobbyCacheStore {
    fun getRecord(appId: String, gameSlug: String): OgsInstalledGameRecord?
    fun listRecords(appId: String): List<OgsInstalledGameRecord>
    fun targetFileFor(appId: String, gameSlug: String, version: String): File
    fun commitRecord(appId: String, gameSlug: String, record: OgsInstalledGameRecord)
    fun deleteGame(appId: String, gameSlug: String)
}

class OgsFileLobbyCacheStore @JvmOverloads constructor(
    private val baseDir: File = File(System.getProperty("java.io.tmpdir", "/tmp"), "ogs-lobby-cache")
) : OgsLobbyCacheStore {
    private val lock = Any()

    private fun appDir(appId: String): File {
        val safeApp = appId.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return File(baseDir, safeApp)
    }

    private fun gameDir(appId: String, gameSlug: String): File {
        return File(appDir(appId), gameSlug)
    }

    private fun metaFile(appId: String, gameSlug: String): File {
        return File(gameDir(appId, gameSlug), "installed.json")
    }

    override fun getRecord(appId: String, gameSlug: String): OgsInstalledGameRecord? {
        synchronized(lock) {
            val mf = metaFile(appId, gameSlug)
            if (!mf.isFile) return null
            return try {
                val rec = OgsInstalledGameRecord.fromJson(JSONObject(mf.readText(Charsets.UTF_8)))
                if (rec.localBundlePath.isNotEmpty() && !File(rec.localBundlePath).isFile) {
                    null
                } else {
                    rec
                }
            } catch (_: Exception) {
                null
            }
        }
    }

    override fun listRecords(appId: String): List<OgsInstalledGameRecord> {
        synchronized(lock) {
            val dir = appDir(appId)
            if (!dir.isDirectory) return emptyList()
            val out = mutableListOf<OgsInstalledGameRecord>()
            val children = dir.listFiles() ?: return emptyList()
            for (child in children) {
                if (child.isDirectory) {
                    val rec = getRecord(appId, child.name)
                    if (rec != null) out += rec
                }
            }
            out.sortBy { it.gameSlug }
            return out
        }
    }

    override fun targetFileFor(appId: String, gameSlug: String, version: String): File {
        val safeVer = version.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val dir = gameDir(appId, gameSlug)
        dir.mkdirs()
        return File(dir, "bundle-$safeVer.bin")
    }

    override fun commitRecord(appId: String, gameSlug: String, record: OgsInstalledGameRecord) {
        synchronized(lock) {
            val dir = gameDir(appId, gameSlug)
            dir.mkdirs()
            val target = metaFile(appId, gameSlug)
            val prevBundlePath = try {
                if (target.isFile) {
                    OgsInstalledGameRecord.fromJson(JSONObject(target.readText(Charsets.UTF_8))).localBundlePath
                } else {
                    ""
                }
            } catch (_: Exception) {
                ""
            }
            val tmp = File(dir, "installed.json.tmp")
            tmp.writeText(record.toJson().toString(), Charsets.UTF_8)
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            if (prevBundlePath.isNotEmpty() && prevBundlePath != record.localBundlePath) {
                try {
                    val prevFile = File(prevBundlePath).canonicalFile
                    val newFile = if (record.localBundlePath.isNotEmpty()) File(record.localBundlePath).canonicalFile else null
                    val canonDir = dir.canonicalFile
                    if (prevFile != newFile && prevFile.parentFile == canonDir && prevFile.isFile) {
                        prevFile.delete()
                    }
                } catch (_: Exception) {
                    // Best-effort cleanup of superseded bundle file after atomic metadata commit.
                }
            }
        }
    }

    override fun deleteGame(appId: String, gameSlug: String) {
        synchronized(lock) {
            val dir = gameDir(appId, gameSlug)
            if (dir.exists()) {
                dir.deleteRecursively()
            }
        }
    }
}

class OgsInMemoryLobbyCacheStore(
    private val tempDir: File = File(System.getProperty("java.io.tmpdir", "/tmp"), "ogs-lobby-mem")
) : OgsLobbyCacheStore {
    private val records = ConcurrentHashMap<String, OgsInstalledGameRecord>()

    private fun key(appId: String, gameSlug: String): String = "$appId:$gameSlug"

    override fun getRecord(appId: String, gameSlug: String): OgsInstalledGameRecord? =
        records[key(appId, gameSlug)]

    override fun listRecords(appId: String): List<OgsInstalledGameRecord> {
        val prefix = "$appId:"
        return records.entries
            .filter { it.key.startsWith(prefix) }
            .map { it.value }
            .sortedBy { it.gameSlug }
    }

    override fun targetFileFor(appId: String, gameSlug: String, version: String): File {
        val safeApp = appId.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val safeVer = version.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val dir = File(File(tempDir, safeApp), gameSlug)
        dir.mkdirs()
        return File(dir, "bundle-$safeVer.bin")
    }

    override fun commitRecord(appId: String, gameSlug: String, record: OgsInstalledGameRecord) {
        val prev = records.put(key(appId, gameSlug), record)
        if (prev != null && prev.localBundlePath.isNotEmpty() && prev.localBundlePath != record.localBundlePath) {
            try {
                val prevFile = File(prev.localBundlePath).canonicalFile
                val newFile = if (record.localBundlePath.isNotEmpty()) File(record.localBundlePath).canonicalFile else null
                if (prevFile != newFile && prevFile.isFile) {
                    prevFile.delete()
                }
            } catch (_: Exception) {
                // Best-effort cleanup of superseded bundle file.
            }
        }
    }

    override fun deleteGame(appId: String, gameSlug: String) {
        val rec = records.remove(key(appId, gameSlug))
        if (rec != null && rec.localBundlePath.isNotEmpty()) {
            File(rec.localBundlePath).delete()
        }
    }
}

/**
 * Namespace #15 (`sdk.lobby`): Multi-release catalog, per-release launch specs,
 * per-game OTA Ed25519 v2 + SHA-256 verification, and local per-game bundle caching.
 */
class OgsLobbyClient @JvmOverloads constructor(
    private val config: OgsConfig,
    private val billingBridge: OgsBillingBridge,
    private val http: OgsHttpClient,
    private val ota: OgsOtaClient,
    private val sessionStore: OgsSessionStore,
    private val cacheStore: OgsLobbyCacheStore = OgsFileLobbyCacheStore(
        File(config.otaCacheDir ?: File(System.getProperty("java.io.tmpdir") ?: "/tmp"), "ogs-lobby-cache")
    )
) {
    @JvmOverloads
    fun getCatalog(
        platform: String = "ANDROID",
        locale: String = config.locale,
        cachedETag: String? = null
    ): OgsLobbyCatalog {
        val extra = if (!cachedETag.isNullOrEmpty()) mapOf("If-None-Match" to cachedETag) else emptyMap()
        val cached = http.getCachedJson(
            path = "/v1/lobby/catalog",
            query = mapOf(
                "platform" to platform,
                "locale" to locale
            ),
            includeAppKey = true,
            extraHeaders = extra,
            parser = { json -> parseCatalog(json) }
        )
        return cached.data.copy(etag = cached.etag, notModified = cached.notModified)
    }

    @JvmOverloads
    fun getLaunchSpec(
        gameSlug: String,
        platform: String = "ANDROID",
        locale: String = config.locale,
        channel: String? = null,
        bundleType: String? = null,
        bundleVersion: String? = null,
        nativeVersion: String? = null,
        deviceId: String? = null,
        openid: String? = null
    ): OgsGameLaunchSpec {
        OgsContractValidator.validateGameSlug(gameSlug)
        val session = sessionStore.get()
        val resolvedDeviceId = deviceId?.takeIf { it.isNotBlank() }
            ?: session?.deviceId?.takeIf { it.isNotBlank() }
            ?: config.deviceId?.takeIf { it.isNotBlank() }
        val resolvedOpenId = openid?.takeIf { it.isNotBlank() }
            ?: session?.openid?.takeIf { it.isNotBlank() }
        val cached = http.getCachedJson(
            path = "/v1/lobby/games/$gameSlug/launch",
            query = mapOf(
                "platform" to platform,
                "locale" to locale,
                "channel" to channel,
                "bundle_type" to bundleType,
                "bundle_version" to bundleVersion,
                "native_version" to nativeVersion,
                "device_id" to resolvedDeviceId,
                "openid" to resolvedOpenId
            ),
            includeAppKey = true,
            parser = { json -> parseLaunchSpec(json) }
        )
        val spec = cached.data.copy(etag = cached.etag)
        if (spec.gameSlug.isNotEmpty() && spec.gameSlug != gameSlug) {
            throw OgsValidationException(
                "Launch spec game_slug '${spec.gameSlug}' does not match requested '$gameSlug'."
            )
        }
        return spec
    }

    @JvmOverloads
    fun prepareGame(
        gameSlug: String,
        platform: String = "ANDROID",
        channel: String = "prod",
        bundleType: String = "WEB_BUNDLE_ZIP",
        nativeVersion: String = config.version,
        locale: String = config.locale,
        requireSignature: Boolean = true,
        onProgress: ((OgsLobbyPrepareProgress) -> Unit)? = null
    ): OgsPreparedGameContext = prepareGame(
        gameSlug = gameSlug,
        platform = platform,
        channel = channel,
        bundleType = bundleType,
        nativeVersion = nativeVersion,
        locale = locale,
        requireSignature = requireSignature,
        deviceId = null,
        openid = null,
        onProgress = onProgress
    )

    fun prepareGame(
        gameSlug: String,
        platform: String = "ANDROID",
        channel: String = "prod",
        bundleType: String = "WEB_BUNDLE_ZIP",
        nativeVersion: String = config.version,
        locale: String = config.locale,
        requireSignature: Boolean = true,
        deviceId: String?,
        openid: String? = null,
        onProgress: ((OgsLobbyPrepareProgress) -> Unit)? = null
    ): OgsPreparedGameContext {
        OgsContractValidator.validateGameSlug(gameSlug)
        val installed = cacheStore.getRecord(config.appId, gameSlug)
        onProgress?.invoke(OgsLobbyPrepareProgress("manifest", 0L, 0L, 0))

        val launchSpec = getLaunchSpec(
            gameSlug = gameSlug,
            platform = platform,
            locale = locale,
            channel = channel,
            bundleType = bundleType,
            bundleVersion = installed?.version,
            nativeVersion = nativeVersion,
            deviceId = deviceId,
            openid = openid
        )
        val accessToken = sessionStore.get()?.accessToken

        if (launchSpec.maintenance) {
            return OgsPreparedGameContext(
                gameSlug = gameSlug,
                launchSpec = launchSpec,
                assets = launchSpec.assets,
                endpoints = launchSpec.endpoints,
                accessToken = accessToken,
                localBundlePath = installed?.localBundlePath,
                installedVersion = installed?.version,
                fromCache = installed != null,
                maintenance = true,
                installed = installed != null,
                forceStoreUpdate = false,
                storeUrl = ""
            )
        }

        val otaBundle = launchSpec.otaBundle
        if (otaBundle == null) {
            onProgress?.invoke(OgsLobbyPrepareProgress("ready", 0L, 0L, 100))
            return OgsPreparedGameContext(
                gameSlug = gameSlug,
                launchSpec = launchSpec,
                assets = launchSpec.assets,
                endpoints = launchSpec.endpoints,
                accessToken = accessToken,
                localBundlePath = installed?.localBundlePath,
                installedVersion = installed?.version,
                fromCache = installed != null,
                maintenance = false,
                installed = installed != null,
                forceStoreUpdate = false,
                storeUrl = ""
            )
        }

        val expectedSize = otaBundle.sizeBytes ?: 0L
        onProgress?.invoke(OgsLobbyPrepareProgress("verify", 0L, expectedSize, 0))

        ota.assertBundleTypeAllowed(otaBundle.bundleType)
        if (otaBundle.buildProfile != billingBridge.buildProfile()) {
            throw OgsPolicyException(
                "OTA bundle build_profile '${otaBundle.buildProfile}' does not match '${billingBridge.buildProfile()}'."
            )
        }

        val expectedOtaPlatform = mapPlatformToOtaPlatform(platform)
        val sigDetail = ota.verifyExternalManifest(
            manifest = otaBundle,
            expectedGameSlug = gameSlug,
            expectedPlatform = expectedOtaPlatform,
            expectedChannel = channel,
            expectedBundleType = bundleType,
            requireSignature = requireSignature
        )

        if (otaBundle.forceStoreUpdate) {
            val storeUrl = otaBundle.storeUrl.trim()
            if (storeUrl.isNotEmpty()) {
                OgsUrlValidator.validateStoreUrl(storeUrl, billingBridge.buildProfile())
            }
            onProgress?.invoke(OgsLobbyPrepareProgress("ready", 0L, 0L, 100))
            return OgsPreparedGameContext(
                gameSlug = gameSlug,
                launchSpec = launchSpec,
                assets = launchSpec.assets,
                endpoints = launchSpec.endpoints,
                accessToken = accessToken,
                localBundlePath = "",
                installedVersion = installed?.version,
                fromCache = false,
                maintenance = false,
                installed = false,
                forceStoreUpdate = true,
                storeUrl = storeUrl
            )
        }

        if (!isNewerBundle(installed, otaBundle)) {
            val cachedSize = installed?.sizeBytes ?: 0L
            onProgress?.invoke(OgsLobbyPrepareProgress("ready", cachedSize, cachedSize, 100))
            return OgsPreparedGameContext(
                gameSlug = gameSlug,
                launchSpec = launchSpec,
                assets = launchSpec.assets,
                endpoints = launchSpec.endpoints,
                accessToken = accessToken,
                localBundlePath = installed?.localBundlePath,
                installedVersion = installed?.version,
                fromCache = true,
                maintenance = false,
                installed = true,
                forceStoreUpdate = false,
                storeUrl = ""
            )
        }

        val destFile = cacheStore.targetFileFor(config.appId, gameSlug, otaBundle.version)
        val dl = ota.downloadBundleToFile(
            manifest = otaBundle,
            destinationFile = destFile,
            commitPointerVersion = false,
            onProgress = { downloaded, total ->
                val pct = if (total > 0L) ((downloaded * 100L) / total).toInt().coerceIn(0, 100) else 0
                onProgress?.invoke(OgsLobbyPrepareProgress("download", downloaded, total, pct))
            }
        )

        val finalSize = dl.file.length()
        onProgress?.invoke(OgsLobbyPrepareProgress("activate", finalSize, finalSize, 100))

        val record = OgsInstalledGameRecord(
            gameSlug = gameSlug,
            appId = config.appId,
            version = otaBundle.version,
            pointerVersion = otaBundle.pointerVersion,
            sha256 = dl.sha256,
            sizeBytes = finalSize,
            localBundlePath = dl.file.absolutePath,
            installedAt = isoUtcNow()
        )
        cacheStore.commitRecord(config.appId, gameSlug, record)
        ota.commitVerifiedPointerVersion(otaBundle, sigDetail.first, sigDetail.second)

        onProgress?.invoke(OgsLobbyPrepareProgress("ready", finalSize, finalSize, 100))
        return OgsPreparedGameContext(
            gameSlug = gameSlug,
            launchSpec = launchSpec,
            assets = launchSpec.assets,
            endpoints = launchSpec.endpoints,
            accessToken = accessToken,
            localBundlePath = dl.file.absolutePath,
            installedVersion = otaBundle.version,
            fromCache = false,
            maintenance = false,
            installed = true,
            forceStoreUpdate = false,
            storeUrl = ""
        )
    }

    fun getInstalledGames(): List<OgsInstalledGameRecord> = cacheStore.listRecords(config.appId)

    fun clearGameCache(gameSlug: String) {
        OgsContractValidator.validateGameSlug(gameSlug)
        cacheStore.deleteGame(config.appId, gameSlug)
    }

    private fun mapPlatformToOtaPlatform(platform: String): String {
        return when (platform.uppercase(Locale.ROOT)) {
            "IOS" -> "ios"
            "ANDROID" -> "android"
            "UNITY_IOS" -> "unity_ios"
            "UNITY_ANDROID" -> "unity_android"
            else -> "web"
        }
    }

    private fun isNewerBundle(installed: OgsInstalledGameRecord?, incoming: OgsOtaManifest): Boolean {
        if (installed == null) return true
        if (incoming.pointerVersion > installed.pointerVersion) return true
        val incomingSha = incoming.sha256
        if (!incomingSha.isNullOrEmpty() && !incomingSha.equals(installed.sha256, ignoreCase = true)) {
            return true
        }
        return try {
            OgsOtaCanonical.compareSemver(incoming.version, installed.version) > 0
        } catch (_: Exception) {
            incoming.version != installed.version
        }
    }

    private fun isoUtcNow(): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date())
    }

    private fun parseCatalog(json: JSONObject): OgsLobbyCatalog {
        val gamesArr = json.optJSONArray("games") ?: JSONArray()
        val games = mutableListOf<OgsLobbyGameSummary>()
        for (i in 0 until gamesArr.length()) {
            val g = gamesArr.getJSONObject(i)
            games += OgsLobbyGameSummary(
                gameSlug = g.optSafeString("game_slug", g.optSafeString("gameSlug", "")),
                title = g.optSafeString("title", ""),
                subtitle = g.optSafeString("subtitle", ""),
                description = g.optSafeString("description", ""),
                coverUrl = g.optSafeString("cover_url", g.optSafeString("coverUrl", "")),
                iconUrl = g.optSafeString("icon_url", g.optSafeString("iconUrl", "")),
                bannerUrl = g.optSafeString("banner_url", g.optSafeString("bannerUrl", "")),
                previewVideoUrl = g.optSafeString("preview_video_url", g.optSafeString("previewVideoUrl", "")),
                category = g.optSafeString("category", ""),
                tags = optStringList(g, "tags"),
                badges = optStringList(g, "badges"),
                sortOrder = g.optInt("sort_order", g.optInt("sortOrder", 0)),
                maintenance = g.optBoolean("maintenance", false),
                maintenanceMessage = g.optSafeString("maintenance_message", g.optSafeString("maintenanceMessage", "")),
                minNativeVersion = g.optSafeString("min_native_version", g.optSafeString("minNativeVersion", "")),
                launchMode = g.optSafeString("launch_mode", g.optSafeString("launchMode", "WEB_BUNDLE")),
                assetVariant = g.optSafeString("asset_variant", g.optSafeString("assetVariant", "")),
                assetVersion = g.optSafeString("asset_version", g.optSafeString("assetVersion", "")),
                configHash = g.optSafeString("config_hash", g.optSafeString("configHash", ""))
            )
        }
        return OgsLobbyCatalog(
            tenantId = json.optSafeString("tenant_id", json.optSafeString("tenantId", "")),
            appId = json.optSafeString("app_id", json.optSafeString("appId", "")),
            platform = json.optSafeString("platform", ""),
            buildProfile = json.optSafeString("build_profile", json.optSafeString("buildProfile", "")),
            locale = json.optSafeString("locale", ""),
            releaseType = json.optSafeString("release_type", json.optSafeString("releaseType", "MULTI_GAME_PORTAL")),
            displayName = json.optSafeString("display_name", json.optSafeString("displayName", "")),
            portalEndpointsJson = (json.optJSONObject("portal_endpoints") ?: JSONObject()).toString(),
            portalThemeJson = (json.optJSONObject("portal_theme") ?: JSONObject()).toString(),
            bannersJson = (json.optJSONArray("banners") ?: JSONArray()).toString(),
            authMethods = optStringList(json, "auth_methods"),
            configHash = json.optSafeString("config_hash", json.optSafeString("configHash", "")),
            games = games
        )
    }

    private fun parseLaunchSpec(json: JSONObject): OgsGameLaunchSpec {
        val assetsObj = json.optJSONObject("assets") ?: JSONObject()
        val endpointsObj = json.optJSONObject("endpoints") ?: JSONObject()
        val metaObj = json.optJSONObject("metadata") ?: JSONObject()
        val customObj = json.optJSONObject("custom_meta") ?: JSONObject()
        val otaObj = json.optJSONObject("ota_bundle")
        val assets = OgsGameLaunchAssets(
            cdnBaseUrl = assetsObj.optNullableString("cdn_base_url") ?: assetsObj.optNullableString("cdnBaseUrl"),
            assetVariant = assetsObj.optNullableString("asset_variant") ?: assetsObj.optNullableString("assetVariant"),
            manifestUrlsJson = assetsObj.optJSONObject("manifest_urls")?.toString(),
            artJson = assetsObj.optJSONObject("art")?.toString(),
            fontsJson = assetsObj.opt("fonts")?.takeIf { it !== JSONObject.NULL }?.toString(),
            i18nJson = assetsObj.opt("i18n")?.takeIf { it !== JSONObject.NULL }?.toString(),
            audioJson = assetsObj.optJSONObject("audio")?.toString(),
            themeJson = assetsObj.optJSONObject("theme")?.toString(),
            rawJson = assetsObj.toString()
        )
        val endpoints = OgsGameLaunchEndpoints(
            apiUrl = endpointsObj.optNullableString("api_url") ?: endpointsObj.optNullableString("apiUrl"),
            wsUrl = endpointsObj.optNullableString("ws_url") ?: endpointsObj.optNullableString("wsUrl"),
            eventFeedUrl = endpointsObj.optNullableString("event_feed_url") ?: endpointsObj.optNullableString("eventFeedUrl"),
            rawJson = endpointsObj.toString()
        )
        return OgsGameLaunchSpec(
            tenantId = json.optSafeString("tenant_id", ""),
            appId = json.optSafeString("app_id", ""),
            gameSlug = json.optSafeString("game_slug", ""),
            platform = json.optSafeString("platform", ""),
            buildProfile = json.optSafeString("build_profile", ""),
            locale = json.optSafeString("locale", ""),
            metadataJson = metaObj.toString(),
            assets = assets,
            endpoints = endpoints,
            customMetaJson = customObj.toString(),
            launchMode = json.optSafeString("launch_mode", "WEB_BUNDLE"),
            maintenance = json.optBoolean("maintenance", false),
            maintenanceMessage = json.optSafeString("maintenance_message", ""),
            minNativeVersion = json.optSafeString("min_native_version", ""),
            assetVariant = json.optSafeString("asset_variant", assets.assetVariant ?: ""),
            assetVersion = json.optSafeString("asset_version", ""),
            configHash = json.optSafeString("config_hash", ""),
            otaBundle = otaObj?.let { OgsOtaClient.parseCanonicalManifest(it) }
        )
    }

    private fun optStringList(json: JSONObject, key: String): List<String> {
        val arr = json.optJSONArray(key) ?: return emptyList()
        val out = mutableListOf<String>()
        for (i in 0 until arr.length()) {
            val s = arr.optString(i, "")
            if (s.isNotEmpty()) out += s
        }
        return out
    }
}
