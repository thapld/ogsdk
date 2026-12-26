using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace OgsStudio.Sdk
{
    /// <summary>
    /// Wave 9B bridge extension for Pluggable Partner SSO (loginWithPartner) and
    /// Namespace #15 Multi-Release Lobby (ogsdk.lobby).
    /// </summary>
    public interface IOgsLobbyNativeBridge
    {
        string LoginWithPartnerJson(string requestJson);
        string LobbyGetCatalogJson(string requestJson);
        string LobbyGetLaunchSpecJson(string requestJson);
        string LobbyPrepareGameJson(string requestJson);
        string LobbyGetInstalledGamesJson(string requestJson);
        string LobbyClearGameCacheJson(string requestJson);
    }

    [Serializable]
    public sealed class OgsPartnerLoginParams
    {
        public string token = "";
        public string partner_uid = "";
        public long? timestamp;
        public string nonce = "";
        public string signature = "";
        public string device_id_hash = "";
        public string display_name = "";
        public string device_id = "";
        public string captcha_provider = "";
        public string captcha_token = "";
        public string device_proof = "";

        public Dictionary<string, object> ToDictionary(string partnerSlug, string defaultDeviceId = "")
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["partner_slug"] = partnerSlug ?? ""
            };
            if (!string.IsNullOrEmpty(token)) dict["token"] = token;
            if (!string.IsNullOrEmpty(partner_uid)) dict["partner_uid"] = partner_uid;
            if (timestamp.HasValue) dict["timestamp"] = timestamp.Value;
            if (!string.IsNullOrEmpty(nonce)) dict["nonce"] = nonce;
            if (!string.IsNullOrEmpty(signature)) dict["signature"] = signature;
            if (!string.IsNullOrEmpty(device_id_hash)) dict["device_id_hash"] = device_id_hash;
            if (!string.IsNullOrEmpty(display_name)) dict["display_name"] = display_name;
            string resolvedDeviceId = !string.IsNullOrEmpty(device_id) ? device_id : defaultDeviceId;
            if (!string.IsNullOrEmpty(resolvedDeviceId)) dict["device_id"] = resolvedDeviceId;
            if (!string.IsNullOrEmpty(captcha_provider)) dict["captcha_provider"] = captcha_provider;
            if (!string.IsNullOrEmpty(captcha_token)) dict["captcha_token"] = captcha_token;
            if (!string.IsNullOrEmpty(device_proof)) dict["device_proof"] = device_proof;
            return dict;
        }
    }

    [Serializable]
    public sealed class OgsLobbyGameSummary
    {
        public string game_slug = "";
        public string title = "";
        public string subtitle = "";
        public string description = "";
        public string cover_url = "";
        public string icon_url = "";
        public string banner_url = "";
        public string preview_video_url = "";
        public string category = "";
        public string[] tags = Array.Empty<string>();
        public string[] badges = Array.Empty<string>();
        public int sort_order = 0;
        public bool maintenance = false;
        public string maintenance_message = "";
        public string min_native_version = "";
        public string launch_mode = "WEB_BUNDLE";
        public string asset_variant = "";
        public string asset_version = "";
        public string config_hash = "";

        public static OgsLobbyGameSummary FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return new OgsLobbyGameSummary();
            return new OgsLobbyGameSummary
            {
                game_slug = OgsJsonHelpers.GetString(dict, "game_slug", OgsJsonHelpers.GetString(dict, "gameSlug", "")),
                title = OgsJsonHelpers.GetString(dict, "title", ""),
                subtitle = OgsJsonHelpers.GetString(dict, "subtitle", ""),
                description = OgsJsonHelpers.GetString(dict, "description", ""),
                cover_url = OgsJsonHelpers.GetString(dict, "cover_url", OgsJsonHelpers.GetString(dict, "coverUrl", "")),
                icon_url = OgsJsonHelpers.GetString(dict, "icon_url", OgsJsonHelpers.GetString(dict, "iconUrl", "")),
                banner_url = OgsJsonHelpers.GetString(dict, "banner_url", OgsJsonHelpers.GetString(dict, "bannerUrl", "")),
                preview_video_url = OgsJsonHelpers.GetString(dict, "preview_video_url", OgsJsonHelpers.GetString(dict, "previewVideoUrl", "")),
                category = OgsJsonHelpers.GetString(dict, "category", ""),
                tags = OgsJsonHelpers.GetStringArray(dict, "tags"),
                badges = OgsJsonHelpers.GetStringArray(dict, "badges"),
                sort_order = OgsJsonHelpers.GetInt(dict, "sort_order", OgsJsonHelpers.GetInt(dict, "sortOrder", 0)),
                maintenance = OgsJsonHelpers.GetBool(dict, "maintenance", false),
                maintenance_message = OgsJsonHelpers.GetString(dict, "maintenance_message", OgsJsonHelpers.GetString(dict, "maintenanceMessage", "")),
                min_native_version = OgsJsonHelpers.GetString(dict, "min_native_version", OgsJsonHelpers.GetString(dict, "minNativeVersion", "")),
                launch_mode = OgsJsonHelpers.GetString(dict, "launch_mode", OgsJsonHelpers.GetString(dict, "launchMode", "WEB_BUNDLE")),
                asset_variant = OgsJsonHelpers.GetString(dict, "asset_variant", OgsJsonHelpers.GetString(dict, "assetVariant", "")),
                asset_version = OgsJsonHelpers.GetString(dict, "asset_version", OgsJsonHelpers.GetString(dict, "assetVersion", "")),
                config_hash = OgsJsonHelpers.GetString(dict, "config_hash", OgsJsonHelpers.GetString(dict, "configHash", ""))
            };
        }
    }

    [Serializable]
    public sealed class OgsLobbyCatalog
    {
        public string tenant_id = "";
        public string app_id = "";
        public string platform = "";
        public string build_profile = "";
        public string locale = "";
        public string release_type = "MULTI_GAME_PORTAL";
        public string display_name = "";
        public Dictionary<string, object> portal_endpoints = new Dictionary<string, object>(StringComparer.Ordinal);
        public Dictionary<string, object> portal_theme = new Dictionary<string, object>(StringComparer.Ordinal);
        public List<Dictionary<string, object>> banners = new List<Dictionary<string, object>>();
        public string[] auth_methods = Array.Empty<string>();
        public string config_hash = "";
        public OgsLobbyGameSummary[] games = Array.Empty<OgsLobbyGameSummary>();
        public string etag = "";
        public bool not_modified = false;

        public static OgsLobbyCatalog FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return new OgsLobbyCatalog();
            var gamesOut = new List<OgsLobbyGameSummary>();
            var rawGames = OgsJsonHelpers.GetList(dict, "games");
            if (rawGames != null)
            {
                foreach (var item in rawGames)
                {
                    if (item is Dictionary<string, object> g) gamesOut.Add(OgsLobbyGameSummary.FromDictionary(g));
                }
            }
            var bannersOut = new List<Dictionary<string, object>>();
            var rawBanners = OgsJsonHelpers.GetList(dict, "banners");
            if (rawBanners != null)
            {
                foreach (var item in rawBanners)
                {
                    if (item is Dictionary<string, object> b) bannersOut.Add(b);
                }
            }
            return new OgsLobbyCatalog
            {
                tenant_id = OgsJsonHelpers.GetString(dict, "tenant_id", OgsJsonHelpers.GetString(dict, "tenantId", "")),
                app_id = OgsJsonHelpers.GetString(dict, "app_id", OgsJsonHelpers.GetString(dict, "appId", "")),
                platform = OgsJsonHelpers.GetString(dict, "platform", ""),
                build_profile = OgsJsonHelpers.GetString(dict, "build_profile", OgsJsonHelpers.GetString(dict, "buildProfile", "")),
                locale = OgsJsonHelpers.GetString(dict, "locale", ""),
                release_type = OgsJsonHelpers.GetString(dict, "release_type", OgsJsonHelpers.GetString(dict, "releaseType", "MULTI_GAME_PORTAL")),
                display_name = OgsJsonHelpers.GetString(dict, "display_name", OgsJsonHelpers.GetString(dict, "displayName", "")),
                portal_endpoints = OgsJsonHelpers.GetObject(dict, "portal_endpoints")
                    ?? OgsJsonHelpers.GetObject(dict, "portalEndpoints")
                    ?? new Dictionary<string, object>(StringComparer.Ordinal),
                portal_theme = OgsJsonHelpers.GetObject(dict, "portal_theme")
                    ?? OgsJsonHelpers.GetObject(dict, "portalTheme")
                    ?? new Dictionary<string, object>(StringComparer.Ordinal),
                banners = bannersOut,
                auth_methods = OgsJsonHelpers.GetStringArray(dict, "auth_methods").Length > 0
                    ? OgsJsonHelpers.GetStringArray(dict, "auth_methods")
                    : OgsJsonHelpers.GetStringArray(dict, "authMethods"),
                config_hash = OgsJsonHelpers.GetString(dict, "config_hash", OgsJsonHelpers.GetString(dict, "configHash", "")),
                games = gamesOut.ToArray(),
                etag = OgsJsonHelpers.GetString(dict, "etag", ""),
                not_modified = OgsJsonHelpers.GetBool(dict, "not_modified", OgsJsonHelpers.GetBool(dict, "notModified", false))
            };
        }
    }

    [Serializable]
    public sealed class OgsGameLaunchAssets
    {
        public string cdn_base_url = "";
        public string asset_variant = "";
        public Dictionary<string, object> manifest_urls = new Dictionary<string, object>(StringComparer.Ordinal);
        public Dictionary<string, object> art = new Dictionary<string, object>(StringComparer.Ordinal);
        public object fonts;
        public object i18n;
        public Dictionary<string, object> audio = new Dictionary<string, object>(StringComparer.Ordinal);
        public Dictionary<string, object> theme = new Dictionary<string, object>(StringComparer.Ordinal);
        public Dictionary<string, object> raw = new Dictionary<string, object>(StringComparer.Ordinal);

        public static OgsGameLaunchAssets FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return new OgsGameLaunchAssets();
            var rawDict = OgsJsonHelpers.GetObject(dict, "raw") ?? dict;
            if (!dict.TryGetValue("fonts", out object fontsVal))
            {
                rawDict.TryGetValue("fonts", out fontsVal);
            }
            if (!dict.TryGetValue("i18n", out object i18nVal))
            {
                rawDict.TryGetValue("i18n", out i18nVal);
            }
            return new OgsGameLaunchAssets
            {
                cdn_base_url = OgsJsonHelpers.GetString(
                    dict,
                    "cdn_base_url",
                    OgsJsonHelpers.GetString(
                        dict,
                        "cdnBaseUrl",
                        OgsJsonHelpers.GetString(rawDict, "cdn_base_url", ""))),
                asset_variant = OgsJsonHelpers.GetString(
                    dict,
                    "asset_variant",
                    OgsJsonHelpers.GetString(
                        dict,
                        "assetVariant",
                        OgsJsonHelpers.GetString(rawDict, "asset_variant", ""))),
                manifest_urls = OgsJsonHelpers.GetObject(dict, "manifest_urls")
                    ?? OgsJsonHelpers.GetObject(dict, "manifestUrls")
                    ?? OgsJsonHelpers.GetObject(rawDict, "manifest_urls")
                    ?? new Dictionary<string, object>(StringComparer.Ordinal),
                art = OgsJsonHelpers.GetObject(dict, "art")
                    ?? OgsJsonHelpers.GetObject(rawDict, "art")
                    ?? new Dictionary<string, object>(StringComparer.Ordinal),
                fonts = fontsVal,
                i18n = i18nVal,
                audio = OgsJsonHelpers.GetObject(dict, "audio")
                    ?? OgsJsonHelpers.GetObject(rawDict, "audio")
                    ?? new Dictionary<string, object>(StringComparer.Ordinal),
                theme = OgsJsonHelpers.GetObject(dict, "theme")
                    ?? OgsJsonHelpers.GetObject(rawDict, "theme")
                    ?? new Dictionary<string, object>(StringComparer.Ordinal),
                raw = rawDict
            };
        }
    }

    [Serializable]
    public sealed class OgsGameLaunchEndpoints
    {
        public string api_url = "";
        public string ws_url = "";
        public string event_feed_url = "";
        public Dictionary<string, object> raw = new Dictionary<string, object>(StringComparer.Ordinal);

        public static OgsGameLaunchEndpoints FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return new OgsGameLaunchEndpoints();
            var rawDict = OgsJsonHelpers.GetObject(dict, "raw") ?? dict;
            return new OgsGameLaunchEndpoints
            {
                api_url = OgsJsonHelpers.GetString(
                    dict,
                    "api_url",
                    OgsJsonHelpers.GetString(
                        dict,
                        "apiUrl",
                        OgsJsonHelpers.GetString(rawDict, "api_url", ""))),
                ws_url = OgsJsonHelpers.GetString(
                    dict,
                    "ws_url",
                    OgsJsonHelpers.GetString(
                        dict,
                        "wsUrl",
                        OgsJsonHelpers.GetString(rawDict, "ws_url", ""))),
                event_feed_url = OgsJsonHelpers.GetString(
                    dict,
                    "event_feed_url",
                    OgsJsonHelpers.GetString(
                        dict,
                        "eventFeedUrl",
                        OgsJsonHelpers.GetString(rawDict, "event_feed_url", ""))),
                raw = rawDict
            };
        }
    }

    [Serializable]
    public sealed class OgsGameLaunchSpec
    {
        public string tenant_id = "";
        public string app_id = "";
        public string game_slug = "";
        public string platform = "";
        public string build_profile = "";
        public string locale = "";
        public Dictionary<string, object> metadata = new Dictionary<string, object>(StringComparer.Ordinal);
        public OgsGameLaunchAssets assets = new OgsGameLaunchAssets();
        public OgsGameLaunchEndpoints endpoints = new OgsGameLaunchEndpoints();
        public Dictionary<string, object> custom_meta = new Dictionary<string, object>(StringComparer.Ordinal);
        public string launch_mode = "WEB_BUNDLE";
        public bool maintenance = false;
        public string maintenance_message = "";
        public string min_native_version = "";
        public string asset_variant = "";
        public string asset_version = "";
        public string config_hash = "";
        public OgsOtaManifest ota_bundle;
        public string etag = "";

        public static OgsGameLaunchSpec FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return new OgsGameLaunchSpec();
            var assetsObj = OgsJsonHelpers.GetObject(dict, "assets");
            var assets = OgsGameLaunchAssets.FromDictionary(assetsObj);
            var endpointsObj = OgsJsonHelpers.GetObject(dict, "endpoints");
            var otaObj = OgsJsonHelpers.GetObject(dict, "ota_bundle") ?? OgsJsonHelpers.GetObject(dict, "otaBundle");
            return new OgsGameLaunchSpec
            {
                tenant_id = OgsJsonHelpers.GetString(dict, "tenant_id", OgsJsonHelpers.GetString(dict, "tenantId", "")),
                app_id = OgsJsonHelpers.GetString(dict, "app_id", OgsJsonHelpers.GetString(dict, "appId", "")),
                game_slug = OgsJsonHelpers.GetString(dict, "game_slug", OgsJsonHelpers.GetString(dict, "gameSlug", "")),
                platform = OgsJsonHelpers.GetString(dict, "platform", ""),
                build_profile = OgsJsonHelpers.GetString(dict, "build_profile", OgsJsonHelpers.GetString(dict, "buildProfile", "")),
                locale = OgsJsonHelpers.GetString(dict, "locale", ""),
                metadata = OgsJsonHelpers.GetObject(dict, "metadata") ?? new Dictionary<string, object>(StringComparer.Ordinal),
                assets = assets,
                endpoints = OgsGameLaunchEndpoints.FromDictionary(endpointsObj),
                custom_meta = OgsJsonHelpers.GetObject(dict, "custom_meta")
                    ?? OgsJsonHelpers.GetObject(dict, "customMeta")
                    ?? new Dictionary<string, object>(StringComparer.Ordinal),
                launch_mode = OgsJsonHelpers.GetString(dict, "launch_mode", OgsJsonHelpers.GetString(dict, "launchMode", "WEB_BUNDLE")),
                maintenance = OgsJsonHelpers.GetBool(dict, "maintenance", false),
                maintenance_message = OgsJsonHelpers.GetString(dict, "maintenance_message", OgsJsonHelpers.GetString(dict, "maintenanceMessage", "")),
                min_native_version = OgsJsonHelpers.GetString(dict, "min_native_version", OgsJsonHelpers.GetString(dict, "minNativeVersion", "")),
                asset_variant = OgsJsonHelpers.GetString(dict, "asset_variant", OgsJsonHelpers.GetString(dict, "assetVariant", assets.asset_variant)),
                asset_version = OgsJsonHelpers.GetString(dict, "asset_version", OgsJsonHelpers.GetString(dict, "assetVersion", "")),
                config_hash = OgsJsonHelpers.GetString(dict, "config_hash", OgsJsonHelpers.GetString(dict, "configHash", "")),
                ota_bundle = otaObj != null ? OgsOtaManifest.FromDictionary(otaObj) : null,
                etag = OgsJsonHelpers.GetString(dict, "etag", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsLobbyPrepareProgress
    {
        public string phase = "";
        public long downloaded_bytes = 0;
        public long total_bytes = 0;
        public int percent = 0;
    }

    [Serializable]
    public sealed class OgsInstalledGameRecord
    {
        public string game_slug = "";
        public string app_id = "";
        public string version = "";
        public long pointer_version = 0;
        public string sha256 = "";
        public long size_bytes = 0;
        public string local_bundle_path = "";
        public string installed_at = "";

        public static OgsInstalledGameRecord FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return new OgsInstalledGameRecord();
            return new OgsInstalledGameRecord
            {
                game_slug = OgsJsonHelpers.GetString(dict, "game_slug", OgsJsonHelpers.GetString(dict, "gameSlug", "")),
                app_id = OgsJsonHelpers.GetString(dict, "app_id", OgsJsonHelpers.GetString(dict, "appId", "")),
                version = OgsJsonHelpers.GetString(dict, "version", ""),
                pointer_version = OgsJsonHelpers.GetLong(dict, "pointer_version", OgsJsonHelpers.GetLong(dict, "pointerVersion", 0L)),
                sha256 = OgsJsonHelpers.GetString(dict, "sha256", ""),
                size_bytes = OgsJsonHelpers.GetLong(dict, "size_bytes", OgsJsonHelpers.GetLong(dict, "sizeBytes", 0L)),
                local_bundle_path = OgsJsonHelpers.GetString(dict, "local_bundle_path", OgsJsonHelpers.GetString(dict, "localBundlePath", "")),
                installed_at = OgsJsonHelpers.GetString(dict, "installed_at", OgsJsonHelpers.GetString(dict, "installedAt", ""))
            };
        }
    }

    [Serializable]
    public sealed class OgsPreparedGameContext
    {
        public string game_slug = "";
        public OgsGameLaunchSpec launch_spec = new OgsGameLaunchSpec();
        public OgsGameLaunchAssets assets = new OgsGameLaunchAssets();
        public OgsGameLaunchEndpoints endpoints = new OgsGameLaunchEndpoints();
        public string access_token = "";
        public string local_bundle_path = "";
        public string installed_version = "";
        public bool installed = false;
        public bool from_cache = false;
        public bool maintenance = false;
        public bool force_store_update = false;
        public string store_url = "";

        public static OgsPreparedGameContext FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return new OgsPreparedGameContext();
            var specObj = OgsJsonHelpers.GetObject(dict, "launch_spec") ?? OgsJsonHelpers.GetObject(dict, "launchSpec");
            var spec = OgsGameLaunchSpec.FromDictionary(specObj);
            var assetsObj = OgsJsonHelpers.GetObject(dict, "assets");
            var endpointsObj = OgsJsonHelpers.GetObject(dict, "endpoints");
            string bundlePath = OgsJsonHelpers.GetString(
                dict,
                "local_bundle_path",
                OgsJsonHelpers.GetString(
                    dict,
                    "localBundlePath",
                    OgsJsonHelpers.GetString(dict, "bundle_path", OgsJsonHelpers.GetString(dict, "bundlePath", ""))));
            bool forceStore = OgsJsonHelpers.GetBool(
                dict,
                "force_store_update",
                OgsJsonHelpers.GetBool(dict, "forceStoreUpdate", false));
            bool defaultInstalled = !forceStore && !string.IsNullOrEmpty(bundlePath);
            bool hasInstalled = dict.ContainsKey("installed");
            return new OgsPreparedGameContext
            {
                game_slug = OgsJsonHelpers.GetString(dict, "game_slug", OgsJsonHelpers.GetString(dict, "gameSlug", spec.game_slug)),
                launch_spec = spec,
                assets = assetsObj != null ? OgsGameLaunchAssets.FromDictionary(assetsObj) : spec.assets,
                endpoints = endpointsObj != null ? OgsGameLaunchEndpoints.FromDictionary(endpointsObj) : spec.endpoints,
                access_token = OgsJsonHelpers.GetString(dict, "access_token", OgsJsonHelpers.GetString(dict, "accessToken", "")),
                local_bundle_path = bundlePath,
                installed_version = OgsJsonHelpers.GetString(dict, "installed_version", OgsJsonHelpers.GetString(dict, "installedVersion", "")),
                installed = hasInstalled ? OgsJsonHelpers.GetBool(dict, "installed", defaultInstalled) : defaultInstalled,
                from_cache = OgsJsonHelpers.GetBool(dict, "from_cache", OgsJsonHelpers.GetBool(dict, "fromCache", false)),
                maintenance = OgsJsonHelpers.GetBool(dict, "maintenance", spec.maintenance),
                force_store_update = forceStore,
                store_url = OgsJsonHelpers.GetString(dict, "store_url", OgsJsonHelpers.GetString(dict, "storeUrl", ""))
            };
        }
    }

    /// <summary>
    /// Namespace #15: Multi-Release Lobby catalog, per-game launch specs, and per-game OTA cache.
    /// </summary>
    public sealed class OgsLobbyNamespace
    {
        private readonly OgsClient _c;
        internal OgsLobbyNamespace(OgsClient client) { _c = client; }

        private static string DefaultPlatform()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return "UNITY_IOS";
#elif UNITY_ANDROID && !UNITY_EDITOR
            return "UNITY_ANDROID";
#elif UNITY_WEBGL && !UNITY_EDITOR
            return "WEB";
#else
            return "WEB";
#endif
        }

        public async Task<OgsLobbyCatalog> GetCatalogAsync(string platform = null, string locale = null, string cachedETag = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["platform"] = string.IsNullOrEmpty(platform) ? DefaultPlatform() : platform,
                ["locale"] = string.IsNullOrEmpty(locale) ? _c.Options.Locale : locale
            };
            if (!string.IsNullOrEmpty(cachedETag)) dict["cached_etag"] = cachedETag;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await _c.RunLobbyAsync("lobbyGetCatalog", payload, b => b.LobbyGetCatalogJson(payload));
            return OgsLobbyCatalog.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "lobbyGetCatalog"));
        }

        public async Task<OgsGameLaunchSpec> GetLaunchSpecAsync(
            string gameSlug,
            string platform = null,
            string locale = null,
            string channel = null,
            string bundleType = null,
            string bundleVersion = null,
            string nativeVersion = null,
            string deviceId = null,
            string openid = null)
        {
            OgsContractValidator.ValidateGameSlug(gameSlug);
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["game_slug"] = gameSlug,
                ["platform"] = string.IsNullOrEmpty(platform) ? DefaultPlatform() : platform,
                ["locale"] = string.IsNullOrEmpty(locale) ? _c.Options.Locale : locale
            };
            if (!string.IsNullOrEmpty(channel)) dict["channel"] = channel;
            if (!string.IsNullOrEmpty(bundleType)) dict["bundle_type"] = bundleType;
            if (!string.IsNullOrEmpty(bundleVersion)) dict["bundle_version"] = bundleVersion;
            if (!string.IsNullOrEmpty(nativeVersion)) dict["native_version"] = nativeVersion;
            string resolvedDeviceId = !string.IsNullOrEmpty(deviceId) ? deviceId : _c.Options.DeviceId;
            if (!string.IsNullOrEmpty(resolvedDeviceId)) dict["device_id"] = resolvedDeviceId;
            string resolvedOpenId = !string.IsNullOrEmpty(openid) ? openid : _c.CurrentOpenId;
            if (!string.IsNullOrEmpty(resolvedOpenId)) dict["openid"] = resolvedOpenId;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await _c.RunLobbyAsync("lobbyGetLaunchSpec", payload, b => b.LobbyGetLaunchSpecJson(payload));
            return OgsGameLaunchSpec.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "lobbyGetLaunchSpec"));
        }

        public async Task<OgsPreparedGameContext> PrepareGameAsync(
            string gameSlug,
            string platform = null,
            string channel = "prod",
            string bundleType = OgsOtaBundleTypes.WebBundleZip,
            string nativeVersion = null,
            string locale = null,
            Action<OgsLobbyPrepareProgress> onProgress = null,
            string deviceId = null,
            string openid = null)
        {
            OgsContractValidator.ValidateGameSlug(gameSlug);
            _c.Ota.AssertBundleTypeAllowed(bundleType);
            onProgress?.Invoke(new OgsLobbyPrepareProgress { phase = "manifest", downloaded_bytes = 0, total_bytes = 0, percent = 0 });
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["game_slug"] = gameSlug,
                ["platform"] = string.IsNullOrEmpty(platform) ? DefaultPlatform() : platform,
                ["channel"] = string.IsNullOrEmpty(channel) ? "prod" : channel,
                ["bundle_type"] = string.IsNullOrEmpty(bundleType) ? OgsOtaBundleTypes.WebBundleZip : bundleType,
                ["native_version"] = string.IsNullOrEmpty(nativeVersion) ? _c.Options.Version : nativeVersion,
                ["locale"] = string.IsNullOrEmpty(locale) ? _c.Options.Locale : locale
            };
            string resolvedDeviceId = !string.IsNullOrEmpty(deviceId) ? deviceId : _c.Options.DeviceId;
            if (!string.IsNullOrEmpty(resolvedDeviceId)) dict["device_id"] = resolvedDeviceId;
            string resolvedOpenId = !string.IsNullOrEmpty(openid) ? openid : _c.CurrentOpenId;
            if (!string.IsNullOrEmpty(resolvedOpenId)) dict["openid"] = resolvedOpenId;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await _c.RunLobbyAsync("lobbyPrepareGame", payload, b => b.LobbyPrepareGameJson(payload));
            var ctx = OgsPreparedGameContext.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "lobbyPrepareGame"));
            if (!ctx.maintenance)
            {
                onProgress?.Invoke(new OgsLobbyPrepareProgress { phase = "ready", downloaded_bytes = 0, total_bytes = 0, percent = 100 });
            }
            return ctx;
        }

        public async Task<OgsInstalledGameRecord[]> GetInstalledGamesAsync()
        {
            string raw = await _c.RunLobbyAsync("lobbyGetInstalledGames", "{}", b => b.LobbyGetInstalledGamesJson("{}"));
            var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "lobbyGetInstalledGames");
            var list = OgsJsonHelpers.GetList(data, "games");
            if (list == null) return Array.Empty<OgsInstalledGameRecord>();
            var outList = new List<OgsInstalledGameRecord>(list.Count);
            foreach (var item in list)
            {
                if (item is Dictionary<string, object> d) outList.Add(OgsInstalledGameRecord.FromDictionary(d));
            }
            return outList.ToArray();
        }

        public async Task ClearGameCacheAsync(string gameSlug)
        {
            OgsContractValidator.ValidateGameSlug(gameSlug);
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["game_slug"] = gameSlug
            });
            string raw = await _c.RunLobbyAsync("lobbyClearGameCache", payload, b => b.LobbyClearGameCacheJson(payload));
            OgsJsonHelpers.UnwrapNativeEnvelope(raw, "lobbyClearGameCache");
        }
    }
}
