using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace OgsStudio.Sdk
{
    /// <summary>
    /// Core thin native Unity client synchronized with contracts/openapi/ogsdk-v1.yaml.
    /// Delegates runtime execution strictly to native platform SDKs via IOgsNativeBridge
    /// (and IOgsAsyncNativeBridge on WebGL).
    /// </summary>
    public class OgsClient
    {
        public const string PrimaryRewardedAdNetwork = "ADMOB";

        public OgsInitOptions Options { get; }
        public IOgsBillingProfile Profile { get; }
        public OgsOtaClient Ota { get; }
        public OgsRewardedAdMediationRegistry RewardedAds { get; }
        public IOgsSecureStorage SecureStorage { get; }
        public OgsMonotonicSessionClock SessionClock { get; }
        public OgsSingleFlightRefreshCoordinator RefreshCoordinator { get; }
        public OgsTelemetryClient Telemetry { get; }
        protected IOgsNativeBridge Bridge { get; }
        protected IOgsAsyncNativeBridge AsyncBridge { get; }
        protected IOgsSecurityNativeBridge SecurityBridge { get; }

        private readonly IOgsConfigCacheStore _configCacheStore;
        private readonly string _configCacheKey;
        private OgsRuntimeConfigResponse _cachedRuntimeConfig;
        private readonly List<Action<OgsMaintenanceInfo>> _maintenanceListeners = new List<Action<OgsMaintenanceInfo>>();
        private readonly List<Action<string, string>> _forceUpdateListeners = new List<Action<string, string>>();
        private readonly List<Action<string, string>> _killSwitchListeners = new List<Action<string, string>>();

        public OgsClient(
            OgsInitOptions options,
            IOgsBillingProfile profile,
            IOgsNativeBridge bridge = null,
            IOtaStateStore otaStateStore = null)
        {
            Options = options ?? throw new OgsValidationException("OgsInitOptions is required.");
            Profile = profile ?? throw new OgsValidationException("IOgsBillingProfile is required.");
            if (string.IsNullOrEmpty(options.AppId) || options.AppId.Length > 64)
            {
                throw new OgsValidationException("AppId must be between 1 and 64 characters.");
            }
            if (string.IsNullOrEmpty(options.Version) || options.Version.Length > 32)
            {
                throw new OgsValidationException("Version must be between 1 and 32 characters.");
            }
            OgsContractValidator.ValidateBaseUrl(options.BaseUrl, options.AllowInsecureLocalhost);

            Bridge = bridge ?? OgsNativeBridgeFactory.CreateDefault();
            AsyncBridge = Bridge as IOgsAsyncNativeBridge;
            SecurityBridge = Bridge as IOgsSecurityNativeBridge;
            SecureStorage = options.SecureStorage ?? new OgsInMemorySecureStorage();
            SessionClock = new OgsMonotonicSessionClock();
            RefreshCoordinator = new OgsSingleFlightRefreshCoordinator();
            Telemetry = new OgsTelemetryClient(options.AppId, profile.BuildProfile);
            _configCacheStore = options.ConfigCacheStore;
            _configCacheKey = $"ogs_runtime_cfg:{options.AppId}:{profile.BuildProfile}";

            LoadCachedRuntimeConfig();

            string initPayload = OgsMiniJson.Serialize(options.ToBridgeDictionary(profile.BuildProfile));
            string initResp = Bridge.InitializeJson(initPayload);
            if (!string.IsNullOrWhiteSpace(initResp))
            {
                OgsJsonHelpers.UnwrapNativeEnvelope(initResp, "initialize");
            }

            Ota = new OgsOtaClient(options, profile, Bridge, otaStateStore);
            RewardedAds = new OgsRewardedAdMediationRegistry();
        }

        private void LoadCachedRuntimeConfig()
        {
            if (_configCacheStore == null) return;
            try
            {
                string raw = _configCacheStore.Load(_configCacheKey);
                if (!string.IsNullOrEmpty(raw))
                {
                    var dict = OgsMiniJson.DeserializeObject(raw);
                    _cachedRuntimeConfig = OgsRuntimeConfigResponse.FromDictionary(dict, Profile.AllowedStoreProviders);
                }
            }
            catch (Exception)
            {
                // Ignore corrupt non-sensitive config cache cleanly.
            }
        }

        private void PersistAndNotifyLiveOps(OgsRuntimeConfigResponse cfg)
        {
            _cachedRuntimeConfig = cfg;
            if (_configCacheStore != null)
            {
                try { _configCacheStore.Save(_configCacheKey, OgsMiniJson.Serialize(cfg.ToDictionary())); }
                catch (Exception) { /* best-effort non-sensitive disk cache */ }
            }
            if (cfg.maintenance)
            {
                var info = new OgsMaintenanceInfo
                {
                    maintenance = true,
                    config_hash = cfg.configHash ?? "",
                    message = GetFlagString("maintenance_message", "")
                };
                foreach (var l in _maintenanceListeners) l(info);
            }
            if (cfg.forceUpdate)
            {
                string storeUrl = GetFlagString("store_url", "");
                foreach (var l in _forceUpdateListeners) l(cfg.minVersion ?? "", storeUrl);
            }
            if (cfg.featureFlags != null)
            {
                foreach (var kv in cfg.featureFlags)
                {
                    if (kv.Key.StartsWith("kill_switch.", StringComparison.Ordinal) && GetFlagBool(kv.Key, false))
                    {
                        string mod = kv.Key.Substring("kill_switch.".Length);
                        string reason = GetFlagString("kill_switch_reason." + mod, "remote_kill_switch");
                        foreach (var l in _killSwitchListeners) l(mod, reason);
                    }
                }
            }
        }

        public void OnMaintenance(Action<OgsMaintenanceInfo> listener) { if (listener != null) _maintenanceListeners.Add(listener); }
        public void OnForceUpdate(Action<string, string> listener) { if (listener != null) _forceUpdateListeners.Add(listener); }
        public void OnKillSwitch(Action<string, string> listener) { if (listener != null) _killSwitchListeners.Add(listener); }

        public bool GetFlagBool(string key, bool defaultValue = false)
        {
            if (_cachedRuntimeConfig?.featureFlags == null || !_cachedRuntimeConfig.featureFlags.TryGetValue(key, out var val) || val == null)
                return defaultValue;
            if (val is bool b) return b;
            if (val is long l) return l != 0;
            if (val is double d) return Math.Abs(d) > double.Epsilon;
            if (val is string s)
            {
                if (string.Equals(s, "true", StringComparison.OrdinalIgnoreCase) || s == "1") return true;
                if (string.Equals(s, "false", StringComparison.OrdinalIgnoreCase) || s == "0") return false;
            }
            return defaultValue;
        }

        public string GetFlagString(string key, string defaultValue = "")
        {
            if (_cachedRuntimeConfig?.featureFlags == null || !_cachedRuntimeConfig.featureFlags.TryGetValue(key, out var val) || val == null)
                return defaultValue;
            return val.ToString();
        }

        public int GetFlagInt(string key, int defaultValue = 0)
        {
            if (_cachedRuntimeConfig?.featureFlags == null || !_cachedRuntimeConfig.featureFlags.TryGetValue(key, out var val) || val == null)
                return defaultValue;
            if (val is int i) return i;
            if (val is long l) return (int)l;
            if (val is double d) return (int)d;
            if (val is string s && int.TryParse(s, out int parsed)) return parsed;
            return defaultValue;
        }

        public OgsTelemetryEvent Track(string eventName, Dictionary<string, object> props = null) => Telemetry.Track(eventName, props);
        public void OnError(Action<OgsErrorReport> listener) => Telemetry.OnError(listener);
        public OgsErrorReport ReportError(Exception error, Dictionary<string, object> context = null) => Telemetry.ReportError(error, context);

        private void RecordSessionInSecureStorage(OgsAuthTokenPair pair)
        {
            if (pair == null) return;
            SessionClock.RecordSessionIssued(pair.expires_in);
            SecureStorage.SetSecret("ogs_access_token", pair.access_token);
            if (!string.IsNullOrEmpty(pair.refresh_token))
            {
                SecureStorage.SetSecret("ogs_refresh_token", pair.refresh_token);
            }
        }

        private void ClearSecureSession()
        {
            SessionClock.ClearSession();
            SecureStorage.DeleteSecret("ogs_access_token");
            SecureStorage.DeleteSecret("ogs_refresh_token");
        }

        protected void AssertProviderAllowed(string provider)
        {
            foreach (var allowed in Profile.AllowedStoreProviders)
            {
                if (string.Equals(allowed, provider, StringComparison.Ordinal))
                {
                    return;
                }
            }
            throw new OgsPolicyException(
                $"Provider '{provider}' is forbidden under build profile '{Profile.BuildProfile}'.");
        }

        protected string InvokeProfileMethodRaw(string methodName, Dictionary<string, object> payload, string idempotencyKey = "")
        {
            OgsNativeBridgeSecurity.AssertProfileMethodAllowed(Profile.BuildProfile, methodName);
            var req = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["method_name"] = methodName,
                ["payload"] = payload ?? new Dictionary<string, object>(StringComparer.Ordinal),
                ["idempotency_key"] = idempotencyKey ?? "",
                ["build_profile"] = Profile.BuildProfile
            };
            return Bridge.InvokeProfileMethodJson(OgsMiniJson.Serialize(req));
        }

        protected Task<string> InvokeProfileMethodRawAsync(string methodName, Dictionary<string, object> payload, string idempotencyKey = "")
        {
            OgsNativeBridgeSecurity.AssertProfileMethodAllowed(Profile.BuildProfile, methodName);
            var req = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["method_name"] = methodName,
                ["payload"] = payload ?? new Dictionary<string, object>(StringComparer.Ordinal),
                ["idempotency_key"] = idempotencyKey ?? "",
                ["build_profile"] = Profile.BuildProfile
            };
            string serialized = OgsMiniJson.Serialize(req);
            return OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "invokeProfileMethod",
                serialized,
                () => Bridge.InvokeProfileMethodJson(serialized));
        }

        // --- Touchpoint 1: Runtime Config & Game Manifest ---

        public OgsRuntimeConfigResponse FetchRuntimeConfig(string locale = null)
        {
            string payload = BuildRuntimeConfigPayload(locale);
            string raw = Bridge.FetchRuntimeConfigJson(payload);
            return ParseRuntimeConfig(raw);
        }

        public async Task<OgsRuntimeConfigResponse> FetchRuntimeConfigAsync(string locale = null)
        {
            string payload = BuildRuntimeConfigPayload(locale);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "fetchRuntimeConfig",
                payload,
                () => Bridge.FetchRuntimeConfigJson(payload));
            return ParseRuntimeConfig(raw);
        }

        /// <summary>
        /// Returns policy-filtered runtime config JSON (STORE_SAFE strictly filters paymentPolicy.allowedMethods).
        /// </summary>
        public string FetchRuntimeConfigJson(string locale = null)
        {
            var cfg = FetchRuntimeConfig(locale);
            return OgsMiniJson.Serialize(cfg.ToDictionary());
        }

        private string BuildRuntimeConfigPayload(string locale)
        {
            return OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["locale"] = locale ?? Options.Locale,
                ["build_profile"] = Profile.BuildProfile,
                ["app_id"] = Options.AppId,
                ["version"] = Options.Version,
                ["tenant_hint"] = Options.TenantHint ?? ""
            });
        }

        private OgsRuntimeConfigResponse ParseRuntimeConfig(string raw)
        {
            var dict = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "fetchRuntimeConfig");
            var cfg = OgsRuntimeConfigResponse.FromDictionary(dict, Profile.AllowedStoreProviders);
            if (!string.IsNullOrEmpty(cfg.buildProfile)
                && !string.Equals(cfg.buildProfile, Profile.BuildProfile, StringComparison.Ordinal))
            {
                throw new OgsPolicyException(
                    $"Runtime config buildProfile '{cfg.buildProfile}' does not match '{Profile.BuildProfile}'.");
            }
            PersistAndNotifyLiveOps(cfg);
            return cfg;
        }

        public OgsGameManifestResponse FetchGameManifest(string gameSlug, string cachedETag = null, string locale = null) =>
            FetchManifest(gameSlug, locale, cachedETag);

        public Task<OgsGameManifestResponse> FetchGameManifestAsync(string gameSlug, string cachedETag = null, string locale = null) =>
            FetchManifestAsync(gameSlug, locale, cachedETag);

        public OgsGameManifestResponse FetchManifest(string gameSlug, string locale = null, string cachedETag = null)
        {
            OgsContractValidator.ValidateGameSlug(gameSlug);
            string payload = BuildFetchManifestPayload(gameSlug, locale, cachedETag);
            string raw = Bridge.FetchManifestJson(payload);
            return ParseGameManifest(raw);
        }

        public async Task<OgsGameManifestResponse> FetchManifestAsync(string gameSlug, string locale = null, string cachedETag = null)
        {
            OgsContractValidator.ValidateGameSlug(gameSlug);
            string payload = BuildFetchManifestPayload(gameSlug, locale, cachedETag);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "fetchManifest",
                payload,
                () => Bridge.FetchManifestJson(payload));
            return ParseGameManifest(raw);
        }

        private string BuildFetchManifestPayload(string gameSlug, string locale, string cachedETag = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["game_slug"] = gameSlug,
                ["locale"] = locale ?? Options.Locale,
                ["tenant"] = !string.IsNullOrEmpty(Options.TenantHint) ? Options.TenantHint : (Options.TenantId ?? "")
            };
            if (!string.IsNullOrEmpty(cachedETag))
            {
                dict["cached_etag"] = cachedETag;
            }
            return OgsMiniJson.Serialize(dict);
        }

        private static OgsGameManifestResponse ParseGameManifest(string raw)
        {
            var dict = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "fetchManifest");
            return OgsGameManifestResponse.FromDictionary(dict);
        }

        // --- Touchpoint 2: Identity / Auth / Passkey + Multi-Server Roles ---

        public OgsAuthTokenPair LoginGuest(
            string deviceIdHash,
            string locale = null,
            string captchaProvider = null,
            string captchaToken = null,
            string deviceProof = null,
            string deviceId = null)
        {
            string payload = BuildLoginGuestPayload(deviceIdHash, locale, captchaProvider, captchaToken, deviceProof, deviceId);
            string raw = Bridge.LoginGuestJson(payload);
            var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginGuest"));
            RecordSessionInSecureStorage(pair);
            return pair;
        }

        public async Task<OgsAuthTokenPair> LoginGuestAsync(
            string deviceIdHash,
            string locale = null,
            string captchaProvider = null,
            string captchaToken = null,
            string deviceProof = null,
            string deviceId = null)
        {
            string payload = BuildLoginGuestPayload(deviceIdHash, locale, captchaProvider, captchaToken, deviceProof, deviceId);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "loginGuest",
                payload,
                () => Bridge.LoginGuestJson(payload));
            var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginGuest"));
            RecordSessionInSecureStorage(pair);
            return pair;
        }

        private string BuildLoginGuestPayload(
            string deviceIdHash,
            string locale,
            string captchaProvider = null,
            string captchaToken = null,
            string deviceProof = null,
            string deviceId = null)
        {
            if (string.IsNullOrEmpty(deviceIdHash) || deviceIdHash.Length < 16 || deviceIdHash.Length > 128)
            {
                throw new OgsValidationException("device_id_hash must be between 16 and 128 characters.");
            }
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = Options.TenantId ?? "",
                ["app_id"] = Options.AppId,
                ["device_id_hash"] = deviceIdHash,
                ["locale"] = locale ?? Options.Locale
            };
            if (!string.IsNullOrEmpty(captchaProvider)) dict["captcha_provider"] = captchaProvider;
            if (!string.IsNullOrEmpty(captchaToken)) dict["captcha_token"] = captchaToken;
            if (!string.IsNullOrEmpty(deviceProof)) dict["device_proof"] = deviceProof;
            string resolvedDeviceId = !string.IsNullOrEmpty(deviceId) ? deviceId : Options.DeviceId;
            if (!string.IsNullOrEmpty(resolvedDeviceId)) dict["device_id"] = resolvedDeviceId;
            return OgsMiniJson.Serialize(dict);
        }

        public OgsAuthTokenPair LoginOidc(
            string provider,
            string idToken,
            string nonce = "",
            string deviceProof = null,
            string deviceId = null)
        {
            string payload = BuildLoginOidcPayload(provider, idToken, nonce, deviceProof, deviceId);
            string raw = Bridge.LoginOidcJson(payload);
            var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginOidc"));
            RecordSessionInSecureStorage(pair);
            return pair;
        }

        public async Task<OgsAuthTokenPair> LoginOidcAsync(
            string provider,
            string idToken,
            string nonce = "",
            string deviceProof = null,
            string deviceId = null)
        {
            string payload = BuildLoginOidcPayload(provider, idToken, nonce, deviceProof, deviceId);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "loginOidc",
                payload,
                () => Bridge.LoginOidcJson(payload));
            var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginOidc"));
            RecordSessionInSecureStorage(pair);
            return pair;
        }

        private string BuildLoginOidcPayload(
            string provider,
            string idToken,
            string nonce,
            string deviceProof = null,
            string deviceId = null)
        {
            if (provider != "apple" && provider != "google")
            {
                throw new OgsValidationException("OIDC provider must be 'apple' or 'google'.");
            }
            if (string.IsNullOrEmpty(idToken))
            {
                throw new OgsValidationException("id_token is required.");
            }
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = Options.TenantId ?? "",
                ["app_id"] = Options.AppId,
                ["provider"] = provider,
                ["id_token"] = idToken
            };
            if (!string.IsNullOrEmpty(nonce)) dict["nonce"] = nonce;
            if (!string.IsNullOrEmpty(deviceProof)) dict["device_proof"] = deviceProof;
            string resolvedDeviceId = !string.IsNullOrEmpty(deviceId) ? deviceId : Options.DeviceId;
            if (!string.IsNullOrEmpty(resolvedDeviceId)) dict["device_id"] = resolvedDeviceId;
            return OgsMiniJson.Serialize(dict);
        }

        public OgsAuthTokenPair RefreshToken(string refreshToken = null)
        {
            // Never pass a stale C# mirror token as an override when caller did not pass one;
            // let the native bridge use its own authoritative rotated token store (single owner).
            string payload = BuildRefreshTokenPayload(refreshToken);
            string raw = Bridge.RefreshTokenJson(payload);
            var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "refreshToken"));
            RecordSessionInSecureStorage(pair);
            return pair;
        }

        public Task<OgsAuthTokenPair> RefreshTokenAsync(string refreshToken = null)
        {
            return RefreshCoordinator.RunSingleFlightAsync(async () =>
            {
                string payload = BuildRefreshTokenPayload(refreshToken);
                string raw = await OgsNativeAsyncExecutor.RunAsync(
                    AsyncBridge,
                    "refreshToken",
                    payload,
                    () => Bridge.RefreshTokenJson(payload));
                var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "refreshToken"));
                RecordSessionInSecureStorage(pair);
                return pair;
            });
        }

        // --- Wave 6B Session Lifecycle, 2FA/TOTP, Step-Up, Trusted Device & ALTCHA PoW ---

        private IOgsSecurityNativeBridge RequireSecurityBridge(string methodName)
        {
            if (SecurityBridge == null)
            {
                throw new OgsValidationException($"Native bridge does not implement IOgsSecurityNativeBridge for '{methodName}'.");
            }
            return SecurityBridge;
        }

        public async Task<bool> LogoutAsync(string refreshTokenOverride = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(refreshTokenOverride)) dict["refresh_token"] = refreshTokenOverride;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "logout",
                payload,
                () => RequireSecurityBridge("logout").LogoutJson(payload));
            var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "logout");
            ClearSecureSession();
            return OgsJsonHelpers.GetBool(data, "revoked", true);
        }

        public async Task<Dictionary<string, object>> LogoutAllAsync(string stepUpToken = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(stepUpToken)) dict["step_up_token"] = stepUpToken;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "logoutAll",
                payload,
                () => RequireSecurityBridge("logoutAll").LogoutAllJson(payload));
            var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "logoutAll");
            ClearSecureSession();
            return data;
        }

        public async Task<Dictionary<string, object>> DeleteAccountAsync(string reason = null, string stepUpToken = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(reason)) dict["reason"] = reason;
            if (!string.IsNullOrEmpty(stepUpToken)) dict["step_up_token"] = stepUpToken;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "deleteAccount",
                payload,
                () => RequireSecurityBridge("deleteAccount").DeleteAccountJson(payload));
            var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "deleteAccount");
            ClearSecureSession();
            return data;
        }

        public async Task<Dictionary<string, object>> ListSessionsAsync()
        {
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "listSessions",
                "{}",
                () => RequireSecurityBridge("listSessions").ListSessionsJson("{}"));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "listSessions");
        }

        public async Task<Dictionary<string, object>> EnrollTotpAsync(string issuer = null, string stepUpToken = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(issuer)) dict["issuer"] = issuer;
            if (!string.IsNullOrEmpty(stepUpToken)) dict["step_up_token"] = stepUpToken;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "enrollTotp",
                payload,
                () => RequireSecurityBridge("enrollTotp").EnrollTotpJson(payload));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "enrollTotp");
        }

        public async Task<Dictionary<string, object>> ActivateTotpAsync(string code)
        {
            if (string.IsNullOrWhiteSpace(code) || code.Trim().Length < 6)
                throw new OgsValidationException("6-digit TOTP code is required.");
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal) { ["code"] = code.Trim() });
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "activateTotp",
                payload,
                () => RequireSecurityBridge("activateTotp").ActivateTotpJson(payload));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "activateTotp");
        }

        public async Task<bool> DisableTotpAsync(string stepUpToken)
        {
            if (string.IsNullOrEmpty(stepUpToken)) throw new OgsValidationException("stepUpToken is required.");
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal) { ["step_up_token"] = stepUpToken });
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "disableTotp",
                payload,
                () => RequireSecurityBridge("disableTotp").DisableTotpJson(payload));
            return OgsJsonHelpers.GetBool(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "disableTotp"), "disabled", false);
        }

        public async Task<Dictionary<string, object>> RegenerateRecoveryCodesAsync(string stepUpToken)
        {
            if (string.IsNullOrEmpty(stepUpToken)) throw new OgsValidationException("stepUpToken is required.");
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal) { ["step_up_token"] = stepUpToken });
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "regenerateRecoveryCodes",
                payload,
                () => RequireSecurityBridge("regenerateRecoveryCodes").RegenerateRecoveryCodesJson(payload));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "regenerateRecoveryCodes");
        }

        public async Task<Dictionary<string, object>> VerifyStepUpAsync(string challengeId, string method, string proofCode)
        {
            if (string.IsNullOrEmpty(challengeId)) throw new OgsValidationException("challengeId is required.");
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["challenge_id"] = challengeId,
                ["method"] = method ?? "totp"
            };
            if (string.Equals(method, "recovery_code", StringComparison.Ordinal)) dict["recovery_code"] = proofCode ?? "";
            else dict["code"] = proofCode ?? "";
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "verifyStepUp",
                payload,
                () => RequireSecurityBridge("verifyStepUp").VerifyStepUpJson(payload));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "verifyStepUp");
        }

        public async Task<Dictionary<string, object>> TrustDeviceAsync(string deviceName = null, string stepUpToken = null, int trustDays = 30)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal) { ["trust_days"] = trustDays };
            if (!string.IsNullOrEmpty(Options.DeviceId)) dict["device_id"] = Options.DeviceId;
            if (!string.IsNullOrEmpty(deviceName)) dict["device_name"] = deviceName;
            if (!string.IsNullOrEmpty(stepUpToken)) dict["step_up_token"] = stepUpToken;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "trustDevice",
                payload,
                () => RequireSecurityBridge("trustDevice").TrustDeviceJson(payload));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "trustDevice");
        }

        public async Task<Dictionary<string, object>> ListDevicesAsync()
        {
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "listDevices",
                "{}",
                () => RequireSecurityBridge("listDevices").ListDevicesJson("{}"));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "listDevices");
        }

        public async Task<Dictionary<string, object>> RevokeDeviceAsync(string deviceId, string stepUpToken = null)
        {
            if (string.IsNullOrEmpty(deviceId) || deviceId.Length < 8)
                throw new OgsValidationException("device_id must be at least 8 characters.");
            var dict = new Dictionary<string, object>(StringComparer.Ordinal) { ["device_id"] = deviceId };
            if (!string.IsNullOrEmpty(stepUpToken)) dict["step_up_token"] = stepUpToken;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "revokeDevice",
                payload,
                () => RequireSecurityBridge("revokeDevice").RevokeDeviceJson(payload));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "revokeDevice");
        }

        public async Task<string> SignDeviceProofAsync(string nonce, string tenantId = null, string deviceId = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["nonce"] = nonce ?? "",
                ["tenant_id"] = string.IsNullOrEmpty(tenantId) ? (Options.TenantId ?? "") : tenantId,
                ["device_id"] = string.IsNullOrEmpty(deviceId) ? (Options.DeviceId ?? "") : deviceId
            };
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "signDeviceProof",
                payload,
                () => RequireSecurityBridge("signDeviceProof").SignDeviceProofJson(payload));
            return OgsJsonHelpers.GetRequiredString(
                OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "signDeviceProof"),
                "device_proof",
                "signDeviceProof");
        }

        public async Task<OgsAltchaChallenge> FetchCaptchaChallengeAsync(string action = "login")
        {
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = Options.TenantId ?? "",
                ["action"] = string.IsNullOrEmpty(action) ? "login" : action
            });
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "fetchCaptchaChallenge",
                payload,
                () => RequireSecurityBridge("fetchCaptchaChallenge").FetchCaptchaChallengeJson(payload));
            return OgsAltchaChallenge.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "fetchCaptchaChallenge"));
        }

        public Task<OgsAltchaSolution> SolveAltchaChallengeAsync(OgsAltchaChallenge challenge) =>
            OgsAltchaSolver.SolveAsync(challenge);

        private static string BuildRefreshTokenPayload(string refreshToken)
        {
            if (string.IsNullOrEmpty(refreshToken))
            {
                return "{}";
            }
            if (refreshToken.Length < 16)
            {
                throw new OgsValidationException("refresh_token must be at least 16 characters.");
            }
            return OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["refresh_token"] = refreshToken
            });
        }

        public OgsPasskeyBeginResponse PasskeyRegisterBegin(string label = "")
        {
            string payload = BuildPasskeyRegisterBeginPayload(label);
            string raw = Bridge.PasskeyRegisterBeginJson(payload);
            return OgsPasskeyBeginResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyRegisterBegin"));
        }

        public async Task<OgsPasskeyBeginResponse> PasskeyRegisterBeginAsync(string label = "")
        {
            string payload = BuildPasskeyRegisterBeginPayload(label);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "passkeyRegisterBegin",
                payload,
                () => Bridge.PasskeyRegisterBeginJson(payload));
            return OgsPasskeyBeginResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyRegisterBegin"));
        }

        private static string BuildPasskeyRegisterBeginPayload(string label)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(label)) dict["label"] = label;
            return OgsMiniJson.Serialize(dict);
        }

        public OgsPasskeySummary PasskeyRegisterFinish(OgsPasskeyFinishRequest request)
        {
            string payload = BuildPasskeyFinishPayload(request);
            string raw = Bridge.PasskeyRegisterFinishJson(payload);
            return OgsPasskeySummary.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyRegisterFinish"));
        }

        public async Task<OgsPasskeySummary> PasskeyRegisterFinishAsync(OgsPasskeyFinishRequest request)
        {
            string payload = BuildPasskeyFinishPayload(request);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "passkeyRegisterFinish",
                payload,
                () => Bridge.PasskeyRegisterFinishJson(payload));
            return OgsPasskeySummary.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyRegisterFinish"));
        }

        public OgsPasskeyBeginResponse PasskeyLoginBegin(string username = "")
        {
            string payload = BuildPasskeyLoginBeginPayload(username);
            string raw = Bridge.PasskeyLoginBeginJson(payload);
            return OgsPasskeyBeginResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyLoginBegin"));
        }

        public async Task<OgsPasskeyBeginResponse> PasskeyLoginBeginAsync(string username = "")
        {
            string payload = BuildPasskeyLoginBeginPayload(username);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "passkeyLoginBegin",
                payload,
                () => Bridge.PasskeyLoginBeginJson(payload));
            return OgsPasskeyBeginResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyLoginBegin"));
        }

        private string BuildPasskeyLoginBeginPayload(string username)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = Options.TenantId ?? "",
                ["app_id"] = Options.AppId
            };
            if (!string.IsNullOrEmpty(username)) dict["username"] = username;
            return OgsMiniJson.Serialize(dict);
        }

        public OgsAuthTokenPair PasskeyLoginFinish(OgsPasskeyFinishRequest request)
        {
            string payload = BuildPasskeyFinishPayload(request);
            string raw = Bridge.PasskeyLoginFinishJson(payload);
            var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyLoginFinish"));
            RecordSessionInSecureStorage(pair);
            return pair;
        }

        public async Task<OgsAuthTokenPair> PasskeyLoginFinishAsync(OgsPasskeyFinishRequest request)
        {
            string payload = BuildPasskeyFinishPayload(request);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "passkeyLoginFinish",
                payload,
                () => Bridge.PasskeyLoginFinishJson(payload));
            var pair = OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyLoginFinish"));
            RecordSessionInSecureStorage(pair);
            return pair;
        }

        private string BuildPasskeyFinishPayload(OgsPasskeyFinishRequest request)
        {
            if (request == null) throw new OgsValidationException("Passkey finish request is required.");
            if (string.IsNullOrEmpty(request.challenge_id))
            {
                throw new OgsValidationException("challenge_id is required.");
            }
            if (string.IsNullOrEmpty(request.tenant_id)) request.tenant_id = Options.TenantId;
            if (string.IsNullOrEmpty(request.app_id)) request.app_id = Options.AppId;
            return OgsMiniJson.Serialize(request.ToDictionary());
        }

        public bool UpsertPlayerRole(OgsPlayerRoleReport report)
        {
            string payload = BuildUpsertRolePayload(report);
            string raw = Bridge.UpsertRoleJson(payload);
            var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "upsertRole");
            return OgsJsonHelpers.GetBool(data, "recorded", true);
        }

        public async Task<bool> UpsertPlayerRoleAsync(OgsPlayerRoleReport report)
        {
            string payload = BuildUpsertRolePayload(report);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "upsertRole",
                payload,
                () => Bridge.UpsertRoleJson(payload));
            var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "upsertRole");
            return OgsJsonHelpers.GetBool(data, "recorded", true);
        }

        private string BuildUpsertRolePayload(OgsPlayerRoleReport report)
        {
            if (report == null) throw new OgsValidationException("Player role report is required.");
            if (report.role_level < 0) throw new OgsValidationException("role_level must be >= 0.");
            if (string.IsNullOrEmpty(report.app_id))
            {
                report.app_id = Options.AppId;
            }
            return OgsMiniJson.Serialize(report.ToDictionary());
        }

        // --- Touchpoint 3: Store Billing / Policy-Filtered Checkout Sheet & IAP Verification ---

        public OgsCheckoutSheetResponse GetCheckoutSheet(string skuId, string countryCode, OgsTargetScope scope = null)
        {
            string payload = BuildCheckoutSheetPayload(skuId, countryCode, scope);
            string raw = Bridge.GetCheckoutSheetJson(payload);
            return OgsCheckoutSheetResponse.FromDictionary(
                OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "getCheckoutSheet"),
                Profile.AllowedStoreProviders);
        }

        public async Task<OgsCheckoutSheetResponse> GetCheckoutSheetAsync(string skuId, string countryCode, OgsTargetScope scope = null)
        {
            string payload = BuildCheckoutSheetPayload(skuId, countryCode, scope);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "getCheckoutSheet",
                payload,
                () => Bridge.GetCheckoutSheetJson(payload));
            return OgsCheckoutSheetResponse.FromDictionary(
                OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "getCheckoutSheet"),
                Profile.AllowedStoreProviders);
        }

        private string BuildCheckoutSheetPayload(string skuId, string countryCode, OgsTargetScope scope)
        {
            if (string.IsNullOrEmpty(skuId)) throw new OgsValidationException("sku_id is required.");
            OgsContractValidator.ValidateCountryCode(countryCode);
            OgsContractValidator.ValidateTargetScope(scope);
            var req = new OgsCheckoutSheetRequest
            {
                sku_id = skuId,
                build_profile = Profile.BuildProfile,
                country_code = countryCode,
                target_scope = scope
            };
            return OgsMiniJson.Serialize(req.ToDictionary());
        }

        protected OgsBillingOrderResponse CreateOrderInternal(
            string skuId,
            string provider,
            string idempotencyKey,
            OgsTargetScope scope = null,
            string outOrderNo = "",
            string returnUrl = "")
        {
            string payload = BuildCreateOrderPayload(skuId, provider, idempotencyKey, scope, outOrderNo, returnUrl);
            string raw = Bridge.CreateOrderJson(payload);
            return OgsBillingOrderResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "createOrder"));
        }

        protected async Task<OgsBillingOrderResponse> CreateOrderInternalAsync(
            string skuId,
            string provider,
            string idempotencyKey,
            OgsTargetScope scope = null,
            string outOrderNo = "",
            string returnUrl = "")
        {
            string payload = BuildCreateOrderPayload(skuId, provider, idempotencyKey, scope, outOrderNo, returnUrl);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "createOrder",
                payload,
                () => Bridge.CreateOrderJson(payload));
            return OgsBillingOrderResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "createOrder"));
        }

        private string BuildCreateOrderPayload(
            string skuId,
            string provider,
            string idempotencyKey,
            OgsTargetScope scope,
            string outOrderNo,
            string returnUrl)
        {
            if (string.Equals(Profile.BuildProfile, "STORE_SAFE", StringComparison.Ordinal))
            {
                throw new OgsPolicyException("CreateOrder is forbidden under build profile 'STORE_SAFE'.");
            }
            if (string.IsNullOrEmpty(skuId)) throw new OgsValidationException("sku_id is required.");
            AssertProviderAllowed(provider);
            OgsContractValidator.ValidateIdempotencyKey(idempotencyKey);
            OgsContractValidator.ValidateTargetScope(scope);

            var req = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["sku_id"] = skuId,
                ["build_profile"] = Profile.BuildProfile,
                ["provider"] = provider,
                ["idempotency_key"] = idempotencyKey
            };
            if (scope != null) req["target_scope"] = scope.ToDictionary();
            if (!string.IsNullOrEmpty(outOrderNo)) req["out_order_no"] = outOrderNo;
            if (!string.IsNullOrEmpty(returnUrl)) req["return_url"] = returnUrl;
            return OgsMiniJson.Serialize(req);
        }

        public OgsBillingOrderResponse VerifyIap(OgsIapVerifyRequest request, string idempotencyKey)
        {
            string payload = BuildVerifyIapPayload(request, idempotencyKey);
            string raw = Bridge.VerifyIapJson(payload);
            return OgsBillingOrderResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "verifyIap"));
        }

        public async Task<OgsBillingOrderResponse> VerifyIapAsync(OgsIapVerifyRequest request, string idempotencyKey)
        {
            string payload = BuildVerifyIapPayload(request, idempotencyKey);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "verifyIap",
                payload,
                () => Bridge.VerifyIapJson(payload));
            return OgsBillingOrderResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "verifyIap"));
        }

        private string BuildVerifyIapPayload(OgsIapVerifyRequest request, string idempotencyKey)
        {
            if (request == null) throw new OgsValidationException("IAP verify request is required.");
            AssertProviderAllowed(request.provider);
            OgsContractValidator.ValidateIdempotencyKey(idempotencyKey);
            OgsContractValidator.ValidateTargetScope(request.target_scope);
            var req = request.ToDictionary();
            req["idempotency_key"] = idempotencyKey;
            return OgsMiniJson.Serialize(req);
        }

        // --- Touchpoint 4: Rewarded Ads SSV Intent ---

        public OgsAdIntentResponse CreateAdIntent(string placementId, OgsTargetScope scope = null)
        {
            string payload = BuildAdIntentPayload(placementId, scope);
            string raw = Bridge.CreateAdIntentJson(payload);
            return OgsAdIntentResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "createAdIntent"));
        }

        public async Task<OgsAdIntentResponse> CreateAdIntentAsync(string placementId, OgsTargetScope scope = null)
        {
            string payload = BuildAdIntentPayload(placementId, scope);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "createAdIntent",
                payload,
                () => Bridge.CreateAdIntentJson(payload));
            return OgsAdIntentResponse.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "createAdIntent"));
        }

        private static string BuildAdIntentPayload(string placementId, OgsTargetScope scope)
        {
            if (string.IsNullOrEmpty(placementId))
            {
                throw new OgsValidationException("placement_id is required.");
            }
            OgsContractValidator.ValidateTargetScope(scope);
            var req = new OgsAdIntentRequest
            {
                placement_id = placementId,
                target_scope = scope
            };
            return OgsMiniJson.Serialize(req.ToDictionary());
        }
    }
}
