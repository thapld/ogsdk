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
        protected IOgsNativeBridge Bridge { get; }
        protected IOgsAsyncNativeBridge AsyncBridge { get; }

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

            string initPayload = OgsMiniJson.Serialize(options.ToBridgeDictionary(profile.BuildProfile));
            string initResp = Bridge.InitializeJson(initPayload);
            if (!string.IsNullOrWhiteSpace(initResp))
            {
                OgsJsonHelpers.UnwrapNativeEnvelope(initResp, "initialize");
            }

            Ota = new OgsOtaClient(options, profile, Bridge, otaStateStore);
            RewardedAds = new OgsRewardedAdMediationRegistry();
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
            return cfg;
        }

        public OgsGameManifestResponse FetchManifest(string gameSlug, string locale = null)
        {
            OgsContractValidator.ValidateGameSlug(gameSlug);
            string payload = BuildFetchManifestPayload(gameSlug, locale);
            string raw = Bridge.FetchManifestJson(payload);
            return ParseGameManifest(raw);
        }

        public async Task<OgsGameManifestResponse> FetchManifestAsync(string gameSlug, string locale = null)
        {
            OgsContractValidator.ValidateGameSlug(gameSlug);
            string payload = BuildFetchManifestPayload(gameSlug, locale);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "fetchManifest",
                payload,
                () => Bridge.FetchManifestJson(payload));
            return ParseGameManifest(raw);
        }

        private string BuildFetchManifestPayload(string gameSlug, string locale)
        {
            return OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["game_slug"] = gameSlug,
                ["locale"] = locale ?? Options.Locale,
                ["tenant"] = !string.IsNullOrEmpty(Options.TenantHint) ? Options.TenantHint : (Options.TenantId ?? "")
            });
        }

        private static OgsGameManifestResponse ParseGameManifest(string raw)
        {
            var dict = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "fetchManifest");
            return OgsGameManifestResponse.FromDictionary(dict);
        }

        // --- Touchpoint 2: Identity / Auth / Passkey + Multi-Server Roles ---

        public OgsAuthTokenPair LoginGuest(string deviceIdHash, string locale = null)
        {
            string payload = BuildLoginGuestPayload(deviceIdHash, locale);
            string raw = Bridge.LoginGuestJson(payload);
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginGuest"));
        }

        public async Task<OgsAuthTokenPair> LoginGuestAsync(string deviceIdHash, string locale = null)
        {
            string payload = BuildLoginGuestPayload(deviceIdHash, locale);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "loginGuest",
                payload,
                () => Bridge.LoginGuestJson(payload));
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginGuest"));
        }

        private string BuildLoginGuestPayload(string deviceIdHash, string locale)
        {
            if (string.IsNullOrEmpty(deviceIdHash) || deviceIdHash.Length < 16 || deviceIdHash.Length > 128)
            {
                throw new OgsValidationException("device_id_hash must be between 16 and 128 characters.");
            }
            return OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = Options.TenantId ?? "",
                ["app_id"] = Options.AppId,
                ["device_id_hash"] = deviceIdHash,
                ["locale"] = locale ?? Options.Locale
            });
        }

        public OgsAuthTokenPair LoginOidc(string provider, string idToken, string nonce = "")
        {
            string payload = BuildLoginOidcPayload(provider, idToken, nonce);
            string raw = Bridge.LoginOidcJson(payload);
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginOidc"));
        }

        public async Task<OgsAuthTokenPair> LoginOidcAsync(string provider, string idToken, string nonce = "")
        {
            string payload = BuildLoginOidcPayload(provider, idToken, nonce);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "loginOidc",
                payload,
                () => Bridge.LoginOidcJson(payload));
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginOidc"));
        }

        private string BuildLoginOidcPayload(string provider, string idToken, string nonce)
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
            return OgsMiniJson.Serialize(dict);
        }

        public OgsAuthTokenPair RefreshToken(string refreshToken)
        {
            string payload = BuildRefreshTokenPayload(refreshToken);
            string raw = Bridge.RefreshTokenJson(payload);
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "refreshToken"));
        }

        public async Task<OgsAuthTokenPair> RefreshTokenAsync(string refreshToken)
        {
            string payload = BuildRefreshTokenPayload(refreshToken);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "refreshToken",
                payload,
                () => Bridge.RefreshTokenJson(payload));
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "refreshToken"));
        }

        private static string BuildRefreshTokenPayload(string refreshToken)
        {
            if (string.IsNullOrEmpty(refreshToken) || refreshToken.Length < 16)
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
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyLoginFinish"));
        }

        public async Task<OgsAuthTokenPair> PasskeyLoginFinishAsync(OgsPasskeyFinishRequest request)
        {
            string payload = BuildPasskeyFinishPayload(request);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                AsyncBridge,
                "passkeyLoginFinish",
                payload,
                () => Bridge.PasskeyLoginFinishJson(payload));
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "passkeyLoginFinish"));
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
