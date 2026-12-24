#if OGS_PROFILE_WEB_PORTAL_MINIAPP
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using UnityEngine;

namespace OgsStudio.Sdk.WebPortalMiniApp
{
    internal static class WebPortalMiniAppNativeRegistrar
    {
        private static int _registered;

#if UNITY_IOS && !UNITY_EDITOR
        [DllImport("__Internal")]
        private static extern bool ogsdk_ios_register_web_portal_miniapp_profile();
#endif

        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
        internal static void EnsureNativeProfileRegistered()
        {
            if (Interlocked.Exchange(ref _registered, 1) != 0)
            {
                return;
            }
#if UNITY_IOS && !UNITY_EDITOR
            ogsdk_ios_register_web_portal_miniapp_profile();
#endif
        }
    }

    public sealed class WebPortalMiniAppBillingProfile : IOgsBillingProfile, IOgsOtaProfile
    {
        public WebPortalMiniAppBillingProfile()
        {
            WebPortalMiniAppNativeRegistrar.EnsureNativeProfileRegistered();
        }
        public string BuildProfile => "WEB_PORTAL_MINIAPP";
        public string[] AllowedStoreProviders => new[]
        {
            "VNPAY", "MOMO", "VIETQR", "STRIPE", "USDT", "SCRATCH_CARD", "OGS_PLATFORM_COIN"
        };
        public string[] AllowedOtaBundleTypes => new[]
        {
            OgsOtaBundleTypes.WebBundleZip,
            OgsOtaBundleTypes.UnityAddressables,
            OgsOtaBundleTypes.CocosManifest,
            OgsOtaBundleTypes.RnJsBundle,
            OgsOtaBundleTypes.AssetPackZip,
            "DIRECT_APK"
        };
    }

    [Serializable]
    public sealed class CreateCheckoutOrderRequest
    {
        public string sku_id = "";
        public string provider = "";
        public OgsTargetScope target_scope;
        public string out_order_no = "";
        public string return_url = "";
    }

    [Serializable]
    public sealed class TelegramMiniAppLoginRequest
    {
        public string init_data = "";
        public string start_param = "";
    }

    public sealed class WebPortalMiniAppClient : OgsClient
    {
        public WebPortalMiniAppClient(
            OgsInitOptions options,
            IOgsNativeBridge bridge = null,
            IOtaStateStore otaStateStore = null)
            : base(options, new WebPortalMiniAppBillingProfile(), bridge, otaStateStore)
        {
        }

        public OgsAuthTokenPair LoginTelegramMiniApp(string initData, string startParam = "")
        {
            WebPortalMiniAppNativeRegistrar.EnsureNativeProfileRegistered();
            if (string.IsNullOrEmpty(initData))
            {
                throw new OgsValidationException("init_data is required.");
            }
            var payload = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = Options.TenantId ?? "",
                ["app_id"] = Options.AppId,
                ["init_data"] = initData,
                ["start_param"] = startParam ?? ""
            };
            string raw = InvokeProfileMethodRaw("loginTelegramMiniApp", payload);
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginTelegramMiniApp"));
        }

        public async Task<OgsAuthTokenPair> LoginTelegramMiniAppAsync(string initData, string startParam = "")
        {
            WebPortalMiniAppNativeRegistrar.EnsureNativeProfileRegistered();
            if (string.IsNullOrEmpty(initData))
            {
                throw new OgsValidationException("init_data is required.");
            }
            var payload = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = Options.TenantId ?? "",
                ["app_id"] = Options.AppId,
                ["init_data"] = initData,
                ["start_param"] = startParam ?? ""
            };
            string raw = await InvokeProfileMethodRawAsync("loginTelegramMiniApp", payload);
            return OgsAuthTokenPair.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "loginTelegramMiniApp"));
        }

        public OgsBillingOrderResponse CreateCheckoutOrder(CreateCheckoutOrderRequest request, string idempotencyKey)
        {
            if (request == null) throw new OgsValidationException("Order request is required.");
            return CreateOrderInternal(
                request.sku_id,
                request.provider,
                idempotencyKey,
                request.target_scope,
                request.out_order_no,
                request.return_url);
        }

        public Task<OgsBillingOrderResponse> CreateCheckoutOrderAsync(CreateCheckoutOrderRequest request, string idempotencyKey)
        {
            if (request == null) throw new OgsValidationException("Order request is required.");
            return CreateOrderInternalAsync(
                request.sku_id,
                request.provider,
                idempotencyKey,
                request.target_scope,
                request.out_order_no,
                request.return_url);
        }
    }
}
#endif
