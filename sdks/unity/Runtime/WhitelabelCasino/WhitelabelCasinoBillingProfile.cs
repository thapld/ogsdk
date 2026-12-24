#if OGS_PROFILE_WHITELABEL_CASINO
using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using UnityEngine;

namespace OgsStudio.Sdk.WhitelabelCasino
{
    internal static class WhitelabelCasinoNativeRegistrar
    {
        private static int _registered;

#if UNITY_IOS && !UNITY_EDITOR
        [DllImport("__Internal")]
        private static extern bool ogsdk_ios_register_whitelabel_casino_profile();
#endif

        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
        internal static void EnsureNativeProfileRegistered()
        {
            if (Interlocked.Exchange(ref _registered, 1) != 0)
            {
                return;
            }
#if UNITY_IOS && !UNITY_EDITOR
            ogsdk_ios_register_whitelabel_casino_profile();
#endif
        }
    }

    public sealed class WhitelabelCasinoBillingProfile : IOgsBillingProfile, IOgsOtaProfile
    {
        public WhitelabelCasinoBillingProfile()
        {
            WhitelabelCasinoNativeRegistrar.EnsureNativeProfileRegistered();
        }
        public string BuildProfile => "WHITELABEL_CASINO";
        public string[] AllowedStoreProviders => new[]
        {
            "EXTERNAL_SEAMLESS", "USDT", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN"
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
    public sealed class WhitelabelOrderRequest
    {
        public string sku_id = "";
        public string provider = "";
        public OgsTargetScope target_scope;
    }

    public sealed class WhitelabelCasinoClient : OgsClient
    {
        public WhitelabelCasinoClient(
            OgsInitOptions options,
            IOgsNativeBridge bridge = null,
            IOtaStateStore otaStateStore = null)
            : base(options, new WhitelabelCasinoBillingProfile(), bridge, otaStateStore)
        {
        }

        public OgsBillingOrderResponse CreateOrder(WhitelabelOrderRequest request, string idempotencyKey)
        {
            WhitelabelCasinoNativeRegistrar.EnsureNativeProfileRegistered();
            if (request == null) throw new OgsValidationException("Order request is required.");
            return CreateOrderInternal(
                request.sku_id,
                request.provider,
                idempotencyKey,
                request.target_scope);
        }

        public Task<OgsBillingOrderResponse> CreateOrderAsync(WhitelabelOrderRequest request, string idempotencyKey)
        {
            WhitelabelCasinoNativeRegistrar.EnsureNativeProfileRegistered();
            if (request == null) throw new OgsValidationException("Order request is required.");
            return CreateOrderInternalAsync(
                request.sku_id,
                request.provider,
                idempotencyKey,
                request.target_scope);
        }
    }
}
#endif
