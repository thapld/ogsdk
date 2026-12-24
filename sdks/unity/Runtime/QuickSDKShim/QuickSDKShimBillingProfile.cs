#if OGS_PROFILE_QUICKSDK_SHIM
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using UnityEngine;

namespace OgsStudio.Sdk.QuickSDKShim
{
    internal static class QuickSDKShimNativeRegistrar
    {
        private static int _registered;

#if UNITY_IOS && !UNITY_EDITOR
        [DllImport("__Internal")]
        private static extern bool ogsdk_ios_register_quicksdk_shim_profile();
#endif

        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
        internal static void EnsureNativeProfileRegistered()
        {
            if (Interlocked.Exchange(ref _registered, 1) != 0)
            {
                return;
            }
#if UNITY_IOS && !UNITY_EDITOR
            ogsdk_ios_register_quicksdk_shim_profile();
#endif
        }
    }

    public sealed class QuickSDKShimBillingProfile : IOgsBillingProfile, IOgsOtaProfile
    {
        public QuickSDKShimBillingProfile()
        {
            QuickSDKShimNativeRegistrar.EnsureNativeProfileRegistered();
        }
        public string BuildProfile => "QUICKSDK_SHIM";
        public string[] AllowedStoreProviders => new[]
        {
            "APPLE_IAP", "GOOGLE_IAP", "VNPAY", "MOMO", "VIETQR", "OGS_PLATFORM_COIN"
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
    public sealed class QuickSdkCheckUserRequest
    {
        public string uid = "";
        public string token = "";
        public string product_code = "";
    }

    [Serializable]
    public sealed class QuickSdkUserData
    {
        public string uid = "";
        public bool isGuest = false;
        public int age = 0;
    }

    [Serializable]
    public sealed class QuickSdkCheckUserResponse
    {
        public bool status = false;
        public string message = "";
        public QuickSdkUserData data;

        public static QuickSdkCheckUserResponse FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("QuickSDK checkUserInfo response is null.");
            var dataObj = OgsJsonHelpers.GetObject(dict, "data");
            return new QuickSdkCheckUserResponse
            {
                status = OgsJsonHelpers.GetBool(dict, "status", false),
                message = OgsJsonHelpers.GetString(dict, "message", ""),
                data = dataObj != null
                    ? new QuickSdkUserData
                    {
                        uid = OgsJsonHelpers.GetString(dataObj, "uid", ""),
                        isGuest = OgsJsonHelpers.GetBool(dataObj, "isGuest", false),
                        age = OgsJsonHelpers.GetInt(dataObj, "age", 0)
                    }
                    : null
            };
        }
    }

    public sealed class QuickSDKShimClient : OgsClient
    {
        public QuickSDKShimClient(
            OgsInitOptions options,
            IOgsNativeBridge bridge = null,
            IOtaStateStore otaStateStore = null)
            : base(options, new QuickSDKShimBillingProfile(), bridge, otaStateStore)
        {
        }

        public QuickSdkCheckUserResponse CheckUserInfo(string uid, string token, string productCode = "")
        {
            QuickSDKShimNativeRegistrar.EnsureNativeProfileRegistered();
            if (string.IsNullOrEmpty(uid) || string.IsNullOrEmpty(token))
            {
                throw new OgsValidationException("uid and token are required for QuickSDK checkUserInfo.");
            }
            var payload = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["uid"] = uid,
                ["token"] = token,
                ["product_code"] = productCode ?? ""
            };
            string raw = InvokeProfileMethodRaw("checkUserInfo", payload);
            return QuickSdkCheckUserResponse.FromDictionary(
                OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "checkUserInfo"));
        }

        public async Task<QuickSdkCheckUserResponse> CheckUserInfoAsync(string uid, string token, string productCode = "")
        {
            QuickSDKShimNativeRegistrar.EnsureNativeProfileRegistered();
            if (string.IsNullOrEmpty(uid) || string.IsNullOrEmpty(token))
            {
                throw new OgsValidationException("uid and token are required for QuickSDK checkUserInfo.");
            }
            var payload = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["uid"] = uid,
                ["token"] = token,
                ["product_code"] = productCode ?? ""
            };
            string raw = await InvokeProfileMethodRawAsync("checkUserInfo", payload);
            return QuickSdkCheckUserResponse.FromDictionary(
                OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "checkUserInfo"));
        }
    }
}
#endif
