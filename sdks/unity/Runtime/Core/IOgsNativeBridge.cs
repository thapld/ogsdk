using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using UnityEngine;

namespace OgsStudio.Sdk
{
    /// <summary>
    /// Canonical thin native platform bridge synchronized 1:1 with:
    /// - Android: com.ogsstudio.sdk.OgsUnityBridge (@JvmStatic)
    /// - iOS: @_cdecl("ogsdk_ios_*") + ogsdk_ios_free_string
    /// - WebGL: Plugins/WebGL/OgsWebGLBridge.jslib (async Promise/SendMessage bridge)
    ///
    /// Every method accepts a single UTF-8 JSON string and returns a canonical JSON envelope:
    /// { "ok": true, "data": ... } or { "ok": false, "error": { "code": "...", "message": "..." } }.
    /// </summary>
    public interface IOgsNativeBridge
    {
        string InitializeJson(string requestJson);
        string LoginGuestJson(string requestJson);
        string LoginOidcJson(string requestJson);
        string RefreshTokenJson(string requestJson);
        string FetchManifestJson(string requestJson);
        string FetchRuntimeConfigJson(string requestJson);
        string UpsertRoleJson(string requestJson);
        string GetCheckoutSheetJson(string requestJson);
        string CreateOrderJson(string requestJson);
        string VerifyIapJson(string requestJson);
        string CreateAdIntentJson(string requestJson);
        string PasskeyRegisterBeginJson(string requestJson);
        string PasskeyRegisterFinishJson(string requestJson);
        string PasskeyLoginBeginJson(string requestJson);
        string PasskeyLoginFinishJson(string requestJson);
        string OtaCheckForUpdateJson(string requestJson);
        string OtaDownloadUpdateJson(string requestJson);
        string OtaApplyUpdateJson(string requestJson);
        string OtaMarkReadyJson(string requestJson);
        string OtaSetApplyBlockedJson(string requestJson);
        string OtaReportTelemetryJson(string requestJson);
        string InvokeProfileMethodJson(string requestJson);
    }

    /// <summary>
    /// Asynchronous bridge extension implemented by WebGL (and optional async host bridges)
    /// so browser Promises resolve via request-id SendMessage callbacks without blocking.
    /// </summary>
    public interface IOgsAsyncNativeBridge
    {
        Task<string> InvokeAsync(string methodName, string payloadJson);
    }

    /// <summary>
    /// Security helper enforcing fail-closed STORE_SAFE method allowlisting before crossing
    /// any native or WebGL bridge boundary.
    /// </summary>
    public static class OgsNativeBridgeSecurity
    {
        private static readonly HashSet<string> StoreSafeAllowedMethods = new HashSet<string>(StringComparer.Ordinal)
        {
            "initialize",
            "fetchRuntimeConfig",
            "fetchManifest",
            "loginGuest",
            "loginOidc",
            "refreshToken",
            "upsertRole",
            "getCheckoutSheet",
            "verifyIap",
            "createAdIntent",
            "passkeyRegisterBegin",
            "passkeyRegisterFinish",
            "passkeyLoginBegin",
            "passkeyLoginFinish",
            "otaCheckForUpdate",
            "otaDownloadUpdate",
            "otaApplyUpdate",
            "otaMarkReady",
            "otaSetApplyBlocked",
            "otaReportTelemetry"
        };

        private static readonly HashSet<string> ForbiddenReservedMethodNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "__proto__",
            "constructor",
            "prototype",
            "toString",
            "valueOf",
            "hasOwnProperty",
            "eval",
            "Function"
        };

        public static bool IsStoreSafeMethodAllowed(string methodName)
        {
            return !string.IsNullOrEmpty(methodName) && StoreSafeAllowedMethods.Contains(methodName);
        }

        public static void AssertProfileMethodAllowed(string buildProfile, string methodName)
        {
            if (string.IsNullOrEmpty(methodName) || ForbiddenReservedMethodNames.Contains(methodName))
            {
                throw new OgsPolicyException(
                    $"Bridge method '{methodName}' is forbidden.");
            }
            if (string.IsNullOrEmpty(buildProfile)
                || string.Equals(buildProfile, "STORE_SAFE", StringComparison.Ordinal))
            {
                if (!StoreSafeAllowedMethods.Contains(methodName))
                {
                    throw new OgsPolicyException(
                        $"Profile method '{methodName}' is forbidden under build profile 'STORE_SAFE'.");
                }
            }
        }
    }

#if UNITY_IOS && !UNITY_EDITOR
    internal sealed class OgsIosNativeBridge : IOgsNativeBridge
    {
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_initialize(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_login_guest(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_login_oidc(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_refresh_token(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_fetch_manifest(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_fetch_runtime_config(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_upsert_role(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_get_checkout_sheet(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_create_order(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_verify_iap(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_create_ad_intent(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_passkey_register_begin(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_passkey_register_finish(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_passkey_login_begin(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_passkey_login_finish(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_ota_check_for_update(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_ota_download_update(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_ota_apply_update(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_ota_mark_ready(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_ota_set_apply_blocked(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_ota_report_telemetry(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_invoke_profile_method(string requestJson);
        [DllImport("__Internal")] private static extern void ogsdk_ios_free_string(IntPtr ptr);

        private static string ConsumeOwnedUtf8String(IntPtr ptr)
        {
            if (ptr == IntPtr.Zero)
            {
                return "";
            }
            try
            {
                int length = 0;
                while (Marshal.ReadByte(ptr, length) != 0)
                {
                    length++;
                }
                if (length == 0)
                {
                    return "";
                }
                byte[] buffer = new byte[length];
                Marshal.Copy(ptr, buffer, 0, length);
                return Encoding.UTF8.GetString(buffer);
            }
            finally
            {
                ogsdk_ios_free_string(ptr);
            }
        }

        public string InitializeJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_initialize(requestJson ?? "{}"));
        public string LoginGuestJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_login_guest(requestJson ?? "{}"));
        public string LoginOidcJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_login_oidc(requestJson ?? "{}"));
        public string RefreshTokenJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_refresh_token(requestJson ?? "{}"));
        public string FetchManifestJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_fetch_manifest(requestJson ?? "{}"));
        public string FetchRuntimeConfigJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_fetch_runtime_config(requestJson ?? "{}"));
        public string UpsertRoleJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_upsert_role(requestJson ?? "{}"));
        public string GetCheckoutSheetJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_get_checkout_sheet(requestJson ?? "{}"));
        public string CreateOrderJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_create_order(requestJson ?? "{}"));
        public string VerifyIapJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_verify_iap(requestJson ?? "{}"));
        public string CreateAdIntentJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_create_ad_intent(requestJson ?? "{}"));
        public string PasskeyRegisterBeginJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_passkey_register_begin(requestJson ?? "{}"));
        public string PasskeyRegisterFinishJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_passkey_register_finish(requestJson ?? "{}"));
        public string PasskeyLoginBeginJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_passkey_login_begin(requestJson ?? "{}"));
        public string PasskeyLoginFinishJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_passkey_login_finish(requestJson ?? "{}"));
        public string OtaCheckForUpdateJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_ota_check_for_update(requestJson ?? "{}"));
        public string OtaDownloadUpdateJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_ota_download_update(requestJson ?? "{}"));
        public string OtaApplyUpdateJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_ota_apply_update(requestJson ?? "{}"));
        public string OtaMarkReadyJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_ota_mark_ready(requestJson ?? "{}"));
        public string OtaSetApplyBlockedJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_ota_set_apply_blocked(requestJson ?? "{}"));
        public string OtaReportTelemetryJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_ota_report_telemetry(requestJson ?? "{}"));
        public string InvokeProfileMethodJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_invoke_profile_method(requestJson ?? "{}"));
    }
#endif

#if UNITY_ANDROID && !UNITY_EDITOR
    internal sealed class OgsAndroidNativeBridge : IOgsNativeBridge
    {
        private const string BridgeClassName = "com.ogsstudio.sdk.OgsUnityBridge";

        public string InitializeJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            try
            {
                using var unityPlayer = new AndroidJavaClass("com.unity3d.player.UnityPlayer");
                using var currentActivity = unityPlayer.GetStatic<AndroidJavaObject>("currentActivity");
                if (currentActivity != null)
                {
                    using var appCtx = currentActivity.Call<AndroidJavaObject>("getApplicationContext");
                    if (appCtx != null)
                    {
                        cls.CallStatic("setApplicationContext", appCtx);
                    }
                }
            }
            catch (Exception)
            {
                // Native OgsUnityBridge also attempts UnityPlayer reflection fallback when context is unavailable.
            }
            return cls.CallStatic<string>("initializeFromJson", requestJson ?? "{}");
        }

        public string LoginGuestJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("loginGuestJson", requestJson ?? "{}");
        }

        public string LoginOidcJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("loginOidcJson", requestJson ?? "{}");
        }

        public string RefreshTokenJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("refreshTokenJson", requestJson ?? "{}");
        }

        public string FetchManifestJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("fetchManifestJson", requestJson ?? "{}");
        }

        public string FetchRuntimeConfigJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("fetchRuntimeConfigJson", requestJson ?? "{}");
        }

        public string UpsertRoleJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("upsertRoleJson", requestJson ?? "{}");
        }

        public string GetCheckoutSheetJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("getCheckoutSheetJson", requestJson ?? "{}");
        }

        public string CreateOrderJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("createOrderJson", requestJson ?? "{}");
        }

        public string VerifyIapJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("verifyIapJson", requestJson ?? "{}");
        }

        public string CreateAdIntentJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("createAdIntentJson", requestJson ?? "{}");
        }

        public string PasskeyRegisterBeginJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("passkeyRegisterBeginJson", requestJson ?? "{}");
        }

        public string PasskeyRegisterFinishJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("passkeyRegisterFinishJson", requestJson ?? "{}");
        }

        public string PasskeyLoginBeginJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("passkeyLoginBeginJson", requestJson ?? "{}");
        }

        public string PasskeyLoginFinishJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("passkeyLoginFinishJson", requestJson ?? "{}");
        }

        public string OtaCheckForUpdateJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("otaCheckForUpdateJson", requestJson ?? "{}");
        }

        public string OtaDownloadUpdateJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("otaDownloadUpdateJson", requestJson ?? "{}");
        }

        public string OtaApplyUpdateJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("otaApplyUpdateJson", requestJson ?? "{}");
        }

        public string OtaMarkReadyJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("otaMarkReadyJson", requestJson ?? "{}");
        }

        public string OtaSetApplyBlockedJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("otaSetApplyBlockedJson", requestJson ?? "{}");
        }

        public string OtaReportTelemetryJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("otaReportTelemetryJson", requestJson ?? "{}");
        }

        public string InvokeProfileMethodJson(string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>("invokeProfileMethodJson", requestJson ?? "{}");
        }
    }
#endif

    /// <summary>
    /// Request-id callback dispatcher matching OgsWebGL_InvokeAsync SendMessage callbacks.
    /// Safe for both WebGL runtime and deterministic Editor unit tests.
    /// </summary>
    /// <summary>
    /// Scoped native async executor:
    /// - On WebGL (or when an IOgsAsyncNativeBridge is active): awaits the bridge Task directly without
    ///   Task.Run or ConfigureAwait(false), keeping all continuations on Unity's main SynchronizationContext.
    /// - On Android (UNITY_ANDROID && !UNITY_EDITOR): runs ONLY the raw blocking JNI call on a worker thread
    ///   wrapped with AndroidJNI.AttachCurrentThread() / AndroidJNI.DetachCurrentThread(), returning to the
    ///   caller's SynchronizationContext before any PlayerPrefs/watchdog/rollback work runs.
    /// - On iOS (UNITY_IOS && !UNITY_EDITOR): runs ONLY the raw blocking P/Invoke call on a worker thread,
    ///   returning to the caller's SynchronizationContext.
    /// </summary>
    internal static class OgsNativeAsyncExecutor
    {
        public static Task<string> RunAsync(
            IOgsAsyncNativeBridge asyncBridge,
            string asyncMethodName,
            string payloadJson,
            Func<string> blockingCall)
        {
            if (asyncBridge != null)
            {
                return asyncBridge.InvokeAsync(asyncMethodName, payloadJson);
            }
#if UNITY_WEBGL && !UNITY_EDITOR
            return Task.FromResult(blockingCall());
#elif UNITY_ANDROID && !UNITY_EDITOR
            return Task.Run(() =>
            {
                bool attached = AndroidJNI.AttachCurrentThread() >= 0;
                try
                {
                    return blockingCall();
                }
                finally
                {
                    if (attached)
                    {
                        AndroidJNI.DetachCurrentThread();
                    }
                }
            });
#else
            return Task.Run(blockingCall);
#endif
        }
    }

    public static class OgsWebGlCallbackDispatcher
    {
        public const string DefaultGameObjectName = "__OGSDK_WebGL_Bridge__";
        public const string DefaultCallbackMethod = "OnOgsWebGLCallback";

        private static long _sequence;
        private static readonly ConcurrentDictionary<string, TaskCompletionSource<string>> Pending =
            new ConcurrentDictionary<string, TaskCompletionSource<string>>(StringComparer.Ordinal);

        public static string Register(out Task<string> task)
        {
            long id = Interlocked.Increment(ref _sequence);
            string requestId = "ogs_req_" + id;
#if UNITY_WEBGL && !UNITY_EDITOR
            var tcs = new TaskCompletionSource<string>();
#else
            var tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
#endif
            Pending[requestId] = tcs;
            task = tcs.Task;
            return requestId;
        }

        public static bool HandleCallbackJson(string responseJson)
        {
            if (string.IsNullOrEmpty(responseJson))
            {
                return false;
            }
            var dict = OgsMiniJson.DeserializeObject(responseJson);
            string requestId = OgsJsonHelpers.GetString(dict, "request_id", "");
            if (string.IsNullOrEmpty(requestId))
            {
                return false;
            }
            if (Pending.TryRemove(requestId, out var tcs))
            {
                tcs.TrySetResult(responseJson);
                return true;
            }
            return false;
        }

        public static void FailPending(string requestId, Exception error)
        {
            if (!string.IsNullOrEmpty(requestId) && Pending.TryRemove(requestId, out var tcs))
            {
                tcs.TrySetException(error);
            }
        }
    }

    internal sealed class OgsWebGlCallbackReceiver : MonoBehaviour
    {
        private static OgsWebGlCallbackReceiver _instance;

        public static string EnsureInitialized()
        {
            if (_instance == null)
            {
                var go = new GameObject(OgsWebGlCallbackDispatcher.DefaultGameObjectName);
                DontDestroyOnLoad(go);
                _instance = go.AddComponent<OgsWebGlCallbackReceiver>();
            }
            return _instance.gameObject.name;
        }

        public void OnOgsWebGLCallback(string responseJson)
        {
            OgsWebGlCallbackDispatcher.HandleCallbackJson(responseJson);
        }
    }

#if UNITY_WEBGL && !UNITY_EDITOR
    internal sealed class OgsWebGlNativeBridge : IOgsNativeBridge, IOgsAsyncNativeBridge
    {
        [DllImport("__Internal")] private static extern string OgsWebGL_Init(string initOptionsJson);
        [DllImport("__Internal")] private static extern void OgsWebGL_InvokeAsync(
            string requestId,
            string method,
            string payloadJson,
            string gameObjectName,
            string callbackMethod);
        [DllImport("__Internal")] private static extern string OgsWebGL_OtaMarkReady(string requestJson);
        [DllImport("__Internal")] private static extern string OgsWebGL_OtaSetApplyBlocked(string requestJson);

        public string InitializeJson(string requestJson)
        {
            OgsWebGlCallbackReceiver.EnsureInitialized();
            return OgsWebGL_Init(requestJson ?? "{}");
        }

        public Task<string> InvokeAsync(string methodName, string payloadJson)
        {
            string goName = OgsWebGlCallbackReceiver.EnsureInitialized();
            string requestId = OgsWebGlCallbackDispatcher.Register(out Task<string> task);
            try
            {
                OgsWebGL_InvokeAsync(
                    requestId,
                    methodName ?? "",
                    payloadJson ?? "{}",
                    goName,
                    OgsWebGlCallbackDispatcher.DefaultCallbackMethod);
            }
            catch (Exception ex)
            {
                OgsWebGlCallbackDispatcher.FailPending(requestId, ex);
            }
            return task;
        }

        public string OtaMarkReadyJson(string requestJson) => OgsWebGL_OtaMarkReady(requestJson ?? "{}");
        public string OtaSetApplyBlockedJson(string requestJson) => OgsWebGL_OtaSetApplyBlocked(requestJson ?? "{}");

        private static string ThrowAsyncRequired(string method)
        {
            throw new OgsSdkException(
                "OGS_WEBGL_ASYNC_REQUIRED",
                $"WebGL method '{method}' is asynchronous (browser Promise) and cannot block the main thread. Use the *Async method or IOgsAsyncNativeBridge.InvokeAsync.");
        }

        public string LoginGuestJson(string requestJson) => ThrowAsyncRequired("loginGuest");
        public string LoginOidcJson(string requestJson) => ThrowAsyncRequired("loginOidc");
        public string RefreshTokenJson(string requestJson) => ThrowAsyncRequired("refreshToken");
        public string FetchManifestJson(string requestJson) => ThrowAsyncRequired("fetchManifest");
        public string FetchRuntimeConfigJson(string requestJson) => ThrowAsyncRequired("fetchRuntimeConfig");
        public string UpsertRoleJson(string requestJson) => ThrowAsyncRequired("upsertRole");
        public string GetCheckoutSheetJson(string requestJson) => ThrowAsyncRequired("getCheckoutSheet");
        public string CreateOrderJson(string requestJson) => ThrowAsyncRequired("createOrder");
        public string VerifyIapJson(string requestJson) => ThrowAsyncRequired("verifyIap");
        public string CreateAdIntentJson(string requestJson) => ThrowAsyncRequired("createAdIntent");
        public string PasskeyRegisterBeginJson(string requestJson) => ThrowAsyncRequired("passkeyRegisterBegin");
        public string PasskeyRegisterFinishJson(string requestJson) => ThrowAsyncRequired("passkeyRegisterFinish");
        public string PasskeyLoginBeginJson(string requestJson) => ThrowAsyncRequired("passkeyLoginBegin");
        public string PasskeyLoginFinishJson(string requestJson) => ThrowAsyncRequired("passkeyLoginFinish");
        public string OtaCheckForUpdateJson(string requestJson) => ThrowAsyncRequired("otaCheckForUpdate");
        public string OtaDownloadUpdateJson(string requestJson) => ThrowAsyncRequired("otaDownloadUpdate");
        public string OtaApplyUpdateJson(string requestJson) => ThrowAsyncRequired("otaApplyUpdate");
        public string OtaReportTelemetryJson(string requestJson) => ThrowAsyncRequired("otaReportTelemetry");
        public string InvokeProfileMethodJson(string requestJson) => ThrowAsyncRequired("invokeProfileMethod");
    }
#endif

    public static class OgsNativeBridgeFactory
    {
        public static IOgsNativeBridge CreateDefault()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return new OgsIosNativeBridge();
#elif UNITY_ANDROID && !UNITY_EDITOR
            return new OgsAndroidNativeBridge();
#elif UNITY_WEBGL && !UNITY_EDITOR
            return new OgsWebGlNativeBridge();
#else
            throw new OgsValidationException(
                "No native runtime bridge active in Editor/Desktop mode. Inject a custom IOgsNativeBridge for Editor testing.");
#endif
        }
    }
}
