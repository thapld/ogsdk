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
    /// Wave 6B Security, Session Lifecycle, 2FA/Step-Up, Trusted Device, ALTCHA & Telemetry bridge extension.
    /// Implemented natively on iOS (@_cdecl), Android (OgsUnityBridge), WebGL (IOgsAsyncNativeBridge),
    /// and Unity Editor Play Mode (OgsEditorMockBridge).
    /// </summary>
    public interface IOgsSecurityNativeBridge
    {
        string LogoutJson(string requestJson);
        string LogoutAllJson(string requestJson);
        string DeleteAccountJson(string requestJson);
        string ListSessionsJson(string requestJson);
        string EnrollTotpJson(string requestJson);
        string ActivateTotpJson(string requestJson);
        string DisableTotpJson(string requestJson);
        string RegenerateRecoveryCodesJson(string requestJson);
        string VerifyStepUpJson(string requestJson);
        string TrustDeviceJson(string requestJson);
        string ListDevicesJson(string requestJson);
        string RevokeDeviceJson(string requestJson);
        string SignDeviceProofJson(string requestJson);
        string FetchCaptchaChallengeJson(string requestJson);
        string TrackEventJson(string requestJson);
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
            "otaReportTelemetry",
            "logout",
            "logoutAll",
            "deleteAccount",
            "listSessions",
            "enrollTotp",
            "activateTotp",
            "disableTotp",
            "regenerateRecoveryCodes",
            "verifyStepUp",
            "trustDevice",
            "listDevices",
            "revokeDevice",
            "signDeviceProof",
            "fetchCaptchaChallenge",
            "trackEvent"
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
    internal sealed class OgsIosNativeBridge : IOgsNativeBridge, IOgsSecurityNativeBridge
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
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_logout(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_logout_all(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_delete_account(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_list_sessions(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_enroll_totp(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_activate_totp(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_disable_totp(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_regenerate_recovery_codes(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_verify_step_up(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_trust_device(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_list_devices(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_revoke_device(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_sign_device_proof(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_fetch_captcha_challenge(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_track_event(string requestJson);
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
        public string LogoutJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_logout(requestJson ?? "{}"));
        public string LogoutAllJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_logout_all(requestJson ?? "{}"));
        public string DeleteAccountJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_delete_account(requestJson ?? "{}"));
        public string ListSessionsJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_list_sessions(requestJson ?? "{}"));
        public string EnrollTotpJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_enroll_totp(requestJson ?? "{}"));
        public string ActivateTotpJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_activate_totp(requestJson ?? "{}"));
        public string DisableTotpJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_disable_totp(requestJson ?? "{}"));
        public string RegenerateRecoveryCodesJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_regenerate_recovery_codes(requestJson ?? "{}"));
        public string VerifyStepUpJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_verify_step_up(requestJson ?? "{}"));
        public string TrustDeviceJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_trust_device(requestJson ?? "{}"));
        public string ListDevicesJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_list_devices(requestJson ?? "{}"));
        public string RevokeDeviceJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_revoke_device(requestJson ?? "{}"));
        public string SignDeviceProofJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_sign_device_proof(requestJson ?? "{}"));
        public string FetchCaptchaChallengeJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_fetch_captcha_challenge(requestJson ?? "{}"));
        public string TrackEventJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_track_event(requestJson ?? "{}"));
    }
#endif

#if UNITY_ANDROID && !UNITY_EDITOR
    internal sealed class OgsAndroidNativeBridge : IOgsNativeBridge, IOgsSecurityNativeBridge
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

        private static string CallStatic(string method, string requestJson)
        {
            using var cls = new AndroidJavaClass(BridgeClassName);
            return cls.CallStatic<string>(method, requestJson ?? "{}");
        }

        public string LogoutJson(string requestJson) => CallStatic("logoutJson", requestJson);
        public string LogoutAllJson(string requestJson) => CallStatic("logoutAllJson", requestJson);
        public string DeleteAccountJson(string requestJson) => CallStatic("deleteAccountJson", requestJson);
        public string ListSessionsJson(string requestJson) => CallStatic("listSessionsJson", requestJson);
        public string EnrollTotpJson(string requestJson) => CallStatic("enrollTotpJson", requestJson);
        public string ActivateTotpJson(string requestJson) => CallStatic("activateTotpJson", requestJson);
        public string DisableTotpJson(string requestJson) => CallStatic("disableTotpJson", requestJson);
        public string RegenerateRecoveryCodesJson(string requestJson) => CallStatic("regenerateRecoveryCodesJson", requestJson);
        public string VerifyStepUpJson(string requestJson) => CallStatic("verifyStepUpJson", requestJson);
        public string TrustDeviceJson(string requestJson) => CallStatic("trustDeviceJson", requestJson);
        public string ListDevicesJson(string requestJson) => CallStatic("listDevicesJson", requestJson);
        public string RevokeDeviceJson(string requestJson) => CallStatic("revokeDeviceJson", requestJson);
        public string SignDeviceProofJson(string requestJson) => CallStatic("signDeviceProofJson", requestJson);
        public string FetchCaptchaChallengeJson(string requestJson) => CallStatic("fetchCaptchaChallengeJson", requestJson);
        public string TrackEventJson(string requestJson) => CallStatic("trackEventJson", requestJson);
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

    /// <summary>
    /// Deterministic Play Mode Editor mock bridge so Unity Editor sessions work smoothly
    /// without throwing PlatformNotSupportedException. Keeps all tokens strictly in memory.
    /// </summary>
    public sealed class OgsEditorMockBridge : IOgsNativeBridge, IOgsSecurityNativeBridge
    {
        private string _buildProfile = "STORE_SAFE";
        private string _appId = "editor_demo_app";
        private string _tenantId = "editor_demo_tenant";
        private int _tokenCounter = 0;
        private bool _applyBlocked = false;

        private static string Ok(Dictionary<string, object> data)
        {
            return OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["ok"] = true,
                ["data"] = data
            });
        }

        private Dictionary<string, object> NextSession()
        {
            int seq = Interlocked.Increment(ref _tokenCounter);
            return new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["access_token"] = $"editor_at_{seq}",
                ["refresh_token"] = $"editor_rt_{seq}_1234567890123456",
                ["token_type"] = "Bearer",
                ["expires_in"] = 900,
                ["openid"] = "ogs_editor_player_001"
            };
        }

        public string InitializeJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            _buildProfile = OgsJsonHelpers.GetString(req, "build_profile", "STORE_SAFE");
            _appId = OgsJsonHelpers.GetString(req, "app_id", _appId);
            _tenantId = OgsJsonHelpers.GetString(req, "tenant_id", _tenantId);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["initialized"] = true,
                ["build_profile"] = _buildProfile
            });
        }

        public string LoginGuestJson(string requestJson) => Ok(NextSession());
        public string LoginOidcJson(string requestJson) => Ok(NextSession());
        public string RefreshTokenJson(string requestJson) => Ok(NextSession());

        public string FetchManifestJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["game_slug"] = OgsJsonHelpers.GetString(req, "game_slug", "demo-game"),
                ["tenant_id"] = _tenantId,
                ["locale"] = OgsJsonHelpers.GetString(req, "locale", "en"),
                ["config_hash"] = "0123456789abcdef0123456789abcdef",
                ["fonts"] = new List<object>(),
                ["i18n"] = "https://cdn.ogs.example.com/i18n/en.json",
                ["art"] = new Dictionary<string, object>(StringComparer.Ordinal),
                ["audio"] = new Dictionary<string, object>(StringComparer.Ordinal),
                ["skus"] = new List<object>()
            });
        }

        public string FetchRuntimeConfigJson(string requestJson)
        {
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenantId"] = _tenantId,
                ["appId"] = _appId,
                ["configHash"] = "0123456789abcdef0123456789abcdef",
                ["buildProfile"] = _buildProfile,
                ["authMethods"] = new List<object> { "GUEST", "PASSKEY" },
                ["paymentPolicy"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["allowedMethods"] = new List<object> { "APPLE_IAP", "GOOGLE_IAP" },
                    ["walletOwnershipMode"] = "APP_OWNED_LEDGER"
                },
                ["adPlacements"] = new List<object>(),
                ["manifestUrls"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["i18n"] = "https://cdn.ogs.example.com/i18n.json",
                    ["fonts"] = "https://cdn.ogs.example.com/fonts.json",
                    ["art"] = "https://cdn.ogs.example.com/art.json",
                    ["audio"] = "https://cdn.ogs.example.com/audio.json"
                },
                ["maintenance"] = false,
                ["minVersion"] = "1.0.0",
                ["forceUpdate"] = false,
                ["featureFlags"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["editor_mock"] = true
                }
            });
        }

        public string UpsertRoleJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["recorded"] = true });

        public string GetCheckoutSheetJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["sku_id"] = OgsJsonHelpers.GetString(req, "sku_id", "sku_demo"),
                ["currency"] = "USD",
                ["price_dec"] = "0.99",
                ["build_profile"] = _buildProfile,
                ["methods"] = new List<object>
                {
                    new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["provider"] = "APPLE_IAP",
                        ["display_name"] = "Store IAP",
                        ["flow_type"] = "STORE_IAP"
                    }
                }
            });
        }

        public string CreateOrderJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["external_order_id"] = "ord_editor_001",
                ["status"] = "PENDING",
                ["sku_id"] = OgsJsonHelpers.GetString(req, "sku_id", "sku_demo"),
                ["currency"] = "USD",
                ["gross_fiat_dec"] = "0.99",
                ["wallet_ownership_mode"] = "APP_OWNED_LEDGER"
            });
        }

        public string VerifyIapJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["external_order_id"] = "ord_iap_editor_001",
                ["status"] = "VERIFIED",
                ["sku_id"] = OgsJsonHelpers.GetString(req, "sku_id", "sku_demo"),
                ["currency"] = "USD",
                ["gross_fiat_dec"] = "0.99",
                ["wallet_ownership_mode"] = "APP_OWNED_LEDGER"
            });
        }

        public string CreateAdIntentJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["intent_id"] = "ad_intent_editor_001",
                ["placement_id"] = OgsJsonHelpers.GetString(req, "placement_id", "rewarded_main"),
                ["expires_at"] = "2027-01-01T00:00:00Z"
            });
        }

        public string PasskeyRegisterBeginJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["challenge_id"] = "pk_reg_editor", ["options"] = new Dictionary<string, object>(StringComparer.Ordinal) });
        public string PasskeyRegisterFinishJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["credential_id"] = "cred_editor_001", ["label"] = "Editor Passkey", ["transports"] = new List<object> { "internal" }, ["backup_eligible"] = true, ["backup_state"] = false, ["created_at"] = "2026-12-25T00:00:00Z" });
        public string PasskeyLoginBeginJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["challenge_id"] = "pk_login_editor", ["options"] = new Dictionary<string, object>(StringComparer.Ordinal) });
        public string PasskeyLoginFinishJson(string requestJson) => Ok(NextSession());
        public string OtaCheckForUpdateJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["status"] = "UP_TO_DATE" });
        public string OtaDownloadUpdateJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["status"] = "DOWNLOADED" });
        public string OtaApplyUpdateJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["status"] = "APPLIED", ["version"] = "1.0.0" });
        public string OtaMarkReadyJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["confirmed"] = true });
        public string OtaSetApplyBlockedJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            _applyBlocked = OgsJsonHelpers.GetBool(req, "blocked", false);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["blocked"] = _applyBlocked });
        }
        public string OtaReportTelemetryJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["accepted"] = true });
        public string InvokeProfileMethodJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["build_profile"] = _buildProfile });

        public string LogoutJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["revoked"] = true });
        public string LogoutAllJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["revoked"] = true, ["revoked_sessions"] = 1, ["session_version"] = 2 });
        public string DeleteAccountJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["deleted"] = true, ["session_version"] = 2 });
        public string ListSessionsJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["sessions"] = new List<object>() });
        public string EnrollTotpJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["otpauth_uri"] = "otpauth://totp/OGS:editor?secret=JBSWY3DPEHPK3PXP", ["secret"] = "JBSWY3DPEHPK3PXP", ["issuer"] = "OGS", ["account_name"] = "editor", ["digits"] = 6, ["period"] = 30 });
        public string ActivateTotpJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["activated"] = true, ["recovery_codes"] = new List<object> { "EDIT-0001" } });
        public string DisableTotpJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["disabled"] = true });
        public string RegenerateRecoveryCodesJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["recovery_codes"] = new List<object> { "EDIT-0002" } });
        public string VerifyStepUpJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["step_up_token"] = "su_editor_token", ["scope"] = "ogs:logout-all", ["expires_in"] = 300 });
        public string TrustDeviceJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["device_id"] = "editor_dev_0001", ["device_name"] = "Unity Editor", ["platform"] = "UNITY", ["trusted_until"] = "2027-02-01T00:00:00Z", ["created_at"] = "2026-12-25T00:00:00Z" });
        public string ListDevicesJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["devices"] = new List<object>() });
        public string RevokeDeviceJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["revoked"] = true, ["revoked_sessions"] = 1 });
        public string SignDeviceProofJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string nonce = OgsJsonHelpers.GetString(req, "nonce", "editor_nonce");
            long ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["device_proof"] = $"editor_dev_0001.{ts}.{nonce}.mock_sig" });
        }
        public string FetchCaptchaChallengeJson(string requestJson)
        {
            // Precomputed SHA-256("editor_salt|7") so SolveAltchaChallengeAsync succeeds with number = 7 in Editor Play Mode.
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["algorithm"] = "SHA-256",
                ["challenge"] = "49b4c4e5ee0bb5700dade386941365d851380d10bf1e8c3861925a3befdd4e1a",
                ["salt"] = "editor_salt|",
                ["maxnumber"] = 10,
                ["signature"] = "editor_sig",
                ["risk_tier"] = "low"
            });
        }
        public string TrackEventJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["tracked"] = true });
    }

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
            return new OgsEditorMockBridge();
#endif
        }
    }
}
