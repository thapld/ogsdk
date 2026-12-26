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
    /// Wave 7B Game Services bridge extension for Players, Cloud Saves, Catalog, LiveOps,
    /// Mail, Leaderboards, Art/Fonts/i18n manifests, Analytics flush, and Public Flags.
    /// Implemented natively on iOS (@_cdecl), Android (OgsUnityBridge), WebGL (IOgsAsyncNativeBridge),
    /// and Unity Editor Play Mode (OgsEditorMockBridge).
    /// </summary>
    public interface IOgsGameServicesNativeBridge
    {
        string GetProfileJson(string requestJson);
        string UpdateProfileJson(string requestJson);
        string ListRolesJson(string requestJson);
        string SavesListJson(string requestJson);
        string SavesGetJson(string requestJson);
        string SavesPutJson(string requestJson);
        string SavesDeleteJson(string requestJson);
        string CatalogListItemsJson(string requestJson);
        string LiveOpsGetOffersJson(string requestJson);
        string LiveOpsClaimCheckinJson(string requestJson);
        string LiveOpsRedeemPromoJson(string requestJson);
        string MailListJson(string requestJson);
        string MailMarkReadJson(string requestJson);
        string MailClaimJson(string requestJson);
        string LeaderboardsSubmitJson(string requestJson);
        string LeaderboardsGetJson(string requestJson);
        string ArtGetActiveManifestJson(string requestJson);
        string FontsGetLocaleFontJson(string requestJson);
        string I18nLoadBundleJson(string requestJson);
        string AnalyticsFlushJson(string requestJson);
        string ConfigGetPublicFlagsJson(string requestJson);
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
            "loginWithPartner",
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
            "trackEvent",
            "getProfile",
            "updateProfile",
            "listRoles",
            "savesList",
            "savesGet",
            "savesPut",
            "savesDelete",
            "catalogListItems",
            "liveopsGetOffers",
            "liveopsClaimCheckin",
            "liveopsRedeemPromo",
            "mailList",
            "mailMarkRead",
            "mailClaim",
            "leaderboardsSubmit",
            "leaderboardsGet",
            "artGetActiveManifest",
            "fontsGetLocaleFont",
            "i18nLoadBundle",
            "analyticsFlush",
            "configGetPublicFlags",
            "lobbyGetCatalog",
            "lobbyGetLaunchSpec",
            "lobbyPrepareGame",
            "lobbyGetInstalledGames",
            "lobbyClearGameCache",
            "assetsList",
            "assetsResolve",
            "assetsDownload"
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
    internal sealed class OgsIosNativeBridge : IOgsNativeBridge, IOgsSecurityNativeBridge, IOgsGameServicesNativeBridge, IOgsLobbyNativeBridge, IOgsAssetsNativeBridge
    {
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_initialize(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_login_guest(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_login_oidc(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_login_with_partner(string requestJson);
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
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_get_profile(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_update_profile(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_list_roles(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_saves_list(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_saves_get(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_saves_put(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_saves_delete(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_catalog_list_items(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_liveops_get_offers(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_liveops_claim_checkin(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_liveops_redeem_promo(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_mail_list(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_mail_mark_read(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_mail_claim(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_leaderboards_submit(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_leaderboards_get(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_art_get_active_manifest(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_fonts_get_locale_font(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_i18n_load_bundle(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_analytics_flush(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_config_get_public_flags(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_lobby_get_catalog(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_lobby_get_launch_spec(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_lobby_prepare_game(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_lobby_get_installed_games(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_lobby_clear_game_cache(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_assets_list(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_assets_resolve(string requestJson);
        [DllImport("__Internal")] private static extern IntPtr ogsdk_ios_assets_download(string requestJson);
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
        public string LoginWithPartnerJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_login_with_partner(requestJson ?? "{}"));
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
        public string GetProfileJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_get_profile(requestJson ?? "{}"));
        public string UpdateProfileJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_update_profile(requestJson ?? "{}"));
        public string ListRolesJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_list_roles(requestJson ?? "{}"));
        public string SavesListJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_saves_list(requestJson ?? "{}"));
        public string SavesGetJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_saves_get(requestJson ?? "{}"));
        public string SavesPutJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_saves_put(requestJson ?? "{}"));
        public string SavesDeleteJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_saves_delete(requestJson ?? "{}"));
        public string CatalogListItemsJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_catalog_list_items(requestJson ?? "{}"));
        public string LiveOpsGetOffersJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_liveops_get_offers(requestJson ?? "{}"));
        public string LiveOpsClaimCheckinJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_liveops_claim_checkin(requestJson ?? "{}"));
        public string LiveOpsRedeemPromoJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_liveops_redeem_promo(requestJson ?? "{}"));
        public string MailListJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_mail_list(requestJson ?? "{}"));
        public string MailMarkReadJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_mail_mark_read(requestJson ?? "{}"));
        public string MailClaimJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_mail_claim(requestJson ?? "{}"));
        public string LeaderboardsSubmitJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_leaderboards_submit(requestJson ?? "{}"));
        public string LeaderboardsGetJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_leaderboards_get(requestJson ?? "{}"));
        public string ArtGetActiveManifestJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_art_get_active_manifest(requestJson ?? "{}"));
        public string FontsGetLocaleFontJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_fonts_get_locale_font(requestJson ?? "{}"));
        public string I18nLoadBundleJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_i18n_load_bundle(requestJson ?? "{}"));
        public string AnalyticsFlushJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_analytics_flush(requestJson ?? "{}"));
        public string ConfigGetPublicFlagsJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_config_get_public_flags(requestJson ?? "{}"));
        public string LobbyGetCatalogJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_lobby_get_catalog(requestJson ?? "{}"));
        public string LobbyGetLaunchSpecJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_lobby_get_launch_spec(requestJson ?? "{}"));
        public string LobbyPrepareGameJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_lobby_prepare_game(requestJson ?? "{}"));
        public string LobbyGetInstalledGamesJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_lobby_get_installed_games(requestJson ?? "{}"));
        public string LobbyClearGameCacheJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_lobby_clear_game_cache(requestJson ?? "{}"));
        public string AssetsListJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_assets_list(requestJson ?? "{}"));
        public string AssetsResolveJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_assets_resolve(requestJson ?? "{}"));
        public string AssetsDownloadJson(string requestJson) => ConsumeOwnedUtf8String(ogsdk_ios_assets_download(requestJson ?? "{}"));
    }
#endif

#if UNITY_ANDROID && !UNITY_EDITOR
    internal sealed class OgsAndroidNativeBridge : IOgsNativeBridge, IOgsSecurityNativeBridge, IOgsGameServicesNativeBridge, IOgsLobbyNativeBridge, IOgsAssetsNativeBridge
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
        public string GetProfileJson(string requestJson) => CallStatic("getProfileJson", requestJson);
        public string UpdateProfileJson(string requestJson) => CallStatic("updateProfileJson", requestJson);
        public string ListRolesJson(string requestJson) => CallStatic("listRolesJson", requestJson);
        public string SavesListJson(string requestJson) => CallStatic("savesListJson", requestJson);
        public string SavesGetJson(string requestJson) => CallStatic("savesGetJson", requestJson);
        public string SavesPutJson(string requestJson) => CallStatic("savesPutJson", requestJson);
        public string SavesDeleteJson(string requestJson) => CallStatic("savesDeleteJson", requestJson);
        public string CatalogListItemsJson(string requestJson) => CallStatic("catalogListItemsJson", requestJson);
        public string LiveOpsGetOffersJson(string requestJson) => CallStatic("liveopsGetOffersJson", requestJson);
        public string LiveOpsClaimCheckinJson(string requestJson) => CallStatic("liveopsClaimCheckinJson", requestJson);
        public string LiveOpsRedeemPromoJson(string requestJson) => CallStatic("liveopsRedeemPromoJson", requestJson);
        public string MailListJson(string requestJson) => CallStatic("mailListJson", requestJson);
        public string MailMarkReadJson(string requestJson) => CallStatic("mailMarkReadJson", requestJson);
        public string MailClaimJson(string requestJson) => CallStatic("mailClaimJson", requestJson);
        public string LeaderboardsSubmitJson(string requestJson) => CallStatic("leaderboardsSubmitJson", requestJson);
        public string LeaderboardsGetJson(string requestJson) => CallStatic("leaderboardsGetJson", requestJson);
        public string ArtGetActiveManifestJson(string requestJson) => CallStatic("artGetActiveManifestJson", requestJson);
        public string FontsGetLocaleFontJson(string requestJson) => CallStatic("fontsGetLocaleFontJson", requestJson);
        public string I18nLoadBundleJson(string requestJson) => CallStatic("i18nLoadBundleJson", requestJson);
        public string AnalyticsFlushJson(string requestJson) => CallStatic("analyticsFlushJson", requestJson);
        public string ConfigGetPublicFlagsJson(string requestJson) => CallStatic("configGetPublicFlagsJson", requestJson);
        public string LoginWithPartnerJson(string requestJson) => CallStatic("loginWithPartnerJson", requestJson);
        public string LobbyGetCatalogJson(string requestJson) => CallStatic("lobbyGetCatalogJson", requestJson);
        public string LobbyGetLaunchSpecJson(string requestJson) => CallStatic("lobbyGetLaunchSpecJson", requestJson);
        public string LobbyPrepareGameJson(string requestJson) => CallStatic("lobbyPrepareGameJson", requestJson);
        public string LobbyGetInstalledGamesJson(string requestJson) => CallStatic("lobbyGetInstalledGamesJson", requestJson);
        public string LobbyClearGameCacheJson(string requestJson) => CallStatic("lobbyClearGameCacheJson", requestJson);
        public string AssetsListJson(string requestJson) => CallStatic("assetsListJson", requestJson);
        public string AssetsResolveJson(string requestJson) => CallStatic("assetsResolveJson", requestJson);
        public string AssetsDownloadJson(string requestJson) => CallStatic("assetsDownloadJson", requestJson);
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
    public sealed class OgsEditorMockBridge : IOgsNativeBridge, IOgsSecurityNativeBridge, IOgsGameServicesNativeBridge, IOgsLobbyNativeBridge, IOgsAssetsNativeBridge
    {
        private string _buildProfile = "STORE_SAFE";
        private string _appId = "editor_demo_app";
        private string _tenantId = "editor_demo_tenant";
        private int _tokenCounter = 0;
        private bool _applyBlocked = false;
        private string _displayName = "Editor Hero";
        private string _locale = "en";
        private readonly Dictionary<string, (long rev, Dictionary<string, object> payload)> _saves =
            new Dictionary<string, (long, Dictionary<string, object>)>(StringComparer.Ordinal);
        private readonly Dictionary<string, Dictionary<string, object>> _installedGames =
            new Dictionary<string, Dictionary<string, object>>(StringComparer.Ordinal);
        private long _bestScore = 0;
        private int _trackedCount = 0;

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
        public string TrackEventJson(string requestJson)
        {
            Interlocked.Increment(ref _trackedCount);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["tracked"] = true });
        }

        public string GetProfileJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["openid"] = "ogs_editor_player_001",
            ["tenant_id"] = _tenantId,
            ["app_id"] = _appId,
            ["display_name"] = _displayName,
            ["avatar_url"] = "https://cdn.your-domain.com/avatars/editor.png",
            ["locale"] = _locale,
            ["linked_providers"] = new List<object> { "GUEST" },
            ["mfa_enabled"] = false,
            ["roles"] = new List<object>(),
            ["balances"] = new List<object>
            {
                new Dictionary<string, object>(StringComparer.Ordinal) { ["currency"] = "GEM", ["balance_dec"] = "100.00" }
            }
        });

        public string UpdateProfileJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string name = OgsJsonHelpers.GetString(req, "display_name", "");
            if (!string.IsNullOrEmpty(name)) _displayName = name;
            string loc = OgsJsonHelpers.GetString(req, "locale", "");
            if (!string.IsNullOrEmpty(loc)) _locale = loc;
            return GetProfileJson("{}");
        }

        public string ListRolesJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["openid"] = "ogs_editor_player_001",
            ["app_id"] = _appId,
            ["roles"] = new List<object>()
        });

        public string SavesListJson(string requestJson)
        {
            var slots = new List<object>();
            foreach (var kv in _saves)
            {
                slots.Add(new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["slot_key"] = kv.Key,
                    ["revision"] = kv.Value.rev,
                    ["payload_sha256"] = new string('b', 64),
                    ["size_bytes"] = OgsMiniJson.Serialize(kv.Value.payload).Length,
                    ["updated_at"] = "2026-12-25T10:00:00Z"
                });
            }
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["slots"] = slots });
        }

        public string SavesGetJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string slotKey = OgsJsonHelpers.GetString(req, "slot_key", "main");
            if (!_saves.TryGetValue(slotKey, out var entry))
            {
                return OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["ok"] = false,
                    ["error"] = new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["code"] = "NOT_FOUND",
                        ["message"] = "save slot not found",
                        ["http_status"] = 404
                    }
                });
            }
            string entryJson = OgsMiniJson.Serialize(entry.payload);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["slot_key"] = slotKey,
                ["revision"] = entry.rev,
                ["payload"] = entry.payload,
                ["payload_json"] = entryJson,
                ["payload_sha256"] = new string('b', 64),
                ["size_bytes"] = entryJson.Length,
                ["updated_at"] = "2026-12-25T10:00:00Z"
            });
        }

        public string SavesPutJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string slotKey = OgsJsonHelpers.GetString(req, "slot_key", "main");
            string payloadJson = OgsJsonHelpers.GetString(req, "payload_json", "");
            Dictionary<string, object> payload;
            if (!string.IsNullOrEmpty(payloadJson))
            {
                payload = OgsMiniJson.DeserializeObject(payloadJson) ?? new Dictionary<string, object>(StringComparer.Ordinal);
            }
            else
            {
                payload = OgsJsonHelpers.GetObject(req, "payload") ?? new Dictionary<string, object>(StringComparer.Ordinal);
                payloadJson = OgsMiniJson.Serialize(payload);
            }
            bool hasExp = req.ContainsKey("expected_revision") && req["expected_revision"] != null;
            long expRev = hasExp ? OgsJsonHelpers.GetLong(req, "expected_revision", 0) : 0;
            if (_saves.TryGetValue(slotKey, out var existing) && (!hasExp || expRev != existing.rev))
            {
                string existingJson = OgsMiniJson.Serialize(existing.payload);
                return OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["ok"] = false,
                    ["error"] = new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["code"] = "SAVE_REVISION_CONFLICT",
                        ["message"] = "expected_revision mismatch",
                        ["http_status"] = 409,
                        ["current"] = new Dictionary<string, object>(StringComparer.Ordinal)
                        {
                            ["slot_key"] = slotKey,
                            ["revision"] = existing.rev,
                            ["payload"] = existing.payload,
                            ["payload_json"] = existingJson,
                            ["payload_sha256"] = new string('b', 64),
                            ["size_bytes"] = existingJson.Length,
                            ["updated_at"] = "2026-12-25T10:00:00Z"
                        }
                    }
                });
            }
            long nextRev = _saves.TryGetValue(slotKey, out var cur) ? cur.rev + 1 : 1;
            _saves[slotKey] = (nextRev, payload);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["slot_key"] = slotKey,
                ["revision"] = nextRev,
                ["payload"] = payload,
                ["payload_json"] = payloadJson,
                ["payload_sha256"] = new string('b', 64),
                ["size_bytes"] = payloadJson.Length,
                ["updated_at"] = "2026-12-25T10:00:00Z"
            });
        }

        public string SavesDeleteJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string slotKey = OgsJsonHelpers.GetString(req, "slot_key", "main");
            _saves.Remove(slotKey);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["deleted"] = true });
        }

        public string CatalogListItemsJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string bp = string.Equals(_buildProfile, "STORE_SAFE", StringComparison.Ordinal)
                ? "STORE_SAFE"
                : OgsJsonHelpers.GetString(req, "build_profile", _buildProfile);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["build_profile"] = bp,
                ["locale"] = OgsJsonHelpers.GetString(req, "locale", _locale),
                ["items"] = new List<object>
                {
                    new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["offer_id"] = "starter_pack",
                        ["sku_id"] = "gem_100",
                        ["title"] = "Starter Pack",
                        ["currency"] = "USD",
                        ["price_dec"] = "0.99",
                        ["tags"] = new List<object> { "featured" },
                        ["rewards"] = new List<object>
                        {
                            new Dictionary<string, object>(StringComparer.Ordinal) { ["type"] = "CURRENCY", ["currency"] = "GEM", ["amount_dec"] = "100" }
                        },
                        ["max_per_user"] = 1,
                        ["store_safe"] = true
                    }
                }
            });
        }

        public string LiveOpsGetOffersJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["build_profile"] = _buildProfile,
            ["locale"] = _locale,
            ["offers"] = new List<object>(),
            ["checkin"] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["cycle_key"] = "2026-12",
                ["days"] = new List<object>
                {
                    new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["day"] = 1,
                        ["rewards"] = new List<object>
                        {
                            new Dictionary<string, object>(StringComparer.Ordinal) { ["type"] = "CURRENCY", ["currency"] = "GOLD", ["amount_dec"] = "100" }
                        }
                    }
                },
                ["claimed_days"] = new List<object>(),
                ["current_streak"] = 0,
                ["can_claim_today"] = true,
                ["next_day"] = 1
            }
        });

        public string LiveOpsClaimCheckinJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["cycle_key"] = OgsJsonHelpers.GetString(req, "cycle_key", "2026-12"),
                ["day"] = OgsJsonHelpers.GetInt(req, "day", 1),
                ["streak_count"] = 1,
                ["rewards"] = new List<object>
                {
                    new Dictionary<string, object>(StringComparer.Ordinal) { ["type"] = "CURRENCY", ["currency"] = "GOLD", ["amount_dec"] = "100" }
                },
                ["ledger_tx_id"] = "tx_editor_chk_1",
                ["claimed_at"] = "2026-12-25T10:01:00Z"
            });
        }

        public string LiveOpsRedeemPromoJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["redemption_id"] = "red_editor_1",
            ["code_prefix"] = "EDIT",
            ["rewards"] = new List<object>
            {
                new Dictionary<string, object>(StringComparer.Ordinal) { ["type"] = "ITEM", ["item_id"] = "badge_editor", ["quantity"] = 1 }
            },
            ["redeemed_at"] = "2026-12-25T10:02:00Z"
        });

        public string MailListJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["items"] = new List<object>
            {
                new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["mail_id"] = "mail_editor_1",
                    ["tenant_id"] = _tenantId,
                    ["app_id"] = _appId,
                    ["openid"] = "ogs_editor_player_001",
                    ["title"] = "Welcome",
                    ["body"] = "Editor inbox gift",
                    ["attachments"] = new List<object>
                    {
                        new Dictionary<string, object>(StringComparer.Ordinal) { ["type"] = "CURRENCY", ["currency"] = "GEM", ["amount_dec"] = "50" }
                    },
                    ["created_at"] = "2026-12-25T09:00:00Z"
                }
            }
        });

        public string MailMarkReadJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["mail_id"] = OgsJsonHelpers.GetString(req, "mail_id", "mail_editor_1"),
                ["tenant_id"] = _tenantId,
                ["app_id"] = _appId,
                ["openid"] = "ogs_editor_player_001",
                ["title"] = "Welcome",
                ["body"] = "Editor inbox gift",
                ["attachments"] = new List<object>(),
                ["read_at"] = "2026-12-25T10:03:00Z",
                ["created_at"] = "2026-12-25T09:00:00Z"
            });
        }

        public string MailClaimJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["mail_id"] = OgsJsonHelpers.GetString(req, "mail_id", "mail_editor_1"),
                ["claimed_at"] = "2026-12-25T10:04:00Z",
                ["rewards"] = new List<object>
                {
                    new Dictionary<string, object>(StringComparer.Ordinal) { ["type"] = "CURRENCY", ["currency"] = "GEM", ["amount_dec"] = "50" }
                },
                ["ledger_tx_id"] = "tx_editor_mail_1"
            });
        }

        public string LeaderboardsSubmitJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            long score = OgsJsonHelpers.GetLong(req, "score", 0);
            bool improved = score > _bestScore;
            if (improved) _bestScore = score;
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["board_key"] = OgsJsonHelpers.GetString(req, "board_key", "weekly"),
                ["season_id"] = OgsJsonHelpers.GetString(req, "season_id", "S1"),
                ["accepted"] = true,
                ["best_score"] = _bestScore,
                ["improved"] = improved,
                ["rank"] = 1
            });
        }

        public string LeaderboardsGetJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["board_key"] = OgsJsonHelpers.GetString(req, "board_key", "weekly"),
                ["season_id"] = OgsJsonHelpers.GetString(req, "season", "S1"),
                ["entries"] = new List<object>
                {
                    new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["rank"] = 1,
                        ["openid"] = "ogs_editor_player_001",
                        ["display_name"] = _displayName,
                        ["score"] = _bestScore,
                        ["duration_sec"] = 60,
                        ["submitted_at"] = "2026-12-25T10:05:00Z"
                    }
                },
                ["me"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["rank"] = 1,
                    ["score"] = _bestScore,
                    ["total_players"] = 1
                }
            });
        }

        public string ArtGetActiveManifestJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["art"] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["hero"] = "https://cdn.your-domain.com/art/hero.webp?v=12345678"
            },
            ["config_hash"] = "0123456789abcdef0123456789abcdef",
            ["etag"] = "\"art-editor-1\"",
            ["locale"] = _locale,
            ["not_modified"] = false
        });

        public string FontsGetLocaleFontJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["fonts"] = new List<object>
            {
                new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["family"] = "BeVietnamPro",
                    ["url"] = "https://cdn.your-domain.com/fonts/bvp.woff2?v=12345678",
                    ["sha256"] = new string('a', 64)
                }
            },
            ["manifest_url"] = "https://cdn.your-domain.com/fonts.json",
            ["config_hash"] = "0123456789abcdef0123456789abcdef",
            ["etag"] = "\"fonts-editor-1\"",
            ["locale"] = _locale,
            ["not_modified"] = false
        });

        public string I18nLoadBundleJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["i18n"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["play_now"] = "Play Now" },
            ["manifest_url"] = "https://cdn.your-domain.com/i18n/en.json",
            ["config_hash"] = "0123456789abcdef0123456789abcdef",
            ["etag"] = "\"i18n-editor-1\"",
            ["locale"] = _locale,
            ["not_modified"] = false
        });

        public string AnalyticsFlushJson(string requestJson)
        {
            int count = Interlocked.Exchange(ref _trackedCount, 0);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["accepted"] = count });
        }

        public string ConfigGetPublicFlagsJson(string requestJson) => Ok(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["flags"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["editor_mock"] = true }
        });

        public string LoginWithPartnerJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string partnerSlug = OgsJsonHelpers.GetString(req, "partner_slug", "partner");
            var session = NextSession();
            session["openid"] = $"ogs_partner_{partnerSlug}_001";
            return Ok(session);
        }

        public string LobbyGetCatalogJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string platform = OgsJsonHelpers.GetString(req, "platform", "WEB");
            string locale = OgsJsonHelpers.GetString(req, "locale", _locale);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = _tenantId,
                ["app_id"] = _appId,
                ["platform"] = platform,
                ["build_profile"] = _buildProfile,
                ["locale"] = locale,
                ["release_type"] = "MULTI_GAME_PORTAL",
                ["display_name"] = "Editor Portal",
                ["portal_endpoints"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["api_url"] = "https://api.example.net"
                },
                ["portal_theme"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["primary"] = "#1E88E5"
                },
                ["banners"] = new List<object>(),
                ["auth_methods"] = new List<object> { "GUEST", "PARTNER_SSO" },
                ["config_hash"] = "0123456789abcdef0123456789abcdef",
                ["etag"] = "\"lobby-editor-1\"",
                ["not_modified"] = false,
                ["games"] = new List<object>
                {
                    new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["game_slug"] = "puzzle-quest",
                        ["title"] = "Puzzle Quest",
                        ["subtitle"] = "Editor Demo",
                        ["description"] = "Match tiles in Editor Play Mode",
                        ["cover_url"] = "https://cdn.example.net/games/puzzle-quest/cover.webp",
                        ["icon_url"] = "https://cdn.example.net/games/puzzle-quest/icon.webp",
                        ["category"] = "puzzle",
                        ["tags"] = new List<object> { "featured" },
                        ["badges"] = new List<object> { "NEW" },
                        ["sort_order"] = 1,
                        ["maintenance"] = false,
                        ["min_native_version"] = "1.0.0",
                        ["launch_mode"] = "WEB_BUNDLE",
                        ["asset_variant"] = "default",
                        ["asset_version"] = "1.0.0",
                        ["config_hash"] = "abcdef0123456789abcdef0123456789"
                    }
                }
            });
        }

        public string LobbyGetLaunchSpecJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string slug = OgsJsonHelpers.GetString(req, "game_slug", "puzzle-quest");
            string platform = OgsJsonHelpers.GetString(req, "platform", "WEB");
            string locale = OgsJsonHelpers.GetString(req, "locale", _locale);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = _tenantId,
                ["app_id"] = _appId,
                ["game_slug"] = slug,
                ["platform"] = platform,
                ["build_profile"] = _buildProfile,
                ["locale"] = locale,
                ["metadata"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["title"] = "Puzzle Quest" },
                ["assets"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["cdn_base_url"] = "https://cdn.example.net",
                    ["asset_variant"] = "default",
                    ["art"] = new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["bg"] = "https://cdn.example.net/games/" + slug + "/bg.webp"
                    }
                },
                ["endpoints"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["api_url"] = "https://game.example.net/api",
                    ["ws_url"] = "wss://game.example.net/ws"
                },
                ["custom_meta"] = new Dictionary<string, object>(StringComparer.Ordinal),
                ["launch_mode"] = "WEB_BUNDLE",
                ["maintenance"] = false,
                ["min_native_version"] = "1.0.0",
                ["asset_variant"] = "default",
                ["asset_version"] = "1.0.0",
                ["config_hash"] = "abcdef0123456789abcdef0123456789"
            });
        }

        public string LobbyPrepareGameJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string slug = OgsJsonHelpers.GetString(req, "game_slug", "puzzle-quest");
            bool fromCache = _installedGames.ContainsKey(slug);
            if (!fromCache)
            {
                _installedGames[slug] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["game_slug"] = slug,
                    ["app_id"] = _appId,
                    ["version"] = "1.0.0",
                    ["pointer_version"] = 1L,
                    ["sha256"] = new string('a', 64),
                    ["size_bytes"] = 1024L,
                    ["local_bundle_path"] = $"ogs-cache://{_appId}/{slug}/1.0.0",
                    ["installed_at"] = "2026-12-25T10:00:00Z"
                };
            }
            var specEnv = OgsMiniJson.DeserializeObject(LobbyGetLaunchSpecJson(requestJson));
            var spec = OgsJsonHelpers.GetObject(specEnv, "data");
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["game_slug"] = slug,
                ["launch_spec"] = spec,
                ["assets"] = OgsJsonHelpers.GetObject(spec, "assets"),
                ["endpoints"] = OgsJsonHelpers.GetObject(spec, "endpoints"),
                ["access_token"] = "editor_at_1",
                ["local_bundle_path"] = $"ogs-cache://{_appId}/{slug}/1.0.0",
                ["installed_version"] = "1.0.0",
                ["installed"] = true,
                ["from_cache"] = fromCache,
                ["maintenance"] = false,
                ["force_store_update"] = false,
                ["store_url"] = ""
            });
        }

        public string LobbyGetInstalledGamesJson(string requestJson)
        {
            var list = new List<object>(_installedGames.Values);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["games"] = list });
        }

        public string LobbyClearGameCacheJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string slug = OgsJsonHelpers.GetString(req, "game_slug", "");
            if (!string.IsNullOrEmpty(slug)) _installedGames.Remove(slug);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal) { ["cleared"] = true });
        }

        public string AssetsListJson(string requestJson)
        {
            byte[] sample = Encoding.UTF8.GetBytes("ogs-editor-mock-asset-bytes-v2.1.0");
            string sha = OgsAssetsNamespace.ComputeSha256Hex(sample);
            var item = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["asset_id"] = "ast_editor_demo",
                ["asset_kind"] = "ART",
                ["visibility"] = "PUBLIC_CACHEABLE",
                ["sha256"] = sha,
                ["size_bytes"] = (long)sample.Length,
                ["mime_type"] = "application/octet-stream",
                ["original_filename"] = "hero.webp",
                ["metadata"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["locale"] = "en", ["width"] = 1024L },
                ["cdn_url"] = $"https://cdn.example.com/public/a/{_tenantId}/{_appId}/art/{sha.Substring(0, 2)}/{sha}-hero.webp",
                ["fallback_cdn_urls"] = new List<object> { $"https://cdn-fb.example.com/public/a/{_tenantId}/{_appId}/art/{sha.Substring(0, 2)}/{sha}-hero.webp" },
                ["cache_control"] = "public, max-age=31536000, immutable",
                ["created_at"] = "2026-12-26T00:00:00Z"
            };
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["items"] = new List<object> { item }
            });
        }

        public string AssetsResolveJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string assetId = OgsJsonHelpers.GetString(req, "asset_id", "ast_editor_demo");
            byte[] sample = Encoding.UTF8.GetBytes("ogs-editor-mock-asset-bytes-v2.1.0");
            string sha = OgsAssetsNamespace.ComputeSha256Hex(sample);
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["asset_id"] = assetId,
                ["asset_kind"] = "ART",
                ["visibility"] = "PUBLIC_CACHEABLE",
                ["sha256"] = sha,
                ["size_bytes"] = (long)sample.Length,
                ["mime_type"] = "application/octet-stream",
                ["original_filename"] = "hero.webp",
                ["metadata"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["locale"] = "en", ["width"] = 1024L },
                ["cdn_url"] = $"https://cdn.example.com/public/a/{_tenantId}/{_appId}/art/{sha.Substring(0, 2)}/{sha}-hero.webp",
                ["fallback_cdn_urls"] = new List<object> { $"https://cdn-fb.example.com/public/a/{_tenantId}/{_appId}/art/{sha.Substring(0, 2)}/{sha}-hero.webp" },
                ["cache_control"] = "public, max-age=31536000, immutable"
            });
        }

        public string AssetsDownloadJson(string requestJson)
        {
            var req = OgsMiniJson.DeserializeObject(requestJson ?? "{}");
            string assetId = OgsJsonHelpers.GetString(req, "asset_id", "ast_editor_demo");
            byte[] sample = Encoding.UTF8.GetBytes("ogs-editor-mock-asset-bytes-v2.1.0");
            string sha = OgsAssetsNamespace.ComputeSha256Hex(sample);
            string primaryUrl = $"https://cdn.example.com/public/a/{_tenantId}/{_appId}/art/{sha.Substring(0, 2)}/{sha}-hero.webp";
            var access = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["asset_id"] = assetId,
                ["asset_kind"] = "ART",
                ["visibility"] = "PUBLIC_CACHEABLE",
                ["sha256"] = sha,
                ["size_bytes"] = (long)sample.Length,
                ["mime_type"] = "application/octet-stream",
                ["original_filename"] = "hero.webp",
                ["metadata"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["locale"] = "en", ["width"] = 1024L },
                ["cdn_url"] = primaryUrl,
                ["fallback_cdn_urls"] = new List<object> { $"https://cdn-fb.example.com/public/a/{_tenantId}/{_appId}/art/{sha.Substring(0, 2)}/{sha}-hero.webp" },
                ["cache_control"] = "public, max-age=31536000, immutable"
            };
            return Ok(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["asset_id"] = assetId,
                ["sha256"] = sha,
                ["size_bytes"] = (long)sample.Length,
                ["mime_type"] = "application/octet-stream",
                ["bytes_b64"] = Convert.ToBase64String(sample),
                ["resolved_url"] = primaryUrl,
                ["attempts"] = 1L,
                ["access"] = access
            });
        }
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
