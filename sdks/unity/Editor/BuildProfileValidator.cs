#if UNITY_EDITOR
using System;
using System.Collections.Generic;
using System.Linq;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;

namespace OgsStudio.Sdk.Editor
{
    /// <summary>
    /// Fail-closed Unity build guard enforcing exact single-profile selection and STORE_SAFE isolation.
    /// Aborts the build if:
    /// - Zero or multiple OGS_PROFILE_* defines are active, OR
    /// - An iOS build, Android AAB build, OGS_STORE_SUBMISSION build, or Android APK build without
    ///   explicit OGS_ALLOW_NON_STORE_ANDROID=1 attempts to enable a non-STORE_SAFE profile.
    /// </summary>
    public sealed class BuildProfileValidator : IPreprocessBuildWithReport
    {
        public const string AllowNonStoreAndroidEnvVar = "OGS_ALLOW_NON_STORE_ANDROID";

        public int callbackOrder => -1000;

        public static readonly string[] AllProfileDefines =
        {
            "OGS_PROFILE_STORE_SAFE",
            "OGS_PROFILE_WEB_PORTAL_MINIAPP",
            "OGS_PROFILE_WHITELABEL_CASINO",
            "OGS_PROFILE_QUICKSDK_SHIM"
        };

        /// <summary>
        /// Fail-closed policy check:
        /// - iOS always requires OGS_PROFILE_STORE_SAFE.
        /// - OGS_STORE_SUBMISSION define always requires OGS_PROFILE_STORE_SAFE.
        /// - Android AAB (.aab) always requires OGS_PROFILE_STORE_SAFE.
        /// - Android APK (.apk) requires OGS_PROFILE_STORE_SAFE by default UNLESS
        ///   OGS_ALLOW_NON_STORE_ANDROID=1 is explicitly set in the build environment.
        /// </summary>
        public static bool IsStoreSafeRequired(
            BuildTarget platform,
            bool buildAppBundle,
            string[] defines,
            string allowNonStoreAndroidEnvValue)
        {
            if (defines != null && defines.Contains("OGS_STORE_SUBMISSION", StringComparer.Ordinal))
            {
                return true;
            }
            if (platform == BuildTarget.iOS)
            {
                return true;
            }
            if (platform == BuildTarget.Android)
            {
                if (buildAppBundle)
                {
                    return true;
                }
                bool explicitlyAllowed = string.Equals(allowNonStoreAndroidEnvValue, "1", StringComparison.Ordinal);
                return !explicitlyAllowed;
            }
            return false;
        }

        public static string ValidateDefines(string[] defines, bool storeSubmission, string targetLabel)
        {
            var activeProfiles = new List<string>();
            if (defines != null)
            {
                foreach (var profile in AllProfileDefines)
                {
                    if (defines.Contains(profile, StringComparer.Ordinal))
                    {
                        activeProfiles.Add(profile);
                    }
                }
            }

            if (activeProfiles.Count == 0)
            {
                throw new BuildFailedException(
                    "OGSDK fail-closed guard: exactly one OGS_PROFILE_* define is required (none set). " +
                    "Set OGS_PROFILE_STORE_SAFE for App Store / Google Play builds.");
            }

            if (activeProfiles.Count > 1)
            {
                throw new BuildFailedException(
                    $"OGSDK fail-closed guard: conflicting profile defines active: {string.Join(", ", activeProfiles)}. " +
                    "Exactly one OGS_PROFILE_* define is allowed per build.");
            }

            if (storeSubmission && activeProfiles[0] != "OGS_PROFILE_STORE_SAFE")
            {
                throw new BuildFailedException(
                    $"OGSDK fail-closed guard: Store-protected build ({targetLabel}) requires OGS_PROFILE_STORE_SAFE, " +
                    $"found {activeProfiles[0]}. For non-store Android APK builds only, set {AllowNonStoreAndroidEnvVar}=1 explicitly.");
            }

            return activeProfiles[0];
        }

        public void OnPreprocessBuild(BuildReport report)
        {
            var namedTarget = NamedBuildTarget.FromBuildTargetGroup(report.summary.platformGroup);
            PlayerSettings.GetScriptingDefineSymbols(namedTarget, out var defines);

            string allowNonStoreAndroidEnv = Environment.GetEnvironmentVariable(AllowNonStoreAndroidEnvVar);
            bool storeSafeRequired = IsStoreSafeRequired(
                report.summary.platform,
                EditorUserBuildSettings.buildAppBundle,
                defines,
                allowNonStoreAndroidEnv);

            ValidateDefines(defines, storeSafeRequired, report.summary.platform.ToString());
        }
    }
}
#endif
