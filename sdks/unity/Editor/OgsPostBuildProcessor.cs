#if UNITY_EDITOR
using System;
using System.IO;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEngine;

namespace OgsStudio.Sdk.Editor
{
    /// <summary>
    /// Post-build packaging & compliance verifier for Unity iOS, Android, and WebGL builds.
    /// Verifies PrivacyInfo.xcprivacy presence for iOS Xcode exports, reminds Android Gradle exports
    /// to reference @xml/ogs_backup_rules and @xml/ogs_data_extraction_rules, and emits deterministic
    /// packaging guidance for UPM release archives.
    /// </summary>
    public sealed class OgsPostBuildProcessor : IPostprocessBuildWithReport
    {
        public int callbackOrder => 1000;

        public void OnPostprocessBuild(BuildReport report)
        {
            if (report == null) return;
            var target = report.summary.platform;
            var outputPath = report.summary.outputPath ?? "";

            if (target == BuildTarget.iOS && Directory.Exists(outputPath))
            {
                string[] privacyFiles = Directory.GetFiles(outputPath, "PrivacyInfo.xcprivacy", SearchOption.AllDirectories);
                if (privacyFiles.Length == 0)
                {
                    Debug.LogWarning(
                        "[OGSDK] PrivacyInfo.xcprivacy not found in Xcode output directory. " +
                        "Ensure OGSDKCore SwiftPM / XCFramework resource bundle (declaring UserDefaults CA92.1) is linked.");
                }
            }
            else if (target == BuildTarget.Android)
            {
                Debug.Log(
                    "[OGSDK] Android build complete. Verify host AndroidManifest.xml excludes OGS Keystore " +
                    "session prefs via android:fullBackupContent=\"@xml/ogs_backup_rules\" and " +
                    "android:dataExtractionRules=\"@xml/ogs_data_extraction_rules\".");
            }
        }

        /// <summary>
        /// Validates UPM package layout before exporting com.ogsstudio.ogsdk tarball.
        /// </summary>
        public static bool ValidatePackagingLayout(string packageRootDir, out string summary)
        {
            if (string.IsNullOrEmpty(packageRootDir) || !Directory.Exists(packageRootDir))
            {
                summary = "Package root directory does not exist.";
                return false;
            }
            string pkgJson = Path.Combine(packageRootDir, "package.json");
            string validator = Path.Combine(packageRootDir, "Editor", "BuildProfileValidator.cs");
            string storeSafeAsm = Path.Combine(packageRootDir, "Runtime", "StoreSafe", "OGSDK.StoreSafe.asmdef");
            if (!File.Exists(pkgJson) || !File.Exists(validator) || !File.Exists(storeSafeAsm))
            {
                summary = "Missing required UPM files (package.json, BuildProfileValidator.cs, or OGSDK.StoreSafe.asmdef).";
                return false;
            }
            summary = "OGSDK Unity UPM layout validated cleanly.";
            return true;
        }
    }
}
#endif
