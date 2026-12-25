using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace OgsStudio.Sdk
{
    public interface IOgsOtaProfile
    {
        string[] AllowedOtaBundleTypes { get; }
    }

    public static class OgsOtaBundleTypes
    {
        public const string WebBundleZip = "WEB_BUNDLE_ZIP";
        public const string UnityAddressables = "UNITY_ADDRESSABLES";
        public const string CocosManifest = "COCOS_MANIFEST";
        public const string RnJsBundle = "RN_JS_BUNDLE";
        public const string AssetPackZip = "ASSET_PACK_ZIP";

        public static readonly string[] StoreSafeBundleTypes = new[]
        {
            WebBundleZip,
            UnityAddressables,
            CocosManifest,
            RnJsBundle,
            AssetPackZip
        };
    }

    [Serializable]
    public sealed class OgsOtaDeltaFile
    {
        public string path = "";
        public string sha256 = "";
        public long size_bytes = 0;
        public string url = "";

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["path"] = path ?? "",
                ["sha256"] = sha256 ?? "",
                ["size_bytes"] = size_bytes
            };
            if (!string.IsNullOrEmpty(url)) d["url"] = url;
            return d;
        }

        public static OgsOtaDeltaFile FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("OTA delta file entry is null.");
            return new OgsOtaDeltaFile
            {
                path = OgsJsonHelpers.GetString(dict, "path", ""),
                sha256 = OgsJsonHelpers.GetString(dict, "sha256", ""),
                size_bytes = OgsJsonHelpers.GetLong(dict, "size_bytes", 0L),
                url = OgsJsonHelpers.GetString(dict, "url", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsOtaManifest
    {
        public string release_id = "";
        public string tenant_id = "";
        public string app_id = "";
        public string game_slug = "";
        public string platform = "";
        public string signed_platform = "";
        public string channel = "prod";
        public string bundle_type = "";
        public string build_profile = "";
        public string version = "";
        public string min_native_version = "";
        public string url = "";
        public string sha256 = "";
        public long size_bytes = 0;
        public int rollout_percent = 100;
        public bool mandatory = false;
        public bool force_store_update = false;
        public string store_url = "";
        public string release_notes = "";
        public int signature_version = 1;
        public long pointer_version = 0;
        public string ed25519_sig_b64 = "";
        public string ed25519_sig_v2_b64 = "";
        public string ed25519_key_id = "";
        public bool signature_verified = false;
        public OgsOtaDeltaFile[] files = Array.Empty<OgsOtaDeltaFile>();
        public string published_at = "";

        public string EffectiveSignedPlatform =>
            !string.IsNullOrEmpty(signed_platform) ? signed_platform : platform;

        public string BuildCanonicalString()
        {
            return OgsOtaCanonical.BuildCanonicalString(
                tenant_id,
                app_id,
                EffectiveSignedPlatform,
                channel,
                bundle_type,
                version,
                min_native_version,
                sha256,
                size_bytes,
                game_slug);
        }

        public string BuildCanonicalStringV2()
        {
            return OgsOtaCanonical.BuildCanonicalStringV2(
                tenant_id,
                app_id,
                EffectiveSignedPlatform,
                channel,
                bundle_type,
                version,
                min_native_version,
                force_store_update ? "" : (sha256 ?? ""),
                force_store_update ? 0L : size_bytes,
                force_store_update,
                store_url ?? "",
                force_store_update ? Array.Empty<OgsOtaDeltaFile>() : files,
                pointer_version,
                game_slug);
        }

        public Dictionary<string, object> ToDictionary()
        {
            var filesList = new List<object>();
            if (files != null)
            {
                foreach (var f in files)
                {
                    if (f != null) filesList.Add(f.ToDictionary());
                }
            }
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["release_id"] = release_id ?? "",
                ["tenant_id"] = tenant_id ?? "",
                ["app_id"] = app_id ?? "",
                ["platform"] = platform ?? "",
                ["channel"] = channel ?? "prod",
                ["bundle_type"] = bundle_type ?? "",
                ["build_profile"] = build_profile ?? "",
                ["version"] = version ?? "",
                ["min_native_version"] = min_native_version ?? "",
                ["url"] = url ?? "",
                ["sha256"] = sha256 ?? "",
                ["size_bytes"] = size_bytes,
                ["rollout_percent"] = rollout_percent,
                ["mandatory"] = mandatory,
                ["force_store_update"] = force_store_update,
                ["store_url"] = store_url ?? "",
                ["release_notes"] = release_notes ?? "",
                ["signature_version"] = signature_version,
                ["pointer_version"] = pointer_version,
                ["ed25519_sig_b64"] = ed25519_sig_b64 ?? "",
                ["ed25519_sig_v2_b64"] = ed25519_sig_v2_b64 ?? "",
                ["ed25519_key_id"] = ed25519_key_id ?? "",
                ["files"] = filesList,
                ["published_at"] = published_at ?? ""
            };
            if (!string.IsNullOrEmpty(signed_platform)) d["signed_platform"] = signed_platform;
            if (!string.IsNullOrEmpty(game_slug)) d["game_slug"] = game_slug;
            return d;
        }

        public static OgsOtaManifest FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return null;
            var files = new List<OgsOtaDeltaFile>();
            var rawFiles = OgsJsonHelpers.GetList(dict, "files");
            if (rawFiles != null)
            {
                foreach (var item in rawFiles)
                {
                    if (item is Dictionary<string, object> fObj)
                    {
                        files.Add(OgsOtaDeltaFile.FromDictionary(fObj));
                    }
                }
            }

            string sigV2 = OgsJsonHelpers.GetString(dict, "ed25519_sig_v2_b64",
                OgsJsonHelpers.GetString(dict, "ed25519SigV2B64", ""));
            int sigVer = OgsJsonHelpers.GetInt(dict, "signature_version",
                OgsJsonHelpers.GetInt(dict, "signatureVersion", string.IsNullOrEmpty(sigV2) ? 1 : 2));

            return new OgsOtaManifest
            {
                release_id = OgsJsonHelpers.GetString(dict, "release_id", ""),
                tenant_id = OgsJsonHelpers.GetString(dict, "tenant_id", ""),
                app_id = OgsJsonHelpers.GetString(dict, "app_id", ""),
                game_slug = OgsJsonHelpers.GetString(dict, "game_slug",
                    OgsJsonHelpers.GetString(dict, "gameSlug", "")),
                platform = OgsJsonHelpers.GetString(dict, "platform", ""),
                signed_platform = OgsJsonHelpers.GetString(dict, "signed_platform",
                    OgsJsonHelpers.GetString(dict, "signedPlatform", "")),
                channel = OgsJsonHelpers.GetString(dict, "channel", "prod"),
                bundle_type = OgsJsonHelpers.GetString(dict, "bundle_type", ""),
                build_profile = OgsJsonHelpers.GetString(dict, "build_profile", ""),
                version = OgsJsonHelpers.GetString(dict, "version", ""),
                min_native_version = OgsJsonHelpers.GetString(dict, "min_native_version",
                    OgsJsonHelpers.GetString(dict, "minNativeVersion", "")),
                url = OgsJsonHelpers.GetString(dict, "url", ""),
                sha256 = OgsJsonHelpers.GetString(dict, "sha256", ""),
                size_bytes = OgsJsonHelpers.GetLong(dict, "size_bytes",
                    OgsJsonHelpers.GetLong(dict, "sizeBytes", 0L)),
                rollout_percent = OgsJsonHelpers.GetInt(dict, "rollout_percent", 100),
                mandatory = OgsJsonHelpers.GetBool(dict, "mandatory", false),
                force_store_update = OgsJsonHelpers.GetBool(dict, "force_store_update",
                    OgsJsonHelpers.GetBool(dict, "forceStoreUpdate", false)),
                store_url = OgsJsonHelpers.GetString(dict, "store_url",
                    OgsJsonHelpers.GetString(dict, "storeUrl", "")),
                release_notes = OgsJsonHelpers.GetString(dict, "release_notes",
                    OgsJsonHelpers.GetString(dict, "releaseNotesVi", "")),
                signature_version = sigVer,
                pointer_version = OgsJsonHelpers.GetLong(dict, "pointer_version",
                    OgsJsonHelpers.GetLong(dict, "pointerVersion", 0L)),
                ed25519_sig_b64 = OgsJsonHelpers.GetString(dict, "ed25519_sig_b64",
                    OgsJsonHelpers.GetString(dict, "signature", "")),
                ed25519_sig_v2_b64 = sigV2,
                ed25519_key_id = OgsJsonHelpers.GetString(dict, "ed25519_key_id",
                    OgsJsonHelpers.GetString(dict, "ed25519KeyId", "")),
                files = files.ToArray(),
                published_at = OgsJsonHelpers.GetString(dict, "published_at",
                    OgsJsonHelpers.GetString(dict, "publishedAt", ""))
            };
        }
    }

    [Serializable]
    public sealed class OgsOtaCheckRequest
    {
        public string tenant_id = "";
        public string app_id = "";
        public string game_slug = "";
        public string platform = "unity_ios";
        public string channel = "prod";
        public string bundle_type = OgsOtaBundleTypes.UnityAddressables;
        public string native_version = "1.0.0";
        public string bundle_version = "1.0.0";
        public string device_id = "";
        public string openid = "";
        public string device_id_hash = "";

        public Dictionary<string, object> ToDictionary(string buildProfile)
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = tenant_id ?? "",
                ["app_id"] = app_id ?? "",
                ["platform"] = platform ?? "",
                ["channel"] = channel ?? "prod",
                ["bundle_type"] = bundle_type ?? "",
                ["build_profile"] = buildProfile ?? "",
                ["native_version"] = native_version ?? "",
                ["bundle_version"] = bundle_version ?? "",
                ["current_version"] = bundle_version ?? ""
            };
            if (!string.IsNullOrEmpty(game_slug)) d["game_slug"] = game_slug;
            if (!string.IsNullOrEmpty(device_id)) d["device_id"] = device_id;
            if (!string.IsNullOrEmpty(openid)) d["openid"] = openid;
            if (!string.IsNullOrEmpty(device_id_hash)) d["device_id_hash"] = device_id_hash;
            return d;
        }
    }

    [Serializable]
    public sealed class OgsOtaCheckResult
    {
        public string status = "UP_TO_DATE";
        public OgsOtaManifest manifest;
        public string store_url = "";
        public bool signature_verified = false;
    }

    [Serializable]
    public sealed class OgsOtaTelemetryEvent
    {
        public string tenant_id = "";
        public string app_id = "";
        public string platform = "";
        public string channel = "";
        public string bundle_type = "";
        public string build_profile = "";
        public string release_id = "";
        public string current_version = "";
        public string target_version = "";
        public string native_version = "";
        public string @event = "";
        public string error_code = "";
        public string rollback_reason = "";
        public long watchdog_elapsed_ms = 0;
        public string device_id_hash = "";

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenant_id"] = tenant_id ?? "",
                ["app_id"] = app_id ?? "",
                ["platform"] = platform ?? "",
                ["channel"] = channel ?? "",
                ["bundle_type"] = bundle_type ?? "",
                ["build_profile"] = build_profile ?? "",
                ["current_version"] = current_version ?? "",
                ["native_version"] = native_version ?? "",
                ["event"] = @event ?? ""
            };
            if (!string.IsNullOrEmpty(release_id)) d["release_id"] = release_id;
            if (!string.IsNullOrEmpty(target_version)) d["target_version"] = target_version;
            if (!string.IsNullOrEmpty(error_code)) d["error_code"] = error_code;
            if (!string.IsNullOrEmpty(rollback_reason)) d["rollback_reason"] = rollback_reason;
            if (watchdog_elapsed_ms > 0) d["watchdog_elapsed_ms"] = watchdog_elapsed_ms;
            if (!string.IsNullOrEmpty(device_id_hash)) d["device_id_hash"] = device_id_hash;
            return d;
        }
    }

    /// <summary>
    /// Non-invasive hook allowing Unity Addressables games to reload remote catalogs and preload
    /// delta bundles when OGSDK.ota determines an update is verified and safe to apply.
    /// </summary>
    public interface IOgsAddressablesCatalogHook
    {
        void LoadCatalogAndPreloadBundles(
            OgsOtaManifest manifest,
            OgsOtaDeltaFile[] deltaFiles,
            Action onReady,
            Action<string> onFailed);
    }

    /// <summary>
    /// Optional extension allowing Addressables hooks to execute a real catalog rollback
    /// back to lastKnownGoodVersion when the 10s watchdog expires or bundle loading fails.
    /// </summary>
    public interface IOgsRollbackableAddressablesCatalogHook : IOgsAddressablesCatalogHook
    {
        void RollbackToVersion(string lastKnownGoodVersion, OgsOtaRollbackEvent rollbackEvent);
    }

    public readonly struct OgsSemver : IComparable<OgsSemver>
    {
        public ulong Major { get; }
        public ulong Minor { get; }
        public ulong Patch { get; }
        public string[] Prerelease { get; }

        public OgsSemver(ulong major, ulong minor, ulong patch, string[] prerelease)
        {
            Major = major;
            Minor = minor;
            Patch = patch;
            Prerelease = prerelease ?? Array.Empty<string>();
        }

        public int CompareTo(OgsSemver other)
        {
            int c = Major.CompareTo(other.Major);
            if (c != 0) return c;
            c = Minor.CompareTo(other.Minor);
            if (c != 0) return c;
            c = Patch.CompareTo(other.Patch);
            if (c != 0) return c;

            bool hasPreA = Prerelease.Length > 0;
            bool hasPreB = other.Prerelease.Length > 0;
            if (!hasPreA && !hasPreB) return 0;
            if (!hasPreA) return 1;
            if (!hasPreB) return -1;

            int len = Math.Max(Prerelease.Length, other.Prerelease.Length);
            for (int i = 0; i < len; i++)
            {
                if (i >= Prerelease.Length) return -1;
                if (i >= other.Prerelease.Length) return 1;
                string pa = Prerelease[i];
                string pb = other.Prerelease[i];
                if (string.Equals(pa, pb, StringComparison.Ordinal)) continue;

                bool numA = IsAsciiDigits(pa);
                bool numB = IsAsciiDigits(pb);
                if (numA && numB)
                {
                    ulong na = ulong.Parse(pa, NumberStyles.None, CultureInfo.InvariantCulture);
                    ulong nb = ulong.Parse(pb, NumberStyles.None, CultureInfo.InvariantCulture);
                    return na.CompareTo(nb);
                }
                if (numA) return -1;
                if (numB) return 1;
                return string.CompareOrdinal(pa, pb) < 0 ? -1 : 1;
            }
            return 0;
        }

        internal static bool IsAsciiDigits(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] < '0' || s[i] > '9') return false;
            }
            return true;
        }
    }

    public static class OgsOtaCanonical
    {
        public const string EmptyFilesSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        public const int MaxAssetPathUtf8Bytes = 512;

        // Always use \A and \z (never ^/$) so trailing newlines cannot bypass regex checks in .NET.
        private static readonly Regex Sha256HexRegex = new Regex(@"\A[0-9a-f]{64}\z", RegexOptions.Compiled);
        private static readonly Regex WindowsDriveRegex = new Regex(@"\A[A-Za-z]:", RegexOptions.Compiled);
        private static readonly Regex SemverRegex = new Regex(
            @"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\z",
            RegexOptions.Compiled);
        private static readonly Regex ForbiddenAssetExtRegex = new Regex(
            @"\.(dex|so|dylib|dll|exe|apk|ipa|odex|vdex|jar|framework|xcframework|aar|aab|apks|appex|bundle)\z",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex VersionedSharedObjectRegex = new Regex(
            @"\.so(\.[0-9]+)+\z",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly HashSet<string> StoreSafeAllowedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "apps.apple.com",
            "itunes.apple.com",
            "play.google.com"
        };

        public static string BuildCanonicalString(
            string tenantId,
            string appId,
            string platform,
            string channel,
            string bundleType,
            string version,
            string minNativeVersion,
            string sha256,
            long sizeBytes,
            string gameSlug = null)
        {
            if (!string.IsNullOrEmpty(gameSlug))
            {
                return string.Join("|", new[]
                {
                    "v1g",
                    gameSlug,
                    tenantId ?? "",
                    appId ?? "",
                    platform ?? "",
                    channel ?? "",
                    bundleType ?? "",
                    version ?? "",
                    minNativeVersion ?? "",
                    sha256 ?? "",
                    sizeBytes.ToString(CultureInfo.InvariantCulture)
                });
            }
            return string.Join("|", new[]
            {
                "v1",
                tenantId ?? "",
                appId ?? "",
                platform ?? "",
                channel ?? "",
                bundleType ?? "",
                version ?? "",
                minNativeVersion ?? "",
                sha256 ?? "",
                sizeBytes.ToString(CultureInfo.InvariantCulture)
            });
        }

        /// <summary>
        /// Computes SHA-256 lower-hex over files[] sorted ascending by path:
        /// SHA-256(join(sort_by_path_asc(files).map(f => f.path + '\0' + f.sha256 + '\0' + f.size_bytes + '\n')))
        /// matching contracts/test-vectors/ota-ed25519-canonical.json.
        /// </summary>
        public static string ComputeFilesSha256(OgsOtaDeltaFile[] files)
        {
            if (files == null || files.Length == 0)
            {
                return EmptyFilesSha256;
            }
            var sorted = new List<OgsOtaDeltaFile>(files.Length);
            foreach (var f in files)
            {
                if (f != null) sorted.Add(f);
            }
            if (sorted.Count == 0)
            {
                return EmptyFilesSha256;
            }
            sorted.Sort((a, b) => string.CompareOrdinal(a.path ?? "", b.path ?? ""));

            var sb = new StringBuilder(sorted.Count * 96);
            foreach (var f in sorted)
            {
                sb.Append(f.path ?? "");
                sb.Append('\0');
                sb.Append(f.sha256 ?? "");
                sb.Append('\0');
                sb.Append(f.size_bytes.ToString(CultureInfo.InvariantCulture));
                sb.Append('\n');
            }
            return ComputeSha256Hex(Encoding.UTF8.GetBytes(sb.ToString()));
        }

        /// <summary>
        /// Builds canonical OTA v2 signing string matching contracts/test-vectors/ota-ed25519-canonical.json:
        /// - App-level (gameSlug empty): v2|tenant_id|app_id|platform|channel|bundle_type|version|min_native_version|sha256|size_bytes|force_store_update|store_url|files_sha256|pointer_version
        /// - Per-game (gameSlug non-empty): v2g|game_slug|tenant_id|app_id|platform|channel|bundle_type|version|min_native_version|sha256|size_bytes|force_store_update|store_url|files_sha256|pointer_version
        /// </summary>
        public static string BuildCanonicalStringV2(
            string tenantId,
            string appId,
            string platform,
            string channel,
            string bundleType,
            string version,
            string minNativeVersion,
            string sha256,
            long sizeBytes,
            bool forceStoreUpdate,
            string storeUrl,
            OgsOtaDeltaFile[] files,
            long pointerVersion,
            string gameSlug = null)
        {
            string filesSha256 = forceStoreUpdate ? EmptyFilesSha256 : ComputeFilesSha256(files);
            if (!string.IsNullOrEmpty(gameSlug))
            {
                return string.Join("|", new[]
                {
                    "v2g",
                    gameSlug,
                    tenantId ?? "",
                    appId ?? "",
                    platform ?? "",
                    channel ?? "",
                    bundleType ?? "",
                    version ?? "",
                    minNativeVersion ?? "",
                    forceStoreUpdate ? "" : (sha256 ?? ""),
                    (forceStoreUpdate ? 0L : sizeBytes).ToString(CultureInfo.InvariantCulture),
                    forceStoreUpdate ? "true" : "false",
                    storeUrl ?? "",
                    filesSha256,
                    pointerVersion.ToString(CultureInfo.InvariantCulture)
                });
            }
            return string.Join("|", new[]
            {
                "v2",
                tenantId ?? "",
                appId ?? "",
                platform ?? "",
                channel ?? "",
                bundleType ?? "",
                version ?? "",
                minNativeVersion ?? "",
                forceStoreUpdate ? "" : (sha256 ?? ""),
                (forceStoreUpdate ? 0L : sizeBytes).ToString(CultureInfo.InvariantCulture),
                forceStoreUpdate ? "true" : "false",
                storeUrl ?? "",
                filesSha256,
                pointerVersion.ToString(CultureInfo.InvariantCulture)
            });
        }

        public static string ComputeSha256Hex(byte[] data)
        {
            using var sha = SHA256.Create();
            byte[] digest = sha.ComputeHash(data ?? Array.Empty<byte>());
            var sb = new StringBuilder(digest.Length * 2);
            for (int i = 0; i < digest.Length; i++)
            {
                sb.Append(digest[i].ToString("x2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        public static int ComputeCanaryBucket(
            string tenantId,
            string appId,
            string channel,
            string bundleType,
            string version,
            string subject)
        {
            string input = string.Join("|", new[]
            {
                "v1",
                tenantId,
                appId,
                channel,
                bundleType,
                version,
                subject
            });
            using var sha = SHA256.Create();
            byte[] digest = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
            uint uint32Be = ((uint)digest[0] << 24)
                | ((uint)digest[1] << 16)
                | ((uint)digest[2] << 8)
                | digest[3];
            return (int)(uint32Be % 100u);
        }

        public static bool IsCanaryEligible(
            string tenantId,
            string appId,
            string channel,
            string bundleType,
            string version,
            string subject,
            int rolloutPercent)
        {
            if (rolloutPercent <= 0) return false;
            if (rolloutPercent >= 100) return true;
            return ComputeCanaryBucket(tenantId, appId, channel, bundleType, version, subject) < rolloutPercent;
        }

        public static bool TryParseSemver(string value, out OgsSemver semver)
        {
            semver = default;
            if (string.IsNullOrEmpty(value)) return false;

            Match m = SemverRegex.Match(value);
            if (!m.Success) return false;

            if (!ulong.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong major)
                || !ulong.TryParse(m.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong minor)
                || !ulong.TryParse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong patch))
            {
                return false;
            }

            string[] prerelease = Array.Empty<string>();
            if (m.Groups[4].Success)
            {
                string[] parts = m.Groups[4].Value.Split('.');
                for (int i = 0; i < parts.Length; i++)
                {
                    string part = parts[i];
                    if (string.IsNullOrEmpty(part)) return false;
                    if (OgsSemver.IsAsciiDigits(part))
                    {
                        if (part.Length > 1 && part[0] == '0') return false;
                        if (!ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                        {
                            return false;
                        }
                    }
                }
                prerelease = parts;
            }

            semver = new OgsSemver(major, minor, patch, prerelease);
            return true;
        }

        public static OgsSemver ParseSemver(string value)
        {
            if (!TryParseSemver(value, out OgsSemver parsed))
            {
                throw new OgsValidationException($"Invalid SemVer 2.0.0 version '{value}'.");
            }
            return parsed;
        }

        public static int CompareSemver(string a, string b)
        {
            var va = ParseSemver(a);
            var vb = ParseSemver(b);
            return va.CompareTo(vb);
        }

        public static void ValidateSha256Hex(string sha256)
        {
            if (string.IsNullOrEmpty(sha256) || !Sha256HexRegex.IsMatch(sha256))
            {
                throw new OgsValidationException($"Invalid OTA sha256 '{sha256}'.");
            }
        }

        /// <summary>
        /// Enforces UTF-8 byte ceiling (512 bytes), zip-slip defense, Unicode combining-mark defense,
        /// and hardened executable denylist synchronized with contracts/test-vectors/semver-and-zip-security.json.
        /// </summary>
        public static void ValidateAssetPackEntryPath(string entryPath)
        {
            if (string.IsNullOrEmpty(entryPath))
            {
                throw new OgsValidationException("Invalid ASSET_PACK_ZIP entry path: empty.");
            }
            if (Encoding.UTF8.GetByteCount(entryPath) > MaxAssetPathUtf8Bytes)
            {
                throw new OgsValidationException(
                    $"Invalid ASSET_PACK_ZIP entry path exceeds {MaxAssetPathUtf8Bytes} UTF-8 bytes.");
            }

            for (int i = 0; i < entryPath.Length; i++)
            {
                char ch = entryPath[i];
                if (ch < 0x20 || ch == 0x7F)
                {
                    throw new OgsValidationException($"Control character blocked in ASSET_PACK_ZIP entry path: '{entryPath}'.");
                }
            }

            if (entryPath.StartsWith("/", StringComparison.Ordinal)
                || entryPath.StartsWith("\\", StringComparison.Ordinal)
                || entryPath.IndexOf('\\') >= 0
                || WindowsDriveRegex.IsMatch(entryPath))
            {
                throw new OgsPolicyException($"Zip-slip path blocked in ASSET_PACK_ZIP: '{entryPath}'.");
            }

            string[] segments = entryPath.Split(new[] { '/' }, StringSplitOptions.None);
            foreach (var rawSeg in segments)
            {
                if (string.IsNullOrEmpty(rawSeg))
                {
                    throw new OgsPolicyException($"Empty path segment blocked in ASSET_PACK_ZIP: '{entryPath}'.");
                }

                // Block orphaned leading Unicode combining/format marks (e.g. "../\u0301evil", "lib.dylib/\u0301x").
                UnicodeCategory firstCat = CharUnicodeInfo.GetUnicodeCategory(rawSeg[0]);
                if (IsCombiningOrFormatCategory(firstCat))
                {
                    throw new OgsPolicyException($"Unicode combining mark bypass blocked in ASSET_PACK_ZIP: '{entryPath}'.");
                }

                string normalized = rawSeg.Normalize(NormalizationForm.FormKC);
                string trimmed = normalized.Trim();
                string stripped = trimmed.TrimEnd(' ', '\t', '.');
                string withoutCombining = StripCombiningMarks(stripped);

                if (trimmed == ".." || trimmed == "." || stripped == ".." || stripped == "."
                    || withoutCombining == ".." || withoutCombining == "." || string.IsNullOrEmpty(stripped))
                {
                    throw new OgsPolicyException($"Zip-slip traversal blocked in ASSET_PACK_ZIP: '{entryPath}'.");
                }

                if (IsForbiddenExecutableSegment(stripped) || IsForbiddenExecutableSegment(withoutCombining))
                {
                    throw new OgsPolicyException($"Executable entry forbidden inside ASSET_PACK_ZIP: '{entryPath}'.");
                }
            }
        }

        private static bool IsCombiningOrFormatCategory(UnicodeCategory category)
        {
            return category == UnicodeCategory.NonSpacingMark
                || category == UnicodeCategory.SpacingCombiningMark
                || category == UnicodeCategory.EnclosingMark
                || category == UnicodeCategory.Format;
        }

        private static string StripCombiningMarks(string input)
        {
            var sb = new StringBuilder(input.Length);
            for (int i = 0; i < input.Length; i++)
            {
                char ch = input[i];
                if (!IsCombiningOrFormatCategory(CharUnicodeInfo.GetUnicodeCategory(ch)))
                {
                    sb.Append(ch);
                }
            }
            return sb.ToString();
        }

        public static bool IsForbiddenExecutableSegment(string segment)
        {
            if (string.IsNullOrEmpty(segment)) return false;
            string clean = segment.Trim().TrimEnd(' ', '\t', '.');
            if (string.IsNullOrEmpty(clean)) return false;
            return ForbiddenAssetExtRegex.IsMatch(clean) || VersionedSharedObjectRegex.IsMatch(clean);
        }

        /// <summary>
        /// Strict Uri host validation: HTTPS is mandatory for ALL bundle_types
        /// (rejects http://localhost.evil.com, http://cdn.example.com, cleartext HTTP).
        /// For ASSET_PACK_ZIP, also rejects executable segments in the URL path.
        /// </summary>
        public static void ValidateBundleUrl(string url, string bundleType)
        {
            if (string.IsNullOrWhiteSpace(url)
                || !Uri.TryCreate(url, UriKind.Absolute, out Uri uri)
                || !string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrEmpty(uri.Host)
                || !string.IsNullOrEmpty(uri.UserInfo))
            {
                throw new OgsValidationException($"OTA bundle URL must be a valid https:// URI: '{url}'.");
            }

            if (string.Equals(bundleType, OgsOtaBundleTypes.AssetPackZip, StringComparison.Ordinal))
            {
                string decodedPath = Uri.UnescapeDataString(uri.AbsolutePath ?? "");
                string[] segments = decodedPath.Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (var seg in segments)
                {
                    if (IsForbiddenExecutableSegment(seg))
                    {
                        throw new OgsPolicyException($"Executable bundle URL forbidden inside ASSET_PACK_ZIP: '{url}'.");
                    }
                }
            }
        }

        public static void ValidateAssetPackUrl(string url)
        {
            ValidateBundleUrl(url, OgsOtaBundleTypes.AssetPackZip);
        }

        /// <summary>
        /// Validates force_store_update store_url.
        /// Under STORE_SAFE, strictly allowlists only apps.apple.com, play.google.com, and market://details.
        /// </summary>
        public static void ValidateStoreUrl(string storeUrl, string buildProfile)
        {
            if (string.IsNullOrWhiteSpace(storeUrl)
                || !Uri.TryCreate(storeUrl, UriKind.Absolute, out Uri uri)
                || !string.IsNullOrEmpty(uri.UserInfo))
            {
                throw new OgsValidationException($"Invalid store_url '{storeUrl}'.");
            }

            bool isHttps = string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase);
            bool isMarket = string.Equals(uri.Scheme, "market", StringComparison.OrdinalIgnoreCase);
            bool isStoreSafe = string.IsNullOrEmpty(buildProfile)
                || string.Equals(buildProfile, "STORE_SAFE", StringComparison.Ordinal);

            if (isStoreSafe)
            {
                if (isHttps && !string.IsNullOrEmpty(uri.Host) && StoreSafeAllowedHosts.Contains(uri.Host))
                {
                    return;
                }
                if (isMarket && string.Equals(uri.Host, "details", StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
                throw new OgsPolicyException(
                    $"store_url '{storeUrl}' is forbidden under STORE_SAFE (only apps.apple.com, itunes.apple.com, play.google.com, and market://details are allowed).");
            }

            if ((isHttps && !string.IsNullOrEmpty(uri.Host))
                || (isMarket && string.Equals(uri.Host, "details", StringComparison.OrdinalIgnoreCase)))
            {
                return;
            }
            throw new OgsValidationException($"store_url must use https:// or market://details, got '{storeUrl}'.");
        }
    }

    /// <summary>
    /// Thin native Unity OGSDK.ota client delegating HTTP/crypto operations to native iOS/Android/Web
    /// bridges while enforcing canonical v2 verification, security vectors, in-game guards,
    /// and a real 10s auto-rollback watchdog.
    /// </summary>
    public sealed class OgsOtaClient : IDisposable
    {
        private const string PointerVersionStoragePrefix = "ogs_ota_ptr:";
        private const string LatestPointerVersionStoragePrefix = "ogs_ota_ptr_latest:";

        private static readonly HashSet<string> ValidChannels = new HashSet<string>(StringComparer.Ordinal)
        {
            "dev", "staging", "prod"
        };

        private static readonly HashSet<string> ValidPlatforms = new HashSet<string>(StringComparer.Ordinal)
        {
            "ios", "android", "web", "unity_ios", "unity_android", "all"
        };

        private readonly OgsInitOptions _options;
        private readonly IOgsBillingProfile _profile;
        private readonly IOgsNativeBridge _bridge;
        private readonly IOgsAsyncNativeBridge _asyncBridge;
        private readonly IOtaStateStore _stateStore;
        private readonly HashSet<string> _allowedBundleTypes;
        private readonly Dictionary<string, long> _lastPointerVersions = new Dictionary<string, long>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _verifiedManifestProvenance = new Dictionary<string, string>(StringComparer.Ordinal);

        private bool _applyBlocked;
        private OgsOtaManifest _deferredManifest;
        private IOgsAddressablesCatalogHook _deferredCatalogHook;
        private Action<OgsOtaRollbackEvent> _deferredOnRollback;
        private long _lastPointerVersion;
        private OgsOtaRollbackEvent _lastBootRollbackEvent;

        public OgsOtaWatchdog Watchdog { get; }
        public bool IsApplyBlocked => _applyBlocked;
        public bool HasDeferredUpdate => _deferredManifest != null;
        public long LastPointerVersion => _lastPointerVersion;
        public OgsOtaRollbackEvent LastBootRollbackEvent => _lastBootRollbackEvent;

        public OgsOtaClient(
            OgsInitOptions options,
            IOgsBillingProfile profile,
            IOgsNativeBridge bridge,
            IOtaStateStore stateStore = null,
            IOtaWatchdogClock clock = null,
            IOtaWatchdogTimer timer = null,
            int maxBootAttempts = OgsOtaWatchdog.DefaultMaxBootAttempts,
            Action<Action> mainThreadDispatcher = null,
            Action<Exception> onRollbackError = null)
        {
            _options = options ?? throw new OgsValidationException("OgsInitOptions is required.");
            _profile = profile ?? throw new OgsValidationException("IOgsBillingProfile is required.");
            _bridge = bridge ?? throw new OgsValidationException("IOgsNativeBridge is required.");
            _asyncBridge = bridge as IOgsAsyncNativeBridge;
            _stateStore = stateStore ?? new PlayerPrefsOtaStateStore();

            string[] allowed = (profile as IOgsOtaProfile)?.AllowedOtaBundleTypes
                ?? OgsOtaBundleTypes.StoreSafeBundleTypes;
            _allowedBundleTypes = new HashSet<string>(allowed, StringComparer.Ordinal);

            string initialVer = !string.IsNullOrEmpty(options.OtaInitialBundleVersion)
                ? options.OtaInitialBundleVersion
                : options.Version;
            Watchdog = new OgsOtaWatchdog(
                timeoutMs: options.OtaWatchdogTimeoutMs > 0 ? options.OtaWatchdogTimeoutMs : OgsOtaWatchdog.DefaultTimeoutMs,
                initialVersion: initialVer,
                stateStore: _stateStore,
                clock: clock,
                timer: timer,
                maxBootAttempts: maxBootAttempts,
                mainThreadDispatcher: mainThreadDispatcher,
                onRollbackError: onRollbackError);

            // Load last verified v2 pointer version for this app so LastPointerVersion survives cold restarts.
            if (LoadPersistedPointerVersion(BuildLatestPointerVersionStorageKey(options.TenantId, options.AppId), out long persistedLatest))
            {
                _lastPointerVersion = persistedLatest;
            }

            // Automatically run crash-surviving boot recovery on startup (boot 1: 0->1 & re-arm; boot 2: rollback).
            _lastBootRollbackEvent = CheckBootCrashRecovery(options.OtaOnBootRollback);
        }

        public long GetLastPointerVersion(string tenantId, string appId, string channel, string bundleType, string gameSlug = "")
        {
            string key = BuildPointerVersionStorageKey(tenantId, appId, channel, bundleType, gameSlug);
            return LoadPersistedPointerVersion(key, out long ver) ? ver : 0L;
        }

        public void AssertBundleTypeAllowed(string bundleType)
        {
            if (string.IsNullOrEmpty(bundleType) || !_allowedBundleTypes.Contains(bundleType))
            {
                throw new OgsPolicyException(
                    $"OTA bundle_type '{bundleType}' is forbidden under build profile '{_profile.BuildProfile}'.");
            }
        }

        public OgsOtaRollbackEvent CheckBootCrashRecovery(Action<OgsOtaRollbackEvent> onRollback = null)
        {
            return Watchdog.CheckBootCrashRecovery(evt =>
            {
                try
                {
                    onRollback?.Invoke(evt);
                }
                finally
                {
                    EmitRollbackTelemetryNonBlocking(null, evt);
                }
            });
        }

        public OgsOtaCheckResult CheckForUpdate(OgsOtaCheckRequest request)
        {
            string payload = PrepareCheckRequestPayload(request);
            string raw = _bridge.OtaCheckForUpdateJson(payload);
            return ParseAndValidateCheckResult(raw, request);
        }

        public async Task<OgsOtaCheckResult> CheckForUpdateAsync(OgsOtaCheckRequest request)
        {
            string payload = PrepareCheckRequestPayload(request);
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                _asyncBridge,
                "otaCheckForUpdate",
                payload,
                () => _bridge.OtaCheckForUpdateJson(payload));
            return ParseAndValidateCheckResult(raw, request);
        }

        private string PrepareCheckRequestPayload(OgsOtaCheckRequest request)
        {
            if (request == null) throw new OgsValidationException("OgsOtaCheckRequest is required.");
            AssertBundleTypeAllowed(request.bundle_type);
            if (string.IsNullOrEmpty(request.tenant_id)) request.tenant_id = _options.TenantId;
            if (string.IsNullOrEmpty(request.app_id)) request.app_id = _options.AppId;
            if (string.IsNullOrEmpty(request.native_version)) request.native_version = _options.Version;
            OgsOtaCanonical.ParseSemver(request.native_version);
            if (!string.IsNullOrEmpty(request.bundle_version))
            {
                OgsOtaCanonical.ParseSemver(request.bundle_version);
            }
            return OgsMiniJson.Serialize(request.ToDictionary(_profile.BuildProfile));
        }

        private OgsOtaCheckResult ParseAndValidateCheckResult(string raw, OgsOtaCheckRequest request)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return new OgsOtaCheckResult { status = "UP_TO_DATE" };
            }

            object unwrapped = OgsJsonHelpers.UnwrapNativeEnvelope(raw, "otaCheckForUpdate");
            if (unwrapped == null)
            {
                return new OgsOtaCheckResult { status = "UP_TO_DATE" };
            }
            if (!(unwrapped is Dictionary<string, object> dict))
            {
                throw new OgsValidationException("Invalid OTA check result payload.");
            }

            string status = OgsJsonHelpers.GetString(dict, "status", "UP_TO_DATE");
            var manifestObj = OgsJsonHelpers.GetObject(dict, "manifest");
            OgsOtaManifest manifest = manifestObj != null ? OgsOtaManifest.FromDictionary(manifestObj) : null;
            string storeUrl = OgsJsonHelpers.GetString(dict, "store_url",
                OgsJsonHelpers.GetString(dict, "storeUrl", manifest?.store_url ?? ""));
            bool sigVerified = OgsJsonHelpers.GetBool(dict, "signature_verified",
                OgsJsonHelpers.GetBool(dict, "signatureVerified", false));

            if (string.Equals(status, "UP_TO_DATE", StringComparison.Ordinal))
            {
                return new OgsOtaCheckResult { status = "UP_TO_DATE" };
            }

            if (manifest == null || string.IsNullOrEmpty(manifest.release_id))
            {
                throw new OgsValidationException(
                    $"OTA status '{status}' requires a valid manifest with non-empty release_id.");
            }

            ValidateManifestScopeAndProfile(manifest, request);
            ValidatePointerVersionMonotonic(manifest);

            if (string.Equals(status, "FORCE_STORE_UPDATE", StringComparison.Ordinal)
                || manifest.force_store_update
                || OgsOtaCanonical.CompareSemver(request.native_version, manifest.min_native_version) < 0)
            {
                OgsOtaCanonical.ValidateStoreUrl(storeUrl, _profile.BuildProfile);
                bool isProd = string.Equals(request.channel, "prod", StringComparison.Ordinal)
                    || string.Equals(manifest.channel, "prod", StringComparison.Ordinal);
                if (isProd && (!sigVerified || string.IsNullOrEmpty(manifest.ed25519_sig_v2_b64)))
                {
                    throw new OgsOtaVerificationException(
                        "OTA_ED25519_INVALID",
                        $"Canonical v2 Ed25519 signature verification is mandatory for prod force_store_update release '{manifest.release_id}'.");
                }
                manifest.signature_verified = sigVerified;
                if (sigVerified)
                {
                    RecordVerifiedManifestProvenance(manifest);
                    RecordPointerVersionIfNewer(manifest, sigVerified);
                }
                return new OgsOtaCheckResult
                {
                    status = "FORCE_STORE_UPDATE",
                    manifest = manifest,
                    store_url = storeUrl,
                    signature_verified = sigVerified
                };
            }

            if (!string.Equals(status, "UPDATE_AVAILABLE", StringComparison.Ordinal))
            {
                throw new OgsValidationException($"Unsupported OTA check status '{status}'.");
            }

            ValidateManifest(manifest);
            bool prodChannel = string.Equals(request.channel, "prod", StringComparison.Ordinal)
                || string.Equals(manifest.channel, "prod", StringComparison.Ordinal);
            bool hasSignature = !string.IsNullOrEmpty(manifest.ed25519_sig_v2_b64)
                || !string.IsNullOrEmpty(manifest.ed25519_sig_b64);
            if (prodChannel && (!sigVerified || !hasSignature))
            {
                throw new OgsOtaVerificationException(
                    "OTA_ED25519_INVALID",
                    $"Ed25519 signature verification is mandatory for prod release '{manifest.release_id}'.");
            }

            manifest.signature_verified = sigVerified;
            if (sigVerified)
            {
                RecordVerifiedManifestProvenance(manifest);
                RecordPointerVersionIfNewer(manifest, sigVerified);
            }

            return new OgsOtaCheckResult
            {
                status = "UPDATE_AVAILABLE",
                manifest = manifest,
                store_url = storeUrl,
                signature_verified = sigVerified
            };
        }

        public Dictionary<string, object> DownloadUpdate(OgsOtaManifest manifest)
        {
            ValidateManifestForApply(manifest, requireVerifiedProvenanceForProd: false);
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["manifest"] = manifest.ToDictionary(),
                ["build_profile"] = _profile.BuildProfile
            });
            string raw = _bridge.OtaDownloadUpdateJson(payload);
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "otaDownloadUpdate");
        }

        public async Task<Dictionary<string, object>> DownloadUpdateAsync(OgsOtaManifest manifest)
        {
            ValidateManifestForApply(manifest, requireVerifiedProvenanceForProd: false);
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["manifest"] = manifest.ToDictionary(),
                ["build_profile"] = _profile.BuildProfile
            });
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                _asyncBridge,
                "otaDownloadUpdate",
                payload,
                () => _bridge.OtaDownloadUpdateJson(payload));
            return OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "otaDownloadUpdate");
        }

        /// <summary>
        /// Applies an OTA update through the native bridge after re-verifying scope/profile/manifest
        /// and persisting the pending watchdog boot marker BEFORE apply executes.
        /// </summary>
        public Dictionary<string, object> ApplyUpdate(
            OgsOtaManifest manifest,
            Action<OgsOtaRollbackEvent> onRollback = null,
            string downloadId = "")
        {
            ValidateManifestForApply(manifest, requireVerifiedProvenanceForProd: false);
            if (_applyBlocked)
            {
                return new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["status"] = "DEFERRED",
                    ["version"] = manifest.version,
                    ["reason"] = "apply_blocked"
                };
            }

            Watchdog.Arm(manifest.version, evt =>
            {
                try
                {
                    onRollback?.Invoke(evt);
                }
                finally
                {
                    EmitRollbackTelemetryNonBlocking(manifest, evt);
                }
            }, manifest.release_id);

            try
            {
                var reqDict = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["manifest"] = manifest.ToDictionary(),
                    ["build_profile"] = _profile.BuildProfile
                };
                if (!string.IsNullOrEmpty(downloadId))
                {
                    reqDict["download_id"] = downloadId;
                }
                string payload = OgsMiniJson.Serialize(reqDict);
                string raw = _bridge.OtaApplyUpdateJson(payload);
                var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "otaApplyUpdate");
                RecordPointerVersionIfNewer(manifest, manifest.signature_verified);
                return data;
            }
            catch
            {
                Watchdog.TriggerRollback("native_apply_failed");
                throw;
            }
        }

        public async Task<Dictionary<string, object>> ApplyUpdateAsync(
            OgsOtaManifest manifest,
            Action<OgsOtaRollbackEvent> onRollback = null,
            string downloadId = "")
        {
            ValidateManifestForApply(manifest, requireVerifiedProvenanceForProd: false);
            if (_applyBlocked)
            {
                return new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["status"] = "DEFERRED",
                    ["version"] = manifest.version,
                    ["reason"] = "apply_blocked"
                };
            }

            Watchdog.Arm(manifest.version, evt =>
            {
                try
                {
                    onRollback?.Invoke(evt);
                }
                finally
                {
                    EmitRollbackTelemetryNonBlocking(manifest, evt);
                }
            }, manifest.release_id);

            try
            {
                var reqDict = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["manifest"] = manifest.ToDictionary(),
                    ["build_profile"] = _profile.BuildProfile
                };
                if (!string.IsNullOrEmpty(downloadId))
                {
                    reqDict["download_id"] = downloadId;
                }
                string payload = OgsMiniJson.Serialize(reqDict);
                string raw = await OgsNativeAsyncExecutor.RunAsync(
                    _asyncBridge,
                    "otaApplyUpdate",
                    payload,
                    () => _bridge.OtaApplyUpdateJson(payload));
                var data = OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "otaApplyUpdate");
                RecordPointerVersionIfNewer(manifest, manifest.signature_verified);
                return data;
            }
            catch
            {
                Watchdog.TriggerRollback("native_apply_failed");
                throw;
            }
        }

        /// <summary>
        /// Confirms active OTA version. Returns false if local watchdog OR native bridge has already rolled back.
        /// </summary>
        public bool MarkReady()
        {
            if (!Watchdog.TryMarkReady(out _))
            {
                return false;
            }
            string raw = _bridge.OtaMarkReadyJson("{}");
            return ParseNativeMarkReadyConfirmed(raw);
        }

        public async Task<bool> MarkReadyAsync()
        {
            if (!Watchdog.TryMarkReady(out _))
            {
                return false;
            }
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                _asyncBridge,
                "otaMarkReady",
                "{}",
                () => _bridge.OtaMarkReadyJson("{}"));
            return ParseNativeMarkReadyConfirmed(raw);
        }

        private bool ParseNativeMarkReadyConfirmed(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return true;
            }
            object unwrapped = OgsJsonHelpers.UnwrapNativeEnvelope(raw, "otaMarkReady");
            if (unwrapped is Dictionary<string, object> dict)
            {
                return OgsJsonHelpers.GetBool(dict, "confirmed", true);
            }
            if (unwrapped is bool b)
            {
                return b;
            }
            return true;
        }

        public void SetApplyBlocked(bool blocked)
        {
            _applyBlocked = blocked;
            string payload = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["blocked"] = blocked
            });
            string raw = _bridge.OtaSetApplyBlockedJson(payload);
            if (!string.IsNullOrWhiteSpace(raw))
            {
                OgsJsonHelpers.UnwrapNativeEnvelope(raw, "otaSetApplyBlocked");
            }
        }

        /// <summary>
        /// Applies a Unity Addressables update:
        /// 1. Re-verifies scope, build_profile, verified Ed25519 provenance on prod, HTTPS URL, SemVer, and zip denylist.
        /// 2. Persists pending boot marker and arms the 10s rollback watchdog BEFORE calling LoadCatalogAndPreloadBundles.
        /// 3. Performs real rollback (via IOgsRollbackableAddressablesCatalogHook and/or onRollback callback) on failure or timeout.
        /// </summary>
        public bool ApplyAddressablesUpdate(
            OgsOtaManifest manifest,
            IOgsAddressablesCatalogHook catalogHook,
            Action<OgsOtaRollbackEvent> onRollback = null)
        {
            if (manifest == null) throw new OgsValidationException("OgsOtaManifest is required.");
            if (catalogHook == null) throw new OgsValidationException("IOgsAddressablesCatalogHook is required.");

            ValidateManifestForApply(manifest, requireVerifiedProvenanceForProd: true);

            if (_applyBlocked)
            {
                _deferredManifest = manifest;
                _deferredCatalogHook = catalogHook;
                _deferredOnRollback = onRollback;
                return false;
            }

            _deferredManifest = null;
            _deferredCatalogHook = null;
            _deferredOnRollback = null;

            Action<OgsOtaRollbackEvent> rollbackHandler = evt =>
            {
                try
                {
                    if (catalogHook is IOgsRollbackableAddressablesCatalogHook rollbackable)
                    {
                        rollbackable.RollbackToVersion(evt.ToVersion, evt);
                    }
                    onRollback?.Invoke(evt);
                }
                finally
                {
                    EmitRollbackTelemetryNonBlocking(manifest, evt);
                }
            };

            // Persist pending marker and arm 10s watchdog BEFORE loading catalog.
            Watchdog.Arm(manifest.version, rollbackHandler, manifest.release_id);

            try
            {
                catalogHook.LoadCatalogAndPreloadBundles(
                    manifest,
                    manifest.files ?? Array.Empty<OgsOtaDeltaFile>(),
                    onReady: () =>
                    {
                        if (MarkReady())
                        {
                            RecordPointerVersionIfNewer(manifest, manifest.signature_verified);
                        }
                    },
                    onFailed: reason =>
                    {
                        Watchdog.TriggerRollback(string.IsNullOrEmpty(reason)
                            ? "addressables_catalog_load_failed"
                            : reason);
                    });
            }
            catch (Exception ex)
            {
                Watchdog.TriggerRollback($"addressables_exception:{ex.GetType().Name}");
                throw;
            }

            return true;
        }

        public bool ApplyDeferredAddressablesIfReady()
        {
            if (_applyBlocked || _deferredManifest == null || _deferredCatalogHook == null)
            {
                return false;
            }
            var manifest = _deferredManifest;
            var hook = _deferredCatalogHook;
            var onRollback = _deferredOnRollback;
            _deferredManifest = null;
            _deferredCatalogHook = null;
            _deferredOnRollback = null;
            return ApplyAddressablesUpdate(manifest, hook, onRollback);
        }

        public string ReportTelemetry(OgsOtaTelemetryEvent telemetryEvent)
        {
            if (telemetryEvent == null) throw new OgsValidationException("OgsOtaTelemetryEvent is required.");
            string payload = OgsMiniJson.Serialize(telemetryEvent.ToDictionary());
            string raw = _bridge.OtaReportTelemetryJson(payload);
            if (!string.IsNullOrWhiteSpace(raw))
            {
                OgsJsonHelpers.UnwrapNativeEnvelope(raw, "otaReportTelemetry");
            }
            return raw;
        }

        public async Task<string> ReportTelemetryAsync(OgsOtaTelemetryEvent telemetryEvent)
        {
            if (telemetryEvent == null) throw new OgsValidationException("OgsOtaTelemetryEvent is required.");
            string payload = OgsMiniJson.Serialize(telemetryEvent.ToDictionary());
            string raw = await OgsNativeAsyncExecutor.RunAsync(
                _asyncBridge,
                "otaReportTelemetry",
                payload,
                () => _bridge.OtaReportTelemetryJson(payload));
            if (!string.IsNullOrWhiteSpace(raw))
            {
                OgsJsonHelpers.UnwrapNativeEnvelope(raw, "otaReportTelemetry");
            }
            return raw;
        }

        public void Dispose()
        {
            Watchdog.Dispose();
        }

        private void EmitRollbackTelemetryNonBlocking(OgsOtaManifest manifest, OgsOtaRollbackEvent evt)
        {
            if (evt == null) return;
            var telemetry = new OgsOtaTelemetryEvent
            {
                tenant_id = manifest?.tenant_id ?? _options.TenantId ?? "",
                app_id = manifest?.app_id ?? _options.AppId ?? "",
                platform = manifest?.platform ?? "unity",
                channel = manifest?.channel ?? "prod",
                bundle_type = manifest?.bundle_type ?? OgsOtaBundleTypes.UnityAddressables,
                build_profile = _profile.BuildProfile,
                release_id = !string.IsNullOrEmpty(evt.ReleaseId) ? evt.ReleaseId : (manifest?.release_id ?? ""),
                current_version = evt.ToVersion,
                target_version = evt.FromVersion,
                native_version = _options.Version,
                @event = "ROLLBACK_TRIGGERED",
                rollback_reason = evt.Reason,
                watchdog_elapsed_ms = evt.ElapsedMs
            };

            string serialized = OgsMiniJson.Serialize(telemetry.ToDictionary());
            // Non-blocking best-effort dispatch via OgsNativeAsyncExecutor (WebGL-safe & Android JNI-attached).
            try
            {
                Task<string> dispatchTask = OgsNativeAsyncExecutor.RunAsync(
                    _asyncBridge,
                    "otaReportTelemetry",
                    serialized,
                    () =>
                    {
                        try
                        {
                            return _bridge.OtaReportTelemetryJson(serialized);
                        }
                        catch
                        {
                            return "";
                        }
                    });
                _ = dispatchTask.ContinueWith(_ => { }, TaskContinuationOptions.OnlyOnFaulted);
            }
            catch
            {
                // Telemetry must never break rollback.
            }
        }

        private void ValidateManifestScopeAndProfile(OgsOtaManifest manifest, OgsOtaCheckRequest request)
        {
            AssertBundleTypeAllowed(manifest.bundle_type);
            if (string.IsNullOrEmpty(manifest.build_profile)
                || !string.Equals(manifest.build_profile, _profile.BuildProfile, StringComparison.Ordinal))
            {
                throw new OgsPolicyException(
                    $"Manifest build_profile '{manifest.build_profile}' does not match '{_profile.BuildProfile}'.");
            }
            if (!string.Equals(manifest.tenant_id, request.tenant_id, StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest tenant_id '{manifest.tenant_id}' does not match requested '{request.tenant_id}'.");
            }
            if (!string.Equals(manifest.app_id, request.app_id, StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest app_id '{manifest.app_id}' does not match requested '{request.app_id}'.");
            }
            if (!string.Equals(manifest.channel, request.channel, StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest channel '{manifest.channel}' does not match requested '{request.channel}'.");
            }
            if (!string.Equals(manifest.bundle_type, request.bundle_type, StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest bundle_type '{manifest.bundle_type}' does not match requested '{request.bundle_type}'.");
            }
            if (!string.Equals(manifest.platform, request.platform, StringComparison.Ordinal)
                && !string.Equals(manifest.platform, "all", StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest platform '{manifest.platform}' does not match requested '{request.platform}'.");
            }
            string reqSlug = request.game_slug ?? "";
            string manSlug = manifest.game_slug ?? "";
            if (!string.Equals(manSlug, reqSlug, StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest game_slug '{manSlug}' does not match requested '{reqSlug}'.");
            }
        }

        private void ValidateManifestForApply(OgsOtaManifest manifest, bool requireVerifiedProvenanceForProd)
        {
            if (manifest == null) throw new OgsValidationException("OgsOtaManifest is required.");
            if (string.IsNullOrEmpty(manifest.release_id))
            {
                throw new OgsValidationException("OTA manifest missing required release_id.");
            }
            AssertBundleTypeAllowed(manifest.bundle_type);
            if (string.IsNullOrEmpty(manifest.build_profile)
                || !string.Equals(manifest.build_profile, _profile.BuildProfile, StringComparison.Ordinal))
            {
                throw new OgsPolicyException(
                    $"Manifest build_profile '{manifest.build_profile}' does not match '{_profile.BuildProfile}'.");
            }
            if (!string.IsNullOrEmpty(_options.TenantId)
                && !string.Equals(manifest.tenant_id, _options.TenantId, StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest tenant_id '{manifest.tenant_id}' does not match configured '{_options.TenantId}'.");
            }
            if (!string.Equals(manifest.app_id, _options.AppId, StringComparison.Ordinal))
            {
                throw new OgsValidationException(
                    $"Manifest app_id '{manifest.app_id}' does not match configured '{_options.AppId}'.");
            }
            if (string.IsNullOrEmpty(manifest.channel) || !ValidChannels.Contains(manifest.channel))
            {
                throw new OgsValidationException($"Invalid OTA manifest channel '{manifest.channel}'.");
            }
            if (string.IsNullOrEmpty(manifest.platform) || !ValidPlatforms.Contains(manifest.platform))
            {
                throw new OgsValidationException($"Invalid OTA manifest platform '{manifest.platform}'.");
            }
            if (manifest.force_store_update)
            {
                OgsOtaCanonical.ValidateStoreUrl(manifest.store_url, _profile.BuildProfile);
                throw new OgsPolicyException("Cannot apply OTA bundle when force_store_update is true.");
            }

            bool isProd = string.Equals(manifest.channel, "prod", StringComparison.Ordinal);
            if (isProd)
            {
                bool hasSig = !string.IsNullOrEmpty(manifest.ed25519_sig_v2_b64)
                    || !string.IsNullOrEmpty(manifest.ed25519_sig_b64);
                if (!hasSig)
                {
                    throw new OgsOtaVerificationException(
                        "OTA_ED25519_INVALID",
                        $"Unsigned prod OTA manifest '{manifest.release_id}' cannot be applied.");
                }
                if (requireVerifiedProvenanceForProd
                    && (!manifest.signature_verified || !HasVerifiedManifestProvenance(manifest)))
                {
                    throw new OgsOtaVerificationException(
                        "OTA_ED25519_INVALID",
                        $"Prod OTA manifest '{manifest.release_id}' failed verified provenance check; run CheckForUpdate first.");
                }
            }

            ValidatePointerVersionMonotonic(manifest);
            ValidateManifest(manifest);
        }

        private void ValidateManifest(OgsOtaManifest manifest)
        {
            AssertBundleTypeAllowed(manifest.bundle_type);
            OgsOtaCanonical.ParseSemver(manifest.version);
            OgsOtaCanonical.ParseSemver(manifest.min_native_version);
            OgsOtaCanonical.ValidateBundleUrl(manifest.url, manifest.bundle_type);
            OgsOtaCanonical.ValidateSha256Hex(manifest.sha256);
            if (manifest.size_bytes < 1)
            {
                throw new OgsValidationException($"Invalid OTA size_bytes '{manifest.size_bytes}'.");
            }
            if (!string.IsNullOrEmpty(manifest.store_url))
            {
                OgsOtaCanonical.ValidateStoreUrl(manifest.store_url, _profile.BuildProfile);
            }
            if (manifest.files != null)
            {
                foreach (var f in manifest.files)
                {
                    if (f == null) throw new OgsValidationException("OTA manifest files[] contains null entry.");
                    OgsOtaCanonical.ValidateSha256Hex(f.sha256);
                    if (f.size_bytes < 1)
                    {
                        throw new OgsValidationException($"Invalid OTA file size_bytes '{f.size_bytes}' for '{f.path}'.");
                    }
                    if (!string.IsNullOrEmpty(f.url))
                    {
                        OgsOtaCanonical.ValidateBundleUrl(f.url, manifest.bundle_type);
                    }
                    if (string.Equals(manifest.bundle_type, OgsOtaBundleTypes.AssetPackZip, StringComparison.Ordinal))
                    {
                        OgsOtaCanonical.ValidateAssetPackEntryPath(f.path);
                    }
                }
            }
        }

        private static bool IsV2Manifest(OgsOtaManifest manifest)
        {
            return manifest != null
                && (manifest.signature_version == 2 || !string.IsNullOrEmpty(manifest.ed25519_sig_v2_b64));
        }

        private static string BuildPointerVersionStorageKey(string tenantId, string appId, string channel, string bundleType, string gameSlug = "")
        {
            if (!string.IsNullOrEmpty(gameSlug))
            {
                return $"{PointerVersionStoragePrefix}{tenantId ?? ""}|{appId ?? ""}|{gameSlug}|{channel ?? ""}|{bundleType ?? ""}";
            }
            return $"{PointerVersionStoragePrefix}{tenantId ?? ""}|{appId ?? ""}|{channel ?? ""}|{bundleType ?? ""}";
        }

        private static string BuildLatestPointerVersionStorageKey(string tenantId, string appId)
        {
            return $"{LatestPointerVersionStoragePrefix}{tenantId ?? ""}|{appId ?? ""}";
        }

        private static string ComputeManifestProvenanceKey(OgsOtaManifest manifest)
        {
            string canonical = IsV2Manifest(manifest)
                ? manifest.BuildCanonicalStringV2()
                : manifest.BuildCanonicalString();
            return string.Join("|", new[]
            {
                manifest.release_id ?? "",
                manifest.build_profile ?? "",
                manifest.url ?? "",
                canonical,
                manifest.ed25519_sig_v2_b64 ?? "",
                manifest.ed25519_sig_b64 ?? ""
            });
        }

        private void RecordVerifiedManifestProvenance(OgsOtaManifest manifest)
        {
            if (manifest == null || string.IsNullOrEmpty(manifest.release_id)) return;
            _verifiedManifestProvenance[manifest.release_id] = ComputeManifestProvenanceKey(manifest);
        }

        private bool HasVerifiedManifestProvenance(OgsOtaManifest manifest)
        {
            if (manifest == null || string.IsNullOrEmpty(manifest.release_id)) return false;
            return _verifiedManifestProvenance.TryGetValue(manifest.release_id, out string expected)
                && string.Equals(expected, ComputeManifestProvenanceKey(manifest), StringComparison.Ordinal);
        }

        private void ValidatePointerVersionMonotonic(OgsOtaManifest manifest)
        {
            if (manifest.pointer_version < 0)
            {
                throw new OgsValidationException($"Invalid negative pointer_version '{manifest.pointer_version}'.");
            }
            string key = BuildPointerVersionStorageKey(
                manifest.tenant_id,
                manifest.app_id,
                manifest.channel,
                manifest.bundle_type,
                manifest.game_slug);
            if (!LoadPersistedPointerVersion(key, out long lastVerified))
            {
                return;
            }
            // Once this scope has verified a v2 manifest, reject any v1-only downgrade.
            if (!IsV2Manifest(manifest) || string.IsNullOrEmpty(manifest.ed25519_sig_v2_b64))
            {
                throw new OgsOtaVerificationException(
                    "OTA_V1_DOWNGRADE_FORBIDDEN",
                    $"Manifest v1 downgrade forbidden after verified v2 pointer_version {lastVerified}.");
            }
            if (manifest.pointer_version < lastVerified)
            {
                throw new OgsOtaVerificationException(
                    "OTA_POINTER_REPLAY_BLOCKED",
                    $"Stale OTA pointer_version {manifest.pointer_version} rejected (last confirmed {lastVerified}).");
            }
        }

        private bool LoadPersistedPointerVersion(string key, out long version)
        {
            if (_lastPointerVersions.TryGetValue(key, out version))
            {
                return true;
            }
            try
            {
                string raw = _stateStore.Get(key);
                if (!string.IsNullOrEmpty(raw)
                    && long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out long v))
                {
                    _lastPointerVersions[key] = v;
                    version = v;
                    return true;
                }
            }
            catch
            {
                // Ignore corrupt persisted value.
            }
            version = 0L;
            return false;
        }

        private void RecordPointerVersionIfNewer(OgsOtaManifest manifest, bool signatureVerified)
        {
            if (manifest == null
                || !signatureVerified
                || !IsV2Manifest(manifest)
                || string.IsNullOrEmpty(manifest.ed25519_sig_v2_b64)
                || manifest.pointer_version < 0)
            {
                return;
            }
            string key = BuildPointerVersionStorageKey(
                manifest.tenant_id,
                manifest.app_id,
                manifest.channel,
                manifest.bundle_type,
                manifest.game_slug);
            bool hadPrev = LoadPersistedPointerVersion(key, out long prev);
            if (hadPrev && manifest.pointer_version <= prev)
            {
                return;
            }
            _lastPointerVersions[key] = manifest.pointer_version;
            try
            {
                _stateStore.Set(key, manifest.pointer_version.ToString(CultureInfo.InvariantCulture));
            }
            catch
            {
                // Best-effort persistence.
            }
            if (manifest.pointer_version > _lastPointerVersion)
            {
                _lastPointerVersion = manifest.pointer_version;
                try
                {
                    string latestKey = BuildLatestPointerVersionStorageKey(
                        string.IsNullOrEmpty(manifest.tenant_id) ? _options.TenantId : manifest.tenant_id,
                        string.IsNullOrEmpty(manifest.app_id) ? _options.AppId : manifest.app_id);
                    _lastPointerVersions[latestKey] = manifest.pointer_version;
                    _stateStore.Set(latestKey, manifest.pointer_version.ToString(CultureInfo.InvariantCulture));
                }
                catch
                {
                    // Best-effort persistence.
                }
            }
        }
    }
}
