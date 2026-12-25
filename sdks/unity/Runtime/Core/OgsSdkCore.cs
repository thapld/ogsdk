using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace OgsStudio.Sdk
{
    public interface IOgsBillingProfile
    {
        string BuildProfile { get; }
        string[] AllowedStoreProviders { get; }
    }

    [Serializable]
    public sealed class OgsInitOptions
    {
        public string BaseUrl = "https://api.ogs.example.com";
        public string AppId = "";
        public string GameSlug = "";
        public string AppKey = "";
        public string TenantId = "";
        public string TenantHint = "";
        public string Locale = "en";
        public string Version = "1.0.0";
        public int TimeoutMs = 10000;
        public int OtaWatchdogTimeoutMs = 10000;
        public string OtaInitialBundleVersion = "";
        public string OtaDefaultPublicKeyB64 = "";
        public string DeviceId = "";
        public bool AllowInsecureLocalhost = false;
        public Action<OgsOtaRollbackEvent> OtaOnBootRollback = null;
        public IOgsSecureStorage SecureStorage = null;
        public IOgsConfigCacheStore ConfigCacheStore = null;
        public Dictionary<string, string> OtaPublicKeys = new Dictionary<string, string>(StringComparer.Ordinal);

        public Dictionary<string, object> ToBridgeDictionary(string buildProfile)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["base_url"] = BaseUrl ?? "",
                ["baseUrl"] = BaseUrl ?? "",
                ["app_id"] = AppId ?? "",
                ["appId"] = AppId ?? "",
                ["app_key"] = AppKey ?? "",
                ["appKey"] = AppKey ?? "",
                ["tenant_id"] = TenantId ?? "",
                ["tenantId"] = TenantId ?? "",
                ["tenant_hint"] = TenantHint ?? "",
                ["tenantHint"] = TenantHint ?? "",
                ["locale"] = string.IsNullOrEmpty(Locale) ? "en" : Locale,
                ["version"] = Version ?? "",
                ["timeout_ms"] = TimeoutMs > 0 ? TimeoutMs : 10000,
                ["timeoutMs"] = TimeoutMs > 0 ? TimeoutMs : 10000,
                ["ota_watchdog_timeout_ms"] = OtaWatchdogTimeoutMs > 0 ? OtaWatchdogTimeoutMs : 10000,
                ["otaWatchdogTimeoutMs"] = OtaWatchdogTimeoutMs > 0 ? OtaWatchdogTimeoutMs : 10000,
                ["allow_insecure_localhost"] = AllowInsecureLocalhost,
                ["allowInsecureLocalhost"] = AllowInsecureLocalhost,
                ["build_profile"] = buildProfile ?? "",
                ["buildProfile"] = buildProfile ?? ""
            };
            if (!string.IsNullOrEmpty(OtaInitialBundleVersion))
            {
                dict["ota_initial_bundle_version"] = OtaInitialBundleVersion;
                dict["otaInitialBundleVersion"] = OtaInitialBundleVersion;
                dict["initial_bundle_version"] = OtaInitialBundleVersion;
            }
            if (!string.IsNullOrEmpty(OtaDefaultPublicKeyB64))
            {
                dict["ota_default_public_key_b64"] = OtaDefaultPublicKeyB64;
                dict["otaDefaultPublicKeyB64"] = OtaDefaultPublicKeyB64;
            }
            if (!string.IsNullOrEmpty(DeviceId))
            {
                dict["device_id"] = DeviceId;
                dict["deviceId"] = DeviceId;
            }
            if (!string.IsNullOrEmpty(GameSlug))
            {
                dict["game_slug"] = GameSlug;
                dict["gameSlug"] = GameSlug;
            }
            if (OtaPublicKeys != null && OtaPublicKeys.Count > 0)
            {
                dict["ota_public_keys"] = OtaPublicKeys;
                dict["otaPublicKeys"] = OtaPublicKeys;
            }
            return dict;
        }
    }

    /// <summary>
    /// Canonical money decimal string matching contracts/openapi/ogsdk-v1.yaml DecimalAmount.
    /// Floating-point types are strictly forbidden for currency amounts.
    /// </summary>
    public sealed class OgsDecimalAmount : IEquatable<OgsDecimalAmount>
    {
        public const string CanonicalPattern = @"\A(0|[1-9][0-9]*)(\.[0-9]{1,8})?\z";
        private static readonly Regex CanonicalRegex = new Regex(CanonicalPattern, RegexOptions.Compiled);

        public string RawValue { get; }

        private OgsDecimalAmount(string rawValue)
        {
            RawValue = rawValue;
        }

        public static bool IsValid(string value)
        {
            return !string.IsNullOrEmpty(value) && CanonicalRegex.IsMatch(value);
        }

        public static OgsDecimalAmount Parse(string value)
        {
            if (!IsValid(value))
            {
                throw new OgsValidationException(
                    $"Invalid decimal string '{value}': expected non-negative decimal with scale <= 8.");
            }
            return new OgsDecimalAmount(value);
        }

        public bool Equals(OgsDecimalAmount other) => other != null && string.Equals(RawValue, other.RawValue, StringComparison.Ordinal);
        public override bool Equals(object obj) => Equals(obj as OgsDecimalAmount);
        public override int GetHashCode() => RawValue.GetHashCode();
        public override string ToString() => RawValue;
    }

    public class OgsException : Exception
    {
        public string Code { get; }
        public int HttpStatus { get; }
        public string RequestId { get; }
        public bool IsRetryable => HttpStatus == 429 || (HttpStatus >= 500 && HttpStatus <= 599);

        public OgsException(string code, string message, int httpStatus = 0, string requestId = null, Exception inner = null)
            : base(message, inner)
        {
            Code = code;
            HttpStatus = httpStatus;
            RequestId = requestId;
        }
    }

    /// <summary>
    /// Canonical SDK error carrying RFC 7807 Problem Details metadata and native bridge error envelopes.
    /// </summary>
    public class OgsSdkException : OgsException
    {
        public string ProblemType { get; }
        public string Title { get; }
        public string Detail { get; }
        public string Instance { get; }

        public OgsSdkException(
            string code,
            string message,
            int httpStatus = 0,
            string requestId = null,
            string problemType = null,
            string title = null,
            string detail = null,
            string instance = null,
            Exception inner = null)
            : base(code, message, httpStatus, requestId, inner)
        {
            ProblemType = problemType;
            Title = title;
            Detail = detail;
            Instance = instance;
        }
    }

    public sealed class OgsValidationException : OgsSdkException
    {
        public OgsValidationException(string message) : base("OGS_VALIDATION_ERROR", message, 0) { }
    }

    public sealed class OgsPolicyException : OgsSdkException
    {
        public OgsPolicyException(string message) : base("OGS_PROFILE_POLICY_DENIED", message, 403) { }
    }

    public sealed class OgsOtaVerificationException : OgsSdkException
    {
        public OgsOtaVerificationException(string code, string message) : base(code, message, 0) { }
    }

    /// <summary>
    /// Structured HTTP 409 SAVE_REVISION_CONFLICT error carrying the current server slot so games can merge cleanly.
    /// </summary>
    public sealed class OgsSaveConflictException : OgsSdkException
    {
        public OgsCloudSaveSlot Current { get; }

        public OgsSaveConflictException(
            OgsCloudSaveSlot current,
            string message = "Cloud save expected_revision does not match current server revision.",
            string requestId = null)
            : base("SAVE_REVISION_CONFLICT", message, 409, requestId)
        {
            Current = current;
        }
    }

    public static class OgsContractValidator
    {
        // Always use \A and \z (never ^/$) so trailing newlines cannot bypass regex validation in .NET.
        private static readonly Regex GameSlugRegex = new Regex(@"\A[a-z0-9-]+\z", RegexOptions.Compiled);
        private static readonly Regex ConfigHashRegex = new Regex(@"\A[a-f0-9]{16,64}\z", RegexOptions.Compiled);
        private static readonly Regex CountryCodeRegex = new Regex(@"\A[A-Z]{2}\z", RegexOptions.Compiled);
        public const int MaxAccessTokenTtlSeconds = 900;
        public const int MaxContentRefLength = 64;

        public static void ValidateBaseUrl(string baseUrl, bool allowInsecureLocalhost = false)
        {
            if (string.IsNullOrWhiteSpace(baseUrl)
                || !Uri.TryCreate(baseUrl, UriKind.Absolute, out Uri uri)
                || string.IsNullOrEmpty(uri.Host)
                || !string.IsNullOrEmpty(uri.UserInfo))
            {
                throw new OgsValidationException($"Invalid BaseUrl '{baseUrl}'.");
            }
            if (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            if (allowInsecureLocalhost
                && string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase)
                && IsExactLoopbackHost(uri.Host))
            {
                return;
            }
            throw new OgsValidationException(
                $"BaseUrl must use https:// (set AllowInsecureLocalhost = true to permit http://localhost or http://127.0.0.1 for local dev): '{baseUrl}'.");
        }

        public static bool IsExactLoopbackHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
                || string.Equals(host, "127.0.0.1", StringComparison.Ordinal)
                || string.Equals(host, "::1", StringComparison.Ordinal)
                || string.Equals(host, "[::1]", StringComparison.Ordinal);
        }

        public static void ValidateGameSlug(string slug)
        {
            if (string.IsNullOrEmpty(slug) || !GameSlugRegex.IsMatch(slug))
            {
                throw new OgsValidationException($"Invalid gameSlug '{slug}'.");
            }
        }

        public static void ValidateConfigHash(string hash)
        {
            if (string.IsNullOrEmpty(hash) || !ConfigHashRegex.IsMatch(hash))
            {
                throw new OgsValidationException($"Invalid config_hash '{hash}'.");
            }
        }

        public static void ValidateCountryCode(string code)
        {
            if (string.IsNullOrEmpty(code) || !CountryCodeRegex.IsMatch(code))
            {
                throw new OgsValidationException($"Invalid country_code '{code}'.");
            }
        }

        public static void ValidateIdempotencyKey(string key)
        {
            if (string.IsNullOrEmpty(key) || key.Length < 8 || key.Length > 128)
            {
                throw new OgsValidationException("Idempotency-Key must be between 8 and 128 characters.");
            }
        }

        public static void ValidateTargetScope(OgsTargetScope scope)
        {
            if (scope != null && !string.IsNullOrEmpty(scope.content_ref) && scope.content_ref.Length > MaxContentRefLength)
            {
                throw new OgsValidationException($"target_scope.content_ref exceeds max length {MaxContentRefLength}.");
            }
        }

        public static void ValidateJwtClaims(OgsJwtClaims claims)
        {
            if (claims == null) throw new OgsValidationException("JWT claims cannot be null.");
            if (string.IsNullOrEmpty(claims.iss)) throw new OgsValidationException("JWT claims missing iss.");
            if (claims.aud == null || claims.aud.Length == 0) throw new OgsValidationException("JWT claims require non-empty aud.");
            if (string.IsNullOrEmpty(claims.sub) || !claims.sub.StartsWith("ogs_", StringComparison.Ordinal))
            {
                throw new OgsValidationException("JWT claims sub must start with 'ogs_'.");
            }
            if (string.IsNullOrEmpty(claims.tenant_id) || string.IsNullOrEmpty(claims.app_id) || string.IsNullOrEmpty(claims.role))
            {
                throw new OgsValidationException("JWT claims require tenant_id, app_id, and role.");
            }
            if (claims.sv < 1) throw new OgsValidationException("JWT claims sv must be >= 1.");
            long ttl = claims.exp - claims.iat;
            if (ttl <= 0 || ttl > MaxAccessTokenTtlSeconds)
            {
                throw new OgsValidationException($"JWT claims TTL ({ttl}s) exceeds maximum 900s.");
            }
        }

        public static string[] FilterAllowedProviders(IEnumerable<string> configuredProviders, IEnumerable<string> allowedProviders)
        {
            var allowedSet = new HashSet<string>(allowedProviders, StringComparer.Ordinal);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var result = new List<string>();
            if (configuredProviders == null) return result.ToArray();
            foreach (var provider in configuredProviders)
            {
                if (!string.IsNullOrEmpty(provider) && allowedSet.Contains(provider) && seen.Add(provider))
                {
                    result.Add(provider);
                }
            }
            return result.ToArray();
        }
    }
}
