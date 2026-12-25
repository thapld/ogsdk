using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace OgsStudio.Sdk
{
    // ------------------------------------------------------------------------
    // Secure Storage Abstraction (STRICTLY NEVER PlayerPrefs for Tokens!)
    // ------------------------------------------------------------------------

    /// <summary>
    /// Platform secure token/secret storage interface delegating to native Keychain (iOS),
    /// Android Keystore AES-256-GCM (Android), in-memory/cookie bridge (WebGL), or
    /// strictly in-memory storage in Unity Editor.
    /// Plaintext PlayerPrefs is strictly forbidden for tokens or secrets.
    /// </summary>
    public interface IOgsSecureStorage
    {
        string GetSecret(string key);
        void SetSecret(string key, string value);
        void DeleteSecret(string key);
    }

    /// <summary>
    /// Strictly in-memory secure storage for Unity Editor Play Mode and deterministic unit tests.
    /// Never persists tokens to PlayerPrefs or disk.
    /// </summary>
    public sealed class OgsInMemorySecureStorage : IOgsSecureStorage
    {
        private readonly object _lock = new object();
        private readonly Dictionary<string, string> _secrets = new Dictionary<string, string>(StringComparer.Ordinal);

        public string GetSecret(string key)
        {
            if (string.IsNullOrEmpty(key)) return null;
            lock (_lock)
            {
                return _secrets.TryGetValue(key, out var val) ? val : null;
            }
        }

        public void SetSecret(string key, string value)
        {
            if (string.IsNullOrEmpty(key)) return;
            lock (_lock)
            {
                if (value == null) _secrets.Remove(key);
                else _secrets[key] = value;
            }
        }

        public void DeleteSecret(string key)
        {
            if (string.IsNullOrEmpty(key)) return;
            lock (_lock)
            {
                _secrets.Remove(key);
            }
        }
    }

    // ------------------------------------------------------------------------
    // Monotonic Session Clock & X-OGS-Server-Time Skew Compensation
    // ------------------------------------------------------------------------

    /// <summary>
    /// Tracks access-token expiration strictly via monotonic elapsed time
    /// (UnityEngine.Time.realtimeSinceStartupAsDouble / Stopwatch) — never comparing
    /// wall-clock DateTime.UtcNow against JWT exp.
    /// </summary>
    public sealed class OgsMonotonicSessionClock
    {
        private readonly object _lock = new object();
        private readonly Func<double> _monotonicSecondsProvider;
        private double? _expiresAtMonoSec;
        private long? _lastServerUnixSec;
        private double? _lastServerObservedMonoSec;
        private static readonly Stopwatch FallbackWatch = Stopwatch.StartNew();

        public OgsMonotonicSessionClock(Func<double> monotonicSecondsProvider = null)
        {
            _monotonicSecondsProvider = monotonicSecondsProvider ?? DefaultMonotonicSeconds;
        }

        private static double DefaultMonotonicSeconds()
        {
#if UNITY_5_3_OR_NEWER
            try
            {
                return UnityEngine.Time.realtimeSinceStartupAsDouble;
            }
            catch (Exception)
            {
                return FallbackWatch.Elapsed.TotalSeconds;
            }
#else
            return FallbackWatch.Elapsed.TotalSeconds;
#endif
        }

        public void RecordSessionIssued(int expiresInSeconds)
        {
            lock (_lock)
            {
                double safeSec = expiresInSeconds > 0 ? expiresInSeconds : 0;
                _expiresAtMonoSec = _monotonicSecondsProvider() + safeSec;
            }
        }

        public void ClearSession()
        {
            lock (_lock)
            {
                _expiresAtMonoSec = null;
            }
        }

        public double? RemainingSeconds()
        {
            lock (_lock)
            {
                if (!_expiresAtMonoSec.HasValue) return null;
                return _expiresAtMonoSec.Value - _monotonicSecondsProvider();
            }
        }

        public bool IsExpiringSoon(double thresholdSeconds = 60.0)
        {
            var rem = RemainingSeconds();
            return rem.HasValue && rem.Value <= thresholdSeconds;
        }

        public void ObserveServerTimeHeader(string rawUnixSeconds)
        {
            if (string.IsNullOrWhiteSpace(rawUnixSeconds)) return;
            if (!long.TryParse(rawUnixSeconds.Trim(), out long parsed) || parsed <= 0) return;
            lock (_lock)
            {
                _lastServerUnixSec = parsed;
                _lastServerObservedMonoSec = _monotonicSecondsProvider();
            }
        }

        public long EstimatedServerUnixSec()
        {
            lock (_lock)
            {
                if (_lastServerUnixSec.HasValue && _lastServerObservedMonoSec.HasValue)
                {
                    double elapsed = Math.Max(0.0, _monotonicSecondsProvider() - _lastServerObservedMonoSec.Value);
                    return _lastServerUnixSec.Value + (long)elapsed;
                }
            }
            return DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        }
    }

    // ------------------------------------------------------------------------
    // Single-Flight Refresh Lock (SemaphoreSlim(1, 1))
    // ------------------------------------------------------------------------

    /// <summary>
    /// Deduplicates concurrent refresh calls using SemaphoreSlim(1, 1) + shared in-flight Task.
    /// </summary>
    public sealed class OgsSingleFlightRefreshCoordinator
    {
        private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
        private readonly object _taskLock = new object();
        private Task<OgsAuthTokenPair> _inFlight;

        public Task<OgsAuthTokenPair> RunSingleFlightAsync(Func<Task<OgsAuthTokenPair>> refreshOperation)
        {
            lock (_taskLock)
            {
                if (_inFlight != null && !_inFlight.IsCompleted)
                {
                    return _inFlight;
                }
                _inFlight = ExecuteSerializedAsync(refreshOperation);
                return _inFlight;
            }
        }

        private async Task<OgsAuthTokenPair> ExecuteSerializedAsync(Func<Task<OgsAuthTokenPair>> refreshOperation)
        {
            await _gate.WaitAsync();
            try
            {
                return await refreshOperation();
            }
            finally
            {
                _gate.Release();
                lock (_taskLock)
                {
                    _inFlight = null;
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Structured 428 STEP_UP_REQUIRED & 403 CAPTCHA_REQUIRED Exceptions
    // ------------------------------------------------------------------------

    public sealed class OgsStepUpRequiredException : OgsSdkException
    {
        public string ChallengeId { get; }
        public string Scope { get; }
        public string[] AllowedMethods { get; }
        public int ExpiresIn { get; }

        public OgsStepUpRequiredException(
            string challengeId,
            string scope,
            string[] allowedMethods,
            int expiresIn,
            string message = "Step-up verification required for sensitive action.",
            string requestId = null)
            : base("STEP_UP_REQUIRED", message, 428, requestId)
        {
            ChallengeId = challengeId ?? "";
            Scope = scope ?? "";
            AllowedMethods = allowedMethods ?? Array.Empty<string>();
            ExpiresIn = expiresIn;
        }
    }

    public sealed class OgsCaptchaRequiredException : OgsSdkException
    {
        public string Provider { get; }
        public string RiskTier { get; }
        public OgsAltchaChallenge Challenge { get; }

        public OgsCaptchaRequiredException(
            string provider,
            string riskTier,
            OgsAltchaChallenge challenge = null,
            string message = "CAPTCHA verification required.",
            string requestId = null)
            : base("CAPTCHA_REQUIRED", message, 403, requestId)
        {
            Provider = provider ?? "altcha";
            RiskTier = riskTier ?? "medium";
            Challenge = challenge;
        }
    }

    // ------------------------------------------------------------------------
    // Wave 6B Security Models & Native Pure-C# ALTCHA SHA-256 PoW Solver
    // ------------------------------------------------------------------------

    [Serializable]
    public sealed class OgsAltchaChallenge
    {
        public string algorithm = "SHA-256";
        public string challenge = "";
        public string salt = "";
        public long maxnumber = 50000;
        public string signature = "";
        public string risk_tier = "medium";
        public long expires_at = 0;

        public static OgsAltchaChallenge FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("ALTCHA challenge is null.");
            return new OgsAltchaChallenge
            {
                algorithm = OgsJsonHelpers.GetString(dict, "algorithm", "SHA-256"),
                challenge = OgsJsonHelpers.GetRequiredString(dict, "challenge", "OgsAltchaChallenge"),
                salt = OgsJsonHelpers.GetRequiredString(dict, "salt", "OgsAltchaChallenge"),
                maxnumber = OgsJsonHelpers.GetLong(dict, "maxnumber", 50000),
                signature = OgsJsonHelpers.GetRequiredString(dict, "signature", "OgsAltchaChallenge"),
                risk_tier = OgsJsonHelpers.GetString(dict, "risk_tier", "medium"),
                expires_at = OgsJsonHelpers.GetLong(dict, "expires_at", 0)
            };
        }

        public Dictionary<string, object> ToDictionary()
        {
            return new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["algorithm"] = algorithm ?? "SHA-256",
                ["challenge"] = challenge ?? "",
                ["salt"] = salt ?? "",
                ["maxnumber"] = maxnumber,
                ["signature"] = signature ?? "",
                ["risk_tier"] = risk_tier ?? "medium",
                ["expires_at"] = expires_at
            };
        }
    }

    [Serializable]
    public sealed class OgsAltchaSolution
    {
        public string token = "";
        public long number = 0;
    }

    /// <summary>
    /// Pure C# ALTCHA SHA-256 Proof-of-Work solver using System.Security.Cryptography.SHA256
    /// with background-thread SolveAsync (zero WebView, zero third-party dependencies).
    /// </summary>
    public static class OgsAltchaSolver
    {
        public static OgsAltchaSolution Solve(OgsAltchaChallenge challenge, CancellationToken cancellationToken = default)
        {
            if (challenge == null) throw new OgsValidationException("ALTCHA challenge is required.");
            if (!string.Equals(challenge.algorithm, "SHA-256", StringComparison.Ordinal))
            {
                throw new OgsValidationException($"Unsupported ALTCHA algorithm '{challenge.algorithm}'.");
            }
            if (string.IsNullOrEmpty(challenge.challenge) || string.IsNullOrEmpty(challenge.salt) || string.IsNullOrEmpty(challenge.signature))
            {
                throw new OgsValidationException("ALTCHA challenge missing required fields.");
            }
            string target = challenge.challenge.Trim().ToLowerInvariant();
            long maxNum = Math.Max(0L, challenge.maxnumber);

            using (var sha = SHA256.Create())
            {
                for (long n = 0; n <= maxNum; n++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    byte[] input = Encoding.UTF8.GetBytes(challenge.salt + n.ToString());
                    byte[] hash = sha.ComputeHash(input);
                    string hex = BytesToHexLower(hash);
                    if (string.Equals(hex, target, StringComparison.Ordinal))
                    {
                        var payloadDict = new Dictionary<string, object>(StringComparer.Ordinal)
                        {
                            ["algorithm"] = "SHA-256",
                            ["challenge"] = challenge.challenge,
                            ["number"] = n,
                            ["salt"] = challenge.salt,
                            ["signature"] = challenge.signature
                        };
                        string json = OgsMiniJson.Serialize(payloadDict);
                        string token = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
                        return new OgsAltchaSolution { token = token, number = n };
                    }
                }
            }
            throw new OgsValidationException($"Failed to solve ALTCHA challenge within maxnumber={maxNum}.");
        }

        public static Task<OgsAltchaSolution> SolveAsync(
            OgsAltchaChallenge challenge,
            CancellationToken cancellationToken = default)
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            return Task.FromResult(Solve(challenge, cancellationToken));
#else
            return Task.Run(() => Solve(challenge, cancellationToken), cancellationToken);
#endif
        }

        private static string BytesToHexLower(byte[] bytes)
        {
            char[] chars = new char[bytes.Length * 2];
            const string hexAlphabet = "0123456789abcdef";
            for (int i = 0; i < bytes.Length; i++)
            {
                int b = bytes[i];
                chars[i * 2] = hexAlphabet[b >> 4];
                chars[i * 2 + 1] = hexAlphabet[b & 0x0F];
            }
            return new string(chars);
        }
    }

    // ------------------------------------------------------------------------
    // LiveOps Non-Sensitive Config Cache & Zero-PII Telemetry
    // ------------------------------------------------------------------------

    public interface IOgsConfigCacheStore
    {
        string Load(string key);
        void Save(string key, string json);
        void Remove(string key);
    }

    public sealed class OgsInMemoryConfigCacheStore : IOgsConfigCacheStore
    {
        private readonly object _lock = new object();
        private readonly Dictionary<string, string> _map = new Dictionary<string, string>(StringComparer.Ordinal);
        public string Load(string key) { lock (_lock) { return _map.TryGetValue(key, out var v) ? v : null; } }
        public void Save(string key, string json) { lock (_lock) { _map[key] = json; } }
        public void Remove(string key) { lock (_lock) { _map.Remove(key); } }
    }

    [Serializable]
    public sealed class OgsMaintenanceInfo
    {
        public bool maintenance = false;
        public string config_hash = "";
        public string message = "";
    }

    [Serializable]
    public sealed class OgsTelemetryEvent
    {
        public string @event = "";
        public long timestamp_ms = 0;
        public string app_id = "";
        public string build_profile = "";
        public Dictionary<string, object> props = new Dictionary<string, object>(StringComparer.Ordinal);
    }

    [Serializable]
    public sealed class OgsErrorReport
    {
        public string code = "";
        public string message = "";
        public int http_status = 0;
        public Dictionary<string, object> context = new Dictionary<string, object>(StringComparer.Ordinal);
        public long timestamp_ms = 0;
    }

    public sealed class OgsTelemetryClient
    {
        private static readonly Regex EventNameRegex = new Regex(@"\A[a-zA-Z0-9._:-]{1,64}\z", RegexOptions.Compiled);
        private static readonly Regex SensitiveKeyRegex = new Regex(
            @"(token|secret|password|passwd|otp|phone|email|authorization|cookie|credential|private_key|init_data|recovery_code|step_up|api_key|app_key|jwt|session|(?:^|[._-])ip(?:$|[._-])|(?:client|remote|user|source|src|peer)_?ip|ip_?addr(?:ess)?)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PhoneE164Regex = new Regex(@"\A\+[1-9][0-9]{6,14}\z", RegexOptions.Compiled);

        private readonly string _appId;
        private readonly string _buildProfile;
        private readonly int _maxQueueSize;
        private readonly int _batchSize;
        private readonly object _lock = new object();
        private readonly Queue<OgsTelemetryEvent> _queue = new Queue<OgsTelemetryEvent>();
        private readonly List<Action<OgsErrorReport>> _errorListeners = new List<Action<OgsErrorReport>>();

        public OgsTelemetryClient(string appId, string buildProfile, int maxQueueSize = 200, int batchSize = 20)
        {
            _appId = appId ?? "";
            _buildProfile = buildProfile ?? "STORE_SAFE";
            _maxQueueSize = Math.Max(1, maxQueueSize);
            _batchSize = Math.Max(1, batchSize);
        }

        public OgsTelemetryEvent Track(string eventName, Dictionary<string, object> props = null)
        {
            if (string.IsNullOrWhiteSpace(eventName) || eventName.IndexOf('\0') >= 0) return null;
            string clean = eventName.Trim();
            if (!EventNameRegex.IsMatch(clean)) return null;
            if (props != null && ContainsNulByte(props, 0)) return null;

            var redacted = RedactDictionary(props);
            if (ContainsNulByte(redacted, 0)) return null;

            var entry = new OgsTelemetryEvent
            {
                @event = clean,
                timestamp_ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                app_id = _appId,
                build_profile = _buildProfile,
                props = redacted
            };
            lock (_lock)
            {
                if (_queue.Count >= _maxQueueSize)
                {
                    _queue.Dequeue();
                }
                _queue.Enqueue(entry);
            }
            return entry;
        }

        private static bool ContainsNulByte(object value, int depth)
        {
            if (value == null || depth > 8) return false;
            var s = value as string;
            if (s != null) return s.IndexOf('\0') >= 0;
            var dict = value as IDictionary<string, object>;
            if (dict != null)
            {
                foreach (var kv in dict)
                {
                    if ((kv.Key != null && kv.Key.IndexOf('\0') >= 0) || ContainsNulByte(kv.Value, depth + 1))
                    {
                        return true;
                    }
                }
                return false;
            }
            var rawDict = value as System.Collections.IDictionary;
            if (rawDict != null)
            {
                foreach (System.Collections.DictionaryEntry entry in rawDict)
                {
                    string keyStr = entry.Key != null ? entry.Key.ToString() : null;
                    if ((keyStr != null && keyStr.IndexOf('\0') >= 0) || ContainsNulByte(entry.Value, depth + 1))
                    {
                        return true;
                    }
                }
                return false;
            }
            var list = value as System.Collections.IEnumerable;
            if (list != null)
            {
                foreach (var item in list)
                {
                    if (ContainsNulByte(item, depth + 1)) return true;
                }
                return false;
            }
            string asStr = value.ToString();
            return asStr != null && asStr.IndexOf('\0') >= 0;
        }

        public int PendingCount
        {
            get { lock (_lock) { return _queue.Count; } }
        }

        public List<OgsTelemetryEvent> Flush()
        {
            var batch = new List<OgsTelemetryEvent>();
            lock (_lock)
            {
                while (batch.Count < _batchSize && _queue.Count > 0)
                {
                    batch.Add(_queue.Dequeue());
                }
            }
            return batch;
        }

        public void OnError(Action<OgsErrorReport> listener)
        {
            if (listener == null) return;
            lock (_lock) { _errorListeners.Add(listener); }
        }

        public OgsErrorReport ReportError(Exception error, Dictionary<string, object> context = null)
        {
            var ogsErr = error as OgsException;
            string code = ogsErr != null ? ogsErr.Code : "OGS_UNEXPECTED_ERROR";
            int status = ogsErr != null ? ogsErr.HttpStatus : 0;
            var safeCtx = RedactDictionary(context);
            var report = new OgsErrorReport
            {
                code = code,
                message = RedactString(error != null ? error.Message : code),
                http_status = status,
                context = safeCtx,
                timestamp_ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            };
            var eventProps = new Dictionary<string, object>(safeCtx, StringComparer.Ordinal)
            {
                ["code"] = code,
                ["http_status"] = status
            };
            Track("sdk_error", eventProps);
            Action<OgsErrorReport>[] snapshot;
            lock (_lock) { snapshot = _errorListeners.ToArray(); }
            foreach (var l in snapshot)
            {
                try { l(report); } catch (Exception) { /* never crash caller */ }
            }
            return report;
        }

        public static Dictionary<string, object> RedactDictionary(Dictionary<string, object> input)
        {
            var outMap = new Dictionary<string, object>(StringComparer.Ordinal);
            if (input == null) return outMap;
            foreach (var kv in input)
            {
                if (SensitiveKeyRegex.IsMatch(kv.Key))
                {
                    outMap[kv.Key] = "[REDACTED]";
                }
                else
                {
                    outMap[kv.Key] = RedactValue(kv.Value);
                }
            }
            return outMap;
        }

        private static object RedactValue(object val)
        {
            if (val == null || val is bool || val is int || val is long || val is double || val is float)
            {
                return val;
            }
            if (val is string s) return RedactString(s);
            if (val is Dictionary<string, object> d) return RedactDictionary(d);
            return RedactString(val.ToString());
        }

        private static string RedactString(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            string trimmed = s.Trim();
            if (trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                || PhoneE164Regex.IsMatch(trimmed)
                || (trimmed.StartsWith("eyJ", StringComparison.Ordinal) && trimmed.Split('.').Length == 3))
            {
                return "[REDACTED]";
            }
            return s.Length > 256 ? s.Substring(0, 256) : s;
        }
    }
}
