using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace OgsStudio.Sdk
{
    /// <summary>
    /// Wave 10B-2 v2.1.0 bridge extension for Multi-Bucket / Multi-CDN Assets (ogsdk.assets).
    /// Implemented natively on iOS (@_cdecl), Android (OgsUnityBridge), WebGL (IOgsAsyncNativeBridge),
    /// and Unity Editor Play Mode (OgsEditorMockBridge).
    /// </summary>
    public interface IOgsAssetsNativeBridge
    {
        string AssetsListJson(string requestJson);
        string AssetsResolveJson(string requestJson);
        string AssetsDownloadJson(string requestJson);
    }

    public sealed class OgsCdnAssetAccess
    {
        public string assetId = "";
        public string assetKind = "";
        public string visibility = "";
        public string sha256 = "";
        public long sizeBytes = 0;
        public string mimeType = "";
        public string originalFilename = "";
        public Dictionary<string, object> metadata = new Dictionary<string, object>(StringComparer.Ordinal);
        public string cdnUrl = "";
        public List<string> fallbackCdnUrls = new List<string>();
        public string cacheControl = "";
        public string expiresAt = "";

        internal static OgsCdnAssetAccess FromDictionary(Dictionary<string, object> dict)
        {
            var res = new OgsCdnAssetAccess
            {
                assetId = OgsJsonHelpers.GetString(dict, "asset_id", OgsJsonHelpers.GetString(dict, "assetId", "")),
                assetKind = OgsJsonHelpers.GetString(dict, "asset_kind", OgsJsonHelpers.GetString(dict, "assetKind", "")),
                visibility = OgsJsonHelpers.GetString(dict, "visibility", ""),
                sha256 = OgsJsonHelpers.GetString(dict, "sha256", ""),
                sizeBytes = OgsJsonHelpers.GetLong(dict, "size_bytes", OgsJsonHelpers.GetLong(dict, "sizeBytes", 0)),
                mimeType = OgsJsonHelpers.GetString(dict, "mime_type", OgsJsonHelpers.GetString(dict, "mimeType", "")),
                originalFilename = OgsJsonHelpers.GetString(dict, "original_filename", OgsJsonHelpers.GetString(dict, "originalFilename", "")),
                metadata = OgsJsonHelpers.GetObject(dict, "metadata") ?? new Dictionary<string, object>(StringComparer.Ordinal),
                cdnUrl = OgsJsonHelpers.GetString(dict, "cdn_url", OgsJsonHelpers.GetString(dict, "cdnUrl", "")),
                cacheControl = OgsJsonHelpers.GetString(dict, "cache_control", OgsJsonHelpers.GetString(dict, "cacheControl", "")),
                expiresAt = OgsJsonHelpers.GetString(dict, "expires_at", OgsJsonHelpers.GetString(dict, "expiresAt", ""))
            };
            var rawFallbacks = ReadStringList(dict, "fallback_cdn_urls");
            if (rawFallbacks.Count == 0) rawFallbacks = ReadStringList(dict, "fallbackCdnUrls");
            res.fallbackCdnUrls = rawFallbacks;
            return res;
        }

        internal static List<string> ReadStringList(Dictionary<string, object> dict, string key)
        {
            var outList = new List<string>();
            if (dict != null && dict.TryGetValue(key, out var raw) && raw is List<object> list)
            {
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i] is string s && !string.IsNullOrEmpty(s)) outList.Add(s);
                }
            }
            return outList;
        }
    }

    public sealed class OgsCdnAssetSummary
    {
        public string assetId = "";
        public string assetKind = "";
        public string visibility = "";
        public string sha256 = "";
        public long sizeBytes = 0;
        public string mimeType = "";
        public string originalFilename = "";
        public Dictionary<string, object> metadata = new Dictionary<string, object>(StringComparer.Ordinal);
        public string cdnUrl = "";
        public List<string> fallbackCdnUrls = new List<string>();
        public string cacheControl = "";
        public string createdAt = "";

        internal static OgsCdnAssetSummary FromDictionary(Dictionary<string, object> dict)
        {
            var res = new OgsCdnAssetSummary
            {
                assetId = OgsJsonHelpers.GetString(dict, "asset_id", OgsJsonHelpers.GetString(dict, "assetId", "")),
                assetKind = OgsJsonHelpers.GetString(dict, "asset_kind", OgsJsonHelpers.GetString(dict, "assetKind", "")),
                visibility = OgsJsonHelpers.GetString(dict, "visibility", ""),
                sha256 = OgsJsonHelpers.GetString(dict, "sha256", ""),
                sizeBytes = OgsJsonHelpers.GetLong(dict, "size_bytes", OgsJsonHelpers.GetLong(dict, "sizeBytes", 0)),
                mimeType = OgsJsonHelpers.GetString(dict, "mime_type", OgsJsonHelpers.GetString(dict, "mimeType", "")),
                originalFilename = OgsJsonHelpers.GetString(dict, "original_filename", OgsJsonHelpers.GetString(dict, "originalFilename", "")),
                metadata = OgsJsonHelpers.GetObject(dict, "metadata") ?? new Dictionary<string, object>(StringComparer.Ordinal),
                cdnUrl = OgsJsonHelpers.GetString(dict, "cdn_url", OgsJsonHelpers.GetString(dict, "cdnUrl", "")),
                cacheControl = OgsJsonHelpers.GetString(dict, "cache_control", OgsJsonHelpers.GetString(dict, "cacheControl", "")),
                createdAt = OgsJsonHelpers.GetString(dict, "created_at", OgsJsonHelpers.GetString(dict, "createdAt", ""))
            };
            var rawFallbacks = OgsCdnAssetAccess.ReadStringList(dict, "fallback_cdn_urls");
            if (rawFallbacks.Count == 0) rawFallbacks = OgsCdnAssetAccess.ReadStringList(dict, "fallbackCdnUrls");
            res.fallbackCdnUrls = rawFallbacks;
            return res;
        }
    }

    public sealed class OgsCdnAssetListResult
    {
        public List<OgsCdnAssetSummary> items = new List<OgsCdnAssetSummary>();
        public string nextCursor = "";

        internal static OgsCdnAssetListResult FromDictionary(Dictionary<string, object> dict)
        {
            var res = new OgsCdnAssetListResult
            {
                nextCursor = OgsJsonHelpers.GetString(dict, "next_cursor", OgsJsonHelpers.GetString(dict, "nextCursor", ""))
            };
            if (dict != null && dict.TryGetValue("items", out var rawItems) && rawItems is List<object> list)
            {
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i] is Dictionary<string, object> itemObj)
                    {
                        res.items.Add(OgsCdnAssetSummary.FromDictionary(itemObj));
                    }
                }
            }
            return res;
        }
    }

    public sealed class OgsCdnAssetDownloadProgress
    {
        public long loadedBytes;
        public long totalBytes;
        public int percent;
        public string url = "";
    }

    public sealed class OgsCdnAssetDownloadResult
    {
        public string assetId = "";
        public string sha256 = "";
        public long sizeBytes = 0;
        public string mimeType = "";
        public byte[] bytes = Array.Empty<byte>();
        public string resolvedUrl = "";
        public int attempts = 0;
        public OgsCdnAssetAccess access;

        internal static OgsCdnAssetDownloadResult FromDictionary(Dictionary<string, object> dict)
        {
            string b64 = OgsJsonHelpers.GetString(dict, "bytes_b64", OgsJsonHelpers.GetString(dict, "bytesB64", ""));
            byte[] decoded = string.IsNullOrEmpty(b64) ? Array.Empty<byte>() : Convert.FromBase64String(b64);
            var accessObj = OgsJsonHelpers.GetObject(dict, "access");
            return new OgsCdnAssetDownloadResult
            {
                assetId = OgsJsonHelpers.GetString(dict, "asset_id", OgsJsonHelpers.GetString(dict, "assetId", "")),
                sha256 = OgsJsonHelpers.GetString(dict, "sha256", ""),
                sizeBytes = OgsJsonHelpers.GetLong(dict, "size_bytes", decoded.Length),
                mimeType = OgsJsonHelpers.GetString(dict, "mime_type", OgsJsonHelpers.GetString(dict, "mimeType", "")),
                bytes = decoded,
                resolvedUrl = OgsJsonHelpers.GetString(dict, "resolved_url", OgsJsonHelpers.GetString(dict, "resolvedUrl", "")),
                attempts = (int)OgsJsonHelpers.GetLong(dict, "attempts", 1),
                access = accessObj != null ? OgsCdnAssetAccess.FromDictionary(accessObj) : null
            };
        }
    }

    /// <summary>
    /// Namespace #16: Multi-Bucket / Multi-CDN Assets (`ogsdk.Assets`, v2.1.0, STORE_SAFE clean).
    /// Delegates to native platform SDKs with automatic Multi-CDN failover and fail-closed SHA-256 verification.
    /// </summary>
    public sealed class OgsAssetsNamespace
    {
        private readonly OgsClient _c;
        internal OgsAssetsNamespace(OgsClient client) { _c = client; }

        public async Task<OgsCdnAssetListResult> ListAssetsAsync(string kind = null, string cursor = null, int? limit = null)
        {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            if (!string.IsNullOrWhiteSpace(kind)) dict["kind"] = kind.Trim();
            if (!string.IsNullOrWhiteSpace(cursor)) dict["cursor"] = cursor.Trim();
            if (limit.HasValue && limit.Value > 0) dict["limit"] = limit.Value;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await _c.RunAssetsAsync("assetsList", payload, b => b.AssetsListJson(payload));
            return OgsCdnAssetListResult.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "assetsList"));
        }

        public async Task<OgsCdnAssetAccess> ResolveAssetAsync(string assetId, int? ttlSeconds = null)
        {
            if (string.IsNullOrWhiteSpace(assetId))
            {
                throw new OgsValidationException("assetId is required.");
            }
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["asset_id"] = assetId.Trim()
            };
            if (ttlSeconds.HasValue && ttlSeconds.Value > 0) dict["ttl_seconds"] = ttlSeconds.Value;
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await _c.RunAssetsAsync("assetsResolve", payload, b => b.AssetsResolveJson(payload));
            return OgsCdnAssetAccess.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "assetsResolve"));
        }

        public async Task<OgsCdnAssetDownloadResult> DownloadAssetAsync(
            string assetId,
            int? ttlSeconds = null,
            byte[] resumeBytes = null,
            Action<OgsCdnAssetDownloadProgress> onProgress = null)
        {
            if (string.IsNullOrWhiteSpace(assetId))
            {
                throw new OgsValidationException("assetId is required.");
            }
            var dict = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["asset_id"] = assetId.Trim()
            };
            if (ttlSeconds.HasValue && ttlSeconds.Value > 0) dict["ttl_seconds"] = ttlSeconds.Value;
            if (resumeBytes != null && resumeBytes.Length > 0)
            {
                dict["resume_bytes_b64"] = Convert.ToBase64String(resumeBytes);
            }
            string payload = OgsMiniJson.Serialize(dict);
            string raw = await _c.RunAssetsAsync("assetsDownload", payload, b => b.AssetsDownloadJson(payload));
            var result = OgsCdnAssetDownloadResult.FromDictionary(OgsJsonHelpers.UnwrapNativeEnvelopeObject(raw, "assetsDownload"));

            // Fail closed on missing or malformed SHA-256 digest before returning any asset bytes.
            string expectedSha = (result.sha256 ?? "").Trim().ToLowerInvariant();
            if (!IsValidSha256Hex(expectedSha))
            {
                throw new OgsException(
                    "CDN_INVALID_MANIFEST",
                    $"Downloaded CDN asset {result.assetId} is missing a valid 64-hex sha256 digest.",
                    0);
            }
            string actualSha = ComputeSha256Hex(result.bytes);
            if (!string.Equals(actualSha, expectedSha, StringComparison.Ordinal))
            {
                throw new OgsException(
                    "CDN_SHA256_MISMATCH",
                    $"SHA-256 mismatch for asset {result.assetId}: expected {expectedSha}, got {actualSha}",
                    0);
            }
            if (onProgress != null)
            {
                long loaded = result.bytes != null ? result.bytes.LongLength : 0L;
                long total = result.sizeBytes > 0 ? result.sizeBytes : loaded;
                onProgress(new OgsCdnAssetDownloadProgress
                {
                    loadedBytes = loaded,
                    totalBytes = total,
                    percent = 100,
                    url = result.resolvedUrl ?? ""
                });
            }
            return result;
        }

        private static bool IsValidSha256Hex(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length != 64) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                if (!ok) return false;
            }
            return true;
        }

        internal static string ComputeSha256Hex(byte[] data)
        {
            using var sha = SHA256.Create();
            byte[] hash = sha.ComputeHash(data ?? Array.Empty<byte>());
            var chars = new char[hash.Length * 2];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < hash.Length; i++)
            {
                chars[i * 2] = hex[hash[i] >> 4];
                chars[i * 2 + 1] = hex[hash[i] & 0x0f];
            }
            return new string(chars);
        }
    }
}
