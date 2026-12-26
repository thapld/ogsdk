package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

private fun jsonValueToKotlin(value: Any?): Any? = when (value) {
    null, JSONObject.NULL -> null
    is JSONObject -> jsonObjectToMap(value)
    is JSONArray -> {
        val list = ArrayList<Any?>(value.length())
        for (i in 0 until value.length()) {
            list += jsonValueToKotlin(value.opt(i))
        }
        list
    }
    else -> value
}

private fun jsonObjectToMap(obj: JSONObject?): Map<String, Any?> {
    if (obj == null) return emptyMap()
    val out = LinkedHashMap<String, Any?>()
    val keys = obj.keys()
    while (keys.hasNext()) {
        val k = keys.next()
        out[k] = jsonValueToKotlin(obj.opt(k))
    }
    return out
}

private fun kotlinValueToJson(value: Any?): Any = when (value) {
    null -> JSONObject.NULL
    is Map<*, *> -> {
        val obj = JSONObject()
        for ((k, v) in value) {
            if (k != null) obj.put(k.toString(), kotlinValueToJson(v))
        }
        obj
    }
    is Iterable<*> -> {
        val arr = JSONArray()
        for (item in value) arr.put(kotlinValueToJson(item))
        arr
    }
    else -> value
}

data class OgsCdnAssetAccess @JvmOverloads constructor(
    val assetId: String,
    val assetKind: String,
    val visibility: String,
    val sha256: String,
    val sizeBytes: Long,
    val mimeType: String,
    val originalFilename: String,
    val cdnUrl: String,
    val fallbackCdnUrls: List<String>,
    val cacheControl: String,
    val expiresAt: String? = null,
    val metadata: Map<String, Any?> = emptyMap()
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("asset_id", assetId)
        put("asset_kind", assetKind)
        put("visibility", visibility)
        put("sha256", sha256)
        put("size_bytes", sizeBytes)
        put("mime_type", mimeType)
        put("original_filename", originalFilename)
        if (metadata.isNotEmpty()) put("metadata", kotlinValueToJson(metadata))
        put("cdn_url", cdnUrl)
        put("fallback_cdn_urls", JSONArray(fallbackCdnUrls))
        put("cache_control", cacheControl)
        if (!expiresAt.isNullOrEmpty()) put("expires_at", expiresAt)
    }

    companion object {
        fun fromJson(obj: JSONObject): OgsCdnAssetAccess {
            val fbArr = obj.optJSONArray("fallback_cdn_urls")
            val fallbacks = mutableListOf<String>()
            if (fbArr != null) {
                for (i in 0 until fbArr.length()) {
                    val u = fbArr.optString(i, "").trim()
                    if (u.isNotEmpty()) fallbacks += u
                }
            }
            return OgsCdnAssetAccess(
                assetId = obj.getString("asset_id"),
                assetKind = obj.optString("asset_kind", "RAW_BINARY"),
                visibility = obj.optString("visibility", "PUBLIC_CACHEABLE"),
                sha256 = obj.getString("sha256").lowercase(),
                sizeBytes = obj.optLong("size_bytes", 0L),
                mimeType = obj.optString("mime_type", "application/octet-stream"),
                originalFilename = obj.optString("original_filename", "asset.bin"),
                cdnUrl = obj.getString("cdn_url"),
                fallbackCdnUrls = fallbacks,
                cacheControl = obj.optString("cache_control", ""),
                expiresAt = obj.optString("expires_at", "").ifEmpty { null },
                metadata = jsonObjectToMap(obj.optJSONObject("metadata"))
            )
        }
    }
}

data class OgsCdnAssetSummary @JvmOverloads constructor(
    val assetId: String,
    val assetKind: String,
    val visibility: String,
    val sha256: String,
    val sizeBytes: Long,
    val mimeType: String,
    val originalFilename: String,
    val cdnUrl: String,
    val fallbackCdnUrls: List<String>,
    val cacheControl: String,
    val createdAt: String,
    val metadata: Map<String, Any?> = emptyMap()
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("asset_id", assetId)
        put("asset_kind", assetKind)
        put("visibility", visibility)
        put("sha256", sha256)
        put("size_bytes", sizeBytes)
        put("mime_type", mimeType)
        put("original_filename", originalFilename)
        if (metadata.isNotEmpty()) put("metadata", kotlinValueToJson(metadata))
        put("cdn_url", cdnUrl)
        put("fallback_cdn_urls", JSONArray(fallbackCdnUrls))
        put("cache_control", cacheControl)
        put("created_at", createdAt)
    }

    companion object {
        fun fromJson(obj: JSONObject): OgsCdnAssetSummary {
            val fbArr = obj.optJSONArray("fallback_cdn_urls")
            val fallbacks = mutableListOf<String>()
            if (fbArr != null) {
                for (i in 0 until fbArr.length()) {
                    val u = fbArr.optString(i, "").trim()
                    if (u.isNotEmpty()) fallbacks += u
                }
            }
            return OgsCdnAssetSummary(
                assetId = obj.getString("asset_id"),
                assetKind = obj.optString("asset_kind", "RAW_BINARY"),
                visibility = obj.optString("visibility", "PUBLIC_CACHEABLE"),
                sha256 = obj.getString("sha256").lowercase(),
                sizeBytes = obj.optLong("size_bytes", 0L),
                mimeType = obj.optString("mime_type", "application/octet-stream"),
                originalFilename = obj.optString("original_filename", "asset.bin"),
                cdnUrl = obj.getString("cdn_url"),
                fallbackCdnUrls = fallbacks,
                cacheControl = obj.optString("cache_control", ""),
                createdAt = obj.optString("created_at", ""),
                metadata = jsonObjectToMap(obj.optJSONObject("metadata"))
            )
        }
    }
}

data class OgsCdnAssetListResult @JvmOverloads constructor(
    val items: List<OgsCdnAssetSummary>,
    val nextCursor: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        val arr = JSONArray()
        for (item in items) arr.put(item.toJson())
        put("items", arr)
        if (!nextCursor.isNullOrEmpty()) put("next_cursor", nextCursor)
    }
}

data class OgsCdnAssetDownloadProgress(
    val loadedBytes: Long,
    val totalBytes: Long,
    val percent: Int,
    val url: String
)

data class OgsCdnAssetDownloadResult(
    val assetId: String,
    val sha256: String,
    val sizeBytes: Long,
    val mimeType: String,
    val bytes: ByteArray,
    val resolvedUrl: String,
    val attempts: Int,
    val access: OgsCdnAssetAccess
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("asset_id", assetId)
        put("sha256", sha256)
        put("size_bytes", sizeBytes)
        put("mime_type", mimeType)
        put("bytes_b64", OgsBase64.encode(bytes))
        put("resolved_url", resolvedUrl)
        put("attempts", attempts)
        put("access", access.toJson())
    }
}

/**
 * Multi-Bucket / Multi-CDN asset client (`ogsdk.assets`, v2.1.0, STORE_SAFE clean):
 * - Lists public assets (`GET /v1/cdn/assets`)
 * - Resolves Multi-CDN & short-lived signed URLs (`GET /v1/cdn/assets/{asset_id}/access`)
 * - Downloads with automatic Multi-CDN failover, Range resume, progress callbacks,
 *   and fail-closed SHA-256 verification (`CDN_SHA256_MISMATCH`).
 */
class OgsAssetsClient @JvmOverloads constructor(
    private val config: OgsConfig,
    private val http: OgsHttpClient,
    private val binaryTransport: OgsBinaryHttpTransport = OgsUrlConnectionBinaryTransport(config.timeoutMs)
) {
    private val sha256Regex = Regex("^[0-9a-f]{64}$")

    private fun tenantHeaders(): Map<String, String> {
        val tid = config.tenantId.ifEmpty { config.tenantHint }.trim()
        if (tid.isEmpty()) {
            throw OgsValidationException("tenantId must be configured in OgsConfig to use ogsdk.assets.")
        }
        return mapOf("X-OGS-Tenant-Id" to tid)
    }

    @JvmOverloads
    fun listAssets(
        kind: String? = null,
        cursor: String? = null,
        limit: Int? = null
    ): OgsCdnAssetListResult {
        val query = LinkedHashMap<String, String?>()
        if (!kind.isNullOrBlank()) query["kind"] = kind.trim()
        if (!cursor.isNullOrBlank()) query["cursor"] = cursor.trim()
        if (limit != null && limit > 0) query["limit"] = limit.toString()

        val resp = http.requestJson(
            method = "GET",
            path = "/v1/cdn/assets",
            query = query,
            includeAppKey = true,
            extraHeaders = tenantHeaders()
        )
        val arr = resp.optJSONArray("items") ?: JSONArray()
        val items = mutableListOf<OgsCdnAssetSummary>()
        for (i in 0 until arr.length()) {
            items += OgsCdnAssetSummary.fromJson(arr.getJSONObject(i))
        }
        val rawCursor = resp.optString("next_cursor", "")
        val nextCursor = if (rawCursor.isEmpty()) null else rawCursor
        return OgsCdnAssetListResult(items = items, nextCursor = nextCursor)
    }

    @JvmOverloads
    fun resolveAsset(assetId: String, ttlSeconds: Int? = null): OgsCdnAssetAccess {
        val cleanId = assetId.trim()
        if (cleanId.isEmpty()) {
            throw OgsValidationException("assetId must not be empty.")
        }
        val query = LinkedHashMap<String, String?>()
        if (ttlSeconds != null && ttlSeconds > 0) {
            query["ttl_seconds"] = ttlSeconds.toString()
        }
        val encoded = URLEncoder.encode(cleanId, StandardCharsets.UTF_8.name()).replace("+", "%20")
        val resp = http.requestJson(
            method = "GET",
            path = "/v1/cdn/assets/$encoded/access",
            query = query,
            includeAppKey = true,
            extraHeaders = tenantHeaders()
        )
        return OgsCdnAssetAccess.fromJson(resp)
    }

    @JvmOverloads
    fun downloadAsset(
        assetId: String,
        ttlSeconds: Int? = null,
        resumeBytes: ByteArray? = null,
        onProgress: ((OgsCdnAssetDownloadProgress) -> Unit)? = null
    ): OgsCdnAssetDownloadResult {
        val access = resolveAsset(assetId, ttlSeconds)
        val expectedSha = access.sha256.trim().lowercase()
        if (!sha256Regex.matches(expectedSha)) {
            throw OgsException(
                code = "CDN_INVALID_MANIFEST",
                message = "Resolved CDN asset descriptor is missing a valid 64-hex sha256 digest.",
                httpStatus = 0
            )
        }

        val candidates = LinkedHashSet<String>()
        if (access.cdnUrl.isNotBlank()) candidates.add(access.cdnUrl.trim())
        for (fb in access.fallbackCdnUrls) {
            if (fb.isNotBlank()) candidates.add(fb.trim())
        }
        if (candidates.isEmpty()) {
            throw OgsException(code = "CDN_NO_URLS", message = "Resolved CDN asset contains no URLs.", httpStatus = 0)
        }

        var activeResume = if (resumeBytes != null && resumeBytes.isNotEmpty()) resumeBytes else null
        var attempts = 0
        var shaMismatchSeen = false
        var lastStatus = 0
        var lastMessage = "All CDN endpoints failed."

        for (candidateUrl in candidates) {
            if (!isAllowedDownloadUrl(candidateUrl, config.allowInsecureLocalhost)) {
                lastMessage = "CDN URL rejected by HTTPS safety policy."
                continue
            }

            for (pass in 0 until 2) {
                attempts += 1
                try {
                    val headers = LinkedHashMap<String, String>()
                    val curResume = activeResume
                    val hasResume = curResume != null && curResume.isNotEmpty()
                    if (hasResume) {
                        headers["Range"] = "bytes=${curResume.size}-"
                    }

                    val streamResp = binaryTransport.openStream(candidateUrl, headers)
                    var statusCode = 0
                    var usedResumePrefix = false
                    val dataBytes: ByteArray? = streamResp.use { resp ->
                        statusCode = resp.statusCode
                        if (resp.statusCode != 200 && resp.statusCode != 206) {
                            lastStatus = resp.statusCode
                            lastMessage = "CDN returned HTTP ${resp.statusCode}"
                            return@use null
                        }
                        val baos = ByteArrayOutputStream()
                        if (hasResume && resp.statusCode == 206) {
                            baos.write(curResume)
                            usedResumePrefix = true
                        }
                        val total = if (access.sizeBytes > 0) access.sizeBytes else 0L
                        val buf = ByteArray(16 * 1024)
                        var read: Int
                        while (resp.stream.read(buf).also { read = it } != -1) {
                            baos.write(buf, 0, read)
                            if (onProgress != null) {
                                val loaded = baos.size().toLong()
                                val pct = if (total > 0) minOf(100, ((loaded * 100L) / total).toInt()) else 0
                                onProgress(OgsCdnAssetDownloadProgress(loaded, total, pct, candidateUrl))
                            }
                        }
                        baos.toByteArray()
                    }
                    if (dataBytes == null) {
                        if (statusCode == 416 && hasResume && pass == 0) {
                            activeResume = null
                            continue
                        }
                        break
                    }

                    val actualSha = sha256Hex(dataBytes)
                    if (actualSha != expectedSha) {
                        if (usedResumePrefix && hasResume && pass == 0) {
                            activeResume = null
                            continue
                        }
                        shaMismatchSeen = true
                        lastMessage = "SHA-256 mismatch from $candidateUrl: expected $expectedSha, got $actualSha"
                        break
                    }

                    return OgsCdnAssetDownloadResult(
                        assetId = access.assetId,
                        sha256 = expectedSha,
                        sizeBytes = dataBytes.size.toLong(),
                        mimeType = access.mimeType,
                        bytes = dataBytes,
                        resolvedUrl = candidateUrl,
                        attempts = attempts,
                        access = access
                    )
                } catch (e: Exception) {
                    lastMessage = e.message ?: "CDN download error"
                    break
                }
            }
        }

        if (shaMismatchSeen) {
            throw OgsException(code = "CDN_SHA256_MISMATCH", message = lastMessage, httpStatus = 0)
        }
        throw OgsException(code = "CDN_DOWNLOAD_FAILED", message = lastMessage, httpStatus = lastStatus)
    }

    private fun isAllowedDownloadUrl(rawUrl: String, allowInsecureLocalhost: Boolean): Boolean {
        return try {
            val uri = URI(rawUrl)
            val scheme = uri.scheme?.lowercase() ?: return false
            val host = uri.host?.lowercase() ?: return false
            if (scheme == "https") return host.isNotEmpty()
            allowInsecureLocalhost && scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1")
        } catch (_: Exception) {
            false
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(64)
        for (b in digest) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }
}
