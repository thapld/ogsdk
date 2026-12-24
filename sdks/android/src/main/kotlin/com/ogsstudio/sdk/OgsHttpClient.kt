package com.ogsstudio.sdk

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future

data class OgsHttpRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String>,
    val body: String? = null
)

data class OgsHttpResponse(
    val statusCode: Int,
    val headers: Map<String, String>,
    val body: String
) {
    fun header(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
}

interface OgsHttpTransport {
    fun send(request: OgsHttpRequest): OgsHttpResponse
}

/**
 * Thin native Android HTTP transport built on HttpURLConnection (zero third-party runtime dependencies).
 * Connection open, request setup, POST body write, and response read are all guarded inside try/finally
 * so IOExceptions are wrapped into OgsNetworkException and disconnect() is always invoked.
 */
class OgsUrlConnectionTransport(private val timeoutMs: Int = 10_000) : OgsHttpTransport {
    override fun send(request: OgsHttpRequest): OgsHttpResponse {
        var conn: HttpURLConnection? = null
        return try {
            val connection = (URL(request.url).openConnection() as HttpURLConnection).apply {
                requestMethod = request.method
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                useCaches = false
                for ((k, v) in request.headers) {
                    setRequestProperty(k, v)
                }
            }
            conn = connection
            if (request.body != null) {
                connection.doOutput = true
                connection.outputStream.use { os ->
                    os.write(request.body.toByteArray(StandardCharsets.UTF_8))
                }
            }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val bodyText = stream?.use { input ->
                BufferedReader(InputStreamReader(input, StandardCharsets.UTF_8)).readText()
            } ?: ""
            val responseHeaders = LinkedHashMap<String, String>()
            for ((k, v) in connection.headerFields) {
                if (k != null && !v.isNullOrEmpty()) {
                    responseHeaders[k] = v.first()
                }
            }
            OgsHttpResponse(statusCode = status, headers = responseHeaders, body = bodyText)
        } catch (e: OgsException) {
            throw e
        } catch (e: Exception) {
            throw OgsNetworkException(e.message ?: "HTTP request failed", e)
        } finally {
            conn?.disconnect()
        }
    }
}

class OgsHttpClient @JvmOverloads constructor(
    baseUrl: String,
    private val appKey: String,
    private val transport: OgsHttpTransport,
    private val sessionStore: OgsSessionStore,
    private val allowInsecureLocalhost: Boolean = false,
    private val asyncExecutor: ExecutorService = createDefaultExecutor()
) {
    private val normalizedBaseUrl: String = baseUrl.trim().trimEnd('/')
    private val etagCache = ConcurrentHashMap<String, CacheEntry>()

    private data class CacheEntry(
        val etag: String,
        val configHash: String?,
        val body: String
    )

    init {
        OgsUrlValidator.validateApiOrBundleUrl(normalizedBaseUrl, allowInsecureLocalhost)
    }

    fun buildUrl(path: String, query: Map<String, String?> = emptyMap()): String {
        val encoded = query.entries
            .filter { !it.value.isNullOrEmpty() }
            .sortedBy { it.key }
            .joinToString("&") { (k, v) ->
                "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v!!, "UTF-8")}"
            }
        return if (encoded.isEmpty()) "$normalizedBaseUrl$path" else "$normalizedBaseUrl$path?$encoded"
    }

    fun requestJson(
        method: String,
        path: String,
        query: Map<String, String?> = emptyMap(),
        body: JSONObject? = null,
        authenticated: Boolean = false,
        includeAppKey: Boolean = false,
        idempotencyKey: String? = null
    ): JSONObject {
        val url = buildUrl(path, query)
        val headers = buildHeaders(
            hasBody = body != null,
            authenticated = authenticated,
            includeAppKey = includeAppKey,
            idempotencyKey = idempotencyKey
        )
        val response = transport.send(OgsHttpRequest(method, url, headers, body?.toString()))
        if (response.statusCode !in 200..299) {
            throw parseApiError(response)
        }
        return if (response.body.isBlank()) JSONObject() else JSONObject(response.body)
    }

    @JvmOverloads
    fun requestJsonAsync(
        method: String,
        path: String,
        query: Map<String, String?> = emptyMap(),
        body: JSONObject? = null,
        authenticated: Boolean = false,
        includeAppKey: Boolean = false,
        idempotencyKey: String? = null,
        callback: ((OgsResult<JSONObject>) -> Unit)? = null
    ): Future<OgsResult<JSONObject>> = executeAsync(callback) {
        requestJson(
            method = method,
            path = path,
            query = query,
            body = body,
            authenticated = authenticated,
            includeAppKey = includeAppKey,
            idempotencyKey = idempotencyKey
        )
    }

    fun requestRaw(
        method: String,
        path: String,
        query: Map<String, String?> = emptyMap(),
        body: JSONObject? = null,
        authenticated: Boolean = false,
        includeAppKey: Boolean = false,
        idempotencyKey: String? = null,
        extraHeaders: Map<String, String> = emptyMap()
    ): OgsHttpResponse {
        val url = buildUrl(path, query)
        val headers = buildHeaders(
            hasBody = body != null,
            authenticated = authenticated,
            includeAppKey = includeAppKey,
            idempotencyKey = idempotencyKey
        ).toMutableMap()
        headers.putAll(extraHeaders)
        val response = transport.send(OgsHttpRequest(method, url, headers, body?.toString()))
        if (response.statusCode !in 200..299) {
            throw parseApiError(response)
        }
        return response
    }

    fun <T> getCachedJson(
        path: String,
        query: Map<String, String?> = emptyMap(),
        includeAppKey: Boolean = false,
        parser: (JSONObject) -> T
    ): OgsCachedResult<T> {
        val url = buildUrl(path, query)
        val cached = etagCache[url]
        val headers = buildHeaders(
            hasBody = false,
            authenticated = false,
            includeAppKey = includeAppKey,
            idempotencyKey = null
        ).toMutableMap()
        if (cached != null) {
            headers["If-None-Match"] = cached.etag
        }

        val response = transport.send(OgsHttpRequest("GET", url, headers, null))
        if (response.statusCode == 304) {
            if (cached == null) {
                throw OgsException("OGS_CACHE_MISS_304", "Received HTTP 304 without cached snapshot.", 304)
            }
            return OgsCachedResult(
                data = parser(JSONObject(cached.body)),
                etag = cached.etag,
                configHash = cached.configHash,
                notModified = true
            )
        }

        if (response.statusCode !in 200..299) {
            throw parseApiError(response)
        }

        val parsed = parser(JSONObject(response.body))
        val etag = response.header("ETag")
        val configHash = response.header("X-OGS-Config-Hash")
        if (etag != null) {
            etagCache[url] = CacheEntry(etag, configHash, response.body)
        }
        return OgsCachedResult(
            data = parsed,
            etag = etag,
            configHash = configHash,
            notModified = false
        )
    }

    @JvmOverloads
    fun <T> getCachedJsonAsync(
        path: String,
        query: Map<String, String?> = emptyMap(),
        includeAppKey: Boolean = false,
        parser: (JSONObject) -> T,
        callback: ((OgsResult<OgsCachedResult<T>>) -> Unit)? = null
    ): Future<OgsResult<OgsCachedResult<T>>> = executeAsync(callback) {
        getCachedJson(path, query, includeAppKey, parser)
    }

    fun <T> executeAsync(
        callback: ((OgsResult<T>) -> Unit)? = null,
        block: () -> T
    ): Future<OgsResult<T>> = asyncExecutor.submit(Callable {
        val res = OgsResult.runCatchingOgs(block)
        callback?.invoke(res)
        res
    })

    private fun buildHeaders(
        hasBody: Boolean,
        authenticated: Boolean,
        includeAppKey: Boolean,
        idempotencyKey: String?
    ): Map<String, String> {
        val headers = LinkedHashMap<String, String>()
        headers["Accept"] = "application/json"
        if (hasBody) {
            headers["Content-Type"] = "application/json"
        }
        if (includeAppKey) {
            if (appKey.length < 8) {
                throw OgsValidationException("X-OGS-App-Key (>= 8 chars) is required for manifest requests.")
            }
            headers["X-OGS-App-Key"] = appKey
        }
        if (idempotencyKey != null) {
            OgsContractValidator.validateIdempotencyKey(idempotencyKey)
            headers["Idempotency-Key"] = idempotencyKey
        }
        if (authenticated) {
            val token = sessionStore.get()?.accessToken
            if (token.isNullOrEmpty()) {
                throw OgsValidationException("Authenticated session required.")
            }
            headers["Authorization"] = "Bearer $token"
        }
        return headers
    }

    private fun parseApiError(response: OgsHttpResponse): OgsException {
        val fallbackReqId = response.header("X-Request-Id")
        return try {
            val obj = JSONObject(response.body)
            val type = obj.optNullableString("type")
            val title = obj.optNullableString("title")
            val detail = obj.optNullableString("detail")
            val instance = obj.optNullableString("instance")
            val derivedCode = type?.trimEnd('/')?.substringAfterLast('/')?.uppercase(Locale.ROOT)
            val code = obj.optNullableString("code") ?: derivedCode ?: "HTTP_${response.statusCode}"
            val message = obj.optNullableString("message") ?: detail ?: title ?: "HTTP ${response.statusCode}"
            val reqId = obj.optNullableString("request_id") ?: fallbackReqId
            OgsException(
                code = code,
                message = message,
                httpStatus = response.statusCode,
                requestId = reqId,
                type = type,
                title = title,
                detail = detail,
                instance = instance
            )
        } catch (_: Exception) {
            OgsException(
                code = "HTTP_${response.statusCode}",
                message = response.body.ifBlank { "OGS API error HTTP ${response.statusCode}" },
                httpStatus = response.statusCode,
                requestId = fallbackReqId
            )
        }
    }

    companion object {
        private fun createDefaultExecutor(): ExecutorService =
            Executors.newCachedThreadPool { runnable ->
                Thread(runnable, "ogs-http-worker").apply { isDaemon = true }
            }
    }
}
