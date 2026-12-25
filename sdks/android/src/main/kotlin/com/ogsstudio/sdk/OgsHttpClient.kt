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
    private val asyncExecutor: ExecutorService = createDefaultExecutor(),
    private val maxSafeRetries: Int = 2
) {
    private val normalizedBaseUrl: String = baseUrl.trim().trimEnd('/')
    private val etagCache = ConcurrentHashMap<String, CacheEntry>()
    private val safeRetries = maxSafeRetries.coerceIn(0, 5)
    @Volatile
    private var serverTimeObserver: ((String) -> Unit)? = null
    @Volatile
    private var ensureFreshSessionHandler: (() -> Unit)? = null
    @Volatile
    private var refreshOnUnauthorizedHandler: (() -> Boolean)? = null

    fun configureSessionHooks(
        onServerTime: ((String) -> Unit)?,
        ensureFreshSession: (() -> Unit)?,
        refreshOnUnauthorized: (() -> Boolean)?
    ) {
        serverTimeObserver = onServerTime
        ensureFreshSessionHandler = ensureFreshSession
        refreshOnUnauthorizedHandler = refreshOnUnauthorized
    }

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

    @JvmOverloads
    fun requestJson(
        method: String,
        path: String,
        query: Map<String, String?> = emptyMap(),
        body: JSONObject? = null,
        authenticated: Boolean = false,
        includeAppKey: Boolean = false,
        idempotencyKey: String? = null,
        extraHeaders: Map<String, String> = emptyMap(),
        skipAutoRefresh: Boolean = false,
        retrySafe: Boolean? = null
    ): JSONObject = requestJsonRawBody(
        method = method,
        path = path,
        query = query,
        rawBody = body?.toString(),
        authenticated = authenticated,
        includeAppKey = includeAppKey,
        idempotencyKey = idempotencyKey,
        extraHeaders = extraHeaders,
        skipAutoRefresh = skipAutoRefresh,
        retrySafe = retrySafe
    )

    internal fun requestJsonRawBody(
        method: String,
        path: String,
        query: Map<String, String?> = emptyMap(),
        rawBody: String? = null,
        authenticated: Boolean = false,
        includeAppKey: Boolean = false,
        idempotencyKey: String? = null,
        extraHeaders: Map<String, String> = emptyMap(),
        skipAutoRefresh: Boolean = false,
        retrySafe: Boolean? = null
    ): JSONObject {
        if (authenticated && !skipAutoRefresh) {
            ensureFreshSessionHandler?.invoke()
        }
        val canReplay401 = authenticated &&
            !skipAutoRefresh &&
            refreshOnUnauthorizedHandler != null &&
            !isNonReplayAuthPath(path)
        val canRetryTransient = retrySafe ?: method.equals("GET", ignoreCase = true)
        val maxAttempts = if (canRetryTransient) safeRetries + 1 else 1

        fun executeOnce(): JSONObject {
            val url = buildUrl(path, query)
            val headers = buildHeaders(
                hasBody = rawBody != null,
                authenticated = authenticated,
                includeAppKey = includeAppKey,
                idempotencyKey = idempotencyKey
            ).toMutableMap()
            headers.putAll(extraHeaders)
            val response = transport.send(OgsHttpRequest(method, url, headers, rawBody))
            captureServerTime(response)
            if (response.statusCode !in 200..299) {
                throw parseApiError(response)
            }
            return if (response.body.isBlank()) JSONObject() else JSONObject(response.body)
        }

        var did401Replay = false
        for (attempt in 0 until maxAttempts) {
            try {
                return executeOnce()
            } catch (e: OgsException) {
                if (canReplay401 && !did401Replay && isAccessTokenUnauthorized(path, e)) {
                    val refreshed = refreshOnUnauthorizedHandler?.invoke() == true
                    if (refreshed) {
                        did401Replay = true
                        return executeOnce()
                    }
                }
                val isRetryable = e is OgsNetworkException || e.isRetryable
                if (canRetryTransient && isRetryable && attempt + 1 < maxAttempts) {
                    try {
                        Thread.sleep(10L shl attempt)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw e
                    }
                    continue
                }
                throw e
            }
        }
        throw OgsNetworkException("Request failed after retries.")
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

    internal fun getAbsoluteUrl(absoluteUrl: String): OgsHttpResponse {
        OgsUrlValidator.validateApiOrBundleUrl(absoluteUrl, allowInsecureLocalhost)
        return transport.send(
            OgsHttpRequest(
                method = "GET",
                url = absoluteUrl,
                headers = mapOf("Accept" to "application/json", "X-OGS-Client" to "ogsdk"),
                body = null
            )
        )
    }

    @JvmOverloads
    fun <T> getCachedJson(
        path: String,
        query: Map<String, String?> = emptyMap(),
        includeAppKey: Boolean = false,
        extraHeaders: Map<String, String> = emptyMap(),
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
        headers.putAll(extraHeaders)
        if (cached != null && !headers.containsKey("If-None-Match")) {
            headers["If-None-Match"] = cached.etag
        }

        val maxAttempts = safeRetries + 1
        var retriedCold304 = false
        for (attempt in 0 until maxAttempts) {
            try {
                var response = transport.send(OgsHttpRequest("GET", url, headers, null))
                captureServerTime(response)
                if (response.statusCode == 304 && cached == null && !retriedCold304 &&
                    headers.keys.any { it.equals("If-None-Match", ignoreCase = true) }
                ) {
                    retriedCold304 = true
                    val freshHeaders = headers.filterKeys { !it.equals("If-None-Match", ignoreCase = true) }
                    response = transport.send(OgsHttpRequest("GET", url, freshHeaders, null))
                    captureServerTime(response)
                }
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
            } catch (e: OgsException) {
                val isRetryable = e is OgsNetworkException || e.isRetryable
                if (isRetryable && attempt + 1 < maxAttempts) {
                    try {
                        Thread.sleep(10L shl attempt)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw e
                    }
                    continue
                }
                throw e
            }
        }
        throw OgsNetworkException("GET request failed after retries.")
    }

    @JvmOverloads
    fun <T> getCachedJsonAsync(
        path: String,
        query: Map<String, String?> = emptyMap(),
        includeAppKey: Boolean = false,
        parser: (JSONObject) -> T,
        callback: ((OgsResult<OgsCachedResult<T>>) -> Unit)? = null
    ): Future<OgsResult<OgsCachedResult<T>>> = executeAsync(callback) {
        getCachedJson(
            path = path,
            query = query,
            includeAppKey = includeAppKey,
            parser = parser
        )
    }

    private fun isNonReplayAuthPath(path: String): Boolean =
        path == "/v1/auth/refresh" ||
            path == "/v1/auth/guest" ||
            path.startsWith("/v1/auth/oauth/") ||
            path.startsWith("/v1/auth/passkey/login/") ||
            path.startsWith("/v1/auth/telegram/")

    private fun isAccessTokenUnauthorized(path: String, error: OgsException): Boolean {
        if (error.httpStatus != 401 || isNonReplayAuthPath(path)) return false
        return error.code.uppercase(java.util.Locale.ROOT) in ACCESS_TOKEN_401_CODES
    }

    fun <T> executeAsync(
        callback: ((OgsResult<T>) -> Unit)? = null,
        block: () -> T
    ): Future<OgsResult<T>> = asyncExecutor.submit(Callable {
        val res = OgsResult.runCatchingOgs(block)
        callback?.invoke(res)
        res
    })

    private fun captureServerTime(response: OgsHttpResponse) {
        val header = response.header("X-OGS-Server-Time") ?: return
        serverTimeObserver?.invoke(header)
    }

    private fun buildHeaders(
        hasBody: Boolean,
        authenticated: Boolean,
        includeAppKey: Boolean,
        idempotencyKey: String?
    ): Map<String, String> {
        val headers = LinkedHashMap<String, String>()
        headers["Accept"] = "application/json"
        headers["X-OGS-Client"] = "ogsdk"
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
            if (response.statusCode == 409 && code == "SAVE_REVISION_CONFLICT") {
                val curObj = obj.optJSONObject("current")
                return OgsSaveConflictException(
                    current = curObj?.let { OgsGameServicesParser.parseCloudSaveSlot(it) },
                    message = message,
                    requestId = reqId
                )
            }
            if (response.statusCode == 428 || code == "STEP_UP_REQUIRED") {
                val methods = mutableListOf<String>()
                val arr = obj.optJSONArray("allowed_methods")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        methods += arr.getString(i)
                    }
                }
                return OgsStepUpRequiredException(
                    challengeId = obj.optSafeString("challenge_id", ""),
                    scope = obj.optSafeString("scope", ""),
                    allowedMethods = methods,
                    expiresIn = obj.optInt("expires_in", 300),
                    message = message,
                    requestId = reqId
                )
            }
            if (response.statusCode == 403 && code == "CAPTCHA_REQUIRED") {
                val chObj = obj.optJSONObject("challenge")
                return OgsCaptchaRequiredException(
                    provider = obj.optSafeString("provider", "altcha"),
                    riskTier = obj.optSafeString("risk_tier", "medium"),
                    challenge = chObj?.let { OgsAltchaChallenge.fromJson(it) },
                    message = message,
                    requestId = reqId
                )
            }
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
        private val ACCESS_TOKEN_401_CODES = setOf(
            "UNAUTHORIZED",
            "TOKEN_EXPIRED",
            "INVALID_TOKEN",
            "INVALID_ACCESS_TOKEN",
            "ACCESS_TOKEN_EXPIRED",
            "MISSING_TOKEN",
            "OGS_HTTP_401"
        )

        private fun createDefaultExecutor(): ExecutorService =
            Executors.newCachedThreadPool { runnable ->
                Thread(runnable, "ogs-http-worker").apply { isDaemon = true }
            }
    }
}
