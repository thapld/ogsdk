import Foundation

public struct OGSHttpRequest: Sendable {
    public let method: String
    public let url: URL
    public let headers: [String: String]
    public let body: Data?

    public init(method: String, url: URL, headers: [String: String] = [:], body: Data? = nil) {
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
    }
}

public struct OGSHttpResponse: Sendable {
    public let statusCode: Int
    public let headers: [String: String]
    public let body: Data

    public init(statusCode: Int, headers: [String: String] = [:], body: Data = Data()) {
        self.statusCode = statusCode
        self.headers = headers
        self.body = body
    }

    public func header(_ name: String) -> String? {
        let lower = name.lowercased()
        for (k, v) in headers where k.lowercased() == lower {
            return v
        }
        return nil
    }
}

public struct OGSHttpStreamHeader: Sendable {
    public let statusCode: Int
    public let headers: [String: String]

    public init(statusCode: Int, headers: [String: String] = [:]) {
        self.statusCode = statusCode
        self.headers = headers
    }

    public func header(_ name: String) -> String? {
        let lower = name.lowercased()
        for (k, v) in headers where k.lowercased() == lower {
            return v
        }
        return nil
    }
}

public protocol OGSHttpTransport: Sendable {
    func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse
}

public protocol OGSHttpStreamingTransport: OGSHttpTransport {
    /// Streams response body in bounded chunks, aborting immediately if `onChunk` throws or `maxBytes` is exceeded.
    func stream(
        _ request: OGSHttpRequest,
        maxBytes: Int64,
        onHeader: @Sendable (OGSHttpStreamHeader) throws -> Void,
        onChunk: @Sendable (Data) throws -> Void
    ) async throws -> OGSHttpStreamHeader
}

public final class OGSURLSessionTransport: OGSHttpStreamingTransport, @unchecked Sendable {
    private let session: URLSession
    private let timeoutSeconds: TimeInterval

    public init(session: URLSession = .shared, timeoutSeconds: TimeInterval = 10.0) {
        self.session = session
        self.timeoutSeconds = timeoutSeconds
    }

    public func send(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        var urlRequest = URLRequest(url: request.url, timeoutInterval: timeoutSeconds)
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body
        for (k, v) in request.headers {
            urlRequest.setValue(v, forHTTPHeaderField: k)
        }
        do {
            let (data, response) = try await session.data(for: urlRequest)
            guard let http = response as? HTTPURLResponse else {
                throw OGSSdkError.network("Non-HTTP response received.")
            }
            return OGSHttpResponse(
                statusCode: http.statusCode,
                headers: Self.normalizeHeaders(http),
                body: data
            )
        } catch let err as OGSSdkError {
            throw err
        } catch {
            throw OGSSdkError.network(error.localizedDescription)
        }
    }

    public func stream(
        _ request: OGSHttpRequest,
        maxBytes: Int64,
        onHeader: @Sendable (OGSHttpStreamHeader) throws -> Void,
        onChunk: @Sendable (Data) throws -> Void
    ) async throws -> OGSHttpStreamHeader {
        var urlRequest = URLRequest(url: request.url, timeoutInterval: timeoutSeconds)
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body
        for (k, v) in request.headers {
            urlRequest.setValue(v, forHTTPHeaderField: k)
        }
        do {
            let (asyncBytes, response) = try await session.bytes(for: urlRequest)
            guard let http = response as? HTTPURLResponse else {
                throw OGSSdkError.network("Non-HTTP response received.")
            }
            let header = OGSHttpStreamHeader(
                statusCode: http.statusCode,
                headers: Self.normalizeHeaders(http)
            )
            try onHeader(header)

            guard (200...299).contains(http.statusCode) else {
                return header
            }

            let chunkSize = 16_384
            var buffer = Data()
            buffer.reserveCapacity(chunkSize)
            var totalRead: Int64 = 0

            for try await byte in asyncBytes {
                totalRead += 1
                if maxBytes >= 0 && totalRead > maxBytes {
                    throw OGSSdkError.validation("Download stream exceeded maximum allowed size (\(maxBytes) bytes).")
                }
                buffer.append(byte)
                if buffer.count >= chunkSize {
                    try onChunk(buffer)
                    buffer.removeAll(keepingCapacity: true)
                }
            }
            if !buffer.isEmpty {
                try onChunk(buffer)
            }
            return header
        } catch let err as OGSSdkError {
            throw err
        } catch {
            throw OGSSdkError.network(error.localizedDescription)
        }
    }

    private static func normalizeHeaders(_ http: HTTPURLResponse) -> [String: String] {
        var normalizedHeaders: [String: String] = [:]
        for (k, v) in http.allHeaderFields {
            if let ks = k as? String, let vs = v as? String {
                normalizedHeaders[ks] = vs
            }
        }
        return normalizedHeaders
    }
}

public struct OGSCachedResult<T: Sendable>: Sendable {
    public let data: T
    public let etag: String?
    public let configHash: String?
    public let notModified: Bool
}

public final class OGSHttpClient: @unchecked Sendable {
    public let baseUrl: String
    private let appKey: String
    private let allowInsecureLocalhost: Bool
    private let transport: OGSHttpTransport
    private let sessionStore: OGSSessionStore
    private let maxSafeRetries: Int
    private let lock = NSLock()
    private var etagCache: [String: (etag: String, configHash: String?, data: Data)] = [:]
    private var serverTimeObserver: (@Sendable (String) -> Void)?
    private var ensureFreshSessionHandler: (@Sendable () async throws -> Void)?
    private var refreshOnUnauthorizedHandler: (@Sendable () async -> Bool)?

    public init(
        baseUrl: String,
        appKey: String = "",
        transport: OGSHttpTransport,
        sessionStore: OGSSessionStore,
        allowInsecureLocalhost: Bool = false,
        maxSafeRetries: Int = 2
    ) throws {
        let trimmed = OGSURLValidator.stripTrailingSlashes(baseUrl)
        _ = try OGSURLValidator.validateHTTPSURL(
            trimmed,
            allowInsecureLocalhost: allowInsecureLocalhost,
            context: "baseUrl"
        )
        self.baseUrl = trimmed
        self.appKey = appKey
        self.allowInsecureLocalhost = allowInsecureLocalhost
        self.transport = transport
        self.sessionStore = sessionStore
        self.maxSafeRetries = max(0, min(5, maxSafeRetries))
    }

    public func configureSessionHooks(
        onServerTime: (@Sendable (String) -> Void)?,
        ensureFreshSession: (@Sendable () async throws -> Void)?,
        refreshOnUnauthorized: (@Sendable () async -> Bool)?
    ) {
        lock.lock()
        serverTimeObserver = onServerTime
        ensureFreshSessionHandler = ensureFreshSession
        refreshOnUnauthorizedHandler = refreshOnUnauthorized
        lock.unlock()
    }

    public func buildURL(path: String, query: [String: String?] = [:]) throws -> URL {
        guard var components = URLComponents(string: "\(baseUrl)\(path)") else {
            throw OGSSdkError.validation("Invalid URL path '\(path)'.")
        }
        let items = query
            .compactMap { (k, v) -> URLQueryItem? in
                guard let value = v, !value.isEmpty else { return nil }
                return URLQueryItem(name: k, value: value)
            }
            .sorted { $0.name < $1.name }
        if !items.isEmpty {
            components.queryItems = items
        }
        guard let url = components.url else {
            throw OGSSdkError.validation("Failed to build URL for '\(path)'.")
        }
        return url
    }

    public func requestJSON<Response: Decodable>(
        method: String,
        path: String,
        query: [String: String?] = [:],
        bodyData: Data? = nil,
        authenticated: Bool = false,
        includeAppKey: Bool = false,
        idempotencyKey: String? = nil,
        extraHeaders: [String: String] = [:],
        skipAutoRefresh: Bool = false,
        retrySafe: Bool? = nil
    ) async throws -> Response {
        let (ensureFresh, refresh401) = lock.withLock {
            (ensureFreshSessionHandler, refreshOnUnauthorizedHandler)
        }
        if authenticated && !skipAutoRefresh, let ensureFresh {
            try await ensureFresh()
        }

        let canReplay401 = authenticated && !skipAutoRefresh && refresh401 != nil && !Self.isNonReplayAuthPath(path)
        let canRetryTransient: Bool
        if let explicit = retrySafe {
            canRetryTransient = explicit
        } else if method.uppercased() == "GET" {
            canRetryTransient = true
        } else {
            canRetryTransient = false
        }
        let maxAttempts = canRetryTransient ? (maxSafeRetries + 1) : 1

        func executeOnce() async throws -> Response {
            let url = try buildURL(path: path, query: query)
            var headers = try buildHeaders(
                hasBody: bodyData != nil,
                authenticated: authenticated,
                includeAppKey: includeAppKey,
                idempotencyKey: idempotencyKey
            )
            for (k, v) in extraHeaders {
                headers[k] = v
            }
            let response = try await transport.send(
                OGSHttpRequest(method: method, url: url, headers: headers, body: bodyData)
            )
            captureServerTime(response)
            try ensureSuccess(response)
            do {
                return try JSONDecoder().decode(Response.self, from: response.body)
            } catch {
                throw OGSSdkError.validation("Failed to decode JSON response: \(error.localizedDescription)")
            }
        }

        var did401Replay = false
        for attempt in 0..<maxAttempts {
            do {
                return try await executeOnce()
            } catch let err as OGSSdkError {
                if canReplay401 && !did401Replay, case .api(let payload) = err,
                   Self.isAccessTokenUnauthorized(path: path, httpStatus: payload.httpStatus, code: payload.code),
                   let refresh401 {
                    let refreshed = await refresh401()
                    if refreshed {
                        did401Replay = true
                        return try await executeOnce()
                    }
                }
                let isRetryable: Bool
                switch err {
                case .network: isRetryable = true
                case .api(let payload): isRetryable = payload.isRetryable
                default: isRetryable = false
                }
                if canRetryTransient && isRetryable && (attempt + 1) < maxAttempts {
                    let delayNs = UInt64(10_000_000) * UInt64(1 << attempt)
                    try? await Task.sleep(nanoseconds: delayNs)
                    continue
                }
                throw err
            }
        }
        throw OGSSdkError.network("Request failed after retries.")
    }

    private static let accessToken401Codes: Set<String> = [
        "UNAUTHORIZED",
        "TOKEN_EXPIRED",
        "INVALID_TOKEN",
        "INVALID_ACCESS_TOKEN",
        "ACCESS_TOKEN_EXPIRED",
        "MISSING_TOKEN",
        "OGS_HTTP_401"
    ]

    private static func isNonReplayAuthPath(_ path: String) -> Bool {
        path == "/v1/auth/refresh" ||
            path == "/v1/auth/guest" ||
            path == "/v1/auth/partner/exchange" ||
            path.hasPrefix("/v1/auth/oauth/") ||
            path.hasPrefix("/v1/auth/passkey/login/") ||
            path.hasPrefix("/v1/auth/telegram/")
    }

    private static func isAccessTokenUnauthorized(path: String, httpStatus: Int, code: String) -> Bool {
        guard httpStatus == 401, !isNonReplayAuthPath(path) else { return false }
        return accessToken401Codes.contains(code.uppercased())
    }

    public func requestRaw(
        method: String,
        path: String,
        query: [String: String?] = [:],
        bodyData: Data? = nil,
        authenticated: Bool = false,
        includeAppKey: Bool = false,
        idempotencyKey: String? = nil,
        extraHeaders: [String: String] = [:]
    ) async throws -> OGSHttpResponse {
        let url = try buildURL(path: path, query: query)
        var headers = try buildHeaders(
            hasBody: bodyData != nil,
            authenticated: authenticated,
            includeAppKey: includeAppKey,
            idempotencyKey: idempotencyKey
        )
        for (k, v) in extraHeaders {
            headers[k] = v
        }
        let response = try await transport.send(
            OGSHttpRequest(method: method, url: url, headers: headers, body: bodyData)
        )
        try ensureSuccess(response)
        return response
    }

    public func requestNoContent(
        method: String,
        path: String,
        query: [String: String?] = [:],
        bodyData: Data? = nil,
        authenticated: Bool = false,
        includeAppKey: Bool = false,
        idempotencyKey: String? = nil,
        extraHeaders: [String: String] = [:]
    ) async throws {
        let (ensureFresh, refresh401) = lock.withLock {
            (ensureFreshSessionHandler, refreshOnUnauthorizedHandler)
        }
        if authenticated, let ensureFresh {
            try await ensureFresh()
        }
        let canReplay401 = authenticated && refresh401 != nil && !Self.isNonReplayAuthPath(path)

        func executeOnce() async throws {
            let url = try buildURL(path: path, query: query)
            var headers = try buildHeaders(
                hasBody: bodyData != nil,
                authenticated: authenticated,
                includeAppKey: includeAppKey,
                idempotencyKey: idempotencyKey
            )
            for (k, v) in extraHeaders { headers[k] = v }
            let response = try await transport.send(
                OGSHttpRequest(method: method, url: url, headers: headers, body: bodyData)
            )
            captureServerTime(response)
            try ensureSuccess(response)
        }

        do {
            try await executeOnce()
        } catch let err as OGSSdkError {
            if canReplay401, case .api(let payload) = err,
               Self.isAccessTokenUnauthorized(path: path, httpStatus: payload.httpStatus, code: payload.code),
               let refresh401, await refresh401() {
                try await executeOnce()
                return
            }
            throw err
        }
    }

    public func getAbsoluteURL(_ urlString: String) async throws -> OGSHttpResponse {
        _ = try OGSURLValidator.validateHTTPSURL(
            urlString,
            allowInsecureLocalhost: allowInsecureLocalhost,
            context: "absolute URL"
        )
        guard let url = URL(string: urlString) else {
            throw OGSSdkError.validation("Invalid URL '\(urlString)'.")
        }
        return try await transport.send(
            OGSHttpRequest(
                method: "GET",
                url: url,
                headers: ["Accept": "application/json", "X-OGS-Client": "ogsdk"]
            )
        )
    }

    public func sendAbsolute(_ request: OGSHttpRequest) async throws -> OGSHttpResponse {
        try await transport.send(request)
    }

    public func streamAbsolute(
        _ request: OGSHttpRequest,
        maxBytes: Int64,
        onHeader: @Sendable (OGSHttpStreamHeader) throws -> Void,
        onChunk: @Sendable (Data) throws -> Void
    ) async throws -> OGSHttpStreamHeader {
        if let streaming = transport as? OGSHttpStreamingTransport {
            return try await streaming.stream(
                request,
                maxBytes: maxBytes,
                onHeader: onHeader,
                onChunk: onChunk
            )
        }
        let resp = try await transport.send(request)
        let header = OGSHttpStreamHeader(statusCode: resp.statusCode, headers: resp.headers)
        try onHeader(header)
        if (200...299).contains(resp.statusCode) {
            if maxBytes >= 0 && Int64(resp.body.count) > maxBytes {
                throw OGSSdkError.validation("Download response exceeded maximum allowed size (\(maxBytes) bytes).")
            }
            if !resp.body.isEmpty {
                try onChunk(resp.body)
            }
        }
        return header
    }

    public func getCachedJSON<Response: Decodable & Sendable>(
        path: String,
        query: [String: String?] = [:],
        includeAppKey: Bool = false,
        extraHeaders: [String: String] = [:],
        validate: ((Response) throws -> Void)? = nil
    ) async throws -> OGSCachedResult<Response> {
        let url = try buildURL(path: path, query: query)
        let cacheKey = url.absoluteString
        let cached = readCache(for: cacheKey)

        var headers = try buildHeaders(
            hasBody: false,
            authenticated: false,
            includeAppKey: includeAppKey,
            idempotencyKey: nil
        )
        for (k, v) in extraHeaders {
            headers[k] = v
        }
        if let cached, headers["If-None-Match"] == nil {
            headers["If-None-Match"] = cached.etag
        }

        let maxAttempts = maxSafeRetries + 1
        var retriedCold304 = false
        for attempt in 0..<maxAttempts {
            do {
                var response = try await transport.send(OGSHttpRequest(method: "GET", url: url, headers: headers))
                captureServerTime(response)
                if response.statusCode == 304 && cached == nil && !retriedCold304 {
                    retriedCold304 = true
                    let freshHeaders = headers.filter { $0.key.lowercased() != "if-none-match" }
                    response = try await transport.send(OGSHttpRequest(method: "GET", url: url, headers: freshHeaders))
                    captureServerTime(response)
                }
                if response.statusCode == 304 {
                    guard let cached else {
                        throw OGSSdkError.api(
                            OGSApiErrorPayload(
                                httpStatus: 304,
                                code: "OGS_CACHE_MISS_304",
                                message: "Received 304 Not Modified without cached snapshot."
                            )
                        )
                    }
                    let decoded = try JSONDecoder().decode(Response.self, from: cached.data)
                    return OGSCachedResult(
                        data: decoded,
                        etag: cached.etag,
                        configHash: cached.configHash,
                        notModified: true
                    )
                }

                try ensureSuccess(response)
                let decoded: Response
                do {
                    decoded = try JSONDecoder().decode(Response.self, from: response.body)
                } catch {
                    throw OGSSdkError.validation("Failed to decode cached JSON response: \(error.localizedDescription)")
                }
                try validate?(decoded)

                let etag = response.header("ETag")
                let configHash = response.header("X-OGS-Config-Hash")
                if let etag {
                    writeCache(for: cacheKey, value: (etag, configHash, response.body))
                }
                return OGSCachedResult(data: decoded, etag: etag, configHash: configHash, notModified: false)
            } catch let err as OGSSdkError {
                let isRetryable: Bool
                switch err {
                case .network: isRetryable = true
                case .api(let payload): isRetryable = payload.isRetryable
                default: isRetryable = false
                }
                if isRetryable && (attempt + 1) < maxAttempts {
                    let delayNs = UInt64(10_000_000) * UInt64(1 << attempt)
                    try? await Task.sleep(nanoseconds: delayNs)
                    continue
                }
                throw err
            }
        }
        throw OGSSdkError.network("GET request failed after retries.")
    }

    private func captureServerTime(_ response: OGSHttpResponse) {
        guard let val = response.header("X-OGS-Server-Time") else { return }
        let obs = lock.withLock { serverTimeObserver }
        obs?(val)
    }

    private func buildHeaders(
        hasBody: Bool,
        authenticated: Bool,
        includeAppKey: Bool,
        idempotencyKey: String?
    ) throws -> [String: String] {
        var headers: [String: String] = [
            "Accept": "application/json",
            "X-OGS-Client": "ogsdk"
        ]
        if hasBody {
            headers["Content-Type"] = "application/json"
        }
        if includeAppKey {
            guard appKey.count >= 8 else {
                throw OGSSdkError.validation("X-OGS-App-Key (>= 8 chars) is required for manifest requests.")
            }
            headers["X-OGS-App-Key"] = appKey
        }
        if let key = idempotencyKey {
            try OGSContractValidator.validateIdempotencyKey(key)
            headers["Idempotency-Key"] = key
        }
        if authenticated {
            guard let token = sessionStore.currentSession()?.accessToken, !token.isEmpty else {
                throw OGSSdkError.validation("Authenticated session required.")
            }
            headers["Authorization"] = "Bearer \(token)"
        }
        return headers
    }

    private func ensureSuccess(_ response: OGSHttpResponse) throws {
        guard (200...299).contains(response.statusCode) else {
            throw parseApiError(response)
        }
    }

    private func parseApiError(_ response: OGSHttpResponse) -> OGSSdkError {
        let fallbackRequestId = response.header("X-Request-Id")
        if let obj = try? JSONSerialization.jsonObject(with: response.body) as? [String: Any] {
            let type = obj["type"] as? String
            let title = obj["title"] as? String
            let detail = obj["detail"] as? String
            let instance = obj["instance"] as? String
            let derivedCode = type?.split(separator: "/").last.map { String($0).uppercased() }
            let code = (obj["code"] as? String) ?? derivedCode ?? "HTTP_\(response.statusCode)"
            let message = (obj["message"] as? String) ?? detail ?? title ?? "OGS API error HTTP \(response.statusCode)"
            let reqId = (obj["request_id"] as? String) ?? fallbackRequestId
            if response.statusCode == 409 && code == "SAVE_REVISION_CONFLICT" {
                var currentSlot: OGSCloudSaveSlot?
                if let curObj = obj["current"],
                   let curData = try? JSONSerialization.data(withJSONObject: curObj),
                   let decoded = try? JSONDecoder().decode(OGSCloudSaveSlot.self, from: curData) {
                    currentSlot = decoded
                }
                return .saveRevisionConflict(
                    OGSSaveRevisionConflictError(
                        code: code,
                        message: message,
                        current: currentSlot,
                        requestId: reqId
                    )
                )
            }
            if response.statusCode == 428 || code == "STEP_UP_REQUIRED" {
                let challengeId = (obj["challenge_id"] as? String) ?? ""
                let scope = (obj["scope"] as? String) ?? ""
                let allowedMethods = (obj["allowed_methods"] as? [String]) ?? []
                let expiresIn = (obj["expires_in"] as? Int) ?? 300
                return .stepUpRequired(
                    OGSStepUpChallenge(
                        code: code,
                        message: message,
                        challengeId: challengeId,
                        scope: scope,
                        allowedMethods: allowedMethods,
                        expiresIn: expiresIn,
                        requestId: reqId
                    )
                )
            }
            if response.statusCode == 403 && code == "CAPTCHA_REQUIRED" {
                let provider = (obj["provider"] as? String) ?? "altcha"
                let riskTier = (obj["risk_tier"] as? String) ?? "medium"
                var altcha: OGSAltchaChallenge?
                if let chObj = obj["challenge"],
                   let chData = try? JSONSerialization.data(withJSONObject: chObj),
                   let decoded = try? JSONDecoder().decode(OGSAltchaChallenge.self, from: chData) {
                    altcha = decoded
                }
                return .captchaRequired(
                    OGSCaptchaChallengeError(
                        code: code,
                        message: message,
                        provider: provider,
                        riskTier: riskTier,
                        challenge: altcha,
                        requestId: reqId
                    )
                )
            }
            return .api(
                OGSApiErrorPayload(
                    httpStatus: response.statusCode,
                    code: code,
                    message: message,
                    requestId: reqId,
                    type: type,
                    title: title,
                    detail: detail,
                    instance: instance
                )
            )
        }
        return .api(
            OGSApiErrorPayload(
                httpStatus: response.statusCode,
                code: "HTTP_\(response.statusCode)",
                message: "OGS API error HTTP \(response.statusCode)",
                requestId: fallbackRequestId
            )
        )
    }

    private func readCache(for key: String) -> (etag: String, configHash: String?, data: Data)? {
        lock.lock()
        defer { lock.unlock() }
        return etagCache[key]
    }

    public func clearCache() {
        lock.lock()
        etagCache.removeAll()
        lock.unlock()
    }

    private func writeCache(for key: String, value: (etag: String, configHash: String?, data: Data)) {
        lock.lock()
        defer { lock.unlock() }
        etagCache[key] = value
    }
}
