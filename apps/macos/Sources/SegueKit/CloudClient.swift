import CFNetwork
import Foundation

public protocol CloudControlling: Sendable {
    func startEmailSignIn(
        email: String,
        deviceName: String,
        installationId: String
    ) async throws -> EmailStartResponse

    func verifyEmailCode(
        challengeId: String,
        code: String,
        deviceName: String,
        installationId: String,
        clientVersion: String?
    ) async throws -> EmailVerifyResponse

    func refreshSession(refreshToken: String, installationId: String) async throws -> RefreshResponse

    func fetchBootstrap(
        accessToken: String
    ) async throws -> (response: BootstrapResponse, serverDateUnix: UInt64?)

    func fetchMe(accessToken: String) async throws -> MeResponse

    func revokeDevice(accessToken: String, deviceId: UInt64) async throws

    func logout(accessToken: String) async throws

    func logout(refreshToken: String, installationId: String) async throws

    func setTunnelProxy(_ endpoint: CloudProxyEndpoint?)

    /// `POST /api/v1/telemetry` with a prepared batch body.
    func postTelemetry(accessToken: String, body: Data) async throws
}

public extension CloudControlling {
    func logout(accessToken _: String) async throws {
        throw CloudAPIError.http(
            status: 501,
            code: "LOGOUT_NOT_IMPLEMENTED",
            message: "logout(accessToken:) is not implemented"
        )
    }

    func logout(refreshToken _: String, installationId _: String) async throws {
        throw CloudAPIError.http(
            status: 501,
            code: "LOGOUT_NOT_IMPLEMENTED",
            message: "logout(refreshToken:installationId:) is not implemented"
        )
    }

    func setTunnelProxy(_: CloudProxyEndpoint?) {}

    func postTelemetry(accessToken _: String, body _: Data) async throws {
        throw CloudAPIError.http(status: 501, code: "TELEMETRY_NOT_IMPLEMENTED", message: "postTelemetry is not implemented")
    }
}

private final class CloudRefuseRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection _: HTTPURLResponse,
        newRequest _: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

private struct CloudErrorEnvelope: Decodable {
    struct Body: Decodable {
        var code: String
        var message: String
    }

    var error: Body
}

public final class LiveCloudClient: CloudControlling, @unchecked Sendable {
    public static let maxResponseBytes = 10 * 1024 * 1024
    /// Connect, first-byte, and per-chunk idle timeout for each endpoint attempt.
    /// A silently dropped endpoint fails over after this window while
    /// `resourceTimeout` keeps a longer overall budget once bytes are flowing.
    public static let requestTimeout: TimeInterval = 6
    /// Overall wall-clock transfer budget for a single endpoint attempt.
    public static let resourceTimeout: TimeInterval = 60

    public let configuration: CloudConfiguration
    public let session: URLSession
    public let clientVersion: String

    private let proxiedSessionFactory: @Sendable (CloudProxyEndpoint) -> URLSession
    private let stateLock = NSLock()
    private var preferredBaseIndex: Int = 0
    private var activeProxy: CloudProxyEndpoint?
    private var cachedProxiedSession: (endpoint: CloudProxyEndpoint, session: URLSession)?

    public init(
        configuration: CloudConfiguration,
        session: URLSession? = nil,
        proxiedSessionFactory: (@Sendable (CloudProxyEndpoint) -> URLSession)? = nil,
        requestTimeout: TimeInterval = LiveCloudClient.requestTimeout,
        resourceTimeout: TimeInterval = LiveCloudClient.resourceTimeout,
        clientVersion: String = "0.1.0"
    ) {
        self.configuration = configuration
        self.session = session ?? Self.makeSession(
            requestTimeout: requestTimeout,
            resourceTimeout: resourceTimeout
        )
        self.proxiedSessionFactory = proxiedSessionFactory ?? {
            Self.makeProxiedSession(
                proxy: $0,
                requestTimeout: requestTimeout,
                resourceTimeout: resourceTimeout
            )
        }
        self.clientVersion = clientVersion
    }

    public static func makeSession(
        requestTimeout: TimeInterval = LiveCloudClient.requestTimeout,
        resourceTimeout: TimeInterval = LiveCloudClient.resourceTimeout
    ) -> URLSession {
        makeSession(
            proxyDictionary: [:],
            requestTimeout: requestTimeout,
            resourceTimeout: resourceTimeout
        )
    }

    public static func makeProxiedSession(
        proxy: CloudProxyEndpoint,
        requestTimeout: TimeInterval = LiveCloudClient.requestTimeout,
        resourceTimeout: TimeInterval = LiveCloudClient.resourceTimeout
    ) -> URLSession {
        makeSession(
            proxyDictionary: [
                kCFNetworkProxiesSOCKSEnable as String: 1,
                kCFNetworkProxiesSOCKSProxy as String: proxy.host,
                kCFNetworkProxiesSOCKSPort as String: proxy.port,
            ],
            requestTimeout: requestTimeout,
            resourceTimeout: resourceTimeout
        )
    }

    private static func makeSession(
        proxyDictionary: [AnyHashable: Any],
        requestTimeout: TimeInterval,
        resourceTimeout: TimeInterval
    ) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = requestTimeout
        config.timeoutIntervalForResource = resourceTimeout
        config.waitsForConnectivity = false
        config.connectionProxyDictionary = proxyDictionary
        return URLSession(
            configuration: config,
            delegate: CloudRefuseRedirects(),
            delegateQueue: nil
        )
    }

    public func setTunnelProxy(_ endpoint: CloudProxyEndpoint?) {
        stateLock.lock()
        defer { stateLock.unlock() }
        activeProxy = endpoint
        if let endpoint {
            if cachedProxiedSession?.endpoint != endpoint {
                cachedProxiedSession = nil
            }
        } else {
            cachedProxiedSession = nil
        }
    }

    public func startEmailSignIn(
        email: String,
        deviceName: String,
        installationId: String
    ) async throws -> EmailStartResponse {
        struct Body: Encodable {
            var email: String
            var deviceName: String
            var installationId: String
            var client_platform: String
        }
        let body = try JSONEncoder().encode(Body(
            email: email,
            deviceName: deviceName,
            installationId: installationId,
            client_platform: "macos"
        ))
        let (decoded, _) = try await perform(
            method: "POST",
            path: "/api/v1/auth/email/start",
            bearerToken: nil,
            body: body,
            as: EmailStartResponse.self
        )
        return decoded
    }

    public func verifyEmailCode(
        challengeId: String,
        code: String,
        deviceName: String,
        installationId: String,
        clientVersion: String?
    ) async throws -> EmailVerifyResponse {
        struct Body: Encodable {
            var challengeId: String
            var code: String
            var deviceName: String
            var installationId: String
            var clientVersion: String?
        }
        let body = try JSONEncoder().encode(Body(
            challengeId: challengeId,
            code: code,
            deviceName: deviceName,
            installationId: installationId,
            clientVersion: clientVersion ?? self.clientVersion
        ))
        let (decoded, _) = try await perform(
            method: "POST",
            path: "/api/v1/auth/email/verify",
            bearerToken: nil,
            body: body,
            as: EmailVerifyResponse.self
        )
        return decoded
    }

    public func refreshSession(
        refreshToken: String,
        installationId: String
    ) async throws -> RefreshResponse {
        struct Body: Encodable {
            var refreshToken: String
            var installationId: String
        }
        let body = try JSONEncoder().encode(Body(
            refreshToken: refreshToken,
            installationId: installationId
        ))
        let (decoded, _) = try await perform(
            method: "POST",
            path: "/api/v1/auth/refresh",
            bearerToken: nil,
            body: body,
            as: RefreshResponse.self
        )
        return decoded
    }

    public func fetchBootstrap(
        accessToken: String
    ) async throws -> (response: BootstrapResponse, serverDateUnix: UInt64?) {
        try await perform(
            method: "GET",
            path: "/api/v1/bootstrap",
            bearerToken: accessToken,
            body: nil,
            as: BootstrapResponse.self
        )
    }

    /// `GET /api/v1/release`: the signed macOS release feed. No sign-in, so
    /// an update stays reachable after a session expires (design §4).
    public func fetchReleaseEnvelope() async throws -> SignedEnvelopeDTO {
        let (decoded, _) = try await perform(
            method: "GET",
            path: "/api/v1/release",
            bearerToken: nil,
            body: nil,
            as: SignedEnvelopeDTO.self
        )
        return decoded
    }

    public func fetchMe(accessToken: String) async throws -> MeResponse {
        let (decoded, _) = try await perform(
            method: "GET",
            path: "/api/v1/me",
            bearerToken: accessToken,
            body: nil,
            as: MeResponse.self
        )
        return decoded
    }

    public func revokeDevice(accessToken: String, deviceId: UInt64) async throws {
        struct OkBody: Decodable {}
        _ = try await perform(
            method: "DELETE",
            path: "/api/v1/devices/\(deviceId)",
            bearerToken: accessToken,
            body: nil,
            as: OkBody.self
        )
    }

    /// Same endpoint order, 6 s failover and tunnel proxy as every other
    /// call, so a blocked entry costs telemetry one timeout, not a batch.
    public func postTelemetry(accessToken: String, body: Data) async throws {
        struct Accepted: Decodable {}
        _ = try await perform(
            method: "POST",
            path: "/api/v1/telemetry",
            bearerToken: accessToken,
            body: body,
            as: Accepted.self
        )
    }

    public func logout(accessToken: String) async throws {
        struct OkBody: Decodable {}
        _ = try await perform(
            method: "POST",
            path: "/api/v1/auth/logout",
            bearerToken: accessToken,
            body: Data("{}".utf8),
            as: OkBody.self
        )
    }

    public func logout(refreshToken: String, installationId: String) async throws {
        struct Body: Encodable {
            var refreshToken: String
            var installationId: String
        }
        struct OkBody: Decodable {}
        let body = try JSONEncoder().encode(Body(
            refreshToken: refreshToken,
            installationId: installationId
        ))
        _ = try await perform(
            method: "POST",
            path: "/api/v1/auth/logout",
            bearerToken: nil,
            body: body,
            as: OkBody.self
        )
    }

    private func perform<T: Decodable>(
        method: String,
        path: String,
        bearerToken: String?,
        body: Data?,
        as type: T.Type
    ) async throws -> (T, UInt64?) {
        let baseURLs = try configuration.validatedBaseURLs()
        if let bearerToken, !Self.isBearerSafe(bearerToken) {
            throw CloudAPIError.sessionEnded("MALFORMED_TOKEN")
        }

        let (startIndex, sessionsToTry) = snapshotAttemptPlan(urlCount: baseURLs.count)
        let orderedIndices = (0..<baseURLs.count).map { (startIndex + $0) % baseURLs.count }

        var lastError: CloudAPIError = .transport

        for activeSession in sessionsToTry {
            for urlIndex in orderedIndices {
                let baseURL = baseURLs[urlIndex]
                guard let url = URL(string: path, relativeTo: baseURL)?.absoluteURL else {
                    throw CloudAPIError.invalidConfiguration("Cloud URL path \(path) is invalid.")
                }
                var request = URLRequest(url: url)
                request.httpMethod = method
                request.cachePolicy = .reloadIgnoringLocalCacheData
                request.setValue("application/json", forHTTPHeaderField: "Accept")
                request.setValue("macos/\(clientVersion)", forHTTPHeaderField: "X-Segue-Client")
                if let bearerToken {
                    request.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
                }
                if let body {
                    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                    request.httpBody = body
                }

                let data: Data
                let rawResponse: URLResponse
                do {
                    (data, rawResponse) = try await activeSession.data(for: request)
                } catch {
                    lastError = .transport
                    continue
                }
                guard let http = rawResponse as? HTTPURLResponse else {
                    lastError = .transport
                    continue
                }
                guard data.count <= Self.maxResponseBytes else {
                    throw CloudAPIError.responseTooLarge
                }

                if http.statusCode == 502 || http.statusCode == 503 || http.statusCode == 504 {
                    lastError = Self.classifyFailure(status: http.statusCode, data: data, response: http)
                    continue
                }

                rememberPreferredIndex(urlIndex)
                let serverDateUnix = Self.parseHTTPDate(http.value(forHTTPHeaderField: "Date"))

                if http.statusCode != 200 {
                    throw Self.classifyFailure(status: http.statusCode, data: data, response: http)
                }

                do {
                    return (try JSONDecoder().decode(type, from: data), serverDateUnix)
                } catch {
                    throw CloudAPIError.undecodableResponse
                }
            }
        }

        throw lastError
    }

    private func snapshotAttemptPlan(urlCount: Int) -> (startIndex: Int, sessions: [URLSession]) {
        stateLock.lock()
        defer { stateLock.unlock() }
        let startIndex = urlCount > 0 ? (preferredBaseIndex % urlCount) : 0
        var sessions: [URLSession] = []
        if let proxy = activeProxy {
            let proxied: URLSession
            if let cached = cachedProxiedSession, cached.endpoint == proxy {
                proxied = cached.session
            } else {
                proxied = proxiedSessionFactory(proxy)
                cachedProxiedSession = (proxy, proxied)
            }
            sessions.append(proxied)
        }
        sessions.append(session)
        return (startIndex, sessions)
    }

    private func rememberPreferredIndex(_ index: Int) {
        stateLock.lock()
        preferredBaseIndex = index
        stateLock.unlock()
    }

    private static func classifyFailure(
        status: Int,
        data: Data,
        response: HTTPURLResponse
    ) -> CloudAPIError {
        let parsed = try? JSONDecoder().decode(CloudErrorEnvelope.self, from: data)
        let code = parsed?.error.code ?? "HTTP_\(status)"
        let message = parsed?.error.message ?? "HTTP \(status)"
        if status == 401 {
            return .sessionEnded(code)
        }
        if status == 403 {
            if code == "PLAN_EXPIRED" {
                return .planExpired(code)
            }
            if code == "QUOTA_EXHAUSTED" {
                return .quotaExhausted(code)
            }
        }
        if status == 429 {
            let retryAfter = response.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init)
            return .rateLimited(retryAfter: retryAfter)
        }
        return .http(status: status, code: code, message: message)
    }

    private static func isBearerSafe(_ token: String) -> Bool {
        guard !token.isEmpty, token.count <= 4096 else {
            return false
        }
        return token.unicodeScalars.allSatisfy { scalar in
            scalar.value >= 0x21 && scalar.value <= 0x7e && scalar != "\"" && scalar != "\\"
        }
    }

    private static func parseHTTPDate(_ raw: String?) -> UInt64? {
        guard let raw, !raw.isEmpty else {
            return nil
        }
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        for pattern in [
            "EEE, dd MMM yyyy HH:mm:ss zzz",
            "EEEE, dd-MMM-yy HH:mm:ss zzz",
            "EEE MMM  d HH:mm:ss yyyy",
        ] {
            fmt.dateFormat = pattern
            if let date = fmt.date(from: raw) {
                let ts = date.timeIntervalSince1970
                if ts > 0 {
                    return UInt64(ts)
                }
            }
        }
        return nil
    }
}
