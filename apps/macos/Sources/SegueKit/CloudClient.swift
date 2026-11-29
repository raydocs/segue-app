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

    public let configuration: CloudConfiguration
    public let session: URLSession
    public let clientVersion: String

    public init(
        configuration: CloudConfiguration,
        session: URLSession? = nil,
        clientVersion: String = "0.1.0"
    ) {
        self.configuration = configuration
        self.session = session ?? Self.makeSession()
        self.clientVersion = clientVersion
    }

    public static func makeSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        config.waitsForConnectivity = false
        config.connectionProxyDictionary = [:]
        return URLSession(
            configuration: config,
            delegate: CloudRefuseRedirects(),
            delegateQueue: nil
        )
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

    private func perform<T: Decodable>(
        method: String,
        path: String,
        bearerToken: String?,
        body: Data?,
        as type: T.Type
    ) async throws -> (T, UInt64?) {
        let baseURL = try configuration.validatedBaseURL()
        guard let url = URL(string: path, relativeTo: baseURL)?.absoluteURL else {
            throw CloudAPIError.invalidConfiguration("Cloud URL path \(path) is invalid.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("macos/\(clientVersion)", forHTTPHeaderField: "X-Segue-Client")
        if let bearerToken {
            guard Self.isBearerSafe(bearerToken) else {
                throw CloudAPIError.sessionEnded("MALFORMED_TOKEN")
            }
            request.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }

        let data: Data
        let rawResponse: URLResponse
        do {
            (data, rawResponse) = try await session.data(for: request)
        } catch {
            throw CloudAPIError.transport
        }
        guard let http = rawResponse as? HTTPURLResponse else {
            throw CloudAPIError.transport
        }
        guard data.count <= Self.maxResponseBytes else {
            throw CloudAPIError.responseTooLarge
        }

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
