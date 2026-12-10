import Foundation

public struct CloudTrustedKey: Codable, Equatable, Sendable {
    public var keyId: UInt32
    public var publicKey: String

    enum CodingKeys: String, CodingKey {
        case keyId = "key_id"
        case publicKey = "public_key"
    }

    public init(keyId: UInt32, publicKey: String) {
        self.keyId = keyId
        self.publicKey = publicKey
    }
}

public struct CloudProxyEndpoint: Equatable, Sendable {
    public var host: String
    public var port: Int

    public init(host: String, port: Int) {
        self.host = host
        self.port = port
    }

    public static func fromKernelConfig(
        in configFolder: URL,
        fileManager: FileManager = .default
    ) -> CloudProxyEndpoint? {
        let kernelURL = configFolder.appendingPathComponent("kernel.json")
        guard fileManager.fileExists(atPath: kernelURL.path),
              let data = try? Data(contentsOf: kernelURL),
              data.count <= 2 * 1024 * 1024,
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return nil
        }
        guard let listenRaw = root["listen"] as? String else {
            return CloudProxyEndpoint(host: "127.0.0.1", port: 1080)
        }
        let trimmed = listenRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let colonIdx = trimmed.lastIndex(of: ":")
        else {
            return nil
        }
        var hostPart = String(trimmed[..<colonIdx])
        let portStr = String(trimmed[trimmed.index(after: colonIdx)...])
        if hostPart.hasPrefix("[") && hostPart.hasSuffix("]") {
            hostPart = String(hostPart.dropFirst().dropLast())
        }
        let lowerHost = hostPart.lowercased()
        let isLoopback = lowerHost == "127.0.0.1" || lowerHost == "::1" || lowerHost == "localhost"
        guard isLoopback,
              let port = Int(portStr),
              (1...65535).contains(port)
        else {
            return nil
        }
        return CloudProxyEndpoint(host: hostPart, port: port)
    }
}

public struct CloudConfiguration: Codable, Equatable, Sendable {
    public static let fileName = "cloud.json"
    public static let defaultDomesticDNS = ["223.5.5.5:53", "119.29.29.29:53"]

    public var baseURL: String?
    public var apiURLs: [String]?
    public var catalogPublicKeys: [CloudTrustedKey]
    public var policyPublicKeys: [CloudTrustedKey]
    public var ticketPublicKeys: [CloudTrustedKey]
    public var dnsDomestic: [String]?
    public var allowInsecureLoopback: Bool?

    enum CodingKeys: String, CodingKey {
        case baseURL = "base_url"
        case apiURLs = "api_urls"
        case catalogPublicKeys = "catalog_public_keys"
        case policyPublicKeys = "policy_public_keys"
        case ticketPublicKeys = "ticket_public_keys"
        case dnsDomestic = "dns_domestic"
        case allowInsecureLoopback = "allow_insecure_loopback"
    }

    public init(
        baseURL: String,
        catalogPublicKeys: [CloudTrustedKey],
        policyPublicKeys: [CloudTrustedKey],
        ticketPublicKeys: [CloudTrustedKey],
        dnsDomestic: [String]? = nil,
        allowInsecureLoopback: Bool? = nil
    ) {
        self.baseURL = baseURL
        self.apiURLs = nil
        self.catalogPublicKeys = catalogPublicKeys
        self.policyPublicKeys = policyPublicKeys
        self.ticketPublicKeys = ticketPublicKeys
        self.dnsDomestic = dnsDomestic
        self.allowInsecureLoopback = allowInsecureLoopback
    }

    public init(
        apiURLs: [String],
        baseURL: String? = nil,
        catalogPublicKeys: [CloudTrustedKey],
        policyPublicKeys: [CloudTrustedKey],
        ticketPublicKeys: [CloudTrustedKey],
        dnsDomestic: [String]? = nil,
        allowInsecureLoopback: Bool? = nil
    ) {
        self.baseURL = baseURL
        self.apiURLs = apiURLs
        self.catalogPublicKeys = catalogPublicKeys
        self.policyPublicKeys = policyPublicKeys
        self.ticketPublicKeys = ticketPublicKeys
        self.dnsDomestic = dnsDomestic
        self.allowInsecureLoopback = allowInsecureLoopback
    }

    public static func loadOptional(
        from configFolder: URL,
        bundle: Bundle? = nil,
        fileManager: FileManager = .default
    ) -> CloudConfiguration? {
        // The copy sealed in the app carries the trusted signing keys and
        // the endpoints that receive credentials; a user-writable file must
        // not replace either. The user file is only for a bare build with
        // no bundled cloud.json (`swift run`, tests).
        if let bundleURL = bundle?.url(forResource: "cloud", withExtension: "json") {
            return decodeOptional(at: bundleURL, fileManager: fileManager)
        }
        // A packaged Segue.app without its sealed copy is broken, not a dev
        // build: no configuration at all rather than the user's keys.
        if let bundle, bundle.isPackagedApp {
            return nil
        }
        return decodeOptional(at: configFolder.appendingPathComponent(fileName), fileManager: fileManager)
    }

    private static func decodeOptional(
        at url: URL,
        fileManager: FileManager
    ) -> CloudConfiguration? {
        guard fileManager.fileExists(atPath: url.path),
              let data = try? Data(contentsOf: url),
              data.count <= 256 * 1024
        else {
            return nil
        }
        return try? JSONDecoder().decode(CloudConfiguration.self, from: data)
    }

    public func validatedBaseURLs() throws -> [URL] {
        var rawCandidates: [String] = apiURLs ?? []
        if let baseURL {
            rawCandidates.append(baseURL)
        }
        guard !rawCandidates.isEmpty else {
            throw CloudAPIError.invalidConfiguration("Cloud api_urls / base_url is missing.")
        }
        var seen = Set<String>()
        var urls: [URL] = []
        for raw in rawCandidates {
            let validated = try validateSingleBaseURL(raw)
            if seen.insert(validated.absoluteString).inserted {
                urls.append(validated)
            }
        }
        return urls
    }

    public func validatedBaseURL() throws -> URL {
        try validatedBaseURLs()[0]
    }

    private func validateSingleBaseURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("@"),
              !trimmed.contains("#"),
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty,
              components.user == nil,
              components.password == nil
        else {
            throw CloudAPIError.invalidConfiguration("Cloud base_url is malformed.")
        }
        let isLoopback = host == "127.0.0.1" || host == "::1" || host == "[::1]" || host == "localhost"
        if scheme == "http" {
            guard allowInsecureLoopback == true, isLoopback else {
                throw CloudAPIError.invalidConfiguration("Cloud base_url must use https://.")
            }
        } else if scheme != "https" {
            throw CloudAPIError.invalidConfiguration("Cloud base_url scheme must be https://.")
        }
        var normalized = components
        let path = normalized.path.replacingOccurrences(of: #"/+$"#, with: "", options: .regularExpression)
        normalized.path = path
        guard let url = normalized.url else {
            throw CloudAPIError.invalidConfiguration("Cloud base_url could not be constructed.")
        }
        return url
    }

    public var effectiveDomesticDNS: [String] {
        guard let dnsDomestic, !dnsDomestic.isEmpty else {
            return Self.defaultDomesticDNS
        }
        return dnsDomestic
    }

    public var accountKey: String {
        if let first = try? validatedBaseURL().absoluteString {
            return first
        }
        if let firstRaw = apiURLs?.first?.trimmingCharacters(in: .whitespacesAndNewlines), !firstRaw.isEmpty {
            return firstRaw
        }
        return baseURL?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "default"
    }
}

public struct CloudUserSummary: Codable, Equatable, Sendable {
    public var id: UInt64
    public var email: String
    public var plan: String
    public var expiresAt: UInt64?
    public var deviceLimit: Int

    enum CodingKeys: String, CodingKey {
        case id
        case email
        case plan
        case expiresAt = "expires_at"
        case deviceLimit = "device_limit"
    }

    public init(id: UInt64, email: String, plan: String, expiresAt: UInt64?, deviceLimit: Int) {
        self.id = id
        self.email = email
        self.plan = plan
        self.expiresAt = expiresAt
        self.deviceLimit = deviceLimit
    }
}

public struct CloudDeviceSummary: Codable, Equatable, Sendable {
    public var deviceId: UInt64
    public var name: String
    public var platform: String
    public var installId: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case name
        case platform
        case installId = "install_id"
    }

    public init(deviceId: UInt64, name: String, platform: String, installId: String) {
        self.deviceId = deviceId
        self.name = name
        self.platform = platform
        self.installId = installId
    }
}

public struct EmailStartResponse: Codable, Equatable, Sendable {
    public var challengeId: String
    public var expiresIn: Int
    public var expiresAt: UInt64

    public init(challengeId: String, expiresIn: Int, expiresAt: UInt64) {
        self.challengeId = challengeId
        self.expiresIn = expiresIn
        self.expiresAt = expiresAt
    }
}

public struct EmailVerifyResponse: Codable, Equatable, Sendable, CustomDebugStringConvertible {
    public var accessToken: String
    public var refreshToken: String
    public var expiresAt: UInt64
    public var user: CloudUserSummary
    public var device: CloudDeviceSummary

    public init(
        accessToken: String,
        refreshToken: String,
        expiresAt: UInt64,
        user: CloudUserSummary,
        device: CloudDeviceSummary
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.user = user
        self.device = device
    }

    public var debugDescription: String {
        "EmailVerifyResponse(accessToken: <redacted>, refreshToken: <redacted>, expiresAt: \(expiresAt), user: \(user.email), deviceId: \(device.deviceId))"
    }
}

public struct RefreshResponse: Codable, Equatable, Sendable, CustomDebugStringConvertible {
    public var accessToken: String
    public var refreshToken: String
    public var expiresAt: UInt64

    public init(accessToken: String, refreshToken: String, expiresAt: UInt64) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
    }

    public var debugDescription: String {
        "RefreshResponse(accessToken: <redacted>, refreshToken: <redacted>, expiresAt: \(expiresAt))"
    }
}

public struct SignedEnvelopeDTO: Codable, Equatable, Sendable {
    public var keyId: UInt32
    public var body: String
    public var sig: String

    enum CodingKeys: String, CodingKey {
        case keyId = "key_id"
        case body
        case sig
    }

    public init(keyId: UInt32, body: String, sig: String) {
        self.keyId = keyId
        self.body = body
        self.sig = sig
    }
}

public struct BootstrapResponse: Codable, Equatable, Sendable, CustomDebugStringConvertible {
    public var revision: UInt64
    public var serverTime: UInt64
    public var device: CloudDeviceSummary
    public var catalog: SignedEnvelopeDTO
    public var policy: SignedEnvelopeDTO
    public var ticket: String
    public var notBefore: UInt64
    public var notAfter: UInt64

    enum CodingKeys: String, CodingKey {
        case revision
        case serverTime = "server_time"
        case device
        case catalog
        case policy
        case ticket
        case notBefore = "not_before"
        case notAfter = "not_after"
    }

    public init(
        revision: UInt64,
        serverTime: UInt64,
        device: CloudDeviceSummary,
        catalog: SignedEnvelopeDTO,
        policy: SignedEnvelopeDTO,
        ticket: String,
        notBefore: UInt64,
        notAfter: UInt64
    ) {
        self.revision = revision
        self.serverTime = serverTime
        self.device = device
        self.catalog = catalog
        self.policy = policy
        self.ticket = ticket
        self.notBefore = notBefore
        self.notAfter = notAfter
    }

    public var debugDescription: String {
        "BootstrapResponse(revision: \(revision), serverTime: \(serverTime), deviceId: \(device.deviceId), ticket: <redacted-ticket>, notAfter: \(notAfter))"
    }
}

public struct MeDeviceSummary: Codable, Equatable, Sendable {
    public var deviceId: UInt64
    public var name: String
    public var status: String
    public var platform: String
    public var installId: String
    public var lastSeenAt: UInt64?
    public var createdAt: UInt64

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case name
        case status
        case platform
        case installId = "install_id"
        case lastSeenAt = "last_seen_at"
        case createdAt = "created_at"
    }
}

public struct MeResponse: Codable, Equatable, Sendable {
    public var user: CloudUserSummary
    public var devices: [MeDeviceSummary]
}

public enum CloudAccountEntitlement: String, Equatable, Sendable {
    case active
    case planExpired
    case quotaExhausted
}

public enum CloudAPIError: Error, Equatable, Sendable, CustomDebugStringConvertible {
    case invalidConfiguration(String)
    case sessionEnded(String)
    case planExpired(String)
    case quotaExhausted(String)
    case http(status: Int, code: String, message: String)
    case rateLimited(retryAfter: Int?)
    case responseTooLarge
    case undecodableResponse
    case transport

    public var userMessage: String {
        switch self {
        case let .invalidConfiguration(reason):
            return reason
        case .sessionEnded:
            return "Sign in again to refresh this device."
        case .planExpired:
            return "Your plan has expired. Protection stays on."
        case .quotaExhausted:
            return "Your plan's quota is used up. Protection stays on."
        case .rateLimited:
            return "Too many sign-in attempts. Wait a moment and try again."
        case let .http(_, code, _):
            if code == "ACCOUNT_PENDING" {
                return "This account is pending activation."
            }
            return "The cloud service rejected this request (\(code))."
        case .responseTooLarge, .undecodableResponse:
            return "The cloud response was not understood."
        case .transport:
            return "Couldn't reach the Segue cloud service."
        }
    }

    public var debugDescription: String {
        switch self {
        case let .invalidConfiguration(msg):
            return "CloudAPIError.invalidConfiguration(\(msg))"
        case let .sessionEnded(code):
            return "CloudAPIError.sessionEnded(\(code))"
        case let .planExpired(code):
            return "CloudAPIError.planExpired(\(code))"
        case let .quotaExhausted(code):
            return "CloudAPIError.quotaExhausted(\(code))"
        case let .http(status, code, _):
            return "CloudAPIError.http(\(status), \(code))"
        case let .rateLimited(retryAfter):
            return "CloudAPIError.rateLimited(\(String(describing: retryAfter)))"
        case .responseTooLarge:
            return "CloudAPIError.responseTooLarge"
        case .undecodableResponse:
            return "CloudAPIError.undecodableResponse"
        case .transport:
            return "CloudAPIError.transport"
        }
    }
}

extension Bundle {
    /// A real `.app` bundle (what testers and users run), as opposed to
    /// `swift run`, a test bundle, or a bare executable.
    var isPackagedApp: Bool {
        bundleURL.pathExtension == "app"
    }
}
