import CryptoKit
import Foundation

/// One entry of the signed release feed (`GET /api/v1/release`,
/// `docs/design/macos.md` §4). Same rules as `segue-client`'s
/// `admit_release`: nothing here keeps a floor, so the same build can always
/// be installed again (rule 7).
public struct ReleaseInfo: Equatable, Sendable {
    public var build: UInt64
    public var version: String
    public var url: URL
    /// Lowercase hex SHA-256 of the download.
    public var sha256: String
    public var minimumBuild: UInt64

    public init(build: UInt64, version: String, url: URL, sha256: String, minimumBuild: UInt64) {
        self.build = build
        self.version = version
        self.url = url
        self.sha256 = sha256
        self.minimumBuild = minimumBuild
    }

    /// A newer build than the installed one exists.
    public func updateAvailable(installedBuild: UInt64) -> Bool {
        build > installedBuild
    }

    /// The installed build is below the oldest build still supported.
    public func forced(installedBuild: UInt64) -> Bool {
        installedBuild < minimumBuild
    }
}

public enum ReleaseFeedError: Error, Equatable {
    case oversized
    case malformed
    case noKey
    case duplicateKey
    case badKey
    case unknownKey
    case badSignature
}

public enum ReleaseFeedAdmission {
    /// `MAX_RELEASE_BYTES` in `segue-client`.
    public static let maxEnvelopeBytes = 64 << 10
    private static let context = Data("segue-release-v1\0".utf8)
    private static let bodyKeys: Set<String> = ["build", "version", "url", "sha256", "minimumBuild"]

    /// Verifies the envelope with the policy keys (the release feed reuses
    /// them under its own signature context) and returns its body.
    public static func admit(
        _ envelope: SignedEnvelopeDTO,
        keys: [CloudTrustedKey]
    ) throws -> ReleaseInfo {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let encoded = try? encoder.encode(envelope), encoded.count <= maxEnvelopeBytes else {
            throw ReleaseFeedError.oversized
        }
        guard !keys.isEmpty else { throw ReleaseFeedError.noKey }
        var keyMap: [UInt32: Curve25519.Signing.PublicKey] = [:]
        for item in keys {
            guard keyMap[item.keyId] == nil else { throw ReleaseFeedError.duplicateKey }
            guard let raw = Data(base64Encoded: item.publicKey.trimmingCharacters(in: .whitespacesAndNewlines)),
                  raw.count == 32,
                  let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
            else {
                throw ReleaseFeedError.badKey
            }
            keyMap[item.keyId] = key
        }
        guard let key = keyMap[envelope.keyId] else { throw ReleaseFeedError.unknownKey }
        guard let body = Data(base64Encoded: envelope.body),
              body.base64EncodedString() == envelope.body,
              let sig = Data(base64Encoded: envelope.sig),
              sig.count == 64
        else {
            throw ReleaseFeedError.malformed
        }
        guard key.isValidSignature(sig, for: context + body) else {
            throw ReleaseFeedError.badSignature
        }
        return try parseBody(body)
    }

    static func parseBody(_ body: Data) throws -> ReleaseInfo {
        guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(object.keys) == bodyKeys,
              // Canonical encoding only, as `admit_release` requires, so two
              // clients can never read one signed body differently.
              let canonical = try? JSONSerialization.data(
                  withJSONObject: object,
                  options: [.sortedKeys, .withoutEscapingSlashes]
              ),
              canonical == body,
              let build = unsigned(object["build"]),
              let minimumBuild = unsigned(object["minimumBuild"]),
              let version = object["version"] as? String,
              let sha256 = object["sha256"] as? String,
              let urlText = object["url"] as? String
        else {
            throw ReleaseFeedError.malformed
        }
        guard build > 0,
              minimumBuild <= build,
              !version.isEmpty,
              version.utf8.count <= 32,
              isSHA256Hex(sha256),
              isPlainHTTPSURL(urlText),
              let url = URL(string: urlText)
        else {
            throw ReleaseFeedError.malformed
        }
        return ReleaseInfo(build: build, version: version, url: url, sha256: sha256, minimumBuild: minimumBuild)
    }

    private static func unsigned(_ value: Any?) -> UInt64? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID(),
              let exact = UInt64(exactly: number.doubleValue),
              number.stringValue == String(exact)
        else {
            return nil
        }
        return exact
    }

    static func isSHA256Hex(_ text: String) -> Bool {
        text.utf8.count == 64 && text.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// Same grammar as `is_plain_https_url` in `segue-client`: `https://`, no
    /// credentials, a dialable `host[:port]`, no spaces or control bytes.
    static func isPlainHTTPSURL(_ url: String) -> Bool {
        guard url.hasPrefix("https://"), url.utf8.count <= 2048,
              !url.utf8.contains(where: { $0 <= 0x20 || $0 == 0x7f })
        else {
            return false
        }
        let rest = url.dropFirst("https://".count)
        let authority = String(rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" })
        return !authority.contains("@") && isValidAuthority(authority)
    }

    private static func isValidAuthority(_ authority: String) -> Bool {
        var host = authority
        var port = ""
        var isV6 = false
        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else { return false }
            let literal = String(authority[authority.index(after: authority.startIndex)..<close])
            var addr = in6_addr()
            guard inet_pton(AF_INET6, literal, &addr) == 1 else { return false }
            let after = authority[authority.index(after: close)...]
            if after.isEmpty { return true }
            guard after.hasPrefix(":") else { return false }
            port = String(after.dropFirst())
            isV6 = true
        } else if let colon = authority.firstIndex(of: ":") {
            host = String(authority[..<colon])
            port = String(authority[authority.index(after: colon)...])
        }
        let hostOK = isV6 || (!host.isEmpty && host.utf8.count <= 253
            && host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
                !label.isEmpty && label.utf8.count <= 63
                    && !label.hasPrefix("-") && !label.hasSuffix("-")
                    && label.unicodeScalars.allSatisfy { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "-") }
            })
        let portOK = port.isEmpty
            || (port.utf8.count <= 5 && port.utf8.allSatisfy { (0x30...0x39).contains($0) }
                && (1...65535).contains(Int(port) ?? 0))
        return hostOK && portOK
    }
}
