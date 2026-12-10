import Foundation

/// Privileged installer daemon IPC (`com.segue.installer`).
///
/// `segue-installer` is registered from inside `Segue.app` with
/// `SMAppService.daemon(plistName: "com.segue.installer.plist")` so macOS
/// (`smd`, BackgroundTaskManagement, and `amfid`) verifies the signed app and
/// Mach-O executable before anything runs as root. Once socket-activated on
/// `/var/run/segue-installer.sock`, it authenticates the connecting app by its
/// kernel audit token, copies that bundle into a root-owned `0700` staging
/// directory under `/private/tmp`, verifies the copy against Segue's pinned
/// Developer ID team `YY57758GS7`, and runs `install-helper.sh --apply` from
/// the verified copy. One verb, `install`, carrying no client-supplied paths.

/// Static bundle requirement for a release `Segue.app` copy verified before
/// any bundled installer runs as root (`docs/design/macos.md` §3 and §7):
/// pins Apple root, `com.raydocs.segue`, team `YY57758GS7`, a Developer ID
/// Application leaf (`1.2.840.113635.100.6.1.13`), and no `get-task-allow`.
public enum SeguePublisherSigning {
    public static let requirement =
        "anchor apple generic and identifier \"com.raydocs.segue\" and certificate leaf[subject.OU] = \"YY57758GS7\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and entitlement[\"com.apple.security.get-task-allow\"] absent"
}

public enum InstallerProtocolVersion {
    public static let current = 1
}

public enum InstallerProtocolError: Error, Equatable {
    case unsupportedVersion(Int)
    case malformed
}

/// Wire outcome strings in `InstallerResult.outcome`.
public enum InstallerOutcomeCode {
    /// Exit 0: installed, repaired, or the same build was already complete.
    public static let installed = "installed"
    /// Exit 3: a newer build is installed; downgrade refused (rule 7).
    public static let newerInstalled = "newer_installed"
    /// Any other failure; `detail` carries the installer's error line.
    public static let failed = "failed"

    public static let all: [String] = [installed, newerInstalled, failed]
}

public enum InstallerMessageKind: String, Codable, Equatable, Sendable {
    case install
    case result
    case error
}

/// Same refusal codes as the helper and release envelopes.
public enum InstallerErrorCode {
    public static let unsupportedVersion = HelperErrorCode.unsupportedVersion
    public static let malformed = HelperErrorCode.malformed
    public static let unauthorized = HelperErrorCode.unauthorized
    public static let internalError = HelperErrorCode.internalError
}

public struct InstallerErrorBody: Codable, Equatable, Sendable {
    public var code: String
    public var message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public struct InstallerResult: Codable, Equatable, Sendable {
    public var outcome: String
    public var detail: String?

    public init(outcome: String, detail: String? = nil) {
        self.outcome = outcome
        self.detail = detail
    }
}

/// One JSON envelope, one line on `/var/run/segue-installer.sock`.
public struct InstallerEnvelope: Codable, Equatable, Sendable {
    public let version: Int
    public let kind: InstallerMessageKind
    public let result: InstallerResult?
    public let error: InstallerErrorBody?

    public static func install() -> InstallerEnvelope {
        InstallerEnvelope(
            version: InstallerProtocolVersion.current,
            kind: .install,
            result: nil,
            error: nil
        )
    }

    public static func result(_ body: InstallerResult) -> InstallerEnvelope {
        InstallerEnvelope(
            version: InstallerProtocolVersion.current,
            kind: .result,
            result: body,
            error: nil
        )
    }

    public static func failure(code: String, message: String) -> InstallerEnvelope {
        InstallerEnvelope(
            version: InstallerProtocolVersion.current,
            kind: .error,
            result: nil,
            error: InstallerErrorBody(code: code, message: message)
        )
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let version = try container.decode(Int.self, forKey: .version)
        guard version == InstallerProtocolVersion.current else {
            throw InstallerProtocolError.unsupportedVersion(version)
        }
        let kind = try container.decode(InstallerMessageKind.self, forKey: .kind)
        let result = try container.decodeIfPresent(InstallerResult.self, forKey: .result)
        let error = try container.decodeIfPresent(InstallerErrorBody.self, forKey: .error)
        let envelope = InstallerEnvelope(version: version, kind: kind, result: result, error: error)
        guard envelope.shapeIsValid else {
            throw InstallerProtocolError.malformed
        }
        self = envelope
    }

    public func encode(to encoder: Encoder) throws {
        guard shapeIsValid, version == InstallerProtocolVersion.current else {
            throw InstallerProtocolError.malformed
        }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(version, forKey: .version)
        try container.encode(kind, forKey: .kind)
        try container.encodeIfPresent(result, forKey: .result)
        try container.encodeIfPresent(error, forKey: .error)
    }

    private init(
        version: Int,
        kind: InstallerMessageKind,
        result: InstallerResult?,
        error: InstallerErrorBody?
    ) {
        self.version = version
        self.kind = kind
        self.result = result
        self.error = error
    }

    private var shapeIsValid: Bool {
        switch kind {
        case .install:
            return result == nil && error == nil
        case .result:
            guard let result, error == nil else {
                return false
            }
            return InstallerOutcomeCode.all.contains(result.outcome)
        case .error:
            return error != nil && result == nil
        }
    }

    private enum CodingKeys: String, CodingKey {
        case version
        case kind
        case result
        case error
    }
}
