import Foundation
import SegueHelperProtocol

/// The redactor lives in SegueHelperProtocol so the privileged helper
/// scrubs the kernel stderr tail with the same rules. The alias keeps
/// app-side callers (`DiagnosticsWriter`, `ConnectionModel`) unchanged.
public typealias DiagnosticsRedactor = SegueHelperProtocol.DiagnosticsRedactor

public enum DiagnosticsError: Error, Equatable {
    case directoryMissing
    case unwritable
}

public struct DiagnosticsVersions: Codable, Equatable, Sendable {
    public var appVersion: String?
    public var appBuild: String?
    public var installedHelperBuild: String?
    public var helperProtocolVersion: Int
    public var osVersion: String

    public init(
        appVersion: String?,
        appBuild: String?,
        installedHelperBuild: String?,
        helperProtocolVersion: Int,
        osVersion: String
    ) {
        self.appVersion = appVersion
        self.appBuild = appBuild
        self.installedHelperBuild = installedHelperBuild
        self.helperProtocolVersion = helperProtocolVersion
        self.osVersion = osVersion
    }
}

public struct DiagnosticsDocument: Codable, Equatable, Sendable {
    public static let currentSchema = 1

    public var schemaVersion: Int
    public var exportedAt: String
    public var versions: DiagnosticsVersions?
    public var statusLine: String
    public var showsConnected: Bool
    public var configFolder: String
    public var kernel: KernelStatus?
    public var helper: HelperStatus?
    public var lastError: String?
    public var tonoAppPresent: Bool?
    /// The last update install attempt (`AppUpdateModel.lastAttempt`).
    public var lastUpdate: UpdateAttempt?

    public init(
        schemaVersion: Int,
        exportedAt: String,
        statusLine: String,
        showsConnected: Bool,
        configFolder: String,
        kernel: KernelStatus?,
        helper: HelperStatus?,
        lastError: String?,
        versions: DiagnosticsVersions? = nil,
        tonoAppPresent: Bool? = nil,
        lastUpdate: UpdateAttempt? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.exportedAt = exportedAt
        self.versions = versions
        self.statusLine = statusLine
        self.showsConnected = showsConnected
        self.configFolder = configFolder
        self.kernel = kernel
        self.helper = helper
        self.lastError = lastError
        self.tonoAppPresent = tonoAppPresent
        self.lastUpdate = lastUpdate
    }
}

enum DiagnosticsWriter {
    static func write(
        document: DiagnosticsDocument,
        to directory: URL,
        now: Date,
        home: String,
        secrets: [String],
        peerAddresses: [String],
        fileManager: FileManager
    ) throws -> URL {
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: directory.path, isDirectory: &isDirectory),
              isDirectory.boolValue
        else {
            throw DiagnosticsError.directoryMissing
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let encoded = try encoder.encode(document)
        var text = String(decoding: encoded, as: UTF8.self)
        text = DiagnosticsRedactor.redact(
            text,
            home: home,
            secrets: secrets,
            peerAddresses: peerAddresses
        )
        if !text.hasSuffix("\n") {
            text.append("\n")
        }
        guard let data = text.data(using: .utf8) else {
            throw DiagnosticsError.unwritable
        }
        let url = directory.appendingPathComponent("segue-diagnostics-\(fileStamp(now)).json")
        do {
            try data.write(to: url, options: .atomic)
            try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw DiagnosticsError.unwritable
        }
        return url
    }

    static func timestamp(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: date)
    }

    static func fileStamp(_ date: Date) -> String {
        timestamp(date)
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: ":", with: "")
    }
}
