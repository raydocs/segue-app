import Darwin
import Foundation

/// Where a daemon was in its work when it failed. A closed set: the file
/// below can name a stage, never free text.
public enum FailureStage: String, Codable, CaseIterable, Sendable {
    case startup
    case intentLoad = "intent_load"
    case intentWrite = "intent_write"
    case converge
    case kernelStart = "kernel_start"
    case kernelRun = "kernel_run"
    case watchdog
    case bundleInstall = "bundle_install"
    case tonoMigration = "tono_migration"
    case helperInstall = "helper_install"
    case restore
}

/// The allowlist of reason codes a daemon may persist. Every value is a
/// fixed string, so the file cannot carry a path, an errno text, a ticket,
/// or anything else a failing call happened to print. Anything not named
/// here is stored as `unexpected`.
public enum FailureReason: String, Codable, CaseIterable, Sendable {
    // Helper: AI layer.
    case commandFailed = "command_failed"
    case pfHookRejected = "pf_hook_rejected"
    case invalidInterface = "invalid_interface"
    case dnsReadbackMismatch = "dns_readback_mismatch"
    case resolverFileForeign = "resolver_file_foreign"
    case guardPortTaken = "guard_port_taken"
    case ioFailed = "io_failed"
    case aiListInvalid = "ai_list_invalid"
    // Helper: kernel, intent, startup.
    case kernelStartFailed = "kernel_start_failed"
    case kernelFailed = "kernel_failed"
    case kernelReconnectTimeout = "kernel_reconnect_timeout"
    case intentUnreadable = "intent_unreadable"
    case intentWriteFailed = "intent_write_failed"
    case socketBindFailed = "socket_bind_failed"
    case tonoActive = "tono_active"
    // Release daemon: the steps of `restore` that did not prove themselves.
    case kernelStopFailed = "kernel_stop_failed"
    case anchorReadFailed = "anchor_read_failed"
    case anchorFlushFailed = "anchor_flush_failed"
    case resolverReadFailed = "resolver_read_failed"
    case resolverRemoveFailed = "resolver_remove_failed"
    case dnsSnapshotUnreadable = "dns_snapshot_unreadable"
    case dnsCaptureFailed = "dns_capture_failed"
    case dnsRestoreFailed = "dns_restore_failed"
    case dnsSnapshotRemoveFailed = "dns_snapshot_remove_failed"
    case pfReferenceReleaseFailed = "pf_reference_release_failed"
    // Privileged installer daemon.
    case publisherRejected = "publisher_rejected"
    case installerScriptFailed = "installer_script_failed"
    case unexpected

    /// The code the AI layer put in `last_error` (`io_failed errno 13: …`
    /// keeps only its leading word here).
    public init(layerCode: String) {
        let head = layerCode.split(separator: " ", maxSplits: 1).first.map(String.init) ?? layerCode
        self = FailureReason(rawValue: head) ?? .unexpected
    }

    /// A release step label such as `resolver_remove_failed:example.com`
    /// keeps only the part before the colon.
    public init(releaseFailure label: String) {
        let head = label.split(separator: ":", maxSplits: 1).first.map(String.init) ?? label
        self = FailureReason(rawValue: head) ?? .unexpected
    }

    /// An error thrown while a daemon was starting up.
    public init(startupError error: Error) {
        switch error {
        case is HelperSocketError: self = .socketBindFailed
        case let layer as AILayerError: self = FailureReason(layerCode: layer.code)
        default: self = .unexpected
        }
    }
}

/// The contents of a daemon's last-failure file.
public struct LastFailure: Codable, Equatable, Sendable {
    public var daemon: String
    public var stage: FailureStage
    public var reason: FailureReason
    /// Seconds since the Unix epoch.
    public var at: Int

    public init(daemon: String, stage: FailureStage, reason: FailureReason, at: Int) {
        self.daemon = daemon
        self.stage = stage
        self.reason = reason
        self.at = at
    }
}

/// One root-owned file per daemon naming the stage and reason code of its
/// last failure, written when the failure happens (a daemon killed by
/// SIGKILL never reaches an exit path) and again from `main` before a fatal
/// exit. The file holds the last failure only: a later success does not
/// erase it, and `at` lets a reader compare it with what it sees now. The
/// mode is 0644 because the content is the closed set above, which the
/// non-root app may export in diagnostics. A write that fails is dropped:
/// recording a failure must never become a second failure.
public final class LastFailureStore {
    public static let helperDaemon = "helper"
    public static let releaseDaemon = "release"
    public static let installerDaemon = "installer"

    public let fileURL: URL
    public let daemon: String
    private let now: () -> Date
    private let lock = NSLock()
    private var lastWritten: (stage: FailureStage, reason: FailureReason)?

    public init(fileURL: URL, daemon: String, now: @escaping () -> Date = Date.init) {
        self.fileURL = fileURL
        self.daemon = daemon
        self.now = now
    }

    /// `<daemon>.last-failure.json` next to the intent file, which is the
    /// root-owned state directory both daemons already share.
    public static func url(daemon: String, besideIntentPath intentPath: String) -> URL {
        URL(fileURLWithPath: intentPath)
            .deletingLastPathComponent()
            .appendingPathComponent("\(daemon).last-failure.json")
    }

    /// Persist the failure. A repeat of the failure this process already
    /// wrote is skipped, so a converge that fails on every 250 ms poll does
    /// not rewrite the file.
    public func record(_ stage: FailureStage, _ reason: FailureReason) {
        lock.lock()
        defer { lock.unlock() }
        if let lastWritten, lastWritten.stage == stage, lastWritten.reason == reason { return }
        let failure = LastFailure(
            daemon: daemon,
            stage: stage,
            reason: reason,
            at: Int(now().timeIntervalSince1970)
        )
        guard let data = try? JSONEncoder().encode(failure) else { return }
        let directory = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let tmp = fileURL.path + ".tmp"
        guard FileManager.default.createFile(
            atPath: tmp,
            contents: data,
            attributes: [.posixPermissions: NSNumber(value: Int16(0o644))]
        ) else { return }
        guard Darwin.rename(tmp, fileURL.path) == 0 else {
            _ = Darwin.unlink(tmp)
            return
        }
        lastWritten = (stage, reason)
    }

    /// The file as it is on disk now. Nil when absent or not a record this
    /// build understands.
    public func read() -> LastFailure? {
        guard let data = try? Data(contentsOf: fileURL) else { return nil }
        return try? JSONDecoder().decode(LastFailure.self, from: data)
    }
}
