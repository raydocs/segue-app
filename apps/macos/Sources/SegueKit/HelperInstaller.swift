import Foundation

/// What one run of the bundled installer ended in.
public enum HelperInstallOutcome: Equatable, Sendable {
    /// Exit 0: installed, repaired, or this build was already complete.
    case installed
    /// The user dismissed the administrator prompt. Nothing changed.
    case cancelled
    /// Exit 3: a higher build is installed and the installer refused to
    /// downgrade it (rule 7). Installing a newer Segue fixes it; this app cannot.
    case newerInstalled
    /// Any other failure, with the installer's last error line.
    case failed(String)
}

/// Installs or repairs the helper and release daemon. `BundledHelperInstaller`
/// runs the app's own `install-helper.sh`; tests substitute a fake.
public protocol HelperInstalling: Sendable {
    func install() async -> HelperInstallOutcome
}

/// Runs `Contents/Resources/install-helper.sh --apply --uid <uid>` from this
/// app's bundle as root, through the system administrator prompt (`osascript`
/// `do shell script … with administrator privileges`, `docs/design/macos.md`
/// §3 and §7). It is the same installer a tester runs with `sudo`: the
/// publisher pin, the root-owned verified copy, the lock and the downgrade
/// floor all live in that script, so the app adds no second install path.
public struct BundledHelperInstaller: HelperInstalling {
    public static let scriptRelativePath = "Contents/Resources/install-helper.sh"
    /// Last line the wrapped command prints, so the script's own exit status
    /// survives `do shell script`, which reports only failure text.
    static let exitMarker = "segue-install-exit="

    public let scriptPath: String
    public let uid: uid_t

    public init(scriptPath: String, uid: uid_t) {
        self.scriptPath = scriptPath
        self.uid = uid
    }

    /// The only environment the root shell starts with, so nothing the user
    /// set (`BASH_ENV`, `PATH`) reaches it.
    public static let environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]

    /// The installer inside `bundle`, or nil when there is none to offer:
    /// the app runs unpackaged (`swift run`), or a user could change the
    /// script. It runs as root and its own publisher check starts only after
    /// elevation, so it is offered only from a path that only root can
    /// modify. A copy dragged to `/Applications` belongs to the user (and
    /// `/Applications` is writable by the admin group), so that tester gets
    /// no button and runs the installer from the command line instead.
    public static func inBundle(
        _ bundle: Bundle = .main,
        uid: uid_t = getuid(),
        fileManager: FileManager = .default
    ) -> BundledHelperInstaller? {
        let path = bundle.bundleURL.appendingPathComponent(scriptRelativePath).path
        guard fileManager.isExecutableFile(atPath: path), onlyRootCanModify(path) else {
            return nil
        }
        return BundledHelperInstaller(scriptPath: path, uid: uid)
    }

    /// Whether `path`, after resolving symlinks, and every directory above it
    /// is owned by root and writable by neither group nor others. Then no
    /// process without root can replace, rename or edit it.
    public static func onlyRootCanModify(_ path: String) -> Bool {
        guard let resolved = realpath(path, nil) else {
            return false
        }
        var current = String(cString: resolved)
        free(resolved)
        while true {
            var info = stat()
            guard lstat(current, &info) == 0,
                  info.st_uid == 0,
                  info.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
                return false
            }
            if current == "/" {
                return true
            }
            current = (current as NSString).deletingLastPathComponent
            if current.isEmpty {
                current = "/"
            }
        }
    }

    /// `osascript` argv. The path and uid are passed as `argv` items and the
    /// script quotes the path itself, so neither is ever spliced into source.
    public static func osascriptArguments(scriptPath: String, uid: uid_t) -> [String] {
        [
            "-e", "on run argv",
            "-e", "set cmd to (quoted form of item 1 of argv) & \" --apply --uid \" & (item 2 of argv) & \" 2>&1; echo \(exitMarker)$?\"",
            "-e", "return do shell script cmd with prompt \"Segue needs to install or repair its protection service.\" with administrator privileges without altering line endings",
            "-e", "end run",
            scriptPath,
            String(uid),
        ]
    }

    /// Reads the outcome from what `osascript` printed. The wrapped command
    /// always ends with the marker, so a run without it never got as far as
    /// the installer: the prompt was cancelled (-128) or `osascript` failed.
    public static func outcome(status: Int32, stdout: String, stderr: String) -> HelperInstallOutcome {
        let lines = stdout.split(whereSeparator: \.isNewline).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard let markerIndex = lines.lastIndex(where: { $0.hasPrefix(exitMarker) }) else {
            if stderr.contains("(-128)") {
                return .cancelled
            }
            let text = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failed(text.isEmpty ? "osascript exited \(status)" : text)
        }
        let code = Int(lines[markerIndex].dropFirst(exitMarker.count)) ?? -1
        switch code {
        case 0:
            return .installed
        case 3:
            return .newerInstalled
        default:
            let output = lines[..<markerIndex].filter { !$0.isEmpty }
            let detail = output.last(where: { $0.hasPrefix("error:") }) ?? output.last
            return .failed(detail ?? "install-helper.sh exited \(code)")
        }
    }

    public func install() async -> HelperInstallOutcome {
        // Checked again at the click: the bundle may have moved since launch.
        guard Self.onlyRootCanModify(scriptPath) else {
            return .failed("the installer in this app can be changed without an administrator; run install-helper.sh from Terminal")
        }
        let arguments = Self.osascriptArguments(scriptPath: scriptPath, uid: uid)
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: Self.run(arguments))
            }
        }
    }

    private static func run(_ arguments: [String]) -> HelperInstallOutcome {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = arguments
        process.environment = environment
        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err
        do {
            try process.run()
        } catch {
            return .failed("could not start osascript")
        }
        // Read both pipes before waiting so a long installer log cannot fill one.
        var stderrData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            stderrData = err.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        let stdoutData = out.fileHandleForReading.readDataToEndOfFile()
        group.wait()
        process.waitUntilExit()
        return outcome(
            status: process.terminationStatus,
            stdout: String(decoding: stdoutData, as: UTF8.self),
            stderr: String(decoding: stderrData, as: UTF8.self)
        )
    }
}

/// The menu's install or repair action. Owned by the app, not the popover,
/// because the administrator prompt closes the popover while it runs.
@MainActor
public final class HelperInstallModel: ObservableObject {
    @Published public private(set) var isInstalling = false
    @Published public private(set) var lastOutcome: HelperInstallOutcome?

    private let installer: (any HelperInstalling)?
    private let afterInstall: @MainActor () async -> Void

    /// `afterInstall` runs after every attempt that reached the installer, so
    /// what the menu shows next comes from a fresh read-back.
    public init(
        installer: (any HelperInstalling)?,
        afterInstall: @escaping @MainActor () async -> Void
    ) {
        self.installer = installer
        self.afterInstall = afterInstall
    }

    public var hasInstaller: Bool {
        installer != nil
    }

    /// Rule 6: offer the button only when installing can succeed, given the
    /// helper's latest read-back. The banner and the diagnostics row both
    /// ask this. With no bundled installer there is nothing to run. After
    /// exit 3 a newer helper refuses this build until a read-back finds no
    /// helper at all. After a completed install, a helper that still refuses
    /// this app or speaks another version would do the same again (the same
    /// build is a no-op).
    public func canInstall(helper: HelperAvailability) -> Bool {
        guard installer != nil, !isInstalling else {
            return false
        }
        switch lastOutcome {
        case .newerInstalled:
            return helper == .notInstalled
        case .installed:
            return helper != .unauthorized && helper != .versionMismatch
        case nil, .cancelled, .failed:
            return true
        }
    }

    public func install(helper: HelperAvailability) async {
        guard let installer, canInstall(helper: helper) else {
            return
        }
        isInstalling = true
        let outcome = await installer.install()
        lastOutcome = outcome
        isInstalling = false
        if outcome != .cancelled {
            await afterInstall()
        }
    }
}
