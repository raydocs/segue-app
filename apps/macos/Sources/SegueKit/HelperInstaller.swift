import Foundation
import SegueHelperProtocol
import ServiceManagement

/// What one run of the in-app installer ended in.
public enum HelperInstallOutcome: Equatable, Sendable {
    /// Exit 0: installed, repaired, or this build was already complete.
    case installed
    /// `SMAppService` registered `com.segue.installer` and is waiting for an
    /// administrator to enable Segue in System Settings > Login Items.
    case requiresApproval
    /// The user dismissed the prompt. Nothing changed.
    case cancelled
    /// Exit 3: a higher build is installed and the installer refused to
    /// downgrade it (rule 7). Installing a newer Segue fixes it; this app cannot.
    case newerInstalled
    /// Any other failure, with the installer's error detail.
    case failed(String)
}

/// Installs or repairs the helper and release daemon. `SMAppServiceHelperInstaller`
/// registers the signed `segue-installer` daemon via `SMAppService.daemon` and
/// requests installation over `/var/run/segue-installer.sock`; tests pass a fake.
public protocol HelperInstalling: Sendable {
    /// Whether a previously registered installer service is now approved and
    /// ready to finish without waiting for another button click.
    var isApprovedToFinish: Bool { get }
    func install() async -> HelperInstallOutcome
}

public extension HelperInstalling {
    var isApprovedToFinish: Bool { false }
}

/// Mirrors `SMAppService.Status` so `SMAppServiceHelperInstaller` can be tested
/// without mutating the host's BackgroundTaskManagement store.
public enum AppServiceDisposition: Equatable, Sendable {
    case notRegistered
    case enabled
    case requiresApproval
    case notFound
}

public protocol AppServiceControlling: Sendable {
    var disposition: AppServiceDisposition { get }
    func register() throws
    func unregister() async throws
    func openSystemSettingsLoginItems()
}

public struct LiveSMAppService: AppServiceControlling {
    public let plistName: String

    public init(plistName: String = SeguePaths.installerDaemonPlistName) {
        self.plistName = plistName
    }

    public var disposition: AppServiceDisposition {
        switch SMAppService.daemon(plistName: plistName).status {
        case .notRegistered:
            return .notRegistered
        case .enabled:
            return .enabled
        case .requiresApproval:
            return .requiresApproval
        case .notFound:
            return .notFound
        @unknown default:
            return .notFound
        }
    }

    public func register() throws {
        try SMAppService.daemon(plistName: plistName).register()
    }

    public func unregister() async throws {
        try await SMAppService.daemon(plistName: plistName).unregister()
    }

    public func openSystemSettingsLoginItems() {
        if Thread.isMainThread {
            SMAppService.openSystemSettingsLoginItems()
        } else {
            DispatchQueue.main.async {
                SMAppService.openSystemSettingsLoginItems()
            }
        }
    }
}

/// Installs or repairs `segue-core-helper` and `segue-release` through an
/// OS-verified privileged entry point (`docs/design/macos.md` §3):
///
/// 1. Registers `Contents/Library/LaunchDaemons/com.segue.installer.plist`
///    with `SMAppService.daemon(plistName:)`, so macOS (`smd`, BTM, and `amfid`)
///    verifies the notarized app and `Contents/Helpers/segue-installer` Mach-O
///    signature before anything runs as root.
/// 2. Connects to `/var/run/segue-installer.sock`, where `segue-installer`
///    authenticates this app by kernel audit token, copies the bundle into a
///    root-owned `0700` directory, verifies that copy against team `YY57758GS7`,
///    and runs `install-helper.sh --apply` from the verified copy.
public struct SMAppServiceHelperInstaller: HelperInstalling {
    public static let daemonPlistName = SeguePaths.installerDaemonPlistName
    public static let daemonPlistRelativePath =
        "Contents/Library/LaunchDaemons/" + SeguePaths.installerDaemonPlistName
    public static let daemonExecutableRelativePath = "Contents/Helpers/segue-installer"
    public static let scriptRelativePath = "Contents/Resources/install-helper.sh"
    public static let socketAppearTimeout: TimeInterval = 5
    public static let socketPollStep: TimeInterval = 0.1

    private let client: any InstallerControlling
    private let service: any AppServiceControlling
    private let clock: any PollClock
    private let appearTimeout: TimeInterval

    public init(
        client: any InstallerControlling = InstallerClient.connectedToInstallerSocket(),
        service: any AppServiceControlling = LiveSMAppService(),
        clock: any PollClock = SystemPollClock(),
        appearTimeout: TimeInterval = SMAppServiceHelperInstaller.socketAppearTimeout
    ) {
        self.client = client
        self.service = service
        self.clock = clock
        self.appearTimeout = appearTimeout
    }

    /// Returns an installer for a packaged `Segue.app` (including a user-owned
    /// copy dragged from a DMG into `/Applications`), or `nil` when running
    /// unpackaged (`swift run` or unit tests).
    public static func inBundle(
        _ bundle: Bundle = .main,
        client: any InstallerControlling = InstallerClient.connectedToInstallerSocket(),
        service: (any AppServiceControlling)? = nil,
        clock: any PollClock = SystemPollClock(),
        fileManager: FileManager = .default
    ) -> SMAppServiceHelperInstaller? {
        let root = bundle.bundleURL
        let plistPath = root.appendingPathComponent(daemonPlistRelativePath).path
        let daemonPath = root.appendingPathComponent(daemonExecutableRelativePath).path
        let scriptPath = root.appendingPathComponent(scriptRelativePath).path
        guard fileManager.fileExists(atPath: plistPath),
              fileManager.isExecutableFile(atPath: daemonPath),
              fileManager.isExecutableFile(atPath: scriptPath) else {
            return nil
        }
        return SMAppServiceHelperInstaller(
            client: client,
            service: service ?? LiveSMAppService(plistName: daemonPlistName),
            clock: clock
        )
    }

    public var isApprovedToFinish: Bool {
        service.disposition == .enabled || client.isInstalled
    }

    public func install() async -> HelperInstallOutcome {
        guard !Task.isCancelled else { return .cancelled }
        if service.disposition == .enabled {
            await waitForSocketIfNeeded()
            guard !Task.isCancelled else { return .cancelled }
            do {
                return Self.mapResult(try await client.install())
            } catch InstallerClientError.notInstalled,
                    InstallerClientError.transport,
                    InstallerClientError.versionMismatch {
                guard !Task.isCancelled else { return .cancelled }
                // `SMAppService.h`: when the app's executable changes on disk,
                // unregistering (awaiting completion) and re-registering updates
                // the BTM checksum before launchd spawns the new binary.
                try? await service.unregister()
                return await registerAndTransact()
            } catch {
                return Self.mapClientError(error)
            }
        }

        // Throwaway VM tests cannot notarize an ad-hoc build, so they
        // pre-bootstrap `segue-installer` in root-owned `/var/run`. If that
        // socket answers, use it; a missing or dead socket falls through to
        // `SMAppService.register()`.
        if client.isInstalled {
            do {
                return Self.mapResult(try await client.install())
            } catch InstallerClientError.notInstalled, InstallerClientError.transport {
                guard !Task.isCancelled else { return .cancelled }
            } catch {
                return Self.mapClientError(error)
            }
        }

        return await registerAndTransact()
    }

    private func registerAndTransact() async -> HelperInstallOutcome {
        var registrationError: Error?
        do {
            try service.register()
        } catch {
            registrationError = error
        }

        // Once unregister has started, restore registration before honoring cancellation.
        guard !Task.isCancelled else { return .cancelled }
        switch service.disposition {
        case .enabled:
            await waitForSocketIfNeeded()
            guard !Task.isCancelled else { return .cancelled }
            do {
                return Self.mapResult(try await client.install())
            } catch {
                return Self.mapClientError(error)
            }
        case .requiresApproval:
            service.openSystemSettingsLoginItems()
            return .requiresApproval
        case .notRegistered, .notFound:
            if let registrationError, Self.isApprovalPendingError(registrationError) {
                service.openSystemSettingsLoginItems()
                return .requiresApproval
            }
            return .failed(Self.describeRegistrationError(registrationError))
        }
    }

    private func waitForSocketIfNeeded() async {
        if client.isInstalled {
            return
        }
        var waited: TimeInterval = 0
        while !Task.isCancelled, !client.isInstalled, waited < appearTimeout {
            await clock.wait(seconds: Self.socketPollStep)
            waited += Self.socketPollStep
        }
    }

    static func mapResult(_ result: InstallerResult) -> HelperInstallOutcome {
        switch result.outcome {
        case InstallerOutcomeCode.installed:
            return .installed
        case InstallerOutcomeCode.newerInstalled:
            return .newerInstalled
        default:
            let detail = result.detail?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return .failed(detail.isEmpty ? "install-helper.sh failed" : detail)
        }
    }

    static func mapClientError(_ error: Error) -> HelperInstallOutcome {
        guard let clientError = error as? InstallerClientError else {
            return .failed("couldn't reach the installer service")
        }
        switch clientError {
        case .notInstalled:
            return .failed("the installer service socket is not available")
        case .unauthorized:
            return .failed("the installer service refused this app's signature")
        case .versionMismatch:
            return .failed("the installer service speaks a different protocol version")
        case .malformed:
            return .failed("the installer service reply was not understood")
        case let .rejected(_, message):
            let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failed(trimmed.isEmpty ? "the installer service rejected the request" : trimmed)
        case .transport:
            return .failed("couldn't communicate with the installer service")
        }
    }

    private static func isApprovalPendingError(_ error: Error) -> Bool {
        let ns = error as NSError
        // On macOS 13..27, `SMAppService.register()` throws `kSMErrorLaunchDeniedByUser`
        // (11) or `"SMAppServiceErrorDomain"` code 1 (`EPERM`) while consent in
        // System Settings > Login Items is pending. Compare the domain as a
        // string because the `SMAppServiceErrorDomain` symbol requires macOS 15.
        if ns.code == Int(kSMErrorLaunchDeniedByUser) {
            return true
        }
        return ns.domain == "SMAppServiceErrorDomain" && ns.code == Int(EPERM)
    }

    private static func describeRegistrationError(_ error: Error?) -> String {
        guard let error else {
            return "SMAppService did not enable the installer daemon"
        }
        let ns = error as NSError
        if ns.code == Int(kSMErrorInvalidSignature) {
            return "macOS rejected this app's code signature for background services"
        }
        let text = ns.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? "SMAppService error (\(ns.domain) \(ns.code))" : text
    }
}

/// The menu's install or repair action. Owned by the app, not the popover,
/// because System Settings (or an auth prompt) closes the popover while open.
@MainActor
public final class HelperInstallModel: ObservableObject {
    public static let approvalPollInterval: TimeInterval = 1
    public static let approvalWatchMaxPolls = 300

    @Published public private(set) var isInstalling = false
    @Published public private(set) var lastOutcome: HelperInstallOutcome?

    private let installer: (any HelperInstalling)?
    private let clock: (any PollClock)?
    private let afterInstall: @MainActor () async -> Void
    private var approvalWatchTask: Task<Void, Never>?

    /// Install and repair results for telemetry. Set by the app.
    public var telemetry: TelemetryReporter?
    /// Telemetry names a run with a helper already present a repair.
    private var runKind = "install"

    /// `afterInstall` runs after every attempt that reached the installer, so
    /// what the menu shows next comes from a fresh read-back.
    public init(
        installer: (any HelperInstalling)?,
        clock: (any PollClock)? = SystemPollClock(),
        afterInstall: @escaping @MainActor () async -> Void
    ) {
        self.installer = installer
        self.clock = clock
        self.afterInstall = afterInstall
    }

    deinit {
        approvalWatchTask?.cancel()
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
    /// build is a no-op). While waiting for System Settings approval, the
    /// button stays active so the user can reopen Login Items or finish now.
    public func canInstall(helper: HelperAvailability) -> Bool {
        guard installer != nil, !isInstalling else {
            return false
        }
        switch lastOutcome {
        case .newerInstalled:
            return helper == .notInstalled
        case .installed:
            return helper != .unauthorized && helper != .versionMismatch
        case nil, .requiresApproval, .cancelled, .failed:
            return true
        }
    }

    public func install(helper: HelperAvailability) async {
        guard let installer, canInstall(helper: helper) else {
            return
        }
        cancelApprovalWatch()
        runKind = helper == .notInstalled ? "install" : "repair"
        await runInstall(using: installer)
    }

    public func cancelApprovalWatch() {
        approvalWatchTask?.cancel()
        approvalWatchTask = nil
    }

    private func runInstall(using installer: any HelperInstalling) async {
        isInstalling = true
        let started = Date()
        let outcome = await installer.install()
        lastOutcome = outcome
        isInstalling = false
        telemetry?.record(Self.event(kind: runKind, outcome: outcome, durationMs: Int(Date().timeIntervalSince(started) * 1000)))
        switch outcome {
        case .requiresApproval:
            startApprovalWatch(using: installer)
        case .cancelled:
            break
        case .installed, .newerInstalled, .failed:
            await afterInstall()
        }
    }

    /// `failed` carries macOS's own text; only its fixed code is sent.
    static func event(kind: String, outcome: HelperInstallOutcome, durationMs: Int) -> TelemetryEvent {
        switch outcome {
        case .installed:
            return TelemetryEvent(kind: kind, outcome: "success", durationMs: durationMs)
        case .newerInstalled:
            return TelemetryEvent(kind: kind, code: "newer_installed", outcome: "noop", durationMs: durationMs)
        case .requiresApproval:
            return TelemetryEvent(kind: kind, code: "requires_approval", outcome: "pending", durationMs: durationMs)
        case .cancelled:
            return TelemetryEvent(kind: kind, code: "cancelled", outcome: "cancelled", durationMs: durationMs)
        case .failed:
            return TelemetryEvent(kind: kind, code: "install_failed", outcome: "failure", durationMs: durationMs)
        }
    }

    private func startApprovalWatch(using installer: any HelperInstalling) {
        guard let clock else {
            return
        }
        approvalWatchTask?.cancel()
        approvalWatchTask = Task { @MainActor [weak self] in
            for _ in 0..<Self.approvalWatchMaxPolls {
                await clock.wait(seconds: Self.approvalPollInterval)
                guard !Task.isCancelled, let self else {
                    return
                }
                guard self.lastOutcome == .requiresApproval, !self.isInstalling else {
                    return
                }
                if installer.isApprovedToFinish {
                    self.approvalWatchTask = nil
                    await self.runInstall(using: installer)
                    return
                }
            }
        }
    }
}
