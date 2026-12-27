import AppKit
import Combine
import Network
import SegueKit
import ServiceManagement
import SwiftUI

/// Menu-bar accessory shell (hidden Dock icon). Connect arms the helper;
/// Disconnect and a confirmed Restore network disarm with `user_disconnect`.
/// Quitting never disarms the AI lock.
@main
struct SegueApp: App {
    @NSApplicationDelegateAdaptor(SegueAppDelegate.self) private var appDelegate
    @StateObject private var model: ConnectionModel
    @StateObject private var account: AccountSessionModel
    @StateObject private var iconStore: MenuBarIconStore
    @StateObject private var installer: HelperInstallModel
    @StateObject private var updates: AppUpdateModel

    init() {
        // `install-helper.sh --uninstall` runs `Segue --unregister-installer`
        // as the desktop user: only this app can remove the SMAppService
        // record it registered for com.segue.installer.
        if CommandLine.arguments.dropFirst().first == "--unregister-installer" {
            let status = Self.unregisterInstallerService()
            // The app is on its way out: queue the result on disk; it is
            // sent if Segue runs again on this Mac.
            TelemetryQueueFile.appendDirect(
                TelemetryEvent(kind: "uninstall", code: status == 0 ? nil : "unregister_failed", step: "unregister_installer", outcome: status == 0 ? "success" : "failure"),
                to: SeguePaths.userConfigFolder().appendingPathComponent(Telemetry.queueFileName)
            )
            exit(status)
        }
        let folder = SeguePaths.userConfigFolder()
        let helper = HelperClient.connectedToHelperSocket()
        let client: any ControlClient
        if let overridePath = ProcessInfo.processInfo.environment["SEGUE_CONTROL_TOKEN_FILE"],
           !overridePath.isEmpty {
            client = ResolvingKernelControlClient(tokenFile: URL(fileURLWithPath: overridePath))
        } else {
            client = HelperBackedControlClient(helper: helper)
        }
        let release = ReleaseClient.connectedToReleaseSocket()
        let model = ConnectionModel(
            client: client,
            configFolder: folder,
            helper: helper,
            release: release,
            clock: SystemPollClock(),
            startsPolling: true
        )
        let cloudConfig = CloudConfiguration.loadOptional(from: folder, bundle: .main)
        let cloudClient = cloudConfig.map { LiveCloudClient(configuration: $0) }
        let account = AccountSessionModel(
            configuration: cloudConfig,
            cloudClient: cloudClient,
            helper: helper,
            configFolder: folder
        )
        let iconStore = MenuBarIconStore(model: model)
        let installer = HelperInstallModel(installer: SMAppServiceHelperInstaller.inBundle()) { [model] in
            await model.refresh()
        }
        _model = StateObject(wrappedValue: model)
        _account = StateObject(wrappedValue: account)
        _iconStore = StateObject(wrappedValue: iconStore)
        _installer = StateObject(wrappedValue: installer)
        let updater = AppUpdater.forRunningApp(entries: (try? cloudConfig?.validatedBaseURLs()) ?? [])
        let updates = AppUpdateModel(
            updater: updater,
            feed: cloudClient,
            keys: cloudConfig?.policyPublicKeys ?? [],
            relaunch: AppRelauncher.relaunch(appAt:)
        )
        let telemetry = Self.startTelemetry(
            folder: folder,
            cloudClient: cloudClient,
            model: model,
            account: account
        )
        model.telemetry = telemetry
        account.telemetry = telemetry
        installer.telemetry = telemetry
        updates.telemetry = telemetry
        updates.startPeriodicChecks()
        account.startTicketRenewal { [weak model] in model?.helperArmed == true }
        _updates = StateObject(wrappedValue: updates)
        // First run after an update swapped this bundle in: move the daemons
        // to this build through segue-installer, as Repair would.
        if updater?.takePendingHelperInstall() == true {
            telemetry.record(TelemetryEvent(
                kind: "update", step: "relaunch", outcome: "success",
                attrs: ["to_build": .token(String(updater?.installedBuild ?? 0))]
            ))
            Task { @MainActor in
                await model.refresh()
                await installer.install(helper: model.helperAvailability)
            }
        }
        RuntimeKeepAlive.hold(SystemEventBridge(model: model))
        NSApplication.shared.setActivationPolicy(.accessory)
    }

    /// The reporter, with crashes and daemon failures from earlier runs
    /// queued. Telemetry rides on the device session and never touches
    /// protection: everything here runs in the background.
    @MainActor
    private static func startTelemetry(
        folder: URL,
        cloudClient: LiveCloudClient?,
        model: ConnectionModel,
        account: AccountSessionModel
    ) -> TelemetryReporter {
        let reporter = TelemetryReporter(
            queueURL: folder.appendingPathComponent(Telemetry.queueFileName),
            send: { token, body in
                guard let cloudClient else { throw CloudAPIError.transport }
                try await cloudClient.postTelemetry(accessToken: token, body: body)
            },
            token: { [weak account] in await account?.telemetryAccessToken() },
            metadata: { @MainActor [weak model] in
                model?.telemetryMetadata()
                    ?? TelemetryMetadata(appVersion: nil, appBuild: nil, helperBuild: nil, kernelBuild: nil, osVersion: nil)
            }
        )
        let scanner = TelemetryScanner.live(configFolder: folder)
        if let unclean = scanner.takeUncleanExit() {
            reporter.record(unclean)
        }
        for event in scanner.newCrashReports() + scanner.newLastFailures() {
            reporter.record(event)
        }
        Task {
            await reporter.setHealthProvider { @MainActor [weak model] in
                (model?.telemetryHealth() ?? []) + scanner.newCrashReports() + scanner.newLastFailures()
            }
            await reporter.start()
        }
        RuntimeKeepAlive.hold(TelemetryQuitHook(scanner: scanner, reporter: reporter))
        return reporter
    }

    /// Exit status 0 when com.segue.installer is no longer registered.
    private static func unregisterInstallerService() -> Int32 {
        let service = SMAppService.daemon(plistName: SeguePaths.installerDaemonPlistName)
        guard service.status != .notRegistered else { return 0 }
        // Written before `done.signal()`, read after `done.wait`.
        final class Outcome: @unchecked Sendable { var error: Error? }
        let outcome = Outcome()
        let done = DispatchSemaphore(value: 0)
        service.unregister { error in
            outcome.error = error
            done.signal()
        }
        guard done.wait(timeout: .now() + 8) == .success else { return 1 }
        if let error = outcome.error {
            FileHandle.standardError.write(Data("segue: unregister com.segue.installer: \(error)\n".utf8))
            return 1
        }
        return 0
    }

    var body: some Scene {
        MenuBarExtra {
            SeguePopoverView(model: model, account: account, installer: installer, updates: updates)
        } label: {
            Image(nsImage: iconStore.image)
                .accessibilityLabel(iconStore.label)
                .help(iconStore.label)
        }
        .menuBarExtraStyle(.window)
    }
}

/// Ensures macOS keeps the app as a pure top menu-bar accessory (no Dock icon)
/// even when launched from Finder or a packaged `.app` bundle.
final class SegueAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
    }
}

/// Only redraw the template when the protection state changes.
@MainActor
final class MenuBarIconStore: ObservableObject {
    @Published private(set) var image: NSImage
    var label: String { image.accessibilityDescription ?? "Segue" }

    private var observation: AnyCancellable?

    init(model: ConnectionModel) {
        let initial = MantaVisualState.from(model: model)
        image = initial.menuImage

        observation = model.objectWillChange
            .receive(on: RunLoop.main)
            .map { MantaVisualState.from(model: model) }
            .prepend(initial)
            .removeDuplicates()
            .sink { [weak self] state in
                self?.image = state.menuImage
                // MenuBarExtra forwards the image but not its help to the status button.
                DispatchQueue.main.async { [weak self] in
                    var views = NSApp.windows.compactMap(\.contentView)
                    while let view = views.popLast() {
                        if let button = view as? NSStatusBarButton {
                            button.toolTip = self?.label
                            break
                        }
                        views.append(contentsOf: view.subviews)
                    }
                }
            }
    }
}

/// Starts the swapped-in bundle once this process has exited, then quits.
private enum AppRelauncher {
    @MainActor
    static func relaunch(appAt url: URL) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [
            "-c",
            "while /bin/kill -0 \"$1\" 2>/dev/null; do /bin/sleep 0.2; done; /usr/bin/open \"$2\"",
            "segue-relaunch",
            String(ProcessInfo.processInfo.processIdentifier),
            url.path,
        ]
        try? process.run()
        NSApplication.shared.terminate(nil)
    }
}

private enum RuntimeKeepAlive {
    static var objects: [AnyObject] = []

    static func hold(_ object: AnyObject) {
        objects.append(object)
    }
}

/// A clean quit removes the unclean-exit marker.
private final class TelemetryQuitHook {
    private var observer: NSObjectProtocol?

    init(scanner: TelemetryScanner, reporter _: TelemetryReporter) {
        observer = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { _ in
            scanner.clearRunningMarker()
        }
    }
}

/// Wake, network changes, and quit. The bridge never disarms.
private final class SystemEventBridge {
    private let model: ConnectionModel
    private var monitor: NWPathMonitor?
    private var observers: [NSObjectProtocol] = []

    init(model: ConnectionModel) {
        self.model = model
        let center = NSWorkspace.shared.notificationCenter
        observers.append(center.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [model] _ in
            MainActor.assumeIsolated {
                model.noteWake()
            }
        })
        observers.append(NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [model] _ in
            MainActor.assumeIsolated {
                model.applicationWillQuit()
            }
        })
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [model] path in
            let unavailable = path.status == .unsatisfied
            Task { @MainActor in
                model.noteNetworkChange(unavailable: unavailable)
            }
        }
        monitor.start(queue: DispatchQueue(label: "segue.network-path"))
        self.monitor = monitor
    }
}
