import AppKit
import Combine
import Network
import SegueKit
import SwiftUI

/// Menu-bar shell. Connect arms the helper; Disconnect and a confirmed
/// Restore network disarm with `user_disconnect`. Quitting does not disarm.
@main
struct SegueApp: App {
    @StateObject private var model: ConnectionModel
    @StateObject private var account: AccountSessionModel

    init() {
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
        _model = StateObject(wrappedValue: model)
        _account = StateObject(wrappedValue: account)
        RuntimeKeepAlive.hold(SystemEventBridge(model: model))
        NSApplication.shared.setActivationPolicy(.accessory)
    }

    var body: some Scene {
        MenuBarExtra {
            MenuContent(model: model, account: account)
        } label: {
            Image(systemName: model.showsConnected ? "lock.shield.fill" : "lock.shield")
                .accessibilityLabel("Segue")
        }
        .menuBarExtraStyle(.window)
    }
}

private enum RuntimeKeepAlive {
    static var objects: [AnyObject] = []

    static func hold(_ object: AnyObject) {
        objects.append(object)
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
            Task { @MainActor in
                model.noteWake()
            }
        })
        observers.append(NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [model] _ in
            Task { @MainActor in
                model.applicationWillQuit()
            }
        })
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [model] _ in
            Task { @MainActor in
                model.noteNetworkChange()
            }
        }
        monitor.start(queue: DispatchQueue(label: "segue.network-path"))
        self.monitor = monitor
    }
}

private struct MenuContent: View {
    @ObservedObject var model: ConnectionModel
    @ObservedObject var account: AccountSessionModel
    @State private var emailInput = ""
    @State private var codeInput = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Segue")
                .font(.headline)
            Text(model.statusLine)
                .fixedSize(horizontal: false, vertical: true)
            if !model.reasonText.isEmpty {
                Text(model.reasonText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let notice = model.notice {
                Text(notice)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let lastError = model.lastError {
                Text(lastError)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if model.restoreNeedsConfirmation {
                Text("Restore network drops the AI lock and disconnects. Nothing changes until you confirm.")
                    .font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button("Confirm restore") {
                        Task { await model.confirmRestoreNetwork() }
                    }
                    Button("Cancel") {
                        model.cancelRestoreNetwork()
                    }
                }
                .disabled(model.isBusy)
            } else {
                HStack {
                    Button("Connect") {
                        Task {
                            if account.isSignedIn && account.mustSyncBeforeConnect() {
                                _ = await account.syncBootstrap()
                            }
                            await model.connect()
                        }
                    }
                    Button("Disconnect") {
                        Task { await model.disconnect() }
                    }
                }
                .disabled(model.isBusy || account.isWorking)
                Button("Restore network") {
                    model.requestRestoreNetwork()
                }
                .disabled(model.isBusy || account.isWorking)
            }
            if !model.availableExits.isEmpty {
                Divider()
                ExitSection(model: model, account: account)
            }
            if account.hasCloudConfiguration {
                Divider()
                AccountSection(
                    model: model,
                    account: account,
                    emailInput: $emailInput,
                    codeInput: $codeInput
                )
            }
            Divider()
            Button("Open config folder") {
                openConfigFolder()
            }
            if !account.hasCloudConfiguration {
                Text("Kernel JSON and the signed bundle go here. No accounts.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Button("Export diagnostics") {
                exportDiagnostics()
            }
        }
        .padding(12)
        .frame(width: 300)
        .onAppear { model.setMenuOpen(true) }
        .onDisappear { model.setMenuOpen(false) }
        .onReceive(model.$showsConnected.removeDuplicates()) { connected in
            if connected {
                let folder = model.configFolder
                Task {
                    await account.handleTunnelConnected(
                        socksEndpoint: CloudProxyEndpoint.fromKernelConfig(in: folder)
                    )
                }
            } else {
                account.handleTunnelDisconnected()
            }
        }
    }

    private func openConfigFolder() {
        do {
            try model.ensureConfigFolder()
            activateApp()
            guard NSWorkspace.shared.open(model.configFolder) else {
                model.present(error: "Couldn't open the config folder.")
                return
            }
        } catch {
            model.present(error: "Couldn't open the config folder.")
        }
    }

    private func exportDiagnostics() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.prompt = "Export"
        panel.message = "Choose a folder for the redacted diagnostics zip."
        activateApp()
        guard panel.runModal() == .OK, let url = panel.url else {
            return
        }
        do {
            _ = try model.exportDiagnosticsZip(to: url)
            model.present(notice: "Diagnostics exported.")
        } catch {
            model.present(error: "Couldn't write the diagnostics file.")
        }
    }

    private func activateApp() {
        if #available(macOS 14, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}

private struct ExitSection: View {
    @ObservedObject var model: ConnectionModel
    @ObservedObject var account: AccountSessionModel

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Exit")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                if let active = model.currentExitName, !active.isEmpty {
                    Text(active)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            Button {
                Task { await model.selectExit("auto") }
            } label: {
                HStack {
                    Image(systemName: model.selectedExitChoice == "auto" ? "checkmark" : "circle")
                        .font(.caption2)
                        .frame(width: 12)
                    Text("Auto")
                        .font(.caption)
                    Spacer()
                }
            }
            .buttonStyle(.plain)
            ForEach(model.availableExits, id: \.name) { exit in
                Button {
                    Task { await model.selectExit(exit.name) }
                } label: {
                    HStack {
                        Image(systemName: indicatorSymbol(for: exit.name))
                            .font(.caption2)
                            .frame(width: 12)
                        Text(exit.name)
                            .font(.caption)
                        Spacer()
                        if let ms = exit.quality?.srttMs {
                            Text("\(ms) ms")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .buttonStyle(.plain)
            }
        }
        .disabled(model.isBusy || account.isWorking)
    }

    private func indicatorSymbol(for exitName: String) -> String {
        if model.selectedExitChoice == exitName {
            return "checkmark"
        }
        if model.selectedExitChoice == "auto" && model.currentExitName == exitName {
            return "smallcircle.filled.circle"
        }
        return "circle"
    }
}

private struct AccountSection: View {
    @ObservedObject var model: ConnectionModel
    @ObservedObject var account: AccountSessionModel
    @Binding var emailInput: String
    @Binding var codeInput: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if account.isSignedIn {
                HStack {
                    Text(account.userEmail ?? "Signed in")
                        .font(.caption)
                        .lineLimit(1)
                    if let plan = account.planName, !plan.isEmpty {
                        Text("(\(plan))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                if account.entitlement != .active {
                    Text(account.entitlement == .planExpired
                        ? "Plan expired. Protection stays on."
                        : "Quota exhausted. Protection stays on.")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
                HStack {
                    Button("Sync config") {
                        Task { await account.syncBootstrap() }
                    }
                    Button("Sign out") {
                        Task {
                            await model.signOut()
                            account.clearLocalSession()
                        }
                    }
                }
                .disabled(account.isWorking || model.isBusy)
            } else if account.challengeId == nil {
                TextField("Email", text: $emailInput)
                    .textFieldStyle(.roundedBorder)
                Button("Send code") {
                    Task { await account.startEmailSignIn(email: emailInput) }
                }
                .disabled(account.isWorking)
            } else {
                TextField("6-digit code", text: $codeInput)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Button("Verify") {
                        Task {
                            await account.verifyEmailCode(code: codeInput)
                            if account.isSignedIn {
                                codeInput = ""
                            }
                        }
                    }
                    Button("Cancel") {
                        codeInput = ""
                        account.cancelSignInChallenge()
                    }
                }
                .disabled(account.isWorking)
            }
            if let status = account.statusMessage {
                Text(status)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let error = account.errorMessage {
                Text(error)
                    .font(.caption2)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
