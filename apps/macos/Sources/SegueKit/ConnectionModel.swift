import Combine
import Foundation
import SegueHelperProtocol

/// How the helper socket looked on the last definitive reply.
public enum HelperAvailability: Equatable, Sendable {
    case unknown
    case ready
    case notInstalled
    case versionMismatch
    case unauthorized
}

/// Clock for the status poll. Production sleeps; tests resume the wait.
public protocol PollClock: Sendable {
    func wait(seconds: TimeInterval) async
}

public struct SystemPollClock: PollClock, Sendable {
    public init() {}

    public func wait(seconds: TimeInterval) async {
        let clamped = max(0, seconds)
        let nanos = UInt64((clamped * 1_000_000_000).rounded(.down))
        try? await Task.sleep(nanoseconds: nanos)
    }
}

/// How long Restore network waits for the helper before bypassing it via
/// the release daemon (`docs/design/macos.md` §3). The helper socket has its
/// own 3 s timeout; this bound also covers a helper that accepted the
/// request and went quiet. Not isolated: it is a default argument.
public enum RestoreNetworkTiming {
    public static let helperTimeout: TimeInterval = 3
}

/// Menu state. Connected is copied from read-backs only: the kernel reports
/// `connected`, the helper sees a utun, and the AI lock is armed. A failed
/// call leaves the previous read-back alone. Quitting does not disarm.
@MainActor
public final class ConnectionModel: ObservableObject {
    public static let noStatusYet = "No status yet."
    public static let notFullyConnectedLine = "Not fully connected."
    public static let helperNotInstalledLine = "Helper not installed."
    public static let helperInstallInstructions =
        "The Segue helper is not installed. Use Install below, or without it run Contents/Resources/install-helper.sh --apply with sudo."
    public static let versionMismatchLine = "Helper version mismatch."
    public static let unauthorizedLine = "The helper refused this app."
    public static let unauthorizedReason = "The helper did not accept this app."
    public static let networkRestoredNotice =
        "The release daemon restored this Mac's network."
    public static let networkPartiallyRestoredNotice =
        "The release daemon restored this Mac's network, but not everything read back clean. Export diagnostics."
    public static let tonoActiveRefusalMessage =
        "Tono 正在完成更新，请稍候再连接。Tono 账号不会导入，请注册新的 Segue 账号。"
    public static let tonoAccountSignupNotice =
        "检测到此 Mac 曾使用 Tono：Tono 账号不会导入，请注册新的 Segue 账号。"
    public static let tonoAppTrashedNotice =
        "已将 Tono.app 移到废纸篓。Tono 账号不会导入，请注册新的 Segue 账号。"
    public static let brokenLoopbackClearedNotice =
        "已关闭无进程监听的本地代理与 DNS 设置。"

    /// While the menu is open. A closed menu backs off from 4s to 32s.
    public static let openPollInterval: TimeInterval = 2
    public static let closedPollMaxInterval: TimeInterval = 32

    @Published public private(set) var statusLine: String
    @Published public private(set) var reasonText: String
    @Published public private(set) var showsConnected: Bool
    @Published public private(set) var isBusy: Bool
    @Published public internal(set) var lastError: String?
    @Published public private(set) var notice: String?
    @Published public private(set) var helperAvailability: HelperAvailability
    @Published public private(set) var restoreNeedsConfirmation: Bool
    @Published public private(set) var exitChoice: String
    @Published public private(set) var currentExit: String?
    @Published public private(set) var exitDetails: [KernelExitInfo]
    @Published public private(set) var kernelState: KernelState?
    @Published public private(set) var kernelPosture: KernelPosture?
    @Published public private(set) var policyVersion: UInt64?
    @Published public private(set) var policyValid: Bool
    @Published public private(set) var helperArmed: Bool
    @Published public private(set) var helperHeld: Bool

    /// Armed, but the helper cannot prove the anchor and the names are both
    /// in place. The menu must not show connected or guarding then.
    public var holdUnproved: Bool {
        helperAvailability == .ready && helperArmed && !helperHeld
    }
    @Published public private(set) var aiLayerMode: String?
    @Published public private(set) var dnsMode: String?
    @Published public private(set) var tunInterface: String?
    @Published public private(set) var anchorLoaded: Bool?
    @Published public private(set) var resolverFilesPresent: Bool?
    @Published public private(set) var guardListening: Bool?
    @Published public private(set) var connectedSince: Date?
    @Published public private(set) var isConnecting: Bool
    @Published public private(set) var isGuarding: Bool
    @Published public private(set) var isRevoked: Bool
    @Published public private(set) var hasControlRefusal: Bool
    @Published public private(set) var helperKernelState: String?
    @Published public private(set) var helperKernelLastStderr: String?
    @Published public private(set) var helperLastError: String?
    @Published public private(set) var aiListError: String?
    @Published public private(set) var tonoStatus: TonoMigrationStatus?
    @Published public private(set) var tonoAppURL: URL?
    @Published public private(set) var tonoTrashDismissed: Bool

    nonisolated public static let defaultSystemLogsFolder = URL(
        fileURLWithPath: "/Library/Logs/Segue",
        isDirectory: true
    )
    nonisolated public static let defaultSystemSupportFolder = URL(
        fileURLWithPath: "/Library/Application Support/Segue",
        isDirectory: true
    )

    public let configFolder: URL

    private let client: any ControlClient
    private let helper: (any HelperControlling)?
    private let release: (any ReleaseControlling)?
    private let restoreHelperTimeout: TimeInterval
    private let clock: (any PollClock)?
    private let fileManager: FileManager
    private let homePath: String
    private let systemLogsFolder: URL
    private let systemSupportFolder: URL
    private let appBundle: Bundle
    private let tonoAppCandidates: [String]
    private let trashItemHandler: (@MainActor (URL) throws -> Void)?
    private var latestKernel: KernelStatus?
    private var latestHelper: HelperStatus?
    private var mismatchedVersion: Int?
    private var samples: [ReadbackSample] = []
    private var menuOpen = false
    private var closedSteps = 0
    private var readSerial = 0
    /// A confirmed Restore failed. Polls keep its error on screen.
    private var restoreFailed = false
    private var pollGeneration = 0
    private var pollTask: Task<Void, Never>?
    private var pollingStopped = false
    private var connectInFlight = false

    private struct ReadbackSample: Codable, Equatable {
        var kernel: KernelStatus?
        var helper: HelperStatus?
    }

    public init(
        client: any ControlClient,
        configFolder: URL,
        homePath: String? = nil,
        fileManager: FileManager = .default,
        helper: (any HelperControlling)? = nil,
        release: (any ReleaseControlling)? = nil,
        restoreHelperTimeout: TimeInterval = RestoreNetworkTiming.helperTimeout,
        clock: (any PollClock)? = nil,
        startsPolling: Bool = false,
        systemLogsFolder: URL = ConnectionModel.defaultSystemLogsFolder,
        systemSupportFolder: URL = ConnectionModel.defaultSystemSupportFolder,
        appBundle: Bundle = .main,
        tonoAppCandidates: [String]? = nil,
        trashItemHandler: (@MainActor (URL) throws -> Void)? = nil
    ) {
        self.client = client
        self.helper = helper
        self.release = release
        self.restoreHelperTimeout = restoreHelperTimeout
        self.clock = clock
        self.configFolder = configFolder
        self.fileManager = fileManager
        let resolvedHome = homePath ?? fileManager.homeDirectoryForCurrentUser.path
        self.homePath = resolvedHome
        self.systemLogsFolder = systemLogsFolder
        self.systemSupportFolder = systemSupportFolder
        self.appBundle = appBundle
        self.tonoAppCandidates = tonoAppCandidates ?? [
            "/Applications/Tono.app",
            resolvedHome + "/Applications/Tono.app",
        ]
        self.trashItemHandler = trashItemHandler
        statusLine = Self.noStatusYet
        reasonText = ""
        showsConnected = false
        isBusy = false
        lastError = nil
        notice = nil
        helperAvailability = .unknown
        restoreNeedsConfirmation = false
        exitChoice = "auto"
        currentExit = nil
        exitDetails = []
        kernelState = nil
        kernelPosture = nil
        policyVersion = nil
        policyValid = false
        helperArmed = false
        helperHeld = false
        aiLayerMode = nil
        dnsMode = nil
        tunInterface = nil
        anchorLoaded = nil
        resolverFilesPresent = nil
        guardListening = nil
        connectedSince = nil
        isConnecting = false
        isGuarding = false
        isRevoked = false
        hasControlRefusal = false
        helperKernelState = nil
        helperKernelLastStderr = nil
        helperLastError = nil
        aiListError = nil
        tonoStatus = nil
        tonoAppURL = Self.locateTonoApp(candidates: self.tonoAppCandidates, fileManager: fileManager)
        tonoTrashDismissed = false
        if startsPolling {
            restartPolling(refreshNow: true)
        }
    }

    public func connect() async {
        guard begin() else {
            return
        }
        connectInFlight = true
        recompute()
        defer {
            connectInFlight = false
            isBusy = false
            recompute()
        }
        let serial = beginRead()
        do {
            if let helper {
                let generation = (latestHelper?.generation ?? 0) + 1
                let status = try await helper.arm(HelperRequests.userConnect(generation: generation))
                guard serial == readSerial else {
                    return
                }
                helperAvailability = .ready
                mismatchedVersion = nil
                apply(helper: status)
            }
            let kernel = try await client.connect()
            guard serial == readSerial else {
                return
            }
            apply(kernel: kernel)
            lastError = nil
        } catch {
            if let helper,
               case HelperClientError.rejected(code: HelperErrorCode.tonoActive) = error,
               let refreshed = try? await helper.readStatus() {
                guard serial == readSerial else {
                    return
                }
                helperAvailability = .ready
                mismatchedVersion = nil
                apply(helper: refreshed)
                lastError = tonoHandoffErrorText ?? Self.tonoActiveRefusalMessage
                return
            }
            guard serial == readSerial else {
                return
            }
            note(error)
        }
    }

    /// Explicit Disconnect. Sends `user_disconnect`. Does not ask twice.
    public func disconnect() async {
        await disarm(.userDisconnect)
    }

    /// Explicit Sign out. Sends `sign_out`. Only Disconnect, Restore network,
    /// and Sign out disarm protection. Returns whether disarm succeeded.
    @discardableResult
    public func signOut() async -> Bool {
        await disarm(.signOut)
    }

    /// Ask the kernel to switch exits (or `"auto"`). Applies the read-back; a
    /// failure leaves the previous read-back intact. Returns `true` when the
    /// switch completed without error.
    @discardableResult
    public func selectExit(_ exit: String) async -> Bool {
        guard begin() else {
            return false
        }
        defer { isBusy = false }
        let serial = beginRead()
        do {
            let kernel = try await client.selectExit(exit)
            guard serial == readSerial else {
                return false
            }
            apply(kernel: kernel)
            lastError = nil
            return true
        } catch {
            guard serial == readSerial else {
                return false
            }
            note(error)
            return false
        }
    }

    /// Whether Restore network can succeed from here (rule 6). A helper that
    /// refused this app or speaks another protocol refuses the disarm, and
    /// the release daemon is not asked then (`releaseShouldTakeOver`): it
    /// checks peers the same way. A missing helper still falls back to it,
    /// but only while the release daemon's socket is there.
    public var canRestoreNetwork: Bool {
        switch helperAvailability {
        case .unauthorized, .versionMismatch:
            return false
        case .notInstalled:
            return release?.isInstalled == true
        case .unknown, .ready:
            return true
        }
    }

    /// Shows the confirm step. Does not disarm.
    public func requestRestoreNetwork() {
        guard canRestoreNetwork else {
            return
        }
        restoreNeedsConfirmation = true
    }

    public func cancelRestoreNetwork() {
        restoreNeedsConfirmation = false
    }

    /// Confirm step for Restore network. Asks the helper to disarm first; a
    /// helper that cannot answer in time is bypassed through the release
    /// daemon, which clears the anchor, the resolver files, the DNS
    /// snapshot, and the arm intent without the helper's help. The kernel is
    /// disconnected either way.
    public func confirmRestoreNetwork() async {
        guard restoreNeedsConfirmation, !isBusy else {
            return
        }
        restoreNeedsConfirmation = false
        await restoreNetwork()
    }

    /// Quit, force-quit, or a crash must not clear intent. This stops the
    /// poll and does not send disarm, including `quit`.
    public func applicationWillQuit() {
        pollingStopped = true
        pollGeneration &+= 1
        pollTask?.cancel()
        pollTask = nil
    }

    public func refresh() async {
        guard begin() else {
            return
        }
        defer { isBusy = false }
        await pollRefresh()
    }

    public func setMenuOpen(_ open: Bool) {
        guard open != menuOpen else {
            return
        }
        menuOpen = open
        closedSteps = 0
        restartPolling(refreshNow: true)
    }

    public func noteWake() {
        closedSteps = 0
        restartPolling(refreshNow: true)
    }

    public func noteNetworkChange() {
        closedSteps = 0
        restartPolling(refreshNow: true)
    }

    public func ensureConfigFolder() throws {
        try fileManager.createDirectory(at: configFolder, withIntermediateDirectories: true)
    }

    @discardableResult
    public func exportDiagnostics(
        to directory: URL,
        now: Date = Date(),
        secrets: [String] = [],
        peerAddresses: [String] = []
    ) throws -> URL {
        try DiagnosticsWriter.write(
            document: makeDocument(now: now),
            to: directory,
            now: now,
            home: homePath,
            secrets: secrets + localControlSecrets(),
            peerAddresses: peerAddresses,
            fileManager: fileManager
        )
    }

    /// Zip of the current read-back (with versions), recent read-backs,
    /// daemon last-failure records, and daemon/kernel/user logs.
    /// Home paths, tokens, keys, tickets, and utun peer addresses are redacted.
    @discardableResult
    public func exportDiagnosticsZip(
        to directory: URL,
        logs: [DiagnosticsLog] = [],
        now: Date = Date(),
        secrets: [String] = [],
        peerAddresses: [String] = []
    ) throws -> URL {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let status = try encoder.encode(makeDocument(now: now))
        let history = try encoder.encode(samples)
        var files: [(name: String, bytes: Data)] = [
            ("status.json", status),
            ("readbacks.json", history),
        ]
        for failure in systemLastFailures() {
            let name = "last-failures/" + ZipStore.safeLogName(failure.name)
            files.append((name, Data(failure.body.utf8)))
        }
        var seenLogCounts: [String: Int] = [:]
        for log in collectedLogs() + logs {
            let safe = ZipStore.safeLogName(log.name)
            let count = seenLogCounts[safe, default: 0]
            seenLogCounts[safe] = count + 1
            let name = count == 0 ? "logs/\(safe)" : "logs/\(count + 1)-\(safe)"
            files.append((name, Data(log.body.utf8)))
        }
        return try DiagnosticsArchive.write(
            files: files,
            to: directory,
            now: now,
            home: homePath,
            secrets: secrets + localControlSecrets(),
            peerAddresses: peerAddresses,
            fileManager: fileManager
        )
    }

    public func present(error message: String) {
        lastError = DiagnosticsRedactor.redact(message, home: homePath)
        notice = nil
    }

    public func present(notice message: String) {
        notice = message
        lastError = nil
    }

    // MARK: - Tono migration prompts & actions (design §8)

    /// True when this Mac shows evidence of a prior Tono installation.
    public var tonoDetectedOnMac: Bool {
        tonoAppURL != nil
            || tonoStatus?.supportDirectoryPresent == true
            || tonoStatus?.ledgerPresent == true
            || tonoStatus?.helperBinaryPresent == true
            || tonoStatus?.hasActiveState == true
    }

    public var tonoUpdatingNotice: String? {
        guard tonoStatus?.updateRunning == true else { return nil }
        return "Tono 正在完成更新，完成后再开启连接。Tono 账号不会导入，请注册新的 Segue 账号。"
    }

    public var tonoHandoffErrorText: String? {
        guard let failure = tonoStatus?.handoffFailure else { return nil }
        let scrubbed = DiagnosticsRedactor.redact(failure.reason, home: homePath)
        switch failure.kind {
        case .refused:
            return "Tono 未能释放网络保护（\(scrubbed)），已保留原状态。"
        case .dnsRestoreFailed:
            return "Tono 未能恢复 DNS 设置（\(scrubbed)），已保留原状态。"
        case .residualState:
            return "Tono 残留状态尚未清除（\(scrubbed)）。"
        }
    }

    /// §8.6: names broken loopback proxy or per-service DNS ports where nothing listens.
    public var deadLoopbackDescription: String? {
        guard let tono = tonoStatus, tono.hasDeadLoopbackSettings else { return nil }
        var items: [String] = []
        var seenProxies: Set<String> = []
        for proxy in tono.deadLoopbackProxies {
            let key = "\(proxy.service):\(proxy.port)"
            if seenProxies.insert(key).inserted {
                items.append("\(proxy.service) 代理端口 \(proxy.port)")
            }
        }
        for dns in tono.servicesWithDeadLoopbackDNS {
            for server in dns.deadLoopbackServers {
                let formatted = server.contains(":") ? "[\(server)]:53" : "\(server):53"
                items.append("\(dns.service) DNS \(formatted)")
            }
        }
        guard !items.isEmpty else { return nil }
        return "检测到无进程监听的本地设置（\(items.joined(separator: "、"))），会导致所有应用无法正常联网。"
    }

    /// §8.7: offer to move `Tono.app` to the Trash once Tono's privileged state is gone.
    public var canOfferMoveTonoAppToTrash: Bool {
        guard tonoAppURL != nil, !tonoTrashDismissed else { return false }
        if helper != nil {
            guard helperAvailability == .ready else { return false }
        }
        if let tono = tonoStatus {
            guard !tono.updateRunning, !tono.hasActiveState, tono.handoffFailure == nil else {
                return false
            }
        }
        return true
    }

    public func dismissTonoTrashOffer() {
        tonoTrashDismissed = true
    }

    @discardableResult
    public func moveTonoAppToTrash() -> Bool {
        tonoAppURL = Self.locateTonoApp(candidates: tonoAppCandidates, fileManager: fileManager)
        guard let url = tonoAppURL else {
            return false
        }
        do {
            if let trashItemHandler {
                try trashItemHandler(url)
            } else {
                try fileManager.trashItem(at: url, resultingItemURL: nil)
            }
            tonoAppURL = Self.locateTonoApp(candidates: tonoAppCandidates, fileManager: fileManager)
            present(notice: Self.tonoAppTrashedNotice)
            return true
        } catch {
            present(error: "无法将 Tono.app 移到废纸篓，请稍后在访达中手动移除。")
            return false
        }
    }

    @discardableResult
    public func clearBrokenLoopbackSettings() async -> Bool {
        guard let helper, begin() else {
            return false
        }
        defer { isBusy = false }
        let serial = beginRead()
        do {
            let status = try await helper.clearBrokenLoopback()
            guard serial == readSerial else {
                return false
            }
            helperAvailability = .ready
            mismatchedVersion = nil
            apply(helper: status)
            present(notice: Self.brokenLoopbackClearedNotice)
            return true
        } catch {
            guard serial == readSerial else {
                return false
            }
            note(error)
            return false
        }
    }

    private static func locateTonoApp(candidates: [String], fileManager: FileManager) -> URL? {
        for path in candidates where fileManager.fileExists(atPath: path) {
            return URL(fileURLWithPath: path)
        }
        return nil
    }

    public static func versionMismatchReason(version: Int?) -> String {
        if let version {
            return "The helper speaks protocol version \(version); this app speaks version \(HelperProtocolVersion.current). Update them together."
        }
        return "This app and the helper do not speak the same protocol. Update them together."
    }

    @discardableResult
    private func disarm(_ reason: DisarmReason) async -> Bool {
        guard begin() else {
            return false
        }
        defer { isBusy = false }
        let serial = beginRead()
        do {
            if let helper {
                let status = try await sendDisarm(helper, reason: reason)
                guard serial == readSerial else {
                    return false
                }
                helperAvailability = .ready
                mismatchedVersion = nil
                apply(helper: status)
            }
            let kernel = try await client.disconnect()
            guard serial == readSerial else {
                return false
            }
            apply(kernel: kernel)
            lastError = nil
            return true
        } catch {
            guard serial == readSerial else {
                return false
            }
            note(error)
            return false
        }
    }

    /// Restore network. Helper first, release daemon as the fallback; then
    /// the kernel is told to disconnect. A failure surfaces like any other:
    /// the previous read-back stands.
    private func restoreNetwork() async {
        guard begin() else {
            return
        }
        defer { isBusy = false }
        let serial = beginRead()
        do {
            try await disarmHelperOrRestore(serial: serial)
            let kernel = try await client.disconnect()
            guard serial == readSerial else {
                return
            }
            apply(kernel: kernel)
            lastError = nil
        } catch {
            // The user confirmed Restore. A poll that bumped the serial
            // while it ran, or a later successful poll, must not hide that
            // it failed; the next user action clears it.
            note(error)
            restoreFailed = true
        }
    }

    private func disarmHelperOrRestore(serial: Int) async throws {
        guard let helper else {
            guard release != nil else { return }
            try await restoreViaRelease(serial: serial)
            return
        }
        let known = latestHelper?.generation ?? 0
        do {
            let status = try await RestoreRace.withTimeout(seconds: restoreHelperTimeout) {
                try await Self.disarmFresh(helper, reason: .userDisconnect, known: known)
            }
            guard serial == readSerial else {
                return
            }
            helperAvailability = .ready
            mismatchedVersion = nil
            apply(helper: status)
        } catch {
            // The user confirmed Restore. A status poll that ran while the
            // helper stalled only means a newer read; it must not cancel the
            // fallback. The serial still guards what is shown afterwards.
            guard release != nil, Self.releaseShouldTakeOver(error) else {
                throw error
            }
            try await restoreViaRelease(serial: serial)
        }
    }

    private func restoreViaRelease(serial: Int) async throws {
        guard let release else {
            throw HelperClientError.transport
        }
        let report = try await release.restore()
        if report.outcome == ReleaseOutcome.restored {
            latestHelper = nil
            recompute()
        }
        present(notice: report.outcome == ReleaseOutcome.restored
            ? Self.networkRestoredNotice
            : Self.networkPartiallyRestoredNotice)
    }

    private func sendDisarm(_ helper: any HelperControlling, reason: DisarmReason) async throws
        -> HelperStatus
    {
        try await Self.disarmFresh(helper, reason: reason, known: latestHelper?.generation ?? 0)
    }

    /// A disarm names the armed generation it is releasing. The helper
    /// refuses one older than its stored arm, so a disarm computed before a
    /// reconnect cannot undo it. The user asked for this one just now: read
    /// the current generation and send it once more.
    nonisolated private static func disarmFresh(
        _ helper: any HelperControlling,
        reason: DisarmReason,
        known: UInt64
    ) async throws -> HelperStatus {
        do {
            return try await helper.disarm(DisarmIntent(generation: known, intent: reason))
        } catch HelperClientError.rejected(code: HelperErrorCode.staleGeneration) {
            let fresh = try await helper.readStatus()
            return try await helper.disarm(DisarmIntent(generation: fresh.generation, intent: reason))
        }
    }

    /// The release daemon takes over only when the helper gave no answer:
    /// it timed out, its socket is dead, or it is not installed at all (it
    /// may have left the machine locked behind it). A definitive refusal —
    /// wrong version, wrong peer — would be repeated by the release daemon,
    /// which checks peers the same way.
    private static func releaseShouldTakeOver(_ error: Error) -> Bool {
        if error is RestoreFallbackError {
            return true
        }
        guard let helperError = error as? HelperClientError else {
            return false
        }
        switch helperError {
        case .transport, .notInstalled:
            return true
        case .rejected(code: HelperErrorCode.releaseFailed):
            // Intent is clear but the helper could not release the layer.
            return true
        case .versionMismatch, .unauthorized, .malformed, .rejected:
            return false
        }
    }

    private func begin() -> Bool {
        guard !isBusy else {
            return false
        }
        isBusy = true
        notice = nil
        restoreFailed = false
        return true
    }

    private func beginRead() -> Int {
        readSerial &+= 1
        return readSerial
    }

    /// Internal so a test can run one poll mid-transition.
    func pollRefresh() async {
        let serial = beginRead()
        let helperOK = await readHelper(serial: serial)
        guard serial == readSerial else {
            return
        }
        var kernelOK = false
        if helperOK, let status = latestHelper,
           let decoded = Self.decodeKernelStatus(status.kernelStatusJSON) {
            // `helper.readStatus()` already carried the kernel's `/v1/status`
            // body (`kernelStatusJSON`). Decode that one snapshot instead of
            // asking the helper for it a second time through the client.
            apply(kernel: decoded)
            kernelOK = true
        } else if helperOK, let status = latestHelper, !status.armed,
                  client is HelperBackedControlClient {
            // Disarmed with no kernel JSON: a helper-backed client would only
            // re-read the same helper status and answer the placeholder.
            apply(kernel: Self.placeholderKernel)
            kernelOK = true
        } else {
            // No helper, an older helper that omits `kernelStatusJSON`, or a
            // client that is not helper-backed (loopback HTTP, test fakes).
            kernelOK = await readKernel(serial: serial)
        }
        guard serial == readSerial else {
            return
        }
        if helperOK && kernelOK && !restoreFailed {
            lastError = nil
        }
    }

    private static func decodeKernelStatus(_ json: String?) -> KernelStatus? {
        guard let json, !json.isEmpty else {
            return nil
        }
        return try? JSONDecoder().decode(KernelStatus.self, from: Data(json.utf8))
    }

    /// What the helper-backed client reports while disarmed and the helper
    /// carries no kernel body. Mirrors `HelperBackedControlClient`.
    private static let placeholderKernel = KernelStatus(
        state: .disconnected,
        posture: .disconnected,
        exitChoice: "auto",
        currentExit: nil,
        exits: [],
        revoked: false,
        controlRefused: [],
        policy: KernelPolicyStatus(
            source: .signed,
            valid: false,
            version: nil,
            expiresAt: nil,
            highWater: 0
        ),
        tun: TunState(interfaceName: nil, routes: .absent)
    )

    private func readHelper(serial: Int) async -> Bool {
        guard let helper else {
            return true
        }
        do {
            let status = try await helper.readStatus()
            guard serial == readSerial else {
                return false
            }
            helperAvailability = .ready
            mismatchedVersion = nil
            apply(helper: status)
            return true
        } catch {
            guard serial == readSerial else {
                return false
            }
            note(error)
            return false
        }
    }

    private func readKernel(serial: Int) async -> Bool {
        do {
            let status = try await client.status()
            guard serial == readSerial else {
                return false
            }
            apply(kernel: status)
            return true
        } catch {
            guard serial == readSerial else {
                return false
            }
            if lastError == nil, !Self.hidesKernelError(helperAvailability) {
                lastError = Self.userMessage(for: error)
            }
            return false
        }
    }

    private func apply(kernel: KernelStatus) {
        latestKernel = kernel
        recompute()
        remember()
    }

    private func apply(helper: HelperStatus) {
        latestHelper = helper
        recompute()
        remember()
    }

    private func remember() {
        let sample = ReadbackSample(kernel: latestKernel, helper: latestHelper)
        if samples.last == sample {
            return
        }
        samples.append(sample)
        if samples.count > 20 {
            samples.removeFirst(samples.count - 20)
        }
    }

    private func recompute() {
        exitChoice = latestKernel?.exitChoice ?? "auto"
        currentExit = latestKernel?.currentExit
        exitDetails = latestKernel?.exitDetails ?? []
        kernelState = latestKernel?.state
        kernelPosture = latestKernel?.posture
        policyVersion = latestKernel?.policy.version
        policyValid = latestKernel?.policy.valid ?? false
        helperArmed = latestHelper?.armed == true
        helperHeld = latestHelper?.held == true
        aiLayerMode = latestHelper?.aiLayer
        dnsMode = latestHelper?.dnsMode
        tunInterface = latestHelper?.tunInterface ?? latestKernel?.tun.interfaceName
        anchorLoaded = latestHelper?.anchorLoaded
        resolverFilesPresent = latestHelper?.resolverFilesPresent
        guardListening = latestHelper?.guardListening
        isRevoked = latestKernel?.revoked == true
        hasControlRefusal = !(latestKernel?.controlRefused.isEmpty ?? true)
        helperKernelState = latestHelper?.kernel?.state
        helperKernelLastStderr = latestHelper?.kernel?.lastStderr
        helperLastError = latestHelper?.lastError
        aiListError = latestHelper?.aiListError
        tonoStatus = latestHelper?.tono
        tonoAppURL = Self.locateTonoApp(candidates: tonoAppCandidates, fileManager: fileManager)
        // A read-back that makes Restore impossible closes an open
        // confirmation; confirming would only send a refused request.
        if restoreNeedsConfirmation && !canRestoreNetwork {
            restoreNeedsConfirmation = false
        }

        let utunUp = !(latestHelper?.tunInterface ?? "").isEmpty
        let armed = latestHelper?.armed == true
        let kernelConnected = latestKernel?.state == .connected && latestKernel?.revoked != true
        showsConnected = helperAvailability == .ready && kernelConnected && utunUp && armed

        switch helperAvailability {
        case .notInstalled:
            statusLine = Self.helperNotInstalledLine
            reasonText = Self.helperInstallInstructions
            showsConnected = false
            connectedSince = nil
            isConnecting = false
            isGuarding = false
            return
        case .versionMismatch:
            statusLine = Self.versionMismatchLine
            reasonText = Self.versionMismatchReason(version: mismatchedVersion)
            showsConnected = false
            connectedSince = nil
            isConnecting = false
            isGuarding = false
            return
        case .unauthorized:
            statusLine = Self.unauthorizedLine
            reasonText = Self.unauthorizedReason
            showsConnected = false
            connectedSince = nil
            isConnecting = false
            isGuarding = false
            return
        case .unknown, .ready:
            break
        }

        if showsConnected {
            if connectedSince == nil {
                connectedSince = Date()
            }
        } else {
            connectedSince = nil
        }

        let connectingNow = !showsConnected && (connectInFlight || latestKernel?.posture == .connecting)
        isConnecting = connectingNow
        isGuarding = !showsConnected && !connectingNow && !isRevoked && (
            armed
                || aiLayerMode == AILayerState.guardMode
                || latestKernel?.state == .reconnecting
        )

        guard let kernel = latestKernel else {
            statusLine = Self.noStatusYet
            reasonText = (helper != nil && latestHelper == nil) ? "No helper status yet." : ""
            return
        }
        if kernel.revoked {
            statusLine = kernel.statusLine
            reasonText = "This device was revoked."
            showsConnected = false
            connectedSince = nil
            isConnecting = false
            isGuarding = false
            return
        }
        if showsConnected {
            statusLine = kernel.statusLine
            reasonText = ""
            return
        }
        if kernel.state == .connected {
            statusLine = Self.notFullyConnectedLine
        } else {
            statusLine = kernel.statusLine
        }
        reasonText = gapReason(utunUp: utunUp, armed: armed)
    }

    private func gapReason(utunUp: Bool, armed: Bool) -> String {
        if latestHelper == nil {
            if helper != nil && helperAvailability == .unknown {
                return "No helper status yet."
            }
            return ""
        }
        var reasons: [String] = []
        if !utunUp {
            reasons.append("The helper does not see a tunnel.")
        }
        if !armed {
            reasons.append("The AI lock is not armed.")
        }
        return reasons.joined(separator: " ")
    }

    private func note(_ error: Error) {
        // Every user action resets `restoreFailed` in `begin()`, so while it
        // is set the error comes from a background poll. That poll may update
        // what it learned about the helper, but must not replace or clear the
        // failed Restore the user has to see.
        let keepError = restoreFailed
        guard let helperError = error as? HelperClientError else {
            if !keepError { lastError = Self.userMessage(for: error) }
            return
        }
        switch helperError {
        case .notInstalled:
            helperAvailability = .notInstalled
            mismatchedVersion = nil
            latestHelper = nil
            if !keepError { lastError = nil }
            recompute()
        case let .versionMismatch(version):
            helperAvailability = .versionMismatch
            mismatchedVersion = version
            latestHelper = nil
            if !keepError { lastError = nil }
            recompute()
        case .unauthorized:
            helperAvailability = .unauthorized
            mismatchedVersion = nil
            latestHelper = nil
            if !keepError { lastError = nil }
            recompute()
        case .malformed, .rejected, .transport:
            if !keepError { lastError = Self.userMessage(for: error) }
        }
    }

    private static let maxLastFailureBytes = 64 * 1024

    private func makeDocument(now: Date) -> DiagnosticsDocument {
        DiagnosticsDocument(
            schemaVersion: DiagnosticsDocument.currentSchema,
            exportedAt: DiagnosticsWriter.timestamp(now),
            statusLine: statusLine,
            showsConnected: showsConnected,
            configFolder: configFolder.path,
            kernel: latestKernel,
            helper: latestHelper,
            lastError: lastError,
            versions: makeVersions(),
            tonoAppPresent: tonoAppURL != nil
        )
    }

    private func makeVersions() -> DiagnosticsVersions {
        let appVersion = appBundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let appBuild = appBundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let currentLink = systemSupportFolder
            .appendingPathComponent("bin", isDirectory: true)
            .appendingPathComponent("current")
            .path
        let installedHelperBuild = (try? fileManager.destinationOfSymbolicLink(atPath: currentLink))
            .map { ($0 as NSString).lastPathComponent }
            .flatMap { $0.isEmpty ? nil : $0 }
        return DiagnosticsVersions(
            appVersion: appVersion,
            appBuild: appBuild,
            installedHelperBuild: installedHelperBuild,
            helperProtocolVersion: HelperProtocolVersion.current,
            osVersion: ProcessInfo.processInfo.operatingSystemVersionString
        )
    }

    private func localControlSecrets() -> [String] {
        let tokenURL = configFolder.appendingPathComponent(SeguePaths.tokenFileName)
        guard let data = try? Data(contentsOf: tokenURL),
              let parsed = try? JSONDecoder().decode(ControlTokenFile.self, from: data),
              parsed.token.count >= 8
        else {
            return []
        }
        return [parsed.token]
    }

    private func collectedLogs() -> [DiagnosticsLog] {
        var directories: [URL] = []
        var seenDirs: Set<String> = []
        for folder in [systemLogsFolder, systemSupportFolder, configFolder] {
            let key = folder.standardizedFileURL.path
            if seenDirs.insert(key).inserted {
                directories.append(folder)
            }
        }
        return directories.flatMap { directoryFiles(in: $0, maxBytes: DiagnosticsArchive.maxLogBytes) { name in
            name.hasSuffix(".log")
        } }
    }

    private func systemLastFailures() -> [DiagnosticsLog] {
        directoryFiles(in: systemSupportFolder, maxBytes: Self.maxLastFailureBytes) { name in
            name.hasSuffix(".last-failure.json")
        }
    }

    private func directoryFiles(
        in folder: URL,
        maxBytes: Int,
        matching predicate: (String) -> Bool
    ) -> [DiagnosticsLog] {
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: folder.path, isDirectory: &isDirectory),
              isDirectory.boolValue,
              let names = try? fileManager.contentsOfDirectory(atPath: folder.path)
        else {
            return []
        }
        var items: [DiagnosticsLog] = []
        for name in names.sorted() where predicate(name) {
            let url = folder.appendingPathComponent(name)
            guard let values = try? url.resourceValues(forKeys: [
                .isRegularFileKey, .isSymbolicLinkKey,
            ]),
                  values.isSymbolicLink != true,
                  values.isRegularFile == true,
                  let body = Self.readBoundedText(at: url, maxBytes: maxBytes)
            else {
                continue
            }
            items.append(DiagnosticsLog(name: name, body: body))
        }
        return items
    }

    private static func readBoundedText(at url: URL, maxBytes: Int) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }
        let end = (try? handle.seekToEnd()) ?? 0
        let limit = UInt64(maxBytes)
        let offset = end > limit ? end - limit : 0
        guard (try? handle.seek(toOffset: offset)) != nil else {
            return nil
        }
        let data = (try? handle.read(upToCount: maxBytes)) ?? Data()
        if offset > 0 {
            var start = data.startIndex
            while start < data.endIndex && (data[start] & 0b1100_0000) == 0b1000_0000 {
                start = data.index(after: start)
            }
            return String(decoding: data[start...], as: UTF8.self)
        }
        return String(decoding: data, as: UTF8.self)
    }

    private func restartPolling(refreshNow: Bool) {
        guard !pollingStopped, let clock else {
            return
        }
        pollGeneration &+= 1
        let generation = pollGeneration
        pollTask?.cancel()
        pollTask = Task { @MainActor [weak self] in
            guard let self else {
                return
            }
            if refreshNow {
                await self.pollRefresh()
            }
            await self.pollLoop(generation: generation, clock: clock)
        }
    }

    private func pollLoop(generation: Int, clock: any PollClock) async {
        while generation == pollGeneration && !Task.isCancelled {
            let interval = nextInterval()
            await clock.wait(seconds: interval)
            if generation != pollGeneration || Task.isCancelled {
                return
            }
            await pollRefresh()
        }
    }

    private func nextInterval() -> TimeInterval {
        if menuOpen {
            return Self.openPollInterval
        }
        closedSteps = min(closedSteps + 1, 4)
        let interval = Self.openPollInterval * Double(1 << closedSteps)
        return min(interval, Self.closedPollMaxInterval)
    }

    private static func hidesKernelError(_ availability: HelperAvailability) -> Bool {
        switch availability {
        case .notInstalled, .versionMismatch, .unauthorized:
            return true
        case .unknown, .ready:
            return false
        }
    }

    private static func userMessage(for error: Error) -> String {
        if let helperError = error as? HelperClientError {
            switch helperError {
            case .notInstalled:
                return helperNotInstalledLine
            case .versionMismatch:
                return versionMismatchLine
            case .unauthorized:
                return unauthorizedLine
            case .malformed:
                return "The helper reply was not understood."
            case .rejected(code: HelperErrorCode.tonoActive):
                return tonoActiveRefusalMessage
            case .rejected:
                return "The helper rejected the request."
            case .transport:
                return "Couldn't reach the helper on this Mac."
            }
        }
        if let releaseError = error as? ReleaseClientError {
            switch releaseError {
            case .notInstalled:
                return "The release daemon is not installed."
            case .versionMismatch:
                return "The release daemon speaks a different protocol. Update Segue."
            case .unauthorized:
                return "The release daemon refused this app."
            case .malformed:
                return "The release daemon reply was not understood."
            case .rejected:
                return "The release daemon rejected the request."
            case .transport:
                return "Couldn't reach the release daemon on this Mac."
            }
        }
        guard let error = error as? KernelControlError else {
            return "Couldn't reach the kernel on this Mac."
        }
        switch error {
        case .tokenFileUnreadable, .tokenFileInvalid:
            return "Couldn't read the kernel control token."
        case .tokenNotLoopback, .portMismatch:
            return "The kernel control address is not 127.0.0.1."
        case let .http(status, _) where status == 401:
            return "The kernel refused the control token."
        case let .http(status, _) where status == 403:
            return "The kernel refused the request."
        case .http:
            return "The kernel rejected the request."
        case .undecodableStatus:
            return "The kernel status was not understood."
        case .transport:
            return "Couldn't reach the kernel on this Mac."
        }
    }
}
