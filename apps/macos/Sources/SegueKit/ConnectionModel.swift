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
/// installed routes on the same utun the helper protects, and
/// neither the local path nor a guard read-back contradicts it. A failed
/// call leaves the previous read-back alone. Quitting does not disarm.
@MainActor
public final class ConnectionModel: ObservableObject {
    public static let noStatusYet = "尚未读取状态。"
    public static let notFullyConnectedLine = "尚未完全连接。"
    public static let helperNotInstalledLine = "未安装保护服务。"
    public static let helperInstallInstructions =
        "未安装 Segue 保护服务。请使用下方「安装保护服务」，或用 sudo 运行 Contents/Resources/install-helper.sh --apply。"
    public static let versionMismatchLine = "保护服务版本不匹配。"
    public static let unauthorizedLine = "保护服务拒绝了此 App。"
    public static let unauthorizedReason = "保护服务不接受此 App 的签名。请使用 Segue 正式签名版。"
    public static let networkRestoredNotice =
        "已通过恢复网络守护进程恢复此 Mac 的网络。"
    public static let networkPartiallyRestoredNotice =
        "已通过恢复网络守护进程恢复此 Mac 的网络，但部分状态未能读回确认。请导出诊断包。"
    public static let brokenLoopbackClearedNotice =
        "已关闭无进程监听的本地代理与 DNS 设置。"

    /// While the menu is open. A closed menu backs off from 4s to 32s.
    public static let openPollInterval: TimeInterval = 2
    public static let closedPollMaxInterval: TimeInterval = 32

    @Published public private(set) var statusLine: String
    @Published public private(set) var reasonText: String
    @Published public private(set) var showsConnected: Bool
    @Published public private(set) var networkUnavailable = false
    @Published public private(set) var statusReadFailed = false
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

    /// The service reads local rules back. It cannot observe the address a
    /// remote AI service sees, even when the kernel has a connected path.
    public var ruleSummary: String {
        switch helperAvailability {
        case .unknown: return "等待保护服务回执"
        case .notInstalled: return "未安装保护服务"
        case .unauthorized: return "保护服务拒绝访问"
        case .versionMismatch: return "保护服务版本不匹配"
        case .ready: break
        }
        if isRevoked { return "设备已吊销" }
        if aiListError != nil { return "AI 名单异常" }
        if holdUnproved || aiLayerMode == AILayerState.degraded { return "本机保护规则不完整" }
        if helperKernelState == "kernel_failed" { return "内核异常，AI 访问暂停" }
        if helperLastError == "kernel_reconnect_timeout" { return "重连超时，AI 访问暂停" }
        if lastError != nil { return "无法确认最新状态" }
        if !helperArmed { return "未开启" }
        if networkUnavailable { return "网络不可用，等待恢复" }
        if aiLayerMode == AILayerState.guardMode || dnsMode == AILayerState.guardMode { return "隧道未就绪，AI 访问暂停" }
        if let helperLastError, !helperLastError.isEmpty { return "保护服务报错，请查看提示" }
        guard showsConnected, aiLayerMode == AILayerState.tunnel, dnsMode == AILayerState.kernel else {
            return "等待规则确认"
        }
        return "本机隧道规则已生效"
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
    @Published public private(set) var loopbackStatus: LoopbackSettingsStatus?
    /// Other programs' network takeovers from the last helper read-back.
    @Published public private(set) var conflicts: [NetworkConflict]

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
    private var latestKernel: KernelStatus?
    private var latestHelper: HelperStatus?
    private var mismatchedVersion: Int?
    private var samples: [ReadbackSample] = []
    private var menuOpen = false
    private var closedSteps = 0
    private var readSerial = 0
    private var recoveryAfterRead: Int?
    /// A confirmed Restore failed. Polls keep its error on screen.
    private var restoreFailed = false
    private var pollGeneration = 0
    private var pollTask: Task<Void, Never>?
    private var pollingStopped = false
    private var connectInFlight = false
    @Published public private(set) var isCancelling = false
    public var canCancelConnect: Bool { connectInFlight && isConnecting && !isCancelling }
    private var connectStartedAt: Date?
    private var reconnectStartedAt: Date?

    /// Automatic telemetry. Nil in tests that do not look at it.
    public var telemetry: TelemetryReporter?
    /// How long a Connect may take before it is reported as a timeout.
    public static let connectTimeout: TimeInterval = 120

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
        appBundle: Bundle = .main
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
        loopbackStatus = nil
        conflicts = []
        if startsPolling {
            restartPolling(refreshNow: true)
        }
    }

    /// A running arm cannot be undone by cancelling a Swift task. Serialize
    /// the user's disconnect behind it so it releases the right generation.
    public func cancelConnect() {
        guard canCancelConnect else { return }
        isCancelling = true
        connectStartedAt = nil
    }

    public func connect() async {
        guard begin() else {
            return
        }
        connectInFlight = true
        connectStartedAt = Date()
        recompute()
        await performConnect()
        connectInFlight = false
        isBusy = false
        if isCancelling {
            await disconnect()
            isCancelling = false
        }
        recompute()
    }

    private func performConnect() async {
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
            guard !isCancelling else { return }
            let kernel = try await client.connect()
            guard serial == readSerial else {
                return
            }
            apply(kernel: kernel)
            lastError = nil
        } catch {
            recordConnectFailure(error)
            guard serial == readSerial else {
                return
            }
            note(error)
        }
    }

    private func recordConnectFailure(_ error: Error) {
        guard let started = connectStartedAt else { return }
        connectStartedAt = nil
        let cause = Telemetry.errorEvent(error, source: "connect")
        telemetry?.record(TelemetryEvent(
            kind: "connect",
            code: cause.code,
            outcome: "failure",
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            attrs: conflictAttrs()
        ))
    }

    /// Connect time: from the click to the first fully connected read-back.
    private func noteConnectProgress() {
        guard let started = connectStartedAt else { return }
        let elapsed = Date().timeIntervalSince(started)
        if showsConnected {
            connectStartedAt = nil
            telemetry?.record(TelemetryEvent(kind: "connect", outcome: "success", durationMs: Int(elapsed * 1000)))
        } else if elapsed > Self.connectTimeout {
            connectStartedAt = nil
            telemetry?.record(TelemetryEvent(
                kind: "connect",
                code: latestHelper?.kernel?.state ?? latestKernel?.posture.rawValue ?? "no_readback",
                outcome: "timeout",
                durationMs: Int(elapsed * 1000),
                attrs: conflictAttrs()
            ))
        }
    }

    /// The first conflict's kind, so a failed or slow connect says what was
    /// in the way. The kind only: no program name, interface or port.
    private func conflictAttrs() -> [String: TelemetryValue] {
        guard let first = conflicts.first else { return [:] }
        return ["reason": .token("conflict_" + first.kind)]
    }

    /// The health sample the reporter sends every 30 minutes.
    public func telemetryHealth() -> [TelemetryEvent] {
        var attrs: [String: TelemetryValue] = [
            "protected": .bool(showsConnected),
            "armed": .bool(helperArmed),
            "ai_lock_held": .bool(helperHeld),
            "helper": .token(Self.availabilityCode(helperAvailability)),
            "helper_protocol": .int(HelperProtocolVersion.current),
        ]
        if let state = kernelState { attrs["kernel_state"] = .token(state.rawValue) }
        if let posture = kernelPosture { attrs["posture"] = .token(posture.rawValue) }
        if let policyVersion { attrs["policy_version"] = .int(Int(clamping: policyVersion)) }
        if let aiLayerMode { attrs["ai_layer"] = .token(aiLayerMode) }
        if let dnsMode { attrs["dns_mode"] = .token(dnsMode) }
        if let helperKernelState { attrs["service_state"] = .token(helperKernelState) }
        if let kernel = latestKernel,
           let carrier = kernel.exitDetails.first(where: { $0.name == kernel.currentExit })?.carrier {
            attrs["carrier"] = .token(carrier.kind)
        }
        return [TelemetryEvent(kind: "health", attrs: attrs)]
    }

    public func telemetryMetadata() -> TelemetryMetadata {
        let versions = makeVersions()
        return TelemetryMetadata(
            appVersion: versions.appVersion,
            appBuild: versions.appBuild,
            helperBuild: versions.installedHelperBuild,
            // The kernel ships in the helper's build folder (bin/<build>/).
            kernelBuild: versions.installedHelperBuild,
            osVersion: versions.osVersion
        )
    }

    static func availabilityCode(_ availability: HelperAvailability) -> String {
        switch availability {
        case .unknown: return "unknown"
        case .ready: return "ready"
        case .notInstalled: return "not_installed"
        case .versionMismatch: return "version_mismatch"
        case .unauthorized: return "unauthorized"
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
            apply(kernel: kernel, confirming: false)
            if !statusReadFailed { lastError = nil }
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
        // Socket reads can outlive cancellation. Discard an outstanding poll,
        // but never invalidate a user action waiting for its helper reply.
        if !isBusy { readSerial &+= 1 }
        pollTask?.cancel()
        pollTask = nil
    }

    public func refresh() async {
        guard begin() else {
            return
        }
        defer { isBusy = false }
        await readSnapshot()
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
        // A Mac can wake on a different path without ever reporting a loss.
        recoveryAfterRead = readSerial
        recompute()
        closedSteps = 0
        restartPolling(refreshNow: true)
    }

    public var isVerifyingConnection: Bool {
        guard !networkUnavailable, helperArmed else { return false }
        if recoveryAfterRead != nil { return true }
        return kernelState == .connected && !showsConnected && aiLayerMode == AILayerState.tunnel
            && dnsMode == AILayerState.kernel && helperLastError == nil
    }

    public func noteNetworkChange(unavailable: Bool = false) {
        if unavailable || recoveryAfterRead != nil { recoveryAfterRead = readSerial }
        networkUnavailable = unavailable
        // Losing the path invalidates the old tunnel immediately. A new
        // path alone never confirms it; wait for the next read-back.
        if unavailable { recompute() }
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
        peerAddresses: [String] = [],
        lastUpdate: UpdateAttempt? = nil
    ) throws -> URL {
        try DiagnosticsWriter.write(
            document: makeDocument(now: now, lastUpdate: lastUpdate),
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
        peerAddresses: [String] = [],
        lastUpdate: UpdateAttempt? = nil
    ) throws -> URL {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let status = try encoder.encode(makeDocument(now: now, lastUpdate: lastUpdate))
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

    // MARK: - Dead loopback proxy and DNS settings

    /// Names loopback proxy or per-service DNS ports where nothing listens,
    /// whichever app set them.
    public var deadLoopbackDescription: String? {
        guard let loopback = loopbackStatus, loopback.hasDeadLoopbackSettings else { return nil }
        var items: [String] = []
        var seenProxies: Set<String> = []
        for proxy in loopback.deadLoopbackProxies {
            let key = "\(proxy.service):\(proxy.port)"
            if seenProxies.insert(key).inserted {
                items.append("\(proxy.service) 代理端口 \(proxy.port)")
            }
        }
        for dns in loopback.servicesWithDeadLoopbackDNS {
            for server in dns.deadLoopbackServers {
                let formatted = server.contains(":") ? "[\(server)]:53" : "\(server):53"
                items.append("\(dns.service) DNS \(formatted)")
            }
        }
        guard !items.isEmpty else { return nil }
        return "检测到无进程监听的本地设置（\(items.joined(separator: "、"))），会导致所有应用无法正常联网。"
    }

    // MARK: - Other VPNs and proxies

    /// One Chinese line per conflict, naming the program when the helper
    /// could and saying what to turn off. Nil when nothing is in the way.
    public var conflictDescription: String? {
        Self.conflictDescription(conflicts)
    }

    nonisolated public static func conflictDescription(_ conflicts: [NetworkConflict]) -> String? {
        var lines: [String] = []
        for conflict in conflicts {
            let line = conflictLine(conflict)
            if !lines.contains(line) { lines.append(line) }
        }
        guard !lines.isEmpty else { return nil }
        return lines.prefix(4).joined(separator: "\n")
    }

    nonisolated static func conflictLine(_ conflict: NetworkConflict) -> String {
        let owner = conflict.owner.flatMap { $0.isEmpty ? nil : $0 }
        let who = owner ?? "另一个 VPN 或代理程序"
        switch conflict.kind {
        case NetworkConflict.tunRoute:
            return "\(who) 正在接管网络（\(conflict.detail) 占用了默认路由）。请退出或暂停它，或关闭它的 TUN／增强模式，然后再连接 Segue。"
        case NetworkConflict.vpnService:
            return "VPN「\(conflict.detail)」已连接，会和 Segue 抢网络。请在「系统设置 → VPN」中断开它，然后再连接 Segue。"
        case NetworkConflict.systemProxy:
            return "\(who) 正在接管网络（系统代理 \(conflict.detail)）。请关闭它的「系统代理」模式或退出它。"
        case NetworkConflict.pacProxy:
            return "\(who) 正在接管网络（自动代理 PAC \(conflict.detail)）。请关闭它的「系统代理」模式或退出它。"
        case NetworkConflict.dnsOverride:
            return "\(who) 改写了系统 DNS（\(conflict.detail)）。请关闭它的 DNS 接管或 TUN 模式，或退出它。"
        case NetworkConflict.resolverFile:
            return "\(who) 接管了 \(conflict.detail) 的域名解析，Segue 无法启用 AI 保护。请退出它或关闭它的 DNS 接管，然后重新连接。"
        default:
            return "\(who) 正在接管网络。请退出或暂停它，然后再连接 Segue。"
        }
    }

    /// The reason for a helper failure code another program can cause.
    /// Nil for codes that are Segue's own.
    nonisolated public static func conflictFailureMessage(code: String, conflicts: [NetworkConflict]) -> String? {
        let head = code.split(separator: " ", maxSplits: 1).first.map(String.init) ?? code
        guard head == "resolver_file_foreign" else { return nil }
        if let line = conflictDescription(conflicts.filter { $0.kind == NetworkConflict.resolverFile }) {
            return line
        }
        return "另一个程序接管了 AI 域名的解析（/etc/resolver），Segue 无法启用 AI 保护。请退出其他 VPN 或代理程序，或关闭它的 DNS 接管，然后重新连接。（resolver_file_foreign）"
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
            telemetry?.record(TelemetryEvent(kind: "repair", step: "clear_dead_loopback", outcome: "success"))
            return true
        } catch {
            guard serial == readSerial else {
                return false
            }
            note(error)
            return false
        }
    }

    public static func versionMismatchReason(version: Int?) -> String {
        if let version {
            return "保护服务使用协议 v\(version)，此 App 使用协议 v\(HelperProtocolVersion.current)，请同步更新。"
        }
        return "App 与保护服务的协议版本不一致，请同步更新。"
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
            // A later successful poll must not hide a failed Restore.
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
        telemetry?.record(TelemetryEvent(
            kind: "repair",
            code: report.outcome,
            step: "release_restore",
            outcome: report.outcome == ReleaseOutcome.restored ? "success" : "partial"
        ))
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
        // Network changes caused by an action can arrive before its reply.
        // Don't let a poll of the old generation supersede that reply.
        guard !isBusy else { return }
        await readSnapshot()
    }

    private func readSnapshot() async {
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
            kernelOK = await readKernel(serial: serial, helperOK: helperOK)
        }
        guard serial == readSerial else {
            return
        }
        statusReadFailed = !helperOK || !kernelOK
        guard helperOK && kernelOK else { return }
        if !restoreFailed { lastError = nil }
        // Neither half of the snapshot may predate the returning path.
        if let recoveryAfterRead, serial != recoveryAfterRead, !networkUnavailable {
            self.recoveryAfterRead = nil
            recompute(confirming: true)
            noteConnectProgress()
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

    private func readKernel(serial: Int, helperOK: Bool) async -> Bool {
        do {
            let status = try await client.status()
            guard serial == readSerial else {
                return false
            }
            apply(kernel: status, confirming: helperOK)
            return true
        } catch {
            guard serial == readSerial else {
                return false
            }
            telemetry?.record(Telemetry.errorEvent(error, source: "kernel_poll"))
            if lastError == nil, !Self.hidesKernelError(helperAvailability) {
                lastError = Self.userMessage(for: error)
            }
            return false
        }
    }

    private func apply(kernel: KernelStatus, confirming: Bool = true) {
        let previous = latestKernel
        latestKernel = kernel
        recompute(confirming: confirming)
        remember()
        noteKernelTransition(from: previous?.state, to: kernel.state)
        noteCarrierChanges(from: previous, to: kernel)
        noteConnectProgress()
    }

    /// One `carrier` event per move of an exit's carrier ladder: step
    /// `fallback` (outcome `fallback`) when it moved down, `recover`
    /// (outcome `success`) when probes brought it back up. The code is the
    /// carrier now in use and `from_carrier` the one before, both fixed
    /// kinds; `attempts` counts moves the poll saw at once. A kernel
    /// restart resets the counters, so a drop counts from zero.
    private func noteCarrierChanges(from old: KernelStatus?, to new: KernelStatus) {
        guard let telemetry else { return }
        for exit in new.exitDetails {
            guard let now = exit.carrier else { continue }
            let before = old?.exitDetails.first(where: { $0.name == exit.name })?.carrier
            let restarted = before.map { now.fallbacks < $0.fallbacks || now.recoveries < $0.recoveries } ?? false
            let base = restarted ? nil : before
            let fell = now.fallbacks - (base?.fallbacks ?? 0)
            let rose = now.recoveries - (base?.recoveries ?? 0)
            for (count, step, outcome) in [(fell, "fallback", "fallback"), (rose, "recover", "success")] where count > 0 {
                var attrs: [String: TelemetryValue] = ["attempts": .int(Int(clamping: count))]
                if let from = base?.kind, from != now.kind { attrs["from_carrier"] = .token(from) }
                telemetry.record(TelemetryEvent(kind: "carrier", code: now.kind, step: step, outcome: outcome, attrs: attrs))
            }
        }
    }

    private func apply(helper: HelperStatus) {
        let previous = latestHelper
        latestHelper = helper
        recompute()
        remember()
        noteHelperTransition(from: previous, to: helper)
        noteConnectProgress()
    }

    private func noteKernelTransition(from old: KernelState?, to new: KernelState) {
        guard old != new else { return }
        if old == .connected, new == .reconnecting {
            reconnectStartedAt = Date()
            telemetry?.record(TelemetryEvent(kind: "reconnect", step: "started", outcome: "started"))
        } else if old == .reconnecting, let started = reconnectStartedAt {
            reconnectStartedAt = nil
            telemetry?.record(TelemetryEvent(
                kind: "reconnect",
                step: "finished",
                outcome: new == .connected ? "success" : "failure",
                durationMs: Int(Date().timeIntervalSince(started) * 1000)
            ))
        }
    }

    private func noteHelperTransition(from old: HelperStatus?, to new: HelperStatus) {
        guard let telemetry else { return }
        let newKernel = new.kernel?.state
        if newKernel == "kernel_failed", old?.kernel?.state != "kernel_failed" {
            // The exit text (`exit 1`, `signal 9`) is a code; the stderr tail
            // may name hosts and is never sent.
            telemetry.record(TelemetryEvent(
                kind: "kernel_failure",
                code: new.kernel?.lastExit ?? "kernel_failed",
                attrs: ["kernel_state": .token("kernel_failed"), "armed": .bool(new.armed)]
            ))
        }
        if let lastError = new.lastError, lastError != old?.lastError {
            telemetry.record(TelemetryEvent(
                kind: "error",
                code: String(lastError.split(separator: " ", maxSplits: 1).first ?? "helper_error"),
                attrs: ["source": .token("helper_status")]
            ))
        }
        // One event per conflict kind when it appears. Only the kind is
        // sent; the program name and what it holds stay on this Mac.
        let oldKinds = Set((old?.conflicts ?? []).map(\.kind))
        var sent: Set<String> = []
        for conflict in new.conflicts ?? [] where !oldKinds.contains(conflict.kind) {
            guard sent.insert(conflict.kind).inserted else { continue }
            telemetry.record(TelemetryEvent(
                kind: "error",
                code: "conflict_" + conflict.kind,
                attrs: ["source": .token("conflict_scan"), "armed": .bool(new.armed)]
            ))
        }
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

    private func recompute(confirming: Bool = false) {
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
        loopbackStatus = latestHelper?.loopback
        conflicts = latestHelper?.conflicts ?? []
        // A read-back that makes Restore impossible closes an open
        // confirmation; confirming would only send a refused request.
        if restoreNeedsConfirmation && !canRestoreNetwork {
            restoreNeedsConfirmation = false
        }

        let utunUp = !(latestHelper?.tunInterface ?? "").isEmpty
        let armed = latestHelper?.armed == true
        let kernelConnected = latestKernel?.showsConnected == true
            && latestKernel?.tun.interfaceName == latestHelper?.tunInterface
        let guarding = aiLayerMode == AILayerState.guardMode || dnsMode == AILayerState.guardMode
        // A partial read can invalidate protection, but cannot confirm it with a cached peer reply.
        showsConnected = (confirming || showsConnected) && helperAvailability == .ready
            && kernelConnected && armed && helperHeld
            && recoveryAfterRead == nil && !guarding && aiLayerMode != AILayerState.degraded && aiListError == nil
            && helperKernelState != "kernel_failed" && helperLastError != "kernel_reconnect_timeout"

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

        let connectingNow = !showsConnected && (connectInFlight || (!networkUnavailable && latestKernel?.posture == .connecting))
        isConnecting = connectingNow
        isGuarding = !showsConnected && !connectingNow && !isRevoked && !holdUnproved && (
            armed
                || aiLayerMode == AILayerState.guardMode
                || latestKernel?.state == .reconnecting
        )

        guard let kernel = latestKernel else {
            statusLine = Self.noStatusYet
            reasonText = (helper != nil && latestHelper == nil) ? "尚未读取保护服务状态。" : ""
            return
        }
        if kernel.revoked {
            statusLine = kernel.statusLine
            reasonText = "此设备已被撤销。"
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
        reasonText = kernel.state == .connected && utunUp && armed ? ruleSummary : gapReason(utunUp: utunUp, armed: armed)
    }

    private func gapReason(utunUp: Bool, armed: Bool) -> String {
        if latestHelper == nil {
            if helper != nil && helperAvailability == .unknown {
                return "尚未读取保护服务状态。"
            }
            return ""
        }
        var reasons: [String] = []
        if !utunUp {
            reasons.append("保护服务没有看到隧道。")
        }
        if !armed {
            reasons.append("AI 保护未开启。")
        }
        return reasons.joined(separator: " ")
    }

    private func note(_ error: Error) {
        telemetry?.record(Telemetry.errorEvent(error, source: "helper"))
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

    private func makeDocument(now: Date, lastUpdate: UpdateAttempt? = nil) -> DiagnosticsDocument {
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
            lastUpdate: lastUpdate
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
            guard let self, generation == self.pollGeneration else {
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

    /// Rule 6: each helper refusal code maps to one action, named in the
    /// line, with the code kept for support (`HelperErrorCode`).
    public static func refusalMessage(code: String) -> String {
        let action: String
        switch code {
        case HelperErrorCode.unsupportedVersion:
            action = "App 与保护服务的协议版本不一致，请同步更新 Segue。"
        case HelperErrorCode.malformed, HelperErrorCode.internalError:
            action = "保护服务未能处理请求。请导出诊断包。"
        case HelperErrorCode.unauthorized:
            action = "保护服务不接受此 App 的签名。请修复保护服务。"
        case HelperErrorCode.devVerbRefused:
            action = "正式版保护服务不接受此开发命令。"
        case HelperErrorCode.intentWriteFailed:
            action = "未能保存 AI 保护意图，系统状态没有改变。请重试；仍失败时使用「急救恢复网络」。"
        case HelperErrorCode.bundleNotConfigured:
            action = "保护服务缺少配置目录。请修复保护服务。"
        case HelperErrorCode.bundleKernelConfigInvalid, HelperErrorCode.bundlePolicyInvalid,
             HelperErrorCode.bundleTicketInvalid, HelperErrorCode.bundleAIListInvalid:
            action = "配置包无效。请重新同步配置。"
        case HelperErrorCode.bundleWriteFailed:
            action = "配置包写入失败。请重试，仍失败时导出诊断包。"
        case HelperErrorCode.exitInvalid:
            action = "出口名称无效。请换一个出口。"
        case HelperErrorCode.exitSelectFailed:
            action = "内核没有切换出口。请重新连接。"
        case HelperErrorCode.disarmReasonRefused:
            action = "保护服务不接受这个解除原因。"
        case HelperErrorCode.staleGeneration:
            action = "请求已过期，系统状态没有改变。请重试。"
        case HelperErrorCode.releaseFailed:
            action = "已清除 AI 保护意图，但系统规则暂未全部释放，后台正在重试；也可使用「急救恢复网络」。"
        default:
            action = "保护服务拒绝了请求。"
        }
        return "\(action)（\(code)）"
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
                return "无法解析保护服务的回复。请导出诊断包。"
            case let .rejected(code):
                return refusalMessage(code: code)
            case .transport:
                return "无法连接此 Mac 上的保护服务。"
            }
        }
        if let releaseError = error as? ReleaseClientError {
            switch releaseError {
            case .notInstalled:
                return "未安装恢复网络守护进程。请修复保护服务。"
            case .versionMismatch:
                return "恢复网络守护进程的协议版本不同。请更新 Segue。"
            case .unauthorized:
                return "恢复网络守护进程拒绝了此 App。"
            case .malformed:
                return "无法解析恢复网络守护进程的回复。请导出诊断包。"
            case .rejected:
                return "恢复网络守护进程拒绝了请求。请导出诊断包。"
            case .transport:
                return "无法连接此 Mac 上的恢复网络守护进程。"
            }
        }
        guard let error = error as? KernelControlError else {
            return "无法连接此 Mac 上的内核。"
        }
        switch error {
        case .tokenFileUnreadable, .tokenFileInvalid:
            return "无法读取内核控制令牌。"
        case .tokenNotLoopback, .portMismatch:
            return "内核控制地址不是 127.0.0.1。"
        case let .http(status, _) where status == 401:
            return "内核拒绝了控制令牌。"
        case let .http(status, _) where status == 403:
            return "内核拒绝了请求。"
        case .http:
            return "内核未能处理请求。"
        case .undecodableStatus:
            return "无法解析内核状态。"
        case .transport:
            return "无法连接此 Mac 上的内核。"
        }
    }
}
