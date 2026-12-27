import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol

/// Paths written when the menu delivers a verified `/bootstrap` bundle.
public struct HelperBundlePaths: Equatable, Sendable {
    public var configPath: String
    public var aiLockExtraPath: String

    public init(configPath: String, aiLockExtraPath: String) {
        self.configPath = configPath
        self.aiLockExtraPath = aiLockExtraPath
    }

    /// The policy-added list sits next to the intent file, which survives a
    /// build swap. Under `bin/current` (beside the built-in list) it was left
    /// behind in the old build's directory, and the new helper loaded a
    /// narrower anchor while the signed policy and armed intent survived.
    public static func from(helperPaths: HelperPaths) -> HelperBundlePaths {
        let extra = URL(fileURLWithPath: helperPaths.intentPath)
            .deletingLastPathComponent()
            .appendingPathComponent("ai-lock.extra.txt")
            .path
        return HelperBundlePaths(configPath: helperPaths.configPath, aiLockExtraPath: extra)
    }
}

/// Arm, disarm, and status for one helper.
///
/// Arm persists intent, asks the AI layer to install the narrow guard,
/// then starts `segue-kernel` (taking over an orphan left by a dead
/// helper first). Resolver files move to the kernel's DNS port only once
/// the control API reports a connected carrier; a poll loop does that
/// without holding the arm reply. A failed install keeps the intent and
/// reports `last_error`; it does not roll the bit back. While armed the
/// status is never `system`: a missed hold is `degraded`.
///
/// Disarm persists the clear bit, releases the layer (resolver files
/// removed, then the anchor flushed), then stops the kernel: SIGTERM,
/// `stopGrace`, SIGKILL.
///
/// Rules this type keeps (`docs/design/macos.md`, the rebuild plan):
///
/// 1. The `disarm` envelope is the only code here that writes `armed:
///    false`. A crash, a restart, a kernel failure, a bundle install, the
///    watchdog, and a corrupt intent file all leave the stored bit alone.
///    The release daemon's `restore` is the only other writer.
///    The watchdog (`watchdogTick`) may only stop a kernel that has been
///    in `reconnecting` for `reconnectDeadline`, and start a kernel that
///    is down, stopped by it or out of restarts, again after a backoff
///    (`retryDelays`) while intent is armed. It never touches intent or
///    the layer's release.
/// 2. Protection is the anchor and the resolver files, tied to the intent
///    file. A new helper reads the file at start and converges
///    (`reconcileArmedIntent`); no other process hands it anything.
/// 4. Nothing here stores that a state was verified. `currentStatus`
///    reads the kernel and the layer every time it is asked.
/// 5. Every failure is also written, as a stage and an allowlisted reason
///    code, to the helper's last-failure file (`LastFailureStore`).
/// 8. No update state is consulted here. A `status_read`, `arm`, or
///    `disarm` is answered the same while an update runs.
///
/// A kernel crash restarts inside the supervisor's budget; whenever the
/// kernel goes down while the intent is armed, the layer converges to the
/// guard and is never released. Helper start with armed intent re-installs
/// the narrow layer and starts the kernel again. A clear intent on start
/// installs nothing, even if rule files are still around.
public final class HelperSession {
    private let store: IntentStore
    private let kernel: KernelControlling
    private let layer: AILayerController
    private let control: KernelControlClient?
    private let tunnelTimeout: TimeInterval
    private let pollInterval: TimeInterval
    /// `kernel_pause` is refused unless the daemon was started with
    /// `--requirement` or `--paths-root`. Disarm remains the only way a
    /// production helper stops the kernel, and that path releases the layer.
    private let allowDevVerbs: Bool
    private let bundlePaths: HelperBundlePaths?
    private let failures: LastFailureStore?
    private let loopback: LoopbackSettings?
    private let conflicts: NetworkConflictScanner?
    private let reconnectDeadline: TimeInterval
    private let now: () -> Date
    private let lock = NSLock()
    /// Serializes intent/layer/kernel state transitions (`arm`, `disarm`,
    /// `installBundle` restart, `reloadIntentFromDisk`, `convergeTowardTunnel`)
    /// so a background `pollTunnel`, `kernelStateChanged`, or `intentWatch`
    /// tick can never re-arm PF/DNS after `disarm` clears intent.
    private let transitionLock = NSRecursiveLock()
    private var intent: StoredIntent
    private var layerError: String?
    /// Why the kernel is down: the watchdog stopped it, or it spent its
    /// restart budget. Cleared by the next kernel start. Reported as
    /// `last_error` until then.
    private var downError: String?
    /// When the watchdog first saw the kernel in `reconnecting` in this
    /// stretch. Nil whenever the kernel is anything else.
    private var reconnectingSince: Date?
    /// Times in a row the kernel went down; picks the next wait from
    /// `retryDelays`.
    private var kernelStops = 0
    /// When a kernel that is down is started again.
    private var retryAt: Date?
    /// Start of the current connected stretch, for `retryResetAfter`.
    private var connectedSince: Date?
    /// Test seam; nil asks `pathWatch`.
    private let networkUsable: (() -> Bool)?
    private var watchdog: DispatchSourceTimer?
    private var lastDriftRepair: Date?
    /// A Restore cleared the intent file but releasing the layer failed.
    private var releasePending = false
    private var convergingTunnel = false
    /// A bundle write failed halfway: the files may be newer than what the
    /// kernel runs, so the next accepted bundle restarts it. Read and written
    /// under `transitionLock`.
    private var bundleHalfWritten = false
    /// Bumped every time a poll is requested, including when one is already
    /// running. The in-flight loop adopts the new generation and extends
    /// its deadline, so a restart that lands a new control port is not
    /// forgotten when the loop later exits.
    private var convergeGeneration: UInt64 = 0
    private var intentWatch: FileChangeWatch?
    private var pathWatch: NetworkPathWatch?

    /// `reconcileOnInit` is false for the real daemon: it binds the socket
    /// first, then calls `reconcileArmedIntent`. Otherwise a slow (or
    /// failing) anchor load keeps the socket absent for the whole arm.
    /// `tunnelTimeout <= 0` disables the background poll loop (unit tests
    /// drive the convergence by hand).
    public init(
        store: IntentStore,
        kernel: KernelControlling,
        layer: AILayerController,
        control: KernelControlClient? = nil,
        reconcileOnInit: Bool = true,
        tunnelTimeout: TimeInterval = 20,
        pollInterval: TimeInterval = 0.25,
        allowDevVerbs: Bool = false,
        bundlePaths: HelperBundlePaths? = nil,
        failures: LastFailureStore? = nil,
        loopback: LoopbackSettings? = nil,
        conflicts: NetworkConflictScanner? = nil,
        reconnectDeadline: TimeInterval = HelperSession.defaultReconnectDeadline,
        networkUsable: (() -> Bool)? = nil,
        now: @escaping () -> Date = Date.init
    ) {
        self.store = store
        self.kernel = kernel
        self.layer = layer
        self.control = control
        self.tunnelTimeout = tunnelTimeout
        self.pollInterval = pollInterval
        self.allowDevVerbs = allowDevVerbs
        self.bundlePaths = bundlePaths
        self.failures = failures
        self.loopback = loopback
        self.conflicts = conflicts
        self.reconnectDeadline = reconnectDeadline
        self.networkUsable = networkUsable
        self.now = now
        // An unreadable file is a clear bit in memory only. Nothing here
        // writes it back (rule 1); the next explicit arm replaces it.
        do {
            intent = try store.load() ?? .disarmed
        } catch {
            intent = .disarmed
            failures?.record(.intentLoad, .intentUnreadable)
        }
        kernel.onStateChange = { [weak self] in self?.kernelStateChanged() }
        if reconcileOnInit, intent.armed {
            reconcileArmedIntent()
        }
    }

    /// Armed intent re-installs the narrow layer and starts the kernel
    /// again. A clear intent does nothing.
    public func reconcileArmedIntent() {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        guard isArmed() else { return }
        converge { try layer.reconcileOnLaunch() }
        startKernel()
    }

    /// Watch the intent file. The daemon is often started before the file
    /// exists (the matrix writes it after `launchctl bootstrap`), and the
    /// release daemon clears it during Restore without asking; without
    /// this, the only way to notice either was to kill and restart the
    /// helper, which SIGTERMs the kernel. A clear intent is not applied
    /// here beyond adopting Restore's clear — a release still goes through
    /// the disarm envelope. The watch is kqueue-driven: it costs nothing
    /// while the file does not change.
    public func startIntentWatch() {
        lock.lock()
        if intentWatch != nil {
            lock.unlock()
            return
        }
        let watch = FileChangeWatch(path: store.fileURL.path) { [weak self] in
            self?.reloadIntentFromDisk()
        }
        intentWatch = watch
        lock.unlock()
        watch.start()
    }

    /// The kernel's own reconnect deadline (`docs/design/macos.md` §3,
    /// 12 s). The source is `WAIT_DEADLINE` in segue-core's `killswitch.rs`,
    /// which is not in this repo, so the value is copied here and must change
    /// with it. The helper does not carry a second policy: a kernel that has
    /// not recovered by then is stopped, the utun goes away, and ordinary
    /// traffic is direct while the AI layer stays on the guard.
    public static let defaultReconnectDeadline: TimeInterval = 12

    /// How long the kernel stays down after each stop in a row before it is
    /// started again; the last wait repeats. While a kernel
    /// reconnects its utun holds the default route, so each attempt can
    /// stall ordinary traffic for `reconnectDeadline`; the growing wait
    /// bounds that cost. Windows carries the same values
    /// (`RETRY_DELAYS_MS` in `crates/segue-helper`).
    static let retryDelays: [TimeInterval] = [30, 60, 120, 300]

    /// How long a kernel must stay connected before the waits start over. A
    /// path that connects and drops again keeps backing off.
    static let retryResetAfter: TimeInterval = 60

    /// A tick that arrives this much later than `interval` means the timer
    /// did not run: the Mac slept. The wall clock ran through the sleep, so
    /// the reconnect window would otherwise expire on the first tick after
    /// wake, before the network is back.
    static let wakeGap: TimeInterval = 5

    /// Poll the kernel's carrier state for the watchdog. `interval <= 0`
    /// does not start it.
    public func startWatchdog(interval: TimeInterval = 1) {
        guard interval > 0 else { return }
        lock.lock()
        if watchdog != nil {
            lock.unlock()
            return
        }
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        watchdog = timer
        lock.unlock()
        // Leeway lets the system batch this wakeup with others; the 12 s
        // deadline does not need sub-second precision.
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(250))
        // The real clock, not `now`: tests drive `now` by hand.
        var lastTick = Date()
        timer.setEventHandler { [weak self] in
            let tick = Date()
            if tick.timeIntervalSince(lastTick) > interval + Self.wakeGap {
                self?.systemDidWake()
            }
            lastTick = tick
            self?.watchdogTick()
            self?.repairDriftTick()
        }
        timer.resume()
    }

    /// One watchdog pass. While the kernel is `reconnecting` it asks it to
    /// connect. Beyond that it can do two things: `kernel.stop()` on a kernel
    /// that stayed `reconnecting` for `reconnectDeadline`, and start that
    /// kernel again once its backoff ends. It does not write the intent file and does not release the layer; with the
    /// utun gone the layer converges to the guard like any other kernel
    /// stop. The supervisor's stop flag keeps it from restarting the
    /// kernel; the end of the backoff, or before that an explicit connect,
    /// wake, or network change (`networkMayHaveRecovered`), starts a fresh
    /// one.
    func watchdogTick() {
        if retryStoppedKernel() { return }
        let carrier = kernel.snapshot().carrierState
        lock.lock()
        if carrier == "connected" {
            let since = connectedSince ?? now()
            connectedSince = since
            if now().timeIntervalSince(since) >= Self.retryResetAfter { kernelStops = 0 }
        } else {
            connectedSince = nil
        }
        guard carrier == "reconnecting" else {
            reconnectingSince = nil
            lock.unlock()
            return
        }
        let since = reconnectingSince ?? now()
        reconnectingSince = since
        let expired = now().timeIntervalSince(since) >= reconnectDeadline
        if expired { reconnectingSince = nil }
        // The poll after a start already asks on every pass.
        let ask = intent.armed && !convergingTunnel
        lock.unlock()
        guard expired else {
            // As the Windows service: ask on every tick until connected, or
            // the kernel waits for traffic that the AI layer keeps away.
            if ask { control?.connect() }
            return
        }
        transitionLock.lock()
        defer { transitionLock.unlock() }
        kernel.stop()
        lock.lock()
        noteKernelDownLocked(HelperStatusError.kernelReconnectTimeout)
        lock.unlock()
        failures?.record(.watchdog, .kernelReconnectTimeout)
        convergeTowardTunnel()
    }

    /// Caller holds `lock`.
    private func noteKernelDownLocked(_ error: String) {
        downError = error
        retryAt = now().addingTimeInterval(
            Self.retryDelays[min(kernelStops, Self.retryDelays.count - 1)]
        )
        kernelStops += 1
    }

    /// Start a kernel that is down once its backoff ends. Without a
    /// usable network it stays due: a kernel started then only crashes, and
    /// the spent restart budget would outlast the outage. True when this
    /// pass tried a start.
    private func retryStoppedKernel() -> Bool {
        func due() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard intent.armed, downError != nil, let retryAt else { return false }
            return now() >= retryAt
        }
        lock.lock()
        let path = pathWatch
        lock.unlock()
        guard due(), networkUsable?() ?? path?.isUsable ?? true else { return false }
        transitionLock.lock()
        defer { transitionLock.unlock() }
        // A disconnect or connect may have finished while this waited.
        guard due() else { return false }
        if !startKernel(keepingBackoff: true) {
            lock.lock()
            noteKernelDownLocked(HelperStatusError.kernelReconnectTimeout)
            lock.unlock()
        }
        return true
    }

    /// The network may be usable again: the Mac woke, or the network path
    /// came back or moved to another interface or address. A kernel still
    /// reconnecting gets a fresh `reconnectDeadline`, since its window ran
    /// through the sleep or the dead network. A kernel that is down is
    /// started again, so nobody has to press Connect. Intent and the
    /// layer are untouched (rule 1): the guard holds while the kernel comes
    /// back up, as on any start.
    /// The Mac woke from sleep (the watchdog saw a gap in its ticks). The
    /// kernel hears it at once with `POST /v1/wake`; then the usual
    /// recovery path runs.
    public func systemDidWake() {
        control?.wake()
        networkMayHaveRecovered()
    }

    public func networkMayHaveRecovered() {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        lock.lock()
        reconnectingSince = nil
        kernelStops = 0
        let restart = intent.armed && downError != nil
        lock.unlock()
        guard restart else { return }
        startKernel()
    }

    /// Call `networkMayHaveRecovered` when the network path comes back or
    /// changes (`NetworkPathWatch`).
    public func startNetworkPathWatch() {
        lock.lock()
        if pathWatch != nil {
            lock.unlock()
            return
        }
        let watch = NetworkPathWatch { [weak self] in
            self?.networkMayHaveRecovered()
        }
        pathWatch = watch
        lock.unlock()
        watch.start()
    }

    /// How often the watchdog timer re-converges an armed layer on its
    /// own. Without it, a flushed anchor or a deleted resolver file was only
    /// repaired when a client happened to read status.
    static let driftRepairInterval: TimeInterval = 5

    /// One drift pass: while armed, converge at most every
    /// `driftRepairInterval`. The converge itself re-proves the live anchor
    /// once its cache expires, and the resolver files every time.
    func repairDriftTick() {
        lock.lock()
        let due = (intent.armed || releasePending)
            && now().timeIntervalSince(lastDriftRepair ?? .distantPast) >= Self.driftRepairInterval
        if due { lastDriftRepair = now() }
        lock.unlock()
        guard due else { return }
        transitionLock.lock()
        retryPendingReleaseLocked()
        transitionLock.unlock()
        convergeTowardTunnel()
    }

    deinit {
        intentWatch?.cancel()
        pathWatch?.cancel()
        watchdog?.cancel()
    }

    public func handle(_ envelope: HelperEnvelope) throws -> HelperEnvelope {
        var rescanConflicts = false
        switch envelope.kind {
        case .arm:
            guard let arm = envelope.arm else { throw HelperProtocolError.malformed }
            transitionLock.lock()
            defer { transitionLock.unlock() }
            // An arm always moves the generation forward, so a disarm that
            // was computed before it carries a lower generation and is stale.
            lock.lock()
            let stored = intent.generation
            lock.unlock()
            if let refusal = rememberOrRefuse(StoredIntent(
                armed: true,
                generation: max(arm.generation, stored &+ 1),
                name: arm.intent.rawValue
            )) {
                return refusal
            }
            lock.lock()
            releasePending = false
            lock.unlock()
            converge { try layer.arm() }
            startKernel()
            rescanConflicts = true
        case .disarm:
            guard let disarm = envelope.disarm else { throw HelperProtocolError.malformed }
            // Quitting the app keeps the hold (design §1, "App quit"). A
            // `quit` disarm comes only from an older client; refuse it.
            if disarm.intent == .quit {
                return HelperEnvelope.failure(
                    code: HelperErrorCode.disarmReasonRefused,
                    message: "quit does not release the AI lock"
                )
            }
            transitionLock.lock()
            defer { transitionLock.unlock() }
            lock.lock()
            let current = intent
            lock.unlock()
            // A disarm issued before a newer arm landed must not undo it.
            // The client sends the generation it saw armed; every arm moves
            // the stored generation past the previous one, so an older
            // disarm is refused. The client re-reads status and retries.
            if current.armed, disarm.generation < current.generation {
                return HelperEnvelope.failure(
                    code: HelperErrorCode.staleGeneration,
                    message: "disarm generation \(disarm.generation) is older than \(current.generation)"
                )
            }
            // The one place the bit is cleared (rule 1). A write that
            // fails refuses the request and releases nothing.
            if current.armed, let refusal = rememberOrRefuse(StoredIntent(
                armed: false,
                generation: disarm.generation,
                name: disarm.intent.rawValue
            )) {
                return refusal
            }
            lock.lock()
            releasePending = true
            lock.unlock()
            // Layer first: resolver files removed before the anchor
            // flushes, then the tunnel it was protecting goes away. A
            // release that fails stays pending (the drift timer retries it)
            // and the caller gets an error, not a status, so Restore can
            // fall back to the release daemon.
            retryPendingReleaseLocked()
            kernel.stop()
            lock.lock()
            let stillPending = releasePending
            lock.unlock()
            if stillPending {
                return HelperEnvelope.failure(
                    code: HelperErrorCode.releaseFailed,
                    message: "intent is clear but the AI layer could not be released yet"
                )
            }
        case .kernelPause:
            // Dev verb. `stop` sets the supervisor's stop flag, so this
            // clean exit is not restarted. The layer stays armed and
            // converges to the guard (no utun, resolver on the guard port).
            // Disarm is the wrong tool: it releases the anchor and the files.
            guard allowDevVerbs else {
                return HelperEnvelope.failure(
                    code: HelperErrorCode.devVerbRefused,
                    message: "kernel_pause requires --requirement or --paths-root"
                )
            }
            kernel.stop()
            if isArmed() {
                convergeTowardTunnel()
            }
        case .statusRead:
            if isArmed() {
                convergeTowardTunnel()
            }
        case .installBundle:
            guard let req = envelope.installBundle else { throw HelperProtocolError.malformed }
            transitionLock.lock()
            defer { transitionLock.unlock() }
            let ticketOnly = !bundleHalfWritten && kernelFilesMatch(req)
            if let rejection = validateAndInstallBundle(req) {
                if rejection.error?.code == HelperErrorCode.bundleWriteFailed {
                    bundleHalfWritten = true
                }
                return rejection
            }
            bundleHalfWritten = false
            if isArmed() {
                // Keep the AI lock held across bundle rotation and reload the
                // updated extra AI list. A renewed ticket alone goes into the
                // running kernel; anything else, or a kernel that does not
                // take it, restarts it, which cuts every connection.
                converge { try layer.arm() }
                if !(ticketOnly && control?.renewTicket() == true) {
                    kernel.stop()
                    startKernel()
                }
            }
        case .selectExit:
            guard let req = envelope.selectExit else { throw HelperProtocolError.malformed }
            guard Self.isValidExitName(req.exit) else {
                return HelperEnvelope.failure(
                    code: HelperErrorCode.exitInvalid,
                    message: "invalid exit name"
                )
            }
            guard let updatedJSON = control?.selectExit(req.exit) else {
                return HelperEnvelope.failure(
                    code: HelperErrorCode.exitSelectFailed,
                    message: "could not switch exit"
                )
            }
            if isArmed() {
                convergeTowardTunnel()
            }
            return HelperEnvelope.status(currentStatus(overrideKernelStatusJSON: updatedJSON))
        case .clearBrokenLoopback:
            _ = loopback?.clearBroken()
        case .status, .error:
            throw HelperProtocolError.malformed
        }
        if rescanConflicts {
            // Scan fresh on every arm, so a takeover that started since the
            // last read-back is named in this reply. Only after the lock is
            // installed and the transition lock is released: `lsof` and
            // `networksetup` can hang, and that must never hold the lock
            // back or block a disarm.
            _ = conflicts?.scan(
                loopback: loopback?.currentStatus(forceRefresh: true),
                ownTun: kernel.snapshotWithStatusJSON().snapshot.tunInterface,
                forceRefresh: true
            )
        }
        return HelperEnvelope.status(currentStatus())
    }

    private static func isValidExitName(_ raw: String) -> Bool {
        guard raw == "auto" || (1...32).contains(raw.count) else { return false }
        return raw.unicodeScalars.allSatisfy { s in
            (s.value >= 0x61 && s.value <= 0x7a) ||
                (s.value >= 0x30 && s.value <= 0x39) ||
                s == "-"
        }
    }

    // MARK: - bundle install

    /// Whether the files the kernel reads only at a start already hold this
    /// bundle, so that at most the device ticket is new.
    private func kernelFilesMatch(_ req: InstallBundleRequest) -> Bool {
        guard let bundlePaths else { return false }
        let policyPath = URL(fileURLWithPath: bundlePaths.configPath)
            .deletingLastPathComponent().appendingPathComponent("policy.bundle").path
        return [
            (bundlePaths.configPath, req.kernelConfigJSON),
            (policyPath, req.policyBundleJSON),
            (bundlePaths.aiLockExtraPath, req.aiLockExtraText),
        ].allSatisfy { FileManager.default.contents(atPath: $0.0) == Data($0.1.utf8) }
    }

    private func validateAndInstallBundle(_ req: InstallBundleRequest) -> HelperEnvelope? {
        guard let bundlePaths else {
            return HelperEnvelope.failure(
                code: HelperErrorCode.bundleNotConfigured,
                message: "bundle installation is not configured"
            )
        }
        let maxKernelConfigBytes = 2 * 1024 * 1024
        let maxPolicyBundleBytes = 8 * 1024 * 1024
        let maxTicketBytes = 2048

        let kernelData = Data(req.kernelConfigJSON.utf8)
        guard !kernelData.isEmpty, kernelData.count <= maxKernelConfigBytes,
              (try? JSONSerialization.jsonObject(with: kernelData)) as? [String: Any] != nil
        else {
            return HelperEnvelope.failure(
                code: HelperErrorCode.bundleKernelConfigInvalid,
                message: "kernel config is not a valid JSON object"
            )
        }

        let policyData = Data(req.policyBundleJSON.utf8)
        guard !policyData.isEmpty, policyData.count <= maxPolicyBundleBytes,
              (try? JSONSerialization.jsonObject(with: policyData)) as? [String: Any] != nil
        else {
            return HelperEnvelope.failure(
                code: HelperErrorCode.bundlePolicyInvalid,
                message: "policy bundle is not a valid JSON object"
            )
        }

        let ticketBytes = req.deviceTicket.utf8.count
        let ticketValid = !req.deviceTicket.isEmpty &&
            ticketBytes <= maxTicketBytes &&
            req.deviceTicket.hasPrefix("SGT1.") &&
            req.deviceTicket.unicodeScalars.allSatisfy { $0.value >= 0x21 && $0.value <= 0x7e }
        guard ticketValid else {
            return HelperEnvelope.failure(
                code: HelperErrorCode.bundleTicketInvalid,
                message: "device ticket is invalid"
            )
        }

        do {
            _ = try AILockList.parse(req.aiLockExtraText)
        } catch {
            return HelperEnvelope.failure(
                code: HelperErrorCode.bundleAIListInvalid,
                message: "ai lock extra list is malformed"
            )
        }

        let configURL = URL(fileURLWithPath: bundlePaths.configPath)
        let configDir = configURL.deletingLastPathComponent()
        let extraURL = URL(fileURLWithPath: bundlePaths.aiLockExtraPath)
        let extraDir = extraURL.deletingLastPathComponent()

        do {
            let fm = FileManager.default
            try fm.createDirectory(at: configDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: extraDir, withIntermediateDirectories: true)

            try Self.writeAtomic(
                path: configDir.appendingPathComponent("policy.bundle").path,
                data: policyData,
                mode: 0o644
            )
            try Self.writeAtomic(
                path: configDir.appendingPathComponent("device.ticket").path,
                data: Data(req.deviceTicket.utf8),
                mode: 0o600
            )
            try Self.writeAtomic(
                path: configURL.path,
                data: kernelData,
                mode: 0o600
            )
            try Self.writeAtomic(
                path: extraURL.path,
                data: Data(req.aiLockExtraText.utf8),
                mode: 0o644
            )
        } catch {
            failures?.record(.bundleInstall, .ioFailed)
            return HelperEnvelope.failure(
                code: HelperErrorCode.bundleWriteFailed,
                message: "bundle files could not be written"
            )
        }
        return nil
    }

    private static func writeAtomic(path: String, data: Data, mode: mode_t) throws {
        let tmp = "\(path).tmp.\(UUID().uuidString)"
        let fd = tmp.withCString { cPath in
            Darwin.open(cPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode)
        }
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var closed = false
        defer {
            if !closed {
                _ = Darwin.close(fd)
                _ = tmp.withCString { Darwin.unlink($0) }
            }
        }
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                written += n
            }
        }
        if Darwin.fchmod(fd, mode) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        if Darwin.fsync(fd) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        if Darwin.close(fd) != 0 {
            closed = true
            _ = tmp.withCString { Darwin.unlink($0) }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        closed = true
        if path.withCString({ dst in tmp.withCString { src in Darwin.rename(src, dst) } }) != 0 {
            let err = Int(errno)
            _ = tmp.withCString { Darwin.unlink($0) }
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }
    }

    // MARK: - kernel convergence

    /// Best-effort start (an existing child is left alone; an orphan from
    /// a dead helper is taken over first), one converge now — a kernel
    /// that already answers the control API is switched to immediately —
    /// then the background poll that follows a just-started kernel to
    /// "connected with a utun". False when the start itself failed. Only a
    /// watchdog retry keeps its backoff; any other start begins it afresh.
    @discardableResult
    private func startKernel(keepingBackoff: Bool = false) -> Bool {
        lock.lock()
        downError = nil
        reconnectingSince = nil
        retryAt = nil
        connectedSince = nil
        if !keepingBackoff { kernelStops = 0 }
        lock.unlock()
        var started = true
        do {
            try kernel.start()
        } catch {
            started = false
            failures?.record(.kernelStart, .kernelStartFailed)
        }
        convergeTowardTunnel()
        scheduleTunnelConvergence()
        return started
    }

    /// Converge the layer to what the kernel reports right now: resolver
    /// files at the kernel's loopback DNS port while a carrier is connected
    /// and that port is published, the guard port in every other state.
    /// Never called with a clear intent — a release only ever follows the
    /// disarm envelope.
    private func convergeTowardTunnel() {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        guard isArmed() else { return }
        converge { try layer.kernelChanged() }
    }

    /// The start returns before the kernel has a carrier. Poll until
    /// `GET /v1/status` reports a connected carrier with a utun, and
    /// `POST /v1/connect` on every pass that is not there yet. One shot
    /// at the start is not enough: the token file is written after the
    /// kernel binds, so the first call often finds no `control.json`,
    /// and a restart replaces that file with a new port and token. The
    /// control client re-reads the file on every call. The loop gives up
    /// after `tunnelTimeout` (extended when a restart arrives mid-poll)
    /// and leaves the guard in place.
    private func scheduleTunnelConvergence() {
        guard tunnelTimeout > 0 else { return }
        lock.lock()
        convergeGeneration &+= 1
        if convergingTunnel {
            lock.unlock()
            return
        }
        convergingTunnel = true
        lock.unlock()
        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.pollTunnel()
        }
    }

    private func pollTunnel() {
        var deadline = Date().addingTimeInterval(tunnelTimeout)
        var generation = currentConvergeGeneration()
        while Date() < deadline {
            let now = currentConvergeGeneration()
            if now != generation {
                // A restart asked for another poll while this one was
                // in flight. The previous "up" belonged to the dead
                // process; give the new control port a full window.
                generation = now
                deadline = Date().addingTimeInterval(tunnelTimeout)
            }
            let snap = kernel.snapshot()
            // `dnsAddress` is published only for a connected carrier,
            // so both set is the kernel's own "tunnel up".
            if snap.tunInterface != nil, snap.dnsAddress != nil,
               currentConvergeGeneration() == generation {
                break
            }
            control?.connect()
            convergeTowardTunnel()
            Thread.sleep(forTimeInterval: pollInterval)
        }
        lock.lock()
        let missed = convergeGeneration != generation
        convergingTunnel = false
        lock.unlock()
        if missed {
            scheduleTunnelConvergence()
        }
    }

    private func currentConvergeGeneration() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return convergeGeneration
    }

    /// An intent file written after start. Armed and different from what
    /// we already applied: persist it (no-op when the bytes match), install
    /// the layer, and start the kernel. `start` leaves a live child alone.
    private func reloadIntentFromDisk() {
        transitionLock.lock()
        defer { transitionLock.unlock() }
        if adoptClearedIntentLocked() { return }
        guard let loaded = try? store.load(), loaded.armed else { return }
        lock.lock()
        let previous = intent
        lock.unlock()
        guard loaded != previous else { return }
        do {
            try remember(loaded)
        } catch {
            return
        }
        converge { try layer.arm() }
        startKernel()
    }

    /// The supervisor's exit report: crash, clean stop, or budget
    /// exhaustion. While the intent is armed the layer never releases; it
    /// converges to what the kernel reports now (the guard, while the
    /// kernel is down or coming back) and the poll loop keeps watching a
    /// restarted kernel. A kernel that spent its budget is started again
    /// after the watchdog's backoff, or when the network may have recovered:
    /// one started before the network is up exits at once.
    private func kernelStateChanged() {
        noteKernelFailure()
        // A kernel exit while paused is how Restore looks from here: the
        // release daemon stopped the kernel and cleared the intent file.
        // Re-arming from the in-memory bit would undo it.
        if adoptClearedIntent() { return }
        guard isArmed() else { return }
        convergeTowardTunnel()
        scheduleTunnelConvergence()
    }

    private func noteKernelFailure() {
        // A connect that starts a new kernel holds this lock, so the state
        // read here is still the kernel's when the wait is set.
        transitionLock.lock()
        defer { transitionLock.unlock() }
        guard kernel.snapshot().state == "kernel_failed" else { return }
        failures?.record(.kernelRun, .kernelFailed)
        lock.lock()
        noteKernelDownLocked(HelperStatusError.kernelFailed)
        lock.unlock()
    }

    /// The release daemon is the other writer of the intent file: Restore
    /// clears it without asking the helper. When the file now says clear and
    /// memory says armed, take the file's word: release the layer (a no-op
    /// on what Restore already removed) and stop the kernel. The file is not
    /// rewritten. Returns true when it adopted a clear.
    @discardableResult
    private func adoptClearedIntent() -> Bool {
        // Cheap check first. Then `try`: this runs on the kernel's exit
        // thread, and a transition holding the lock may be waiting for that
        // very exit (disarm's `kernel.stop`). That transition settles the
        // intent itself.
        guard isArmed(), let loaded = try? store.load(), !loaded.armed else { return false }
        guard transitionLock.try() else { return false }
        defer { transitionLock.unlock() }
        return adoptClearedIntentLocked()
    }

    /// Caller holds `transitionLock`.
    /// Memory goes clear first so no converge path can re-arm, then the
    /// kernel stops and the layer is released. A release that fails is
    /// retried by the drift timer until it succeeds or intent is armed again.
    private func adoptClearedIntentLocked() -> Bool {
        guard isArmed(), let loaded = try? store.load(), !loaded.armed else { return false }
        lock.lock()
        intent = loaded
        releasePending = true
        lock.unlock()
        kernel.stop()
        retryPendingReleaseLocked()
        return true
    }

    /// Caller holds `transitionLock`.
    private func retryPendingReleaseLocked() {
        lock.lock()
        let pending = releasePending && !intent.armed
        lock.unlock()
        guard pending else { return }
        converge {
            try layer.disarm()
            lock.lock()
            releasePending = false
            lock.unlock()
        }
    }

    // MARK: - state

    private func converge(_ body: () throws -> Void) {
        do {
            try body()
            setLayerError(nil)
        } catch {
            let code = AILayerError.code(of: error)
            setLayerError(code)
            // A list file that will not parse is its own reason; the
            // layer reports it as a generic `io_failed`.
            failures?.record(
                .converge,
                layer.listError() != nil ? .aiListInvalid : FailureReason(layerCode: code)
            )
        }
    }

    /// Persist an intent, or answer with the refusal for a write that did
    /// not land. A refused request changed nothing: the in-memory intent is
    /// only replaced after the save succeeds.
    private func rememberOrRefuse(_ updated: StoredIntent) -> HelperEnvelope? {
        do {
            try remember(updated)
            return nil
        } catch {
            failures?.record(.intentWrite, .intentWriteFailed)
            return HelperEnvelope.failure(
                code: HelperErrorCode.intentWriteFailed,
                message: "intent could not be saved; nothing changed"
            )
        }
    }

    private func remember(_ updated: StoredIntent) throws {
        try store.save(updated)
        lock.lock()
        intent = updated
        lock.unlock()
    }

    private func isArmed() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return intent.armed
    }

    private func setLayerError(_ message: String?) {
        lock.lock()
        layerError = message
        lock.unlock()
    }

    private func currentStatus(overrideKernelStatusJSON: String? = nil) -> HelperStatus {
        lock.lock()
        let intent = self.intent
        let layerError = self.layerError ?? self.downError
        lock.unlock()
        // One `/v1/status` read feeds both the snapshot fields and the raw
        // body proxied to the menu, instead of two requests for the same
        // bytes. An armed intent without a body still falls back to a
        // standalone read for older supervisors/clients.
        let readback = kernel.snapshotWithStatusJSON()
        let kernelSnap = readback.snapshot
        let kernelJSON = overrideKernelStatusJSON
            ?? readback.statusJSON
            ?? (intent.armed ? control?.readStatusJSON() : nil)
        let observed = (try? layer.observe()) ?? .unknown
        let lastError = layerError
            ?? (kernelSnap.state == "kernel_failed" ? HelperStatusError.kernelFailed : nil)
        // Held means both layers: names on Segue's ports and the anchor
        // blocking every listed CIDR. One of the two is degraded.
        let held = intent.armed && observed.anchorLoaded && observed.namesHeld
        // Armed and not actually held is degraded, never system. A write
        // that never landed, or an observe that could not run, must not
        // look like ordinary DNS.
        var aiLayer = observed.aiLayer
        var dnsMode = observed.dnsMode
        if intent.armed && (aiLayer == AILayerState.system || dnsMode == AILayerState.system) {
            aiLayer = AILayerState.degraded
            if dnsMode == AILayerState.system {
                dnsMode = AILayerState.guardMode
            }
        }
        let loopbackStatus = loopback?.currentStatus()
        return HelperStatus(
            armed: intent.armed,
            generation: intent.generation,
            held: held,
            tunInterface: kernelSnap.tunInterface,
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: observed.dnsReadback),
            lastError: lastError,
            aiLayer: aiLayer,
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(
                state: kernelSnap.state,
                pid: kernelSnap.pid,
                lastExit: kernelSnap.lastExit,
                lastStderr: kernelSnap.lastStderr
            ),
            anchorLoaded: observed.anchorLoaded,
            resolverFilesPresent: observed.resolverFilesPresent,
            guardListening: observed.guardListening,
            dnsMode: dnsMode,
            aiListError: intent.armed ? layer.listError() : nil,
            kernelStatusJSON: kernelJSON,
            loopback: loopbackStatus,
            conflicts: conflicts?.scan(loopback: loopbackStatus, ownTun: kernelSnap.tunInterface)
        )
    }
}
