import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol
import XCTest

@testable import SegueHelperCore

/// One helper session with the kernel's collaborators faked: the process
/// launcher, the control API, and the system commands. Drives HelperSession
/// directly (the socket path is covered by HelperSocketServerTests).
final class KernelRig {
    let directory: URL
    let commands: RecordingSystemCommands
    let launcher: FakeLauncher
    let control: FakeControlClient
    let supervisor: KernelSupervisor
    let session: HelperSession
    let intentURL: URL
    let configURL: URL

    /// The kernel DNS listen address written into the fake kernel.json.
    /// Resolver files name this port; per-service DNS is not rewritten.
    static let kernelDNS = "127.0.0.1:53"

    init(
        armedIntent: Bool = false,
        restartLimit: Int = 10,
        dnsListen: String? = KernelRig.kernelDNS,
        externalProbe: @escaping (Int32, String) -> Bool = { _, _ in false },
        intentPath: String = "ai-lock.intent",
        failures: LastFailureStore? = nil,
        reconnectDeadline: TimeInterval = HelperSession.defaultReconnectDeadline,
        networkUsable: (() -> Bool)? = nil,
        now: @escaping () -> Date = Date.init
    ) throws {
        let directory = try temporaryDirectory("segue-kernel-rig")
        let intentURL = directory.appendingPathComponent(intentPath)
        let configURL = directory.appendingPathComponent("kernel.json")
        if let dnsListen {
            let config: [String: Any] = ["dns": ["listen": dnsListen]]
            try JSONSerialization.data(withJSONObject: config).write(to: configURL)
        }
        if armedIntent {
            try IntentStore(fileURL: intentURL).save(
                StoredIntent(armed: true, generation: 1, name: "user_connect")
            )
        }
        let commands = RecordingSystemCommands()
        let launcher = FakeLauncher()
        let control = FakeControlClient()
        let stateDir = directory.appendingPathComponent("kernel").path
        try FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)
        let supervisor = KernelSupervisor(
            kernelPath: "/bin/segue-kernel",
            configPath: configURL.path,
            stateDir: stateDir,
            launcher: launcher,
            logPath: directory.appendingPathComponent("kernel.log").path,
            control: control,
            restartLimit: restartLimit,
            stopGrace: 0.2,
            externalProbe: externalProbe
        )
        let layer = AILayerController(
            commands: commands,
            kernel: supervisor,
            list: AILockList(
                suffixes: ["example.com"],
                cidrs: [try CIDR(parsing: "192.0.2.0/24")]
            ),
            paths: AILayerPaths(
                resolverDirectory: directory.appendingPathComponent("resolver").path,
                guardAddress: "127.0.0.1",
                guardPort: AILayerPaths.defaultGuardPort
            ),
            now: now
        )
        // No background loop: every convergence below is driven by hand.
        let session = HelperSession(
            store: IntentStore(fileURL: intentURL),
            kernel: supervisor,
            layer: layer,
            control: control,
            reconcileOnInit: true,
            tunnelTimeout: 0,
            failures: failures,
            reconnectDeadline: reconnectDeadline,
            networkUsable: networkUsable,
            now: now
        )
        self.directory = directory
        self.commands = commands
        self.launcher = launcher
        self.control = control
        self.supervisor = supervisor
        self.session = session
        self.intentURL = intentURL
        self.configURL = configURL
    }

    var pidFile: String { supervisor.stateDir + "/kernel.pid" }

    func armEnvelope(generation: UInt64 = 4) throws -> HelperEnvelope {
        try HelperEnvelope.arm(ArmIntent(
            generation: generation,
            anchorRevision: 1,
            manifestDigest: "abc",
            egress: [],
            exitIfaces: [],
            strict: false,
            evidence: ArmEvidence(policyVersion: nil, posture: "off")
        ))
    }

    func disarmEnvelope(generation: UInt64 = 4) throws -> HelperEnvelope {
        try HelperEnvelope.disarm(DisarmIntent(generation: generation, intent: .userDisconnect))
    }

    /// The system DNS servers, as the fake networksetup holds them.
    func serviceServers() -> [[String]] {
        commands.services.map(\.servers)
    }

    func resolverText() -> String? {
        commands.files[directory.appendingPathComponent("resolver/example.com").path]
    }

    func resolverFilePresent() -> Bool {
        resolverText() != nil
    }
}

final class HelperSessionKernelTests: XCTestCase {
    // MARK: arm

    /// Restore with the helper paused: the release daemon clears the intent
    /// file and the layer, and stops the kernel. When the helper sees that
    /// exit it must not put the guard back from its in-memory armed bit.
    func testKernelExitAfterReleaseRestoreDoesNotReArm() throws {
        let rig = try KernelRig()
        _ = try rig.session.handle(rig.armEnvelope())
        XCTAssertTrue(rig.resolverFilePresent())
        // What segue-release does.
        try IntentStore(fileURL: rig.intentURL).save(.disarmed)
        try rig.commands.removeFile(rig.directory.appendingPathComponent("resolver/example.com").path)
        rig.commands.seedAnchor(nil)
        // segue-release SIGTERMs it: a clean stop, not a crash restart.
        rig.launcher.latest.finish(.signal(SIGTERM))

        XCTAssertFalse(rig.resolverFilePresent())
        XCTAssertNil(rig.commands.anchorRules)
        XCTAssertEqual(rig.launcher.procs.count, 1, "no kernel restart")
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, false)
        let status = try XCTUnwrap(try rig.session.handle(
            JSONDecoder().decode(HelperEnvelope.self, from: Data(#"{"version":1,"kind":"status_read"}"#.utf8))
        ).status)
        XCTAssertFalse(status.armed)
    }

    func testQuitDisarmIsRefused() throws {
        let rig = try KernelRig()
        _ = try rig.session.handle(rig.armEnvelope())
        let reply = try rig.session.handle(
            HelperEnvelope.disarm(DisarmIntent(generation: 5, intent: .quit))
        )
        XCTAssertEqual(reply.error?.code, HelperErrorCode.disarmReasonRefused)
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, true)
        XCTAssertTrue(rig.resolverFilePresent())
    }

    func testArmStartsTheKernelThenConvergesToTheTunnel() throws {
        let rig = try KernelRig()
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
        let reply = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(rig.launcher.procs.count, 1, "arm starts the kernel")
        XCTAssertEqual(rig.supervisor.snapshot().pid, rig.launcher.latest.pid)
        XCTAssertEqual(rig.supervisor.snapshot().tunInterface, "utun4")
        XCTAssertEqual(rig.supervisor.snapshot().dnsAddress, KernelRig.kernelDNS)
        XCTAssertEqual(reply.status?.kernel?.state, "running")
        XCTAssertEqual(reply.status?.kernel?.pid, rig.launcher.latest.pid)
        XCTAssertEqual(reply.status?.kernel?.lastExit, nil)
        XCTAssertEqual(reply.status?.tunInterface, "utun4")
        // Connected: resolver files name the kernel port. System DNS is
        // left alone, so other names keep their servers.
        XCTAssertEqual(rig.serviceServers(), [["192.0.2.1"], []])
        XCTAssertTrue(rig.resolverFilePresent())
        XCTAssertEqual(rig.resolverText(), "# managed by segue.ailock\nnameserver 127.0.0.1\nport 53\n")
        XCTAssertEqual(reply.status?.dnsMode, AILayerState.kernel)
        XCTAssertEqual(reply.status?.aiLayer, AILayerState.tunnel)
        XCTAssertEqual(reply.status?.resolverFilesPresent, true)
    }

    func testArmHoldsTheGuardWhileTheCarrierComesUp() throws {
        let rig = try KernelRig()
        rig.control.status = KernelControlStatus(state: "reconnecting")
        _ = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(rig.launcher.procs.count, 1)
        XCTAssertTrue(rig.resolverFilePresent(), "names are held before the carrier is up")
        XCTAssertEqual(rig.resolverText(), "# managed by segue.ailock\nnameserver 127.0.0.1\nport 5354\n")
        XCTAssertEqual(rig.serviceServers(), [["192.0.2.1"], []])
        // A utun is open but the carrier is not connected: still the guard.
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun5")
        _ = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertEqual(rig.resolverText(), "# managed by segue.ailock\nnameserver 127.0.0.1\nport 5354\n")
        XCTAssertNil(rig.supervisor.snapshot().dnsAddress)
        // Connected: the next converge replaces the files with the kernel port.
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun5", routes: "installed"
        )
        _ = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertEqual(rig.serviceServers(), [["192.0.2.1"], []])
        XCTAssertEqual(rig.resolverText(), "# managed by segue.ailock\nnameserver 127.0.0.1\nport 53\n")
        XCTAssertFalse(rig.commands.invocations.contains { $0.hasPrefix("remove ") && $0.contains("/resolver/") })
    }

    func testArmWithANonStandardPortWritesThatPort() throws {
        // Port 15353 cannot be a networksetup server. The resolver file
        // carries it; system DNS stays put.
        let rig = try KernelRig(dnsListen: "127.0.0.1:15353")
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
        let reply = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(rig.resolverText(), "# managed by segue.ailock\nnameserver 127.0.0.1\nport 15353\n")
        XCTAssertEqual(rig.serviceServers(), [["192.0.2.1"], []])
        XCTAssertEqual(reply.status?.dnsMode, AILayerState.kernel)
        XCTAssertEqual(reply.status?.aiLayer, AILayerState.tunnel)
    }

    func testArmWithoutAPublishedDNSAddressStaysOnTheGuard() throws {
        let rig = try KernelRig(dnsListen: nil)
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
        let reply = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(rig.resolverText(), "# managed by segue.ailock\nnameserver 127.0.0.1\nport 5354\n")
        XCTAssertEqual(reply.status?.dnsMode, AILayerState.guardMode)
        XCTAssertEqual(reply.status?.aiLayer, AILayerState.guardMode)
        XCTAssertNotEqual(reply.status?.aiLayer, AILayerState.system)
    }

    // MARK: disarm

    func testDisarmReleasesTheLayerBeforeTheKernelStops() throws {
        let rig = try KernelRig()
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
        _ = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(rig.serviceServers(), [["192.0.2.1"], []])
        // By SIGTERM the resolver files are gone. System DNS was never rewritten.
        var serversAtSignal: [[[String]]] = []
        var filesAtSignal: [Bool] = []
        let proc = rig.launcher.latest
        rig.launcher.onSend = { _, _ in
            serversAtSignal.append(rig.commands.services.map(\.servers))
            filesAtSignal.append(rig.resolverFilePresent())
        }
        _ = try rig.session.handle(rig.disarmEnvelope())
        XCTAssertEqual(proc.signals, [SIGTERM])
        XCTAssertEqual(serversAtSignal.count, 1)
        XCTAssertEqual(serversAtSignal.first ?? [], [["192.0.2.1"], []])
        XCTAssertEqual(filesAtSignal, [false])
        XCTAssertFalse(rig.resolverFilePresent())
        XCTAssertEqual(rig.supervisor.snapshot().state, "stopped")
        XCTAssertEqual(rig.launcher.procs.count, 1, "a disarm does not relaunch")
        XCTAssertNil(rig.supervisor.snapshot().tunInterface)
    }

    // MARK: crash

    func testCrashRestartsAndHoldsTheGuardWhileDown() throws {
        let rig = try KernelRig()
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
        _ = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(rig.resolverText(), "# managed by segue.ailock\nnameserver 127.0.0.1\nport 53\n")
        // The tunnel dies with the process: the control API stops
        // answering before the crash lands.
        rig.control.status = nil
        rig.launcher.latest.finish(.code(4))
        XCTAssertEqual(rig.launcher.procs.count, 2, "a crash restarts inside the budget")
        XCTAssertEqual(rig.supervisor.snapshot().state, "running")
        XCTAssertEqual(rig.supervisor.snapshot().lastExit, "tun_setup_failed")
        XCTAssertEqual(
            rig.resolverText(),
            "# managed by segue.ailock\nnameserver 127.0.0.1\nport 5354\n",
            "kernel down: names are held by the guard"
        )
        XCTAssertEqual(rig.serviceServers(), [["192.0.2.1"], []])
        XCTAssertNil(rig.supervisor.snapshot().tunInterface)
    }

    func testRestartBudgetExhaustionKeepsTheLayer() throws {
        let rig = try KernelRig(restartLimit: 1)
        rig.control.status = nil
        _ = try rig.session.handle(rig.armEnvelope())
        rig.launcher.latest.finish(.code(1))
        XCTAssertEqual(rig.launcher.procs.count, 2)
        rig.launcher.latest.finish(.code(1))
        XCTAssertEqual(rig.launcher.procs.count, 2, "the budget is spent; it stays down")
        XCTAssertEqual(rig.supervisor.snapshot().state, "kernel_failed")
        XCTAssertEqual(rig.supervisor.snapshot().lastExit, "listener_failed")
        // The layer was never released: armed names are still held.
        XCTAssertTrue(rig.resolverFilePresent())
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, true)
    }

    /// Wi-Fi switch or wake after the watchdog gave up: the kernel comes
    /// back by itself, with intent and the layer untouched. A healthy kernel
    /// is left alone, and a disarmed helper starts nothing.
    func testNetworkRecoveryRestartsAKernelTheWatchdogStopped() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(reconnectDeadline: 12, now: clock.now)
        rig.control.status = KernelControlStatus(state: "connected", tunInterface: "utun4", routes: "installed")
        _ = try rig.session.handle(rig.armEnvelope())
        let armedBytes = try Data(contentsOf: rig.intentURL)

        rig.session.networkMayHaveRecovered()
        XCTAssertEqual(rig.launcher.procs.count, 1, "a connected kernel is not restarted")
        XCTAssertEqual(rig.launcher.latest.signals, [])

        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        rig.session.watchdogTick()
        clock.advance(13)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.latest.signals, [SIGTERM])
        XCTAssertEqual(rig.supervisor.snapshot().state, "stopped")

        rig.session.networkMayHaveRecovered()
        XCTAssertEqual(rig.launcher.procs.count, 2)
        XCTAssertEqual(rig.supervisor.snapshot().state, "running")
        XCTAssertEqual(try Data(contentsOf: rig.intentURL), armedBytes)
        XCTAssertTrue(rig.resolverFilePresent())
        let status = try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status)
        XCTAssertNil(status.lastError)
        rig.session.networkMayHaveRecovered()
        XCTAssertEqual(rig.launcher.procs.count, 2, "only a watchdog stop is undone")

        // Stopped again, then disarmed: recovery must not bring it back.
        rig.session.watchdogTick()
        clock.advance(13)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.latest.signals, [SIGTERM])
        _ = try rig.session.handle(rig.disarmEnvelope(generation: 6))
        rig.session.networkMayHaveRecovered()
        XCTAssertEqual(rig.launcher.procs.count, 2)
    }

    /// The node failed and came back while the Mac's own network never
    /// changed: the kernel is retried with a growing wait, and the AI layer
    /// and intent stay as they were.
    func testAKernelTheWatchdogStoppedIsRetriedWithBackoff() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        var usable = true
        let rig = try KernelRig(reconnectDeadline: 12, networkUsable: { usable }, now: clock.now)
        _ = try rig.session.handle(rig.armEnvelope())
        let armedBytes = try Data(contentsOf: rig.intentURL)
        func timeOut() {
            rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
            rig.session.watchdogTick()
            clock.advance(12)
            rig.session.watchdogTick()
            XCTAssertEqual(rig.supervisor.snapshot().state, "stopped")
        }

        for (index, wait) in [30.0, 60, 120, 300, 300].enumerated() {
            timeOut()
            let status = try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status)
            XCTAssertEqual(status.lastError, HelperStatusError.kernelReconnectTimeout)
            XCTAssertEqual(status.aiLayer, AILayerState.guardMode)
            XCTAssertNotNil(rig.commands.anchorRules)
            clock.advance(wait - 1)
            rig.session.watchdogTick()
            XCTAssertEqual(rig.launcher.procs.count, index + 1, "still waiting")
            clock.advance(1)
            rig.session.watchdogTick()
            XCTAssertEqual(rig.launcher.procs.count, index + 2, "retried after \(wait) s")
            XCTAssertTrue(rig.resolverFilePresent())
            XCTAssertEqual(try Data(contentsOf: rig.intentURL), armedBytes)
        }

        // A minute of connection starts the waits over. Offline, the retry
        // stays due instead of burning the restart budget.
        let up = KernelControlStatus(state: "connected", tunInterface: "utun4", routes: "installed")
        rig.control.status = up
        rig.session.watchdogTick()
        clock.advance(60)
        rig.session.watchdogTick()
        timeOut()
        usable = false
        clock.advance(30)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.procs.count, 6)
        usable = true
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.procs.count, 7)
    }

    /// The Mac started, or woke, before Wi-Fi was up: the kernel found no
    /// physical route and exited until its restart budget was spent.
    func testAKernelThatSpentItsRestartBudgetStartsAgain() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        var usable = false
        let rig = try KernelRig(restartLimit: 1, networkUsable: { usable }, now: clock.now)
        _ = try rig.session.handle(rig.armEnvelope())
        let armedBytes = try Data(contentsOf: rig.intentURL)
        func spendBudget() {
            rig.launcher.latest.finish(.code(4))
            rig.launcher.latest.finish(.code(4))
            XCTAssertEqual(rig.supervisor.snapshot().state, "kernel_failed")
            XCTAssertTrue(rig.resolverFilePresent())
        }

        spendBudget()
        XCTAssertEqual(rig.launcher.procs.count, 2)
        clock.advance(100)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.procs.count, 2, "no network, no start")

        usable = true
        rig.session.networkMayHaveRecovered()
        XCTAssertEqual(rig.launcher.procs.count, 3, "the network is back: started")
        XCTAssertNil(try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status).lastError)
        XCTAssertEqual(try Data(contentsOf: rig.intentURL), armedBytes)

        // Crashes with a working network: retried after the backoff.
        spendBudget()
        XCTAssertEqual(rig.launcher.procs.count, 4)
        clock.advance(29)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.procs.count, 4, "still waiting")
        clock.advance(1)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.procs.count, 5, "retried after 30 s")

        // A disconnect cancels the retry.
        spendBudget()
        _ = try rig.session.handle(rig.disarmEnvelope(generation: 6))
        clock.advance(3_600)
        rig.session.watchdogTick()
        rig.session.networkMayHaveRecovered()
        XCTAssertEqual(rig.launcher.procs.count, 6)
    }

    /// Disconnect during the wait: the retry must not bring the kernel back.
    func testADisconnectDuringTheBackoffStaysDisconnected() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(reconnectDeadline: 12, now: clock.now)
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        _ = try rig.session.handle(rig.armEnvelope())
        rig.session.watchdogTick()
        clock.advance(12)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.supervisor.snapshot().state, "stopped")

        _ = try rig.session.handle(rig.disarmEnvelope(generation: 6))
        clock.advance(3_600)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.launcher.procs.count, 1)
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, false)
        XCTAssertFalse(rig.resolverFilePresent())
    }

    /// A wake reaches the kernel directly, and still restarts a kernel the
    /// watchdog stopped.
    func testWakeTellsTheKernelAndRecovers() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(reconnectDeadline: 12, now: clock.now)
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        _ = try rig.session.handle(rig.armEnvelope())
        rig.session.watchdogTick()
        clock.advance(13)
        rig.session.watchdogTick()
        XCTAssertEqual(rig.supervisor.snapshot().state, "stopped")

        rig.session.systemDidWake()
        XCTAssertEqual(rig.control.wakeCalls, 1)
        XCTAssertEqual(rig.launcher.procs.count, 2)
        XCTAssertEqual(rig.supervisor.snapshot().state, "running")
    }

    /// After a wake the reconnect window starts over: the wall clock ran
    /// through the sleep and must not count against the kernel.
    func testNetworkRecoveryGivesAReconnectingKernelAFreshDeadline() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(reconnectDeadline: 12, now: clock.now)
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        _ = try rig.session.handle(rig.armEnvelope())
        let kernel = rig.launcher.latest

        rig.session.watchdogTick()
        clock.advance(3_600)
        rig.session.networkMayHaveRecovered()
        rig.session.watchdogTick()
        clock.advance(11)
        rig.session.watchdogTick()
        XCTAssertEqual(kernel.signals, [])
        clock.advance(1)
        rig.session.watchdogTick()
        XCTAssertEqual(kernel.signals, [SIGTERM], "the fresh window still ends")
    }

    func testBriefPathLossKeepsTheNarrowGuardUntilCarrierRecovery() throws {
        let rig = try KernelRig()
        let up = KernelControlStatus(state: "connected", tunInterface: "utun4", routes: "installed")
        rig.control.status = up
        _ = try rig.session.handle(rig.armEnvelope())
        let intent = try Data(contentsOf: rig.intentURL)
        var filter = PathRecoveryFilter()
        let address = "en0=192.0.2.7"
        XCTAssertFalse(filter.update(address))
        XCTAssertFalse(filter.update(nil))
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        _ = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertEqual(rig.commands.guardPort, 5354)
        if filter.update(address) { rig.session.networkMayHaveRecovered() }
        XCTAssertTrue(rig.resolverText()?.contains("port 5354\n") == true)
        let rules = try XCTUnwrap(rig.commands.anchorRules)
        XCTAssertEqual(SystemText.blockedCIDRs(rules), [try CIDR(parsing: "192.0.2.0/24")])
        XCTAssertFalse(rules.contains("block drop all"))
        rig.control.status = up
        _ = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertTrue(rig.resolverText()?.contains("port 53\n") == true)
        XCTAssertEqual(rig.serviceServers(), [["192.0.2.1"], []])
        XCTAssertEqual(try Data(contentsOf: rig.intentURL), intent)
        XCTAssertEqual(rig.launcher.procs.count, 1)
    }

    func testPathRecoveryFilterFiresOnReturnAndOnChangeOnly() {
        var filter = PathRecoveryFilter()
        XCTAssertFalse(filter.update("en0=192.0.2.7"), "the state at start")
        XCTAssertFalse(filter.update("en0=192.0.2.7"))
        XCTAssertTrue(filter.update("en0=192.0.2.9"), "new lease")
        XCTAssertFalse(filter.update(nil), "offline")
        XCTAssertTrue(filter.update("en0=192.0.2.9"), "same network back")
        XCTAssertTrue(filter.update("en0=192.0.2.9;en5=198.51.100.4"), "Ethernet plugged in")

        var offlineAtStart = PathRecoveryFilter()
        XCTAssertFalse(offlineAtStart.update(nil))
        XCTAssertTrue(offlineAtStart.update("en0=192.0.2.7"))
    }

    func testStatusReadCarriesTheRedactedStderrTailWhenKernelFailed() throws {
        let rig = try KernelRig(restartLimit: 1)
        rig.control.status = nil
        // What the captured kernel.stderr would hold after the crash loop.
        try Data("listener failed: Bearer abcdefghijklmnop\n".utf8)
            .write(to: rig.directory.appendingPathComponent("kernel.stderr"))
        _ = try rig.session.handle(rig.armEnvelope())
        rig.launcher.latest.finish(.code(1))
        rig.launcher.latest.finish(.code(1))
        XCTAssertEqual(rig.supervisor.snapshot().state, "kernel_failed")
        let reply = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertEqual(reply.status?.kernel?.state, "kernel_failed")
        let tail = try XCTUnwrap(reply.status?.kernel?.lastStderr)
        XCTAssertTrue(tail.contains("listener failed"))
        XCTAssertNil(tail.range(of: "abcdefghijklmnop"), "the tail is redacted on the wire")
    }

    // MARK: helper restart

    func testHelperRestartWithArmedIntentReArmsAndStartsTheKernel() throws {
        let rig = try KernelRig(armedIntent: true)
        // A helper restart: same intent store, fresh everything else.
        let control = FakeControlClient()
        let launcher = FakeLauncher()
        let supervisor = KernelSupervisor(
            kernelPath: "/bin/segue-kernel",
            configPath: rig.configURL.path,
            stateDir: rig.supervisor.stateDir,
            launcher: launcher,
            logPath: rig.directory.appendingPathComponent("kernel.log").path,
            control: control
        )
        let commands = RecordingSystemCommands()
        let layer = AILayerController(
            commands: commands,
            kernel: supervisor,
            list: AILockList(suffixes: ["example.com"], cidrs: []),
            paths: AILayerPaths(
                resolverDirectory: rig.directory.appendingPathComponent("resolver").path,
                guardAddress: "127.0.0.1",
                guardPort: AILayerPaths.defaultGuardPort
            )
        )
        _ = HelperSession(
            store: IntentStore(fileURL: rig.intentURL),
            kernel: supervisor,
            layer: layer,
            control: control,
            reconcileOnInit: true,
            tunnelTimeout: 0
        )
        XCTAssertEqual(launcher.procs.count, 1, "the kernel is started again")
        XCTAssertEqual(supervisor.snapshot().state, "running")
        XCTAssertTrue(
            commands.fileExists(rig.directory.appendingPathComponent("resolver/example.com").path),
            "the narrow layer is re-armed"
        )
    }

    func testFreshHelperWithClearIntentStartsNothing() throws {
        let rig = try KernelRig(armedIntent: false)
        _ = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertEqual(rig.launcher.procs.count, 0, "clear intent starts no kernel")
        XCTAssertEqual(rig.supervisor.snapshot().state, "stopped")
        XCTAssertFalse(rig.resolverFilePresent())
    }

    // MARK: orphan takeover

    func testStartTakesOverAnOrphanKernelBeforeSpawning() throws {
        // A previous helper died without stopping its kernel: the pid file
        // names a live process. The probe answers "alive and named like the
        // kernel" once, then "gone", as if the SIGTERM had worked.
        let orphan: Int32 = 31_337
        var probes = 0
        let rig = try KernelRig(externalProbe: { pid, name in
            guard pid == orphan, name == "segue-kernel" else { return false }
            probes += 1
            return probes == 1
        })
        try Data("\(orphan)\n".utf8).write(to: URL(fileURLWithPath: rig.pidFile))
        _ = try rig.session.handle(rig.armEnvelope())
        XCTAssertGreaterThanOrEqual(probes, 2, "the orphan was probed and waited on")
        XCTAssertEqual(rig.launcher.procs.count, 1, "a fresh child spawned after the takeover")
        XCTAssertEqual(rig.supervisor.snapshot().pid, rig.launcher.latest.pid)
        let rewritten = try String(contentsOfFile: rig.pidFile, encoding: .utf8)
        XCTAssertEqual(rewritten.trimmingCharacters(in: .whitespacesAndNewlines), "\(rig.launcher.latest.pid)")
    }

    func testStalePIDFileIsIgnored() throws {
        // After a reboot the pid in the file is some other process (the
        // probe answers "not our kernel"): no signal is sent, the file is
        // cleared, and a fresh child spawns.
        var probes = 0
        let rig = try KernelRig(externalProbe: { _, _ in
            probes += 1
            return false
        })
        try Data("31338\n".utf8).write(to: URL(fileURLWithPath: rig.pidFile))
        _ = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(probes, 1, "the stale pid was probed once and dropped")
        XCTAssertEqual(rig.launcher.procs.count, 1)
        let rewritten = try String(contentsOfFile: rig.pidFile, encoding: .utf8)
        XCTAssertEqual(rewritten.trimmingCharacters(in: .whitespacesAndNewlines), "\(rig.launcher.latest.pid)")
    }

    func testInstallBundleWritesArtifactsMergesExtraAIListAndRestartsArmedKernel() throws {
        let dir = try temporaryDirectory("segue-install-bundle")
        let intentURL = dir.appendingPathComponent("ai-lock.intent")
        let configURL = dir.appendingPathComponent("kernel.json")
        let baseLockURL = dir.appendingPathComponent("ai-lock.txt")
        let extraLockURL = dir.appendingPathComponent("ai-lock.extra.txt")
        let stateDir = dir.appendingPathComponent("kernel").path
        try FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)
        try "suffix builtin-ai.example\ncidr 198.51.100.0/24\n".write(
            to: baseLockURL,
            atomically: true,
            encoding: .utf8
        )
        try Data(#"{"dns":{"listen":"127.0.0.1:53"}}"#.utf8).write(to: configURL)

        let commands = RecordingSystemCommands()
        let launcher = FakeLauncher()
        let control = FakeControlClient()
        let supervisor = KernelSupervisor(
            kernelPath: "/bin/segue-kernel",
            configPath: configURL.path,
            stateDir: stateDir,
            launcher: launcher,
            logPath: dir.appendingPathComponent("kernel.log").path,
            control: control,
            restartLimit: 10,
            stopGrace: 0.2
        )
        let layer = AILayerController(
            commands: commands,
            kernel: supervisor,
            list: AILockList(),
            paths: AILayerPaths(
                resolverDirectory: dir.appendingPathComponent("resolver").path,
                guardAddress: "127.0.0.1",
                guardPort: AILayerPaths.defaultGuardPort
            ),
            listPath: baseLockURL.path,
            extraListPath: extraLockURL.path
        )
        let session = HelperSession(
            store: IntentStore(fileURL: intentURL),
            kernel: supervisor,
            layer: layer,
            control: control,
            reconcileOnInit: true,
            tunnelTimeout: 0,
            bundlePaths: HelperBundlePaths(
                configPath: configURL.path,
                aiLockExtraPath: extraLockURL.path
            )
        )

        // Arm first: kernel launches once and resolver file holds built-in suffix.
        let armReply = try session.handle(try HelperEnvelope.arm(ArmIntent(
            generation: 1,
            anchorRevision: 1,
            manifestDigest: "m1",
            egress: [],
            exitIfaces: [],
            strict: false,
            evidence: ArmEvidence(policyVersion: nil, posture: "off")
        )))
        XCTAssertEqual(armReply.status?.armed, true)
        XCTAssertEqual(launcher.procs.count, 1)

        // Malformed ticket must fail closed without overwriting kernel.json or disarming.
        let badReq = InstallBundleRequest(
            kernelConfigJSON: #"{"listen":"127.0.0.1:1080","dns":{"listen":"127.0.0.1:15353"}}"#,
            policyBundleJSON: #"{"key_id":1,"body":"e30=","sig":"AA=="}"#,
            deviceTicket: "BAD_TICKET_NO_PREFIX secret-should-not-leak",
            aiLockExtraText: "suffix bundle-ai.example\n"
        )
        let badReply = try session.handle(try HelperEnvelope.installBundle(badReq))
        XCTAssertEqual(badReply.kind, .error)
        XCTAssertEqual(badReply.error?.code, HelperErrorCode.bundleTicketInvalid)
        XCTAssertFalse(badReply.error?.message.contains("secret-should-not-leak") ?? true)
        XCTAssertEqual(launcher.procs.count, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("device.ticket").path))

        // Valid bundle writes files (ticket & kernel.json 0600), keeps built-in AI suffixes,
        // adds extra AI suffixes/CIDRs, keeps AI lock armed, and restarts the kernel cleanly.
        let validReq = InstallBundleRequest(
            kernelConfigJSON: #"{"listen":"127.0.0.1:1080","dns":{"listen":"127.0.0.1:15353"}}"#,
            policyBundleJSON: #"{"key_id":1,"body":"e30=","sig":"AA=="}"#,
            deviceTicket: "SGT1.eyJ2IjoxfQ.valid_sig_part",
            aiLockExtraText: "suffix bundle-ai.example\ncidr 203.0.113.0/24\n"
        )
        let okReply = try session.handle(try HelperEnvelope.installBundle(validReq))
        XCTAssertEqual(okReply.kind, .status)
        XCTAssertEqual(okReply.status?.armed, true)
        XCTAssertEqual(okReply.status?.held, true)
        XCTAssertEqual(launcher.procs.count, 2, "armed kernel restarts to load new bundle")

        let ticketURL = dir.appendingPathComponent("device.ticket")
        let policyURL = dir.appendingPathComponent("policy.bundle")
        XCTAssertEqual(try String(contentsOf: ticketURL, encoding: .utf8), validReq.deviceTicket)
        XCTAssertEqual(try String(contentsOf: policyURL, encoding: .utf8), validReq.policyBundleJSON)
        XCTAssertEqual(try String(contentsOf: configURL, encoding: .utf8), validReq.kernelConfigJSON)
        XCTAssertEqual(try String(contentsOf: extraLockURL, encoding: .utf8), validReq.aiLockExtraText)

        let ticketMode = try FileManager.default.attributesOfItem(atPath: ticketURL.path)[.posixPermissions] as? NSNumber
        let configMode = try FileManager.default.attributesOfItem(atPath: configURL.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual((ticketMode?.intValue ?? -1) & 0o777, 0o600)
        XCTAssertEqual((configMode?.intValue ?? -1) & 0o777, 0o600)

        let resolverDir = dir.appendingPathComponent("resolver").path
        XCTAssertNotNil(commands.files[resolverDir + "/builtin-ai.example"], "built-in AI suffix must remain locked")
        XCTAssertNotNil(commands.files[resolverDir + "/bundle-ai.example"], "bundle AI suffix must be locked too")

        // A renewed ticket goes into the running kernel: a restart would cut
        // every connection. New kernel files still restart it, and so does a
        // kernel that does not take the ticket.
        func install(ticket: String, policy: String) throws {
            let reply = try session.handle(try HelperEnvelope.installBundle(InstallBundleRequest(
                kernelConfigJSON: validReq.kernelConfigJSON,
                policyBundleJSON: policy,
                deviceTicket: ticket,
                aiLockExtraText: validReq.aiLockExtraText
            )))
            XCTAssertEqual(reply.kind, .status)
            XCTAssertEqual(try String(contentsOf: ticketURL, encoding: .utf8), ticket)
        }
        try install(ticket: "SGT1.eyJ2IjoxfQ.second", policy: validReq.policyBundleJSON)
        XCTAssertEqual(launcher.procs.count, 2)
        XCTAssertEqual(control.ticketRenewals, 1)
        let newPolicy = #"{"key_id":1,"body":"e30=","sig":"BB=="}"#
        try install(ticket: "SGT1.eyJ2IjoxfQ.second", policy: newPolicy)
        XCTAssertEqual(launcher.procs.count, 3)
        control.takesTickets = false
        try install(ticket: "SGT1.eyJ2IjoxfQ.third", policy: newPolicy)
        XCTAssertEqual(launcher.procs.count, 4)
        XCTAssertEqual(control.ticketRenewals, 1)
    }

    /// The AI layer keeps new AI traffic away from a kernel that is not
    /// connected, so without being asked it may never dial before the 12 s
    /// stop.
    func testTheWatchdogAsksAReconnectingKernelToConnect() throws {
        let rig = try KernelRig()
        rig.control.status = KernelControlStatus(state: "connected", tunInterface: "utun4", routes: "installed")
        _ = try rig.session.handle(rig.armEnvelope())
        rig.session.watchdogTick()
        XCTAssertEqual(rig.control.connectCalls, 0)
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        rig.session.watchdogTick()
        rig.session.watchdogTick()
        XCTAssertEqual(rig.control.connectCalls, 2)
        _ = try rig.session.handle(rig.disarmEnvelope(generation: 6))
        rig.session.watchdogTick()
        XCTAssertEqual(rig.control.connectCalls, 2)
    }

    func testStatusReadIncludesKernelStatusJSONAndSelectExitRoutesToControl() throws {
        let rig = try KernelRig()
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
        rig.control.statusJSON = #"{"state":"connected","exit_choice":"auto","current_exit":"sjc-cs-reality"}"#
        _ = try rig.session.handle(rig.armEnvelope())

        let statusReply = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertEqual(statusReply.status?.kernelStatusJSON, rig.control.statusJSON)

        rig.control.selectExitHandler = { exitName in
            #"{"state":"connected","exit_choice":"\#(exitName)","current_exit":"\#(exitName)"}"#
        }
        let selectReply = try rig.session.handle(
            try HelperEnvelope.selectExit(SelectExitRequest(exit: "sjc-cs-hy2"))
        )
        XCTAssertEqual(selectReply.kind, .status)
        XCTAssertEqual(rig.control.selectedExits, ["sjc-cs-hy2"])
        XCTAssertTrue(selectReply.status?.kernelStatusJSON?.contains(#""exit_choice":"sjc-cs-hy2""#) ?? false)

        let badSelect = try rig.session.handle(
            try HelperEnvelope.selectExit(SelectExitRequest(exit: "../bad exit"))
        )
        XCTAssertEqual(badSelect.kind, .error)
        XCTAssertEqual(badSelect.error?.code, HelperErrorCode.exitInvalid)
    }

    func testSteadyStateStatusReadSkipsRedundantPfctlAndParsedStatusFallback() throws {
        let rig = try KernelRig()
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
        rig.control.statusJSON = #"{"state":"connected","tun":{"interface":"utun4","routes":"installed"}}"#
        _ = try rig.session.handle(rig.armEnvelope())

        // Seed steady-state convergence with one poll, then snapshot baseline counters.
        _ = try rig.session.handle(HelperEnvelope.statusRead())
        let invocationsBefore = rig.commands.invocations.count
        let readCallsBefore = rig.control.readStatusCalls
        let jsonCallsBefore = rig.control.readStatusJSONCalls

        let poll1 = try rig.session.handle(HelperEnvelope.statusRead())
        let poll2 = try rig.session.handle(HelperEnvelope.statusRead())
        XCTAssertEqual(poll1.status?.held, true)
        XCTAssertEqual(poll2.status?.held, true)

        let newInvocations = Array(rig.commands.invocations.dropFirst(invocationsBefore))
        XCTAssertFalse(
            newInvocations.contains(where: { $0.contains("pfctl") }),
            "steady-state status_read should not fork pfctl: \(newInvocations)"
        )
        XCTAssertEqual(
            rig.control.readStatusCalls,
            readCallsBefore,
            "currentStatus must parse raw statusJSON instead of issuing a parsed readStatus() fallback"
        )
        XCTAssertLessThanOrEqual(
            rig.control.readStatusJSONCalls - jsonCallsBefore,
            6,
            "two status_read polls must not issue extra /v1/status fallbacks inside currentStatus"
        )
    }
}
