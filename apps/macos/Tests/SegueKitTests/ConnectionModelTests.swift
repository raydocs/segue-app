import XCTest

@testable import SegueKit

@MainActor
final class ConnectionModelTests: XCTestCase {
    private let home = "/Users/example"

    /// Rule 6: every refusal code the helper can send has its own action,
    /// not the generic line, and names the code for support.
    func testEveryHelperRefusalCodeMapsToItsOwnAction() {
        let generic = ConnectionModel.refusalMessage(code: "not_a_code")
        XCTAssertEqual(generic, "保护服务拒绝了请求。（not_a_code）")
        for code in HelperErrorCode.all {
            let line = ConnectionModel.refusalMessage(code: code)
            XCTAssertTrue(line.hasSuffix("（\(code)）"), line)
            XCTAssertNotEqual(line, "保护服务拒绝了请求。（\(code)）", code)
        }
    }

    func testStartsWithoutClaimingConnected() {
        let model = makeModel(client: FakeControlClient())
        XCTAssertEqual(model.statusLine, ConnectionModel.noStatusYet)
        XCTAssertFalse(model.showsConnected)
        XCTAssertFalse(model.isBusy)
        XCTAssertNil(model.lastError)
        XCTAssertEqual(model.helperAvailability, .unknown)
    }

    func testConnectAppliesReadback() async throws {
        let fake = FakeControlClient()
        let connected = try Fixtures.status("status-connected")
        fake.connectHandler = { connected }
        let helper = FakeHelper()
        let up = Self.helperStatus(armed: true, utun: true)
        helper.armHandler = { _ in up }
        let model = makeModel(client: fake, helper: helper)
        await model.connect()
        XCTAssertTrue(model.showsConnected)
        XCTAssertEqual(model.statusLine, "已连接。请重新连接或更新 Segue。")
        XCTAssertEqual(model.reasonText, "")
        XCTAssertNil(model.lastError)
        XCTAssertFalse(model.isBusy)
        XCTAssertEqual(fake.connectCalls, 1)
        XCTAssertEqual(helper.armIntents.map(\.intent), [.userConnect])
    }

    func testMenuPollDuringArmDoesNotDiscardTheConnectReply() async throws {
        let fake = FakeControlClient()
        let helper = FakeHelper()
        let model = makeModel(client: fake, helper: helper)
        let up = Self.helperStatus(armed: true, utun: true)
        let down = Self.helperStatus(armed: false, utun: false)
        let connected = try Fixtures.status("status-connected")
        let disconnected = try Fixtures.status("status-disconnected")
        helper.statusHandler = { down }
        fake.statusHandler = { disconnected }
        helper.armHandler = { _ in
            await model.pollRefresh()
            return up
        }
        fake.connectHandler = { connected }
        await model.connect()
        XCTAssertTrue(model.showsConnected)
    }

    func testNetworkPollDuringDisarmDoesNotDiscardTheDisconnectReply() async throws {
        let fake = FakeControlClient()
        let helper = FakeHelper()
        let model = makeModel(client: fake, helper: helper)
        let connected = try Fixtures.status("status-connected")
        let disconnected = try Fixtures.status("status-disconnected")
        let up = Self.helperStatus(armed: true, utun: true)
        let down = Self.helperStatus(armed: false, utun: false)
        helper.statusHandler = { up }
        fake.statusHandler = { connected }
        await model.refresh()
        XCTAssertTrue(model.showsConnected)
        helper.disarmHandler = { _ in
            await model.pollRefresh()
            return down
        }
        fake.disconnectHandler = { disconnected }
        await model.disconnect()
        XCTAssertFalse(model.helperArmed)
        XCTAssertFalse(model.showsConnected)
        XCTAssertEqual(model.kernelState, .disconnected)
    }

    func testCancelDuringArmWaitsForTheArmedGenerationAndDisconnectsOnce() async throws {
        let fake = FakeControlClient()
        let helper = FakeHelper()
        let model = makeModel(client: fake, helper: helper)
        let up = Self.helperStatus(armed: true, utun: false, generation: 12)
        let down = Self.helperStatus(armed: false, utun: false, generation: 12)
        let disconnected = try Fixtures.status("status-disconnected")
        helper.armHandler = { _ in
            await MainActor.run {
                XCTAssertTrue(model.canCancelConnect)
                model.cancelConnect()
                model.cancelConnect()
                XCTAssertFalse(model.canCancelConnect)
                XCTAssertTrue(helper.disarmIntents.isEmpty)
            }
            return up
        }
        helper.disarmHandler = { _ in down }
        fake.disconnectHandler = { disconnected }
        await model.connect()
        XCTAssertEqual(fake.connectCalls, 0)
        XCTAssertEqual(helper.disarmIntents.map(\.generation), [12])
        XCTAssertEqual(helper.disarmIntents.map(\.intent), [.userDisconnect])
        XCTAssertFalse(model.isCancelling || model.isBusy || model.helperArmed || model.showsConnected)
    }

    func testCancellationDuringKernelReadDoesNotOverrideAFailedDisconnect() async throws {
        let fake = FakeControlClient()
        let helper = FakeHelper()
        let model = makeModel(client: fake, helper: helper)
        let up = Self.helperStatus(armed: true, utun: true)
        let connected = try Fixtures.status("status-connected")
        helper.armHandler = { _ in up }
        fake.connectHandler = {
            await model.cancelConnect()
            return connected
        }
        await model.connect()
        XCTAssertTrue(model.showsConnected)
        XCTAssertNotNil(model.lastError)
        XCTAssertFalse(model.isCancelling || model.isBusy)
        XCTAssertEqual(helper.disarmIntents.map(\.intent), [.userDisconnect])
    }

    func testReconnectingReadbackIsNotConnected() async throws {
        let fake = FakeControlClient()
        let status = try Fixtures.status("status-reconnecting")
        fake.connectHandler = { status }
        let model = makeModel(client: fake)
        await model.connect()
        XCTAssertFalse(model.showsConnected)
        XCTAssertEqual(model.statusLine, "正在重新连接。")
    }

    func testFailureDoesNotClaimConnected() async {
        let fake = FakeControlClient()
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        fake.connectHandler = {
            throw KernelControlError.http(status: 401, message: "bad token \(secret)")
        }
        let model = makeModel(client: fake)
        await model.connect()
        XCTAssertFalse(model.showsConnected)
        XCTAssertEqual(model.statusLine, ConnectionModel.noStatusYet)
        XCTAssertEqual(model.lastError, "内核拒绝了控制令牌。")
        XCTAssertFalse(model.lastError?.contains(secret) ?? true)
        XCTAssertFalse(model.isBusy)
    }

    func testFailureKeepsPreviousReadback() async throws {
        let parts = try await connectFully()
        parts.helper.disarmHandler = { _ in throw HelperClientError.transport }
        await parts.model.disconnect()
        XCTAssertTrue(parts.model.showsConnected)
        XCTAssertEqual(parts.model.statusLine, "已连接。请重新连接或更新 Segue。")
        XCTAssertEqual(parts.model.lastError, "无法连接此 Mac 上的保护服务。")
        XCTAssertFalse(parts.model.isBusy)
    }

    func testDisconnectAppliesReadback() async throws {
        let fake = FakeControlClient()
        var disconnected = try Fixtures.status("status-disconnected")
        disconnected.revoked = false
        fake.disconnectHandler = { disconnected }
        let model = makeModel(client: fake)
        await model.disconnect()
        XCTAssertFalse(model.showsConnected)
        XCTAssertEqual(model.statusLine, "未连接。")
    }

    func testDisconnectDisarmsWithUserDisconnect() async throws {
        let parts = try await connectFully()
        await parts.model.disconnect()
        XCTAssertEqual(parts.helper.disarmIntents.map(\.intent), [.userDisconnect])
        XCTAssertFalse(parts.helper.disarmIntents.contains { $0.intent == .quit })
        XCTAssertFalse(parts.model.showsConnected)
    }

    func testPortMismatchMessageHidesTheAddress() async {
        let fake = FakeControlClient()
        fake.refreshHandler = {
            throw KernelControlError.portMismatch(filePort: 9277, requested: 1)
        }
        let model = makeModel(client: fake)
        await model.refresh()
        XCTAssertEqual(model.lastError, "内核控制地址不是 127.0.0.1。")
        XCTAssertFalse(model.lastError?.contains("9277") ?? true)
    }

    func testEnsureConfigFolderCreatesDirectory() throws {
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-cfg-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock {
            try? FileManager.default.removeItem(at: folder)
        }
        let model = ConnectionModel(
            client: FakeControlClient(),
            configFolder: folder,
            homePath: home
        )
        try model.ensureConfigFolder()
        var isDirectory: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: folder.path, isDirectory: &isDirectory))
        XCTAssertTrue(isDirectory.boolValue)
    }

    func testConnectedRequiresKernelUtunAndArmed() async throws {
        let base = try Fixtures.status("status-connected")
        let states: [KernelState] = [.connected, .reconnecting, .disconnected]
        for state in states {
            for utun in [true, false] {
                for armed in [true, false] {
                    var kernel = base
                    kernel.state = state
                    kernel.revoked = false
                    let snapshot = kernel
                    let helperSnapshot = Self.helperStatus(armed: armed, utun: utun)
                    let fake = FakeControlClient()
                    fake.statusHandler = { snapshot }
                    let helper = FakeHelper()
                    helper.statusHandler = { helperSnapshot }
                    let model = makeModel(client: fake, helper: helper)
                    await model.refresh()
                    let expected = state == .connected && utun && armed
                    XCTAssertEqual(
                        model.showsConnected,
                        expected,
                        "state=\(state) utun=\(utun) armed=\(armed)"
                    )
                    if expected {
                        XCTAssertEqual(model.statusLine, "已连接。请重新连接或更新 Segue。")
                    } else if state == .connected {
                        XCTAssertEqual(model.statusLine, ConnectionModel.notFullyConnectedLine)
                    }
                }
            }
        }
    }

    func testRevokedDeviceIsNotConnected() async throws {
        var kernel = try Fixtures.status("status-connected")
        kernel.revoked = true
        kernel.state = .connected
        let snapshot = kernel
        let fake = FakeControlClient()
        fake.statusHandler = { snapshot }
        let helper = FakeHelper()
        let up = Self.helperStatus(armed: true, utun: true)
        helper.statusHandler = { up }
        let model = makeModel(client: fake, helper: helper)
        await model.refresh()
        XCTAssertFalse(model.showsConnected)
        XCTAssertTrue(model.isRevoked)
        XCTAssertFalse(model.isGuarding)
        XCTAssertEqual(model.helperKernelState, "running")
        XCTAssertEqual(model.statusLine, "此设备已被撤销。")
    }

    func testReadyDisarmedHelperWithoutKernelClearsNoHelperReason() async {
        let fake = FakeControlClient()
        fake.statusHandler = { throw KernelControlError.tokenFileUnreadable }
        let helper = FakeHelper()
        let disarmed = HelperStatus(
            armed: false,
            generation: 1,
            held: false,
            tunInterface: nil,
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: false),
            lastError: nil,
            aiLayer: "off",
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(state: "stopped", pid: nil, lastExit: nil)
        )
        helper.statusHandler = { disarmed }
        let model = makeModel(client: fake, helper: helper)
        await model.refresh()
        XCTAssertEqual(model.helperAvailability, .ready)
        XCTAssertFalse(model.helperArmed)
        XCTAssertFalse(model.isGuarding)
        XCTAssertEqual(model.helperKernelState, "stopped")
        XCTAssertEqual(model.reasonText, "")
    }

    func testDegradedHelperAndControlRefusalExposeReadbacks() async throws {
        let connected = try Fixtures.status("status-connected")
        let fake = FakeControlClient()
        fake.statusHandler = { connected }
        let helper = FakeHelper()
        let degraded = HelperStatus(
            armed: true,
            generation: 5,
            held: false,
            tunInterface: "utun4",
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: false),
            lastError: "resolver_write_failed",
            aiLayer: AILayerState.degraded,
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(
                state: "kernel_failed",
                pid: nil,
                lastExit: "exit 4",
                lastStderr: "utun setup failed"
            ),
            anchorLoaded: true,
            resolverFilesPresent: false,
            guardListening: false,
            dnsMode: AILayerState.guardMode,
            aiListError: "ai list missing"
        )
        helper.statusHandler = { degraded }
        let model = makeModel(client: fake, helper: helper)
        await model.refresh()
        XCTAssertTrue(model.hasControlRefusal)
        XCTAssertEqual(model.helperLastError, "resolver_write_failed")
        XCTAssertEqual(model.aiListError, "ai list missing")
        XCTAssertEqual(model.helperKernelState, "kernel_failed")
        XCTAssertEqual(model.helperKernelLastStderr, "utun setup failed")
    }

    func testQuitDoesNotDisarm() async throws {
        let parts = try await connectFully()
        let armed = parts.helper.armIntents.count
        parts.model.applicationWillQuit()
        XCTAssertEqual(parts.helper.armIntents.map(\.intent), [.userConnect])
        XCTAssertEqual(parts.helper.armIntents.count, armed)
        XCTAssertTrue(parts.helper.disarmIntents.isEmpty)
        XCTAssertTrue(parts.model.showsConnected)
    }

    func testRestoreAsksThenDisarms() async throws {
        let parts = try await connectFully()
        parts.model.requestRestoreNetwork()
        XCTAssertTrue(parts.model.restoreNeedsConfirmation)
        XCTAssertTrue(parts.helper.disarmIntents.isEmpty)
        XCTAssertTrue(parts.model.showsConnected)
        await parts.model.confirmRestoreNetwork()
        XCTAssertFalse(parts.model.restoreNeedsConfirmation)
        XCTAssertEqual(parts.helper.disarmIntents.map(\.intent), [.userDisconnect])
        XCTAssertFalse(parts.model.showsConnected)
    }

    func testRestoreCancelDoesNotDisarm() async throws {
        let parts = try await connectFully()
        parts.model.requestRestoreNetwork()
        parts.model.cancelRestoreNetwork()
        XCTAssertFalse(parts.model.restoreNeedsConfirmation)
        XCTAssertTrue(parts.helper.disarmIntents.isEmpty)
        await parts.model.confirmRestoreNetwork()
        XCTAssertTrue(parts.helper.disarmIntents.isEmpty)
        XCTAssertTrue(parts.model.showsConnected)
    }

    func testNotInstalledState() async throws {
        let parts = try await connectFully()
        parts.helper.statusHandler = { throw HelperClientError.notInstalled }
        await parts.model.refresh()
        XCTAssertEqual(parts.model.helperAvailability, .notInstalled)
        XCTAssertFalse(parts.model.showsConnected)
        XCTAssertEqual(parts.model.statusLine, ConnectionModel.helperNotInstalledLine)
        XCTAssertEqual(parts.model.reasonText, ConnectionModel.helperInstallInstructions)
        XCTAssertNil(parts.model.lastError)
    }

    func testVersionMismatchState() async throws {
        let parts = try await connectFully()
        parts.helper.statusHandler = { throw HelperClientError.versionMismatch(9) }
        await parts.model.refresh()
        XCTAssertEqual(parts.model.helperAvailability, .versionMismatch)
        XCTAssertFalse(parts.model.showsConnected)
        XCTAssertEqual(parts.model.statusLine, ConnectionModel.versionMismatchLine)
        XCTAssertTrue(parts.model.reasonText.contains("协议 v9"))
        XCTAssertTrue(parts.model.reasonText.contains("协议 v\(HelperProtocolVersion.current)"))
        XCTAssertNil(parts.model.lastError)
    }

    func testUnauthorizedState() async throws {
        let parts = try await connectFully()
        parts.helper.statusHandler = { throw HelperClientError.unauthorized }
        await parts.model.refresh()
        XCTAssertEqual(parts.model.helperAvailability, .unauthorized)
        XCTAssertFalse(parts.model.showsConnected)
        XCTAssertEqual(parts.model.statusLine, ConnectionModel.unauthorizedLine)
        XCTAssertEqual(parts.model.reasonText, ConnectionModel.unauthorizedReason)
    }

    func testTransportFailureKeepsConnectedReadback() async throws {
        let parts = try await connectFully()
        let read = parts.helper.statusHandler
        parts.helper.statusHandler = { throw HelperClientError.transport }
        await parts.model.refresh()
        XCTAssertTrue(parts.model.showsConnected)
        XCTAssertTrue(parts.model.statusReadFailed)
        XCTAssertEqual(parts.model.helperAvailability, .ready)
        XCTAssertEqual(parts.model.lastError, "无法连接此 Mac 上的保护服务。")
        parts.helper.statusHandler = read
        await parts.model.refresh()
        XCTAssertFalse(parts.model.statusReadFailed)
    }

    func testReturningPathNeedsReadbackAndNeverRearms() async throws {
        let parts = try await connectFully()
        parts.model.noteNetworkChange(unavailable: true)
        XCTAssertFalse(parts.model.showsConnected)
        await parts.model.refresh()
        XCTAssertTrue(parts.model.isGuarding)
        XCTAssertFalse(parts.model.showsConnected)
        parts.model.noteNetworkChange(unavailable: false)
        XCTAssertFalse(parts.model.showsConnected)
        let read = parts.helper.statusHandler
        parts.helper.statusHandler = { throw HelperClientError.transport }
        await parts.model.refresh()
        XCTAssertFalse(parts.model.showsConnected, "A kernel reply cannot confirm the pre-outage helper snapshot")
        parts.helper.statusHandler = read
        await parts.model.refresh()
        XCTAssertTrue(parts.model.showsConnected)
        XCTAssertEqual(parts.helper.armIntents.count, 1)
        XCTAssertTrue(parts.helper.disarmIntents.isEmpty)
    }

    func testWakeAndRestartRequireInstalledRoutesOnTheSameTunnel() async throws {
        let parts = try await connectFully()
        parts.model.noteWake()
        parts.model.noteNetworkChange(unavailable: true)
        parts.model.noteNetworkChange(unavailable: false)
        var helper = Self.helperStatus(armed: true, utun: true)
        helper.aiLayer = AILayerState.tunnel
        helper.dnsMode = AILayerState.kernel
        var kernel = try Fixtures.status("status-connected-live-exits")
        for tun in [
            TunState(interfaceName: "utun4", routes: .absent),
            TunState(interfaceName: nil, routes: .installed),
            TunState(interfaceName: "utun7", routes: .installed),
        ] {
            kernel.tun = tun
            helper.kernelStatusJSON = String(decoding: try JSONEncoder().encode(kernel), as: UTF8.self)
            let snapshot = helper
            parts.helper.statusHandler = { snapshot }
            await parts.model.refresh()
            XCTAssertFalse(parts.model.showsConnected, "\(tun)")
            XCTAssertTrue(parts.model.isVerifyingConnection)
            XCTAssertNil(parts.model.connectedSince)
            XCTAssertEqual(parts.model.ruleSummary, "等待规则确认")
        }
        helper.tunInterface = "utun7"
        let recovered = helper
        parts.helper.statusHandler = { recovered }
        await parts.model.refresh()
        XCTAssertTrue(parts.model.showsConnected)
        XCTAssertEqual(parts.model.ruleSummary, "本机隧道规则已生效")
        XCTAssertEqual(parts.helper.armIntents.count, 1)
        XCTAssertTrue(parts.helper.disarmIntents.isEmpty)
    }

    func testRestartedHelperCannotConfirmThePreviousKernelBeforeItsOwnRead() async throws {
        let client = FakeControlClient()
        let helper = FakeHelper()
        let model = makeModel(client: client, helper: helper)
        let connected = try Fixtures.status("status-connected-live-exits")
        client.statusHandler = { connected }
        helper.statusHandler = { throw HelperClientError.notInstalled }
        await model.refresh()
        XCTAssertFalse(model.showsConnected)

        let up = Self.helperStatus(armed: true, utun: true)
        helper.statusHandler = { up }
        client.statusHandler = {
            await MainActor.run { XCTAssertFalse(model.showsConnected) }
            throw KernelControlError.transport
        }
        await model.refresh()
        XCTAssertFalse(model.showsConnected)
        XCTAssertNil(model.connectedSince)

        // A node change or a fallback read returns only the kernel half.
        client.selectHandler = { _ in connected }
        let switched = await model.selectExit("auto")
        XCTAssertTrue(switched)
        XCTAssertFalse(model.showsConnected)
        XCTAssertNotNil(model.lastError)
        helper.statusHandler = { throw HelperClientError.transport }
        client.statusHandler = { connected }
        await model.refresh()
        XCTAssertFalse(model.showsConnected)
        helper.statusHandler = { up }
        await model.refresh()
        XCTAssertTrue(model.showsConnected)
        XCTAssertNil(model.lastError)
    }

    func testWakeDuringReadRequiresANewSnapshot() async throws {
        let parts = try await connectFully()
        let read = parts.helper.statusHandler
        parts.helper.statusHandler = {
            await MainActor.run { parts.model.noteWake() }
            return try await read()
        }
        await parts.model.refresh()
        XCTAssertFalse(parts.model.showsConnected)
        XCTAssertTrue(parts.model.isVerifyingConnection)
        XCTAssertNil(parts.model.connectedSince)
        parts.helper.statusHandler = {
            await MainActor.run { parts.model.noteNetworkChange() }
            return try await read()
        }
        await parts.model.refresh()
        XCTAssertFalse(parts.model.showsConnected, "The first post-wake read preceded a path change")
        parts.helper.statusHandler = { throw HelperClientError.transport }
        await parts.model.refresh()
        XCTAssertFalse(parts.model.showsConnected)
        parts.helper.statusHandler = read
        await parts.model.refresh()
        XCTAssertTrue(parts.model.showsConnected)
        XCTAssertFalse(parts.model.isVerifyingConnection)
        XCTAssertEqual(parts.helper.armIntents.count, 1)
        XCTAssertTrue(parts.helper.disarmIntents.isEmpty)
    }

    func testQuitDuringHelperPollSkipsKernelFallback() async {
        let fake = FakeControlClient()
        let helper = FakeHelper()
        let model = makeModel(client: fake, helper: helper)
        let up = Self.helperStatus(armed: true, utun: true)
        helper.statusHandler = { [weak model] in
            await MainActor.run { [weak model] in model?.applicationWillQuit() }
            return up
        }
        await model.pollRefresh()
        XCTAssertFalse(model.helperArmed)
        XCTAssertEqual(fake.statusCalls, 0)
        XCTAssertTrue(helper.disarmIntents.isEmpty)
    }

    func testQuitDropsQueuedMenuPolls() async {
        let fake = FakeControlClient()
        let model = makeModel(client: fake, clock: SystemPollClock(), startsPolling: true)
        model.setMenuOpen(true)
        model.setMenuOpen(false)
        model.applicationWillQuit()
        await Task.yield()
        XCTAssertEqual(fake.statusCalls, 0)
    }

    func testPollingBacksOffWhenMenuCloses() async throws {
        XCTAssertEqual(ConnectionModel.openPollInterval, 2)
        let clock = ManualPollClock()
        let fake = FakeControlClient()
        let model = makeModel(client: fake, clock: clock, startsPolling: true)
        defer { model.applicationWillQuit() }

        let closed = await clock.nextInterval()
        XCTAssertEqual(closed, 4)

        model.setMenuOpen(true)
        let opened = await clock.nextInterval()
        XCTAssertEqual(opened, ConnectionModel.openPollInterval)
        clock.fire()
        let stillOpen = await clock.nextInterval()
        XCTAssertEqual(stillOpen, ConnectionModel.openPollInterval)

        model.setMenuOpen(false)
        let backedOff = await clock.nextInterval()
        XCTAssertEqual(backedOff, 4)
        clock.fire()
        let doubled = await clock.nextInterval()
        XCTAssertEqual(doubled, 8)
        clock.fire()
        let doubledAgain = await clock.nextInterval()
        XCTAssertEqual(doubledAgain, 16)
        clock.fire()
        let capped = await clock.nextInterval()
        XCTAssertEqual(capped, 32)
        clock.fire()
        let stillCapped = await clock.nextInterval()
        XCTAssertEqual(stillCapped, ConnectionModel.closedPollMaxInterval)

        model.noteWake()
        let afterWake = await clock.nextInterval()
        XCTAssertEqual(afterWake, 4)
        model.noteNetworkChange(unavailable: false)
        let afterNetwork = await clock.nextInterval()
        XCTAssertEqual(afterNetwork, 4)
    }

    private func connectFully() async throws -> (model: ConnectionModel, helper: FakeHelper) {
        let fake = FakeControlClient()
        let connected = try Fixtures.status("status-connected")
        var down = connected
        down.state = .disconnected
        down.revoked = false
        fake.connectHandler = { connected }
        fake.statusHandler = { connected }
        fake.disconnectHandler = { down }
        let helper = FakeHelper()
        let up = Self.helperStatus(armed: true, utun: true)
        helper.statusHandler = { up }
        helper.armHandler = { _ in up }
        helper.disarmHandler = { intent in
            Self.helperStatus(armed: false, utun: false, generation: intent.generation)
        }
        let model = makeModel(client: fake, helper: helper)
        await model.connect()
        return (model, helper)
    }

    func testHelperBackedControlClientAndExitSelection() async throws {
        let disconnectedHelper = HelperStatus(
            armed: false,
            generation: 1,
            held: false,
            tunInterface: nil,
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: false),
            lastError: nil,
            aiLayer: AILayerState.system,
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(state: "stopped", pid: nil, lastExit: nil)
        )
        let kernelJSONAuto = #"""
        {"state":"connected","posture":"connected","exit_choice":"auto","current_exit":"sjc-cs-reality","exits":[{"name":"sjc-cs-reality","quality":{"loss":0.0,"srtt_ms":24,"stalls":0}},{"name":"sjc-cs-hy2","quality":{"loss":0.0,"srtt_ms":25,"stalls":0}}],"revoked":false,"control_refused":[],"policy":{"source":"signed","valid":true,"version":1,"expires_at":1800000000,"high_water":1},"tun":{"interface":"utun4","routes":"installed"}}
        """#
        let kernelJSONHy2 = kernelJSONAuto
            .replacingOccurrences(of: #""exit_choice":"auto""#, with: #""exit_choice":"sjc-cs-hy2""#)
            .replacingOccurrences(of: #""current_exit":"sjc-cs-reality""#, with: #""current_exit":"sjc-cs-hy2""#)

        let helper = FakeHelper()
        let armedStatus = HelperStatus(
            armed: true,
            generation: 2,
            held: true,
            tunInterface: "utun4",
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: true),
            lastError: nil,
            aiLayer: AILayerState.tunnel,
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(state: "running", pid: 42, lastExit: nil),
            kernelStatusJSON: kernelJSONAuto
        )
        helper.statusHandler = { disconnectedHelper }
        helper.armHandler = { _ in
            helper.statusHandler = { armedStatus }
            return armedStatus
        }
        helper.selectHandler = { exitName in
            XCTAssertEqual(exitName, "sjc-cs-hy2")
            var switched = armedStatus
            switched.kernelStatusJSON = kernelJSONHy2
            helper.statusHandler = { switched }
            return switched
        }
        helper.disarmHandler = { _ in
            helper.statusHandler = { disconnectedHelper }
            return disconnectedHelper
        }

        let folder = URL(fileURLWithPath: home, isDirectory: true)
            .appendingPathComponent("Library/Application Support/Segue", isDirectory: true)
        let model = ConnectionModel(
            client: HelperBackedControlClient(helper: helper, connectPollAttempts: 2, connectPollDelayNs: 0),
            configFolder: folder,
            homePath: home,
            helper: helper
        )

        await model.refresh()
        XCTAssertFalse(model.showsConnected)
        XCTAssertEqual(model.statusLine, "未连接。")

        await model.connect()
        XCTAssertTrue(model.showsConnected)
        XCTAssertEqual(model.exitDetails.map(\.name), ["sjc-cs-reality", "sjc-cs-hy2"])
        XCTAssertEqual(model.exitChoice, "auto")
        XCTAssertEqual(model.currentExit, "sjc-cs-reality")

        await model.selectExit("sjc-cs-hy2")
        XCTAssertEqual(model.exitChoice, "sjc-cs-hy2")
        XCTAssertEqual(model.currentExit, "sjc-cs-hy2")
        XCTAssertNil(model.lastError)

        await model.disconnect()
        XCTAssertFalse(model.showsConnected)
    }

    func testSelectExitAppliesReadbackAndKeepsStateOnFailure() async throws {
        let initial = try Fixtures.status("status-connected-live-exits")
        var switched = initial
        switched.exitChoice = "jp-tokyo"
        switched.currentExit = "jp-tokyo"
        let switchedSnapshot = switched

        let fake = FakeControlClient()
        fake.connectHandler = { initial }
        fake.selectHandler = { exit in
            XCTAssertEqual(exit, "jp-tokyo")
            return switchedSnapshot
        }
        let helper = FakeHelper()
        let up = Self.helperStatus(armed: true, utun: true)
        helper.armHandler = { _ in up }
        helper.statusHandler = { up }

        let model = makeModel(client: fake, helper: helper)
        await model.connect()
        XCTAssertTrue(model.showsConnected)
        XCTAssertEqual(model.exitChoice, "auto")
        XCTAssertEqual(model.currentExit, "us-west")
        XCTAssertEqual(model.exitDetails.count, 3)
        XCTAssertEqual(model.exitDetails[1].quality?.srttMs, 68)
        XCTAssertEqual(model.policyVersion, 41)
        XCTAssertTrue(model.policyValid)
        XCTAssertEqual(model.tunInterface, "utun4")
        XCTAssertNotNil(model.connectedSince)

        await model.selectExit("jp-tokyo")
        XCTAssertEqual(model.exitChoice, "jp-tokyo")
        XCTAssertEqual(model.currentExit, "jp-tokyo")
        XCTAssertNil(model.lastError)

        fake.selectHandler = { _ in throw KernelControlError.transport }
        await model.selectExit("sg-edge")
        XCTAssertEqual(model.exitChoice, "jp-tokyo")
        XCTAssertEqual(model.currentExit, "jp-tokyo")
        XCTAssertEqual(model.lastError, "无法连接此 Mac 上的内核。")
    }

    /// `helper.readStatus()` already carries the kernel's `/v1/status` body.
    /// A refresh decodes that body instead of asking the control client,
    /// so a poll with a helper is one round-trip, not two.
    func testPollDecodesKernelStatusJSONWithoutASecondRead() async throws {
        var connected = try Fixtures.status("status-connected")
        connected.revoked = false
        let json = String(decoding: try JSONEncoder().encode(connected), as: UTF8.self)

        let fake = FakeControlClient()
        fake.statusHandler = { throw KernelControlError.transport }
        let helper = FakeHelper()
        var status = Self.helperStatus(armed: true, utun: true)
        status.kernelStatusJSON = json
        helper.statusHandler = { status }
        let model = makeModel(client: fake, helper: helper)

        await model.refresh()
        XCTAssertTrue(model.showsConnected, "the helper body supplied the kernel readback")
        XCTAssertEqual(model.currentExit, "ny")
        XCTAssertNil(model.lastError)
        XCTAssertEqual(fake.statusCalls, 0, "the helper body skipped the second control read")
    }

    func testRuleSummaryRequiresLocalTunnelAndDNSReadback() async throws {
        let helper = FakeHelper()
        let fake = FakeControlClient()
        var status = Self.helperStatus(armed: true, utun: true)
        status.kernelStatusJSON = String(decoding: try Fixtures.data(named: "status-connected-live-exits"), as: UTF8.self)
        helper.statusHandler = { status }
        let model = makeModel(client: fake, helper: helper)
        await model.refresh()
        XCTAssertEqual(model.ruleSummary, "等待规则确认")
        status.aiLayer = AILayerState.tunnel
        status.dnsMode = AILayerState.kernel
        await model.refresh()
        XCTAssertEqual(model.ruleSummary, "本机隧道规则已生效")
        status.aiLayer = AILayerState.guardMode
        await model.refresh()
        XCTAssertFalse(model.showsConnected)
        XCTAssertTrue(model.isGuarding)
        status.aiLayer = AILayerState.tunnel
        status.dnsMode = AILayerState.guardMode
        await model.refresh()
        XCTAssertFalse(model.showsConnected)
        status.dnsMode = AILayerState.kernel
        await model.refresh()
        XCTAssertTrue(model.showsConnected)
        status.held = false
        await model.refresh()
        XCTAssertFalse(model.showsConnected)
        XCTAssertEqual(model.ruleSummary, "本机保护规则不完整")
        XCTAssertEqual(fake.statusCalls, 0)
    }

    /// An older helper omits `kernelStatusJSON`. The poll keeps its direct
    /// control read so the readback still arrives.
    func testPollFallsBackToTheControlReadWhenTheHelperOmitsTheBody() async throws {
        var connected = try Fixtures.status("status-connected")
        connected.revoked = false
        let fake = FakeControlClient()
        fake.statusHandler = { connected }
        let helper = FakeHelper()
        let up = Self.helperStatus(armed: true, utun: true)
        helper.statusHandler = { up }
        let model = makeModel(client: fake, helper: helper)

        await model.refresh()
        XCTAssertTrue(model.showsConnected)
        XCTAssertEqual(model.currentExit, "ny")
        XCTAssertEqual(fake.statusCalls, 1, "no body: the poll still reads the control API")
    }

    private func makeModel(
        client: FakeControlClient,
        helper: FakeHelper? = nil,
        clock: (any PollClock)? = nil,
        startsPolling: Bool = false
    ) -> ConnectionModel {
        let folder = URL(fileURLWithPath: home, isDirectory: true)
            .appendingPathComponent("Library/Application Support/Segue", isDirectory: true)
        return ConnectionModel(
            client: client,
            configFolder: folder,
            homePath: home,
            helper: helper,
            clock: clock,
            startsPolling: startsPolling
        )
    }

    private static func helperStatus(armed: Bool, utun: Bool, generation: UInt64 = 4) -> HelperStatus {
        HelperStatus(
            armed: armed,
            generation: generation,
            held: armed,
            tunInterface: utun ? "utun4" : nil,
            rulesDigest: "abc123",
            evidence: StatusEvidence(tcpProofMs: utun ? 12 : nil, dnsReadback: utun),
            lastError: nil,
            aiLayer: armed ? "armed" : "not_implemented",
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(state: "running", pid: nil, lastExit: nil)
        )
    }
}

final class FakeControlClient: ControlClient, @unchecked Sendable {
    var statusHandler: () async throws -> KernelStatus
    var connectHandler: () async throws -> KernelStatus
    var disconnectHandler: () async throws -> KernelStatus
    var selectHandler: (String) async throws -> KernelStatus
    var refreshHandler: (() async throws -> KernelStatus)?
    private let lock = NSLock()
    private var connects = 0
    private var statusReads = 0

    var connectCalls: Int {
        lock.lock()
        defer { lock.unlock() }
        return connects
    }

    var statusCalls: Int {
        lock.lock()
        defer { lock.unlock() }
        return statusReads
    }

    init() {
        let fail: () async throws -> KernelStatus = { throw KernelControlError.transport }
        statusHandler = fail
        connectHandler = fail
        disconnectHandler = fail
        selectHandler = { _ in throw KernelControlError.transport }
    }

    func status() async throws -> KernelStatus {
        noteStatusRead()
        if let refreshHandler {
            return try await refreshHandler()
        }
        return try await statusHandler()
    }

    func connect() async throws -> KernelStatus {
        noteConnect()
        return try await connectHandler()
    }

    /// Synchronous so the lock is not taken from an async context.
    private func noteConnect() {
        lock.lock()
        connects += 1
        lock.unlock()
    }

    private func noteStatusRead() {
        lock.lock()
        statusReads += 1
        lock.unlock()
    }

    func disconnect() async throws -> KernelStatus {
        try await disconnectHandler()
    }

    func selectExit(_ exit: String) async throws -> KernelStatus {
        try await selectHandler(exit)
    }
}

final class FakeHelper: HelperControlling, @unchecked Sendable {
    var statusHandler: () async throws -> HelperStatus
    var armHandler: (ArmIntent) async throws -> HelperStatus
    var disarmHandler: (DisarmIntent) async throws -> HelperStatus
    var installBundleHandler: (InstallBundleRequest) async throws -> HelperStatus
    var selectHandler: (String) async throws -> HelperStatus = { _ in throw HelperClientError.transport }
    private let lock = NSLock()
    private var arms: [ArmIntent] = []
    private var disarms: [DisarmIntent] = []
    private var installedBundles: [InstallBundleRequest] = []

    var armIntents: [ArmIntent] {
        lock.lock()
        defer { lock.unlock() }
        return arms
    }

    var disarmIntents: [DisarmIntent] {
        lock.lock()
        defer { lock.unlock() }
        return disarms
    }

    var installBundleRequests: [InstallBundleRequest] {
        lock.lock()
        defer { lock.unlock() }
        return installedBundles
    }

    init() {
        let fail: () async throws -> HelperStatus = { throw HelperClientError.transport }
        statusHandler = fail
        armHandler = { _ in throw HelperClientError.transport }
        disarmHandler = { _ in throw HelperClientError.transport }
        installBundleHandler = { _ in throw HelperClientError.transport }
    }

    func readStatus() async throws -> HelperStatus {
        try await statusHandler()
    }

    func arm(_ intent: ArmIntent) async throws -> HelperStatus {
        recordArm(intent)
        return try await armHandler(intent)
    }

    func disarm(_ intent: DisarmIntent) async throws -> HelperStatus {
        recordDisarm(intent)
        return try await disarmHandler(intent)
    }

    func installBundle(_ bundle: InstallBundleRequest) async throws -> HelperStatus {
        recordInstallBundle(bundle)
        return try await installBundleHandler(bundle)
    }

    func selectExit(_ exit: String) async throws -> HelperStatus {
        try await selectHandler(exit)
    }

    private func recordArm(_ intent: ArmIntent) {
        lock.lock()
        arms.append(intent)
        lock.unlock()
    }

    private func recordDisarm(_ intent: DisarmIntent) {
        lock.lock()
        disarms.append(intent)
        lock.unlock()
    }

    private func recordInstallBundle(_ bundle: InstallBundleRequest) {
        lock.lock()
        installedBundles.append(bundle)
        lock.unlock()
    }
}

/// Records each wait and blocks until `fire` or cancellation.
final class ManualPollClock: PollClock, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [TimeInterval] = []
    private var cursor = 0
    private var intervalWaiter: CheckedContinuation<TimeInterval, Never>?
    private var current: OnceGate?

    func wait(seconds: TimeInterval) async {
        let gate = OnceGate()
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                gate.store(continuation)
                self.noteWaiting(seconds: seconds, gate: gate)
            }
        } onCancel: {
            gate.signal()
        }
    }

    func nextInterval() async -> TimeInterval {
        await withCheckedContinuation { continuation in
            lock.lock()
            if cursor < recorded.count {
                let value = recorded[cursor]
                cursor += 1
                lock.unlock()
                continuation.resume(returning: value)
                return
            }
            intervalWaiter = continuation
            lock.unlock()
        }
    }

    func fire() {
        lock.lock()
        let gate = current
        lock.unlock()
        gate?.signal()
    }

    private func noteWaiting(seconds: TimeInterval, gate: OnceGate) {
        let notify: CheckedContinuation<TimeInterval, Never>?
        lock.lock()
        recorded.append(seconds)
        current = gate
        notify = intervalWaiter
        if notify != nil {
            cursor += 1
            intervalWaiter = nil
        }
        lock.unlock()
        guard let notify else {
            return
        }
        Task { @MainActor in
            notify.resume(returning: seconds)
        }
    }

    private final class OnceGate: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Void, Never>?
        private var fired = false

        func store(_ continuation: CheckedContinuation<Void, Never>) {
            lock.lock()
            if fired {
                lock.unlock()
                continuation.resume()
                return
            }
            self.continuation = continuation
            lock.unlock()
        }

        func signal() {
            lock.lock()
            if fired {
                lock.unlock()
                return
            }
            fired = true
            let continuation = self.continuation
            self.continuation = nil
            lock.unlock()
            continuation?.resume()
        }
    }
}
