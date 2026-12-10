import XCTest

@testable import SegueKit

/// Restore network: the helper is asked first, the release daemon is the
/// fallback when the helper cannot answer (`docs/design/macos.md` §3).
@MainActor
final class RestoreNetworkTests: XCTestCase {
    private let home = "/Users/example"

    func testStuckHelperFallsBackToTheReleaseDaemon() async throws {
        let parts = try await makeParts(
            helperDisarm: { _ in
                // Accepts the request, never answers in time. Self-bounded so
                // the abandoned race does not linger past the test run.
                try await Task.sleep(nanoseconds: 5_000_000_000)
                return Self.disarmedHelper
            }
        )
        parts.model.requestRestoreNetwork()
        await parts.model.confirmRestoreNetwork()

        // The helper was asked, and the release daemon finished the job.
        XCTAssertEqual(parts.helper.disarmIntents.map(\.intent), [.userDisconnect])
        XCTAssertEqual(parts.release.restoreCalls, 1)
        XCTAssertEqual(parts.model.notice, ConnectionModel.networkRestoredNotice)
        XCTAssertNil(parts.model.lastError)
        XCTAssertFalse(parts.model.showsConnected)
        XCTAssertFalse(parts.model.helperArmed)
        XCTAssertFalse(parts.model.isGuarding)
        XCTAssertFalse(parts.model.isBusy)
        XCTAssertFalse(parts.model.restoreNeedsConfirmation)
        // The kernel is disconnected either way.
        XCTAssertEqual(parts.client.disconnectCalls, 1)
    }

    /// A menu poll while the helper stalls must not cancel the fallback the
    /// user confirmed.
    func testPollDuringStalledDisarmStillFallsBack() async throws {
        final class Box: @unchecked Sendable { var model: ConnectionModel? }
        let box = Box()
        let parts = try await makeParts(helperDisarm: { _ in
            await box.model?.pollRefresh()
            try await Task.sleep(nanoseconds: 5_000_000_000)
            return Self.disarmedHelper
        })
        box.model = parts.model
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.release.restoreCalls, 1)
        XCTAssertEqual(parts.model.notice, ConnectionModel.networkRestoredNotice)
    }

    /// The same poll must not hide a failed fallback either: the user
    /// confirmed Restore and has to see that it did not happen.
    func testPollDuringStalledDisarmStillShowsAFailedFallback() async throws {
        final class Box: @unchecked Sendable { var model: ConnectionModel? }
        let box = Box()
        let parts = try await makeParts(
            helperDisarm: { _ in
                await box.model?.pollRefresh()
                try await Task.sleep(nanoseconds: 5_000_000_000)
                return Self.disarmedHelper
            },
            releaseHandler: { throw ReleaseClientError.transport }
        )
        box.model = parts.model
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.release.restoreCalls, 1)
        XCTAssertNil(parts.model.notice)
        XCTAssertEqual(parts.model.lastError, "Couldn't reach the release daemon on this Mac.")
    }

    func testAnsweringHelperMeansNoReleaseDaemon() async throws {
        let parts = try await makeParts(helperDisarm: { _ in Self.disarmedHelper })
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.helper.disarmIntents.count, 1)
        XCTAssertEqual(parts.release.restoreCalls, 0)
        XCTAssertNil(parts.model.notice)
        XCTAssertFalse(parts.model.showsConnected)
        XCTAssertEqual(parts.client.disconnectCalls, 1)
    }

    func testDeadHelperSocketFallsBackToo() async throws {
        let parts = try await makeParts(helperDisarm: { _ in
            throw HelperClientError.transport
        })
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.release.restoreCalls, 1)
        XCTAssertEqual(parts.model.notice, ConnectionModel.networkRestoredNotice)
    }

    func testUninstalledHelperFallsBackToo() async throws {
        let parts = try await makeParts(helperDisarm: { _ in
            throw HelperClientError.notInstalled
        })
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.release.restoreCalls, 1)
        XCTAssertEqual(parts.model.notice, ConnectionModel.networkRestoredNotice)
    }

    /// Intent cleared but the helper could not release the layer: the
    /// release daemon finishes the job.
    func testHelperReleaseFailureFallsBack() async throws {
        let parts = try await makeParts(helperDisarm: { _ in
            throw HelperClientError.rejected(code: "release_failed")
        })
        await parts.model.confirmRestoreAfterAsking()
        XCTAssertEqual(parts.release.restoreCalls, 1)
        XCTAssertEqual(parts.model.notice, ConnectionModel.networkRestoredNotice)
    }

    /// A failed Restore stays on screen through a later successful poll.
    func testLaterPollKeepsAFailedRestoreError() async throws {
        let parts = try await makeParts(
            helperDisarm: { _ in throw HelperClientError.transport },
            releaseHandler: { throw ReleaseClientError.transport }
        )
        await parts.model.confirmRestoreAfterAsking()
        await parts.model.pollRefresh()
        XCTAssertEqual(parts.model.lastError, "Couldn't reach the release daemon on this Mac.")
    }

    /// A failed Restore stays on screen through a later failed poll too.
    func testLaterFailedPollKeepsAFailedRestoreError() async throws {
        let parts = try await makeParts(
            helperDisarm: { _ in throw HelperClientError.transport },
            releaseHandler: { throw ReleaseClientError.transport }
        )
        await parts.model.confirmRestoreAfterAsking()
        parts.helper.statusHandler = { throw HelperClientError.notInstalled }
        await parts.model.pollRefresh()
        XCTAssertEqual(parts.model.lastError, "Couldn't reach the release daemon on this Mac.")
        parts.helper.statusHandler = { throw HelperClientError.transport }
        await parts.model.pollRefresh()
        XCTAssertEqual(parts.model.lastError, "Couldn't reach the release daemon on this Mac.")
    }

    /// A disarm computed before a reconnect is refused as stale; the app
    /// re-reads the generation and sends it once more.
    func testStaleDisarmIsRetriedWithTheCurrentGeneration() async throws {
        final class Count: @unchecked Sendable { var gens: [UInt64] = [] }
        let count = Count()
        let parts = try await makeParts(helperDisarm: { intent in
            count.gens.append(intent.generation)
            if count.gens.count == 1 { throw HelperClientError.rejected(code: "stale_generation") }
            return Self.disarmedHelper
        })
        await parts.model.confirmRestoreAfterAsking()
        XCTAssertEqual(count.gens.count, 2)
        XCTAssertEqual(parts.release.restoreCalls, 0)
        XCTAssertNil(parts.model.lastError)
    }

    func testDefinitiveRefusalDoesNotFallBack() async throws {
        let parts = try await makeParts(helperDisarm: { _ in
            throw HelperClientError.unauthorized
        })
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.release.restoreCalls, 0)
        XCTAssertEqual(parts.model.helperAvailability, .unauthorized)
        XCTAssertNil(parts.model.notice)
        // Restore cannot succeed now, so it is not offered again (rule 6).
        XCTAssertFalse(parts.model.canRestoreNetwork)
        parts.model.requestRestoreNetwork()
        XCTAssertFalse(parts.model.restoreNeedsConfirmation)
    }

    /// With the helper missing only the release daemon could restore. When
    /// its socket is gone too, Restore cannot finish and is not offered.
    func testRestoreIsNotOfferedWhenNeitherDaemonIsInstalled() async throws {
        let parts = try await makeParts(helperDisarm: { _ in throw HelperClientError.notInstalled })
        parts.helper.statusHandler = { throw HelperClientError.notInstalled }
        parts.release.isInstalled = false
        await parts.model.pollRefresh()

        XCTAssertEqual(parts.model.helperAvailability, .notInstalled)
        XCTAssertFalse(parts.model.canRestoreNetwork)
        parts.model.requestRestoreNetwork()
        XCTAssertFalse(parts.model.restoreNeedsConfirmation)
        // The release daemon alone can still do it.
        parts.release.isInstalled = true
        XCTAssertTrue(parts.model.canRestoreNetwork)
    }

    /// A poll that finds the helper refusing this app closes an open
    /// confirmation: confirming would only send a request it refuses.
    func testConfirmationClosesWhenAPollTurnsUnauthorized() async throws {
        let parts = try await makeParts(helperDisarm: { _ in Self.disarmedHelper })
        parts.model.requestRestoreNetwork()
        XCTAssertTrue(parts.model.restoreNeedsConfirmation)
        parts.helper.statusHandler = { throw HelperClientError.unauthorized }
        await parts.model.pollRefresh()

        XCTAssertEqual(parts.model.helperAvailability, .unauthorized)
        XCTAssertFalse(parts.model.restoreNeedsConfirmation)
        await parts.model.confirmRestoreNetwork()
        XCTAssertEqual(parts.helper.disarmIntents.count, 0)
        XCTAssertEqual(parts.release.restoreCalls, 0)
    }

    func testFailedReleaseSurfacesItsOwnError() async throws {
        let parts = try await makeParts(
            helperDisarm: { _ in throw HelperClientError.transport },
            releaseHandler: { throw ReleaseClientError.transport }
        )
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.release.restoreCalls, 1)
        XCTAssertNil(parts.model.notice)
        XCTAssertEqual(parts.model.lastError, "Couldn't reach the release daemon on this Mac.")
        XCTAssertFalse(parts.model.isBusy)
    }

    func testPartialReadBackIsNotCalledRestored() async throws {
        let parts = try await makeParts(
            helperDisarm: { _ in throw HelperClientError.transport },
            releaseHandler: { Self.partialReport }
        )
        await parts.model.confirmRestoreAfterAsking()

        XCTAssertEqual(parts.model.notice, ConnectionModel.networkPartiallyRestoredNotice)
    }

    func testPlainDisconnectNeverUsesTheReleaseDaemon() async throws {
        let parts = try await makeParts(helperDisarm: { _ in
            throw HelperClientError.transport
        })
        await parts.model.disconnect()

        XCTAssertEqual(parts.helper.disarmIntents.count, 1)
        XCTAssertEqual(parts.release.restoreCalls, 0)
        XCTAssertEqual(parts.model.lastError, "Couldn't reach the helper on this Mac.")
    }

    // MARK: - parts

    private struct Parts {
        var model: ConnectionModel
        var client: RestoreControlClient
        var helper: FakeHelper
        var release: FakeRelease
    }

    private func makeParts(
        helperDisarm: @escaping (DisarmIntent) async throws -> HelperStatus,
        releaseHandler: @escaping () async throws -> ReleaseReport = { RestoreNetworkTests.cleanReport }
    ) async throws -> Parts {
        let connected = try Fixtures.status("status-connected")
        var down = connected
        down.state = .disconnected
        down.revoked = false
        let client = RestoreControlClient()
        client.statusHandler = { connected }
        client.connectHandler = { connected }
        client.disconnectHandler = { down }
        let helper = FakeHelper()
        let up = Self.armedHelper
        helper.statusHandler = { up }
        helper.armHandler = { _ in up }
        helper.disarmHandler = helperDisarm
        let release = FakeRelease()
        release.restoreHandler = releaseHandler
        let model = ConnectionModel(
            client: client,
            configFolder: URL(fileURLWithPath: home),
            homePath: home,
            helper: helper,
            release: release,
            restoreHelperTimeout: 0.2,
            startsPolling: false
        )
        await model.connect()
        XCTAssertTrue(model.showsConnected)
        return Parts(model: model, client: client, helper: helper, release: release)
    }

    private static var armedHelper: HelperStatus {
        helperStatus(armed: true, utun: true)
    }

    private static var disarmedHelper: HelperStatus {
        helperStatus(armed: false, utun: false)
    }

    private static func helperStatus(armed: Bool, utun: Bool) -> HelperStatus {
        HelperStatus(
            armed: armed,
            generation: 4,
            held: armed,
            tunInterface: utun ? "utun4" : nil,
            rulesDigest: "abc123",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: utun),
            lastError: nil,
            aiLayer: nil,
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(state: "running", pid: nil, lastExit: nil)
        )
    }

    private static var cleanReport: ReleaseReport {
        ReleaseReport(
            anchorLoaded: false,
            resolverFilesRemoved: ["api.example"],
            resolverFilesRemaining: [],
            dnsRestoredServices: ["Wi-Fi"],
            dnsMissingServices: [],
            dnsMode: "system",
            intentCleared: true,
            snapshotCleared: true,
            failures: [],
            outcome: ReleaseOutcome.restored
        )
    }

    private static var partialReport: ReleaseReport {
        ReleaseReport(
            anchorLoaded: true,
            resolverFilesRemoved: [],
            resolverFilesRemaining: ["api.example"],
            dnsRestoredServices: [],
            dnsMissingServices: [],
            dnsMode: "guard",
            intentCleared: false,
            snapshotCleared: false,
            failures: [ReleaseFailureSamples.anchorFlush],
            outcome: ReleaseOutcome.partial
        )
    }
}

/// Control client that counts disconnects; the handlers are set per test.
private final class RestoreControlClient: ControlClient, @unchecked Sendable {
    var statusHandler: () async throws -> KernelStatus
    var connectHandler: () async throws -> KernelStatus
    var disconnectHandler: () async throws -> KernelStatus
    private let lock = NSLock()
    private var disconnects = 0

    var disconnectCalls: Int {
        lock.lock()
        defer { lock.unlock() }
        return disconnects
    }

    init() {
        let fail: () async throws -> KernelStatus = { throw KernelControlError.transport }
        statusHandler = fail
        connectHandler = fail
        disconnectHandler = fail
    }

    func status() async throws -> KernelStatus {
        try await statusHandler()
    }

    func connect() async throws -> KernelStatus {
        try await connectHandler()
    }

    func disconnect() async throws -> KernelStatus {
        recordDisconnect()
        return try await disconnectHandler()
    }

    private func recordDisconnect() {
        lock.lock()
        disconnects += 1
        lock.unlock()
    }

    func selectExit(_ exit: String) async throws -> KernelStatus {
        throw KernelControlError.transport
    }
}

private enum ReleaseFailureSamples {
    static let anchorFlush = "anchor_flush_failed"
}

private final class FakeRelease: ReleaseControlling, @unchecked Sendable {
    var restoreHandler: () async throws -> ReleaseReport = { ReleaseReport(
        anchorLoaded: false,
        resolverFilesRemoved: [],
        resolverFilesRemaining: [],
        dnsRestoredServices: [],
        dnsMissingServices: [],
        dnsMode: "system",
        intentCleared: true,
        snapshotCleared: true,
        failures: [],
        outcome: ReleaseOutcome.restored
    ) }
    var isInstalled = true
    private let lock = NSLock()
    private var calls = 0

    var restoreCalls: Int {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }

    func restore() async throws -> ReleaseReport {
        recordRestore()
        return try await restoreHandler()
    }

    private func recordRestore() {
        lock.lock()
        calls += 1
        lock.unlock()
    }
}

extension ConnectionModel {
    /// Ask, then confirm, as the menu's two clicks do.
    fileprivate func confirmRestoreAfterAsking() async {
        requestRestoreNetwork()
        XCTAssertTrue(restoreNeedsConfirmation)
        await confirmRestoreNetwork()
    }
}
