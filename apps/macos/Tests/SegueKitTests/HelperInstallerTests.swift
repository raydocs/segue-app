import Darwin
import Foundation
import SegueHelperProtocol
import ServiceManagement
import XCTest

@testable import SegueKit

final class HelperInstallerTests: XCTestCase {
    func testUserOwnedBundleWithSMAppServiceArtifactsOffersInstaller() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("installer-\(UUID().uuidString)", isDirectory: true)
        let app = tempRoot.appendingPathComponent("Segue.app", isDirectory: true)
        let launchDaemons = app.appendingPathComponent("Contents/Library/LaunchDaemons", isDirectory: true)
        let helpers = app.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let resources = app.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: launchDaemons, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: helpers, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let script = resources.appendingPathComponent("install-helper.sh").path
        XCTAssertTrue(FileManager.default.createFile(
            atPath: script,
            contents: Data("#!/bin/bash\n".utf8),
            attributes: [.posixPermissions: 0o755]
        ))

        let bundle = try XCTUnwrap(Bundle(url: app))
        // Without the SMAppService daemon plist and Mach-O installer, no button is offered.
        XCTAssertNil(SMAppServiceHelperInstaller.inBundle(bundle))

        let plist = launchDaemons.appendingPathComponent("com.segue.installer.plist").path
        XCTAssertTrue(FileManager.default.createFile(
            atPath: plist,
            contents: Data("<plist/>".utf8),
            attributes: [.posixPermissions: 0o644]
        ))
        let daemonBin = helpers.appendingPathComponent("segue-installer").path
        XCTAssertTrue(FileManager.default.createFile(
            atPath: daemonBin,
            contents: Data("#!/bin/sh\n".utf8),
            attributes: [.posixPermissions: 0o755]
        ))

        // Even though the bundle lives in a user-writable directory (like a
        // tester's drag-copied /Applications/Segue.app), SMAppService verifies
        // the binary before elevation, so the installer is now offered.
        XCTAssertNotNil(SMAppServiceHelperInstaller.inBundle(bundle))
    }

    @MainActor
    func testApprovalPendingOpensLoginItemsAndAutoCompletesOnceEnabled() async {
        let service = FakeAppService(disposition: .notRegistered)
        service.registerBehavior = { svc in
            svc.disposition = .requiresApproval
            throw NSError(domain: "SMAppServiceErrorDomain", code: Int(EPERM))
        }
        let client = FakeInstallerClient(installed: false, results: [
            .success(InstallerResult(outcome: InstallerOutcomeCode.installed)),
        ])
        let clock = SteppingPollClock()
        let smInstaller = SMAppServiceHelperInstaller(
            client: client,
            service: service,
            clock: ImmediatePollClock(),
            appearTimeout: 0.2
        )

        var refreshes = 0
        let model = HelperInstallModel(installer: smInstaller, clock: clock) {
            refreshes += 1
        }

        await model.install(helper: .notInstalled)
        XCTAssertEqual(model.lastOutcome, .requiresApproval)
        XCTAssertEqual(service.registerCalls, 1)
        XCTAssertEqual(service.openSettingsCalls, 1)
        XCTAssertTrue(model.canInstall(helper: .notInstalled))
        XCTAssertEqual(refreshes, 0)

        // User toggles Segue ON in System Settings > Login Items.
        service.disposition = .enabled
        client.isInstalled = true
        await clock.advance()
        // Let the @MainActor watcher finish its automatic run.
        for _ in 0..<20 where model.lastOutcome == .requiresApproval {
            await Task.yield()
        }

        XCTAssertEqual(model.lastOutcome, .installed)
        XCTAssertEqual(client.installCalls, 1)
        XCTAssertEqual(refreshes, 1)
    }

    func testCancellationWhileWaitingForSocketLeavesEnabledServiceAlone() async {
        struct CancellingClock: PollClock {
            func wait(seconds: TimeInterval) async {
                withUnsafeCurrentTask { $0?.cancel() }
            }
        }
        let service = FakeAppService(disposition: .enabled)
        let client = FakeInstallerClient(installed: false, results: [
            .failure(InstallerClientError.notInstalled),
        ])
        let installer = SMAppServiceHelperInstaller(
            client: client, service: service, clock: CancellingClock(), appearTimeout: 0.2
        )
        let outcome = await Task { await installer.install() }.value
        XCTAssertEqual(outcome, .cancelled)
        XCTAssertEqual(client.installCalls, 0)
        XCTAssertEqual(service.unregisterCalls, 0)
        XCTAssertEqual(service.registerCalls, 0)
    }

    func testEnabledServiceReRegistersWhenUpdatedExecutableNeedsRefresh() async {
        let service = FakeAppService(disposition: .enabled)
        service.registerBehavior = { svc in
            svc.disposition = .enabled
        }
        // First socket call fails with .transport (executable changed on disk
        // before re-registration); after unregister + register, retry succeeds.
        let client = FakeInstallerClient(installed: true, results: [
            .failure(InstallerClientError.transport),
            .success(InstallerResult(outcome: InstallerOutcomeCode.installed)),
        ])
        let smInstaller = SMAppServiceHelperInstaller(
            client: client,
            service: service,
            clock: ImmediatePollClock(),
            appearTimeout: 0.2
        )

        let outcome = await smInstaller.install()
        XCTAssertEqual(outcome, .installed)
        XCTAssertEqual(service.unregisterCalls, 1)
        XCTAssertEqual(service.registerCalls, 1)
        XCTAssertEqual(client.installCalls, 2)
    }

    func testInvalidSignatureDuringRegistrationFailsWithoutOpeningSettings() async {
        let service = FakeAppService(disposition: .notRegistered)
        service.registerBehavior = { _ in
            throw NSError(domain: "SMAppServiceErrorDomain", code: Int(kSMErrorInvalidSignature))
        }
        let client = FakeInstallerClient(installed: false, results: [])
        let smInstaller = SMAppServiceHelperInstaller(
            client: client,
            service: service,
            clock: ImmediatePollClock()
        )

        let outcome = await smInstaller.install()
        XCTAssertEqual(
            outcome,
            .failed("macOS rejected this app's code signature for background services")
        )
        XCTAssertEqual(service.openSettingsCalls, 0)
    }

    func testInstallerClientRoundTripAndErrorMapping() async throws {
        var fds: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        let clientFD = fds[0]
        let serverFD = fds[1]
        defer {
            _ = Darwin.close(clientFD)
            _ = Darwin.close(serverFD)
        }

        DispatchQueue.global().async {
            let reader = BufferedSocketLineReader(fd: serverFD)
            if let line = try? reader.readLine(limit: 4096),
               let req = try? JSONDecoder().decode(InstallerEnvelope.self, from: line),
               req.kind == .install {
                let reply = InstallerEnvelope.result(
                    InstallerResult(
                        outcome: InstallerOutcomeCode.newerInstalled,
                        detail: "error: build 99 is lower than installed build 104"
                    )
                )
                if let encoded = try? JSONEncoder().encode(reply) {
                    try? BufferedLineSocketIO.writeLine(fd: serverFD, encoded, newline: .always)
                }
            }
        }

        let client = InstallerClient(socket: DescriptorHelperSocket(fd: clientFD))
        let result = try await client.install()
        XCTAssertEqual(result.outcome, InstallerOutcomeCode.newerInstalled)
        XCTAssertEqual(
            SMAppServiceHelperInstaller.mapResult(result),
            .newerInstalled
        )
    }

    @MainActor
    func testRefusedDowngradeHidesTheButtonAndEveryRunRefreshes() async {
        let fake = FakeInstaller(outcomes: [.cancelled, .newerInstalled])
        var refreshes = 0
        let model = HelperInstallModel(installer: fake, clock: nil) { refreshes += 1 }
        XCTAssertTrue(model.canInstall(helper: .unauthorized))
        await model.install(helper: .unauthorized)
        XCTAssertEqual(model.lastOutcome, .cancelled)
        XCTAssertTrue(model.canInstall(helper: .unauthorized))
        XCTAssertEqual(refreshes, 0)
        await model.install(helper: .unauthorized)
        XCTAssertEqual(model.lastOutcome, .newerInstalled)
        XCTAssertFalse(model.canInstall(helper: .unauthorized))
        XCTAssertEqual(refreshes, 1)
        await model.install(helper: .unauthorized)
        XCTAssertEqual(fake.calls, 2)
    }

    /// Exit 3 means a newer helper is there. Once a read-back finds no
    /// helper at all, nothing is left to refuse the install.
    @MainActor
    func testInstallReturnsWhenTheNewerHelperIsGone() async {
        let fake = FakeInstaller(outcomes: [.newerInstalled, .installed])
        let model = HelperInstallModel(installer: fake, clock: nil) {}
        await model.install(helper: .versionMismatch)
        XCTAssertFalse(model.canInstall(helper: .versionMismatch))
        XCTAssertTrue(model.canInstall(helper: .notInstalled))
        await model.install(helper: .notInstalled)
        XCTAssertEqual(fake.calls, 2)
    }

    /// One rule for the banner and the diagnostics row: after an install
    /// that completed, a helper that still refuses this app is not helped
    /// by running the same installer again.
    @MainActor
    func testCompletedInstallStillRefusedOffersNoSecondRun() async {
        let fake = FakeInstaller(outcomes: [.installed, .installed])
        let model = HelperInstallModel(installer: fake, clock: nil) {}
        await model.install(helper: .unauthorized)
        XCTAssertFalse(model.canInstall(helper: .unauthorized))
        XCTAssertFalse(model.canInstall(helper: .versionMismatch))
        await model.install(helper: .unauthorized)
        XCTAssertEqual(fake.calls, 1)
        // A helper that is not answering yet can still be helped.
        XCTAssertTrue(model.canInstall(helper: .notInstalled))
        XCTAssertTrue(model.canInstall(helper: .ready))
    }

    @MainActor
    func testNoBundledInstallerOffersNothing() {
        let model = HelperInstallModel(installer: nil, clock: nil) {}
        XCTAssertFalse(model.canInstall(helper: .notInstalled))
        XCTAssertNil(SMAppServiceHelperInstaller.inBundle(Bundle(for: Self.self)))
    }
}

// MARK: - Fakes

private final class FakeInstaller: HelperInstalling, @unchecked Sendable {
    private var outcomes: [HelperInstallOutcome]
    private(set) var calls = 0

    init(outcomes: [HelperInstallOutcome]) {
        self.outcomes = outcomes
    }

    func install() async -> HelperInstallOutcome {
        calls += 1
        return outcomes.removeFirst()
    }
}

private final class FakeAppService: AppServiceControlling, @unchecked Sendable {
    var disposition: AppServiceDisposition
    var registerBehavior: ((FakeAppService) throws -> Void)?
    private(set) var registerCalls = 0
    private(set) var unregisterCalls = 0
    private(set) var openSettingsCalls = 0

    init(disposition: AppServiceDisposition) {
        self.disposition = disposition
    }

    func register() throws {
        registerCalls += 1
        if let registerBehavior {
            try registerBehavior(self)
        }
    }

    func unregister() async throws {
        unregisterCalls += 1
        disposition = .notRegistered
    }

    func openSystemSettingsLoginItems() {
        openSettingsCalls += 1
    }
}

private final class FakeInstallerClient: InstallerControlling, @unchecked Sendable {
    var isInstalled: Bool
    private var results: [Result<InstallerResult, Error>]
    private(set) var installCalls = 0

    init(installed: Bool, results: [Result<InstallerResult, Error>]) {
        self.isInstalled = installed
        self.results = results
    }

    func install() async throws -> InstallerResult {
        installCalls += 1
        return try results.removeFirst().get()
    }
}

private struct ImmediatePollClock: PollClock {
    func wait(seconds: TimeInterval) async {}
}

@MainActor
private final class SteppingPollClock: PollClock, @unchecked Sendable {
    private var waiters: [CheckedContinuation<Void, Never>] = []

    nonisolated func wait(seconds: TimeInterval) async {
        await withCheckedContinuation { continuation in
            Task { @MainActor in
                self.waiters.append(continuation)
            }
        }
    }

    func advance() async {
        for _ in 0..<20 where waiters.isEmpty {
            await Task.yield()
        }
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume()
        }
    }
}
