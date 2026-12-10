import Foundation
import SegueAILayer
import SegueHelperCore
import SegueHelperProtocol
import XCTest

@testable import SegueReleaseCore

final class ReleaseRestorerTests: XCTestCase {
    func testRestoreClearsAnArmedMachine() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)

        let report = harness.restorer.restore()

        XCTAssertEqual(report.outcome, ReleaseOutcome.restored)
        XCTAssertTrue(report.failures.isEmpty)
        XCTAssertFalse(report.anchorLoaded)
        XCTAssertFalse(harness.commands.anchorLoaded)
        XCTAssertEqual(report.resolverFilesRemoved, ["api.example", "chat.example"])
        XCTAssertEqual(report.resolverFilesRemaining, [])
        // The foreign file, same servers but no marker, survives.
        XCTAssertEqual(
            harness.commands.files[harness.paths.resolverDirectory + "/other.example"],
            "nameserver 127.0.0.1\nport 5354\n"
        )
        // Saved servers are back: explicit on Wi-Fi, DHCP-empty on Ethernet.
        XCTAssertEqual(harness.commands.servers("Wi-Fi"), ["192.0.2.1"])
        XCTAssertEqual(harness.commands.servers("Ethernet"), [])
        XCTAssertEqual(report.dnsRestoredServices, ["Ethernet", "Wi-Fi"])
        XCTAssertEqual(report.dnsMissingServices, [])
        XCTAssertEqual(report.dnsMode, AILayerState.system)
        XCTAssertNil(harness.commands.files[harness.paths.snapshotPath])
        XCTAssertTrue(report.snapshotCleared)
        // The persisted intent is clear, so a helper restart will not re-arm.
        XCTAssertTrue(report.intentCleared)
        let stored = try IntentStore(fileURL: URL(fileURLWithPath: harness.intentPath)).load()
        XCTAssertEqual(stored?.armed, false)
        XCTAssertTrue(harness.commands.invocations.contains {
            $0.contains("-a com.apple/segue.ailock -F all")
        })
        // The hook stays in `pfctl -s Anchors`. Clean means `-sr` has no rules.
        XCTAssertTrue(harness.commands.invocations.contains {
            $0.contains("-a com.apple/segue.ailock -sr")
        })
    }

    func testRestoreIsIdempotent() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)

        let first = harness.restorer.restore()
        XCTAssertEqual(first.outcome, ReleaseOutcome.restored)

        harness.commands.discardLog()
        let second = harness.restorer.restore()
        XCTAssertEqual(second.outcome, ReleaseOutcome.restored)
        XCTAssertTrue(second.failures.isEmpty)
        XCTAssertFalse(second.anchorLoaded)
        XCTAssertEqual(second.resolverFilesRemoved, [])
        XCTAssertEqual(second.resolverFilesRemaining, [])
        XCTAssertEqual(second.dnsMode, AILayerState.system)
        XCTAssertTrue(second.intentCleared)
        XCTAssertTrue(second.snapshotCleared)
        // Nothing to write: no flush, no removal, no DNS assignment.
        XCTAssertFalse(harness.commands.invocations.contains { $0.contains("-F all") })
        XCTAssertFalse(harness.commands.invocations.contains { $0.hasPrefix("remove ") })
        XCTAssertFalse(harness.commands.invocations.contains { $0.contains("-setdnsservers") })
        // The foreign file is still there after both passes.
        XCTAssertNotNil(harness.commands.files[harness.paths.resolverDirectory + "/other.example"])
    }

    func testRestoreOnACleanMachineWritesNothing() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }

        let report = harness.restorer.restore()
        XCTAssertEqual(report.outcome, ReleaseOutcome.restored)
        XCTAssertTrue(report.failures.isEmpty)
        XCTAssertFalse(report.anchorLoaded)
        XCTAssertEqual(report.resolverFilesRemoved, [])
        XCTAssertEqual(report.dnsMode, AILayerState.system)
        XCTAssertTrue(report.intentCleared)
        XCTAssertTrue(report.snapshotCleared)
        XCTAssertFalse(harness.commands.invocations.contains { $0.hasPrefix("remove ") })
        XCTAssertFalse(harness.commands.invocations.contains { $0.contains("-setdnsservers") })
        // No intent file becomes an explicit disarmed record, so a paused
        // helper with armed intent in memory gives it up when it resumes.
        let stored = try IntentStore(fileURL: URL(fileURLWithPath: harness.intentPath)).load()
        XCTAssertEqual(stored?.armed, false)
    }

    /// Restore releases the helper's `pfctl -E` token and drops the record
    /// only once the token is gone.
    func testRestoreReleasesThePFReference() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)
        let record = harness.directory.appendingPathComponent("pf.reference").path
        harness.commands.seedFile(record, contents: "4242\n")
        harness.commands.pfTokens = ["4242", "9001"]

        let report = harness.restorer.restore()
        XCTAssertEqual(report.outcome, ReleaseOutcome.restored)
        XCTAssertEqual(harness.commands.pfTokens, ["9001"], "only Segue's token is released")
        XCTAssertNil(harness.commands.files[record])
    }

    func testFailedPFReferenceReleaseKeepsTheRecordAndIsPartial() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)
        let record = harness.directory.appendingPathComponent("pf.reference").path
        harness.commands.seedFile(record, contents: "4242\n")
        harness.commands.pfTokens = ["4242"]
        harness.commands.failNext = "-X 4242"

        let report = harness.restorer.restore()
        XCTAssertEqual(report.outcome, ReleaseOutcome.partial)
        XCTAssertTrue(report.failures.contains("pf_reference_release_failed"))
        XCTAssertEqual(harness.commands.files[record], "4242\n")

        // A token already gone (a reboot) is not a failure.
        harness.commands.pfTokens = []
        let again = harness.restorer.restore()
        XCTAssertEqual(again.outcome, ReleaseOutcome.restored)
        XCTAssertNil(harness.commands.files[record])
    }

    /// A record that does not name a token is not deleted: it may be the
    /// only handle on a token that keeps PF on.
    func testMalformedPFReferenceIsKeptAndPartial() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        let record = harness.directory.appendingPathComponent("pf.reference").path
        harness.commands.seedFile(record, contents: "garbage\n")
        let report = harness.restorer.restore()
        XCTAssertEqual(report.outcome, ReleaseOutcome.partial)
        XCTAssertEqual(harness.commands.files[record], "garbage\n")
    }

    func testUnreadableIntentIsReplacedWithADisarmedRecord() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try Data("not json".utf8).write(to: URL(fileURLWithPath: harness.intentPath))

        let report = harness.restorer.restore()
        XCTAssertTrue(report.intentCleared)
        let stored = try IntentStore(fileURL: URL(fileURLWithPath: harness.intentPath)).load()
        XCTAssertEqual(stored?.armed, false)
    }

    /// Rule 5: a step that did not prove itself is on disk as a stage and an
    /// allowlisted reason, with no service name and no command text.
    func testRule5ReleaseRecordsTheFirstFailedStepAsACode() throws {
        let failureDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("rf-\(UUID().uuidString.prefix(8))", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: failureDir) }
        let failureURL = failureDir.appendingPathComponent("release.last-failure.json")
        let store = LastFailureStore(fileURL: failureURL, daemon: LastFailureStore.releaseDaemon)
        let harness = try ReleaseHarness(failureStore: store)
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)
        harness.commands.failNext = "-setdnsservers Wi-Fi"

        _ = harness.restorer.restore()

        let recorded = try XCTUnwrap(store.read())
        XCTAssertEqual(recorded.daemon, "release")
        XCTAssertEqual(recorded.stage, .restore)
        XCTAssertEqual(recorded.reason, .dnsRestoreFailed)
        let raw = try String(contentsOf: failureURL, encoding: .utf8)
        XCTAssertFalse(raw.contains("Wi-Fi"), raw)
    }

    func testFailedDNSRestoreKeepsTheSnapshotAndReportsPartial() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)
        // The service the snapshot wants to rewrite refuses the write.
        harness.commands.failNext = "-setdnsservers Wi-Fi"

        let report = harness.restorer.restore()

        XCTAssertEqual(report.outcome, ReleaseOutcome.partial)
        XCTAssertEqual(report.failures, [ReleaseFailure.label(ReleaseFailure.dnsRestore, "Wi-Fi")])
        // The anchor and the files are still cleared; the snapshot survives
        // because the original servers were not put back.
        XCTAssertFalse(report.anchorLoaded)
        XCTAssertEqual(report.resolverFilesRemaining, [])
        XCTAssertFalse(report.snapshotCleared)
        XCTAssertNotNil(harness.commands.files[harness.paths.snapshotPath])
        // The other service was still put back; only Wi-Fi refused.
        XCTAssertEqual(report.dnsRestoredServices, ["Ethernet"])
        XCTAssertEqual(harness.commands.servers("Wi-Fi"), ["127.0.0.1"])
        XCTAssertEqual(harness.commands.servers("Ethernet"), [])
    }

    func testUnflushableAnchorReportsPartialAndKeepsItsWord() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)
        harness.commands.failNext = "-F all"

        let report = harness.restorer.restore()

        XCTAssertEqual(report.outcome, ReleaseOutcome.partial)
        XCTAssertTrue(report.failures.contains(ReleaseFailure.anchorFlush))
        // The read-back tells the truth: the anchor is still loaded.
        XCTAssertTrue(report.anchorLoaded)
        XCTAssertEqual(report.resolverFilesRemaining, [])
        XCTAssertEqual(report.dnsRestoredServices, ["Ethernet", "Wi-Fi"])
        XCTAssertTrue(report.intentCleared)
    }

    func testRestoreStopsTheKernelBeforeClearing() throws {
        var stops = 0
        var invocationsAtStop: [String] = []
        var commands: RecordingReleaseCommands!
        let harness = try ReleaseHarness(stopKernel: {
            stops += 1
            invocationsAtStop = commands.invocations
            return true
        })
        defer { harness.stop() }
        commands = harness.commands
        try ArmedState.install(harness.commands, paths: harness.paths)

        let report = harness.restorer.restore()

        XCTAssertEqual(stops, 1)
        // The kernel stop is the first step: nothing has been flushed yet.
        XCTAssertFalse(invocationsAtStop.contains { $0.contains("-F all") })
        XCTAssertEqual(report.outcome, ReleaseOutcome.restored)
        XCTAssertTrue(report.failures.isEmpty)
    }

    func testFailedKernelStopIsReportedAndKeepsOutcomePartial() throws {
        let harness = try ReleaseHarness(stopKernel: { false })
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)

        let report = harness.restorer.restore()

        XCTAssertEqual(report.outcome, ReleaseOutcome.partial)
        XCTAssertTrue(report.failures.contains(ReleaseFailure.kernelStop))
        // The rest of the escape hatch still ran: a socket that refuses to
        // go must not keep the anchor and the resolver files in place.
        XCTAssertFalse(report.anchorLoaded)
        XCTAssertEqual(report.resolverFilesRemaining, [])
        XCTAssertTrue(report.intentCleared)
    }

    func testRestoreRunsNoRootCommandsForKernelStopWhenNothingToStop() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        // The default fake overrides process control entirely: no signal,
        // no pkill, nothing that would need root in a test.
        _ = harness.restorer.restore()
        XCTAssertFalse(harness.commands.invocations.contains { $0.contains("kill") })
        XCTAssertFalse(harness.commands.invocations.contains { $0.contains("launchctl") })
    }

    func testKernelStopSignalsOnlyTheVerifiedPID() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("k-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let pidPath = directory.appendingPathComponent("kernel.pid").path
        try "4242\n".write(toFile: pidPath, atomically: true, encoding: .utf8)

        var signals: [Int32] = []
        var alive = true
        let stopped = ReleaseKernelStop.stop(
            pidPath: pidPath,
            probe: { pid, name in pid == 4242 && name == "segue-kernel" && alive },
            signal: { pid, sig in signals.append(sig); alive = false; return 0 },
            sleep: { _ in },
            scan: { [] }
        )

        XCTAssertTrue(stopped)
        XCTAssertEqual(signals, [SIGTERM])
        XCTAssertFalse(FileManager.default.fileExists(atPath: pidPath))
    }

    func testKernelStopNeverSignalsAStalePID() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("k-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let pidPath = directory.appendingPathComponent("kernel.pid").path
        try "4243\n".write(toFile: pidPath, atomically: true, encoding: .utf8)

        var signals: [Int32] = []
        let stopped = ReleaseKernelStop.stop(
            pidPath: pidPath,
            // The PID is alive but belongs to some other process.
            probe: { _, _ in false },
            signal: { _, sig in signals.append(sig); return 0 },
            sleep: { _ in },
            scan: { [] }
        )

        XCTAssertTrue(stopped)
        XCTAssertTrue(signals.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: pidPath))
    }

    /// The supervisor could not write its PID file. The live kernel still
    /// owns the routes, so restore finds it by name.
    func testKernelStopFindsAKernelWithoutAPIDFile() throws {
        let pidPath = FileManager.default.temporaryDirectory
            .appendingPathComponent("k-\(UUID().uuidString.prefix(8))/kernel.pid").path
        var signaled: [Int32] = []
        var alive = true
        let stopped = ReleaseKernelStop.stop(
            pidPath: pidPath,
            probe: { pid, _ in pid == 4245 && alive },
            signal: { pid, _ in signaled.append(pid); alive = false; return 0 },
            sleep: { _ in },
            scan: { alive ? [4245] : [] }
        )
        XCTAssertTrue(stopped)
        XCTAssertEqual(signaled, [4245])
    }

    /// A process table that could not be read proves nothing: the stop is
    /// not clean, and the PID file stays for the next restore.
    func testUnreadableProcessTableIsAFailedStop() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("k-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let pidPath = directory.appendingPathComponent("kernel.pid").path
        try "4246\n".write(toFile: pidPath, atomically: true, encoding: .utf8)
        let stopped = ReleaseKernelStop.stop(
            pidPath: pidPath,
            probe: { _, _ in false },
            signal: { _, _ in 0 },
            sleep: { _ in },
            scan: { nil }
        )
        XCTAssertFalse(stopped)
        XCTAssertTrue(FileManager.default.fileExists(atPath: pidPath))
    }

    /// The scan only selects processes running from Segue's install
    /// directory. This test process is not under it, so even its own name
    /// does not match.
    func testScanIgnoresAProcessOutsideTheInstallDirectory() throws {
        let me = getpid()
        let name = try XCTUnwrap(KernelSupervisor.executablePath(pid: me)).split(separator: "/").last.map(String.init)
        let comm = String(try XCTUnwrap(name).prefix(16))
        let anywhere = try XCTUnwrap(KernelSupervisor.livePIDs(named: comm, pathPrefix: "/"))
        XCTAssertTrue(anywhere.contains(me))
        let installed = try XCTUnwrap(
            KernelSupervisor.livePIDs(named: comm, pathPrefix: KernelSupervisor.installedBinPrefix)
        )
        XCTAssertFalse(installed.contains(me))
    }

    func testKernelStopEscalatesToSIGKILL() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("k-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let pidPath = directory.appendingPathComponent("kernel.pid").path
        try "4244\n".write(toFile: pidPath, atomically: true, encoding: .utf8)

        var signals: [Int32] = []
        let stopped = ReleaseKernelStop.stop(
            pidPath: pidPath,
            probe: { _, _ in true },
            signal: { _, sig in signals.append(sig); return 0 },
            sleep: { _ in },
            scan: { [] }
        )

        XCTAssertFalse(stopped)
        XCTAssertEqual(signals, [SIGTERM, SIGKILL])
        // It would not die; the PID file stays for the next restore to retry.
        XCTAssertTrue(FileManager.default.fileExists(atPath: pidPath))
    }

    func testMissingServicesInSnapshotAreReportedNotRestored() throws {
        let harness = try ReleaseHarness()
        defer { harness.stop() }
        try ArmedState.install(harness.commands, paths: harness.paths)
        // The service disappeared after the capture.
        harness.commands.dropService(named: "Ethernet")

        let report = harness.restorer.restore()

        XCTAssertEqual(report.outcome, ReleaseOutcome.restored)
        XCTAssertTrue(report.failures.isEmpty)
        XCTAssertEqual(report.dnsMissingServices, ["Ethernet"])
        XCTAssertEqual(report.dnsRestoredServices, ["Wi-Fi"])
        XCTAssertTrue(report.snapshotCleared)
    }
}
