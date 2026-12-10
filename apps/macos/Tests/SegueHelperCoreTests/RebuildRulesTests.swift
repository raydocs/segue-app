import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol
import XCTest

@testable import SegueHelperCore

/// One test per rule of the Segue rebuild plan that the helper keeps (rule 3
/// lives in `AILayerControllerTests`, the release daemon's half of rule 5 in
/// `ReleaseRestorerTests`). Each names the invariant, so a change that breaks
/// it fails under the rule's number.
final class RebuildRulesTests: XCTestCase {
    private func connected(_ rig: KernelRig) {
        rig.control.status = KernelControlStatus(
            state: "connected", tunInterface: "utun4", routes: "installed"
        )
    }

    private func statusRead(_ rig: KernelRig) throws -> HelperStatus {
        try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status)
    }

    // MARK: rule 1

    /// Only the disarm envelope clears intent. A kernel stuck in reconnect, a
    /// spent restart budget, and a status read leave the stored bytes alone and
    /// the layer held; the watchdog's one effect is to stop the kernel.
    func testRule1OnlyAnExplicitDisarmClearsIntent() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(restartLimit: 1, reconnectDeadline: 12, now: clock.now)
        connected(rig)
        _ = try rig.session.handle(rig.armEnvelope())
        let armedBytes = try Data(contentsOf: rig.intentURL)
        func stillArmed(_ step: String) throws {
            XCTAssertEqual(try Data(contentsOf: rig.intentURL), armedBytes, step)
            XCTAssertTrue(rig.resolverFilePresent(), step)
            XCTAssertNotNil(rig.commands.anchorRules, step)
        }

        // Reconnecting, but not for long enough: nothing happens.
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        let kernel = rig.launcher.latest
        rig.session.watchdogTick()
        clock.advance(11)
        rig.session.watchdogTick()
        XCTAssertEqual(kernel.signals, [])
        // Back to connected resets the window.
        connected(rig)
        rig.session.watchdogTick()
        rig.control.status = KernelControlStatus(state: "reconnecting", tunInterface: "utun4")
        rig.session.watchdogTick()
        clock.advance(11)
        rig.session.watchdogTick()
        XCTAssertEqual(kernel.signals, [], "the deadline counts from the latest reconnect")

        // Past the deadline the watchdog stops the kernel and does nothing else.
        clock.advance(2)
        rig.session.watchdogTick()
        XCTAssertEqual(kernel.signals, [SIGTERM])
        try stillArmed("watchdog expiry")
        let afterWatchdog = try statusRead(rig)
        XCTAssertEqual(afterWatchdog.armed, true)
        XCTAssertEqual(afterWatchdog.lastError, HelperStatusError.kernelReconnectTimeout)
        XCTAssertEqual(afterWatchdog.aiLayer, AILayerState.guardMode)

        // A running, connected kernel is never touched by the watchdog.
        _ = try rig.session.handle(rig.armEnvelope(generation: 5))
        connected(rig)
        let restarted = rig.launcher.latest
        clock.advance(600)
        rig.session.watchdogTick()
        XCTAssertEqual(restarted.signals, [])

        // The restart budget running out is not a disarm either.
        rig.control.status = nil
        restarted.finish(.code(1))
        rig.launcher.latest.finish(.code(1))
        XCTAssertEqual(rig.supervisor.snapshot().state, "kernel_failed")
        XCTAssertTrue(rig.resolverFilePresent())
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, true)

        _ = try rig.session.handle(rig.disarmEnvelope(generation: 6))
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, false)
        XCTAssertFalse(rig.resolverFilePresent())
    }

    /// A corrupt intent file is a clear bit in memory only: startup does not
    /// write it back, start the kernel, or install anything.
    func testRule1StartupNeverRewritesAnUnreadableIntentFile() throws {
        let dir = try temporaryDirectory("rule1-corrupt")
        defer { try? FileManager.default.removeItem(at: dir) }
        let intent = dir.appendingPathComponent("ai-lock.intent")
        try Data("not json".utf8).write(to: intent)
        let failures = LastFailureStore(
            fileURL: dir.appendingPathComponent("helper.last-failure.json"),
            daemon: LastFailureStore.helperDaemon
        )
        let rig = try LayerRig(tunnelUp: false)
        let session = HelperSession(
            store: IntentStore(fileURL: intent),
            kernel: rig.kernel,
            layer: rig.controller,
            reconcileOnInit: true,
            tunnelTimeout: 0,
            failures: failures
        )

        session.reconcileArmedIntent()
        let reply = try session.handle(HelperEnvelope.statusRead())

        XCTAssertEqual(try Data(contentsOf: intent), Data("not json".utf8))
        XCTAssertEqual(reply.status?.armed, false)
        XCTAssertEqual(rig.kernel.starts, 0)
        XCTAssertEqual(failures.read()?.stage, .intentLoad)
        XCTAssertEqual(failures.read()?.reason, .intentUnreadable)
    }

    // MARK: rule 2

    /// Protection is the anchor and the resolver files, tied to the intent
    /// file. A helper that starts with that file armed converges on its own,
    /// with no arm envelope from anyone, and leaves the file as it found it.
    func testRule2NewHelperConvergesFromTheIntentFile() throws {
        let rig = try KernelRig(armedIntent: true)
        let stored = try Data(contentsOf: rig.intentURL)

        XCTAssertNotNil(rig.commands.anchorRules)
        XCTAssertTrue(rig.resolverFilePresent())
        XCTAssertEqual(rig.launcher.procs.count, 1)
        XCTAssertEqual(try Data(contentsOf: rig.intentURL), stored)
        let status = try statusRead(rig)
        XCTAssertEqual(status.armed, true)
        XCTAssertEqual(status.generation, 1)
        XCTAssertEqual(status.held, true)
    }

    /// Drift is repaired by the helper's own timer, not only when a client
    /// reads status: a flushed anchor and a deleted resolver file come back
    /// on the next drift pass once the anchor cache expires.
    func testRule2DriftIsRepairedWithoutAStatusRead() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(now: clock.now)
        connected(rig)
        _ = try rig.session.handle(rig.armEnvelope())
        rig.session.repairDriftTick()

        rig.commands.seedAnchor(nil)
        try rig.commands.removeFile(rig.directory.appendingPathComponent("resolver/example.com").path)
        clock.advance(AILayerController.anchorCacheTTL + 1)
        rig.session.repairDriftTick()

        XCTAssertTrue(try XCTUnwrap(rig.commands.anchorRules).contains("block drop out quick"))
        XCTAssertTrue(rig.resolverFilePresent())
    }

    /// A steady armed layer proves the hold once per drift pass: the main
    /// ruleset, the anchor, and PF enabled. A status read right after it
    /// reuses that proof instead of forking pfctl again.
    func testSteadyDriftPassForksOnlyTheProofReads() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(now: clock.now)
        connected(rig)
        _ = try rig.session.handle(rig.armEnvelope())
        for _ in 0..<2 {
            clock.advance(HelperSession.driftRepairInterval + 1)
            rig.session.repairDriftTick()
        }

        rig.commands.discardLog()
        clock.advance(HelperSession.driftRepairInterval + 1)
        rig.session.repairDriftTick()
        let status = try statusRead(rig)

        XCTAssertEqual(status.held, true)
        XCTAssertEqual(rig.commands.invocations.filter { $0.hasPrefix(SystemPrograms.pfctl) }, [
            "/sbin/pfctl -sr",
            "/sbin/pfctl -a com.apple/segue.ailock -sr",
            "/sbin/pfctl -s info",
        ])
    }

    /// A Restore by the release daemon cleared the intent file. The helper
    /// adopts it even when its own release fails, never re-arms from
    /// memory, and finishes the release on a later drift pass.
    func testAdoptedRestoreIsRetriedNotUndone() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(now: clock.now)
        connected(rig)
        _ = try rig.session.handle(rig.armEnvelope())
        try IntentStore(fileURL: rig.intentURL).save(.disarmed)

        rig.commands.failEveryCall = true
        rig.launcher.latest.finish(.code(0))
        rig.commands.failEveryCall = false
        XCTAssertEqual(try statusRead(rig).armed, false)
        XCTAssertNotNil(rig.commands.anchorRules, "the failed release left the anchor")

        clock.advance(HelperSession.driftRepairInterval + 1)
        rig.session.repairDriftTick()
        XCTAssertNil(rig.commands.anchorRules)
        XCTAssertFalse(rig.resolverFilePresent())
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, false)
    }

    /// A disarm computed before a newer arm landed (the app reconnected
    /// meanwhile) is refused instead of clearing the newer intent.
    func testStaleDisarmDoesNotUndoANewerArm() throws {
        let rig = try KernelRig()
        connected(rig)
        _ = try rig.session.handle(rig.armEnvelope(generation: 4))
        _ = try rig.session.handle(rig.armEnvelope(generation: 4))
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.generation, 5)

        let stale = try rig.session.handle(rig.disarmEnvelope(generation: 4))
        XCTAssertEqual(stale.error?.code, HelperErrorCode.staleGeneration)
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, true)
        XCTAssertNotNil(rig.commands.anchorRules)

        let fresh = try rig.session.handle(rig.disarmEnvelope(generation: 5))
        XCTAssertEqual(fresh.status?.armed, false)
    }

    /// A disarm whose release fails clears intent, answers with an error
    /// (so Restore falls back to the release daemon), and the drift timer
    /// finishes the release later.
    func testFailedReleaseIsAnErrorAndIsRetried() throws {
        let clock = ManualClock(Date(timeIntervalSince1970: 1_000))
        let rig = try KernelRig(now: clock.now)
        connected(rig)
        _ = try rig.session.handle(rig.armEnvelope())
        rig.commands.failEveryCall = true
        let reply = try rig.session.handle(rig.disarmEnvelope())
        rig.commands.failEveryCall = false
        XCTAssertEqual(reply.error?.code, HelperErrorCode.releaseFailed)
        XCTAssertEqual(try IntentStore(fileURL: rig.intentURL).load()?.armed, false)

        clock.advance(HelperSession.driftRepairInterval + 1)
        rig.session.repairDriftTick()
        XCTAssertNil(rig.commands.anchorRules)
        XCTAssertFalse(rig.resolverFilePresent())
    }

    // MARK: rule 4

    /// The status is read from the machine each time it is asked. Resolver
    /// files removed behind the helper's back show up on the next read, and
    /// the intent file holds three fields and no `verified` of any kind.
    func testRule4StatusIsReadFromTheMachineNotRemembered() throws {
        let rig = try KernelRig()
        connected(rig)
        _ = try rig.session.handle(rig.armEnvelope())
        let before = try statusRead(rig)
        XCTAssertEqual(before.resolverFilesPresent, true)
        XCTAssertEqual(before.aiLayer, AILayerState.tunnel)

        // The next read repairs a missing file; make that repair fail so the
        // read has to report what is on disk.
        let path = rig.directory.appendingPathComponent("resolver/example.com").path
        try rig.commands.removeFile(path)
        rig.commands.failResolverWrites = true

        let after = try statusRead(rig)
        XCTAssertEqual(after.resolverFilesPresent, false)
        XCTAssertEqual(after.aiLayer, AILayerState.degraded, "armed and not held is never reported as system")
        XCTAssertEqual(after.evidence.dnsReadback, false)

        let object = try JSONSerialization.jsonObject(with: Data(contentsOf: rig.intentURL))
        let keys = Set(try XCTUnwrap(object as? [String: Any]).keys)
        XCTAssertEqual(keys, ["armed", "generation", "name"])
    }

    // MARK: rule 5

    /// A failure reaches disk as a stage and a code from the allowlist. The
    /// errno text and the path the failing call printed do not.
    func testRule5FailureIsRecordedAsStageAndAllowlistedReason() throws {
        let dir = try temporaryDirectory("rule5")
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("helper.last-failure.json")
        let failures = LastFailureStore(
            fileURL: file,
            daemon: LastFailureStore.helperDaemon,
            now: { Date(timeIntervalSince1970: 1_700_000_000) }
        )
        let rig = try KernelRig(failures: failures)
        rig.commands.resolverWriteErrno = EACCES

        let reply = try rig.session.handle(rig.armEnvelope())

        XCTAssertTrue(reply.status?.lastError?.hasPrefix("io_failed") ?? false)
        let recorded = try XCTUnwrap(failures.read())
        XCTAssertEqual(
            recorded,
            LastFailure(daemon: "helper", stage: .converge, reason: .ioFailed, at: 1_700_000_000)
        )
        let raw = try String(contentsOf: file, encoding: .utf8)
        XCTAssertFalse(raw.contains("Permission"), raw)
        XCTAssertFalse(raw.contains("/resolver/"), raw)
        XCTAssertEqual(try posixMode(at: file), 0o644)

        // Free text collapses to `unexpected`; step labels keep only their code.
        XCTAssertEqual(FailureReason(layerCode: "io_failed errno 13: Permission denied /x"), .ioFailed)
        XCTAssertEqual(FailureReason(layerCode: "resolver_file_foreign"), .resolverFileForeign)
        XCTAssertEqual(FailureReason(layerCode: "guard_port_taken"), .guardPortTaken)
        XCTAssertEqual(FailureReason(layerCode: "token=secret"), .unexpected)
        XCTAssertEqual(FailureReason(releaseFailure: "resolver_remove_failed:example.com"), .resolverRemoveFailed)
        XCTAssertEqual(FailureReason(startupError: HelperSocketError.failed("path")), .socketBindFailed)
    }

    func testRule5ForeignResolverAndGuardPortTakenPersistDistinctReasons() throws {
        let dir = try temporaryDirectory("rule5-layer-reasons")
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("helper.last-failure.json")
        let failures = LastFailureStore(
            fileURL: file,
            daemon: LastFailureStore.helperDaemon,
            now: { Date(timeIntervalSince1970: 1_700_000_123) }
        )
        let rig = try KernelRig(failures: failures)
        rig.commands.seedFile(
            rig.directory.appendingPathComponent("resolver/example.com").path,
            contents: "nameserver 192.0.2.53\n"
        )

        let foreignReply = try rig.session.handle(rig.armEnvelope(generation: 1))
        XCTAssertEqual(foreignReply.status?.lastError, "resolver_file_foreign")
        XCTAssertEqual(
            failures.read(),
            LastFailure(daemon: "helper", stage: .converge, reason: .resolverFileForeign, at: 1_700_000_123)
        )
        let rawForeign = try String(contentsOf: file, encoding: .utf8)
        XCTAssertFalse(rawForeign.contains("example.com"), rawForeign)
        XCTAssertFalse(rawForeign.contains("192.0.2.53"), rawForeign)

        let guardRig = try KernelRig(failures: failures)
        guardRig.commands.guardPortTaken = true
        let guardReply = try guardRig.session.handle(guardRig.armEnvelope(generation: 2))
        XCTAssertEqual(guardReply.status?.lastError, "guard_port_taken")
        XCTAssertEqual(
            failures.read(),
            LastFailure(daemon: "helper", stage: .converge, reason: .guardPortTaken, at: 1_700_000_123)
        )
    }

    // MARK: rule 8

    /// Leftover or in-progress update state is not read by the helper: the
    /// socket and the session answer every verb the same with it present.
    func testRule8UpdateStateNeverGatesHelperIPC() throws {
        let harness = try HelperHarness()
        let update = harness.directory.appendingPathComponent("update", isDirectory: true)
        try FileManager.default.createDirectory(at: update, withIntermediateDirectories: true)
        try Data("{ not json".utf8).write(to: update.appendingPathComponent("plan.json"))
        try Data(#"{"stage":"replacing","code":"in_progress"}"#.utf8)
            .write(to: update.appendingPathComponent("result.json"))
        let rig = try KernelRig()
        let rigUpdate = rig.directory.appendingPathComponent("update", isDirectory: true)
        try FileManager.default.createDirectory(at: rigUpdate, withIntermediateDirectories: true)
        try Data("{ not json".utf8).write(to: rigUpdate.appendingPathComponent("plan.json"))

        let viaSocket = try harness.roundTrip(#"{"version":1,"kind":"status_read"}"#)
        XCTAssertEqual(viaSocket.kind, .status)
        let armed = try rig.session.handle(rig.armEnvelope())
        XCTAssertEqual(armed.status?.armed, true)
        XCTAssertEqual(try rig.session.handle(HelperEnvelope.statusRead()).kind, .status)
        let disarmed = try rig.session.handle(rig.disarmEnvelope())
        XCTAssertEqual(disarmed.status?.armed, false)
    }

    // MARK: refusal codes

    /// The refusal codes are wire strings the app maps to actions. This list is
    /// the contract: renaming one is a protocol break.
    func testRefusalCodesAreStable() {
        XCTAssertEqual(HelperErrorCode.all, [
            "unsupported_version", "malformed", "unauthorized", "internal",
            "dev_verb_refused", "intent_write_failed", "bundle_not_configured",
            "bundle_kernel_config_invalid", "bundle_policy_invalid",
            "bundle_ticket_invalid", "bundle_ai_list_invalid", "bundle_write_failed",
            "exit_invalid", "exit_select_failed", "disarm_reason_refused",
            "stale_generation", "release_failed", "tono_active",
        ])
        XCTAssertEqual(Set(HelperErrorCode.all).count, HelperErrorCode.all.count)
    }

    /// Every code the helper can send is in the inventory a client maps.
    func testInventoryListsEveryRefusalTheHelperSends() {
        for code in [
            HelperErrorCode.staleGeneration,
            HelperErrorCode.releaseFailed,
            HelperErrorCode.tonoActive,
        ] {
            XCTAssertTrue(HelperErrorCode.all.contains(code), code)
        }
    }

    func testRefusalsCarryTheirOwnCode() throws {
        let rig = try KernelRig()
        let pause = try JSONDecoder().decode(
            HelperEnvelope.self, from: Data(#"{"version":1,"kind":"kernel_pause"}"#.utf8)
        )
        XCTAssertEqual(try rig.session.handle(pause).error?.code, HelperErrorCode.devVerbRefused)

        let bundle = InstallBundleRequest(
            kernelConfigJSON: "{}", policyBundleJSON: "{}",
            deviceTicket: "SGT1.a", aiLockExtraText: ""
        )
        XCTAssertEqual(
            try rig.session.handle(HelperEnvelope.installBundle(bundle)).error?.code,
            HelperErrorCode.bundleNotConfigured,
            "this rig has no bundle directory"
        )
    }

    /// An intent that cannot be saved refuses the request and changes nothing:
    /// an arm starts no kernel, and a disarm releases no protection.
    func testUnsavableIntentRefusesArmAndDisarmWithoutChangingAnything() throws {
        let refusedArm = try KernelRig(intentPath: "state/ai-lock.intent")
        try Data("in the way".utf8).write(to: refusedArm.directory.appendingPathComponent("state"))
        let armReply = try refusedArm.session.handle(refusedArm.armEnvelope())
        XCTAssertEqual(armReply.error?.code, HelperErrorCode.intentWriteFailed)
        XCTAssertEqual(refusedArm.launcher.procs.count, 0)
        XCTAssertFalse(refusedArm.resolverFilePresent())
        XCTAssertEqual(try statusRead(refusedArm).armed, false)

        let refusedDisarm = try KernelRig(intentPath: "state/ai-lock.intent")
        connected(refusedDisarm)
        _ = try refusedDisarm.session.handle(refusedDisarm.armEnvelope())
        let state = refusedDisarm.directory.appendingPathComponent("state")
        try FileManager.default.removeItem(at: state)
        try Data("in the way".utf8).write(to: state)
        let kernel = refusedDisarm.launcher.latest
        let disarmReply = try refusedDisarm.session.handle(refusedDisarm.disarmEnvelope())
        XCTAssertEqual(disarmReply.error?.code, HelperErrorCode.intentWriteFailed)
        XCTAssertEqual(kernel.signals, [])
        XCTAssertTrue(refusedDisarm.resolverFilePresent())
        XCTAssertNotNil(refusedDisarm.commands.anchorRules)
        XCTAssertEqual(try statusRead(refusedDisarm).armed, true)
    }
}
