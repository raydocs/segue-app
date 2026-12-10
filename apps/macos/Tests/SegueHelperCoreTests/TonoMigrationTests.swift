import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol
import XCTest

@testable import SegueHelperCore

/// In-memory harness for `TonoMigrator` and `HelperSession` covering every row
/// of `docs/design/macos.md` §8 without touching host PF, launchd, or `/etc`.
final class FakeTonoSystemCommands: SystemCommands {
    struct ProxyConfig: Equatable {
        var enabled: Bool = false
        var server: String = ""
        var port: UInt16 = 0
    }

    var files: [String: String] = [:]
    var loadedLabels: Set<String> = []
    var runningLabels: Set<String> = []
    var disabledLabels: Set<String> = []
    var psLines: [String] = []
    var pfAnchors: [String: String] = [:]
    var mainCallsAppleWildcard = true
    var pfEnabled = false
    var pfTokens: [String] = []
    var blackholePrefixes: Set<String> = []
    var foreignRoutes: Set<String> = []
    var serviceDNS: [String: [String]] = ["Wi-Fi": []]
    var proxies: [String: [TonoProxyKind: ProxyConfig]] = ["Wi-Fi": [:]]
    var guardPort: UInt16?
    var invocations: [String] = []
    var tonoToolHandler: (([String], FakeTonoSystemCommands) -> SystemCommandOutput)?

    private var nextToken = 5_000_000_001

    let tonoPaths = TonoMigrationPaths(
        helperBinaryPath: "/Library/PrivilegedHelperTools/tono-core-helper",
        supportDirectoryPath: "/Library/Application Support/Tono",
        ledgerPath: "/Library/Application Support/Tono/Updates/ledger.json",
        pfConfPath: "/etc/pf.conf",
        resolverDirectory: "/etc/resolver",
        handoffFailurePath: "/Library/Application Support/Segue/tono-handoff.json"
    )

    func run(program: String, arguments: [String], standardInput: String?) throws -> SystemCommandOutput {
        invocations.append("\(program) \(arguments.joined(separator: " "))")
        switch program {
        case tonoPaths.helperBinaryPath:
            if let tonoToolHandler {
                return tonoToolHandler(arguments, self)
            }
            return defaultTonoTool(arguments)
        case tonoPaths.launchctlPath:
            return launchctl(arguments)
        case tonoPaths.pfctlPath:
            return pfctl(arguments, standardInput)
        case tonoPaths.routePath:
            return route(arguments)
        case tonoPaths.networksetupPath:
            return networksetup(arguments)
        case tonoPaths.psPath:
            return SystemCommandOutput(
                status: 0,
                stdout: psLines.joined(separator: "\n") + (psLines.isEmpty ? "" : "\n"),
                stderr: ""
            )
        default:
            return SystemCommandOutput(status: 127, stdout: "", stderr: "unexpected \(program)")
        }
    }

    func readTextFile(_ path: String) throws -> String {
        guard let body = files[path] else {
            throw SystemCommandError.io("missing \(path)")
        }
        return body
    }

    func writeTextFile(_ path: String, _ contents: String) throws {
        if path.hasPrefix(tonoPaths.supportDirectoryPath + "/") || path == tonoPaths.supportDirectoryPath {
            XCTFail("Segue must never write into Tono's directory: \(path)")
        }
        files[path] = contents
    }

    func removeFile(_ path: String) throws {
        if path.hasPrefix(tonoPaths.supportDirectoryPath + "/") || path == tonoPaths.supportDirectoryPath {
            XCTFail("Segue must never delete inside Tono's directory: \(path)")
        }
        files[path] = nil
    }

    func fileExists(_ path: String) -> Bool {
        files[path] != nil
    }

    func listDirectory(_ path: String) throws -> [String] {
        let prefix = path.hasSuffix("/") ? path : path + "/"
        var entries: Set<String> = []
        for key in files.keys where key.hasPrefix(prefix) {
            let rest = key.dropFirst(prefix.count)
            if let first = rest.split(separator: "/").first {
                entries.insert(String(first))
            }
        }
        return entries.sorted()
    }

    func startGuardListener(address: String, port: UInt16, responder: GuardResponder) throws {
        guardPort = port
    }

    func stopGuardListener() throws {
        guardPort = nil
    }

    func guardIsListening() -> Bool {
        guardPort != nil
    }

    // MARK: - Fake tools

    private func defaultTonoTool(_ arguments: [String]) -> SystemCommandOutput {
        switch arguments {
        case ["--emergency-reset"]:
            pfAnchors["tono.killswitch"] = nil
            for key in Array(files.keys) where key.hasPrefix("/etc/resolver/") {
                if files[key]?.trimmingCharacters(in: .whitespacesAndNewlines) == "nameserver 192.0.2.1" {
                    files[key] = nil
                }
            }
            blackholePrefixes.removeAll()
            if let pf = files[tonoPaths.pfConfPath] {
                files[tonoPaths.pfConfPath] = TonoMigrator.removeTonoHooks(from: pf)
            }
            loadedLabels.remove(TonoMigrator.coreHelperLabel)
            loadedLabels.remove(TonoMigrator.releaseLabel)
            files[tonoPaths.helperBinaryPath] = nil
            return SystemCommandOutput(
                status: 0,
                stdout: "Tono helper installation removed. Reopen Tono to reinstall it.\n",
                stderr: ""
            )
        case ["--emergency-disarm"]:
            pfAnchors["tono.killswitch"] = nil
            for key in Array(files.keys) where key.hasPrefix("/etc/resolver/") {
                if files[key]?.trimmingCharacters(in: .whitespacesAndNewlines) == "nameserver 192.0.2.1" {
                    files[key] = nil
                }
            }
            blackholePrefixes.removeAll()
            return SystemCommandOutput(
                status: 0,
                stdout: "Tono network protection is disarmed. Update evidence was kept.\n",
                stderr: ""
            )
        default:
            return SystemCommandOutput(status: 2, stdout: "", stderr: "unknown flag")
        }
    }

    private func launchctl(_ arguments: [String]) -> SystemCommandOutput {
        if arguments.count == 2, arguments[0] == "print" {
            let label = String(arguments[1].dropFirst("system/".count))
            guard loadedLabels.contains(label) else {
                return SystemCommandOutput(status: 113, stdout: "", stderr: "Could not find service")
            }
            let state = runningLabels.contains(label) ? "state = running\npid = 912\n" : "state = waiting\n"
            return SystemCommandOutput(status: 0, stdout: state, stderr: "")
        }
        if arguments.count == 2, arguments[0] == "bootout" {
            let label = String(arguments[1].dropFirst("system/".count))
            loadedLabels.remove(label)
            runningLabels.remove(label)
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments.count == 2, arguments[0] == "disable" {
            let label = String(arguments[1].dropFirst("system/".count))
            disabledLabels.insert(label)
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments == ["print-disabled", "system"] {
            let body = disabledLabels.sorted().map { "\t\t\"\($0)\" => disabled" }.joined(separator: "\n")
            return SystemCommandOutput(status: 0, stdout: "disabled services = {\n\(body)\n}\n", stderr: "")
        }
        return SystemCommandOutput(status: 1, stdout: "", stderr: "unexpected launchctl \(arguments)")
    }

    private func pfctl(_ arguments: [String], _ stdin: String?) -> SystemCommandOutput {
        if arguments == ["-s", "Anchors"] {
            let top = pfAnchors.keys.filter { !$0.hasPrefix("com.apple/") }.sorted()
            return SystemCommandOutput(status: 0, stdout: top.map { "  \($0)" }.joined(separator: "\n") + "\n", stderr: "")
        }
        if arguments == ["-a", "com.apple", "-s", "Anchors"] {
            let sub = pfAnchors.keys.filter { $0.hasPrefix("com.apple/") }.sorted()
            return SystemCommandOutput(status: 0, stdout: sub.map { "  \($0)" }.joined(separator: "\n") + "\n", stderr: "")
        }
        if arguments.count == 3, arguments[0] == "-a", arguments[2] == "-sr" {
            return SystemCommandOutput(status: 0, stdout: pfAnchors[arguments[1]] ?? "", stderr: "")
        }
        if arguments.count == 4, arguments[0] == "-a", arguments[2] == "-F", arguments[3] == "all" {
            // Match real macOS pfctl: the anchor key remains in `-s Anchors`,
            // while its rules become empty.
            if pfAnchors[arguments[1]] != nil {
                pfAnchors[arguments[1]] = ""
            }
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments == ["-a", PFAnchorRenderer.anchorName, "-f", "-"] {
            pfAnchors[PFAnchorRenderer.anchorName] = stdin ?? ""
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments == ["-sr"] {
            var lines = ["scrub-anchor \"com.apple/*\" all fragment reassemble"]
            if mainCallsAppleWildcard { lines.append("anchor \"com.apple/*\" all") }
            return SystemCommandOutput(status: 0, stdout: lines.joined(separator: "\n") + "\n", stderr: "")
        }
        if arguments == ["-s", "info"] {
            let text = pfEnabled ? "Status: Enabled for 0 days\n" : "Status: Disabled\n"
            return SystemCommandOutput(status: 0, stdout: text, stderr: "")
        }
        if arguments == ["-s", "References"] {
            let rows = pfTokens.map { "1 pfctl \($0) 0 days" }
            return SystemCommandOutput(status: 0, stdout: (["TOKENS:"] + rows).joined(separator: "\n"), stderr: "")
        }
        if arguments == ["-E"] {
            let token = String(nextToken)
            nextToken += 1
            pfTokens.append(token)
            pfEnabled = true
            return SystemCommandOutput(status: 0, stdout: "", stderr: "pf enabled\nToken : \(token)\n")
        }
        if arguments.count == 2, arguments[0] == "-X" {
            pfTokens.removeAll { $0 == arguments[1] }
            if pfTokens.isEmpty { pfEnabled = false }
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments.count == 4, arguments[0] == "-k", arguments[2] == "-k" {
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        return SystemCommandOutput(status: 1, stdout: "", stderr: "unexpected pfctl \(arguments)")
    }

    private func route(_ arguments: [String]) -> SystemCommandOutput {
        guard arguments.count == 5, arguments[0] == "-n", arguments[3] == "-net" else {
            return SystemCommandOutput(status: 1, stdout: "", stderr: "unexpected route \(arguments)")
        }
        let action = arguments[1]
        let prefix = arguments[4]
        if action == "get" {
            let (dest, mask) = prefix == TonoMigrator.ipv4BlackholePrefix
                ? ("160.79.104.0", "255.255.254.0")
                : ("2607:6bc0::", "ffff:ffff:ffff::")
            if blackholePrefixes.contains(prefix) {
                let body = """
                   route to: \(dest)
                destination: \(dest)
                       mask: \(mask)
                      flags: <UP,GATEWAY,BLACKHOLE,STATIC>
                """
                return SystemCommandOutput(status: 0, stdout: body + "\n", stderr: "")
            }
            if foreignRoutes.contains(prefix) {
                let body = """
                   route to: \(dest)
                destination: \(dest)
                       mask: \(mask)
                      flags: <UP,GATEWAY,STATIC>
                """
                return SystemCommandOutput(status: 0, stdout: body + "\n", stderr: "")
            }
            return SystemCommandOutput(
                status: 0,
                stdout: "route: writing to routing socket: not in table\n",
                stderr: ""
            )
        }
        if action == "delete" {
            blackholePrefixes.remove(prefix)
            foreignRoutes.remove(prefix)
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        return SystemCommandOutput(status: 1, stdout: "", stderr: "unexpected route \(arguments)")
    }

    private func networksetup(_ arguments: [String]) -> SystemCommandOutput {
        if arguments == ["-listnetworkserviceorder"] {
            var lines = ["An asterisk (*) denotes that a network service is disabled.", ""]
            for (idx, name) in serviceDNS.keys.sorted().enumerated() {
                lines.append("(\(idx + 1)) \(name)")
                lines.append("(Hardware Port: \(name), Device: en\(idx))")
                lines.append("")
            }
            return SystemCommandOutput(status: 0, stdout: lines.joined(separator: "\n"), stderr: "")
        }
        if arguments.count == 2, arguments[0] == "-getdnsservers" {
            let servers = serviceDNS[arguments[1]] ?? []
            if servers.isEmpty {
                return SystemCommandOutput(
                    status: 0,
                    stdout: "There aren't any DNS Servers set on \(arguments[1]).\n",
                    stderr: ""
                )
            }
            return SystemCommandOutput(status: 0, stdout: servers.joined(separator: "\n") + "\n", stderr: "")
        }
        if arguments.count >= 3, arguments[0] == "-setdnsservers" {
            let requested = Array(arguments.dropFirst(2))
            serviceDNS[arguments[1]] = requested == ["Empty"] ? [] : requested
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        let getMap: [String: TonoProxyKind] = [
            "-getwebproxy": .web,
            "-getsecurewebproxy": .secureWeb,
            "-getsocksfirewallproxy": .socks,
        ]
        if arguments.count == 2, let kind = getMap[arguments[0]] {
            let cfg = proxies[arguments[1]]?[kind] ?? ProxyConfig()
            let text = """
            Enabled: \(cfg.enabled ? "Yes" : "No")
            Server: \(cfg.server)
            Port: \(cfg.port)
            Authenticated Proxy Enabled: 0
            """
            return SystemCommandOutput(status: 0, stdout: text + "\n", stderr: "")
        }
        let setMap: [String: TonoProxyKind] = [
            "-setwebproxystate": .web,
            "-setsecurewebproxystate": .secureWeb,
            "-setsocksfirewallproxystate": .socks,
        ]
        if arguments.count == 3, let kind = setMap[arguments[0]] {
            var map = proxies[arguments[1]] ?? [:]
            var cfg = map[kind] ?? ProxyConfig()
            cfg.enabled = arguments[2].lowercased() == "on"
            map[kind] = cfg
            proxies[arguments[1]] = map
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        return SystemCommandOutput(status: 1, stdout: "", stderr: "unexpected networksetup \(arguments)")
    }
}

final class TonoMigrationTests: XCTestCase {
    private struct MigrationRig {
        let directory: URL
        let intentURL: URL
        let commands: FakeTonoSystemCommands
        let migrator: TonoMigrator
        let session: HelperSession
        let launcher: FakeLauncher
        let failures: LastFailureStore
    }

    private func makeRig(
        probe: LoopbackListenerProbe = .noneListening,
        clock: ManualClock = ManualClock(Date(timeIntervalSince1970: 1_000))
    ) throws -> MigrationRig {
        let directory = try temporaryDirectory("tono-mig")
        addTeardownBlock {
            try? FileManager.default.removeItem(at: directory)
        }
        let commands = FakeTonoSystemCommands()
        let intentURL = directory.appendingPathComponent("ai-lock.intent")
        let failures = LastFailureStore(
            fileURL: directory.appendingPathComponent("helper.last-failure.json"),
            daemon: LastFailureStore.helperDaemon,
            now: clock.now
        )
        let configURL = directory.appendingPathComponent("kernel.json")
        try Data(#"{"dns":{"listen":"127.0.0.1:15353"}}"#.utf8).write(to: configURL)
        let launcher = FakeLauncher()
        let control = FakeControlClient()
        control.status = KernelControlStatus(
            state: "connected",
            tunInterface: "utun4",
            routes: "installed"
        )
        let supervisor = KernelSupervisor(
            kernelPath: "/Library/Application Support/Segue/bin/current/segue-kernel",
            configPath: configURL.path,
            stateDir: directory.appendingPathComponent("kernel").path,
            launcher: launcher,
            control: control
        )
        let list = AILockList(
            suffixes: ["anthropic.com", "openai.com"],
            cidrs: [try CIDR(parsing: "198.51.100.0/24")]
        )
        let layer = AILayerController(
            commands: commands,
            kernel: supervisor,
            list: list,
            paths: AILayerPaths(
                resolverDirectory: commands.tonoPaths.resolverDirectory,
                guardAddress: "127.0.0.1",
                guardPort: 5354
            ),
            now: clock.now
        )
        let migrator = TonoMigrator(
            commands: commands,
            paths: commands.tonoPaths,
            probe: probe,
            now: clock.now
        )
        let session = HelperSession(
            store: IntentStore(fileURL: intentURL),
            kernel: supervisor,
            layer: layer,
            control: control,
            reconcileOnInit: false,
            tunnelTimeout: 0,
            failures: failures,
            tonoMigrator: migrator,
            now: clock.now
        )
        return MigrationRig(
            directory: directory,
            intentURL: intentURL,
            commands: commands,
            migrator: migrator,
            session: session,
            launcher: launcher,
            failures: failures
        )
    }

    private func armEnvelope(generation: UInt64 = 1) throws -> HelperEnvelope {
        try HelperEnvelope.arm(ArmIntent(
            generation: generation,
            anchorRevision: 1,
            manifestDigest: "abc",
            egress: [],
            exitIfaces: [],
            strict: false,
            evidence: ArmEvidence(policyVersion: 1, posture: "connecting")
        ))
    }

    private func seedArmedTono(_ commands: FakeTonoSystemCommands) {
        commands.files[commands.tonoPaths.helperBinaryPath] = "#!/bin/sh\n"
        commands.loadedLabels = [TonoMigrator.coreHelperLabel, TonoMigrator.releaseLabel]
        commands.pfAnchors["tono.killswitch"] =
            "block drop out quick inet to 160.79.104.0/23 label \"tono-ai-home\"\n"
        commands.files["/etc/resolver/anthropic.com"] = "nameserver 192.0.2.1\n"
        commands.files["/etc/resolver/openai.com"] = "nameserver 192.0.2.1\n"
        commands.blackholePrefixes = [
            TonoMigrator.ipv4BlackholePrefix,
            TonoMigrator.ipv6BlackholePrefix,
        ]
        commands.files[commands.tonoPaths.pfConfPath] = """
        scrub-anchor "com.apple/*"
        # BEGIN TONO KILL SWITCH
        anchor "tono.killswitch"
        # END TONO KILL SWITCH

        anchor "com.apple/*"
        """
    }

    func testCleanMacArmsWithoutTonoMutations() throws {
        let rig = try makeRig()
        rig.commands.files[rig.commands.tonoPaths.pfConfPath] = "anchor \"com.apple/*\"\n"

        let statusBefore = try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status)
        let tonoBefore = try XCTUnwrap(statusBefore.tono)
        XCTAssertFalse(tonoBefore.helperBinaryPresent)
        XCTAssertFalse(tonoBefore.updateRunning)
        XCTAssertFalse(tonoBefore.hasActiveState)
        XCTAssertTrue(tonoBefore.loadedLabels.isEmpty)
        XCTAssertTrue(tonoBefore.loadedAnchors.isEmpty)
        XCTAssertTrue(tonoBefore.resolverFiles.isEmpty)

        let reply = try rig.session.handle(armEnvelope())
        XCTAssertEqual(reply.status?.armed, true)
        XCTAssertEqual(reply.status?.held, true)
        XCTAssertEqual(reply.status?.aiLayer, AILayerState.tunnel)
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("tono-core-helper") })
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("launchctl bootout") })
        XCTAssertEqual(rig.commands.files[rig.commands.tonoPaths.pfConfPath], "anchor \"com.apple/*\"\n")
    }

    func testArmedTonoHandsOffViaEmergencyResetAndArmsSegueWithoutForeignResolverError() throws {
        let rig = try makeRig()
        seedArmedTono(rig.commands)
        let ledgerBytes = #"{"generation":4,"highWater":4,"attempt":null}"#
        rig.commands.files[rig.commands.tonoPaths.ledgerPath] = ledgerBytes

        // Read-only survey mutates nothing.
        let surveyed = rig.migrator.currentStatus(forceRefresh: true)
        XCTAssertEqual(surveyed.loadedLabels, [TonoMigrator.coreHelperLabel, TonoMigrator.releaseLabel])
        XCTAssertEqual(surveyed.loadedAnchors, ["tono.killswitch"])
        XCTAssertEqual(surveyed.resolverFiles, ["anthropic.com", "openai.com"])
        XCTAssertEqual(surveyed.blackholeRoutes, ["160.79.104.0/23", "2607:6bc0::/48"])
        XCTAssertTrue(surveyed.pfConfHasTonoHook)
        XCTAssertTrue(surveyed.supportDirectoryPresent)
        XCTAssertTrue(surveyed.ledgerPresent)
        XCTAssertFalse(surveyed.hasPendingUpdateAttempt)

        let reply = try rig.session.handle(armEnvelope())
        XCTAssertEqual(reply.kind, .status)
        let status = try XCTUnwrap(reply.status)
        XCTAssertTrue(status.armed)
        XCTAssertTrue(status.held)
        XCTAssertNil(status.lastError)
        XCTAssertEqual(status.aiLayer, AILayerState.tunnel)

        // Used `--emergency-reset` (no pending attempt), booted out and disabled all 3 labels.
        XCTAssertTrue(rig.commands.invocations.contains(
            "\(rig.commands.tonoPaths.helperBinaryPath) --emergency-reset"
        ))
        XCTAssertEqual(rig.commands.disabledLabels, Set(TonoMigrator.daemonLabels))
        XCTAssertTrue(rig.commands.loadedLabels.isEmpty)

        // Segue's own marker replaced the former Tono resolver files; ledger stayed byte-identical.
        XCTAssertTrue(ResolverFiles.carriesMarker(try XCTUnwrap(rig.commands.files["/etc/resolver/anthropic.com"])))
        XCTAssertTrue(ResolverFiles.carriesMarker(try XCTUnwrap(rig.commands.files["/etc/resolver/openai.com"])))
        XCTAssertEqual(rig.commands.files[rig.commands.tonoPaths.ledgerPath], ledgerBytes)
    }

    func testStuckLedgerUsesEmergencyDisarmKeepsLedgerByteIdenticalAndDoesNotRepeat() throws {
        let rig = try makeRig()
        seedArmedTono(rig.commands)
        let stuckLedger = """
        {"generation":7,"highWater":9,"attempt":{"execution":"consumed","receipt":{"phase":"installationAuthorized","blockedReason":"installationUncertain"}}}
        """
        rig.commands.files[rig.commands.tonoPaths.ledgerPath] = stuckLedger

        let reply = try rig.session.handle(armEnvelope(generation: 1))
        XCTAssertEqual(reply.status?.armed, true)
        XCTAssertEqual(reply.status?.held, true)
        XCTAssertTrue(rig.commands.invocations.contains(
            "\(rig.commands.tonoPaths.helperBinaryPath) --emergency-disarm"
        ))
        XCTAssertFalse(rig.commands.invocations.contains(
            "\(rig.commands.tonoPaths.helperBinaryPath) --emergency-reset"
        ))
        XCTAssertEqual(rig.commands.files[rig.commands.tonoPaths.ledgerPath], stuckLedger)
        XCTAssertEqual(rig.commands.disabledLabels, Set(TonoMigrator.daemonLabels))

        // Binary stays on disk under `--emergency-disarm`; a second arm must not invoke it again.
        rig.commands.invocations.removeAll()
        let second = try rig.session.handle(armEnvelope(generation: 2))
        XCTAssertEqual(second.status?.armed, true)
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("tono-core-helper") })
    }

    func testInFlightTonoUpdateRefusesArmWithTonoActiveUntilFinished() throws {
        let rig = try makeRig()
        seedArmedTono(rig.commands)
        let replacingLedger = """
        {"generation":8,"highWater":10,"attempt":{"execution":"replacing","receipt":{"phase":"installationAuthorized"}}}
        """
        rig.commands.files[rig.commands.tonoPaths.ledgerPath] = replacingLedger

        let refused = try rig.session.handle(armEnvelope())
        XCTAssertEqual(refused.kind, .error)
        XCTAssertEqual(refused.error?.code, HelperErrorCode.tonoActive)
        XCTAssertNil(try IntentStore(fileURL: rig.intentURL).load())
        XCTAssertEqual(rig.launcher.procs.count, 0)
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("tono-core-helper") })
        XCTAssertEqual(rig.failures.read()?.stage, .tonoMigration)
        XCTAssertEqual(rig.failures.read()?.reason, .tonoActive)

        // Executor process running with a committed ledger also blocks arm.
        let committedLedger = """
        {"generation":9,"highWater":10,"attempt":{"execution":"replaced","receipt":{"phase":"committed"}}}
        """
        rig.commands.files[rig.commands.tonoPaths.ledgerPath] = committedLedger
        rig.commands.psLines = ["/Library/Application Support/Tono/Updates/abc/executor --update-executor"]
        let stillRefused = try rig.session.handle(armEnvelope())
        XCTAssertEqual(stillRefused.error?.code, HelperErrorCode.tonoActive)

        // Once the executor finishes, arm hands off and succeeds.
        rig.commands.psLines = []
        let armed = try rig.session.handle(armEnvelope())
        XCTAssertEqual(armed.status?.armed, true)
        XCTAssertEqual(armed.status?.held, true)
    }

    func testTonoRefusalAndDNSRestoreFailureLeaveTonoUntouchedAndSurfaceReason() throws {
        let rig = try makeRig()
        seedArmedTono(rig.commands)
        // Simulate `--emergency-disarm` exiting 0 while reporting a DNS restore failure on stderr.
        let stuckLedger = """
        {"generation":7,"highWater":9,"attempt":{"execution":"consumed","receipt":{"phase":"installationAuthorized"}}}
        """
        rig.commands.files[rig.commands.tonoPaths.ledgerPath] = stuckLedger
        rig.commands.tonoToolHandler = { _, _ in
            SystemCommandOutput(
                status: 0,
                stdout: "Tono network protection is disarmed.\n",
                stderr: "Tono emergency recovery could not restore DNS; releasing PF anyway: Wi-Fi locked\n"
            )
        }

        let dnsRefused = try rig.session.handle(armEnvelope())
        XCTAssertEqual(dnsRefused.error?.code, HelperErrorCode.tonoActive)
        XCTAssertTrue(dnsRefused.error?.message.contains("could not restore DNS") ?? false)
        // Tono daemons were NOT booted out or disabled so Tono can retry DNS restore.
        XCTAssertEqual(rig.commands.loadedLabels, [TonoMigrator.coreHelperLabel, TonoMigrator.releaseLabel])
        XCTAssertTrue(rig.commands.disabledLabels.isEmpty)
        let statusAfterDNS = try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status)
        XCTAssertEqual(statusAfterDNS.tono?.handoffFailure?.kind, .dnsRestoreFailed)

        // Simulate explicit `refused` exit 1.
        rig.commands.tonoToolHandler = { _, _ in
            SystemCommandOutput(
                status: 1,
                stdout: "",
                stderr: "Tono emergency reset aborted: protection could not be released.\n"
            )
        }
        let hardRefused = try rig.session.handle(armEnvelope())
        XCTAssertEqual(hardRefused.error?.code, HelperErrorCode.tonoActive)
        XCTAssertTrue(hardRefused.error?.message.contains("emergency reset aborted") ?? false)
        let statusAfterRefusal = try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status)
        XCTAssertEqual(statusAfterRefusal.tono?.handoffFailure?.kind, .refused)

        // Simulate a tool that exits 0 cleanly without actually clearing Tono's resolver file:
        // Step 4 observation check must still refuse to arm.
        rig.commands.tonoToolHandler = { _, cmds in
            cmds.pfAnchors["tono.killswitch"] = nil
            // Deliberately leave `/etc/resolver/anthropic.com` (`192.0.2.1`) behind.
            return SystemCommandOutput(status: 0, stdout: "ok\n", stderr: "")
        }
        let residualRefused = try rig.session.handle(armEnvelope())
        XCTAssertEqual(residualRefused.error?.code, HelperErrorCode.tonoActive)
        let statusAfterResidual = try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status)
        XCTAssertEqual(statusAfterResidual.tono?.handoffFailure?.kind, .residualState)
    }

    func testTonoBinaryGoneCleansUpByContentOnlyAndPreservesForeignFilesAndRoutes() throws {
        let rig = try makeRig()
        // Binary is absent (`tono-core-helper` gone), Tono left anchors, pf.conf hooks,
        // 192.0.2.1 resolvers, and a blackhole route alongside unrelated user state.
        rig.commands.loadedLabels = [TonoMigrator.releaseLabel]
        rig.commands.pfAnchors["com.raydocs.tono.killswitch"] = "block drop out quick all\n"
        rig.commands.pfAnchors["tono.killswitch"] = "block drop out quick inet to 160.79.104.0/23\n"
        rig.commands.pfAnchors["com.apple/250.ApplicationFirewall"] = "pass in all\n"
        rig.commands.files["/etc/resolver/anthropic.com"] = "nameserver 192.0.2.1\n"
        rig.commands.files["/etc/resolver/corp.internal"] = "nameserver 10.0.0.53\n"
        rig.commands.files["/etc/resolver/custom-sink.example"] = "# user file\nnameserver 192.0.2.1\n"
        rig.commands.blackholePrefixes = [TonoMigrator.ipv4BlackholePrefix]
        rig.commands.foreignRoutes = [TonoMigrator.ipv6BlackholePrefix]
        rig.commands.files[rig.commands.tonoPaths.pfConfPath] = """
        scrub-anchor "com.apple/*"
        # BEGIN TONO KILL SWITCH
        anchor "tono.killswitch"
        # END TONO KILL SWITCH

        # Tono kill switch
        anchor "com.raydocs.tono.killswitch"
        load anchor "com.raydocs.tono.killswitch" from "/Library/Application Support/Tono/pf.tono.conf"
        anchor "com.apple/*"
        anchor "com.example.vpn"
        """ + "\n"

        let reply = try rig.session.handle(armEnvelope())
        XCTAssertEqual(reply.status?.armed, true)
        XCTAssertEqual(reply.status?.held, true)
        XCTAssertNil(reply.status?.lastError)

        // Tono anchors flushed; Apple anchor untouched.
        XCTAssertEqual(rig.commands.pfAnchors["com.raydocs.tono.killswitch"], "")
        XCTAssertEqual(rig.commands.pfAnchors["tono.killswitch"], "")
        XCTAssertEqual(rig.commands.pfAnchors["com.apple/250.ApplicationFirewall"], "pass in all\n")

        // Tono hooks removed from pf.conf; Apple and third-party anchors preserved.
        let cleanedPF = try XCTUnwrap(rig.commands.files[rig.commands.tonoPaths.pfConfPath])
        XCTAssertEqual(cleanedPF, """
        scrub-anchor "com.apple/*"
        anchor "com.apple/*"
        anchor "com.example.vpn"
        """ + "\n")

        // `anthropic.com` now holds Segue's marker; corporate and user-commented files untouched.
        XCTAssertTrue(ResolverFiles.carriesMarker(try XCTUnwrap(rig.commands.files["/etc/resolver/anthropic.com"])))
        XCTAssertEqual(rig.commands.files["/etc/resolver/corp.internal"], "nameserver 10.0.0.53\n")
        XCTAssertEqual(
            rig.commands.files["/etc/resolver/custom-sink.example"],
            "# user file\nnameserver 192.0.2.1\n"
        )

        // IPv4 blackhole deleted; non-blackhole IPv6 route untouched.
        XCTAssertFalse(rig.commands.blackholePrefixes.contains(TonoMigrator.ipv4BlackholePrefix))
        XCTAssertTrue(rig.commands.foreignRoutes.contains(TonoMigrator.ipv6BlackholePrefix))
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("delete -inet6") })
    }

    func testClearBrokenLoopbackTurnsOffDeadSettingsAndKeepsLiveClashListener() throws {
        let probe = LoopbackListenerProbe(
            isTCPListening: { _, port in port == 7897 },
            isDNSListening: { _ in false }
        )
        let rig = try makeRig(probe: probe)
        rig.commands.serviceDNS["Wi-Fi"] = ["127.0.0.1", "1.1.1.1"]
        rig.commands.proxies["Wi-Fi"] = [
            .web: .init(enabled: true, server: "127.0.0.1", port: 7890),
            .secureWeb: .init(enabled: true, server: "127.0.0.1", port: 7890),
            .socks: .init(enabled: true, server: "127.0.0.1", port: 7897),
        ]

        let initial = try XCTUnwrap(rig.session.handle(HelperEnvelope.statusRead()).status?.tono)
        XCTAssertEqual(initial.deadLoopbackProxies.map(\.kind), [.web, .secureWeb])
        XCTAssertEqual(initial.servicesWithDeadLoopbackDNS.first?.deadLoopbackServers, ["127.0.0.1"])
        let liveSocks = try XCTUnwrap(initial.systemProxies.first { $0.kind == .socks })
        XCTAssertEqual(liveSocks.loopbackListening, true)

        let clearedReply = try rig.session.handle(HelperEnvelope.clearBrokenLoopback())
        let after = try XCTUnwrap(clearedReply.status?.tono)
        XCTAssertFalse(after.hasDeadLoopbackSettings)
        // Dead 7890 web & secureWeb proxies were turned off; Clash on 7897 stayed on.
        XCTAssertEqual(rig.commands.proxies["Wi-Fi"]?[.web]?.enabled, false)
        XCTAssertEqual(rig.commands.proxies["Wi-Fi"]?[.secureWeb]?.enabled, false)
        XCTAssertEqual(rig.commands.proxies["Wi-Fi"]?[.socks]?.enabled, true)
        // Dead 127.0.0.1 DNS entry was removed while 1.1.1.1 stayed.
        XCTAssertEqual(rig.commands.serviceDNS["Wi-Fi"], ["1.1.1.1"])
    }

    func testLiveLoopbackListenerProbeDistinguishesOpenAndClosedTCPPort() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { _ = Darwin.close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(Darwin.listen(fd, 4), 0)
        var assigned = addr
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &assigned) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &len)
            }
        }
        let openPort = UInt16(bigEndian: assigned.sin_port)
        XCTAssertTrue(LoopbackListenerProbe.live.isTCPListening("127.0.0.1", openPort))

        _ = Darwin.close(fd)
        XCTAssertFalse(LoopbackListenerProbe.live.isTCPListening("127.0.0.1", openPort))
    }
}
