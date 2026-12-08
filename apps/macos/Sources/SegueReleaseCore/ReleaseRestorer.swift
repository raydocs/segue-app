import Darwin
import Foundation
import SegueAILayer
import SegueHelperCore
import SegueHelperProtocol

/// Steps that did not prove themselves. Collected, never overwritten; any
/// entry keeps the outcome `partial`.
enum ReleaseFailure {
    static let kernelStop = "kernel_stop_failed"
    static let anchorRead = "anchor_read_failed"
    static let anchorFlush = "anchor_flush_failed"
    static let resolverRead = "resolver_read_failed"
    static let resolverRemove = "resolver_remove_failed"
    static let snapshotUnreadable = "dns_snapshot_unreadable"
    static let dnsCapture = "dns_capture_failed"
    static let dnsRestore = "dns_restore_failed"
    static let snapshotRemove = "dns_snapshot_remove_failed"
    static let intentWrite = "intent_write_failed"
    static let pfReference = "pf_reference_release_failed"

    static func label(_ name: String, _ detail: String) -> String {
        "\(name):\(detail)"
    }
}

struct ReleaseDNSOutcome {
    var restored: [String] = []
    var missing: [String] = []
}

/// The one verb. Clears what the helper wrote, without asking the helper:
/// a lingering `segue-kernel`, the PF anchor, marked `/etc/resolver` files,
/// the DNS snapshot (after restoring it), and the persisted arm intent.
/// Every step is best effort; the reply is a read-back of what is actually
/// still there, so a repeated `restore` finishes the job instead of
/// assuming it. Idempotent by design: on a clean machine it writes nothing.
///
/// The helper's own disarm keeps names held while DNS moves back; this
/// escape hatch does not. The user asked for the network back, so the anchor
/// and the pinning files go first and the saved resolvers follow
/// (`docs/design/macos.md` §3, "Restore network, helper paused").
public final class ReleaseRestorer {
    /// Stops a kernel the helper left running. Returns true only when no
    /// live `segue-kernel` remains. Injectable so tests never touch a real
    /// process; the default assumes there is nothing to stop.
    public typealias KernelStop = () -> Bool

    private let commands: SystemCommands
    private let paths: ReleasePaths
    private let stopKernel: KernelStop
    private let failureStore: LastFailureStore?
    private let lock = NSLock()

    init(
        commands: SystemCommands,
        paths: ReleasePaths,
        stopKernel: @escaping KernelStop = { true },
        failureStore: LastFailureStore? = nil
    ) {
        self.commands = commands
        self.paths = paths
        self.stopKernel = stopKernel
        self.failureStore = failureStore
    }

    /// Production wiring. Talks to pfctl, networksetup, the real filesystem,
    /// and real kernel processes. Tests must not call this.
    public static func live(paths: ReleasePaths) -> ReleaseRestorer {
        ReleaseRestorer(
            commands: LiveSystemCommands(),
            paths: paths,
            stopKernel: { ReleaseKernelStop.stop(pidPath: paths.kernelPIDPath) },
            failureStore: LastFailureStore(
                fileURL: LastFailureStore.url(
                    daemon: LastFailureStore.releaseDaemon,
                    besideIntentPath: paths.intentPath
                ),
                daemon: LastFailureStore.releaseDaemon
            )
        )
    }

    public func restore() -> ReleaseReport {
        lock.lock()
        defer { lock.unlock() }
        var failures: [String] = []

        // A kernel the helper left running still owns the utun default
        // routes; flushing the anchor and clearing intent would leave those
        // blackholing traffic. Stop it first, and say so if it would not go.
        if !stopKernel() {
            failures.append(ReleaseFailure.kernelStop)
        }
        flushAnchorIfNeeded(&failures)
        releasePFReference(&failures)
        let removed = removeMarkedResolverFiles(&failures)
        let dns = restoreSnapshot(&failures)
        let intentCleared = clearIntent(&failures)

        let anchorLoaded = readBackAnchor(&failures)
        let remaining = markedResolverFiles(&failures)
        let snapshotCleared = !commands.fileExists(paths.snapshotPath)
        let dnsMode = remaining.isEmpty ? AILayerState.system : AILayerState.guardMode
        let restored = failures.isEmpty
            && !anchorLoaded
            && remaining.isEmpty
            && intentCleared
            && dnsMode == AILayerState.system

        // Rule 5: the first step that did not prove itself, as its code.
        if let first = failures.first {
            failureStore?.record(.restore, FailureReason(releaseFailure: first))
        }
        return ReleaseReport(
            anchorLoaded: anchorLoaded,
            resolverFilesRemoved: removed.sorted(),
            resolverFilesRemaining: remaining.sorted(),
            dnsRestoredServices: dns.restored.sorted(),
            dnsMissingServices: dns.missing.sorted(),
            dnsMode: dnsMode,
            intentCleared: intentCleared,
            snapshotCleared: snapshotCleared,
            failures: unique(failures),
            outcome: restored ? ReleaseOutcome.restored : ReleaseOutcome.partial
        )
    }

    // MARK: - anchor

    /// Flush `com.apple/segue.ailock` if it is loaded. An unreadable anchor still
    /// counts as a failure: "clean" must be proved, not assumed.
    private func flushAnchorIfNeeded(_ failures: inout [String]) {
        // Builds before the com.apple child used a top-level anchor of this
        // name. The installer retires it on upgrade; flush it here too in
        // case an upgrade was interrupted. Best effort, and only when it
        // still has rules: pfctl refuses an anchor that was never created,
        // and a clean Mac must see no flush at all.
        if let legacy = try? commands.run(
            program: SystemPrograms.pfctl,
            arguments: ["-a", PFAnchorRenderer.legacyAnchorName, "-sr"],
            standardInput: nil
        ), legacy.status == 0,
           !legacy.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            _ = try? commands.run(
                program: SystemPrograms.pfctl,
                arguments: ["-a", PFAnchorRenderer.legacyAnchorName, "-F", "all"],
                standardInput: nil
            )
        }
        guard let loaded = anchorIsLoaded() else {
            failures.append(ReleaseFailure.anchorRead)
            return
        }
        guard loaded else { return }
        do {
            _ = try runChecked(
                program: SystemPrograms.pfctl,
                arguments: ["-a", PFAnchorRenderer.anchorName, "-F", "all"],
                standardInput: nil
            )
        } catch {
            failures.append(ReleaseFailure.anchorFlush)
        }
    }

    private func readBackAnchor(_ failures: inout [String]) -> Bool {
        guard let loaded = anchorIsLoaded() else {
            failures.append(ReleaseFailure.anchorRead)
            return true
        }
        return loaded
    }

    private func anchorIsLoaded() -> Bool? {
        // Flushing rules does not always drop the name from
        // `pfctl -s Anchors`. Loaded means the anchor still has rules.
        guard let output = try? runChecked(
            program: SystemPrograms.pfctl,
            arguments: ["-a", PFAnchorRenderer.anchorName, "-sr"],
            standardInput: nil
        ) else {
            return nil
        }
        return SystemText.anchorHasRules(output.stdout)
    }

    // MARK: - PF reference

    /// Release every `pfctl -E` token the helper recorded in `pf.reference`
    /// (beside the intent file, one per line). A token leaves the record only
    /// once it is proved gone: `-X` succeeded, or References no longer lists
    /// it. An unreadable or malformed record is a failure and stays: it may
    /// be the only handle on a token that keeps PF enabled.
    private func releasePFReference(_ failures: inout [String]) {
        let path = URL(fileURLWithPath: paths.intentPath)
            .deletingLastPathComponent()
            .appendingPathComponent("pf.reference")
            .path
        guard commands.fileExists(path) else { return }
        guard let text = try? commands.readTextFile(path) else {
            failures.append(ReleaseFailure.pfReference)
            return
        }
        let lines = text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard lines.allSatisfy({ $0.allSatisfy(\.isNumber) }) else {
            failures.append(ReleaseFailure.pfReference)
            return
        }
        let remaining = lines.filter { token in
            let released = (try? commands.run(
                program: SystemPrograms.pfctl, arguments: ["-X", token], standardInput: nil
            ))?.status == 0
            if released { return false }
            let listed = (try? runChecked(
                program: SystemPrograms.pfctl, arguments: ["-s", "References"], standardInput: nil
            )).map { SystemText.listsPFToken($0.stdout, token: token) }
            return listed != false
        }
        do {
            if remaining.isEmpty {
                try commands.removeFile(path)
            } else {
                failures.append(ReleaseFailure.pfReference)
                try commands.writeTextFile(path, remaining.joined(separator: "\n") + "\n")
            }
        } catch {
            failures.append(ReleaseFailure.pfReference)
        }
    }

    // MARK: - resolver files

    /// Remove only files carrying Segue's marker comment. Foreign files in
    /// `/etc/resolver` are somebody else's and stay.
    private func removeMarkedResolverFiles(_ failures: inout [String]) -> [String] {
        var removed: [String] = []
        for name in markedResolverFiles(&failures) {
            do {
                try commands.removeFile(resolverPath(name))
                removed.append(name)
            } catch {
                failures.append(ReleaseFailure.label(ReleaseFailure.resolverRemove, name))
            }
        }
        return removed
    }

    /// Marker-carrying filenames in the resolver directory, sorted.
    private func markedResolverFiles(_ failures: inout [String]) -> [String] {
        let entries: [String]
        do {
            entries = try commands.listDirectory(paths.resolverDirectory)
        } catch {
            failures.append(ReleaseFailure.resolverRead)
            return []
        }
        var marked: [String] = []
        for name in entries.sorted() {
            guard let text = try? commands.readTextFile(resolverPath(name)) else {
                failures.append(ReleaseFailure.label(ReleaseFailure.resolverRead, name))
                continue
            }
            if ResolverFiles.carriesMarker(text) {
                marked.append(name)
            }
        }
        return marked
    }

    private func resolverPath(_ name: String) -> String {
        paths.resolverDirectory + "/" + name
    }

    // MARK: - DNS snapshot

    /// Put the saved resolvers back, then drop the snapshot — but only once
    /// every service it knew about was rewritten, so a failed restore never
    /// destroys the only copy of the user's original DNS.
    private func restoreSnapshot(_ failures: inout [String]) -> ReleaseDNSOutcome {
        guard commands.fileExists(paths.snapshotPath) else {
            return ReleaseDNSOutcome()
        }
        let text: String
        do {
            text = try commands.readTextFile(paths.snapshotPath)
        } catch {
            failures.append(ReleaseFailure.snapshotUnreadable)
            return ReleaseDNSOutcome()
        }
        guard let data = text.data(using: .utf8),
              let snapshot = try? JSONDecoder().decode(DNSSnapshot.self, from: data)
        else {
            failures.append(ReleaseFailure.snapshotUnreadable)
            return ReleaseDNSOutcome()
        }
        guard let live = captureServices() else {
            failures.append(ReleaseFailure.dnsCapture)
            return ReleaseDNSOutcome()
        }
        let plan = snapshot.restorePlan(current: live)
        var restored: [String] = []
        var allProved = true
        for item in plan.restores {
            let name = live.first { $0.serviceID == item.record.serviceID }?.name ?? item.record.name
            do {
                try assign(name: name, servers: item.record.servers)
                restored.append(name)
            } catch {
                failures.append(ReleaseFailure.label(ReleaseFailure.dnsRestore, name))
                allProved = false
            }
        }
        guard allProved else { return ReleaseDNSOutcome(restored: restored) }
        do {
            try commands.removeFile(paths.snapshotPath)
        } catch {
            failures.append(ReleaseFailure.snapshotRemove)
        }
        return ReleaseDNSOutcome(restored: restored, missing: plan.missingServices.map(\.name))
    }

    /// `networksetup -listnetworkserviceorder` plus each service's servers.
    private func captureServices() -> [DNSServiceRecord]? {
        guard let output = try? runChecked(
            program: SystemPrograms.networksetup,
            arguments: ["-listnetworkserviceorder"],
            standardInput: nil
        ) else {
            return nil
        }
        var filled: [DNSServiceRecord] = []
        for service in SystemText.serviceOrder(output.stdout) {
            guard let servers = try? readDNS(name: service.name) else {
                return nil
            }
            filled.append(DNSServiceRecord(
                serviceID: service.serviceID,
                name: service.name,
                servers: servers
            ))
        }
        return filled
    }

    /// Write the servers and prove it by reading them back, the same read-back
    /// the helper requires before it calls a DNS change done.
    private func assign(name: String, servers: [String]) throws {
        guard servers.allSatisfy(SystemText.isDNSToken) else {
            throw SystemCommandError.io("dns server")
        }
        var arguments = ["-setdnsservers", name]
        if servers.isEmpty {
            arguments.append("Empty")
        } else {
            arguments.append(contentsOf: servers)
        }
        _ = try runChecked(program: SystemPrograms.networksetup, arguments: arguments, standardInput: nil)
        let readback = try readDNS(name: name)
        guard readback == servers else {
            throw SystemCommandError.io("dns readback \(name)")
        }
    }

    private func readDNS(name: String) throws -> [String] {
        let output = try runChecked(
            program: SystemPrograms.networksetup,
            arguments: ["-getdnsservers", name],
            standardInput: nil
        )
        return SystemText.dnsServers(output.stdout)
    }

    // MARK: - intent

    /// Clear the persisted arm bit so a helper restart does not re-arm. The
    /// reply says what is on disk now, not what the write intended.
    ///
    /// A missing or unreadable file is written as disarmed too. A paused
    /// helper still holding armed intent in memory only gives it up when it
    /// reads a disarmed record; "no file" would let it re-arm on resume.
    /// With no Segue directory at all there is no helper to read it.
    private func clearIntent(_ failures: inout [String]) -> Bool {
        let url = URL(fileURLWithPath: paths.intentPath)
        let store = IntentStore(fileURL: url)
        let directory = url.deletingLastPathComponent().path
        if (try? store.load())?.armed != false {
            guard FileManager.default.fileExists(atPath: directory) else { return true }
            do {
                try store.save(.disarmed)
            } catch {
                failures.append(ReleaseFailure.intentWrite)
            }
        }
        guard let stored = try? store.load() else {
            failures.append(ReleaseFailure.intentWrite)
            return false
        }
        return !stored.armed
    }

    // MARK: -

    private func runChecked(program: String, arguments: [String], standardInput: String?) throws
        -> SystemCommandOutput
    {
        let output = try commands.run(program: program, arguments: arguments, standardInput: standardInput)
        guard output.status == 0 else {
            throw SystemCommandError.io("\(program) status \(output.status)")
        }
        return output
    }

    private func unique(_ failures: [String]) -> [String] {
        var seen: Set<String> = []
        return failures.filter { seen.insert($0).inserted }
    }
}

/// The live kernel stop behind `ReleaseRestorer.live`. A leftover
/// `segue-kernel` still owns the utun routes after the helper dies, so
/// restore terminates it before anything else can pretend the machine is
/// clean. Only the PID in the supervisor's file is touched, and only while
/// its executable name is `segue-kernel`: a stale PID after a reboot may
/// belong to an unrelated process, and that one is left alone.
enum ReleaseKernelStop {
    static let processName = "segue-kernel"
    /// SIGTERM first — the kernel catches it and tears the tun down — then
    /// SIGKILL if it will not go.
    static let termGrace: TimeInterval = 2
    static let killGrace: TimeInterval = 1

    static func stop(
        pidPath: String,
        probe: (Int32, String) -> Bool = {
            KernelSupervisor.probeInstalledProcess(
                pid: $0, name: $1, pathPrefix: KernelSupervisor.installedBinPrefix
            )
        },
        signal: (Int32, Int32) -> Int32 = { Darwin.kill($0, $1) },
        sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) },
        scan: () -> [Int32]? = {
            KernelSupervisor.livePIDs(named: processName, pathPrefix: KernelSupervisor.installedBinPrefix)
        }
    ) -> Bool {
        var targets: [Int32] = []
        if let pid = readPIDFile(pidPath), probe(pid, processName) {
            targets.append(pid)
        }
        // A missing or stale PID file does not prove there is no kernel: the
        // supervisor may have failed to write it. Any live `segue-kernel`
        // running from Segue's install directory still owns the utun routes,
        // so it is stopped too. A process table that cannot be read proves
        // nothing, so the stop is not reported clean.
        let scanned = scan()
        for pid in scanned ?? [] where !targets.contains(pid) {
            targets.append(pid)
        }
        var allGone = scanned != nil
        for pid in targets where !stopOne(pid, probe: probe, signal: signal, sleep: sleep) {
            allGone = false
        }
        if allGone {
            try? FileManager.default.removeItem(atPath: pidPath)
        }
        return allGone
    }

    private static func stopOne(
        _ pid: Int32,
        probe: (Int32, String) -> Bool,
        signal: (Int32, Int32) -> Int32,
        sleep: (TimeInterval) -> Void
    ) -> Bool {
        _ = signal(pid, SIGTERM)
        if waitUntilGone(pid, probe: probe, sleep: sleep, timeout: termGrace) {
            return true
        }
        _ = signal(pid, SIGKILL)
        return waitUntilGone(pid, probe: probe, sleep: sleep, timeout: killGrace)
    }

    private static func waitUntilGone(
        _ pid: Int32,
        probe: (Int32, String) -> Bool,
        sleep: (TimeInterval) -> Void,
        timeout: TimeInterval
    ) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if !probe(pid, processName) { return true }
            sleep(0.05)
        }
        return !probe(pid, processName)
    }

    /// Same file shape `KernelSupervisor` writes: one decimal PID and a
    /// newline. Anything else is not a PID and is treated as absent.
    static func readPIDFile(_ path: String) -> Int32? {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8),
              let pid = Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)),
              pid > 0
        else { return nil }
        return pid
    }
}
