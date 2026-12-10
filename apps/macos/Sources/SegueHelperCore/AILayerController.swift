import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol

struct AILayerPaths: Equatable {
    static let defaultGuardPort: UInt16 = 5354

    var resolverDirectory: String
    var guardAddress: String
    var guardPort: UInt16
    /// Where the `pfctl -E` reference token is kept, so a restarted helper
    /// can still release it. Nil keeps the token in memory only (tests).
    var pfReferencePath: String? = nil
}

struct AILayerObservation: Equatable {
    var anchorLoaded: Bool
    var resolverFilesPresent: Bool
    var guardListening: Bool
    /// Where armed-suffix resolver files point: `kernel`, `guard`, or
    /// `system` (no files). `system` is never reported while intent is armed;
    /// the session turns that into `guard`.
    var dnsMode: String
    /// `tunnel` (files name the live kernel DNS port), `guard`, `degraded`
    /// (a write failed or the files are not a uniform hold), or `system`
    /// (disarmed, no files).
    var aiLayer: String
    /// True when every armed suffix file was read back and matches one hold.
    var dnsReadback: Bool

    var namesHeld: Bool {
        aiLayer == AILayerState.tunnel || aiLayer == AILayerState.guardMode
    }

    static let unknown = AILayerObservation(
        anchorLoaded: false,
        resolverFilesPresent: false,
        guardListening: false,
        dnsMode: AILayerState.system,
        aiLayer: AILayerState.system,
        dnsReadback: false
    )
}

enum AILayerError: Error, Equatable {
    case command(program: String, status: Int32, message: String)
    case hookRejected
    case invalidInterface
    case dnsReadbackMismatch(service: String)
    /// `/etc/resolver/<suffix>` exists without Segue's marker. Another
    /// owner (another app, a VPN, MDM) holds that name; it is neither overwritten
    /// nor removed, and the name is not held.
    case foreignResolverFile(suffix: String)
    /// The guard port is taken by a listener that is not this helper's.
    /// Resolver files are not pointed at it.
    case guardPortTaken
    case io(String)

    var code: String {
        switch self {
        case .command: return "command_failed"
        case .hookRejected: return "pf_hook_rejected"
        case .invalidInterface: return "invalid_interface"
        case .dnsReadbackMismatch: return "dns_readback_mismatch"
        case .foreignResolverFile: return "resolver_file_foreign"
        case .guardPortTaken: return "guard_port_taken"
        case .io(let message):
            // Resolver writes put `errno N:` in the message so status_read
            // can name the failure. Other io errors stay the short code.
            if message.hasPrefix("errno ") { return "io_failed \(message)" }
            return "io_failed"
        }
    }

    static func code(of error: Error) -> String {
        if let error = error as? AILayerError { return error.code }
        return "command_failed"
    }
}

/// Installs and removes the narrow AI layer: PF anchor `com.apple/segue.ailock`,
/// `/etc/resolver` files, and the helper's loopback listener.
///
/// Per-service DNS is never read or written here (rule 3): this type makes
/// no `networksetup` call, so it never has to decide whether a DNS setting
/// is its own. The kernel listens on `127.0.0.1:<port>` (15353 in
/// production), which only a resolver file can carry. While intent is
/// armed every suffix file exists. Tunnel up replaces it, atomically, with
/// `nameserver 127.0.0.1` and the kernel's port. Tunnel down, or an unknown
/// kernel address, replaces it with the helper's guard port. A suffix is
/// never unlinked to change its port. A write failure is `degraded`, not
/// `system`.
///
/// The anchor is flushed only after those files are gone. Startup (`reconcileOnLaunch`) re-arms the narrow
/// layer and never releases it.
public final class AILayerController {
    private let commands: SystemCommands
    private let kernel: KernelSupervising
    /// Replaced on every install from `listPath` when that path is set.
    /// A failed reread keeps the previous list: a parse error must not
    /// become an empty anchor.
    private var list: AILockList
    private let paths: AILayerPaths
    /// Nil in unit tests, which inject `list` directly. Production is the
    /// `--ai-lock` file, reread because the matrix writes it after the
    /// helper has already started.
    private let listPath: String?
    private let extraListPath: String?
    private let pfctlPath: String
    private let lock = NSLock()
    /// Set when a resolver-file write threw. Cleared by a later successful
    /// write or a completed disarm. `observe` will not report `system`
    /// while this is set.
    private var resolverWriteFailed = false
    /// Last list-file failure. Nil when the file parsed, including a
    /// legitimately empty list. Reported as `ai_list_error` while armed.
    private var aiListError: String?
    /// Avoid logging the same refusal on every kernel poll.
    private var loggedListError: String?
    /// Last body passed to `pfctl -f`. The tunnel poll calls `kernelChanged`
    /// every 250ms for 20s after the kernel exits; reloading an identical
    /// anchor zeroes rule counters, so a drop in that window never shows a
    /// counter that moved. `pfctl -sr` does not echo this text back, so the
    /// rendered body is the key. `flushAnchor` clears it. Nothing else
    /// writes this anchor.
    private var loadedAnchorRules: String?
    /// What the last successful install converged to. A `status_read` every
    /// 2 s re-enters `kernelChanged`; when the target has not moved this
    /// skips the whole install, so steady state runs no `pfctl` at all.
    private var convergedTarget: ConvergeTarget?
    /// Last answer to `pfctl -sr`, and when it was read. `observe` reuses it
    /// for a short window so the 2 s status poll does not fork pfctl; a
    /// transition (arm, kernel change, flush) seeds it from what the write
    /// just did.
    private var anchorLoadedCache: Bool?
    private var anchorCheckedAt: Date?
    /// When the last install ran in full. The steady-state skip lasts at
    /// most `anchorCacheTTL`; after that the install re-proves the parent
    /// hook, the live anchor and PF being enabled, so drift is repaired.
    private var convergedAt: Date?
    /// CIDRs in the loaded anchor. A CIDR that is new to it has its existing
    /// PF states killed, so a connection opened before the arm cannot keep
    /// going around the block.
    private var armedCIDRs: Set<String> = []
    /// The `pfctl -E` reference this helper holds while armed.
    private var pfToken: String?
    private let now: () -> Date
    /// Re-read `pfctl -sr` when the cached answer is older than this.
    /// Matches the drift timer, so PF-only drift is repaired within one
    /// tick instead of waiting out a longer cache.
    static let anchorCacheTTL: TimeInterval = 5

    private struct ConvergeTarget: Equatable {
        var utun: String?
        var port: UInt16
        var list: AILockList
    }

    init(
        commands: SystemCommands,
        kernel: KernelSupervising,
        list: AILockList,
        paths: AILayerPaths,
        listPath: String? = nil,
        extraListPath: String? = nil,
        pfctlPath: String = SystemPrograms.pfctl,
        now: @escaping () -> Date = Date.init
    ) {
        self.commands = commands
        self.kernel = kernel
        self.list = list
        self.paths = paths
        self.listPath = listPath
        self.extraListPath = extraListPath
        self.pfctlPath = pfctlPath
        self.loadedAnchorRules = nil
        self.now = now
    }

    /// The list-file failure from the last install, if it did not parse.
    /// Empty when the file was read, or when no path is configured.
    func listError() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return aiListError
    }

    /// The suffixes Segue writes resolver files for, from the last list read.
    func lockedSuffixes() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return list.suffixes
    }

    /// Production wiring. Talks to pfctl and the real
    /// filesystem. Tests must not call this.
    public static func live(kernel: KernelSupervising, paths: HelperPaths) -> AILayerController {
        let extraList = HelperBundlePaths.from(helperPaths: paths).aiLockExtraPath
        return AILayerController(
            commands: LiveSystemCommands(),
            kernel: kernel,
            list: AILockList(),
            paths: AILayerPaths(
                resolverDirectory: paths.resolverDirectory,
                guardAddress: ResolverFiles.nameserver,
                guardPort: paths.guardPort,
                pfReferencePath: URL(fileURLWithPath: paths.intentPath)
                    .deletingLastPathComponent()
                    .appendingPathComponent("pf.reference")
                    .path
            ),
            listPath: paths.aiLockPath,
            extraListPath: extraList,
            pfctlPath: paths.pfctlPath
        )
    }

    /// Arm for the kernel's current tunnel. Idempotent.
    func arm() throws {
        try sync { try install(allowTunnelDNS: true) }
    }

    /// Explicit release. Idempotent. On failure the previous hold is put
    /// back before the error is rethrown.
    func disarm() throws {
        try sync { try release() }
    }

    /// Helper start. Armed intent re-installs the anchor and the resolver
    /// files on the guard port. The session's follow-up converge moves them
    /// to the kernel port once the control API reports a carrier. Disarmed
    /// intent is not this method's job: the session does not call it, so a
    /// clear intent installs nothing and releases nothing.
    func reconcileOnLaunch() throws {
        try sync { try install(allowTunnelDNS: false) }
    }

    /// Kernel liveness changed. Tunnel up (a published loopback DNS port)
    /// points the resolver files at that port. Anything else points them at
    /// the guard. Neither path deletes a file to get there.
    func kernelChanged() throws {
        try sync { try install(allowTunnelDNS: true) }
    }

    func observe() throws -> AILayerObservation {
        try sync { try inspect() }
    }

    // MARK: - converge

    /// Caller holds `lock`.
    ///
    /// The resolver files are installed even when the anchor cannot be
    /// loaded. A pfctl failure used to skip the listener, so armed names
    /// fell through to the system resolver. The anchor error is still
    /// reported; the names stay held.
    private func install(allowTunnelDNS: Bool) throws {
        try refreshList()
        let snap = kernel.snapshot()
        let utun = Self.utunName(snap.tunInterface)
        let kernelPort = allowTunnelDNS ? Self.kernelDNSPort(snap.dnsAddress) : nil
        let port = kernelPort ?? paths.guardPort
        let target = ConvergeTarget(utun: utun, port: port, list: list)
        // Steady state: a 2 s status_read re-enters here through
        // `kernelChanged`, but nothing the layer installs has moved. Skip
        // the pfctl work for at most `anchorCacheTTL`, and only while the
        // resolver files on disk still say what this layer wrote. A deleted
        // or edited file, or an expired window, takes the full path.
        if target == convergedTarget, loadedAnchorRules != nil, !resolverWriteFailed,
           let at = convergedAt, now().timeIntervalSince(at) < Self.anchorCacheTTL,
           commands.guardIsListening(),
           resolverFilesMatch(port: port) {
            return
        }
        // A partial install must retry on the next converge, even if it
        // stops on the same target.
        convergedTarget = nil
        var anchorError: Error?
        do {
            try verifyParentCallsAnchor()
            let liveAnchorProved = try loadAnchor(utun: utun)
            try ensurePFEnabled()
            // These reads are the same proof `layerProved` makes, so the
            // status read after a drift pass reuses them instead of forking
            // pfctl again. A fresh anchor write is proved on the next read.
            if liveAnchorProved {
                anchorLoadedCache = armedCIDRs.isSuperset(of: list.cidrs.map(\.text))
                anchorCheckedAt = now()
            }
        } catch {
            anchorError = error
        }
        // The guard listener stays up for the whole arm, so moving names
        // back onto its port is only a file replace. Start it first when
        // that is the port we are about to publish: a closed port fails
        // closed, but an already-bound one answers empty NOERROR the moment
        // the file changes. If the guard cannot listen, another process may
        // own the port, so names are not pointed at it: the files keep what
        // they named before and the layer reports the error.
        var listenerError: Error?
        do {
            try ensureGuardListener()
        } catch {
            listenerError = error
        }
        if listenerError != nil, port == paths.guardPort {
            // Files from an earlier run may still name the guard port, which
            // another process now answers. Point Segue's own files at the
            // sinkhole so armed names fail closed instead.
            // A write that fails leaves a file that may still name the
            // foreign listener; that error is reported, not swallowed.
            try writeResolvers(ResolverFiles.renderClosed(suffixes: list.suffixes))
            resolverWriteFailed = true
            throw AILayerError.guardPortTaken
        }
        try pointResolvers(port: port)
        if let listenerError { throw listenerError }
        if let anchorError { throw anchorError }
        convergedTarget = target
        convergedAt = now()
    }

    /// Every resolver file this layer would write for `port` is on disk
    /// with that body. Cheap: file reads, no pfctl.
    private func resolverFilesMatch(port: UInt16) -> Bool {
        guard let rendered = try? ResolverFiles.render(suffixes: list.suffixes, port: port) else {
            return false
        }
        for (name, body) in rendered {
            guard let text = try? commands.readTextFile(resolverPath(name)), text == body else {
                return false
            }
        }
        return true
    }

    /// Caller holds `lock`.
    private func release() throws {
        // A release is dismantling the target, so the next install must run
        // in full even when it converges on the same tuple. Without this the
        // recovery `install` below would skip its work and leave names
        // removed (more closed than before, but not the prior state).
        convergedTarget = nil
        do {
            try removeResolverFiles()
            if commands.guardIsListening() {
                try commands.stopGuardListener()
            }
            try flushAnchor()
            resolverWriteFailed = false
        } catch {
            try? install(allowTunnelDNS: true)
            throw error
        }
        // The layer is gone; a token that would not release is reported
        // (and retried) without putting the layer back.
        try releasePFReference()
    }

    // MARK: - pieces

    /// The anchor lives under `com.apple`, which stock pf.conf calls with
    /// `anchor "com.apple/*"`. If the live main ruleset lacks that call,
    /// someone replaced Apple's ruleset; the rules would match nothing, so
    /// fail loudly instead of reloading pf.conf (a reload drops runtime
    /// anchors other products loaded).
    private func verifyParentCallsAnchor() throws {
        let main = try runChecked(program: pfctlPath, arguments: ["-sr"], stdin: nil)
        guard SystemText.mainRulesetCallsAnchor(main.stdout, name: PFAnchorRenderer.parentWildcard)
        else {
            throw AILayerError.hookRejected
        }
    }

    /// Rules in an enabled-off PF match nothing. Hold a `pfctl -E`
    /// reference while armed (design §4, `pf.reference`) and release it on
    /// disarm, so PF goes back to what it was when nothing else holds one.
    /// A token that is no longer listed (reboot, `pfctl -d`) is replaced.
    ///
    /// `pf.reference` lists every token this helper may still hold, one per
    /// line, current last. A token leaves it only once its release is
    /// proved, so a restarted helper or a Restore can always release it.
    private func ensurePFEnabled() throws {
        let info = try runChecked(program: pfctlPath, arguments: ["-s", "info"], stdin: nil)
        let enabled = SystemText.pfIsEnabled(info.stdout)
        var held = try readPFReferences()
        if let pfToken, !held.contains(pfToken) { held.append(pfToken) }
        if let current = held.last {
            // PF is on and this helper took or proved `current` itself, so
            // the drift pass skips re-reading References. A token someone
            // else released is caught once PF goes off, within one pass,
            // the same window as a `pfctl -d`.
            if enabled, current == pfToken {
                try writePFReferences(held)
                return
            }
            // A References query that fails says nothing about the token.
            // Treat it as still held: taking a second token would leak the
            // first one for good.
            let refs = try? runChecked(program: pfctlPath, arguments: ["-s", "References"], stdin: nil)
            let listed = refs.map { SystemText.listsPFToken($0.stdout, token: current) } ?? true
            if listed, enabled {
                pfToken = current
                // A record write that failed earlier is retried here, not
                // skipped because the token is in memory.
                try writePFReferences(held)
                return
            }
            if !listed { held.removeLast() }
        }
        let out = try runChecked(program: pfctlPath, arguments: ["-E"], stdin: nil)
        guard let token = SystemText.pfEnableToken(out.stdout + "\n" + out.stderr) else {
            throw AILayerError.command(program: pfctlPath, status: 0, message: "pfctl -E printed no token")
        }
        pfToken = token
        // PF was off with an old token still listed (someone ran
        // `pfctl -d`). The new token keeps PF on; an old one whose release
        // is not proved stays recorded.
        held = held.filter { $0 != token && !releasePFToken($0) } + [token]
        try writePFReferences(held)
    }

    private func readPFReferences() throws -> [String] {
        guard let path = paths.pfReferencePath, commands.fileExists(path) else { return [] }
        let text: String
        do {
            text = try commands.readTextFile(path)
        } catch {
            throw AILayerError.io("pf.reference")
        }
        return text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && $0.allSatisfy(\.isNumber) }
    }

    /// Without the record a restarted helper or a Restore cannot release a
    /// token, so a failed write is an error.
    private func writePFReferences(_ tokens: [String]) throws {
        guard let path = paths.pfReferencePath else { return }
        do {
            if tokens.isEmpty {
                if commands.fileExists(path) { try commands.removeFile(path) }
                return
            }
            let body = tokens.joined(separator: "\n") + "\n"
            if commands.fileExists(path), (try? commands.readTextFile(path)) == body { return }
            try commands.writeTextFile(path, body)
        } catch {
            throw AILayerError.io("pf.reference")
        }
    }

    /// True once the token is proved gone: `-X` succeeded, or References
    /// (read successfully) no longer lists it, as after a reboot.
    private func releasePFToken(_ token: String) -> Bool {
        let released = (try? commands.run(program: pfctlPath, arguments: ["-X", token], standardInput: nil))?.status == 0
        if released { return true }
        guard let refs = try? runChecked(program: pfctlPath, arguments: ["-s", "References"], stdin: nil)
        else { return false }
        return !SystemText.listsPFToken(refs.stdout, token: token)
    }

    /// Releases every recorded token. Throws when one is not proved gone;
    /// its record stays for the next release or a Restore.
    private func releasePFReference() throws {
        var tokens = try readPFReferences()
        if let pfToken, !tokens.contains(pfToken) { tokens.append(pfToken) }
        let remaining = tokens.filter { !releasePFToken($0) }
        pfToken = remaining.last
        try writePFReferences(remaining)
        if !remaining.isEmpty { throw AILayerError.io("pf.reference") }
    }

    /// True when it read the live anchor back and left it as it was.
    @discardableResult
    private func loadAnchor(utun: String?) throws -> Bool {
        let rules: String
        do {
            rules = try PFAnchorRenderer.render(intent: .armed, utun: utun, list: list)
        } catch {
            throw AILayerError.invalidInterface
        }
        // The cached body only stands for the live anchor while the live
        // rules still block every listed CIDR; something else may have
        // flushed or replaced them.
        if loadedAnchorRules != nil, try !anchorHolds() {
            loadedAnchorRules = nil
            armedCIDRs = []
        }
        if loadedAnchorRules == rules {
            // A kill that failed last time is retried until it succeeds.
            killStates(forNewCIDRsIn: list)
            return true
        }
        _ = try runChecked(
            program: pfctlPath,
            arguments: ["-a", PFAnchorRenderer.anchorName, "-f", "-"],
            stdin: rules
        )
        loadedAnchorRules = rules
        killStates(forNewCIDRsIn: list)
        // The next observation proves the whole hold again.
        anchorLoadedCache = nil
        return false
    }

    /// `pfctl -k 0.0.0.0/0 -k <cidr>` for each CIDR the anchor did not
    /// block before: only those, never `-F states` (design §2).
    /// A CIDR counts as handled only once its `pfctl -k` succeeded; a
    /// failed kill is retried on the next converge.
    private func killStates(forNewCIDRsIn list: AILockList) {
        let listed = Set(list.cidrs.map(\.text))
        armedCIDRs.formIntersection(listed)
        for cidr in list.cidrs where !armedCIDRs.contains(cidr.text) {
            let any = cidr.version == .ipv4 ? "0.0.0.0/0" : "::/0"
            let result = try? commands.run(
                program: pfctlPath, arguments: ["-k", any, "-k", cidr.text], standardInput: nil
            )
            if result?.status == 0 {
                armedCIDRs.insert(cidr.text)
            }
        }
    }

    private func flushAnchor() throws {
        loadedAnchorRules = nil
        armedCIDRs = []
        convergedTarget = nil
        guard try anchorHasRules() else {
            anchorLoadedCache = false
            anchorCheckedAt = now()
            return
        }
        _ = try runChecked(
            program: pfctlPath,
            arguments: ["-a", PFAnchorRenderer.anchorName, "-F", "all"],
            stdin: nil
        )
        anchorLoadedCache = false
        anchorCheckedAt = now()
    }

    private func liveAnchorRules() throws -> String {
        try runChecked(
            program: pfctlPath,
            arguments: ["-a", PFAnchorRenderer.anchorName, "-sr"],
            stdin: nil
        ).stdout
    }

    /// `pfctl -s Anchors` can still list the anchor after `-F all`. An
    /// empty anchor is not a hold.
    private func anchorHasRules() throws -> Bool {
        SystemText.anchorHasRules(try liveAnchorRules())
    }

    /// The live anchor has rules and blocks every CIDR on the current list.
    /// A foreign edit that keeps some rules but drops a block is drift, not
    /// a hold.
    private func anchorHolds() throws -> Bool {
        if list.cidrs.isEmpty { return true }
        let live = try liveAnchorRules()
        guard SystemText.anchorHasRules(live) else { return false }
        return Set(list.cidrs).isSubset(of: SystemText.blockedCIDRs(live))
    }

    /// What `anchorLoaded` (and so `held`) reports: the child blocks every
    /// listed CIDR outbound, the live main ruleset still calls
    /// `com.apple/*` (so the child is evaluated at all), PF is enabled, and
    /// every listed CIDR's old states were killed. Anything less is not a
    /// hold, even when a retry is already scheduled.
    private func layerProved() throws -> Bool {
        guard try anchorHolds() else { return false }
        guard armedCIDRs.isSuperset(of: list.cidrs.map(\.text)) else { return false }
        let main = try runChecked(program: pfctlPath, arguments: ["-sr"], stdin: nil)
        guard SystemText.mainRulesetCallsAnchor(main.stdout, name: PFAnchorRenderer.parentWildcard)
        else { return false }
        let info = try runChecked(program: pfctlPath, arguments: ["-s", "info"], stdin: nil)
        return SystemText.pfIsEnabled(info.stdout)
    }

    /// Caller holds `lock`. `pfctl -sr` through a short-lived cache so the
    /// 2 s status poll does not fork pfctl on every pass. A transition that
    /// just wrote the anchor seeds the cache from the write.
    private func cachedAnchorIsLoaded() throws -> Bool {
        let fresh = anchorLoadedCache.map { _ in
            now().timeIntervalSince(anchorCheckedAt ?? .distantPast) < Self.anchorCacheTTL
        } ?? false
        if fresh, let cached = anchorLoadedCache {
            return cached
        }
        let loaded = try layerProved()
        anchorLoadedCache = loaded
        anchorCheckedAt = now()
        return loaded
    }

    /// Replace each suffix file in place. `writeTextFile` is an atomic
    /// rename, so a reader never sees a missing file and never sees a torn
    /// body. A failed write leaves the previous body (or no file, if this
    /// suffix had none yet) and is remembered as degraded.
    private func pointResolvers(port: UInt16) throws {
        let rendered: [String: String]
        do {
            rendered = try ResolverFiles.render(suffixes: list.suffixes, port: port)
        } catch {
            resolverWriteFailed = true
            throw AILayerError.io("resolver")
        }
        try writeResolvers(rendered)
    }

    /// Writes Segue's resolver files and reads each back. A foreign file
    /// (no marker) is left alone and reported.
    private func writeResolvers(_ rendered: [String: String]) throws {
        var foreign: [String] = []
        do {
            for name in rendered.keys.sorted() {
                guard let body = rendered[name] else { continue }
                let path = resolverPath(name)
                if commands.fileExists(path) {
                    let existing = try commands.readTextFile(path)
                    if existing == body { continue }
                    guard ResolverFiles.carriesMarker(existing) else {
                        foreign.append(name)
                        continue
                    }
                }
                try writeResolverFile(path, body)
            }
            for name in rendered.keys.sorted() where !foreign.contains(name) {
                guard let body = rendered[name] else { continue }
                let got = try commands.readTextFile(resolverPath(name))
                guard got == body else {
                    throw AILayerError.dnsReadbackMismatch(service: name)
                }
            }
        } catch {
            resolverWriteFailed = true
            throw error
        }
        if let first = foreign.first {
            resolverWriteFailed = true
            throw AILayerError.foreignResolverFile(suffix: first)
        }
        resolverWriteFailed = false
    }

    private func ensureGuardListener() throws {
        try commands.startGuardListener(
            address: paths.guardAddress,
            port: paths.guardPort,
            responder: GuardResponder(suffixes: list.suffixes)
        )
    }

    /// Every file in the resolver directory that carries Segue's marker,
    /// not only the current list's: a suffix the list has since dropped, or
    /// a list that is still empty after a restart, left its file too. A file
    /// that cannot be read may be Segue's, so it fails the release instead of
    /// being skipped. Another service's file stays.
    private func removeResolverFiles() throws {
        let names = Set(try commands.listDirectory(paths.resolverDirectory)).union(list.suffixes)
        for name in names.sorted() {
            let path = resolverPath(name)
            guard commands.fileExists(path) else { continue }
            let text: String
            do {
                text = try commands.readTextFile(path)
            } catch {
                throw AILayerError.io("resolver \(name)")
            }
            if ResolverFiles.carriesMarker(text) {
                try commands.removeFile(path)
            }
        }
    }

    private func inspect() throws -> AILayerObservation {
        let anchor = try cachedAnchorIsLoaded()
        if !anchor, loadedAnchorRules != nil {
            // Flushed behind our back: the next converge must reload it.
            loadedAnchorRules = nil
            armedCIDRs = []
            convergedTarget = nil
        }
        let hold = classifyHold()
        let listening = commands.guardIsListening()
        let clean = hold.aiLayer == AILayerState.tunnel || hold.aiLayer == AILayerState.guardMode
        return AILayerObservation(
            anchorLoaded: anchor,
            resolverFilesPresent: hold.filesPresent,
            guardListening: listening,
            dnsMode: hold.dnsMode,
            aiLayer: hold.aiLayer,
            dnsReadback: clean && hold.filesPresent
        )
    }

    private struct ResolverHold {
        var filesPresent: Bool
        var dnsMode: String
        var aiLayer: String
    }

    /// What the suffix files actually say. A uniform match of the live
    /// kernel port is `tunnel` / `kernel`. A uniform match of the guard
    /// port is `guard`. Anything else with a file on disk, or a remembered
    /// write failure, is `degraded` and is not `system`.
    private func classifyHold() -> ResolverHold {
        let suffixes = list.suffixes
        if suffixes.isEmpty {
            return degradedIfWriteFailed(ResolverHold(
                filesPresent: false,
                dnsMode: AILayerState.system,
                aiLayer: AILayerState.system
            ))
        }
        let kernelPort = Self.kernelDNSPort(kernel.snapshot().dnsAddress)
        var ports: [UInt16] = []
        var missing = false
        for suffix in suffixes {
            let path = resolverPath(suffix)
            guard commands.fileExists(path),
                  let text = try? commands.readTextFile(path),
                  let port = Self.portOfResolverFile(text)
            else {
                missing = true
                continue
            }
            ports.append(port)
        }
        let filesPresent = !missing && ports.count == suffixes.count
        if filesPresent, let kernelPort, ports.allSatisfy({ $0 == kernelPort }) {
            return ResolverHold(
                filesPresent: true,
                dnsMode: AILayerState.kernel,
                aiLayer: AILayerState.tunnel
            )
        }
        if filesPresent, ports.allSatisfy({ $0 == paths.guardPort }), commands.guardIsListening() {
            return ResolverHold(
                filesPresent: true,
                dnsMode: AILayerState.guardMode,
                aiLayer: AILayerState.guardMode
            )
        }
        if ports.isEmpty {
            return degradedIfWriteFailed(ResolverHold(
                filesPresent: false,
                dnsMode: AILayerState.system,
                aiLayer: AILayerState.system
            ))
        }
        // Partial, mixed, or a port the live kernel is not publishing.
        // `kernel` only when every file names one non-guard port (they
        // still aim at a kernel listener). Otherwise `guard`: not system.
        let uniform = ports.allSatisfy { $0 == ports[0] }
        let dnsMode = (filesPresent && uniform && ports[0] != paths.guardPort)
            ? AILayerState.kernel
            : AILayerState.guardMode
        return ResolverHold(filesPresent: filesPresent, dnsMode: dnsMode, aiLayer: AILayerState.degraded)
    }

    private func degradedIfWriteFailed(_ hold: ResolverHold) -> ResolverHold {
        guard resolverWriteFailed else { return hold }
        var degraded = hold
        degraded.aiLayer = AILayerState.degraded
        if degraded.dnsMode == AILayerState.system {
            degraded.dnsMode = AILayerState.guardMode
        }
        return degraded
    }

    private func resolverPath(_ suffix: String) -> String {
        paths.resolverDirectory + "/" + suffix
    }

    private func runChecked(program: String, arguments: [String], stdin: String?) throws
        -> SystemCommandOutput
    {
        let output = try commands.run(program: program, arguments: arguments, standardInput: stdin)
        guard output.status == 0 else {
            let message = output.stderr.isEmpty ? output.stdout : output.stderr
            throw AILayerError.command(program: program, status: output.status, message: message)
        }
        return output
    }

    private func sync<T>(_ body: () throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// `utun` plus digits, nothing else. Mirrors the renderer's check so a
    /// bad name is treated as "no tunnel" instead of being interpolated.
    static func utunName(_ name: String?) -> String? {
        guard let name, name.hasPrefix("utun"), name.count <= 15 else { return nil }
        let digits = name.dropFirst("utun".count)
        guard !digits.isEmpty, digits.allSatisfy({ ("0"..."9").contains($0) }) else { return nil }
        return name
    }

    /// `127.0.0.1:<port>` with a non-zero port. A bare address, a non-loopback
    /// host, or port 0 is unpublished: the layer keeps the guard.
    static func kernelDNSPort(_ raw: String?) -> UInt16? {
        guard let text = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else {
            return nil
        }
        guard !text.contains(where: \.isWhitespace), !text.contains("/") else { return nil }
        guard text.filter({ $0 == ":" }).count == 1, let colon = text.firstIndex(of: ":") else {
            return nil
        }
        let host = String(text[..<colon])
        let portText = String(text[text.index(after: colon)...])
        guard host == ResolverFiles.nameserver, let port = UInt16(portText), port != 0 else {
            return nil
        }
        return port
    }

    /// Port named by a file this lock wrote. Nil when the marker, the
    /// loopback nameserver, or the port line is missing.
    static func portOfResolverFile(_ text: String) -> UInt16? {
        guard ResolverFiles.carriesMarker(text) else { return nil }
        var nameserverOK = false
        var port: UInt16?
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line == "nameserver \(ResolverFiles.nameserver)" {
                nameserverOK = true
            } else if line.hasPrefix("port ") {
                port = UInt16(line.dropFirst("port ".count))
            }
        }
        guard nameserverOK, let port, port != 0 else { return nil }
        return port
    }

    /// Caller holds `lock`. A missing or unreadable file, or a parse error,
    /// is remembered and thrown. The previous list stays in place so the
    /// failure cannot install an empty anchor.
    private func refreshList() throws {
        guard let listPath else { return }
        let loaded = Self.readList(path: listPath)
        if let error = loaded.error {
            aiListError = error
            if loggedListError != error {
                loggedListError = error
                FileHandle.standardError.write(Data(
                    "segue-core-helper: ai-lock list refused (\(error))\n".utf8
                ))
            }
            throw AILayerError.io("ai-lock")
        }
        var mergedList = loaded.list
        if let extraListPath, FileManager.default.fileExists(atPath: extraListPath) {
            let extraLoaded = Self.readList(path: extraListPath)
            if let extraError = extraLoaded.error {
                aiListError = extraError
                if loggedListError != extraError {
                    loggedListError = extraError
                    FileHandle.standardError.write(Data(
                        "segue-core-helper: ai-lock extra list refused (\(extraError))\n".utf8
                    ))
                }
                throw AILayerError.io("ai-lock")
            }
            mergedList = try mergedList.merging(
                suffixes: extraLoaded.list.suffixes,
                cidrs: extraLoaded.list.cidrs.map(\.text)
            )
        }
        list = mergedList
        aiListError = nil
        loggedListError = nil
    }

    private func writeResolverFile(_ path: String, _ body: String) throws {
        do {
            try commands.writeTextFile(path, body)
        } catch let error as SystemCommandError {
            if case .io(let message) = error {
                throw AILayerError.io(message)
            }
            throw AILayerError.io("resolver")
        }
    }

    private struct ListRead {
        var list: AILockList
        var error: String?
    }

    /// Reads `path` with the errno intact. A parse error is `error` and an
    /// empty list that the caller must not install. A file that parses,
    /// even with no entries, has `error == nil`.
    private static func readList(path: String) -> ListRead {
        let fd = path.withCString { Darwin.open($0, O_RDONLY | O_CLOEXEC) }
        if fd < 0 {
            let err = errno
            return ListRead(list: AILockList(), error: Self.fileError(path, err))
        }
        defer { _ = Darwin.close(fd) }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base, raw.count)
            }
            if n < 0 {
                if errno == EINTR { continue }
                let err = errno
                return ListRead(list: AILockList(), error: Self.fileError(path, err))
            }
            if n == 0 { break }
            data.append(contentsOf: buffer.prefix(n))
        }
        guard let text = String(data: data, encoding: .utf8) else {
            return ListRead(list: AILockList(), error: "\(path): not utf-8")
        }
        do {
            return ListRead(list: try AILockList.parse(text), error: nil)
        } catch let error as AILockList.Error {
            return ListRead(list: AILockList(), error: "\(path): \(describe(error))")
        } catch {
            return ListRead(list: AILockList(), error: "\(path): \(error)")
        }
    }

    private static func fileError(_ path: String, _ err: Int32) -> String {
        "\(path): \(String(cString: strerror(err))) (errno \(err))"
    }

    private static func describe(_ error: AILockList.Error) -> String {
        switch error {
        case .unknownDirective(let lineNumber, let directive):
            return "unknown directive \(directive) at line \(lineText(lineNumber))"
        case .missingValue(let lineNumber, let directive):
            return "missing value for \(directive) at line \(lineText(lineNumber))"
        case .extraTokens(let lineNumber):
            return "extra tokens at line \(lineText(lineNumber))"
        case .invalidSuffix(let lineNumber, let value):
            return "invalid suffix \(value) at line \(lineText(lineNumber))"
        case .invalidCIDR(let lineNumber, let value, let problem):
            return "invalid cidr \(value) (\(cidrProblem(problem))) at line \(lineText(lineNumber))"
        }
    }

    private static func lineText(_ lineNumber: Int?) -> String {
        if let lineNumber { return String(lineNumber) }
        return "-"
    }

    private static func cidrProblem(_ problem: CIDR.ParseProblem) -> String {
        switch problem {
        case .notAnAddress: return "not an address"
        case .missingPrefixLength: return "missing prefix length"
        case .extraSlashes: return "extra slashes"
        case .prefixNotNumeric: return "prefix not numeric"
        case .prefixOutOfRange(let max): return "prefix out of range (max \(max))"
        case .hostBitsSet: return "host bits set"
        }
    }
}
