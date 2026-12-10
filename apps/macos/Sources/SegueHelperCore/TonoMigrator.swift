import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol

/// Filesystem and command paths for surveying and migrating a prior Tono
/// installation (`docs/design/macos.md` §8). Production uses host paths;
/// tests and sandboxed runs point every path at a temporary directory and
/// stand-in executables. Segue never writes into `supportDirectoryPath`.
public struct TonoMigrationPaths: Equatable, Sendable {
    public var helperBinaryPath: String
    public var supportDirectoryPath: String
    public var ledgerPath: String
    public var pfConfPath: String
    public var resolverDirectory: String
    /// Stored inside Segue's own state directory so a handoff refusal from the
    /// installer's one-shot run is visible to the daemon that starts after it.
    public var handoffFailurePath: String?
    public var pfctlPath: String
    public var launchctlPath: String
    public var routePath: String
    public var networksetupPath: String
    public var psPath: String

    public init(
        helperBinaryPath: String = "/Library/PrivilegedHelperTools/tono-core-helper",
        supportDirectoryPath: String = "/Library/Application Support/Tono",
        ledgerPath: String = "/Library/Application Support/Tono/Updates/ledger.json",
        pfConfPath: String = "/etc/pf.conf",
        resolverDirectory: String = "/etc/resolver",
        handoffFailurePath: String? = "/Library/Application Support/Segue/tono-handoff.json",
        pfctlPath: String = "/sbin/pfctl",
        launchctlPath: String = "/bin/launchctl",
        routePath: String = "/sbin/route",
        networksetupPath: String = "/usr/sbin/networksetup",
        psPath: String = "/bin/ps"
    ) {
        self.helperBinaryPath = helperBinaryPath
        self.supportDirectoryPath = supportDirectoryPath
        self.ledgerPath = ledgerPath
        self.pfConfPath = pfConfPath
        self.resolverDirectory = resolverDirectory
        self.handoffFailurePath = handoffFailurePath
        self.pfctlPath = pfctlPath
        self.launchctlPath = launchctlPath
        self.routePath = routePath
        self.networksetupPath = networksetupPath
        self.psPath = psPath
    }

    public static func rooted(
        at root: String,
        resolverDirectory: String? = nil,
        handoffFailurePath: String? = nil,
        pfctlPath: String = "/sbin/pfctl",
        launchctlPath: String = "/bin/launchctl",
        routePath: String = "/sbin/route",
        networksetupPath: String = "/usr/sbin/networksetup",
        psPath: String = "/bin/ps"
    ) -> TonoMigrationPaths {
        let base = root.hasSuffix("/") ? String(root.dropLast()) : root
        return TonoMigrationPaths(
            helperBinaryPath: base + "/Library/PrivilegedHelperTools/tono-core-helper",
            supportDirectoryPath: base + "/Library/Application Support/Tono",
            ledgerPath: base + "/Library/Application Support/Tono/Updates/ledger.json",
            pfConfPath: base + "/etc/pf.conf",
            resolverDirectory: resolverDirectory ?? (base + "/etc/resolver"),
            handoffFailurePath: handoffFailurePath,
            pfctlPath: pfctlPath,
            launchctlPath: launchctlPath,
            routePath: routePath,
            networksetupPath: networksetupPath,
            psPath: psPath
        )
    }
}

/// Probes whether a local process is listening on a loopback proxy or DNS port
/// (`docs/design/macos.md` §8.6). Injectable so unit tests never open sockets.
public struct LoopbackListenerProbe: Sendable {
    public var isTCPListening: @Sendable (String, UInt16) -> Bool
    public var isDNSListening: @Sendable (String) -> Bool

    public init(
        isTCPListening: @escaping @Sendable (String, UInt16) -> Bool,
        isDNSListening: @escaping @Sendable (String) -> Bool
    ) {
        self.isTCPListening = isTCPListening
        self.isDNSListening = isDNSListening
    }

    public static let noneListening = LoopbackListenerProbe(
        isTCPListening: { _, _ in false },
        isDNSListening: { _ in false }
    )

    public static let live = LoopbackListenerProbe(
        isTCPListening: { host, port in
            LiveLoopbackProbe.tcpListening(host: host, port: port)
        },
        isDNSListening: { host in
            LiveLoopbackProbe.dnsListening(host: host)
        }
    )
}

public enum TonoSettleOutcome: Equatable, Sendable {
    case ready(TonoMigrationStatus)
    case updateRunning(TonoMigrationStatus)
    case handoffFailed(TonoHandoffFailure, TonoMigrationStatus)
}

// MARK: - Live loopback probe

private enum LiveLoopbackProbe {
    static let timeoutMs: Int32 = 150

    static func candidateAddresses(for host: String) -> [String] {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed == "localhost" {
            return ["127.0.0.1", "::1"]
        }
        return [trimmed]
    }

    static func tcpListening(host: String, port: UInt16) -> Bool {
        guard port > 0 else { return false }
        for candidate in candidateAddresses(for: host) {
            if tcpConnectSingle(address: candidate, port: port) {
                return true
            }
        }
        return false
    }

    static func dnsListening(host: String) -> Bool {
        if tcpListening(host: host, port: 53) {
            return true
        }
        for candidate in candidateAddresses(for: host) {
            if udpPortBound(address: candidate, port: 53) {
                return true
            }
        }
        return false
    }

    private static func tcpConnectSingle(address: String, port: UInt16) -> Bool {
        var addr4 = sockaddr_in()
        addr4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr4.sin_family = sa_family_t(AF_INET)
        addr4.sin_port = port.bigEndian
        if inet_pton(AF_INET, address, &addr4.sin_addr) == 1 {
            return withUnsafePointer(to: &addr4) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    tcpConnectSockaddr(family: AF_INET, addr: sa, len: socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        var addr6 = sockaddr_in6()
        addr6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr6.sin6_family = sa_family_t(AF_INET6)
        addr6.sin6_port = port.bigEndian
        if inet_pton(AF_INET6, address, &addr6.sin6_addr) == 1 {
            return withUnsafePointer(to: &addr6) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    tcpConnectSockaddr(family: AF_INET6, addr: sa, len: socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
        return false
    }

    private static func tcpConnectSockaddr(family: Int32, addr: UnsafePointer<sockaddr>, len: socklen_t) -> Bool {
        let fd = Darwin.socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { _ = Darwin.close(fd) }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        let rc = Darwin.connect(fd, addr, len)
        if rc == 0 { return true }
        guard errno == EINPROGRESS else { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard Darwin.poll(&pfd, 1, timeoutMs) > 0 else { return false }
        var soError: Int32 = -1
        var optLen = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &optLen) == 0 else { return false }
        return soError == 0
    }

    /// Sends a minimal non-recursive root NS query on a connected UDP socket.
    /// On Darwin `lo0`, an unbound UDP port returns ICMP port unreachable
    /// immediately (`ECONNREFUSED`); a bound socket either answers or stays silent.
    private static func udpPortBound(address: String, port: UInt16) -> Bool {
        var addr4 = sockaddr_in()
        addr4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr4.sin_family = sa_family_t(AF_INET)
        addr4.sin_port = port.bigEndian
        if inet_pton(AF_INET, address, &addr4.sin_addr) == 1 {
            return withUnsafePointer(to: &addr4) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    udpProbeSockaddr(family: AF_INET, addr: sa, len: socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        var addr6 = sockaddr_in6()
        addr6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr6.sin6_family = sa_family_t(AF_INET6)
        addr6.sin6_port = port.bigEndian
        if inet_pton(AF_INET6, address, &addr6.sin6_addr) == 1 {
            return withUnsafePointer(to: &addr6) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    udpProbeSockaddr(family: AF_INET6, addr: sa, len: socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
        return false
    }

    private static func udpProbeSockaddr(family: Int32, addr: UnsafePointer<sockaddr>, len: socklen_t) -> Bool {
        let fd = Darwin.socket(family, SOCK_DGRAM, 0)
        guard fd >= 0 else { return false }
        defer { _ = Darwin.close(fd) }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        guard Darwin.connect(fd, addr, len) == 0 else { return false }
        let query: [UInt8] = [
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x02, 0x00, 0x01,
        ]
        let sent = query.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        if sent < 0 {
            return errno != ECONNREFUSED
        }
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let polled = Darwin.poll(&pfd, 1, timeoutMs)
        if polled == 0 {
            return true
        }
        if polled < 0 {
            return false
        }
        var buf = [UInt8](repeating: 0, count: 64)
        let got = Darwin.recv(fd, &buf, buf.count, 0)
        if got >= 0 { return true }
        return errno != ECONNREFUSED
    }
}

/// Surveys and settles a prior Tono installation (`docs/design/macos.md` §8).
///
/// Never writes inside `/Library/Application Support/Tono`. When Tono's helper
/// binary is present, handoff goes exclusively through Tono's own
/// `--emergency-reset` or `--emergency-disarm` command; content-based cleanup
/// runs only when Tono's binary is absent and no Tono update is in flight.
public final class TonoMigrator {
    public static let coreHelperLabel = "com.raydocs.tono.core-helper"
    public static let releaseLabel = "com.raydocs.tono.release"
    public static let executorLabel = "com.raydocs.tono.update-executor"
    public static let daemonLabels = [coreHelperLabel, releaseLabel, executorLabel]

    public static let sinkholeResolverBody = "nameserver 192.0.2.1"
    public static let ipv4BlackholePrefix = "160.79.104.0/23"
    public static let ipv6BlackholePrefix = "2607:6bc0::/48"
    public static let pfBeginMarker = "# BEGIN TONO KILL SWITCH"
    public static let pfEndMarker = "# END TONO KILL SWITCH"
    public static let surveyCacheTTL: TimeInterval = 5

    private let commands: SystemCommands
    private let paths: TonoMigrationPaths
    private let probe: LoopbackListenerProbe
    private let now: () -> Date
    private let lock = NSLock()
    private var cachedStatus: TonoMigrationStatus?
    private var cachedAt: Date?
    private var memoryHandoffFailure: TonoHandoffFailure?

    public init(
        commands: SystemCommands,
        paths: TonoMigrationPaths,
        probe: LoopbackListenerProbe = .noneListening,
        now: @escaping () -> Date = Date.init
    ) {
        self.commands = commands
        self.paths = paths
        self.probe = probe
        self.now = now
    }

    /// Production wiring, or nil when `--paths-root` isolated the helper
    /// without opting into a `--tono-root` migration sandbox.
    public static func live(paths: HelperPaths) -> TonoMigrator? {
        guard let tonoPaths = paths.tonoPaths else { return nil }
        return TonoMigrator(
            commands: LiveSystemCommands(),
            paths: tonoPaths,
            probe: .live
        )
    }

    /// Read-only status snapshot for `status_read` and diagnostics.
    public func currentStatus(forceRefresh: Bool = false) -> TonoMigrationStatus {
        lock.lock()
        defer { lock.unlock() }
        if !forceRefresh,
           let cached = cachedStatus,
           let at = cachedAt,
           now().timeIntervalSince(at) < Self.surveyCacheTTL {
            return cached
        }
        let surveyed = performSurveyLocked()
        cachedStatus = surveyed
        cachedAt = now()
        return surveyed
    }

    /// Runs §8 steps 1–5 and returns whether Segue is clear to arm.
    public func settleForSegue() -> TonoSettleOutcome {
        lock.lock()
        defer { lock.unlock() }
        let initial = performSurveyLocked(ignoringStoredFailure: true)

        // Step 2: wait while a Tono update is running.
        if initial.updateRunning {
            cachedStatus = initial
            cachedAt = now()
            return .updateRunning(initial)
        }

        var mutated = false
        if initial.helperBinaryPresent {
            // Step 3: hand off to Tono through its own emergency command.
            let needsHandoff = initial.hasActiveState
                || !initial.blackholeRoutes.isEmpty
                || !allDaemonLabelsDisabledLocked()
            if needsHandoff {
                let flag = initial.hasPendingUpdateAttempt ? "--emergency-disarm" : "--emergency-reset"
                let output: SystemCommandOutput
                do {
                    output = try commands.run(
                        program: paths.helperBinaryPath,
                        arguments: [flag],
                        standardInput: nil
                    )
                } catch {
                    let failure = TonoHandoffFailure(
                        kind: .refused,
                        reason: "Could not execute Tono recovery helper."
                    )
                    return recordHandoffFailureLocked(failure, base: initial)
                }
                if let failure = Self.classifyToolFailure(output) {
                    // Step 4: leave Tono exactly as it was when its tool refuses
                    // or fails to restore DNS.
                    return recordHandoffFailureLocked(failure, base: initial)
                }
                bootoutAndDisableLabelsLocked()
                mutated = true
            }
        } else if initial.hasActiveState || !initial.blackholeRoutes.isEmpty || initial.pfConfHasTonoHook {
            // Step 5: clean up by content only when Tono's binary is gone.
            bootoutAndDisableLabelsLocked()
            cleanUpByContentLocked(survey: initial)
            mutated = true
        }

        // Step 4: check by observation before allowing Segue to arm.
        let observed = mutated ? performSurveyLocked(ignoringStoredFailure: true) : initial
        if observed.hasActiveState {
            let failure = TonoHandoffFailure(
                kind: .residualState,
                reason: Self.residualStateReason(observed)
            )
            return recordHandoffFailureLocked(failure, base: observed)
        }

        clearHandoffFailureLocked()
        cachedStatus = observed
        cachedAt = now()
        return .ready(observed)
    }

    /// Convenience for `HelperSession`: nil when clear to arm, or the
    /// `tono_active` refusal envelope when Tono is updating or could not release.
    public func prepareForArm() -> HelperEnvelope? {
        switch settleForSegue() {
        case .ready:
            return nil
        case .updateRunning:
            return HelperEnvelope.failure(
                code: HelperErrorCode.tonoActive,
                message: "Tono is finishing an update."
            )
        case let .handoffFailed(failure, _):
            return HelperEnvelope.failure(
                code: HelperErrorCode.tonoActive,
                message: failure.reason
            )
        }
    }

    /// §8.6: turns off loopback proxies and removes loopback per-service DNS
    /// servers that currently have no local listener. Working listeners stay.
    @discardableResult
    public func clearBrokenLoopbackSettings() -> TonoMigrationStatus {
        lock.lock()
        defer { lock.unlock() }
        let services = listNetworkServicesLocked()
        for service in services {
            for proxy in readServiceProxiesLocked(service: service.name) {
                guard proxy.enabled,
                      proxy.port > 0,
                      Self.isLoopbackHost(proxy.server),
                      !probe.isTCPListening(proxy.server, proxy.port)
                else { continue }
                let flag: String
                switch proxy.kind {
                case .web: flag = "-setwebproxystate"
                case .secureWeb: flag = "-setsecurewebproxystate"
                case .socks: flag = "-setsocksfirewallproxystate"
                }
                _ = try? commands.run(
                    program: paths.networksetupPath,
                    arguments: [flag, service.name, "off"],
                    standardInput: nil
                )
            }
            if let dnsOut = try? commands.run(
                program: paths.networksetupPath,
                arguments: ["-getdnsservers", service.name],
                standardInput: nil
            ), dnsOut.status == 0 {
                let servers = SystemText.dnsServers(dnsOut.stdout)
                let kept = servers.filter { server in
                    !(Self.isLoopbackHost(server) && !probe.isDNSListening(server))
                }
                if kept != servers {
                    var args = ["-setdnsservers", service.name]
                    if kept.isEmpty {
                        args.append("Empty")
                    } else {
                        args.append(contentsOf: kept)
                    }
                    _ = try? commands.run(
                        program: paths.networksetupPath,
                        arguments: args,
                        standardInput: nil
                    )
                }
            }
        }
        let refreshed = performSurveyLocked()
        cachedStatus = refreshed
        cachedAt = now()
        return refreshed
    }

    // MARK: - Survey (read-only)

    private func performSurveyLocked(ignoringStoredFailure: Bool = false) -> TonoMigrationStatus {
        var loadedLabels: [String] = []
        var launchdExecutorRunning = false
        for label in Self.daemonLabels {
            if let out = try? commands.run(
                program: paths.launchctlPath,
                arguments: ["print", "system/\(label)"],
                standardInput: nil
            ), out.status == 0 {
                loadedLabels.append(label)
                if label == Self.executorLabel, Self.launchctlPrintShowsRunning(out.stdout) {
                    launchdExecutorRunning = true
                }
            }
        }

        let executorRunning = launchdExecutorRunning || scanExecutorProcessLocked()
        let helperBinaryPresent = commands.fileExists(paths.helperBinaryPath)
        let ledger = readLedgerLocked()
        let supportDirectoryPresent = ledger.present
            || commands.fileExists(paths.supportDirectoryPath)
            || !((try? commands.listDirectory(paths.supportDirectoryPath)) ?? []).isEmpty

        let loadedAnchors = readLoadedTonoAnchorsLocked()
        let resolverFiles = readTonoResolverFilesLocked()
        let blackholeRoutes = readTonoBlackholeRoutesLocked()
        let pfConfHasTonoHook = readPFConfHasTonoHookLocked()
        let (serviceDNS, systemProxies) = readNetworkServicesSurveyLocked()

        var failure: TonoHandoffFailure?
        if !ignoringStoredFailure {
            failure = loadHandoffFailureLocked()
            if failure != nil, !helperBinaryPresent, loadedLabels.isEmpty,
               loadedAnchors.isEmpty, resolverFiles.isEmpty {
                clearHandoffFailureLocked()
                failure = nil
            }
        }

        return TonoMigrationStatus(
            loadedLabels: loadedLabels,
            executorRunning: executorRunning,
            helperBinaryPresent: helperBinaryPresent,
            supportDirectoryPresent: supportDirectoryPresent,
            ledgerPresent: ledger.present,
            ledgerExecution: ledger.execution,
            ledgerPhase: ledger.phase,
            ledgerBlockedReason: ledger.blockedReason,
            ledgerCorrupt: ledger.corrupt,
            loadedAnchors: loadedAnchors,
            resolverFiles: resolverFiles,
            blackholeRoutes: blackholeRoutes,
            pfConfHasTonoHook: pfConfHasTonoHook,
            serviceDNS: serviceDNS,
            systemProxies: systemProxies,
            handoffFailure: failure
        )
    }

    private struct LedgerReading {
        var present: Bool = false
        var execution: String?
        var phase: String?
        var blockedReason: String?
        var corrupt: Bool = false
    }

    private func readLedgerLocked() -> LedgerReading {
        guard commands.fileExists(paths.ledgerPath) else {
            return LedgerReading()
        }
        guard let text = try? commands.readTextFile(paths.ledgerPath),
              let data = text.data(using: .utf8),
              let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return LedgerReading(present: true, corrupt: true)
        }
        guard let rawAttempt = object["attempt"], !(rawAttempt is NSNull) else {
            return LedgerReading(present: true)
        }
        guard let attempt = rawAttempt as? [String: Any] else {
            return LedgerReading(present: true, corrupt: true)
        }
        let execution = attempt["execution"] as? String
        let receipt = attempt["receipt"] as? [String: Any]
        let phase = (receipt?["phase"] as? String) ?? (attempt["phase"] as? String)
        let blockedReason = (receipt?["blockedReason"] as? String) ?? (attempt["blockedReason"] as? String)
        if execution == nil && phase == nil {
            return LedgerReading(present: true, corrupt: true)
        }
        return LedgerReading(
            present: true,
            execution: execution,
            phase: phase,
            blockedReason: blockedReason,
            corrupt: false
        )
    }

    private func scanExecutorProcessLocked() -> Bool {
        guard let out = try? commands.run(
            program: paths.psPath,
            arguments: ["-axo", "command="],
            standardInput: nil
        ), out.status == 0 else {
            return false
        }
        return Self.psShowsTonoExecutor(out.stdout, supportDirectoryPath: paths.supportDirectoryPath)
    }

    private func readLoadedTonoAnchorsLocked() -> [String] {
        var candidates: Set<String> = ["tono.killswitch", "com.raydocs.tono"]
        if let top = try? commands.run(
            program: paths.pfctlPath,
            arguments: ["-s", "Anchors"],
            standardInput: nil
        ), top.status == 0 {
            for line in top.stdout.split(whereSeparator: \.isNewline) {
                let name = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if Self.isTonoAnchorName(name) {
                    candidates.insert(name)
                }
            }
        }
        if let apple = try? commands.run(
            program: paths.pfctlPath,
            arguments: ["-a", "com.apple", "-s", "Anchors"],
            standardInput: nil
        ), apple.status == 0 {
            for line in apple.stdout.split(whereSeparator: \.isNewline) {
                let name = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if Self.isTonoAnchorName(name) {
                    candidates.insert(name)
                }
            }
        }
        var loaded: [String] = []
        for anchor in candidates.sorted() {
            if let rules = try? commands.run(
                program: paths.pfctlPath,
                arguments: ["-a", anchor, "-sr"],
                standardInput: nil
            ), rules.status == 0, SystemText.anchorHasRules(rules.stdout) {
                loaded.append(anchor)
            }
        }
        return loaded
    }

    private func readTonoResolverFilesLocked() -> [String] {
        guard let entries = try? commands.listDirectory(paths.resolverDirectory) else {
            return []
        }
        var found: [String] = []
        for name in entries.sorted() {
            let filePath = paths.resolverDirectory + "/" + name
            guard commands.fileExists(filePath),
                  let body = try? commands.readTextFile(filePath),
                  Self.isTonoResolverBody(body)
            else { continue }
            found.append(name)
        }
        return found
    }

    private func readTonoBlackholeRoutesLocked() -> [String] {
        var active: [String] = []
        let checks: [(family: String, prefix: String)] = [
            ("-inet", Self.ipv4BlackholePrefix),
            ("-inet6", Self.ipv6BlackholePrefix),
        ]
        for check in checks {
            guard let out = try? commands.run(
                program: paths.routePath,
                arguments: ["-n", "get", check.family, "-net", check.prefix],
                standardInput: nil
            ), out.status == 0 else { continue }
            if Self.isTonoBlackholeRoute(output: out.stdout, prefix: check.prefix) {
                active.append(check.prefix)
            }
        }
        return active
    }

    private func readPFConfHasTonoHookLocked() -> Bool {
        guard commands.fileExists(paths.pfConfPath),
              let text = try? commands.readTextFile(paths.pfConfPath)
        else { return false }
        return Self.removeTonoHooks(from: text) != text
    }

    private func listNetworkServicesLocked() -> [DNSServiceRecord] {
        guard let out = try? commands.run(
            program: paths.networksetupPath,
            arguments: ["-listnetworkserviceorder"],
            standardInput: nil
        ), out.status == 0 else {
            return []
        }
        return SystemText.serviceOrder(out.stdout)
    }

    private func readNetworkServicesSurveyLocked() -> ([TonoServiceDNSReport], [TonoSystemProxyReport]) {
        let services = listNetworkServicesLocked()
        var dnsReports: [TonoServiceDNSReport] = []
        var proxyReports: [TonoSystemProxyReport] = []
        for service in services {
            if let dnsOut = try? commands.run(
                program: paths.networksetupPath,
                arguments: ["-getdnsservers", service.name],
                standardInput: nil
            ), dnsOut.status == 0 {
                let servers = SystemText.dnsServers(dnsOut.stdout)
                let dead = servers.filter { server in
                    Self.isLoopbackHost(server) && !probe.isDNSListening(server)
                }
                dnsReports.append(TonoServiceDNSReport(
                    service: service.name,
                    servers: servers,
                    deadLoopbackServers: dead
                ))
            }
            proxyReports.append(contentsOf: readServiceProxiesLocked(service: service.name))
        }
        return (dnsReports, proxyReports)
    }

    private func readServiceProxiesLocked(service: String) -> [TonoSystemProxyReport] {
        let queries: [(kind: TonoProxyKind, flag: String)] = [
            (.web, "-getwebproxy"),
            (.secureWeb, "-getsecurewebproxy"),
            (.socks, "-getsocksfirewallproxy"),
        ]
        var reports: [TonoSystemProxyReport] = []
        for query in queries {
            guard let out = try? commands.run(
                program: paths.networksetupPath,
                arguments: [query.flag, service],
                standardInput: nil
            ), out.status == 0 else { continue }
            let parsed = Self.parseProxyOutput(out.stdout)
            var listening: Bool?
            if parsed.enabled, parsed.port > 0, Self.isLoopbackHost(parsed.server) {
                listening = probe.isTCPListening(parsed.server, parsed.port)
            }
            reports.append(TonoSystemProxyReport(
                service: service,
                kind: query.kind,
                enabled: parsed.enabled,
                server: parsed.server,
                port: parsed.port,
                loopbackListening: listening
            ))
        }
        return reports
    }

    // MARK: - Handoff and content cleanup

    private func allDaemonLabelsDisabledLocked() -> Bool {
        guard let out = try? commands.run(
            program: paths.launchctlPath,
            arguments: ["print-disabled", "system"],
            standardInput: nil
        ), out.status == 0 else {
            return false
        }
        return Self.daemonLabels.allSatisfy { label in
            Self.launchctlDisabledLists(out.stdout, label: label)
        }
    }

    private func bootoutAndDisableLabelsLocked() {
        for label in Self.daemonLabels {
            _ = try? commands.run(
                program: paths.launchctlPath,
                arguments: ["bootout", "system/\(label)"],
                standardInput: nil
            )
            _ = try? commands.run(
                program: paths.launchctlPath,
                arguments: ["disable", "system/\(label)"],
                standardInput: nil
            )
        }
    }

    private func cleanUpByContentLocked(survey: TonoMigrationStatus) {
        let anchorsToFlush = Set(survey.loadedAnchors).union(["tono.killswitch", "com.raydocs.tono"])
        for anchor in anchorsToFlush.sorted() {
            if survey.loadedAnchors.contains(anchor) {
                _ = try? commands.run(
                    program: paths.pfctlPath,
                    arguments: ["-a", anchor, "-F", "all"],
                    standardInput: nil
                )
            }
        }

        if commands.fileExists(paths.pfConfPath),
           let original = try? commands.readTextFile(paths.pfConfPath) {
            let cleaned = Self.removeTonoHooks(from: original)
            if cleaned != original {
                try? commands.writeTextFile(paths.pfConfPath, cleaned)
            }
        }

        if let entries = try? commands.listDirectory(paths.resolverDirectory) {
            for name in entries.sorted() {
                let filePath = paths.resolverDirectory + "/" + name
                guard commands.fileExists(filePath),
                      let body = try? commands.readTextFile(filePath),
                      Self.isTonoResolverBody(body)
                else { continue }
                try? commands.removeFile(filePath)
            }
        }

        let routes: [(family: String, prefix: String)] = [
            ("-inet", Self.ipv4BlackholePrefix),
            ("-inet6", Self.ipv6BlackholePrefix),
        ]
        for route in routes {
            guard let getOut = try? commands.run(
                program: paths.routePath,
                arguments: ["-n", "get", route.family, "-net", route.prefix],
                standardInput: nil
            ), getOut.status == 0,
                  Self.isTonoBlackholeRoute(output: getOut.stdout, prefix: route.prefix)
            else { continue }
            _ = try? commands.run(
                program: paths.routePath,
                arguments: ["-n", "delete", route.family, "-net", route.prefix],
                standardInput: nil
            )
        }
    }

    private func recordHandoffFailureLocked(
        _ failure: TonoHandoffFailure,
        base: TonoMigrationStatus
    ) -> TonoSettleOutcome {
        memoryHandoffFailure = failure
        if let path = paths.handoffFailurePath,
           let data = try? JSONEncoder().encode(failure),
           let text = String(data: data, encoding: .utf8) {
            try? commands.writeTextFile(path, text + "\n")
        }
        var updated = base
        updated.handoffFailure = failure
        cachedStatus = updated
        cachedAt = now()
        return .handoffFailed(failure, updated)
    }

    private func loadHandoffFailureLocked() -> TonoHandoffFailure? {
        if let path = paths.handoffFailurePath,
           commands.fileExists(path),
           let text = try? commands.readTextFile(path),
           let data = text.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(TonoHandoffFailure.self, from: data) {
            memoryHandoffFailure = decoded
            return decoded
        }
        return memoryHandoffFailure
    }

    private func clearHandoffFailureLocked() {
        memoryHandoffFailure = nil
        if let path = paths.handoffFailurePath, commands.fileExists(path) {
            try? commands.removeFile(path)
        }
    }

    // MARK: - Pure parsers and classifiers

    public static func isTonoResolverBody(_ text: String) -> Bool {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.contains("\n") else { return false }
        let tokens = normalized.split(whereSeparator: { $0 == " " || $0 == "\t" })
        return tokens.count == 2 && tokens[0] == "nameserver" && tokens[1] == "192.0.2.1"
    }

    public static func isTonoAnchorName(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let base: String
        if trimmed.hasPrefix("com.apple/") {
            base = String(trimmed.dropFirst("com.apple/".count))
        } else {
            base = trimmed
        }
        return base == "tono"
            || base.hasPrefix("tono.")
            || base.hasPrefix("tono-")
            || base == "com.raydocs.tono"
            || base.hasPrefix("com.raydocs.tono.")
            || base.hasPrefix("com.raydocs.tono-")
    }

    public static func removeTonoHooks(from text: String) -> String {
        let hadTrailingNewline = text.hasSuffix("\n")
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        var lines = normalized.components(separatedBy: "\n")
        if hadTrailingNewline, lines.last == "" {
            lines.removeLast()
        }

        // Remove well-formed `# BEGIN TONO KILL SWITCH` … `# END TONO KILL SWITCH` blocks.
        while let beginIdx = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == pfBeginMarker }),
              let endIdx = lines[beginIdx...].firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == pfEndMarker }) {
            var upper = endIdx + 1
            if upper < lines.count, lines[upper].trimmingCharacters(in: .whitespaces).isEmpty {
                upper += 1
            }
            lines.removeSubrange(beginIdx ..< upper)
        }

        // Remove legacy unmarked Tono anchor/load-anchor lines and header comment.
        var filtered: [String] = []
        var idx = 0
        while idx < lines.count {
            let trimmed = lines[idx].trimmingCharacters(in: .whitespaces)
            if trimmed == "# Tono kill switch",
               idx + 1 < lines.count,
               lineReferencesTonoAnchor(lines[idx + 1]) {
                idx += 1
                continue
            }
            if lineReferencesTonoAnchor(trimmed) {
                idx += 1
                continue
            }
            filtered.append(lines[idx])
            idx += 1
        }

        if filtered.isEmpty {
            return hadTrailingNewline ? "\n" : ""
        }
        let joined = filtered.joined(separator: "\n")
        return hadTrailingNewline ? joined + "\n" : joined
    }

    private static func lineReferencesTonoAnchor(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        let prefixes = [
            "anchor ", "load anchor ", "scrub-anchor ", "nat-anchor ", "rdr-anchor ",
        ]
        guard prefixes.contains(where: { trimmed.hasPrefix($0) }),
              let firstQuote = trimmed.firstIndex(of: "\"")
        else { return false }
        let afterFirst = trimmed.index(after: firstQuote)
        guard let secondQuote = trimmed[afterFirst...].firstIndex(of: "\"") else {
            return false
        }
        var name = String(trimmed[afterFirst ..< secondQuote])
        if name.hasSuffix("/*") {
            name = String(name.dropLast(2))
        }
        return isTonoAnchorName(name)
    }

    public static func isTonoBlackholeRoute(output: String, prefix: String) -> Bool {
        var fields: [String: String] = [:]
        for raw in output.split(whereSeparator: \.isNewline) {
            let parts = raw.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            if fields[key] == nil {
                fields[key] = parts[1].trimmingCharacters(in: .whitespaces)
            }
        }
        guard let rawFlags = fields["flags"],
              let open = rawFlags.firstIndex(of: "<"),
              let close = rawFlags[open...].firstIndex(of: ">")
        else { return false }
        let flagList = rawFlags[rawFlags.index(after: open) ..< close]
            .split(separator: ",")
            .map(String.init)
        guard flagList.contains("BLACKHOLE") else { return false }

        let destination = fields["destination"] ?? ""
        let mask = fields["mask"] ?? ""
        switch prefix {
        case ipv4BlackholePrefix:
            return (destination == "160.79.104.0" && mask == "255.255.254.0")
                || destination == ipv4BlackholePrefix
        case ipv6BlackholePrefix:
            return (destination == "2607:6bc0::" && mask == "ffff:ffff:ffff::")
                || destination == ipv6BlackholePrefix
        default:
            return false
        }
    }

    public static func isLoopbackHost(_ raw: String) -> Bool {
        let host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty else { return false }
        if host == "localhost" || host == "::1" { return true }
        var addr4 = in_addr()
        if inet_pton(AF_INET, host, &addr4) == 1 {
            let hostOrder = UInt32(bigEndian: addr4.s_addr)
            return (hostOrder & 0xFF00_0000) == 0x7F00_0000
        }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, host, &addr6) == 1 {
            return withUnsafeBytes(of: &addr6) { bytes in
                bytes.count == 16
                    && bytes.dropLast().allSatisfy { $0 == 0 }
                    && bytes.last == 1
            }
        }
        return false
    }

    public static func parseProxyOutput(_ text: String) -> (enabled: Bool, server: String, port: UInt16) {
        var enabled = false
        var server = ""
        var port: UInt16 = 0
        for raw in text.split(whereSeparator: \.isNewline) {
            let parts = raw.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            switch key {
            case "Enabled":
                enabled = value.caseInsensitiveCompare("Yes") == .orderedSame
            case "Server":
                server = value
            case "Port":
                port = UInt16(value) ?? 0
            default:
                break
            }
        }
        return (enabled, server, port)
    }

    public static func launchctlPrintShowsRunning(_ text: String) -> Bool {
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line == "state = running" { return true }
            if line.hasPrefix("pid = ") {
                let tail = line.dropFirst("pid = ".count).trimmingCharacters(in: .whitespaces)
                if let pid = Int(tail), pid > 0 { return true }
            }
        }
        return false
    }

    public static func launchctlDisabledLists(_ text: String, label: String) -> Bool {
        let needleDisabled = "\"\(label)\" => disabled"
        let needleTrue = "\"\(label)\" => true"
        return text.split(whereSeparator: \.isNewline).contains { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            return line == needleDisabled || line == needleTrue
        }
    }

    public static func psShowsTonoExecutor(_ text: String, supportDirectoryPath: String) -> Bool {
        let updatesPrefix = (supportDirectoryPath.hasSuffix("/")
            ? supportDirectoryPath
            : supportDirectoryPath + "/") + "Updates/"
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            if tokens.contains("--update-executor") {
                return true
            }
            if line.contains(updatesPrefix) && (line.hasSuffix("/executor") || line.contains("/executor ")) {
                return true
            }
        }
        return false
    }

    public static func classifyToolFailure(_ output: SystemCommandOutput) -> TonoHandoffFailure? {
        let combined = (output.stderr + "\n" + output.stdout)
        let lower = combined.lowercased()

        if lower.contains("dnsrestorefailed")
            || lower.contains("dns_restore_failed")
            || lower.contains("could not restore dns")
            || lower.contains("dns was not restored") {
            return TonoHandoffFailure(
                kind: .dnsRestoreFailed,
                reason: extractReason(from: output, fallback: "Tono could not restore DNS settings.")
            )
        }

        let explicitRefusal = lower.contains("emergency reset aborted")
            || lower.contains("could not release pf")
            || lower.contains("must be run with sudo")
            || lower.contains("could not remove the ai-service layer")
            || lower.contains("outcome: refused")
            || lower.hasPrefix("refused:")
            || lower.contains("\nrefused:")

        if output.status != 0 || explicitRefusal {
            return TonoHandoffFailure(
                kind: .refused,
                reason: extractReason(from: output, fallback: "Tono refused to release network protection.")
            )
        }
        return nil
    }

    private static func extractReason(from output: SystemCommandOutput, fallback: String) -> String {
        let candidates = (output.stderr + "\n" + output.stdout)
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let chosen = candidates.first ?? fallback
        let scrubbed = DiagnosticsRedactor.redact(chosen, home: "")
        return String(scrubbed.prefix(240))
    }

    private static func residualStateReason(_ status: TonoMigrationStatus) -> String {
        var parts: [String] = []
        if !status.loadedLabels.isEmpty {
            parts.append("daemons: \(status.loadedLabels.joined(separator: ", "))")
        }
        if !status.loadedAnchors.isEmpty {
            parts.append("PF anchors: \(status.loadedAnchors.joined(separator: ", "))")
        }
        if !status.resolverFiles.isEmpty {
            parts.append("resolver files: \(status.resolverFiles.count)")
        }
        return "Tono state is still active (\(parts.joined(separator: "; ")))."
    }
}
