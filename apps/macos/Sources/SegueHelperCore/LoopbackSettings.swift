import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol

/// Probes whether a local process is listening on a loopback proxy or DNS port.
/// Injectable so unit tests never open sockets.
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

/// Finds and turns off loopback system proxies and per-service DNS servers
/// where nothing listens. An app that sets a `127.0.0.1` proxy or DNS server
/// and then quits or crashes without undoing it leaves every app on the Mac
/// offline; this repairs that whichever app left it. Working listeners stay.
public final class LoopbackSettings {
    public static let surveyCacheTTL: TimeInterval = 5

    private let commands: SystemCommands
    private let networksetupPath: String
    private let probe: LoopbackListenerProbe
    private let now: () -> Date
    private let lock = NSLock()
    private var cachedStatus: LoopbackSettingsStatus?
    private var cachedAt: Date?

    public init(
        commands: SystemCommands,
        networksetupPath: String = "/usr/sbin/networksetup",
        probe: LoopbackListenerProbe = .noneListening,
        now: @escaping () -> Date = Date.init
    ) {
        self.commands = commands
        self.networksetupPath = networksetupPath
        self.probe = probe
        self.now = now
    }

    /// Production wiring, or nil when `--paths-root` isolated the helper
    /// without naming a `--networksetup` stand-in.
    public static func live(paths: HelperPaths) -> LoopbackSettings? {
        guard let networksetupPath = paths.networksetupPath else { return nil }
        return LoopbackSettings(
            commands: LiveSystemCommands(),
            networksetupPath: networksetupPath,
            probe: .live
        )
    }

    /// Read-only snapshot for `status_read` and diagnostics.
    public func currentStatus(forceRefresh: Bool = false) -> LoopbackSettingsStatus {
        lock.lock()
        defer { lock.unlock() }
        if !forceRefresh,
           let cached = cachedStatus,
           let at = cachedAt,
           now().timeIntervalSince(at) < Self.surveyCacheTTL {
            return cached
        }
        return surveyLocked()
    }

    /// Turns off loopback proxies and removes loopback per-service DNS
    /// servers that currently have no local listener.
    @discardableResult
    public func clearBroken() -> LoopbackSettingsStatus {
        lock.lock()
        defer { lock.unlock() }
        for service in listNetworkServicesLocked() {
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
                    program: networksetupPath,
                    arguments: [flag, service.name, "off"],
                    standardInput: nil
                )
            }
            if let dnsOut = try? commands.run(
                program: networksetupPath,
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
                        program: networksetupPath,
                        arguments: args,
                        standardInput: nil
                    )
                }
            }
        }
        return surveyLocked()
    }

    private func surveyLocked() -> LoopbackSettingsStatus {
        var dnsReports: [ServiceDNSReport] = []
        var proxyReports: [SystemProxyReport] = []
        for service in listNetworkServicesLocked() {
            if let dnsOut = try? commands.run(
                program: networksetupPath,
                arguments: ["-getdnsservers", service.name],
                standardInput: nil
            ), dnsOut.status == 0 {
                let servers = SystemText.dnsServers(dnsOut.stdout)
                let dead = servers.filter { server in
                    Self.isLoopbackHost(server) && !probe.isDNSListening(server)
                }
                dnsReports.append(ServiceDNSReport(
                    service: service.name,
                    servers: servers,
                    deadLoopbackServers: dead
                ))
            }
            proxyReports.append(contentsOf: readServiceProxiesLocked(service: service.name))
        }
        let status = LoopbackSettingsStatus(serviceDNS: dnsReports, systemProxies: proxyReports)
        cachedStatus = status
        cachedAt = now()
        return status
    }

    private func listNetworkServicesLocked() -> [DNSServiceRecord] {
        guard let out = try? commands.run(
            program: networksetupPath,
            arguments: ["-listnetworkserviceorder"],
            standardInput: nil
        ), out.status == 0 else {
            return []
        }
        return SystemText.serviceOrder(out.stdout)
    }

    private func readServiceProxiesLocked(service: String) -> [SystemProxyReport] {
        let queries: [(kind: ProxyKind, flag: String)] = [
            (.web, "-getwebproxy"),
            (.secureWeb, "-getsecurewebproxy"),
            (.socks, "-getsocksfirewallproxy"),
        ]
        var reports: [SystemProxyReport] = []
        for query in queries {
            guard let out = try? commands.run(
                program: networksetupPath,
                arguments: [query.flag, service],
                standardInput: nil
            ), out.status == 0 else { continue }
            let parsed = Self.parseProxyOutput(out.stdout)
            var listening: Bool?
            if parsed.enabled, parsed.port > 0, Self.isLoopbackHost(parsed.server) {
                listening = probe.isTCPListening(parsed.server, parsed.port)
            }
            reports.append(SystemProxyReport(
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
