import Foundation
import SegueAILayer
import SegueHelperProtocol

/// Finds other programs that have taken over part of the network: a TUN
/// route, a connected VPN, a system or PAC proxy on a live local port, a DNS
/// override, or a resolver file for a name Segue locks. It goes by what each
/// program does to the system, then names the program from the process
/// holding the utun or the listening port. It only reads; it never changes
/// another program's settings. The dead-proxy repair stays in
/// `LoopbackSettings`, and a live listener is reported here, not removed.
public final class NetworkConflictScanner {
    public static let cacheTTL: TimeInterval = 10

    public struct Programs: Sendable {
        public var networksetup: String
        public var netstat: String
        public var scutil: String
        public var lsof: String
        public var ps: String

        public init(
            networksetup: String = SystemPrograms.networksetup,
            netstat: String = "/usr/sbin/netstat",
            scutil: String = "/usr/sbin/scutil",
            lsof: String = "/usr/sbin/lsof",
            ps: String = "/bin/ps"
        ) {
            self.networksetup = networksetup
            self.netstat = netstat
            self.scutil = scutil
            self.lsof = lsof
            self.ps = ps
        }
    }

    private let commands: SystemCommands
    private let programs: Programs
    private let resolverDirectory: String
    private let lockedSuffixes: () -> [String]
    private let probe: LoopbackListenerProbe
    private let now: () -> Date
    private let lock = NSLock()
    private var cached: (at: Date, ownTun: String?, conflicts: [NetworkConflict])?

    public init(
        commands: SystemCommands,
        programs: Programs = Programs(),
        resolverDirectory: String,
        lockedSuffixes: @escaping () -> [String],
        probe: LoopbackListenerProbe = .noneListening,
        now: @escaping () -> Date = Date.init
    ) {
        self.commands = commands
        self.programs = programs
        self.resolverDirectory = resolverDirectory
        self.lockedSuffixes = lockedSuffixes
        self.probe = probe
        self.now = now
    }

    /// Production wiring, or nil when `--paths-root` isolated the helper
    /// without naming a `--networksetup` stand-in: hermetic helper tests
    /// never inspect the host Mac.
    public static func live(paths: HelperPaths, layer: AILayerController) -> NetworkConflictScanner? {
        guard let networksetupPath = paths.networksetupPath else { return nil }
        return NetworkConflictScanner(
            commands: LiveSystemCommands(),
            programs: Programs(networksetup: networksetupPath),
            resolverDirectory: paths.resolverDirectory,
            lockedSuffixes: { [weak layer] in layer?.lockedSuffixes() ?? [] },
            probe: .live
        )
    }

    /// The conflicts now. `loopback` is the proxy and DNS survey the helper
    /// already ran; `ownTun` is Segue's utun, which is never a conflict.
    /// A read within `cacheTTL` is answered from the last scan unless
    /// `forceRefresh` (arm does that).
    public func scan(
        loopback: LoopbackSettingsStatus?,
        ownTun: String?,
        forceRefresh: Bool = false
    ) -> [NetworkConflict] {
        lock.lock()
        defer { lock.unlock() }
        if !forceRefresh, let cached, cached.ownTun == ownTun,
           now().timeIntervalSince(cached.at) < Self.cacheTTL {
            return cached.conflicts
        }
        let conflicts = scanLocked(loopback: loopback, ownTun: ownTun)
        cached = (now(), ownTun, conflicts)
        return conflicts
    }

    private func scanLocked(loopback: LoopbackSettingsStatus?, ownTun: String?) -> [NetworkConflict] {
        var found: [NetworkConflict] = []
        var utunOwners: [String: String]?
        func ownerOfUtun(_ name: String) -> String? {
            if utunOwners == nil { utunOwners = readUtunOwners() }
            return utunOwners?[name]
        }

        // Another utun with a default or wide split route.
        var tunOwner: String?
        for iface in takeoverInterfaces(excluding: ownTun) {
            let owner = ownerOfUtun(iface)
            if let owner, Self.isSegue(owner) { continue }
            let name = owner.map(Self.programName)
            tunOwner = tunOwner ?? name
            found.append(NetworkConflict(kind: NetworkConflict.tunRoute, owner: name, detail: iface))
        }

        // A connected VPN configuration (Network Extension or built-in).
        for name in connectedVPNServices() {
            found.append(NetworkConflict(kind: NetworkConflict.vpnService, owner: name, detail: name))
        }

        // System proxies on a live loopback listener.
        var seenProxyPorts: Set<String> = []
        for proxy in loopback?.systemProxies ?? [] where proxy.enabled && proxy.loopbackListening == true {
            let key = "\(proxy.service):\(proxy.port)"
            guard seenProxyPorts.insert(key).inserted else { continue }
            let owner = listenerProgram(tcpPort: proxy.port)
            if let owner, Self.isSegue(owner) { continue }
            found.append(NetworkConflict(
                kind: NetworkConflict.systemProxy,
                owner: owner.map(Self.programName),
                detail: "\(proxy.service) \(proxy.server):\(proxy.port)"
            ))
        }

        // Automatic proxy (PAC) served on a live loopback port.
        for service in serviceNames(loopback) {
            guard let out = try? commands.run(
                program: programs.networksetup,
                arguments: ["-getautoproxyurl", service],
                standardInput: nil
            ), out.status == 0,
                let pac = Self.parseAutoProxy(out.stdout),
                LoopbackSettings.isLoopbackHost(pac.host),
                probe.isTCPListening(pac.host, pac.port)
            else { continue }
            let owner = listenerProgram(tcpPort: pac.port)
            if let owner, Self.isSegue(owner) { continue }
            found.append(NetworkConflict(
                kind: NetworkConflict.pacProxy,
                owner: owner.map(Self.programName),
                detail: "\(service) \(pac.host):\(pac.port)"
            ))
        }

        // DNS pointed at a live local resolver or at the fake-IP range.
        for dns in loopback?.serviceDNS ?? [] {
            for server in dns.servers {
                let live = LoopbackSettings.isLoopbackHost(server) && !dns.deadLoopbackServers.contains(server)
                guard live || Self.isFakeIP(server) else { continue }
                var owner: String?
                if live {
                    guard let program = listenerProgram(udpPort: 53) else {
                        found.append(NetworkConflict(kind: NetworkConflict.dnsOverride, detail: "\(dns.service) \(server)"))
                        continue
                    }
                    if Self.isSegue(program) { continue }
                    owner = Self.programName(program)
                } else {
                    owner = tunOwner
                }
                found.append(NetworkConflict(kind: NetworkConflict.dnsOverride, owner: owner, detail: "\(dns.service) \(server)"))
            }
        }

        // Resolver files another program wrote for names Segue locks.
        let locked = Set(lockedSuffixes())
        if !locked.isEmpty, let names = try? commands.listDirectory(resolverDirectory) {
            for name in names where locked.contains(name) {
                let path = (resolverDirectory as NSString).appendingPathComponent(name)
                guard let text = try? commands.readTextFile(path), !ResolverFiles.carriesMarker(text) else { continue }
                var owner: String?
                if let target = Self.resolverTarget(text), LoopbackSettings.isLoopbackHost(target.host) {
                    owner = listenerProgram(udpPort: target.port).map(Self.programName)
                }
                found.append(NetworkConflict(kind: NetworkConflict.resolverFile, owner: owner, detail: name))
            }
        }
        return found
    }

    // MARK: - Routes

    private func takeoverInterfaces(excluding ownTun: String?) -> [String] {
        var interfaces: [String] = []
        for family in ["inet", "inet6"] {
            guard let out = try? commands.run(
                program: programs.netstat,
                arguments: ["-rn", "-f", family],
                standardInput: nil
            ), out.status == 0 else { continue }
            for iface in Self.takeoverInterfaces(netstat: out.stdout) where iface != ownTun && !interfaces.contains(iface) {
                interfaces.append(iface)
            }
        }
        return interfaces
    }

    /// utun interfaces in a `netstat -rn` listing that hold the default
    /// route or an unscoped route of /8 or shorter to public addresses.
    /// Scoped routes (`I` flag) do not steer ordinary traffic and are left
    /// out; macOS gives every interface one.
    public static func takeoverInterfaces(netstat text: String) -> [String] {
        var found: [String] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let cols = raw.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard cols.count >= 4 else { continue }
            let dest = cols[0], flags = cols[2], iface = cols[3]
            guard iface.hasPrefix("utun"), !flags.contains("I"), isTakeoverDestination(dest) else { continue }
            if !found.contains(iface) { found.append(iface) }
        }
        return found
    }

    static func isTakeoverDestination(_ dest: String) -> Bool {
        if dest == "default" { return true }
        var parts = dest.split(separator: "/", maxSplits: 1).map(String.init)
        // netstat prints 1.0.0.0/8 as a bare `1` (classful shorthand).
        if parts.count == 1, let octet = Int(parts[0]), (1...126).contains(octet) {
            parts.append("8")
        }
        guard parts.count == 2, let length = Int(parts[1]), length <= 8 else { return false }
        let address = parts[0].split(separator: "%").first.map(String.init) ?? ""
        if address.contains(":") {
            let lower = address.lowercased()
            // Link-local, multicast and unique-local are not internet routes.
            return !(lower.hasPrefix("fe8") || lower.hasPrefix("ff") || lower.hasPrefix("fc") || lower.hasPrefix("fd"))
        }
        guard let first = Int(address.split(separator: ".").first ?? "") else { return false }
        // Private, loopback and multicast space.
        return first != 10 && first != 127 && !(224...239).contains(first)
    }

    /// utun name to the executable path of the process holding its
    /// control socket (`[ctl com.apple.net.utun_control id N unit U]`,
    /// where unit U is utun U-1).
    private func readUtunOwners() -> [String: String] {
        guard let out = try? commands.run(
            program: programs.lsof,
            arguments: ["-nP", "-Fpn"],
            standardInput: nil
        ) else { return [:] }
        var owners: [String: String] = [:]
        for (iface, pid) in Self.utunPIDs(lsof: out.stdout) where owners[iface] == nil {
            if let path = programPath(pid: pid) { owners[iface] = path }
        }
        return owners
    }

    public static func utunPIDs(lsof text: String) -> [(String, Int32)] {
        var found: [(String, Int32)] = []
        var pid: Int32?
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            if line.hasPrefix("p") {
                pid = Int32(line.dropFirst())
            } else if line.hasPrefix("n"), line.contains("utun_control"), let pid,
                      let range = line.range(of: "unit "),
                      let unit = Int(line[range.upperBound...].prefix(while: \.isNumber)), unit > 0 {
                found.append(("utun\(unit - 1)", pid))
            }
        }
        return found
    }

    // MARK: - VPN services

    private func connectedVPNServices() -> [String] {
        guard let out = try? commands.run(
            program: programs.scutil,
            arguments: ["--nc", "list"],
            standardInput: nil
        ), out.status == 0 else { return [] }
        return Self.connectedVPNNames(scutil: out.stdout)
    }

    /// `scutil --nc list`: `* (Connected)  <uuid> VPN (<type>) "Name"  [...]`.
    public static func connectedVPNNames(scutil text: String) -> [String] {
        var names: [String] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            guard line.contains("(Connected)"),
                  let open = line.firstIndex(of: "\""),
                  let close = line[line.index(after: open)...].firstIndex(of: "\"")
            else { continue }
            let name = String(line[line.index(after: open)..<close])
            if !name.isEmpty, !isSegue(name) { names.append(name) }
        }
        return names
    }

    // MARK: - Proxies and DNS

    private func serviceNames(_ loopback: LoopbackSettingsStatus?) -> [String] {
        if let loopback, !loopback.serviceDNS.isEmpty {
            return loopback.serviceDNS.map(\.service)
        }
        guard let out = try? commands.run(
            program: programs.networksetup,
            arguments: ["-listnetworkserviceorder"],
            standardInput: nil
        ), out.status == 0 else { return [] }
        return SystemText.serviceOrder(out.stdout).map(\.name)
    }

    /// `networksetup -getautoproxyurl`: `URL: http://127.0.0.1:33331/pac`
    /// and `Enabled: Yes`. Nil unless enabled with a host and port.
    public static func parseAutoProxy(_ text: String) -> (host: String, port: UInt16)? {
        var enabled = false
        var url: URL?
        for raw in text.split(whereSeparator: \.isNewline) {
            let parts = raw.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            switch parts[0].trimmingCharacters(in: .whitespaces) {
            case "URL": url = URL(string: value)
            case "Enabled": enabled = value.caseInsensitiveCompare("Yes") == .orderedSame
            default: break
            }
        }
        guard enabled, let url, let host = url.host, !host.isEmpty else { return nil }
        let port = url.port ?? (url.scheme == "https" ? 443 : 80)
        guard let port16 = UInt16(exactly: port) else { return nil }
        return (host, port16)
    }

    /// 198.18.0.0/15: the range TUN-mode proxies hand out as fake IPs and
    /// point DNS at.
    public static func isFakeIP(_ server: String) -> Bool {
        let octets = server.split(separator: ".").compactMap { Int($0) }
        return octets.count == 4 && octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
    }

    /// `nameserver` and `port` of a resolver file; port 53 when absent.
    static func resolverTarget(_ text: String) -> (host: String, port: UInt16)? {
        var host: String?
        var port: UInt16 = 53
        for raw in text.split(whereSeparator: \.isNewline) {
            let cols = raw.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard cols.count >= 2 else { continue }
            if cols[0] == "nameserver", host == nil { host = String(cols[1]) }
            if cols[0] == "port", let value = UInt16(cols[1]) { port = value }
        }
        return host.map { ($0, port) }
    }

    // MARK: - Owners

    private func listenerProgram(tcpPort port: UInt16) -> String? {
        listenerProgram(arguments: ["-nP", "-iTCP:\(port)", "-sTCP:LISTEN", "-Fp"])
    }

    /// `-iUDP:53` also lists clients whose remote port is 53, so only a
    /// socket whose local address ends in the port counts.
    private func listenerProgram(udpPort port: UInt16) -> String? {
        guard let out = try? commands.run(
            program: programs.lsof,
            arguments: ["-nP", "-iUDP:\(port)", "-Fpn"],
            standardInput: nil
        ) else { return nil }
        for pid in Self.udpBoundPIDs(lsof: out.stdout, port: port) {
            if let path = programPath(pid: pid) { return path }
        }
        return nil
    }

    /// PIDs in `lsof -Fpn` output with a UDP socket bound to local `port`
    /// (`n127.0.0.1:53`, `n*:53`, `n[::1]:53`). A connected client reads
    /// `nlocal->remote:53` and is left out.
    static func udpBoundPIDs(lsof text: String, port: UInt16) -> [Int32] {
        var found: [Int32] = []
        var pid: Int32?
        for raw in text.split(whereSeparator: \.isNewline) {
            if raw.hasPrefix("p") {
                pid = Int32(raw.dropFirst())
            } else if raw.hasPrefix("n"), let pid, !found.contains(pid) {
                let local = raw.dropFirst().components(separatedBy: "->")[0]
                if local.split(separator: ":").last == Substring(String(port)) { found.append(pid) }
            }
        }
        return found
    }

    private func listenerProgram(arguments: [String]) -> String? {
        guard let out = try? commands.run(program: programs.lsof, arguments: arguments, standardInput: nil) else {
            return nil
        }
        for raw in out.stdout.split(whereSeparator: \.isNewline) where raw.hasPrefix("p") {
            if let pid = Int32(raw.dropFirst()), let path = programPath(pid: pid) { return path }
        }
        return nil
    }

    private func programPath(pid: Int32) -> String? {
        guard let out = try? commands.run(
            program: programs.ps,
            arguments: ["-o", "comm=", "-p", String(pid)],
            standardInput: nil
        ), out.status == 0 else { return nil }
        let path = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return path.isEmpty ? nil : path
    }

    /// Proxy and VPN apps by a name their files carry, folded as `fold`
    /// does, with the name people know them by. Many apps ship the same
    /// engine (mihomo, sing-box, Xray), so the app is found from the folder
    /// or bundle ID it runs from. Kept in step with `KNOWN_APPS` in
    /// `crates/segue-helper/src/conflict.rs`.
    static let knownApps: [(String, String)] = [
        ("clash verge", "Clash Verge"),
        ("verge mihomo", "Clash Verge"),
        ("io github clash verge rev", "Clash Verge"),
        ("clash party", "Clash Party"),
        ("mihomo party", "Clash Party"),
        ("sparkle", "Sparkle"),
        ("flclash", "FlClash"),
        ("bettbox", "Bettbox"),
        ("clash nyanpasu", "Clash Nyanpasu"),
        ("clash for windows", "Clash for Windows"),
        ("clashx meta", "ClashX Meta"),
        ("com metacubex clashx", "ClashX Meta"),
        ("clashx", "ClashX"),
        ("com west2online clashx", "ClashX"),
        ("clash mi", "Clash Mi"),
        ("gui for clash", "GUI.for.Clash"),
        ("gui for singbox", "GUI.for.SingBox"),
        ("v2rayn", "v2rayN"),
        ("v2rayu", "V2rayU"),
        ("nekoray", "NekoRay"),
        ("nekobox", "NekoBox"),
        ("throne", "Throne"),
        ("hiddify", "Hiddify"),
        ("karing", "Karing"),
        ("shadowsocks", "Shadowsocks"),
        ("netch", "Netch"),
        ("surge", "Surge"),
        ("com nssurge", "Surge"),
        ("ws stash", "Stash"),
        ("quantumult", "Quantumult X"),
        ("com crossutility quantumult", "Quantumult X"),
        ("shadowrocket", "Shadowrocket"),
        ("com liguangming shadowrocket", "Shadowrocket"),
    ]

    /// Lowercase, with `-`, `_`, `.` and spaces as single spaces.
    static func fold(_ name: String) -> String {
        name.lowercased()
            .split(whereSeparator: { $0 == "-" || $0 == "_" || $0 == "." || $0.isWhitespace })
            .joined(separator: " ")
    }

    /// The known app a file, folder or bundle ID belongs to: the longest
    /// entry it starts with, word for word. A one-word entry may also start
    /// a longer word (`FlClashCore`); a longer one may not.
    static func knownApp(_ name: String) -> String? {
        let folded = fold(name)
        return knownApps
            .filter { key, _ in
                guard folded.hasPrefix(key) else { return false }
                return !key.contains(" ") || folded.count == key.count
                    || folded.dropFirst(key.count).hasPrefix(" ")
            }
            .max { $0.0.count < $1.0.count }?.1
    }

    /// What to call a program: the outermost `.app` in its path
    /// (`/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo` is
    /// `Clash Verge`), else the outermost folder, bundle ID or file that
    /// names a known app (a privileged helper or system extension such as
    /// `com.nssurge.surge-mac.helper` is Surge), else the executable name.
    /// The home folder's own name is never read as an app.
    public static func programName(_ path: String) -> String {
        let components = path.split(separator: "/").map(String.init)
        if let app = components.first(where: { $0.hasSuffix(".app") }) {
            return String(app.dropLast(4))
        }
        for (i, part) in components.enumerated() where !(i > 0 && components[i - 1] == "Users") {
            if let app = knownApp(part) { return app }
        }
        return components.last ?? path
    }

    /// Segue's own kernel, helper or app.
    static func isSegue(_ pathOrName: String) -> Bool {
        let lower = pathOrName.lowercased()
        return lower.contains("/segue.app/")
            || lower.contains("/application support/segue/")
            || programName(lower).hasPrefix("segue")
    }
}
