import Foundation
import SegueAILayer
import SegueHelperProtocol
import XCTest

@testable import SegueHelperCore

/// Answers each `program args…` line from a table; anything else exits 1.
private final class ScriptedCommands: SystemCommands {
    var outputs: [String: String] = [:]
    var files: [String: String] = [:]
    var directories: [String: [String]] = [:]
    private(set) var ran: [String] = []
    var onRun: ((String) -> Void)?

    func run(program: String, arguments: [String], standardInput _: String?) throws -> SystemCommandOutput {
        let key = ([program] + arguments).joined(separator: " ")
        ran.append(key)
        onRun?(key)
        guard let out = outputs[key] else {
            return SystemCommandOutput(status: 1, stdout: "", stderr: "unscripted")
        }
        return SystemCommandOutput(status: 0, stdout: out, stderr: "")
    }

    func readTextFile(_ path: String) throws -> String {
        guard let text = files[path] else { throw SystemCommandError.io("missing \(path)") }
        return text
    }
    func writeTextFile(_: String, _: String) throws { XCTFail("the scan must not write") }
    func removeFile(_: String) throws { XCTFail("the scan must not remove") }
    func fileExists(_ path: String) -> Bool { files[path] != nil }
    func startGuardListener(address _: String, port _: UInt16, responder _: GuardResponder) throws {}
    func stopGuardListener() throws {}
    func guardIsListening() -> Bool { false }
    func listDirectory(_ path: String) throws -> [String] { directories[path] ?? [] }
}

final class NetworkConflictsTests: XCTestCase {
    private let routes = """
    Routing tables

    Internet:
    Destination        Gateway            Flags               Netif Expire
    default            198.18.0.1         UGSc                utun4
    default            192.0.2.1          UGScI                 en0
    1                  198.18.0.1         UGSc                utun4
    10/8               link#12            UCS                 utun2
    128.0/1            198.18.0.1         UGSc                utun4
    192.0.2/24         link#6             UCS                   en0
    0/1                link#20            UCS                 utun7
    default            link#20            UCScI               utun7
    """

    func testTailnetSplitDNSAndSubnetAreNotAnExitNode() {
        let commands = ScriptedCommands()
        commands.directories["/etc/resolver"] = ["tail.example"]
        commands.files["/etc/resolver/tail.example"] = "nameserver 192.0.2.53\n"
        commands.outputs["/usr/sbin/scutil --nc list"] = "* (Connected) VPN \"Tailscale\""
        let routesKey = "/usr/sbin/netstat -rn -f inet"
        commands.outputs[routesKey] = "192.0.2/24 link#12 UCS utun2\ndefault link#12 UGScI utun2\n"
        let scanner = NetworkConflictScanner(commands: commands, resolverDirectory: "/etc/resolver", lockedSuffixes: { ["ai.example"] })
        let vpn = NetworkConflict(kind: NetworkConflict.vpnService, owner: "Tailscale", detail: "Tailscale")
        XCTAssertEqual(scanner.scan(loopback: nil, ownTun: nil), [vpn])

        commands.outputs[routesKey]? += "0/1 link#12 UCS utun2\n128.0/1 link#12 UCS utun2\n"
        commands.outputs["/usr/sbin/lsof -nP -Fpn"] = "p501\nn[ctl com.apple.net.utun_control id 7 unit 3]\n"
        commands.outputs["/bin/ps -o comm= -p 501"] = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
        XCTAssertEqual(scanner.scan(loopback: nil, ownTun: nil, forceRefresh: true), [
            NetworkConflict(kind: NetworkConflict.tunRoute, owner: "Tailscale", detail: "utun2"), vpn,
        ])
        XCTAssertFalse(commands.ran.contains { $0.contains(" -set") })
    }

    /// Clash Verge in TUN mode with its system proxy on: the utun with the
    /// default route and the live proxy are both named after the app. Segue's
    /// own utun, a scoped default, and a private /8 are not conflicts.
    func testTunAndLiveProxyAreNamedAfterTheOwningApp() {
        let commands = ScriptedCommands()
        commands.outputs["/usr/sbin/netstat -rn -f inet"] = routes
        commands.outputs["/usr/sbin/lsof -nP -Fpn"] = """
        p501
        n[ctl com.apple.net.utun_control id 7 unit 5]
        p777
        n[ctl com.apple.net.utun_control id 7 unit 3]
        p900
        n[ctl com.apple.net.utun_control id 7 unit 8]
        """
        commands.outputs["/bin/ps -o comm= -p 501"] = "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo\n"
        commands.outputs["/bin/ps -o comm= -p 777"] = "/usr/libexec/corp-vpn\n"
        commands.outputs["/bin/ps -o comm= -p 900"] = "/Library/Application Support/Segue/bin/current/segue-kernel\n"
        commands.outputs["/usr/sbin/lsof -nP -iTCP:7897 -sTCP:LISTEN -Fp"] = "p501\n"
        let loopback = LoopbackSettingsStatus(
            serviceDNS: [ServiceDNSReport(service: "Wi-Fi", servers: ["198.18.0.2", "192.0.2.53"])],
            systemProxies: [
                SystemProxyReport(service: "Wi-Fi", kind: .web, enabled: true, server: "127.0.0.1", port: 7897, loopbackListening: true),
                SystemProxyReport(service: "Wi-Fi", kind: .secureWeb, enabled: true, server: "127.0.0.1", port: 7897, loopbackListening: true),
                // Dead: LoopbackSettings repairs it; it is not reported here.
                SystemProxyReport(service: "Wi-Fi", kind: .socks, enabled: true, server: "127.0.0.1", port: 7890, loopbackListening: false),
            ]
        )
        let scanner = NetworkConflictScanner(commands: commands, resolverDirectory: "/etc/resolver", lockedSuffixes: { [] })

        // utun7 is Segue's (ownTun); utun2's 10/8 is private space.
        let found = scanner.scan(loopback: loopback, ownTun: "utun7")

        let tun = NetworkConflict(kind: NetworkConflict.tunRoute, owner: "Clash Verge", detail: "utun4")
        let proxy = NetworkConflict(kind: NetworkConflict.systemProxy, owner: "Clash Verge", detail: "Wi-Fi 127.0.0.1:7897")
        XCTAssertEqual(found, [
            tun, proxy,
            NetworkConflict(kind: NetworkConflict.dnsOverride, owner: "Clash Verge", detail: "Wi-Fi 198.18.0.2"),
        ])

        XCTAssertEqual(scanner.scan(loopback: nil, ownTun: "utun7", forceRefresh: true), [tun])
        commands.outputs["/usr/sbin/netstat -rn -f inet"] = ""
        let proxyOnly = LoopbackSettingsStatus(serviceDNS: [], systemProxies: loopback.systemProxies)
        XCTAssertEqual(scanner.scan(loopback: proxyOnly, ownTun: "utun7", forceRefresh: true), [proxy])
        XCTAssertFalse(commands.ran.contains { $0.contains(" -set") })
    }

    /// A second utun from Segue's own kernel (not yet reported as ownTun)
    /// is never a conflict, and an unnamed takeover still gets a line.
    func testSegueOwnUtunIsSkippedAndUnknownOwnerIsGeneric() {
        let commands = ScriptedCommands()
        commands.outputs["/usr/sbin/netstat -rn -f inet"] = routes
        commands.outputs["/usr/sbin/lsof -nP -Fpn"] = "p900\nn[ctl com.apple.net.utun_control id 7 unit 8]\n"
        commands.outputs["/bin/ps -o comm= -p 900"] = "/Library/Application Support/Segue/bin/current/segue-kernel\n"
        let scanner = NetworkConflictScanner(commands: commands, resolverDirectory: "/etc/resolver", lockedSuffixes: { [] })

        let found = scanner.scan(loopback: nil, ownTun: nil)

        XCTAssertEqual(found, [NetworkConflict(kind: NetworkConflict.tunRoute, owner: nil, detail: "utun4")])
    }

    /// A connected VPN, a live PAC server, and a foreign resolver file for a
    /// locked suffix. Segue's marked file and an unlocked suffix are not.
    func testVPNPacAndForeignResolverFile() {
        let commands = ScriptedCommands()
        commands.outputs["/usr/sbin/scutil --nc list"] = """
        Available network connection services in the current set (*=enabled):
        * (Connected)      1A2B3C4D-0000-0000-0000-000000000001 VPN (com.wireguard.macos) "Office WG"          [VPN/com.wireguard.macos]
        * (Disconnected)   1A2B3C4D-0000-0000-0000-000000000002 VPN (com.example) "Idle"                   [VPN/com.example]
        """
        commands.outputs["/usr/sbin/networksetup -getautoproxyurl Wi-Fi"] = "URL: http://127.0.0.1:33331/pac\nEnabled: Yes\n"
        commands.outputs["/usr/sbin/lsof -nP -iTCP:33331 -sTCP:LISTEN -Fp"] = "p42\n"
        commands.outputs["/bin/ps -o comm= -p 42"] = "/usr/local/bin/sing-box\n"
        commands.directories["/etc/resolver"] = ["example.com", "example.net", "example.org"]
        commands.files["/etc/resolver/example.com"] = "nameserver 127.0.0.1\nport 1053\n"
        commands.files["/etc/resolver/example.net"] = ResolverFiles.marker + "\nnameserver 127.0.0.1\nport 5354\n"
        commands.files["/etc/resolver/example.org"] = "nameserver 192.0.2.53\n"
        commands.outputs["/usr/sbin/lsof -nP -iUDP:1053 -Fpn"] = "p42\nf9\nn127.0.0.1:1053\n"
        let loopback = LoopbackSettingsStatus(serviceDNS: [ServiceDNSReport(service: "Wi-Fi", servers: [])])
        let scanner = NetworkConflictScanner(
            commands: commands,
            resolverDirectory: "/etc/resolver",
            lockedSuffixes: { ["example.com", "example.net"] },
            probe: LoopbackListenerProbe(isTCPListening: { _, port in port == 33331 }, isDNSListening: { _ in true })
        )

        let found = scanner.scan(loopback: loopback, ownTun: nil)

        XCTAssertEqual(found, [
            NetworkConflict(kind: NetworkConflict.vpnService, owner: "Office WG", detail: "Office WG"),
            NetworkConflict(kind: NetworkConflict.pacProxy, owner: "sing-box", detail: "Wi-Fi 127.0.0.1:33331"),
            NetworkConflict(kind: NetworkConflict.resolverFile, owner: "sing-box", detail: "example.com"),
        ])
    }

    /// A local DNS server on port 53 is named after the process bound to
    /// port 53, not a client that only sends queries to some port 53.
    func testDNSOwnerIsTheProcessBoundToLocalPort53() {
        let commands = ScriptedCommands()
        commands.outputs["/usr/sbin/lsof -nP -iUDP:53 -Fpn"] = """
        p301
        f12
        n192.0.2.10:63115->192.0.2.1:53
        p501
        f9
        n127.0.0.1:53
        """
        commands.outputs["/bin/ps -o comm= -p 301"] = "/usr/bin/dig\n"
        commands.outputs["/bin/ps -o comm= -p 501"] = "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo\n"
        let loopback = LoopbackSettingsStatus(serviceDNS: [ServiceDNSReport(service: "Wi-Fi", servers: ["127.0.0.1"])])
        let scanner = NetworkConflictScanner(commands: commands, resolverDirectory: "/etc/resolver", lockedSuffixes: { [] })

        let found = scanner.scan(loopback: loopback, ownTun: nil)

        XCTAssertEqual(found, [
            NetworkConflict(kind: NetworkConflict.dnsOverride, owner: "Clash Verge", detail: "Wi-Fi 127.0.0.1"),
        ])
    }

    /// Turning protection on installs the AI lock before the conflict scan
    /// or the network survey runs any command, so a hung `lsof` or
    /// `networksetup` cannot hold the lock back.
    func testArmInstallsTheLockBeforeScanningForConflicts() throws {
        let directory = try temporaryDirectory("arm-scan")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let supervisor = KernelSupervisor(
            kernelPath: "/Library/Application Support/Segue/bin/current/segue-kernel",
            configPath: directory.appendingPathComponent("kernel.json").path,
            stateDir: directory.appendingPathComponent("kernel").path,
            launcher: FakeLauncher()
        )
        let layerCommands = RecordingSystemCommands()
        let layer = AILayerController(
            commands: layerCommands,
            kernel: supervisor,
            list: AILockList(suffixes: ["example.com"], cidrs: []),
            paths: AILayerPaths(
                resolverDirectory: "/etc/resolver",
                guardAddress: "127.0.0.1",
                guardPort: AILayerPaths.defaultGuardPort
            )
        )
        let probes = ScriptedCommands()
        var ranBeforeLock: [String] = []
        probes.onRun = { if layerCommands.anchorRules == nil { ranBeforeLock.append($0) } }
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: supervisor,
            layer: layer,
            control: nil,
            reconcileOnInit: false,
            tunnelTimeout: 0,
            loopback: LoopbackSettings(commands: probes),
            conflicts: NetworkConflictScanner(commands: probes, resolverDirectory: "/etc/resolver", lockedSuffixes: { [] })
        )

        _ = try session.handle(HelperEnvelope.arm(ArmIntent(
            generation: 4,
            anchorRevision: 1,
            manifestDigest: "abc",
            egress: [],
            exitIfaces: [],
            strict: false,
            evidence: ArmEvidence(policyVersion: nil, posture: "off")
        )))

        XCTAssertNotNil(layerCommands.anchorRules)
        XCTAssertFalse(probes.ran.isEmpty, "arm should still rescan")
        XCTAssertEqual(ranBeforeLock, [])
    }

    /// A second read inside the TTL reuses the scan; a forced one reruns it.
    func testScanIsCachedUnlessForced() {
        let commands = ScriptedCommands()
        var clock = Date(timeIntervalSince1970: 1_000)
        let scanner = NetworkConflictScanner(
            commands: commands, resolverDirectory: "/etc/resolver", lockedSuffixes: { [] }, now: { clock }
        )
        _ = scanner.scan(loopback: nil, ownTun: nil)
        let first = commands.ran.count
        clock += 2
        _ = scanner.scan(loopback: nil, ownTun: nil)
        XCTAssertEqual(commands.ran.count, first)
        _ = scanner.scan(loopback: nil, ownTun: nil, forceRefresh: true)
        XCTAssertGreaterThan(commands.ran.count, first)
    }

    func testParsers() {
        XCTAssertTrue(NetworkConflictScanner.isTakeoverDestination("default"))
        XCTAssertTrue(NetworkConflictScanner.isTakeoverDestination("1"))
        XCTAssertFalse(NetworkConflictScanner.isTakeoverDestination("10"))
        XCTAssertTrue(NetworkConflictScanner.isTakeoverDestination("128.0/1"))
        XCTAssertFalse(NetworkConflictScanner.isTakeoverDestination("10/8"))
        XCTAssertFalse(NetworkConflictScanner.isTakeoverDestination("17/9"))
        XCTAssertTrue(NetworkConflictScanner.isTakeoverDestination("::/1"))
        XCTAssertFalse(NetworkConflictScanner.isTakeoverDestination("fe80::%utun4/64"))
        XCTAssertTrue(NetworkConflictScanner.isFakeIP("198.19.255.1"))
        XCTAssertFalse(NetworkConflictScanner.isFakeIP("198.20.0.1"))
        XCTAssertEqual(NetworkConflictScanner.programName("/Applications/ClashX Pro.app/Contents/MacOS/ClashX Pro"), "ClashX Pro")
        XCTAssertEqual(NetworkConflictScanner.programName("/opt/homebrew/bin/mihomo"), "mihomo")
        XCTAssertEqual(NetworkConflictScanner.programName("/Library/PrivilegedHelperTools/com.nssurge.surge-mac.helper"), "Surge")
        XCTAssertEqual(NetworkConflictScanner.programName("/Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service"), "Clash Verge")
        XCTAssertEqual(NetworkConflictScanner.programName("/Library/SystemExtensions/0A1B/ws.stash.app.mac.tunnel.systemextension/Contents/MacOS/ws.stash.app.mac.tunnel"), "Stash")
        XCTAssertEqual(NetworkConflictScanner.programName("/Users/example/Downloads/sing-box-1.12/sing-box"), "sing-box")
        XCTAssertEqual(NetworkConflictScanner.programName("/Users/example/.config/v2rayN/bin/xray/xray"), "v2rayN")
        XCTAssertEqual(NetworkConflictScanner.knownApp("clash-mihomo"), nil)
        XCTAssertEqual(NetworkConflictScanner.knownApp("FlClashCore"), "FlClash")
        XCTAssertNil(NetworkConflictScanner.parseAutoProxy("URL: http://127.0.0.1:33331/pac\nEnabled: No\n"))
    }
}
