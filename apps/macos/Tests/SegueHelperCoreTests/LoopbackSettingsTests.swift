import Darwin
import Foundation
import SegueAILayer
import SegueHelperProtocol
import XCTest

@testable import SegueHelperCore

/// `networksetup` stand-in holding per-service DNS servers and proxies.
private final class FakeNetworksetup: SystemCommands {
    struct ProxyConfig: Equatable {
        var enabled: Bool = false
        var server: String = ""
        var port: UInt16 = 0
    }

    var serviceDNS: [String: [String]] = ["Wi-Fi": []]
    var proxies: [String: [ProxyKind: ProxyConfig]] = ["Wi-Fi": [:]]

    func run(program: String, arguments: [String], standardInput: String?) throws -> SystemCommandOutput {
        guard program == SystemPrograms.networksetup else {
            return SystemCommandOutput(status: 127, stdout: "", stderr: "unexpected \(program)")
        }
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
        let getMap: [String: ProxyKind] = [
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
        let setMap: [String: ProxyKind] = [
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

    func readTextFile(_ path: String) throws -> String { throw SystemCommandError.io("missing \(path)") }
    func writeTextFile(_: String, _: String) throws {}
    func removeFile(_: String) throws {}
    func fileExists(_: String) -> Bool { false }
    func startGuardListener(address _: String, port _: UInt16, responder _: GuardResponder) throws {}
    func stopGuardListener() throws {}
    func guardIsListening() -> Bool { false }
    func listDirectory(_: String) throws -> [String] { [] }
}

final class LoopbackSettingsTests: XCTestCase {
    /// A proxy left on a dead loopback port is turned off; one with a live
    /// listener (Clash on 7897) and a non-loopback DNS server stay. Runs
    /// through the helper's `status_read` and `clear_broken_loopback`.
    func testClearBrokenLoopbackTurnsOffDeadSettingsAndKeepsLiveListener() throws {
        let commands = FakeNetworksetup()
        commands.serviceDNS["Wi-Fi"] = ["127.0.0.1", "1.1.1.1"]
        commands.proxies["Wi-Fi"] = [
            .web: .init(enabled: true, server: "127.0.0.1", port: 7890),
            .secureWeb: .init(enabled: true, server: "127.0.0.1", port: 7890),
            .socks: .init(enabled: true, server: "127.0.0.1", port: 7897),
        ]
        let loopback = LoopbackSettings(
            commands: commands,
            probe: LoopbackListenerProbe(
                isTCPListening: { _, port in port == 7897 },
                isDNSListening: { _ in false }
            )
        )
        let directory = try temporaryDirectory("loopback")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let supervisor = KernelSupervisor(
            kernelPath: "/Library/Application Support/Segue/bin/current/segue-kernel",
            configPath: directory.appendingPathComponent("kernel.json").path,
            stateDir: directory.appendingPathComponent("kernel").path,
            launcher: FakeLauncher()
        )
        let layer = AILayerController(
            commands: RecordingSystemCommands(),
            kernel: supervisor,
            list: AILockList(suffixes: ["example.com"], cidrs: []),
            paths: AILayerPaths(
                resolverDirectory: "/etc/resolver",
                guardAddress: "127.0.0.1",
                guardPort: AILayerPaths.defaultGuardPort
            )
        )
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: supervisor,
            layer: layer,
            control: nil,
            reconcileOnInit: false,
            tunnelTimeout: 0,
            loopback: loopback
        )

        let initial = try XCTUnwrap(session.handle(HelperEnvelope.statusRead()).status?.loopback)
        XCTAssertEqual(initial.deadLoopbackProxies.map(\.kind), [.web, .secureWeb])
        XCTAssertEqual(initial.servicesWithDeadLoopbackDNS.first?.deadLoopbackServers, ["127.0.0.1"])
        XCTAssertEqual(initial.systemProxies.first { $0.kind == .socks }?.loopbackListening, true)

        let after = try XCTUnwrap(session.handle(HelperEnvelope.clearBrokenLoopback()).status?.loopback)
        XCTAssertFalse(after.hasDeadLoopbackSettings)
        XCTAssertEqual(commands.proxies["Wi-Fi"]?[.web]?.enabled, false)
        XCTAssertEqual(commands.proxies["Wi-Fi"]?[.secureWeb]?.enabled, false)
        XCTAssertEqual(commands.proxies["Wi-Fi"]?[.socks]?.enabled, true)
        XCTAssertEqual(commands.serviceDNS["Wi-Fi"], ["1.1.1.1"])
    }

    /// `--paths-root` alone never surveys the host Mac; production and
    /// `--networksetup` do.
    func testOnlyProductionOrAnExplicitStandInSurveysNetworkSettings() {
        XCTAssertEqual(HelperPaths.parse(["h"]).networksetupPath, "/usr/sbin/networksetup")
        XCTAssertNil(HelperPaths.parse(["h", "--paths-root", "/tmp/x"]).networksetupPath)
        XCTAssertEqual(
            HelperPaths.parse(["h", "--paths-root", "/tmp/x", "--networksetup", "/tmp/ns"]).networksetupPath,
            "/tmp/ns"
        )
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
