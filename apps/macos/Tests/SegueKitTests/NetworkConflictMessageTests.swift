import SegueHelperProtocol
import XCTest

@testable import SegueKit

final class NetworkConflictMessageTests: XCTestCase {
    func testNamedOwnerUnknownOwnerAndForeignResolverFailure() {
        let tun = NetworkConflict(kind: NetworkConflict.tunRoute, owner: "Clash Verge", detail: "utun4")
        let proxy = NetworkConflict(kind: NetworkConflict.systemProxy, owner: nil, detail: "Wi-Fi 127.0.0.1:7897")
        XCTAssertEqual(
            ConnectionModel.conflictDescription([tun, proxy]),
            """
            Clash Verge 正在接管网络（utun4 占用了默认路由）。请退出或暂停它，或关闭它的 TUN／增强模式，然后再连接 Segue。
            另一个 VPN 或代理程序 正在接管网络（系统代理 Wi-Fi 127.0.0.1:7897）。请关闭它的「系统代理」模式或退出它。
            """
        )
        XCTAssertNil(ConnectionModel.conflictDescription([]))

        let file = NetworkConflict(kind: NetworkConflict.resolverFile, owner: "sing-box", detail: "example.com")
        XCTAssertEqual(
            ConnectionModel.conflictFailureMessage(code: "resolver_file_foreign", conflicts: [tun, file]),
            "sing-box 接管了 example.com 的域名解析，Segue 无法启用 AI 保护。请退出它或关闭它的 DNS 接管，然后重新连接。"
        )
        // With no scan result the failure still has a reason and keeps its code.
        XCTAssertTrue(ConnectionModel.conflictFailureMessage(code: "resolver_file_foreign", conflicts: [])?
            .hasSuffix("（resolver_file_foreign）") == true)
        XCTAssertNil(ConnectionModel.conflictFailureMessage(code: "guard_port_taken", conflicts: [tun]))
    }

    /// Older helpers omit `conflicts`; a newer kind still decodes.
    func testConflictsDecodeOptionalAndUnknownKind() throws {
        let json = #"{"armed":false,"generation":1,"held":false,"rules_digest":"","evidence":{"dns_readback":false},"conflicts":[{"kind":"future_kind","detail":"x"}]}"#
        let status = try JSONDecoder().decode(HelperStatus.self, from: Data(json.utf8))
        XCTAssertEqual(status.conflicts?.first?.kind, "future_kind")
        XCTAssertEqual(ConnectionModel.conflictDescription(status.conflicts ?? []), "另一个 VPN 或代理程序 正在接管网络。请退出或暂停它，然后再连接 Segue。")
    }

    /// A conflict reaches telemetry as its kind only, once, and a failed
    /// connect names it as the reason. The program name and what it holds
    /// never leave the Mac.
    @MainActor
    func testConflictTelemetryCarriesTheKindOnly() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("conflict-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let reporter = TelemetryReporter(
            queueURL: folder.appendingPathComponent(Telemetry.queueFileName),
            defaults: try XCTUnwrap(UserDefaults(suiteName: "segue-conflict-\(UUID().uuidString)")),
            send: { _, _ in throw URLError(.notConnectedToInternet) },
            token: { "t" },
            metadata: { TelemetryMetadata(appVersion: "1", appBuild: "1", helperBuild: "1", kernelBuild: "1", osVersion: "x") }
        )
        let held = HelperStatus(
            armed: true, generation: 1, held: false, tunInterface: nil, rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: false), lastError: nil,
            conflicts: [
                NetworkConflict(kind: NetworkConflict.tunRoute, owner: "Clash Verge", detail: "utun4"),
                NetworkConflict(kind: NetworkConflict.tunRoute, owner: "Clash Verge", detail: "utun5"),
                NetworkConflict(kind: NetworkConflict.systemProxy, owner: "Clash Verge", detail: "Wi-Fi 127.0.0.1:7897"),
            ]
        )
        let helper = FakeHelper()
        helper.armHandler = { _ in held }
        let model = ConnectionModel(client: FailingConnectClient(), configFolder: folder, helper: helper)
        model.telemetry = reporter

        await model.connect()
        for _ in 0 ..< 200 where await reporter.queuedEvents.count < 4 {
            try await Task.sleep(nanoseconds: 10_000_000)
        }

        let events = await reporter.queuedEvents
        let summary = events.map { "\($0.kind):\($0.code ?? ""):\($0.outcome ?? "")" }
        XCTAssertEqual(summary.filter { $0.hasPrefix("error:conflict_") }.sorted(), [
            "error:conflict_system_proxy:",
            "error:conflict_tun_route:",
        ])
        let connect = try XCTUnwrap(events.first { $0.kind == "connect" })
        XCTAssertEqual(connect.attrs["reason"], .token("conflict_tun_route"))
        let encoded = String(decoding: try JSONEncoder().encode(events), as: UTF8.self)
        XCTAssertFalse(encoded.contains("Clash"))
        XCTAssertFalse(encoded.contains("utun4"))
        XCTAssertFalse(encoded.contains("7897"))
    }
}

private struct FailingConnectClient: ControlClient {
    func status() async throws -> KernelStatus { throw KernelControlError.transport }
    func connect() async throws -> KernelStatus { throw KernelControlError.transport }
    func disconnect() async throws -> KernelStatus { throw KernelControlError.transport }
    func selectExit(_: String) async throws -> KernelStatus { throw KernelControlError.transport }
}
