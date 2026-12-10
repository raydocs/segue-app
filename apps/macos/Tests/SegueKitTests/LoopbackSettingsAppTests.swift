import Foundation
import XCTest

@testable import SegueKit

@MainActor
final class LoopbackSettingsAppTests: XCTestCase {
    private let home = "/Users/example"

    private final class StubControlClient: ControlClient, @unchecked Sendable {
        func status() async throws -> KernelStatus { try Fixtures.status("status-disconnected") }
        func connect() async throws -> KernelStatus { try Fixtures.status("status-connected") }
        func disconnect() async throws -> KernelStatus { try Fixtures.status("status-disconnected") }
        func selectExit(_ exit: String) async throws -> KernelStatus { try Fixtures.status("status-connected") }
    }

    private final class StubHelperClient: HelperControlling, @unchecked Sendable {
        var currentStatus: HelperStatus
        var armError: Error?
        var readError: Error?
        var clearLoopbackCalls = 0

        init(status: HelperStatus) {
            self.currentStatus = status
        }

        func readStatus() async throws -> HelperStatus {
            if let readError { throw readError }
            return currentStatus
        }

        func arm(_ intent: ArmIntent) async throws -> HelperStatus {
            if let armError { throw armError }
            currentStatus.armed = true
            currentStatus.held = true
            currentStatus.tunInterface = "utun4"
            return currentStatus
        }

        func disarm(_ intent: DisarmIntent) async throws -> HelperStatus {
            currentStatus.armed = false
            currentStatus.held = false
            currentStatus.tunInterface = nil
            return currentStatus
        }

        func installBundle(_ bundle: InstallBundleRequest) async throws -> HelperStatus {
            currentStatus
        }

        func clearBrokenLoopback() async throws -> HelperStatus {
            clearLoopbackCalls += 1
            if var loopback = currentStatus.loopback {
                loopback.systemProxies = loopback.systemProxies.map { item in
                    var copy = item
                    if copy.loopbackListening == false {
                        copy.enabled = false
                        copy.loopbackListening = nil
                    }
                    return copy
                }
                loopback.serviceDNS = loopback.serviceDNS.map { item in
                    var copy = item
                    let dead = Set(copy.deadLoopbackServers)
                    copy.servers.removeAll { dead.contains($0) }
                    copy.deadLoopbackServers = []
                    return copy
                }
                currentStatus.loopback = loopback
            }
            return currentStatus
        }
    }

    private func baseHelperStatus(loopback: LoopbackSettingsStatus?) -> HelperStatus {
        HelperStatus(
            armed: false,
            generation: 1,
            held: false,
            tunInterface: nil,
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: false),
            lastError: nil,
            aiLayer: AILayerState.system,
            dnsMode: AILayerState.system,
            loopback: loopback
        )
    }

    /// A dead loopback proxy or DNS server, from any app, is named in the
    /// menu and cleared on click; a working listener is left alone.
    func testDeadLoopbackPromptAndClearAction() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("loopback-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }

        let loopback = LoopbackSettingsStatus(
            serviceDNS: [
                ServiceDNSReport(
                    service: "Wi-Fi",
                    servers: ["127.0.0.1", "1.1.1.1"],
                    deadLoopbackServers: ["127.0.0.1"]
                ),
            ],
            systemProxies: [
                SystemProxyReport(
                    service: "Wi-Fi",
                    kind: .web,
                    enabled: true,
                    server: "127.0.0.1",
                    port: 7890,
                    loopbackListening: false
                ),
                SystemProxyReport(
                    service: "Wi-Fi",
                    kind: .socks,
                    enabled: true,
                    server: "127.0.0.1",
                    port: 7897,
                    loopbackListening: true
                ),
            ]
        )
        let helper = StubHelperClient(status: baseHelperStatus(loopback: loopback))
        let model = ConnectionModel(
            client: StubControlClient(),
            configFolder: dir.appendingPathComponent("Segue"),
            homePath: home,
            helper: helper
        )

        await model.refresh()
        let loopbackText = try XCTUnwrap(model.deadLoopbackDescription)
        XCTAssertTrue(loopbackText.contains("7890"), loopbackText)
        XCTAssertTrue(loopbackText.contains("127.0.0.1:53"), loopbackText)
        XCTAssertFalse(loopbackText.contains("7897"), "working listener must not be flagged")

        let cleared = await model.clearBrokenLoopbackSettings()
        XCTAssertTrue(cleared)
        XCTAssertEqual(helper.clearLoopbackCalls, 1)
        XCTAssertNil(model.deadLoopbackDescription)
        XCTAssertEqual(model.notice, ConnectionModel.brokenLoopbackClearedNotice)
    }
}
