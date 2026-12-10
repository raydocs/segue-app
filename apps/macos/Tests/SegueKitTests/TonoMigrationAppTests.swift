import Foundation
import XCTest

@testable import SegueKit

@MainActor
final class TonoMigrationAppTests: XCTestCase {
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
            if var tono = currentStatus.tono {
                tono.systemProxies = tono.systemProxies.map { item in
                    var copy = item
                    if copy.loopbackListening == false {
                        copy.enabled = false
                        copy.loopbackListening = nil
                    }
                    return copy
                }
                tono.serviceDNS = tono.serviceDNS.map { item in
                    var copy = item
                    let dead = Set(copy.deadLoopbackServers)
                    copy.servers.removeAll { dead.contains($0) }
                    copy.deadLoopbackServers = []
                    return copy
                }
                currentStatus.tono = tono
            }
            return currentStatus
        }
    }

    private func baseHelperStatus(tono: TonoMigrationStatus?) -> HelperStatus {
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
            tono: tono
        )
    }

    func testTonoMidUpdateRefusalShowsUpdateAndSignupPromptAndWithholdsTrashOffer() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tono-app-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }

        let fakeTonoApp = dir.appendingPathComponent("Tono.app", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeTonoApp, withIntermediateDirectories: true)

        let updating = TonoMigrationStatus(
            loadedLabels: ["com.raydocs.tono.update-executor"],
            executorRunning: true,
            helperBinaryPresent: true,
            supportDirectoryPresent: true,
            ledgerPresent: true,
            ledgerExecution: "replacing",
            ledgerPhase: "installationAuthorized"
        )
        let helper = StubHelperClient(status: baseHelperStatus(tono: updating))
        helper.armError = HelperClientError.rejected(code: HelperErrorCode.tonoActive)

        let model = ConnectionModel(
            client: StubControlClient(),
            configFolder: dir.appendingPathComponent("Segue"),
            homePath: home,
            helper: helper,
            tonoAppCandidates: [fakeTonoApp.path]
        )
        await model.refresh()
        XCTAssertNotNil(model.tonoUpdatingNotice)
        XCTAssertTrue(model.tonoUpdatingNotice?.contains("注册新的 Segue 账号") ?? false)
        XCTAssertFalse(model.canOfferMoveTonoAppToTrash, "must not offer Trash while Tono updates")
        XCTAssertNil(model.tonoTakeoverNotice, "an updating Tono is not taken over")

        await model.connect()
        XCTAssertFalse(model.showsConnected)
        XCTAssertEqual(model.lastError, ConnectionModel.tonoActiveRefusalMessage)
    }

    func testTakeoverNoticeShowsBeforeSegueTakesOverARunningTono() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tono-takeover-\(UUID().uuidString)", isDirectory: true)
        let fakeTonoApp = dir.appendingPathComponent("Tono.app", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeTonoApp, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }

        // Tono still holds its anchor and resolver file; nothing has taken it over.
        let running = TonoMigrationStatus(
            loadedLabels: ["com.raydocs.tono.core-helper"],
            helperBinaryPresent: true,
            supportDirectoryPresent: true,
            loadedAnchors: ["com.apple/tono"],
            resolverFiles: ["claude.ai"]
        )
        let helper = StubHelperClient(status: baseHelperStatus(tono: running))
        helper.readError = HelperClientError.notInstalled
        let model = ConnectionModel(
            client: StubControlClient(),
            configFolder: dir.appendingPathComponent("Segue"),
            homePath: home,
            helper: helper,
            tonoAppCandidates: [fakeTonoApp.path]
        )

        await model.refresh()
        XCTAssertEqual(model.helperAvailability, .notInstalled)
        XCTAssertEqual(model.tonoTakeoverNotice, ConnectionModel.tonoInstallTakeoverNotice)

        helper.readError = nil
        await model.refresh()
        XCTAssertEqual(model.helperAvailability, .ready)
        XCTAssertEqual(model.tonoTakeoverNotice, ConnectionModel.tonoActiveTakeoverNotice)
        XCTAssertFalse(model.canOfferMoveTonoAppToTrash)

        // Taken over: the notice gives way to the Trash offer.
        helper.currentStatus.tono = TonoMigrationStatus(helperBinaryPresent: true, supportDirectoryPresent: true)
        await model.refresh()
        XCTAssertNil(model.tonoTakeoverNotice)
        XCTAssertTrue(model.canOfferMoveTonoAppToTrash)
    }

    func testTonoHandoffRefusalShowsTonoReasonAndScrubsHomePath() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tono-refusal-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }

        let failed = TonoMigrationStatus(
            loadedLabels: ["com.raydocs.tono.core-helper"],
            helperBinaryPresent: true,
            supportDirectoryPresent: true,
            handoffFailure: TonoHandoffFailure(
                kind: .dnsRestoreFailed,
                reason: "could not restore DNS for \(home)/Library"
            )
        )
        let helper = StubHelperClient(status: baseHelperStatus(tono: failed))
        helper.armError = HelperClientError.rejected(code: HelperErrorCode.tonoActive)

        let model = ConnectionModel(
            client: StubControlClient(),
            configFolder: dir.appendingPathComponent("Segue"),
            homePath: home,
            helper: helper,
            tonoAppCandidates: []
        )
        await model.connect()
        XCTAssertFalse(model.showsConnected)
        let message = try XCTUnwrap(model.lastError)
        XCTAssertTrue(message.contains("未能恢复 DNS 设置"), message)
        XCTAssertTrue(message.contains("<home>/Library"), message)
        XCTAssertFalse(message.contains(home), message)
    }

    func testDeadLoopbackPromptAndClearActionAndMoveTonoAppToTrash() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tono-trash-\(UUID().uuidString)", isDirectory: true)
        let trashDir = dir.appendingPathComponent("Trash", isDirectory: true)
        try FileManager.default.createDirectory(at: trashDir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }

        let fakeTonoApp = dir.appendingPathComponent("Tono.app", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeTonoApp, withIntermediateDirectories: true)
        try Data("bundle".utf8).write(to: fakeTonoApp.appendingPathComponent("PkgInfo"))

        let migratedTono = TonoMigrationStatus(
            loadedLabels: [],
            executorRunning: false,
            helperBinaryPresent: false,
            supportDirectoryPresent: true,
            ledgerPresent: true,
            ledgerExecution: "replaced",
            ledgerPhase: "committed",
            serviceDNS: [
                TonoServiceDNSReport(
                    service: "Wi-Fi",
                    servers: ["127.0.0.1", "1.1.1.1"],
                    deadLoopbackServers: ["127.0.0.1"]
                ),
            ],
            systemProxies: [
                TonoSystemProxyReport(
                    service: "Wi-Fi",
                    kind: .web,
                    enabled: true,
                    server: "127.0.0.1",
                    port: 7890,
                    loopbackListening: false
                ),
                TonoSystemProxyReport(
                    service: "Wi-Fi",
                    kind: .socks,
                    enabled: true,
                    server: "127.0.0.1",
                    port: 7897,
                    loopbackListening: true
                ),
            ]
        )
        let helper = StubHelperClient(status: baseHelperStatus(tono: migratedTono))
        var trashedDestination: URL?

        let model = ConnectionModel(
            client: StubControlClient(),
            configFolder: dir.appendingPathComponent("Segue"),
            homePath: home,
            helper: helper,
            tonoAppCandidates: [fakeTonoApp.path],
            trashItemHandler: { url in
                let dst = trashDir.appendingPathComponent(url.lastPathComponent)
                try FileManager.default.moveItem(at: url, to: dst)
                trashedDestination = dst
            }
        )

        await model.refresh()
        let loopbackText = try XCTUnwrap(model.deadLoopbackDescription)
        XCTAssertTrue(loopbackText.contains("7890"), loopbackText)
        XCTAssertTrue(loopbackText.contains("127.0.0.1:53"), loopbackText)
        XCTAssertFalse(loopbackText.contains("7897"), "working Clash listener must not be flagged")

        let cleared = await model.clearBrokenLoopbackSettings()
        XCTAssertTrue(cleared)
        XCTAssertEqual(helper.clearLoopbackCalls, 1)
        XCTAssertNil(model.deadLoopbackDescription)
        XCTAssertEqual(model.notice, ConnectionModel.brokenLoopbackClearedNotice)

        XCTAssertTrue(model.canOfferMoveTonoAppToTrash)
        XCTAssertTrue(model.moveTonoAppToTrash())
        XCTAssertFalse(FileManager.default.fileExists(atPath: fakeTonoApp.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: trashedDestination?.path ?? ""))
        XCTAssertFalse(model.canOfferMoveTonoAppToTrash)
        XCTAssertEqual(model.notice, ConnectionModel.tonoAppTrashedNotice)

        // Diagnostics export reports the Tono survey (including support dir & ledger) and app absence.
        let exportDir = dir.appendingPathComponent("export", isDirectory: true)
        try FileManager.default.createDirectory(at: exportDir, withIntermediateDirectories: true)
        let diagURL = try model.exportDiagnostics(to: exportDir, now: Date(timeIntervalSince1970: 100))
        let diagText = try String(contentsOf: diagURL, encoding: .utf8)
        XCTAssertTrue(diagText.contains("\"support_directory_present\" : true"), diagText)
        XCTAssertTrue(diagText.contains("\"tonoAppPresent\" : false"), diagText)
    }
}