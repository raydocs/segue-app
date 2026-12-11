import Foundation
@testable import SegueKit
import SegueHelperProtocol
import XCTest

@MainActor
final class TelemetryTests: XCTestCase {
    private var folder: URL!
    private var defaults: UserDefaults!

    override func setUp() async throws {
        folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-telemetry-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defaults = UserDefaults(suiteName: "segue-telemetry-\(UUID().uuidString)")
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: folder)
    }

    private func waitForQueue(_ reporter: TelemetryReporter, count: Int) async {
        for _ in 0 ..< 200 where await reporter.queuedEvents.count < count {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
    }

    /// A refused Connect reaches the cloud as a refusal plus a failed
    /// connect, over the second entry when the first answers 503, and a
    /// batch the cloud never took stays queued for the next flush.
    func testRefusedConnectIsQueuedAndSentThroughEndpointFailover() async throws {
        let config = CloudConfiguration(
            apiURLs: ["https://edge1.segue.test", "https://edge2.segue.test"],
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: []
        )
        let cloud = LiveCloudClient(configuration: config, session: stubSession())
        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var hosts: [String] = []
            var bodies: [Data] = []
            var auth: [String] = []
            var offline = true
        }
        let box = Box()
        StubURLProtocol.setHandler { req in
            box.lock.lock()
            defer { box.lock.unlock() }
            let host = req.url?.host ?? ""
            box.hosts.append(host)
            if box.offline { throw URLError(.notConnectedToInternet) }
            if host == "edge1.segue.test" {
                return (503, Data(#"{"error":{"code":"UNAVAILABLE","message":"down"}}"#.utf8))
            }
            box.bodies.append(requestBody(req))
            box.auth.append(req.value(forHTTPHeaderField: "Authorization") ?? "")
            return (200, Data(#"{"accepted":2,"duplicates":0,"rejected":0}"#.utf8))
        }
        defer { StubURLProtocol.setHandler(nil) }

        let reporter = TelemetryReporter(
            queueURL: folder.appendingPathComponent(Telemetry.queueFileName),
            defaults: defaults,
            send: { token, body in try await cloud.postTelemetry(accessToken: token, body: body) },
            token: { "device-access-token" },
            metadata: {
                TelemetryMetadata(appVersion: "0.3.0", appBuild: "41", helperBuild: "41", kernelBuild: "41", osVersion: "Version 15.1 (Build 24B83)")
            }
        )
        let helper = FakeHelper()
        helper.armHandler = { _ in throw HelperClientError.rejected(code: HelperErrorCode.intentWriteFailed) }
        let model = ConnectionModel(
            client: FakeControlClient(),
            configFolder: folder,
            homePath: "/Users/example",
            helper: helper
        )
        model.telemetry = reporter

        await model.connect()
        await waitForQueue(reporter, count: 2)

        // Offline: nothing leaves the queue.
        let offlineSent = await reporter.flush()
        XCTAssertEqual(offlineSent, 0)
        let stillQueued = await reporter.queuedEvents.count
        XCTAssertEqual(stillQueued, 2)

        box.lock.lock(); box.offline = false; box.hosts = []; box.lock.unlock()
        let sent = await reporter.flush()
        XCTAssertEqual(sent, 2)
        let remaining = await reporter.queuedEvents.count
        XCTAssertEqual(remaining, 0)

        box.lock.lock()
        let hosts = box.hosts
        let bodies = box.bodies
        let auth = box.auth
        box.lock.unlock()
        XCTAssertEqual(hosts, ["edge1.segue.test", "edge2.segue.test"])
        XCTAssertEqual(auth, ["Bearer device-access-token"])
        let body = try XCTUnwrap(bodies.first)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertEqual(json["platform"] as? String, "macos")
        XCTAssertEqual(json["app_build"] as? String, "41")
        let events = try XCTUnwrap(json["events"] as? [[String: Any]])
        let summary = Set(events.map { "\($0["kind"] as? String ?? ""):\($0["code"] as? String ?? ""):\($0["outcome"] as? String ?? "")" })
        XCTAssertEqual(summary, [
            "refusal:intent_write_failed:",
            "connect:intent_write_failed:failure",
        ])
        XCTAssertFalse(String(decoding: body, as: UTF8.self).contains("example"))
    }

    /// Each move of an exit's carrier ladder is one `carrier` event with
    /// fixed kinds only; the health sample names the carrier in use.
    func testCarrierFallbackAndRecoveryAreReported() async throws {
        let reporter = TelemetryReporter(
            queueURL: folder.appendingPathComponent(Telemetry.queueFileName),
            defaults: defaults,
            send: { _, _ in throw URLError(.notConnectedToInternet) },
            token: { "t" },
            metadata: { TelemetryMetadata(appVersion: "1", appBuild: "1", helperBuild: "1", kernelBuild: "1", osVersion: "x") }
        )
        var status = try Fixtures.status("status-connected")
        let name = try XCTUnwrap(status.currentExit)
        let client = FakeControlClient()
        func read(_ rung: Int, _ kind: String, _ fallbacks: UInt64, _ recoveries: UInt64) async {
            status.exitDetails = [KernelExitInfo(
                name: name, carrier: KernelExitCarrier(rung: rung, kind: kind, fallbacks: fallbacks, recoveries: recoveries))]
            let snapshot = status
            client.statusHandler = { snapshot }
            await model.refresh()
        }
        let model = ConnectionModel(client: client, configFolder: folder)
        model.telemetry = reporter

        await read(0, "reality", 0, 0)
        await read(1, "hy2", 1, 0)
        await read(1, "hy2", 1, 0)
        await read(0, "reality", 1, 1)
        await waitForQueue(reporter, count: 2)
        let events = await reporter.queuedEvents.filter { $0.kind == "carrier" }
        XCTAssertEqual(events.map { "\($0.step ?? ""):\($0.code ?? ""):\($0.outcome ?? "")" }, [
            "fallback:hy2:fallback",
            "recover:reality:success",
        ])
        XCTAssertEqual(events.first?.attrs["from_carrier"], .token("reality"))
        XCTAssertEqual(model.telemetryHealth().first?.attrs["carrier"], .token("reality"))
    }

    func testSettingsSwitchOffDropsTheQueueAndStopsRecording() async {
        let reporter = TelemetryReporter(
            queueURL: folder.appendingPathComponent(Telemetry.queueFileName),
            defaults: defaults,
            send: { _, _ in XCTFail("nothing is sent while telemetry is off") },
            token: { "t" },
            metadata: { TelemetryMetadata(appVersion: nil, appBuild: nil, helperBuild: nil, kernelBuild: nil, osVersion: nil) }
        )
        await reporter.enqueue(TelemetryEvent(kind: "error", code: "a"))
        let queuedOn = await reporter.queuedEvents.count
        XCTAssertEqual(queuedOn, 1)
        defaults.set(false, forKey: Telemetry.enabledKey)
        await reporter.enqueue(TelemetryEvent(kind: "error", code: "b"))
        _ = await reporter.flush()
        let queuedOff = await reporter.queuedEvents.count
        XCTAssertEqual(queuedOff, 0)
        XCTAssertTrue(TelemetryQueueFile.load(folder.appendingPathComponent(Telemetry.queueFileName)).events.isEmpty)
    }

    func testRepeatedErrorsAreReportedOncePerWindowAndTheQueueIsBounded() async {
        let reporter = TelemetryReporter(
            queueURL: folder.appendingPathComponent(Telemetry.queueFileName),
            defaults: defaults,
            send: { _, _ in },
            token: { nil },
            metadata: { TelemetryMetadata(appVersion: nil, appBuild: nil, helperBuild: nil, kernelBuild: nil, osVersion: nil) }
        )
        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        await reporter.enqueue(TelemetryEvent(kind: "error", code: "helper_transport", at: t0))
        await reporter.enqueue(TelemetryEvent(kind: "error", code: "helper_transport", at: t0.addingTimeInterval(599)))
        await reporter.enqueue(TelemetryEvent(kind: "error", code: "helper_transport", at: t0.addingTimeInterval(601)))
        let deduped = await reporter.queuedEvents.count
        XCTAssertEqual(deduped, 2)

        for i in 0 ..< Telemetry.maxQueued {
            await reporter.enqueue(TelemetryEvent(kind: "health", attrs: ["attempts": .int(i)]))
        }
        let bounded = await reporter.queuedEvents
        XCTAssertEqual(bounded.count, Telemetry.maxQueued)
        XCTAssertEqual(bounded.last?.attrs["attempts"], .int(Telemetry.maxQueued - 1))
        XCTAssertEqual(TelemetryQueueFile.load(folder.appendingPathComponent(Telemetry.queueFileName)).dropped, 2)
    }

    func testCodesCannotCarryPathsAddressesOrEmails() {
        XCTAssertEqual(Telemetry.token("/Users/example/x"), "_Users_example_x")
        XCTAssertEqual(Telemetry.token("user@example.com"), "user_example.com")
        XCTAssertEqual(Telemetry.token("203.0.113.7"), "redacted")
        XCTAssertEqual(Telemetry.token("io_failed errno 13"), "io_failed_errno_13")
        XCTAssertEqual(Telemetry.caseName(AppUpdateError.signature(-67050)), "signature")
        let event = Telemetry.errorEvent(CloudAPIError.http(status: 500, code: "INTERNAL_ERROR", message: "boom at /Users/example/x"), source: "sync")
        XCTAssertEqual(event.code, "cloud_INTERNAL_ERROR")
    }

    /// The daemon last-failure records are reported once each; a watchdog
    /// stage is its own kind.
    func testLastFailureRecordsAreReportedOnce() throws {
        let support = folder.appendingPathComponent("support", isDirectory: true)
        try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        let scanner = TelemetryScanner(configFolder: folder, systemSupportFolder: support, crashReportFolders: [])
        try Data(#"{"daemon":"helper","stage":"watchdog","reason":"kernel_reconnect_timeout","at":1767225600}"#.utf8)
            .write(to: support.appendingPathComponent("helper.last-failure.json"))
        let first = scanner.newLastFailures(defaults: defaults)
        XCTAssertEqual(first.map(\.kind), ["watchdog"])
        XCTAssertEqual(first.first?.code, "kernel_reconnect_timeout")
        XCTAssertTrue(scanner.newLastFailures(defaults: defaults).isEmpty)

        XCTAssertNil(scanner.takeUncleanExit())
        XCTAssertEqual(scanner.takeUncleanExit()?.code, "unclean_exit")
        scanner.clearRunningMarker()
        XCTAssertNil(scanner.takeUncleanExit())
    }

    /// Crash reports already on disk are only learned on the first scan;
    /// a new one for a Segue process is reported once. Uses a real
    /// suite-backed UserDefaults, which refuses non-property-list values.
    func testNewCrashReportsAreReportedOnceAndPersistInRealDefaults() throws {
        let reports = folder.appendingPathComponent("DiagnosticReports", isDirectory: true)
        try FileManager.default.createDirectory(at: reports, withIntermediateDirectories: true)
        let ips = #"""
        {"app_name":"Segue"}
        {"exception":{"type":"EXC_CRASH","signal":"SIGABRT"}}
        """#
        try Data(ips.utf8).write(to: reports.appendingPathComponent("Segue-2026-12-10-010000.ips"))
        try Data("x".utf8).write(to: reports.appendingPathComponent("Safari-2026-12-10-010000.ips"))
        let scanner = TelemetryScanner(configFolder: folder, systemSupportFolder: folder, crashReportFolders: [reports])

        XCTAssertTrue(scanner.newCrashReports(defaults: defaults).isEmpty, "first scan only learns")
        try Data(ips.utf8).write(to: reports.appendingPathComponent("segue-core-helper-2026-12-10-020000.ips"))
        let fresh = scanner.newCrashReports(defaults: defaults)
        XCTAssertEqual(fresh.map(\.code), ["EXC_CRASH"])
        XCTAssertEqual(fresh.first?.attrs["process"], .token("segue-core-helper"))
        XCTAssertEqual(fresh.first?.attrs["signal"], .token("SIGABRT"))
        XCTAssertTrue(scanner.newCrashReports(defaults: defaults).isEmpty)
        XCTAssertEqual(defaults.stringArray(forKey: "segue.telemetry.seenCrashes")?.count, 2)
    }

    /// End to end against a local cloud from
    /// `services/cloud/scripts/telemetry-e2e-cloud.ts`. Skipped unless
    /// `SEGUE_TELEMETRY_E2E_DIR` names its directory.
    func testLiveCloudReceivesAnInjectedRefusal() async throws {
        guard let dirPath = ProcessInfo.processInfo.environment["SEGUE_TELEMETRY_E2E_DIR"] else {
            throw XCTSkip("SEGUE_TELEMETRY_E2E_DIR is not set")
        }
        let dir = URL(fileURLWithPath: dirPath, isDirectory: true)
        let email = ProcessInfo.processInfo.environment["SEGUE_TELEMETRY_E2E_EMAIL"] ?? "mac-e2e@example.com"
        let config = try JSONDecoder().decode(CloudConfiguration.self, from: Data(contentsOf: dir.appendingPathComponent("cloud.json")))
        let cloud = LiveCloudClient(configuration: config)
        let account = AccountSessionModel(
            configuration: config,
            cloudClient: cloud,
            credentialStore: InMemoryCredentialStore(),
            configFolder: folder
        )
        await account.startEmailSignIn(email: email)
        let code = try String(contentsOf: dir.appendingPathComponent("otp/\(email)"), encoding: .utf8)
        await account.verifyEmailCode(code: code)
        XCTAssertTrue(account.isSignedIn, account.errorMessage ?? "sign-in failed")

        let reporter = TelemetryReporter(
            queueURL: folder.appendingPathComponent(Telemetry.queueFileName),
            defaults: defaults,
            send: { token, body in try await cloud.postTelemetry(accessToken: token, body: body) },
            token: { await account.telemetryAccessToken() },
            metadata: {
                TelemetryMetadata(appVersion: "0.0.0-e2e", appBuild: "e2e-mac", helperBuild: "e2e-mac", kernelBuild: "e2e-mac", osVersion: ProcessInfo.processInfo.operatingSystemVersionString)
            }
        )
        let helper = FakeHelper()
        helper.armHandler = { _ in throw HelperClientError.rejected(code: HelperErrorCode.intentWriteFailed) }
        let model = ConnectionModel(client: FakeControlClient(), configFolder: folder, helper: helper)
        model.telemetry = reporter
        await model.connect()
        await waitForQueue(reporter, count: 2)
        for event in model.telemetryHealth() {
            await reporter.enqueue(event)
        }
        let sent = await reporter.flush()
        XCTAssertEqual(sent, 3)
    }
}
