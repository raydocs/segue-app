import CFNetwork
import Darwin
import Foundation
import SegueAILayer
import XCTest

@testable import SegueKit

@MainActor
final class CloudClientTests: XCTestCase {
    func testRejectedEmailCodeOffersRetryInsteadOfSessionRenewal() {
        let error = CloudAPIError.sessionEnded("INVALID_OR_EXPIRED_CODE")
        XCTAssertEqual(error.userMessage, "验证码不正确或已过期，请重新输入或重新发送。")
        XCTAssertEqual(CloudAPIError.sessionEnded("SESSION_ENDED").userMessage, "请重新登录以刷新此设备。")
    }

    private struct KeysFixture: Decodable {
        var catalog_public_keys: [CloudTrustedKey]
        var policy_public_keys: [CloudTrustedKey]
        var ticket_public_keys: [CloudTrustedKey]
        var now: UInt64
        var active_device_id: UInt64
        var account_id: UInt64
    }

    private func vectorsDir() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("crates/segue-client/vectors/cloud", isDirectory: true)
    }

    func testSignInRefreshRotationSyncInstallsHelperBundleAndHoldNeverDisarms() async throws {
        let dir = vectorsDir()
        let bootData = try Data(contentsOf: dir.appendingPathComponent("bootstrap.json"))
        let keysData = try Data(contentsOf: dir.appendingPathComponent("keys.json"))
        let keys = try JSONDecoder().decode(KeysFixture.self, from: keysData)

        let config = CloudConfiguration(
            baseURL: "https://cloud.segue.test",
            catalogPublicKeys: keys.catalog_public_keys,
            policyPublicKeys: keys.policy_public_keys,
            ticketPublicKeys: keys.ticket_public_keys
        )
        let client = LiveCloudClient(configuration: config, session: stubSession())
        let credStore = InMemoryCredentialStore()
        let fakeHelper = FakeHelper()
        fakeHelper.armHandler = { _ in
            HelperStatus(
                armed: true,
                generation: 1,
                held: true,
                tunInterface: "utun4",
                rulesDigest: "",
                evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: true),
                lastError: nil
            )
        }
        fakeHelper.installBundleHandler = { _ in
            HelperStatus(
                armed: true,
                generation: 1,
                held: true,
                tunInterface: "utun4",
                rulesDigest: "",
                evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: true),
                lastError: nil
            )
        }

        let tempFolder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-cloud-client-test-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock {
            StubURLProtocol.setHandler(nil)
            try? FileManager.default.removeItem(at: tempFolder)
        }

        final class MockState: @unchecked Sendable {
            private let lock = NSLock()
            private var paths: [String] = []
            private var mode: String = "normal"

            func record(path: String) -> String {
                lock.lock()
                defer { lock.unlock() }
                paths.append(path)
                return mode
            }

            func setMode(_ newMode: String) {
                lock.lock()
                mode = newMode
                lock.unlock()
            }

            func recordedPaths() -> [String] {
                lock.lock()
                defer { lock.unlock() }
                return paths
            }
        }
        let state = MockState()

        StubURLProtocol.setHandler { req in
            let path = req.url?.path ?? ""
            let mode = state.record(path: path)
            if path == "/api/v1/auth/email/start" {
                let json = #"{"challengeId":"chal-1","expiresIn":600,"expiresAt":1767226205}"#
                return (200, Data(json.utf8))
            }
            if path == "/api/v1/auth/email/verify" {
                let json = """
                {
                  "accessToken": "jwt-access-1",
                  "refreshToken": "refresh-tok-1",
                  "expiresAt": \(keys.now + 900),
                  "user": {"id": 1, "email": "alice@example.com", "plan": "beta", "expires_at": null, "device_limit": 2},
                  "device": {"device_id": \(keys.active_device_id), "name": "TestMac", "platform": "macos", "install_id": "inst-active"}
                }
                """
                return (200, Data(json.utf8))
            }
            if path == "/api/v1/auth/refresh" {
                if mode == "401" {
                    return (401, Data(#"{"error":{"code":"SESSION_ENDED","message":"ended"}}"#.utf8))
                }
                if mode == "403_expired" {
                    return (403, Data(#"{"error":{"code":"PLAN_EXPIRED","message":"expired"}}"#.utf8))
                }
                let json = """
                {"accessToken":"jwt-access-2","refreshToken":"refresh-tok-2","expiresAt":\(keys.now + 3600)}
                """
                return (200, Data(json.utf8))
            }
            if path == "/api/v1/bootstrap" {
                if mode == "401" {
                    return (401, Data(#"{"error":{"code":"DEVICE_REVOKED","message":"revoked"}}"#.utf8))
                }
                if mode == "403_expired" {
                    return (403, Data(#"{"error":{"code":"PLAN_EXPIRED","message":"expired"}}"#.utf8))
                }
                return (200, bootData)
            }
            return (404, Data(#"{"error":{"code":"NOT_FOUND","message":"missing"}}"#.utf8))
        }

        let clock = MutableClock(now: keys.now)
        let sessionModel = AccountSessionModel(
            configuration: config,
            cloudClient: client,
            credentialStore: credStore,
            helper: fakeHelper,
            configFolder: tempFolder,
            deviceNameProvider: { "TestMac" },
            nowProvider: { clock.get() }
        )

        await sessionModel.startEmailSignIn(email: "Alice@Example.com")
        XCTAssertEqual(sessionModel.challengeId, "chal-1")
        XCTAssertEqual(sessionModel.pendingEmail, "alice@example.com")
        await sessionModel.verifyEmailCode(code: "123456")

        XCTAssertTrue(sessionModel.isSignedIn)
        XCTAssertNil(sessionModel.pendingEmail)
        XCTAssertFalse(sessionModel.needsSignIn)
        XCTAssertEqual(sessionModel.lastSyncRevision, 12)
        XCTAssertEqual(sessionModel.lastPolicyVersion, 1)
        XCTAssertEqual(fakeHelper.installBundleRequests.count, 1)
        XCTAssertEqual(
            try credStore.loadRefreshToken(accountKey: config.accountKey),
            "refresh-tok-1"
        )
        XCTAssertTrue(fakeHelper.disarmIntents.isEmpty)

        // Advance time past access token expiry so syncBootstrap rotates refresh token first.
        clock.set(keys.now + 1000)
        await sessionModel.syncBootstrap()
        XCTAssertEqual(
            try credStore.loadRefreshToken(accountKey: config.accountKey),
            "refresh-tok-2"
        )
        XCTAssertEqual(fakeHelper.installBundleRequests.count, 2)
        XCTAssertTrue(state.recordedPaths().contains("/api/v1/auth/refresh"))

        // 403 PLAN_EXPIRED sets account hold, KEEPS refresh token, NEVER disarms helper!
        state.setMode("403_expired")
        await sessionModel.syncBootstrap()
        XCTAssertEqual(sessionModel.entitlement, .planExpired)
        XCTAssertEqual(
            try credStore.loadRefreshToken(accountKey: config.accountKey),
            "refresh-tok-2"
        )
        XCTAssertTrue(fakeHelper.disarmIntents.isEmpty)

        // 401 SessionEnded drops tokens and prompts sign-in, NEVER disarms helper!
        state.setMode("401")
        await sessionModel.syncBootstrap()
        XCTAssertFalse(sessionModel.isSignedIn)
        XCTAssertTrue(sessionModel.needsSignIn)
        XCTAssertNil(try credStore.loadRefreshToken(accountKey: config.accountKey))
        XCTAssertTrue(fakeHelper.disarmIntents.isEmpty)
    }

    func testCloudConfigurationRejectsNonLoopbackHTTP() {
        let cfg = CloudConfiguration(
            baseURL: "http://cloud.example.com",
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: [],
            allowInsecureLoopback: true
        )
        XCTAssertThrowsError(try cfg.validatedBaseURL())

        let local = CloudConfiguration(
            baseURL: "http://127.0.0.1:8787/",
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: [],
            allowInsecureLoopback: true
        )
        XCTAssertEqual(try? local.validatedBaseURL().absoluteString, "http://127.0.0.1:8787")
    }

    func testCloudConfigurationDecodesApiURLsDeduplicatesAndValidates() throws {
        let json = """
        {
          "api_urls": ["https://edge1.segue.test/", "https://edge2.segue.test", "https://edge1.segue.test"],
          "base_url": "https://cf-fallback.segue.test/",
          "catalog_public_keys": [],
          "policy_public_keys": [],
          "ticket_public_keys": []
        }
        """
        let decoded = try JSONDecoder().decode(CloudConfiguration.self, from: Data(json.utf8))
        let urls = try decoded.validatedBaseURLs()
        XCTAssertEqual(
            urls.map(\.absoluteString),
            [
                "https://edge1.segue.test",
                "https://edge2.segue.test",
                "https://cf-fallback.segue.test",
            ]
        )
        XCTAssertEqual(decoded.accountKey, "https://edge1.segue.test")

        let invalid = CloudConfiguration(
            apiURLs: ["https://ok.segue.test", "http://insecure.segue.test"],
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: []
        )
        XCTAssertThrowsError(try invalid.validatedBaseURLs())
    }

    func testMultiEntryFailoverPreferredIndexAndAuthoritativeErrors() async throws {
        addTeardownBlock {
            StubURLProtocol.setHandler(nil)
            ProxiedStubURLProtocol.setHandler(nil)
        }

        final class Trace: @unchecked Sendable {
            private let lock = NSLock()
            var hosts: [String] = []
            func append(_ host: String) {
                lock.lock()
                hosts.append(host)
                lock.unlock()
            }
            func all() -> [String] {
                lock.lock()
                defer { lock.unlock() }
                return hosts
            }
        }

        let trace = Trace()
        let config = CloudConfiguration(
            apiURLs: ["https://edge1.segue.test", "https://edge2.segue.test", "https://edge3.segue.test"],
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: []
        )
        let client = LiveCloudClient(
            configuration: config,
            session: stubSession(),
            proxiedSessionFactory: { _ in proxiedStubSession() }
        )

        StubURLProtocol.setHandler { req in
            let host = req.url?.host ?? ""
            trace.append("direct:\(host)")
            if host == "edge1.segue.test" {
                throw URLError(.timedOut)
            }
            if host == "edge2.segue.test" {
                return (503, Data(#"{"error":{"code":"UNAVAILABLE","message":"down"}}"#.utf8))
            }
            let json = #"{"challengeId":"chal-edge3","expiresIn":600,"expiresAt":1767226205}"#
            return (200, Data(json.utf8))
        }

        // Request 1 tries edge1 (transport) -> edge2 (503) -> edge3 (200) and remembers edge3.
        let res1 = try await client.startEmailSignIn(
            email: "alice@example.com",
            deviceName: "Mac",
            installationId: "inst-1"
        )
        XCTAssertEqual(res1.challengeId, "chal-edge3")
        XCTAssertEqual(
            trace.all(),
            ["direct:edge1.segue.test", "direct:edge2.segue.test", "direct:edge3.segue.test"]
        )

        // Next request starts directly at preferred edge3; authoritative 401 does NOT fail over.
        StubURLProtocol.setHandler { req in
            let host = req.url?.host ?? ""
            trace.append("direct2:\(host)")
            return (401, Data(#"{"error":{"code":"SESSION_ENDED","message":"ended"}}"#.utf8))
        }
        do {
            _ = try await client.fetchMe(accessToken: "valid-jwt")
            XCTFail("Expected 401 sessionEnded")
        } catch let err as CloudAPIError {
            XCTAssertEqual(err, .sessionEnded("SESSION_ENDED"))
        }
        XCTAssertEqual(trace.all().last, "direct2:edge3.segue.test")
        XCTAssertEqual(trace.all().filter { $0.hasPrefix("direct2:") }.count, 1)

        // When tunnel proxy is enabled, proxied session is tried first; if proxy fails, direct fallback runs.
        client.setTunnelProxy(CloudProxyEndpoint(host: "127.0.0.1", port: 1080))
        ProxiedStubURLProtocol.setHandler { req in
            let host = req.url?.host ?? ""
            trace.append("proxy:\(host)")
            let json = #"{"challengeId":"chal-via-proxy","expiresIn":600,"expiresAt":1767226205}"#
            return (200, Data(json.utf8))
        }
        StubURLProtocol.setHandler { _ in
            trace.append("unexpected-direct")
            return (500, Data())
        }
        let viaProxy = try await client.startEmailSignIn(
            email: "alice@example.com",
            deviceName: "Mac",
            installationId: "inst-1"
        )
        XCTAssertEqual(viaProxy.challengeId, "chal-via-proxy")
        XCTAssertFalse(trace.all().contains("unexpected-direct"))

        ProxiedStubURLProtocol.setHandler { req in
            let host = req.url?.host ?? ""
            trace.append("proxy-down:\(host)")
            throw URLError(.cannotConnectToHost)
        }
        StubURLProtocol.setHandler { req in
            let host = req.url?.host ?? ""
            trace.append("direct-fallback:\(host)")
            let json = #"{"challengeId":"chal-direct-fallback","expiresIn":600,"expiresAt":1767226205}"#
            return (200, Data(json.utf8))
        }
        let fallback = try await client.startEmailSignIn(
            email: "alice@example.com",
            deviceName: "Mac",
            installationId: "inst-1"
        )
        XCTAssertEqual(fallback.challengeId, "chal-direct-fallback")
        XCTAssertTrue(trace.all().contains("direct-fallback:edge3.segue.test"))
    }

    func testNonBlockingConnectAndInBandRefresh() async throws {
        let dir = vectorsDir()
        let bootData = try Data(contentsOf: dir.appendingPathComponent("bootstrap.json"))
        let keysData = try Data(contentsOf: dir.appendingPathComponent("keys.json"))
        let keys = try JSONDecoder().decode(KeysFixture.self, from: keysData)

        let config = CloudConfiguration(
            apiURLs: ["https://edge1.segue.test"],
            catalogPublicKeys: keys.catalog_public_keys,
            policyPublicKeys: keys.policy_public_keys,
            ticketPublicKeys: keys.ticket_public_keys
        )

        final class ProxyTracker: @unchecked Sendable {
            private let lock = NSLock()
            var proxyUsed = false
            func markProxy() {
                lock.lock()
                proxyUsed = true
                lock.unlock()
            }
            func wasProxyUsed() -> Bool {
                lock.lock()
                defer { lock.unlock() }
                return proxyUsed
            }
        }
        let tracker = ProxyTracker()

        let tempFolder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-inband-test-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock {
            StubURLProtocol.setHandler(nil)
            ProxiedStubURLProtocol.setHandler(nil)
            try? FileManager.default.removeItem(at: tempFolder)
        }

        let client = LiveCloudClient(
            configuration: config,
            session: stubSession(),
            proxiedSessionFactory: { _ in proxiedStubSession() }
        )
        let credStore = InMemoryCredentialStore()
        try credStore.saveRefreshToken("refresh-initial", accountKey: config.accountKey)
        let fakeHelper = FakeHelper()
        fakeHelper.installBundleHandler = { _ in
            HelperStatus(
                armed: false,
                generation: 0,
                held: false,
                tunInterface: nil,
                rulesDigest: "",
                evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: false),
                lastError: nil
            )
        }

        StubURLProtocol.setHandler { req in
            let path = req.url?.path ?? ""
            if path == "/api/v1/auth/refresh" {
                return (
                    200,
                    Data(#"{"accessToken":"jwt-1","refreshToken":"refresh-1","expiresAt":1767229000}"#.utf8)
                )
            }
            if path == "/api/v1/bootstrap" {
                return (200, bootData)
            }
            return (404, Data())
        }

        let clock = MutableClock(now: keys.now)
        let model = AccountSessionModel(
            configuration: config,
            cloudClient: client,
            credentialStore: credStore,
            helper: fakeHelper,
            configFolder: tempFolder,
            deviceNameProvider: { "TestMac" },
            nowProvider: { clock.get() }
        )

        // Missing artifacts initially -> must sync before connect.
        XCTAssertTrue(model.mustSyncBeforeConnect())
        let synced = await model.syncBootstrap()
        XCTAssertTrue(synced)
        XCTAssertFalse(model.mustSyncBeforeConnect())
        XCTAssertFalse(model.needsBackgroundRefresh())

        // Verify CloudProxyEndpoint.fromKernelConfig reads kernel.json listen address.
        let endpoint = CloudProxyEndpoint.fromKernelConfig(in: tempFolder)
        XCTAssertEqual(endpoint, CloudProxyEndpoint(host: "127.0.0.1", port: 1080))

        // Inside 1-hour refresh margin BEFORE ticket expiry:
        // mustSyncBeforeConnect() stays FALSE (non-blocking), while needsBackgroundRefresh() turns TRUE.
        let expires = try XCTUnwrap(model.ticketExpiresAt)
        clock.set(expires - 600)
        XCTAssertFalse(model.mustSyncBeforeConnect())
        XCTAssertTrue(model.needsBackgroundRefresh())

        // Connecting tunnel routes refresh + bootstrap through proxiedSessionFactory cleanly.
        ProxiedStubURLProtocol.setHandler { req in
            tracker.markProxy()
            let path = req.url?.path ?? ""
            if path == "/api/v1/auth/refresh" {
                return (
                    200,
                    Data(#"{"accessToken":"jwt-2","refreshToken":"refresh-2","expiresAt":\#(expires + 7200)}"#.utf8)
                )
            }
            if path == "/api/v1/bootstrap" {
                return (200, bootData)
            }
            return (404, Data())
        }
        StubURLProtocol.setHandler { _ in
            throw URLError(.notConnectedToInternet)
        }

        await model.handleTunnelConnected(socksEndpoint: endpoint)
        XCTAssertTrue(tracker.wasProxyUsed())
        XCTAssertEqual(try credStore.loadRefreshToken(accountKey: config.accountKey), "refresh-2")
        XCTAssertEqual(fakeHelper.installBundleRequests.count, 2)

        // The ticket is in its last hour: an armed Mac renews it by itself,
        // and a failure shows nothing and is tried again.
        _ = await model.renewTicketIfDue(armed: false)
        XCTAssertEqual(fakeHelper.installBundleRequests.count, 2)
        var wait = await model.renewTicketIfDue(armed: true)
        XCTAssertEqual(wait, AccountSessionModel.renewCheckSecs)
        XCTAssertEqual(fakeHelper.installBundleRequests.count, 3)
        ProxiedStubURLProtocol.setHandler { _ in (503, Data()) }
        let shown = model.statusMessage
        wait = await model.renewTicketIfDue(armed: true)
        XCTAssertEqual(wait, AccountSessionModel.renewRetrySecs)
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.statusMessage, shown)
        clock.set(expires)
        wait = await model.renewTicketIfDue(armed: true)
        XCTAssertEqual(wait, AccountSessionModel.renewCheckSecs, "expired: tried again sooner")
        XCTAssertEqual(fakeHelper.installBundleRequests.count, 3)
    }

    func testBundledCloudConfigurationWinsOverTheUserFolder() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-bundle-cfg-\(UUID().uuidString)", isDirectory: true)
        let userDir = root.appendingPathComponent("user", isDirectory: true)
        let appBundleDir = root.appendingPathComponent("Test.bundle", isDirectory: true)
        let resourcesDir = appBundleDir.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: userDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resourcesDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict><key>CFBundleIdentifier</key><string>test.bundle</string></dict></plist>
        """
        try Data(plist.utf8).write(to: appBundleDir.appendingPathComponent("Contents/Info.plist"))

        let bundledJSON = """
        {"api_urls":["https://bundled.segue.test"],"catalog_public_keys":[],"policy_public_keys":[],"ticket_public_keys":[]}
        """
        try Data(bundledJSON.utf8).write(to: resourcesDir.appendingPathComponent("cloud.json"))

        let bundle = try XCTUnwrap(Bundle(url: appBundleDir))
        let fromBundle = CloudConfiguration.loadOptional(from: userDir, bundle: bundle)
        XCTAssertEqual(fromBundle?.apiURLs, ["https://bundled.segue.test"])

        let overrideJSON = """
        {"api_urls":["https://user-override.segue.test"],"catalog_public_keys":[],"policy_public_keys":[],"ticket_public_keys":[]}
        """
        try Data(overrideJSON.utf8).write(to: userDir.appendingPathComponent("cloud.json"))
        // The user file cannot replace the sealed keys and endpoints.
        let withUserFile = CloudConfiguration.loadOptional(from: userDir, bundle: bundle)
        XCTAssertEqual(withUserFile?.apiURLs, ["https://bundled.segue.test"])
        // A bare build with no bundled file still reads it.
        let bare = CloudConfiguration.loadOptional(from: userDir, bundle: nil)
        XCTAssertEqual(bare?.apiURLs, ["https://user-override.segue.test"])

        // A packaged .app missing its sealed copy never falls back to the
        // user's file, and its admission has no empty built-in AI list.
        let appDir = root.appendingPathComponent("Segue.app", isDirectory: true)
        try FileManager.default.createDirectory(
            at: appDir.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true
        )
        try Data(plist.utf8).write(to: appDir.appendingPathComponent("Contents/Info.plist"))
        let app = try XCTUnwrap(Bundle(url: appDir))
        XCTAssertNil(CloudConfiguration.loadOptional(from: userDir, bundle: app))
        XCTAssertThrowsError(try BootstrapAdmission.bundledAILock(bundle: app))
        // A valid list without the product floor is refused too.
        try Data("suffix claude.ai\n".utf8).write(
            to: appDir.appendingPathComponent("Contents/Resources/ai-lock.txt"))
        let truncated = try XCTUnwrap(Bundle(url: appDir))
        XCTAssertThrowsError(try BootstrapAdmission.bundledAILock(bundle: truncated))
        XCTAssertEqual(try BootstrapAdmission.bundledAILock(bundle: bundle), AILockList())
    }

    func testServerLogoutRevokesAndClearsLocalSession() async throws {
        let dir = vectorsDir()
        let bootData = try Data(contentsOf: dir.appendingPathComponent("bootstrap.json"))
        let keysData = try Data(contentsOf: dir.appendingPathComponent("keys.json"))
        let keys = try JSONDecoder().decode(KeysFixture.self, from: keysData)

        let config = CloudConfiguration(
            baseURL: "https://cloud.segue.test",
            catalogPublicKeys: keys.catalog_public_keys,
            policyPublicKeys: keys.policy_public_keys,
            ticketPublicKeys: keys.ticket_public_keys
        )
        let client = LiveCloudClient(configuration: config, session: stubSession())
        let credStore = PendingSaveFailingStore()
        let tempFolder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-cloud-logout-test-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock {
            StubURLProtocol.setHandler(nil)
            try? FileManager.default.removeItem(at: tempFolder)
        }

        final class LogoutRecorder: @unchecked Sendable {
            enum LogoutFailure {
                case none
                case server
                case offline
            }

            private let lock = NSLock()
            var calledPaths: [String] = []
            var failure: LogoutFailure = .none

            func record(_ path: String) {
                lock.lock()
                calledPaths.append(path)
                lock.unlock()
            }

            func logoutFailure() -> LogoutFailure {
                lock.lock()
                defer { lock.unlock() }
                return failure
            }

            func setFailure(_ failure: LogoutFailure) {
                lock.lock()
                self.failure = failure
                lock.unlock()
            }

            func paths() -> [String] {
                lock.lock()
                defer { lock.unlock() }
                return calledPaths
            }
        }

        let recorder = LogoutRecorder()
        StubURLProtocol.setHandler { req in
            let path = req.url?.path ?? ""
            recorder.record(path)
            if path == "/api/v1/auth/email/start" {
                let json = #"{"challengeId":"chg-lo","expiresIn":600,"expiresAt":\#(keys.now + 600)}"#
                return (200, Data(json.utf8))
            }
            if path == "/api/v1/auth/email/verify" {
                let json = """
                {
                  "accessToken": "jwt-lo-1",
                  "refreshToken": "ref-lo-1",
                  "expiresAt": \(keys.now + 900),
                  "user": {"id": 1, "email": "logout@segue.test", "plan": "beta", "expires_at": null, "device_limit": 2},
                  "device": {"device_id": \(keys.active_device_id), "name": "Mac", "platform": "macos", "install_id": "inst-active"}
                }
                """
                return (200, Data(json.utf8))
            }
            if path == "/api/v1/bootstrap" {
                return (200, bootData)
            }
            if path == "/api/v1/auth/logout" {
                switch recorder.logoutFailure() {
                case .server:
                    return (503, Data(#"{"error":{"code":"UNAVAILABLE","message":"down"}}"#.utf8))
                case .offline:
                    throw URLError(.cannotConnectToHost)
                case .none:
                    return (200, Data(#"{"ok":true,"device_id":\#(keys.active_device_id),"revocation_seq":2}"#.utf8))
                }
            }
            if path == "/api/v1/auth/refresh" {
                return (403, Data(#"{"error":{"code":"PLAN_EXPIRED","message":"expired"}}"#.utf8))
            }
            return (404, Data(#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#.utf8))
        }

        try FileManager.default.createDirectory(at: tempFolder, withIntermediateDirectories: true)
        let ticketURL = tempFolder.appendingPathComponent("device.ticket")
        try Data("ticket".utf8).write(to: ticketURL)

        var now = keys.now
        let model = AccountSessionModel(
            configuration: config,
            cloudClient: client,
            credentialStore: credStore,
            helper: nil,
            configFolder: tempFolder,
            nowProvider: { now }
        )
        await model.startEmailSignIn(email: "logout@segue.test")
        await model.verifyEmailCode(code: "123456")
        XCTAssertTrue(model.isSignedIn)

        // Access token is already expired. Logout must use the refresh token and must not refresh.
        now = keys.now + 10_000
        let revoked = await model.signOutFromServerAndClearLocal()
        XCTAssertEqual(revoked, .revoked)
        XCTAssertTrue(recorder.paths().contains("/api/v1/auth/logout"))
        XCTAssertFalse(recorder.paths().contains("/api/v1/auth/refresh"))
        XCTAssertFalse(model.isSignedIn)
        XCTAssertNil(try credStore.loadRefreshToken(accountKey: config.accountKey))
        XCTAssertFalse(FileManager.default.fileExists(atPath: ticketURL.path))

        // A reachable server error keeps the local session so the user can retry.
        now = keys.now
        try Data("ticket".utf8).write(to: ticketURL)
        await model.startEmailSignIn(email: "logout@segue.test")
        await model.verifyEmailCode(code: "123456")
        XCTAssertTrue(model.isSignedIn)
        recorder.setFailure(.server)
        let rejected = await model.signOutFromServerAndClearLocal()
        XCTAssertEqual(rejected, .rejected)
        XCTAssertTrue(model.isSignedIn)
        XCTAssertNotNil(try credStore.loadRefreshToken(accountKey: config.accountKey))
        XCTAssertTrue(FileManager.default.fileExists(atPath: ticketURL.path))

        // Unreachable cloud, and the retry record cannot be saved: the local
        // refresh token is the only handle on the server session, so it stays.
        credStore.failPendingSave = true
        recorder.setFailure(.offline)
        let unsaved = await model.signOutFromServerAndClearLocal()
        XCTAssertEqual(unsaved, .rejected)
        XCTAssertTrue(model.isSignedIn)
        XCTAssertEqual(try credStore.loadRefreshToken(accountKey: config.accountKey), "ref-lo-1")
        XCTAssertNil(try credStore.loadPendingServerLogout(accountKey: config.accountKey))
        credStore.failPendingSave = false

        // Unreachable cloud queues the refresh token and clears the signed-in session.
        recorder.setFailure(.offline)
        let queued = await model.signOutFromServerAndClearLocal()
        XCTAssertEqual(queued, .queuedOffline)
        XCTAssertFalse(model.isSignedIn)
        XCTAssertNil(try credStore.loadRefreshToken(accountKey: config.accountKey))
        XCTAssertNotNil(try credStore.loadPendingServerLogout(accountKey: config.accountKey))
        XCTAssertFalse(FileManager.default.fileExists(atPath: ticketURL.path))

        recorder.setFailure(.none)
        let retried = await model.retryPendingServerLogout()
        XCTAssertEqual(retried, .revoked)
        XCTAssertNil(try credStore.loadPendingServerLogout(accountKey: config.accountKey))

        // A queued logout that finishes after a new sign-in must not end the
        // new session (the menu would sign out and disarm on .revoked).
        await model.startEmailSignIn(email: "logout@segue.test")
        await model.verifyEmailCode(code: "123456")
        recorder.setFailure(.offline)
        let requeued = await model.signOutFromServerAndClearLocal()
        XCTAssertEqual(requeued, .queuedOffline)
        StubURLProtocol.setHandler { _ in
            // The user signs in again while the old logout is on the wire.
            try? credStore.saveRefreshToken("ref-lo-new", accountKey: config.accountKey)
            return (200, Data(#"{"ok":true,"device_id":\#(keys.active_device_id),"revocation_seq":3}"#.utf8))
        }
        let stale = await model.retryPendingServerLogout()
        XCTAssertEqual(stale, .idle)
        XCTAssertEqual(try credStore.loadRefreshToken(accountKey: config.accountKey), "ref-lo-new")

        // A late 401 for the old token must not end the newer session either.
        let installation = "inst-stale"
        try credStore.savePendingServerLogout(
            PendingServerLogout(refreshToken: "ref-lo-new", installationId: installation),
            accountKey: config.accountKey
        )
        StubURLProtocol.setHandler { _ in
            try? credStore.saveRefreshToken("ref-lo-401", accountKey: config.accountKey)
            return (401, Data(#"{"error":{"code":"SESSION_REVOKED","message":"gone"}}"#.utf8))
        }
        let late401 = await model.retryPendingServerLogout()
        XCTAssertEqual(late401, .idle)
        XCTAssertEqual(try credStore.loadRefreshToken(accountKey: config.accountKey), "ref-lo-401")
        XCTAssertNil(try credStore.loadPendingServerLogout(accountKey: config.accountKey))

        // Nor a transport error: the old token stays queued, the new session stays.
        try credStore.savePendingServerLogout(
            PendingServerLogout(refreshToken: "ref-lo-401", installationId: installation),
            accountKey: config.accountKey
        )
        StubURLProtocol.setHandler { _ in
            try? credStore.saveRefreshToken("ref-lo-net", accountKey: config.accountKey)
            throw URLError(.notConnectedToInternet)
        }
        let lateOffline = await model.retryPendingServerLogout()
        XCTAssertEqual(lateOffline, .idle)
        XCTAssertEqual(try credStore.loadRefreshToken(accountKey: config.accountKey), "ref-lo-net")
        XCTAssertEqual(
            try credStore.loadPendingServerLogout(accountKey: config.accountKey)?.refreshToken,
            "ref-lo-401"
        )
    }

    func testDefaultSessionTimeoutsKeepFailoverShortAndResourceBudgetLong() {
        XCTAssertGreaterThanOrEqual(LiveCloudClient.requestTimeout, 5)
        XCTAssertLessThanOrEqual(LiveCloudClient.requestTimeout, 8)
        XCTAssertEqual(LiveCloudClient.resourceTimeout, 60)

        let config = CloudConfiguration(
            apiURLs: ["https://edge1.segue.test"],
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: []
        )
        let client = LiveCloudClient(configuration: config)
        defer { client.session.invalidateAndCancel() }

        let directConfig = client.session.configuration
        XCTAssertEqual(directConfig.timeoutIntervalForRequest, LiveCloudClient.requestTimeout)
        XCTAssertEqual(directConfig.timeoutIntervalForResource, LiveCloudClient.resourceTimeout)
        XCTAssertFalse(directConfig.waitsForConnectivity)

        let proxied = LiveCloudClient.makeProxiedSession(
            proxy: CloudProxyEndpoint(host: "127.0.0.1", port: 1080)
        )
        defer { proxied.invalidateAndCancel() }

        let proxiedConfig = proxied.configuration
        XCTAssertEqual(proxiedConfig.timeoutIntervalForRequest, LiveCloudClient.requestTimeout)
        XCTAssertEqual(proxiedConfig.timeoutIntervalForResource, LiveCloudClient.resourceTimeout)
        XCTAssertFalse(proxiedConfig.waitsForConnectivity)
        XCTAssertEqual(
            proxiedConfig.connectionProxyDictionary?[kCFNetworkProxiesSOCKSEnable as String] as? Int,
            1
        )
        XCTAssertEqual(
            proxiedConfig.connectionProxyDictionary?[kCFNetworkProxiesSOCKSProxy as String] as? String,
            "127.0.0.1"
        )
        XCTAssertEqual(
            proxiedConfig.connectionProxyDictionary?[kCFNetworkProxiesSOCKSPort as String] as? Int,
            1080
        )
    }

    func testDeviceListPutsThisMacFirstAndRemovesAnotherDevice() async throws {
        let config = CloudConfiguration(
            baseURL: "https://cloud.segue.test",
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: []
        )
        let credStore = InMemoryCredentialStore()
        try credStore.saveRefreshToken("refresh-1", accountKey: config.accountKey)
        let thisInstall = try credStore.loadOrCreateInstallationId(accountKey: config.accountKey)
        let tempFolder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-devices-\(UUID().uuidString)", isDirectory: true)

        final class Calls: @unchecked Sendable {
            private let lock = NSLock()
            private var items: [String] = []
            private var pcRevoked = false
            func record(_ call: String) { lock.lock(); items.append(call); lock.unlock() }
            func all() -> [String] { lock.lock(); defer { lock.unlock() }; return items }
            func revokePC() { lock.lock(); pcRevoked = true; lock.unlock() }
            func isPCRevoked() -> Bool { lock.lock(); defer { lock.unlock() }; return pcRevoked }
        }
        let calls = Calls()
        StubURLProtocol.setHandler { req in
            let path = req.url?.path ?? ""
            calls.record("\(req.httpMethod ?? "GET") \(path)")
            switch path {
            case "/api/v1/auth/refresh":
                return (200, Data(#"{"accessToken":"jwt-1","refreshToken":"refresh-2","expiresAt":4102444800}"#.utf8))
            case "/api/v1/devices/7":
                calls.revokePC()
                return (200, Data(#"{"revoked":true,"device_id":7,"newly_revoked":true,"revocation_seq":3}"#.utf8))
            case "/api/v1/me":
                let pcStatus = calls.isPCRevoked() ? "revoked" : "active"
                let json = """
                {"user":{"id":1,"email":"alice@example.com","plan":"beta","expires_at":null,"device_limit":2},
                 "devices":[
                  {"device_id":3,"name":"Old Mac","status":"revoked","platform":"macos","install_id":"old","last_seen_at":10,"created_at":1},
                  {"device_id":7,"name":"Office PC","status":"\(pcStatus)","platform":"windows","install_id":"pc","last_seen_at":20,"created_at":2},
                  {"device_id":9,"name":"This Mac","status":"active","platform":"macos","install_id":"\(thisInstall)","last_seen_at":30,"created_at":3}
                 ]}
                """
                return (200, Data(json.utf8))
            default:
                return (404, Data(#"{"error":{"code":"NOT_FOUND","message":"missing"}}"#.utf8))
            }
        }
        addTeardownBlock {
            StubURLProtocol.setHandler(nil)
            try? FileManager.default.removeItem(at: tempFolder)
        }

        let model = AccountSessionModel(
            configuration: config,
            cloudClient: LiveCloudClient(configuration: config, session: stubSession()),
            credentialStore: credStore,
            configFolder: tempFolder,
            nowProvider: { 1_767_225_600 }
        )
        await model.loadDevices()
        XCTAssertNil(model.errorMessage)
        XCTAssertEqual(model.deviceLimit, 2)
        XCTAssertEqual(model.devices?.map(\.id), [9, 7])
        XCTAssertEqual(model.devices?.map(\.isCurrent), [true, false])

        let thisMac = try XCTUnwrap(model.devices?.first)
        await model.removeDevice(thisMac)
        XCTAssertFalse(calls.all().contains { $0.hasPrefix("DELETE") })

        let pc = try XCTUnwrap(model.devices?.last)
        await model.removeDevice(pc)
        XCTAssertTrue(calls.all().contains("DELETE /api/v1/devices/7"))
        XCTAssertEqual(model.devices?.map(\.id), [9])
        XCTAssertTrue(model.isSignedIn)
        XCTAssertEqual(model.statusMessage, "已移除设备「Office PC」，空出一个设备名额。")
    }

    func testDroppedEndpointFailsOverWithinRequestTimeoutAndPreservesSession() async throws {
        let dir = vectorsDir()
        let bootData = try Data(contentsOf: dir.appendingPathComponent("bootstrap.json"))
        let keysData = try Data(contentsOf: dir.appendingPathComponent("keys.json"))
        let keys = try JSONDecoder().decode(KeysFixture.self, from: keysData)

        let dropped = try BlackholeTCPServer()
        dropped.start()
        let silentProxy = try BlackholeTCPServer()
        silentProxy.start()
        let working = try LoopbackCloudHTTPServer { path in
            if path == "/api/v1/auth/refresh" {
                let json = """
                {"accessToken":"jwt-after-failover","refreshToken":"refresh-after-failover","expiresAt":\(keys.now + 3600)}
                """
                return LoopbackHTTPReply(status: 200, body: Data(json.utf8))
            }
            if path == "/api/v1/bootstrap" {
                return LoopbackHTTPReply(status: 200, body: bootData)
            }
            if path == "/api/v1/me" {
                let json = """
                {"user":{"id":1,"email":"alice@example.com","plan":"beta","expires_at":null,"device_limit":2},"devices":[]}
                """
                return LoopbackHTTPReply(status: 200, body: Data(json.utf8))
            }
            return LoopbackHTTPReply(
                status: 404,
                body: Data(#"{"error":{"code":"NOT_FOUND","message":"missing"}}"#.utf8)
            )
        }
        working.start()

        let tempFolder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-drop-failover-\(UUID().uuidString)", isDirectory: true)
        let config = CloudConfiguration(
            apiURLs: [
                "http://127.0.0.1:\(dropped.port)",
                "http://127.0.0.1:\(working.port)",
            ],
            catalogPublicKeys: keys.catalog_public_keys,
            policyPublicKeys: keys.policy_public_keys,
            ticketPublicKeys: keys.ticket_public_keys,
            allowInsecureLoopback: true
        )
        let requestTimeout: TimeInterval = 0.5
        let resourceTimeout: TimeInterval = 6.0
        let client = LiveCloudClient(
            configuration: config,
            requestTimeout: requestTimeout,
            resourceTimeout: resourceTimeout
        )
        addTeardownBlock {
            StubURLProtocol.setHandler(nil)
            client.session.invalidateAndCancel()
            dropped.stop()
            silentProxy.stop()
            working.stop()
            try? FileManager.default.removeItem(at: tempFolder)
        }

        let credStore = InMemoryCredentialStore()
        try credStore.saveRefreshToken("refresh-before-failover", accountKey: config.accountKey)

        let model = AccountSessionModel(
            configuration: config,
            cloudClient: client,
            credentialStore: credStore,
            helper: nil,
            configFolder: tempFolder,
            nowProvider: { keys.now }
        )

        let start = ProcessInfo.processInfo.systemUptime
        let synced = await model.syncBootstrap()
        let elapsed = ProcessInfo.processInfo.systemUptime - start

        XCTAssertTrue(synced)
        XCTAssertTrue(model.isSignedIn)
        XCTAssertEqual(
            try credStore.loadRefreshToken(accountKey: config.accountKey),
            "refresh-after-failover"
        )
        // Entry 1 timed out at requestTimeout (~0.5 s, well under the 6 s resourceTimeout),
        // then preferredBaseIndex skipped Entry 1 on the follow-up /api/v1/bootstrap fetch.
        XCTAssertGreaterThanOrEqual(elapsed, 0.35)
        XCTAssertLessThan(elapsed, 3.0)
        XCTAssertEqual(dropped.acceptedCount(), 1)
        XCTAssertEqual(working.recordedPaths(), ["/api/v1/auth/refresh", "/api/v1/bootstrap"])

        // A blackholed tunnel SOCKS proxy must also time out at requestTimeout and fall back to direct.
        // Use a non-loopback target URL so CFNetwork routes through the SOCKS listener rather than bypassing localhost.
        StubURLProtocol.setHandler { req in
            XCTAssertEqual(req.url?.host, "edge1.segue.test")
            let json = """
            {"user":{"id":1,"email":"alice@example.com","plan":"beta","expires_at":null,"device_limit":2},"devices":[]}
            """
            return (200, Data(json.utf8))
        }
        let proxyClient = LiveCloudClient(
            configuration: CloudConfiguration(
                apiURLs: ["https://edge1.segue.test"],
                catalogPublicKeys: [],
                policyPublicKeys: [],
                ticketPublicKeys: []
            ),
            session: stubSession(),
            requestTimeout: requestTimeout,
            resourceTimeout: resourceTimeout
        )
        defer { proxyClient.setTunnelProxy(nil) }
        proxyClient.setTunnelProxy(CloudProxyEndpoint(host: "127.0.0.1", port: Int(silentProxy.port)))

        let proxyStart = ProcessInfo.processInfo.systemUptime
        let me = try await proxyClient.fetchMe(accessToken: "jwt-after-failover")
        let proxyElapsed = ProcessInfo.processInfo.systemUptime - proxyStart

        XCTAssertEqual(me.user.email, "alice@example.com")
        XCTAssertGreaterThanOrEqual(proxyElapsed, 0.35)
        XCTAssertLessThan(proxyElapsed, 3.0)
        XCTAssertEqual(silentProxy.acceptedCount(), 1)
    }

    func testSlowButAliveEndpointSucceedsPastRequestTimeoutWithinResourceBudget() async throws {
        let dir = vectorsDir()
        let bootData = try Data(contentsOf: dir.appendingPathComponent("bootstrap.json"))

        // 24 chunks * 45 ms = 1.08 s total transfer (> 2x the 0.5 s requestTimeout),
        // while each chunk arrives well inside the 0.5 s idle window.
        let slowAlive = try LoopbackCloudHTTPServer { _ in
            LoopbackHTTPReply(
                status: 200,
                body: bootData,
                chunkCount: 24,
                interChunkDelay: 0.045
            )
        }
        slowAlive.start()

        let config = CloudConfiguration(
            apiURLs: ["http://127.0.0.1:\(slowAlive.port)"],
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: [],
            allowInsecureLoopback: true
        )
        let client = LiveCloudClient(
            configuration: config,
            requestTimeout: 0.5,
            resourceTimeout: 6.0
        )

        // Also verify the upper ceiling: an active trickle that exceeds resourceTimeout
        // is still bounded by resourceTimeout.
        let runaway = try LoopbackCloudHTTPServer { _ in
            LoopbackHTTPReply(
                status: 200,
                body: bootData,
                chunkCount: 40,
                interChunkDelay: 0.045
            )
        }
        runaway.start()
        let cappedConfig = CloudConfiguration(
            apiURLs: ["http://127.0.0.1:\(runaway.port)"],
            catalogPublicKeys: [],
            policyPublicKeys: [],
            ticketPublicKeys: [],
            allowInsecureLoopback: true
        )
        let cappedClient = LiveCloudClient(
            configuration: cappedConfig,
            requestTimeout: 0.5,
            resourceTimeout: 0.8
        )
        addTeardownBlock {
            client.session.invalidateAndCancel()
            cappedClient.session.invalidateAndCancel()
            slowAlive.stop()
            runaway.stop()
        }

        let start = ProcessInfo.processInfo.systemUptime
        let (bootstrap, _) = try await client.fetchBootstrap(accessToken: "jwt-slow-ok")
        let elapsed = ProcessInfo.processInfo.systemUptime - start

        XCTAssertEqual(bootstrap.revision, 12)
        XCTAssertGreaterThan(elapsed, 0.9, "response outlived the 0.5 s requestTimeout")
        XCTAssertLessThan(elapsed, 5.0)

        let capStart = ProcessInfo.processInfo.systemUptime
        do {
            _ = try await cappedClient.fetchBootstrap(accessToken: "jwt-too-slow")
            XCTFail("Expected transfer exceeding resourceTimeout to fail")
        } catch let err as CloudAPIError {
            XCTAssertEqual(err, .transport)
        }
        let capElapsed = ProcessInfo.processInfo.systemUptime - capStart
        XCTAssertLessThan(capElapsed, 2.5)
    }
}

private final class ProxiedStubURLProtocol: URLProtocol {
    typealias Handler = (URLRequest) throws -> (Int, Data)
    private static let gate = NSLock()
    private static var handler: Handler?

    static func setHandler(_ handler: Handler?) {
        gate.lock()
        self.handler = handler
        gate.unlock()
    }

    private static func currentHandler() -> Handler? {
        gate.lock()
        defer { gate.unlock() }
        return handler
    }

    override class func canInit(with _: URLRequest) -> Bool { true }
    override class func canInit(with _: URLSessionTask) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.currentHandler() else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (status, data) = try handler(request)
            guard let url = request.url,
                  let response = HTTPURLResponse(
                      url: url,
                      statusCode: status,
                      httpVersion: "HTTP/1.1",
                      headerFields: ["Content-Type": "application/json"]
                  )
            else {
                client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

private func proxiedStubSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [ProxiedStubURLProtocol.self]
    config.connectionProxyDictionary = [:]
    config.requestCachePolicy = .reloadIgnoringLocalCacheData
    config.urlCache = nil
    config.httpCookieStorage = nil
    return URLSession(configuration: config)
}

private final class MutableClock: @unchecked Sendable {
    private let lock = NSLock()
    private var now: UInt64

    init(now: UInt64) {
        self.now = now
    }

    func get() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return now
    }

    func set(_ val: UInt64) {
        lock.lock()
        now = val
        lock.unlock()
    }
}

/// The in-memory store, with a switch that makes saving the queued logout
/// fail (a Keychain write error).
final class PendingSaveFailingStore: CloudCredentialStore, @unchecked Sendable {
    private let inner = InMemoryCredentialStore()
    var failPendingSave = false

    func loadRefreshToken(accountKey: String) throws -> String? { try inner.loadRefreshToken(accountKey: accountKey) }
    func saveRefreshToken(_ token: String, accountKey: String) throws {
        try inner.saveRefreshToken(token, accountKey: accountKey)
    }
    func deleteRefreshToken(accountKey: String) throws { try inner.deleteRefreshToken(accountKey: accountKey) }
    func loadOrCreateInstallationId(accountKey: String) throws -> String {
        try inner.loadOrCreateInstallationId(accountKey: accountKey)
    }
    func loadPendingServerLogout(accountKey: String) throws -> PendingServerLogout? {
        try inner.loadPendingServerLogout(accountKey: accountKey)
    }
    func savePendingServerLogout(_ pending: PendingServerLogout, accountKey: String) throws {
        if failPendingSave { throw CocoaError(.fileWriteUnknown) }
        try inner.savePendingServerLogout(pending, accountKey: accountKey)
    }
    func deletePendingServerLogout(accountKey: String) throws {
        try inner.deletePendingServerLogout(accountKey: accountKey)
    }
}

private func bindLoopbackListener() throws -> (fd: Int32, port: UInt16) {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    var reuse: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
    address.sin_port = 0
    let bound = withUnsafePointer(to: &address) { pointer -> Int32 in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0, Darwin.listen(fd, 8) == 0 else {
        let code = errno
        _ = Darwin.close(fd)
        throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
    }
    var name = sockaddr_in()
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &name) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &length)
        }
    }
    return (fd, UInt16(bigEndian: name.sin_port))
}

/// Accepts TCP connections on 127.0.0.1 and never sends a byte, simulating
/// a firewall blackhole after connect / before first response byte.
private final class BlackholeTCPServer: @unchecked Sendable {
    private let fd: Int32
    let port: UInt16
    private let lock = NSLock()
    private let done = DispatchSemaphore(value: 0)
    private var heldClients: [Int32] = []
    private var stopped = false

    init() throws {
        let bound = try bindLoopbackListener()
        self.fd = bound.fd
        self.port = bound.port
    }

    func start() {
        let thread = Thread { [weak self] in
            self?.acceptLoop()
        }
        thread.name = "cloud-blackhole-stub"
        thread.start()
    }

    func acceptedCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return heldClients.count
    }

    func stop() {
        let clientsToClose: [Int32]
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        clientsToClose = heldClients
        heldClients.removeAll()
        lock.unlock()

        _ = Darwin.close(fd)
        for client in clientsToClose {
            _ = Darwin.close(client)
        }
        _ = done.wait(timeout: .now() + 2)
    }

    private func acceptLoop() {
        defer { done.signal() }
        while true {
            let client = Darwin.accept(fd, nil, nil)
            guard client >= 0 else { break }
            var one: Int32 = 1
            _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            lock.lock()
            if stopped {
                lock.unlock()
                _ = Darwin.close(client)
                break
            }
            heldClients.append(client)
            lock.unlock()
        }
    }
}

private struct LoopbackHTTPReply: Sendable {
    var status: Int
    var body: Data
    var chunkCount: Int
    var interChunkDelay: TimeInterval

    init(
        status: Int,
        body: Data,
        chunkCount: Int = 1,
        interChunkDelay: TimeInterval = 0
    ) {
        self.status = status
        self.body = body
        self.chunkCount = max(1, chunkCount)
        self.interChunkDelay = interChunkDelay
    }
}

/// Minimal loopback HTTP/1.1 server that can stream responses in timed chunks.
private final class LoopbackCloudHTTPServer: @unchecked Sendable {
    private let fd: Int32
    let port: UInt16
    private let handler: @Sendable (String) -> LoopbackHTTPReply
    private let lock = NSLock()
    private let done = DispatchSemaphore(value: 0)
    private var paths: [String] = []
    private var stopped = false

    init(handler: @escaping @Sendable (String) -> LoopbackHTTPReply) throws {
        let bound = try bindLoopbackListener()
        self.fd = bound.fd
        self.port = bound.port
        self.handler = handler
    }

    func start() {
        let thread = Thread { [weak self] in
            self?.serveLoop()
        }
        thread.name = "cloud-http-stub"
        thread.start()
    }

    func recordedPaths() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return paths
    }

    func stop() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        lock.unlock()

        _ = Darwin.close(fd)
        _ = done.wait(timeout: .now() + 2)
    }

    private func serveLoop() {
        defer { done.signal() }
        while true {
            let client = Darwin.accept(fd, nil, nil)
            guard client >= 0 else { break }
            answer(client)
        }
    }

    private func answer(_ client: Int32) {
        defer { _ = Darwin.close(client) }
        var one: Int32 = 1
        _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 2, tv_usec: 0)
        _ = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var head = ""
        var buffer = [UInt8](repeating: 0, count: 1024)
        while !head.contains("\r\n\r\n") {
            let got = recv(client, &buffer, buffer.count, 0)
            guard got > 0 else { return }
            head += String(bytes: buffer[0..<got], encoding: .utf8) ?? ""
        }
        let firstLine = head.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? ""
        let parts = firstLine.split(separator: " ")
        let path = parts.count >= 2 ? String(parts[1]) : ""

        lock.lock()
        paths.append(path)
        lock.unlock()

        let reply = handler(path)
        let reason = reply.status == 200 ? "OK" : "Error"
        let header = "HTTP/1.1 \(reply.status) \(reason)\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: \(reply.body.count)\r\n" +
            "Connection: close\r\n\r\n"
        guard writeAll(client, Array(header.utf8)) else { return }

        let bodyBytes = Array(reply.body)
        guard !bodyBytes.isEmpty else { return }
        let slices = min(reply.chunkCount, bodyBytes.count)
        for idx in 0..<slices {
            if reply.interChunkDelay > 0 {
                Thread.sleep(forTimeInterval: reply.interChunkDelay)
            }
            let startOffset = (bodyBytes.count * idx) / slices
            let endOffset = (bodyBytes.count * (idx + 1)) / slices
            if startOffset < endOffset {
                if !writeAll(client, Array(bodyBytes[startOffset..<endOffset])) {
                    return
                }
            }
        }
        _ = Darwin.shutdown(client, SHUT_WR)
    }

    private func writeAll(_ client: Int32, _ bytes: [UInt8]) -> Bool {
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return true }
            var sent = 0
            while sent < raw.count {
                let wrote = Darwin.send(client, base.advanced(by: sent), raw.count - sent, 0)
                if wrote <= 0 {
                    return false
                }
                sent += wrote
            }
            return true
        }
    }
}
