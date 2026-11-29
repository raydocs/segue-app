import Foundation
import XCTest

@testable import SegueKit

@MainActor
final class CloudClientTests: XCTestCase {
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
        await sessionModel.verifyEmailCode(code: "123456")

        XCTAssertTrue(sessionModel.isSignedIn)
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
