import CryptoKit
import Foundation
import SegueAILayer
import XCTest

@testable import SegueKit

final class BootstrapAdmissionTests: XCTestCase {
    private struct KeysFixture: Decodable {
        var catalog_public_keys: [CloudTrustedKey]
        var policy_public_keys: [CloudTrustedKey]
        var ticket_public_keys: [CloudTrustedKey]
        var now: UInt64
        var revoked_device_id: UInt64
        var active_device_id: UInt64
        var account_id: UInt64
    }

    private func vectorsDir() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // SegueKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent() // apps
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("crates/segue-client/vectors/cloud", isDirectory: true)
    }

    private func loadWorkerFixtures() throws -> (BootstrapResponse, KeysFixture, CloudConfiguration) {
        let dir = vectorsDir()
        let bootData = try Data(contentsOf: dir.appendingPathComponent("bootstrap.json"))
        let keysData = try Data(contentsOf: dir.appendingPathComponent("keys.json"))
        let bootstrap = try JSONDecoder().decode(BootstrapResponse.self, from: bootData)
        let keys = try JSONDecoder().decode(KeysFixture.self, from: keysData)
        let config = CloudConfiguration(
            baseURL: "https://cloud.segue.test",
            catalogPublicKeys: keys.catalog_public_keys,
            policyPublicKeys: keys.policy_public_keys,
            ticketPublicKeys: keys.ticket_public_keys
        )
        return (bootstrap, keys, config)
    }

    func testRule9RefusesADirectRuleCoveringAnAIName() throws {
        let lock = try AILockList().merging(suffixes: ["claude.ai"], cidrs: ["160.79.104.0/23"])
        let direct: ([String: Any]) -> [String: Any] = { matcher in
            matcher.merging(["action": ["type": "direct"]]) { a, _ in a }
        }
        for matcher in [["domain_suffix": "api.claude.ai"], ["domain_suffix": "ai"], ["ip_cidr": "160.79.105.0/24"]] {
            XCTAssertThrowsError(try BootstrapAdmission.checkDirectRules([direct(matcher)], aiLock: lock)) {
                guard case .directRuleCoversAI = $0 as? BootstrapAdmissionError else {
                    return XCTFail("\(matcher): \($0)")
                }
            }
        }
        XCTAssertNoThrow(try BootstrapAdmission.checkDirectRules([direct(["domain_suffix": "example.com"])], aiLock: lock))
        // A proxy rule to an AI name is fine; only direct is refused.
        XCTAssertNoThrow(try BootstrapAdmission.checkDirectRules(
            [["domain_suffix": "claude.ai", "action": ["type": "proxy", "outbound": "ai"]]], aiLock: lock))
    }

    func testAdmitsRealWorkerBootstrapFixturesAndPreparesTunKernelConfig() throws {
        let (bootstrap, keys, config) = try loadWorkerFixtures()
        let admitted = try BootstrapAdmission.admitAndPrepare(
            response: bootstrap,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: BootstrapFloorsState(),
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )

        XCTAssertEqual(admitted.catalogRevision, 12)
        XCTAssertEqual(admitted.policyVersion, 1)
        XCTAssertEqual(admitted.ticketNotAfter, bootstrap.notAfter)
        XCTAssertEqual(admitted.deviceTicket, bootstrap.ticket)
        XCTAssertTrue(admitted.aiLockExtraText.contains("suffix anthropic.com\n"))
        XCTAssertTrue(admitted.aiLockExtraText.contains("suffix claude.ai\n"))
        XCTAssertTrue(admitted.aiLockExtraText.contains("cidr 160.79.104.0/23\n"))

        let kernelObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(admitted.kernelConfigJSON.utf8)) as? [String: Any]
        )
        XCTAssertEqual(kernelObj["listen"] as? String, "127.0.0.1:1080")
        XCTAssertNotNil(kernelObj["tun"] as? [String: Any])
        let policyObj = try XCTUnwrap(kernelObj["policy"] as? [String: Any])
        XCTAssertEqual(policyObj["ai_route"] as? String, "ai")
        XCTAssertEqual(policyObj["bundle"] as? String, "policy.bundle")
        let exits = try XCTUnwrap(kernelObj["exits"] as? [[String: Any]])
        XCTAssertEqual(exits.first?["name"] as? String, "la-1")
        XCTAssertEqual(exits.first?["fallbacks"] as? [String], ["la-1#1", "la-1#2"], "the worker's three-carrier node")

        // Installs cleanly into user config folder with device.ticket mode 0600.
        let tempFolder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-boot-install-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: tempFolder) }
        let store = BootstrapStateStore(configFolder: tempFolder)
        try BootstrapAdmission.installToUserFolder(admitted, configFolder: tempFolder, stateStore: store)

        let ticketURL = tempFolder.appendingPathComponent("device.ticket")
        let attrs = try FileManager.default.attributesOfItem(atPath: ticketURL.path)
        let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        XCTAssertEqual(mode & 0o777, 0o600)
        XCTAssertEqual(try String(contentsOf: ticketURL, encoding: .utf8), bootstrap.ticket)

        let reloadedState = try store.load()
        XCTAssertEqual(reloadedState, admitted.nextState)

        // Same bootstrap at same state is idempotent.
        _ = try BootstrapAdmission.admitAndPrepare(
            response: bootstrap,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: reloadedState,
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )
    }

    /// The account model writes artifacts, hands the bundle to the helper,
    /// and only then advances the floors. `saveState: false` must leave the
    /// disk state untouched so a failed helper install cannot split-brain.
    func testInstallWithoutSaveLeavesTheFloorsOnDiskAlone() throws {
        let (bootstrap, keys, config) = try loadWorkerFixtures()
        let admitted = try BootstrapAdmission.admitAndPrepare(
            response: bootstrap,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: BootstrapFloorsState(),
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )
        let tempFolder = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-boot-nosave-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: tempFolder) }
        let store = BootstrapStateStore(configFolder: tempFolder)

        try BootstrapAdmission.installToUserFolder(
            admitted,
            configFolder: tempFolder,
            stateStore: store,
            saveState: false
        )
        // Artifacts are on disk...
        XCTAssertTrue(FileManager.default.fileExists(
            atPath: tempFolder.appendingPathComponent("device.ticket").path
        ))
        // ...but the floors did not move: a missing file loads the empty state.
        XCTAssertEqual(try store.load(), BootstrapFloorsState())

        // The caller records the floors itself once the helper accepts.
        try store.save(admitted.nextState)
        XCTAssertEqual(try store.load(), admitted.nextState)
    }

    func testRejectsTamperedSignatureWrongDeviceClockSkewAndRollback() throws {
        let (bootstrap, keys, config) = try loadWorkerFixtures()

        // Wrong expected device_id -> wrongDevice.
        XCTAssertThrowsError(try BootstrapAdmission.admitAndPrepare(
            response: bootstrap,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: BootstrapFloorsState(),
            expectedDeviceId: keys.revoked_device_id,
            nowUnix: keys.now
        )) { err in
            XCTAssertEqual(err as? BootstrapAdmissionError, .wrongDevice)
        }

        // Tampered policy signature -> badSignature.
        var badSig = bootstrap
        var sigData = Data(base64Encoded: badSig.policy.sig)!
        sigData[0] ^= 0x01
        badSig.policy.sig = sigData.base64EncodedString()
        XCTAssertThrowsError(try BootstrapAdmission.admitAndPrepare(
            response: badSig,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: BootstrapFloorsState(),
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )) { err in
            XCTAssertEqual(err as? BootstrapAdmissionError, .badSignature)
        }

        // Clock skew: device clock lags behind server time / previous server time -> expired.
        let skewedState = BootstrapFloorsState(lastServerTime: bootstrap.notAfter + 10)
        XCTAssertThrowsError(try BootstrapAdmission.admitAndPrepare(
            response: bootstrap,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: skewedState,
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )) { err in
            XCTAssertEqual(err as? BootstrapAdmissionError, .expired)
        }

        // Rollback: catalog floor ahead of response revision -> rollback.
        let higherCatalogFloor = BootstrapFloorsState(
            catalogFloor: SequenceFloorRecord(sequence: 99, digest: "abc")
        )
        XCTAssertThrowsError(try BootstrapAdmission.admitAndPrepare(
            response: bootstrap,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: higherCatalogFloor,
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )) { err in
            XCTAssertEqual(err as? BootstrapAdmissionError, .rollback)
        }

        // Same revision with different digest -> digestConflict.
        let conflictCatalogFloor = BootstrapFloorsState(
            catalogFloor: SequenceFloorRecord(sequence: 12, digest: "different-digest")
        )
        XCTAssertThrowsError(try BootstrapAdmission.admitAndPrepare(
            response: bootstrap,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: conflictCatalogFloor,
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )) { err in
            XCTAssertEqual(err as? BootstrapAdmissionError, .digestConflict)
        }
    }

    func testFallbackCarriersStayOnTheNodeExitInOrder() throws {
        let enc: ([String: Any]) throws -> Data = {
            try JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys])
        }
        let node = AdmittedCatalogNode(
            id: 7, name: "la-1", region: "us", relay: "198.51.100.4:7443", egressGroup: "us-west",
            outboundJSON: try enc(["protocol": "vless", "settings": ["address": "203.0.113.10", "port": 443]]),
            fallbackJSON: [
                try enc(["protocol": "hysteria", "settings": ["address": "203.0.113.10", "port": 443]]),
                try enc(["protocol": "vless", "settings": ["address": "203.0.113.10", "port": 8443]]),
            ]
        )
        let text = try BootstrapAdmission.prepareKernelConfig(
            listen: "127.0.0.1:1080", dnsListen: "127.0.0.1:5353", dnsDomestic: ["223.5.5.5:53"],
            aiRoute: "ai", nodes: [node], policyPublicKeys: [CloudTrustedKey(keyId: 1, publicKey: "AQIDBA==")]
        )
        let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let exits = try XCTUnwrap(doc["exits"] as? [[String: Any]])
        XCTAssertEqual(exits.count, 1, "one exit per node, not per carrier")
        XCTAssertEqual(exits[0]["carrier"] as? String, "la-1")
        XCTAssertEqual(exits[0]["fallbacks"] as? [String], ["la-1#1", "la-1#2"])
        let outbounds = try XCTUnwrap(doc["outbounds"] as? [String: [String: Any]])
        XCTAssertEqual(outbounds["la-1#1"]?["protocol"] as? String, "hysteria")
        XCTAssertEqual((outbounds["la-1#2"]?["settings"] as? [String: Any])?["port"] as? Int, 8443)
    }

    func testRejectsPrivateIPAndTrustBypassInCatalog() throws {
        let (baseBootstrap, keys, baseConfig) = try loadWorkerFixtures()
        let signingKey = Curve25519.Signing.PrivateKey()
        let pubB64 = signingKey.publicKey.rawRepresentation.base64EncodedString()
        let config = CloudConfiguration(
            baseURL: "https://cloud.segue.test",
            catalogPublicKeys: [CloudTrustedKey(keyId: 1, publicKey: pubB64)],
            policyPublicKeys: baseConfig.policyPublicKeys,
            ticketPublicKeys: baseConfig.ticketPublicKeys
        )

        func signedCatalog(outbound: [String: Any]) throws -> SignedEnvelopeDTO {
            let doc: [String: Any] = [
                "schemaVersion": 1,
                "revision": 13,
                "issued_at": keys.now - 10,
                "expires_at": keys.now + 3600,
                "ai_route": "ai",
                "nodes": [[
                    "id": 7,
                    "node_id": 7,
                    "name": "la-1",
                    "region": "us",
                    "relay": "198.51.100.4:7443",
                    "outbound": outbound,
                    "roles": ["overseas"],
                ]],
            ]
            let bodyData = try JSONSerialization.data(
                withJSONObject: doc,
                options: [.sortedKeys, .withoutEscapingSlashes]
            )
            var toSign = Data("segue-catalog-v1\0".utf8)
            toSign.append(bodyData)
            let sig = try signingKey.signature(for: toSign)
            return SignedEnvelopeDTO(
                keyId: 1,
                body: bodyData.base64EncodedString(),
                sig: sig.base64EncodedString()
            )
        }

        var privateIPBoot = baseBootstrap
        privateIPBoot.catalog = try signedCatalog(outbound: [
            "protocol": "vless",
            "settings": ["address": "10.0.0.5", "port": 443],
        ])
        XCTAssertThrowsError(try BootstrapAdmission.admitAndPrepare(
            response: privateIPBoot,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: BootstrapFloorsState(),
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )) { err in
            XCTAssertEqual(err as? BootstrapAdmissionError, .nonPublicIP)
        }

        var trustBypassBoot = baseBootstrap
        trustBypassBoot.catalog = try signedCatalog(outbound: [
            "protocol": "vless",
            "settings": ["address": "203.0.113.10", "port": 443],
            "allowInsecure": true,
        ])
        XCTAssertThrowsError(try BootstrapAdmission.admitAndPrepare(
            response: trustBypassBoot,
            serverDateHeaderUnix: keys.now,
            configuration: config,
            previousState: BootstrapFloorsState(),
            expectedDeviceId: keys.active_device_id,
            nowUnix: keys.now
        )) { err in
            XCTAssertEqual(err as? BootstrapAdmissionError, .untrustedOutbound)
        }
    }
}
