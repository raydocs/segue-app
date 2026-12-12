import XCTest

@testable import SegueKit

final class KernelStatusDecodingTests: XCTestCase {
    func testConnectedFixture() throws {
        let status = try Fixtures.status("status-connected")
        XCTAssertEqual(status.state, .connected)
        XCTAssertEqual(status.posture, .connected)
        XCTAssertEqual(status.exitChoice, "ny")
        XCTAssertEqual(status.currentExit, "ny")
        XCTAssertEqual(status.exits, ["la", "ny"])
        XCTAssertFalse(status.revoked)
        XCTAssertEqual(status.controlRefused, [ControlRefusal(exit: "la", code: 1)])
        XCTAssertEqual(status.policy.source, .signed)
        XCTAssertTrue(status.policy.valid)
        XCTAssertEqual(status.policy.version, 7)
        XCTAssertEqual(status.policy.expiresAt, 1_893_456_000)
        XCTAssertEqual(status.policy.highWater, 7)
        XCTAssertEqual(status.tun.interfaceName, "utun4")
        XCTAssertEqual(status.tun.routes, .installed)
        XCTAssertTrue(status.showsConnected)
        XCTAssertEqual(status.statusLine, "已连接。请重新连接或更新 Segue。")

        var quiet = status
        quiet.controlRefused = []
        XCTAssertEqual(quiet.statusLine, "已连接。")
        quiet.tun.routes = .absent
        XCTAssertFalse(quiet.showsConnected)
        XCTAssertEqual(quiet.statusLine, "隧道尚未建立。")
    }

    func testConnectedLiveExitQualityFixture() throws {
        let status = try Fixtures.status("status-connected-live-exits")
        XCTAssertEqual(status.state, .connected)
        XCTAssertEqual(status.exitChoice, "auto")
        XCTAssertEqual(status.currentExit, "us-west")
        XCTAssertEqual(status.exits, ["us-west", "jp-tokyo", "sg-edge"])
        XCTAssertEqual(status.exitDetails.count, 3)
        XCTAssertEqual(status.exitDetails[0].name, "us-west")
        XCTAssertEqual(status.exitDetails[0].quality?.srttMs, 142)
        XCTAssertEqual(status.exitDetails[0].quality?.loss, 0.0)
        XCTAssertEqual(status.exitDetails[0].quality?.stalls, 0)
        XCTAssertEqual(status.exitDetails[1].name, "jp-tokyo")
        XCTAssertEqual(status.exitDetails[1].quality?.srttMs, 68)
        XCTAssertNil(status.exitDetails[2].quality?.srttMs)
        XCTAssertEqual(status.exitDetails[2].quality?.stalls, 1)

        // Round-trip through JSON retains quality objects.
        let encoded = try JSONEncoder().encode(status)
        let decoded = try JSONDecoder().decode(KernelStatus.self, from: encoded)
        XCTAssertEqual(decoded, status)
    }

    func testPartialQualityDoesNotInventHealthySamplesOrDropTheExit() throws {
        let data = Data(#"""
        ["legacy",
         {"name":"waiting","quality":{"srtt_ms":null,"loss":0,"stalls":0}},
         {"name":"partial","quality":{"srtt_ms":42,"loss":1.5},"carrier":{"rung":1}},
         {"name":"replay","quality":{"loss":0.0001,"stalls":3}}]
        """#.utf8)
        let exits = try JSONDecoder().decode([KernelExitInfo].self, from: data)
        XCTAssertEqual(exits.map(\.name), ["legacy", "waiting", "partial", "replay"])
        XCTAssertNil(exits[0].quality)
        XCTAssertEqual(exits[1].quality?.measured, false)
        XCTAssertNil(exits[1].quality?.replayText)
        XCTAssertEqual(exits[2].quality?.srttMs, 42)
        XCTAssertNil(exits[2].quality?.loss)
        XCTAssertNil(exits[2].quality?.stalls)
        XCTAssertNil(exits[2].carrier)
        XCTAssertEqual(exits[3].quality?.replayText, "<0.1%")
    }

    func testReconnectingFixture() throws {
        let status = try Fixtures.status("status-reconnecting")
        XCTAssertEqual(status.state, .reconnecting)
        XCTAssertEqual(status.posture, .connecting)
        XCTAssertEqual(status.exitChoice, "auto")
        XCTAssertEqual(status.currentExit, "la")
        XCTAssertEqual(status.policy.source, .inline)
        XCTAssertNil(status.policy.version)
        XCTAssertNil(status.policy.expiresAt)
        XCTAssertEqual(status.policy.highWater, 0)
        XCTAssertNil(status.tun.interfaceName)
        XCTAssertEqual(status.tun.routes, .absent)
        XCTAssertFalse(status.showsConnected)
        XCTAssertEqual(status.statusLine, "正在重新连接。")

        var withTun = status
        withTun.tun = TunState(interfaceName: "utun4", routes: .installed)
        XCTAssertFalse(withTun.showsConnected)
    }

    func testDisconnectedFixture() throws {
        let status = try Fixtures.status("status-disconnected")
        XCTAssertEqual(status.state, .disconnected)
        XCTAssertNil(status.currentExit)
        XCTAssertTrue(status.revoked)
        XCTAssertFalse(status.policy.valid)
        XCTAssertEqual(status.policy.highWater, 4)
        XCTAssertEqual(status.statusLine, "此设备已被撤销。")
        XCTAssertFalse(status.showsConnected)

        var clear = status
        clear.revoked = false
        XCTAssertEqual(clear.statusLine, "未连接。")
    }

    func testErrorBodyFixture() throws {
        let body = try JSONDecoder().decode(KernelErrorBody.self, from: Fixtures.data(named: "error-bad-token"))
        XCTAssertEqual(body.error, "bad token")
    }

    func testTokenFileFixture() throws {
        let url = try fixtureURL("token-file")
        let creds = try ControlCredentials.load(from: url)
        XCTAssertEqual(creds.port, 9277)
        XCTAssertEqual(creds.token, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    }

    func testUnknownStateFails() throws {
        var text = String(decoding: try Fixtures.data(named: "status-connected"), as: UTF8.self)
        text = text.replacingOccurrences(of: "\"connected\"", with: "\"potato\"")
        XCTAssertThrowsError(try JSONDecoder().decode(KernelStatus.self, from: Data(text.utf8)))
    }

    func testMissingTunFails() throws {
        var object = try JSONSerialization.jsonObject(with: Fixtures.data(named: "status-connected")) as! [String: Any]
        object.removeValue(forKey: "tun")
        let data = try JSONSerialization.data(withJSONObject: object)
        XCTAssertThrowsError(try JSONDecoder().decode(KernelStatus.self, from: data))
    }

    func testStructuredCoreExitsWithQualityDecodeCleanly() throws {
        let json = #"""
        {
          "state": "connected",
          "posture": "connected",
          "exit_choice": "auto",
          "current_exit": "la-1",
          "exits": [
            {"name": "la-1", "quality": {"srtt_ms": 42, "loss": 0.0, "stalls": 0}},
            {"name": "tyo-1", "quality": {"srtt_ms": null, "loss": 0.125, "stalls": 2}}
          ],
          "revoked": false,
          "control_refused": [],
          "policy": {
            "source": "signed",
            "valid": true,
            "version": 3,
            "expires_at": 1893456000,
            "high_water": 3
          },
          "tun": {
            "interface": "utun6",
            "routes": "installed"
          }
        }
        """#
        let status = try JSONDecoder().decode(KernelStatus.self, from: Data(json.utf8))
        XCTAssertEqual(status.exits, ["la-1", "tyo-1"])
        XCTAssertEqual(status.exitDetails.count, 2)
        XCTAssertEqual(status.exitDetails[0].name, "la-1")
        XCTAssertEqual(status.exitDetails[0].quality?.srttMs, 42)
        XCTAssertEqual(status.exitDetails[1].name, "tyo-1")
        XCTAssertNil(status.exitDetails[1].quality?.srttMs)
        XCTAssertEqual(status.exitDetails[1].quality?.stalls, 2)
        XCTAssertTrue(status.showsConnected)

        let roundTripped = try JSONDecoder().decode(
            KernelStatus.self,
            from: JSONEncoder().encode(status)
        )
        XCTAssertEqual(roundTripped, status)
    }

    func testStatusWithMovesAndWarmPoolFieldsDecodesCleanly() throws {
        let json = #"""
        {
          "state": "connected",
          "posture": "connected",
          "exit_choice": "auto",
          "current_exit": "la-1",
          "exits": [
            {"name": "la-1", "quality": {"srtt_ms": 28, "loss": 0.0, "stalls": 0}}
          ],
          "revoked": false,
          "control_refused": [],
          "policy": {
            "source": "signed",
            "valid": true,
            "version": 4,
            "expires_at": 1893456000,
            "high_water": 4
          },
          "tun": {
            "interface": "utun6",
            "routes": "installed"
          },
          "moves": {
            "stall": 0,
            "hold": 0,
            "relay_stall": 0,
            "closed": 0,
            "io": 0,
            "reject": 0,
            "attach": 0,
            "slow_path": 1,
            "swaps": 0,
            "promotions": 0,
            "resumes": 1
          },
          "warm_pool": {
            "hits": 3,
            "misses": 1,
            "parked": 4,
            "expired": 0,
            "replenish_started": 2,
            "replenish_ok": 2
          }
        }
        """#
        let status = try JSONDecoder().decode(KernelStatus.self, from: Data(json.utf8))
        XCTAssertTrue(status.showsConnected)
        XCTAssertEqual(status.currentExit, "la-1")
    }

    private func fixtureURL(_ name: String) throws -> URL {
        let data = try Fixtures.data(named: name)
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-fixture-\(name)-\(UUID().uuidString).json")
        try data.write(to: url)
        addTeardownBlock {
            try? FileManager.default.removeItem(at: url)
        }
        return url
    }
}
