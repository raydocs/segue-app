import Foundation
import SegueHelperProtocol
import XCTest

final class CodecTests: XCTestCase {
    func testFixtureRoundTrips() throws {
        for name in ["helper-arm", "helper-disarm", "helper-status", "helper-status-read"] {
            let data = try HelperFixtures.data(name)
            let envelope = try JSONDecoder().decode(HelperEnvelope.self, from: data)
            let again = try JSONDecoder().decode(
                HelperEnvelope.self,
                from: JSONEncoder().encode(envelope)
            )
            XCTAssertEqual(again, envelope, name)
        }
    }

    func testStatusFixtureLeavesStageFieldsUnset() throws {
        let envelope = try JSONDecoder().decode(
            HelperEnvelope.self,
            from: HelperFixtures.data("helper-status")
        )
        let status = try XCTUnwrap(envelope.status)
        XCTAssertNil(status.aiLayer)
        XCTAssertNil(status.helper)
        XCTAssertNil(status.kernel)
        XCTAssertEqual(status.tunInterface, "utun4")
    }

    func testRejectsVersionTwo() throws {
        XCTAssertThrowsError(try JSONDecoder().decode(
            HelperEnvelope.self,
            from: HelperFixtures.data("helper-version-2")
        )) { error in
            XCTAssertEqual(error as? HelperProtocolError, .unsupportedVersion(2))
        }
    }

    func testRejectsArmWithoutBody() {
        let json = Data(#"{"version":1,"kind":"arm"}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(HelperEnvelope.self, from: json)) { error in
            XCTAssertEqual(error as? HelperProtocolError, .malformed)
        }
    }

    func testFailureAndExtendedStatusRoundTrip() throws {
        let failure = HelperEnvelope.failure(
            code: HelperErrorCode.unsupportedVersion,
            message: "unsupported protocol version 2"
        )
        let failureAgain = try JSONDecoder().decode(
            HelperEnvelope.self,
            from: JSONEncoder().encode(failure)
        )
        XCTAssertEqual(failureAgain, failure)

        let status = HelperEnvelope.status(HelperStatus(
            armed: true,
            generation: 4,
            held: false,
            tunInterface: nil,
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: false),
            lastError: nil,
            aiLayer: AILayerState.notImplemented,
            helper: HelperProcessReport(state: "running"),
            kernel: KernelReport(state: "stopped", pid: nil, lastExit: nil)
        ))
        let again = try JSONDecoder().decode(HelperEnvelope.self, from: JSONEncoder().encode(status))
        XCTAssertEqual(again, status)
        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(status)) as? [String: Any]
        )
        let body = try XCTUnwrap(object["status"] as? [String: Any])
        XCTAssertEqual(body["ai_layer"] as? String, "not_implemented")
        XCTAssertNil(body["arm"])
    }

    func testInstallBundleRoundTripsAndRedactsTicketInDebugDescription() throws {
        let req = InstallBundleRequest(
            kernelConfigJSON: #"{"listen":"127.0.0.1:1080"}"#,
            policyBundleJSON: #"{"key_id":1,"body":"e30=","sig":"AA=="}"#,
            deviceTicket: "SGT1.eyJ2IjoxfQ.sig_part_secret",
            aiLockExtraText: "suffix example.org\n"
        )
        XCTAssertFalse(req.debugDescription.contains("sig_part_secret"))
        XCTAssertTrue(req.debugDescription.contains("<redacted-ticket>"))

        let env = try HelperEnvelope.installBundle(req)
        let again = try JSONDecoder().decode(HelperEnvelope.self, from: JSONEncoder().encode(env))
        XCTAssertEqual(again, env)
        XCTAssertEqual(again.installBundle?.deviceTicket, req.deviceTicket)
    }

    func testSelectExitAndKernelStatusJSONRoundTrip() throws {
        let req = SelectExitRequest(exit: "sjc-cs-hy2")
        let env = try HelperEnvelope.selectExit(req)
        let decoded = try JSONDecoder().decode(HelperEnvelope.self, from: JSONEncoder().encode(env))
        XCTAssertEqual(decoded, env)
        XCTAssertEqual(decoded.kind, .selectExit)
        XCTAssertEqual(decoded.selectExit?.exit, "sjc-cs-hy2")

        XCTAssertThrowsError(try JSONDecoder().decode(
            HelperEnvelope.self,
            from: Data(#"{"version":1,"kind":"select_exit"}"#.utf8)
        )) { err in
            XCTAssertEqual(err as? HelperProtocolError, .malformed)
        }

        let status = HelperEnvelope.status(HelperStatus(
            armed: true,
            generation: 2,
            held: true,
            tunInterface: "utun4",
            rulesDigest: "",
            evidence: StatusEvidence(tcpProofMs: nil, dnsReadback: true),
            lastError: nil,
            kernelStatusJSON: #"{"state":"connected"}"#
        ))
        let statusAgain = try JSONDecoder().decode(
            HelperEnvelope.self,
            from: JSONEncoder().encode(status)
        )
        XCTAssertEqual(statusAgain.status?.kernelStatusJSON, #"{"state":"connected"}"#)
    }
}
