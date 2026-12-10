import XCTest

@testable import SegueAILayer

final class PFAnchorRendererTests: XCTestCase {
    private let v4 = try! CIDR(parsing: "192.0.2.0/24")
    private let v4b = try! CIDR(parsing: "198.51.100.0/24")
    private let v6 = try! CIDR(parsing: "2001:db8::/32")

    func testArmedWithNoCIDRsHasNoRules() throws {
        let list = AILockList(suffixes: ["api.example"], cidrs: [])
        let text = try PFAnchorRenderer.render(intent: .armed, utun: nil, list: list)
        XCTAssertEqual(text, "# segue.ailock — managed by Segue; do not edit\n")
    }

    /// No `pass quick`: under `com.apple/*` it would end evaluation for the
    /// main ruleset too and override a VPN's or firewall's later rules.
    func testArmedWithUtunAndOneCIDRSkipsTheUtunAndPassesNothing() throws {
        let list = AILockList(suffixes: ["api.example"], cidrs: [v4])
        let text = try PFAnchorRenderer.render(intent: .armed, utun: "utun7", list: list)
        XCTAssertEqual(
            text,
            """
            # segue.ailock — managed by Segue; do not edit
            pass out quick on lo0 inet to 192.0.2.0/24 no state label "segue-ai-lo-0"
            block drop out quick on ! utun7 inet to 192.0.2.0/24 label "segue-ai-0"
            """ + "\n")
        // Every pass is scoped to an AI prefix on lo0.
        for line in text.split(separator: "\n") where line.hasPrefix("pass") {
            XCTAssertTrue(line.hasPrefix("pass out quick on lo0 inet to 192.0.2.0/24"))
        }
    }

    func testArmedWithManyCIDRsKeepsListOrderAndUniqueLabels() throws {
        let list = AILockList(suffixes: [], cidrs: [v4, v6, v4b, v6])
        let text = try PFAnchorRenderer.render(intent: .armed, utun: nil, list: list)
        let lines = text.split(separator: "\n").map(String.init).filter { !$0.hasPrefix("pass") }
        XCTAssertEqual(
            lines,
            [
                "# segue.ailock — managed by Segue; do not edit",
                "block drop out quick inet to 192.0.2.0/24 label \"segue-ai-0\"",
                "block drop out quick inet6 to 2001:db8::/32 label \"segue-ai-1\"",
                "block drop out quick inet to 198.51.100.0/24 label \"segue-ai-2\"",
            ])
        let labels = lines.filter { $0.contains("label") }
        XCTAssertEqual(Set(labels).count, labels.count, "labels must be unique")
    }

    func testKernelListRendersItsRealCIDRs() throws {
        let list = try AILockList.parse(try AIFixtures.text(named: "ai-lock"))
        let text = try PFAnchorRenderer.render(intent: .armed, utun: "utun3", list: list)
        XCTAssertTrue(
            text.contains(
                "block drop out quick on ! utun3 inet to 160.79.104.0/23 label \"segue-ai-0\""))
        XCTAssertTrue(
            text.contains(
                "block drop out quick on ! utun3 inet to 153.61.224.0/22 label \"segue-ai-1\""))
        XCTAssertTrue(
            text.contains(
                "block drop out quick on ! utun3 inet6 to 2607:6bc0::/48 label \"segue-ai-2\""))
    }

    func testDisarmedRendersNoRules() throws {
        let list = AILockList(suffixes: [], cidrs: [v4])
        let text = try PFAnchorRenderer.render(intent: .disarmed, utun: "utun7", list: list)
        XCTAssertEqual(
            text,
            """
            # segue.ailock — managed by Segue; do not edit
            """ + "\n")
    }

    func testAnchorEndsWithANewline() throws {
        let text = try PFAnchorRenderer.render(
            intent: .armed, utun: nil, list: AILockList(suffixes: [], cidrs: [v4]))
        XCTAssertTrue(text.hasSuffix("\n"))
    }

    func testNonUtunInterfaceNamesAreRejected() {
        let list = AILockList(suffixes: [], cidrs: [v4])
        for name in ["en0", "utun", "utun8x", "tun0", "utun-4", "utun999999999999999", "lo0"] {
            XCTAssertThrowsError(
                try PFAnchorRenderer.render(intent: .armed, utun: name, list: list),
                "expected rejection for \(name)"
            ) { error in
                XCTAssertEqual(error as? PFAnchorError, .invalidInterface(name))
            }
        }
    }

    func testPlainUtunNamesAreAccepted() throws {
        let list = AILockList(suffixes: [], cidrs: [v4])
        for name in ["utun0", "utun7", "utun12345"] {
            let text = try PFAnchorRenderer.render(intent: .armed, utun: name, list: list)
            XCTAssertTrue(text.contains("block drop out quick on ! \(name) inet to 192.0.2.0/24"))
        }
    }
}
