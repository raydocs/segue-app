import XCTest

@testable import SegueAILayer

final class AILockListTests: XCTestCase {
    // Synthetic entries use RFC 5737 / RFC 3849 ranges and `.example` names;
    // the shipped-format assertions load the kernel fixture (see AIFixtures).

    func testParsesTheKernelListFixture() throws {
        let text = try AIFixtures.text(named: "ai-lock")
        let list = try AILockList.parse(text)
        XCTAssertEqual(list.suffixes.count, 55)
        XCTAssertEqual(list.suffixes.first, "anthropic.com")
        XCTAssertTrue(list.suffixes.contains("claude.com"))
        XCTAssertTrue(list.suffixes.contains("generativelanguage.googleapis.com"))
        XCTAssertTrue(list.suffixes.contains("o33249.ingest.us.sentry.io"))
        // All 25 of Tono's AI names are in the built-in list. grok.x.com is not
        // covered by x.ai, so it is listed on its own.
        for name in AILockListTests.tonoNames {
            XCTAssertTrue(list.suffixes.contains(name), name)
        }
        XCTAssertEqual(list.cidrs.map(\.text), [
            "160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48",
        ])
    }

    func testKernelFixtureCIDRVersions() throws {
        let list = try AILockList.parse(try AIFixtures.text(named: "ai-lock"))
        XCTAssertEqual(list.cidrs.map(\.version), [.ipv4, .ipv4, .ipv6])
        XCTAssertEqual(
            list.cidrs[0].bytes, [160, 79, 104, 0])
        XCTAssertEqual(list.cidrs[2].prefixLength, 48)
    }

    func testCommentsAndBlankLinesAreIgnored() throws {
        let list = try AILockList.parse(
            """
            # a whole-line comment
            suffix api.example

            cidr 192.0.2.0/24 # trailing comment
            """)
        XCTAssertEqual(list.suffixes, ["api.example"])
        XCTAssertEqual(list.cidrs.map(\.text), ["192.0.2.0/24"])
    }

    func testSuffixesAreNormalizedAndDeduped() throws {
        let list = try AILockList.parse(
            """
            suffix Api.Example.
            suffix .other.example
            suffix api.example
            """)
        XCTAssertEqual(list.suffixes, ["api.example", "other.example"])
    }

    func testIPv6PrefixesParseWithCanonicalText() throws {
        let list = try AILockList.parse("cidr 2001:db8::/32")
        XCTAssertEqual(list.cidrs.map(\.text), ["2001:db8::/32"])
        XCTAssertEqual(list.cidrs[0].version, .ipv6)
        XCTAssertEqual(list.cidrs[0].prefixLength, 32)
    }

    func testDuplicateCIDRsCollapseIncludingAcrossMerge() throws {
        let base = try AILockList.parse("cidr 192.0.2.0/24")
        let merged = try base.merging(suffixes: [], cidrs: ["192.0.2.0/24", "198.51.100.0/24"])
        XCTAssertEqual(merged.cidrs.map(\.text), ["192.0.2.0/24", "198.51.100.0/24"])
    }

    func testMergeKeepsBuiltInOrderAndDedupesSuffixes() throws {
        let base = try AILockList.parse(
            """
            suffix api.example
            suffix chat.example
            """)
        let merged = try base.merging(
            suffixes: ["API.example.", "extra.example"],
            cidrs: ["203.0.113.0/24"]
        )
        XCTAssertEqual(merged.suffixes, ["api.example", "chat.example", "extra.example"])
        XCTAssertEqual(merged.cidrs.map(\.text), ["203.0.113.0/24"])
    }

    func testUnknownDirectiveIsRejectedWithItsLine() {
        XCTAssertThrowsError(try AILockList.parse("suffix api.example\ndomains other.example")) {
            error in
            XCTAssertEqual(
                error as? AILockList.Error,
                .unknownDirective(lineNumber: 2, directive: "domains"))
        }
    }

    func testMissingValueIsRejected() {
        XCTAssertThrowsError(try AILockList.parse("suffix")) { error in
            XCTAssertEqual(
                error as? AILockList.Error,
                .missingValue(lineNumber: 1, directive: "suffix"))
        }
        XCTAssertThrowsError(try AILockList.parse("# c\ncidr")) { error in
            XCTAssertEqual(
                error as? AILockList.Error,
                .missingValue(lineNumber: 2, directive: "cidr"))
        }
    }

    func testExtraTokensAreRejected() {
        XCTAssertThrowsError(try AILockList.parse("suffix api.example extra.example")) { error in
            XCTAssertEqual(error as? AILockList.Error, .extraTokens(lineNumber: 1))
        }
    }

    func testMalformedSuffixesAreRejected() {
        let longLabel = String(repeating: "a", count: 64)
        let bad: [(line: String, value: String)] = [
            ("suffix .", "."),  // empty after dot stripping
            ("suffix ..", ".."),  // empty after dot stripping
            ("suffix a..b.example", "a..b.example"),  // empty label
            ("suffix -leading.example", "-leading.example"),
            ("suffix trailing-.example", "trailing-.example"),
            ("suffix under_score.example", "under_score.example"),
            ("suffix a/b.example", "a/b.example"),  // path separator
            ("suffix *.example", "*.example"),  // wildcard
            ("suffix \(longLabel).example", "\(longLabel).example"),  // label over 63
        ]
        for case let (line, value) in bad {
            XCTAssertThrowsError(
                try AILockList.parse(line), "expected rejection for: \(line)"
            ) { error in
                XCTAssertEqual(
                    error as? AILockList.Error,
                    .invalidSuffix(lineNumber: 1, value: value),
                    "wrong error for: \(line)")
            }
        }
    }

    func testMalformedCIDRsAreRejectedWithTypedProblems() {
        let cases: [(String, CIDR.ParseProblem)] = [
            ("cidr 192.0.2.1/24", .hostBitsSet),  // host bit below /24
            ("cidr 192.0.2.0/33", .prefixOutOfRange(max: 32)),
            ("cidr 2001:db8::/129", .prefixOutOfRange(max: 128)),
            ("cidr 2001:db8:1::/32", .hostBitsSet),
            ("cidr 192.0.2.0/x", .prefixNotNumeric),
            ("cidr 192.0.2.0/", .prefixNotNumeric),
            ("cidr not-an-address/24", .notAnAddress),
            ("cidr 192.0.2.0", .missingPrefixLength),
            ("cidr 192.0.2.0/24/24", .extraSlashes),
        ]
        for (line, problem) in cases {
            XCTAssertThrowsError(try AILockList.parse(line), "expected rejection for: \(line)") {
                error in
                XCTAssertEqual(
                    error as? AILockList.Error,
                    .invalidCIDR(lineNumber: 1, value: String(line.dropFirst(5)), problem: problem),
                    "wrong error for: \(line)")
            }
        }
    }

    func testFirstBadLineWins() {
        XCTAssertThrowsError(
            try AILockList.parse("suffix api.example\nsuffix bad_name.example\nnonsense x")
        ) { error in
            XCTAssertEqual(
                error as? AILockList.Error,
                .invalidSuffix(lineNumber: 2, value: "bad_name.example"))
        }
    }

    func testBundleEntriesAreValidatedWithoutALineNumber() {
        XCTAssertThrowsError(
            try AILockList().merging(suffixes: ["under_score.example"], cidrs: [])
        ) { error in
            XCTAssertEqual(
                error as? AILockList.Error,
                .invalidSuffix(lineNumber: nil, value: "under_score.example"))
        }
        XCTAssertThrowsError(
            try AILockList().merging(suffixes: [], cidrs: ["192.0.2.1/24"])
        ) { error in
            XCTAssertEqual(
                error as? AILockList.Error,
                .invalidCIDR(
                    lineNumber: nil, value: "192.0.2.1/24", problem: .hostBitsSet))
        }
    }

    func testEmptyListIsEmpty() throws {
        let list = try AILockList.parse("# nothing armed\n\n")
        XCTAssertEqual(list.suffixes, [])
        XCTAssertEqual(list.cidrs, [])
    }

    static let tonoNames = [
        "anthropic.com", "claude.ai", "claude.com", "claude.app", "claude.site", "clau.de",
        "anthropic.ai", "claudestudio.com", "claudemcpclient.com", "claudemcpcontent.com",
        "claudeusercontent.com", "chatgpt.com", "openai.com", "oaistatic.com",
        "oaiusercontent.com", "grok.com", "grok.x.com", "grokipedia.com", "x.ai",
        "perplexity.ai", "perplexity.com", "pplx.ai", "dashscope-intl.aliyuncs.com",
        "dashscope-us.aliyuncs.com", "maas.aliyuncs.com",
    ]

    // MARK: - Rule 9: a direct rule must not cover an AI destination

    private func direct(_ matcher: [String: Any]) -> [String: Any] {
        var rule = matcher
        rule["action"] = ["type": "direct"]
        return rule
    }

    func testDirectRuleCoveringAnAINameIsRefusedInBothDirections() throws {
        let list = try AILockList.parse(try AIFixtures.text(named: "ai-lock"))
            .merging(suffixes: ["new-ai.example"], cidrs: [])
        for matcher in [
            ["domain_suffix": "Claude.AI."],  // equal
            ["domain_suffix": "api.claude.ai"],  // child
            ["domain_suffix": "ai"],  // parent
            ["domain": "www.grok.x.com"],
            ["domain": "x.new-ai.example"],  // name only the bundle carries
            ["domain_keyword": "perplexity"],
        ] {
            XCTAssertNotNil(list.firstDirectRuleConflict(rules: [direct(matcher)]), "\(matcher)")
        }
        for matcher in [
            ["domain_suffix": "notclaude.ai"],
            ["domain_suffix": "example.com"],
            ["domain_keyword": "zzz-not-an-ai"],
        ] {
            XCTAssertNil(list.firstDirectRuleConflict(rules: [direct(matcher)]), "\(matcher)")
        }
    }

    func testDirectRuleOverlappingAnAICIDRIsRefusedWiderOrNarrower() throws {
        let list = try AILockList.parse(try AIFixtures.text(named: "ai-lock"))
        XCTAssertEqual(
            list.firstDirectRuleConflict(rules: [direct(["ip_cidr": "160.79.105.0/24"])])?.ai,
            "160.79.104.0/23")
        XCTAssertEqual(
            list.firstDirectRuleConflict(rules: [direct(["ip_cidr": "160.0.0.0/8"])])?.ai,
            "160.79.104.0/23")
        XCTAssertNotNil(list.firstDirectRuleConflict(rules: [direct(["ip_cidr": "2607:6bc0::/64"])]))
        XCTAssertNil(list.firstDirectRuleConflict(rules: [direct(["ip_cidr": "160.79.106.0/24"])]))
        XCTAssertNil(list.firstDirectRuleConflict(rules: [direct(["ip_cidr": "198.51.100.0/24"])]))
        XCTAssertNil(list.firstDirectRuleConflict(rules: [direct(["ip_cidr": "2001:db8::/32"])]))
    }

    func testOnlyDirectRulesAreChecked() throws {
        let list = try AILockList.parse("suffix claude.ai")
        let proxied: [String: Any] = [
            "domain_suffix": "claude.ai", "action": ["type": "proxy", "outbound": "overseas"],
        ]
        XCTAssertNil(list.firstDirectRuleConflict(rules: [proxied]))
        let conflict = list.firstDirectRuleConflict(
            rules: [proxied, direct(["domain_suffix": "claude.ai"])])
        XCTAssertEqual(conflict, DirectRuleConflict(ruleIndex: 1, rule: "claude.ai", ai: "claude.ai"))
    }

    /// Packaging reads `scripts/ai-lock.floor.txt`; the app checks the Swift
    /// constants. Both name segue-core's whole built-in list, and a list
    /// missing any one entry (here `cursor.com`) does not carry the floor.
    func testProductFloorMatchesThePackagingFloorFile() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("scripts/ai-lock.floor.txt")
        let list = try AILockList.parse(String(contentsOf: url, encoding: .utf8))
        XCTAssertEqual(list.suffixes, AILockList.productFloorSuffixes)
        XCTAssertEqual(list.cidrs.map(\.text), AILockList.productFloorCIDRs)
        XCTAssertTrue(list.carriesProductFloor)
        XCTAssertTrue(list.suffixes.contains("cursor.com"))
        let missing = AILockList(
            suffixes: list.suffixes.filter { $0 != "cursor.com" }, cidrs: list.cidrs
        )
        XCTAssertFalse(missing.carriesProductFloor)
    }
}
