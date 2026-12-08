import Foundation
import SegueAILayer
import SegueHelperProtocol
import XCTest

@testable import SegueHelperCore

final class FakeKernel: KernelControlling {
    var snap: KernelSnapshot
    private(set) var starts = 0
    private(set) var stops = 0
    var onStateChange: (() -> Void)?

    init(_ snap: KernelSnapshot) {
        self.snap = snap
    }

    func snapshot() -> KernelSnapshot { snap }

    func start() throws { starts += 1 }

    func stop() { stops += 1 }
}

final class TestClock {
    var date = Date(timeIntervalSince1970: 1_800_000_000)
    func advance(_ seconds: TimeInterval) { date = date.addingTimeInterval(seconds) }
}

final class LayerRig {
    let clock = TestClock()
    let commands: RecordingSystemCommands
    let kernel: FakeKernel
    let controller: AILayerController
    let paths: AILayerPaths
    let list: AILockList

    static let kernelDNS = "127.0.0.1:15353"
    static let kernelPort: UInt16 = 15353
    static let suffixes = ["example.com", "example.org"]

    static let sinkholeBody = "# managed by segue.ailock\nnameserver 127.0.0.2\n"

    static func resolverBody(port: UInt16) -> String {
        "# managed by segue.ailock\nnameserver 127.0.0.1\nport \(port)\n"
    }

    static let pfReferencePath = "/var/segue/pf.reference"

    init(tunnelUp: Bool, pfReference: Bool = false) throws {
        let commands = RecordingSystemCommands()
        let kernel = FakeKernel(KernelSnapshot(
            state: tunnelUp ? "running" : "stopped",
            pid: tunnelUp ? 42 : nil,
            lastExit: nil,
            tunInterface: tunnelUp ? "utun4" : nil,
            dnsAddress: tunnelUp ? Self.kernelDNS : nil
        ))
        let paths = AILayerPaths(
            resolverDirectory: "/etc/resolver",
            guardAddress: "127.0.0.1",
            guardPort: AILayerPaths.defaultGuardPort,
            pfReferencePath: pfReference ? Self.pfReferencePath : nil
        )
        let list = AILockList(
            suffixes: Self.suffixes,
            cidrs: [try CIDR(parsing: "192.0.2.0/24")]
        )
        self.commands = commands
        self.kernel = kernel
        self.paths = paths
        self.list = list
        let clock = self.clock
        controller = AILayerController(
            commands: commands,
            kernel: kernel,
            list: list,
            paths: paths,
            now: { clock.date }
        )
    }

    func servers(_ name: String) -> [String]? {
        commands.services.first { $0.name == name }?.servers
    }

    func openness() -> Openness {
        let files = Self.suffixes.allSatisfy { suffix in
            commands.files[paths.resolverDirectory + "/" + suffix] != nil
        }
        return Openness(anchorLoaded: commands.anchorRules != nil, namesHeld: files)
    }
}

struct Openness: Equatable, CustomStringConvertible {
    var anchorLoaded: Bool
    var namesHeld: Bool

    var description: String { "anchor=\(anchorLoaded) names=\(namesHeld)" }
}

private func isMoreOpen(_ before: Openness, _ after: Openness) -> Bool {
    if before.anchorLoaded && !after.anchorLoaded { return true }
    if before.namesHeld && !after.namesHeld { return true }
    return false
}

private func armEnvelope(generation: UInt64 = 4) throws -> HelperEnvelope {
    try HelperEnvelope.arm(ArmIntent(
        generation: generation,
        anchorRevision: 1,
        manifestDigest: "abc",
        egress: [],
        exitIfaces: [],
        strict: false,
        evidence: ArmEvidence(policyVersion: nil, posture: "off")
    ))
}

final class AILayerControllerTests: XCTestCase {
    /// A clean Mac: stock pf.conf and PF disabled. The arm alone must make
    /// PF enforce the anchor, without editing or reloading pf.conf (a
    /// reload would drop anchors other products loaded at runtime).
    func testArmOnACleanMacEnablesPFWithoutTouchingPFConf() throws {
        let rig = try LayerRig(tunnelUp: false)
        XCTAssertFalse(rig.commands.pfEnabled)
        try rig.controller.arm()
        XCTAssertTrue(rig.commands.pfEnabled)
        XCTAssertEqual(rig.commands.pfTokens.count, 1)
        XCTAssertNil(rig.commands.files["/etc/pf.conf"])
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("pf.conf") })
        XCTAssertTrue(try XCTUnwrap(rig.commands.anchorRules).contains("block drop out quick inet to 192.0.2.0/24"))
        XCTAssertEqual(rig.commands.killedStates, [["0.0.0.0/0", "192.0.2.0/24"]])

        try rig.controller.disarm()
        XCTAssertTrue(rig.commands.pfTokens.isEmpty)
        XCTAssertFalse(rig.commands.pfEnabled)
    }

    /// Another tool rewrote the anchor: it still has rules, but the AI
    /// block is gone. That is drift, not a hold, and the next converge
    /// after the cache window puts the block back.
    func testAnchorWithRulesButWithoutTheBlockIsReloaded() throws {
        let rig = try LayerRig(tunnelUp: false)
        try rig.controller.arm()
        rig.commands.seedAnchor("pass quick on lo0 all\n")
        rig.clock.advance(AILayerController.anchorCacheTTL + 1)

        XCTAssertFalse(try rig.controller.observe().anchorLoaded)
        try rig.controller.kernelChanged()
        XCTAssertTrue(try XCTUnwrap(rig.commands.anchorRules).contains("to 192.0.2.0/24"))
        rig.clock.advance(AILayerController.anchorCacheTTL + 1)
        XCTAssertTrue(try rig.controller.observe().anchorLoaded)
    }

    /// A failed `pfctl -k` leaves the CIDR unhandled, so the next converge
    /// retries the kill instead of keeping an old AI connection alive.
    func testFailedStateKillIsRetried() throws {
        let rig = try LayerRig(tunnelUp: false)
        rig.commands.failKills = true
        try rig.controller.arm()
        XCTAssertEqual(rig.commands.killedStates, [])

        rig.commands.failKills = false
        rig.clock.advance(AILayerController.anchorCacheTTL + 1)
        try rig.controller.kernelChanged()
        XCTAssertEqual(rig.commands.killedStates, [["0.0.0.0/0", "192.0.2.0/24"]])
        rig.clock.advance(AILayerController.anchorCacheTTL + 1)
        try rig.controller.kernelChanged()
        XCTAssertEqual(rig.commands.killedStates.count, 1, "a CIDR is killed once")
    }

    func testBlockedCIDRsReadsPfctlListing() throws {
        let listing = """
            pass quick on lo0 all flags S/SA keep state
            block drop out quick inet from any to 192.0.2.0/24 label "segue-ai-0"
            block drop out quick inet from any to 198.51.100.7 label "segue-ai-1"
            block drop out quick inet6 from any to 2001:db8::/32 label "segue-ai-2"
            """
        XCTAssertEqual(SystemText.blockedCIDRs(listing), [
            try CIDR(parsing: "192.0.2.0/24"),
            try CIDR(parsing: "198.51.100.7/32"),
            try CIDR(parsing: "2001:db8::/32"),
        ])
    }

    /// A References query that fails says nothing about the token: the
    /// helper keeps the one it has instead of taking a second.
    func testFailedReferencesQueryDoesNotTakeASecondToken() throws {
        let rig = try LayerRig(tunnelUp: false, pfReference: true)
        try rig.controller.arm()
        XCTAssertEqual(rig.commands.pfTokens.count, 1)

        rig.commands.failReferences = true
        rig.clock.advance(AILayerController.anchorCacheTTL + 1)
        try rig.controller.kernelChanged()
        XCTAssertEqual(rig.commands.pfTokens.count, 1)
    }

    /// The reference record goes only once the token is released; a
    /// failed `-X` keeps it so a later release or Restore can retry.
    func testFailedTokenReleaseKeepsTheRecord() throws {
        let rig = try LayerRig(tunnelUp: false, pfReference: true)
        try rig.controller.arm()
        let token = try XCTUnwrap(rig.commands.pfTokens.first)
        XCTAssertEqual(rig.commands.files[LayerRig.pfReferencePath], token + "\n")

        rig.commands.failReleases = true
        XCTAssertThrowsError(try rig.controller.disarm(), "an unreleased token is not a clean disarm")
        XCTAssertEqual(rig.commands.files[LayerRig.pfReferencePath], token + "\n")
        XCTAssertNil(rig.commands.anchorRules, "the layer is not put back for a token")

        rig.commands.failReleases = false
        try rig.controller.disarm()
        XCTAssertTrue(rig.commands.pfTokens.isEmpty)
        XCTAssertNil(rig.commands.files[LayerRig.pfReferencePath])
    }

    /// `held` needs the whole proof, not just the child's block lines:
    /// PF disabled behind the helper, or a state kill that failed, is not
    /// a hold until the next converge has fixed it.
    func testAnchorLoadedNeedsPFEnabledAndKilledStates() throws {
        let rig = try LayerRig(tunnelUp: false)
        try rig.controller.arm()
        XCTAssertTrue(try rig.controller.observe().anchorLoaded)

        rig.commands.disablePF()
        rig.clock.advance(AILayerController.anchorCacheTTL + 1)
        XCTAssertFalse(try rig.controller.observe().anchorLoaded)
        try rig.controller.kernelChanged()
        XCTAssertTrue(try rig.controller.observe().anchorLoaded)

        let failing = try LayerRig(tunnelUp: false)
        failing.commands.failKills = true
        try failing.controller.arm()
        XCTAssertFalse(try failing.controller.observe().anchorLoaded)
    }

    func testBlockedCIDRsCountsOnlyOutboundQuickDrops() throws {
        let listing = """
            block drop in quick inet from any to 192.0.2.0/24
            block drop out inet from any to 192.0.2.1
            block drop out quick on en0 inet from any to 192.0.2.2
            block drop out quick on ! utun4 inet from any to 192.0.2.3
            """
        XCTAssertEqual(SystemText.blockedCIDRs(listing), [try CIDR(parsing: "192.0.2.3/32")])
    }

    /// A record write that fails after `pfctl -E` is retried on the next
    /// converge, not skipped because the token is in memory.
    func testFailedTokenRecordWriteIsRetried() throws {
        let rig = try LayerRig(tunnelUp: false, pfReference: true)
        rig.commands.failWritesContaining = "pf.reference"
        XCTAssertThrowsError(try rig.controller.arm())
        XCTAssertNil(rig.commands.files[LayerRig.pfReferencePath])
        rig.commands.failWritesContaining = nil
        rig.clock.advance(AILayerController.anchorCacheTTL + 1)
        try rig.controller.kernelChanged()
        XCTAssertEqual(rig.commands.pfTokens.count, 1)
        XCTAssertEqual(rig.commands.files[LayerRig.pfReferencePath], rig.commands.pfTokens[0] + "\n")
    }

    /// A replaced main ruleset without `anchor "com.apple/*"` would leave
    /// the rules unreachable. Arm reports it; names are still held.
    func testArmWithoutTheAppleWildcardFailsLoudly() throws {
        let rig = try LayerRig(tunnelUp: false)
        rig.commands.mainCallsAppleWildcard = false
        XCTAssertThrowsError(try rig.controller.arm()) { error in
            XCTAssertEqual(error as? AILayerError, .hookRejected)
        }
        XCTAssertNotNil(rig.commands.files["/etc/resolver/example.com"])
        XCTAssertFalse(rig.commands.invocations.contains { $0.hasPrefix("/sbin/pfctl -f") })
    }

    func testArmRepairsAFlushedAnchorAndADeletedResolverFile() throws {
        let rig = try LayerRig(tunnelUp: false)
        try rig.controller.arm()
        rig.commands.seedAnchor(nil)
        try rig.commands.removeFile("/etc/resolver/example.com")
        rig.commands.disablePF()
        try rig.controller.kernelChanged()
        XCTAssertNotNil(rig.commands.anchorRules)
        XCTAssertTrue(rig.commands.pfEnabled)
        XCTAssertEqual(
            rig.commands.files["/etc/resolver/example.com"],
            LayerRig.resolverBody(port: AILayerPaths.defaultGuardPort)
        )
    }

    func testGuardPortTakenDoesNotPointNamesAtIt() throws {
        let rig = try LayerRig(tunnelUp: false)
        rig.commands.guardPortTaken = true
        XCTAssertThrowsError(try rig.controller.arm()) { error in
            XCTAssertEqual(error as? AILayerError, .guardPortTaken)
        }
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], LayerRig.sinkholeBody)
        XCTAssertNotEqual(try rig.controller.observe().aiLayer, AILayerState.guardMode)
    }

    /// After a helper restart, files from the earlier run still name the
    /// guard port. If another process now owns that port, the files are
    /// rewritten to the sinkhole so armed lookups fail closed instead of
    /// being answered by that process.
    func testGuardPortTakenAfterRestartRewritesOldFilesClosed() throws {
        let rig = try LayerRig(tunnelUp: false)
        let guardBody = LayerRig.resolverBody(port: AILayerPaths.defaultGuardPort)
        for suffix in LayerRig.suffixes {
            rig.commands.seedFile("/etc/resolver/\(suffix)", contents: guardBody)
        }
        rig.commands.guardPortTaken = true
        XCTAssertThrowsError(try rig.controller.reconcileOnLaunch()) { error in
            XCTAssertEqual(error as? AILayerError, .guardPortTaken)
        }
        for suffix in LayerRig.suffixes {
            let body = try XCTUnwrap(rig.commands.files["/etc/resolver/\(suffix)"])
            XCTAssertEqual(body, LayerRig.sinkholeBody)
            XCTAssertFalse(body.contains("port "), "no loopback port another process could answer")
        }
        let observed = try rig.controller.observe()
        XCTAssertEqual(observed.aiLayer, AILayerState.degraded)

        // Once the port is free again, the next converge points names back
        // at the guard.
        rig.commands.guardPortTaken = false
        try rig.controller.kernelChanged()
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], guardBody)
    }

    func testForeignResolverFileIsNeitherOverwrittenNorRemoved() throws {
        let rig = try LayerRig(tunnelUp: false)
        let foreign = "nameserver 192.0.2.53\n"
        rig.commands.seedFile("/etc/resolver/example.com", contents: foreign)
        XCTAssertThrowsError(try rig.controller.arm()) { error in
            XCTAssertEqual(error as? AILayerError, .foreignResolverFile(suffix: "example.com"))
        }
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], foreign)
        XCTAssertNotNil(rig.commands.files["/etc/resolver/example.org"])
        try rig.controller.disarm()
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], foreign)
        XCTAssertNil(rig.commands.files["/etc/resolver/example.org"])
    }

    func testParsersSkipDisabledServicesAndEmptyDNS() {
        let text = """
        An asterisk (*) denotes that a network service is disabled.
        (1) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)

        (2) *Thunderbolt Bridge
        (Hardware Port: Thunderbolt Bridge, Device: bridge0)

        """
        let parsed = SystemText.serviceOrder(text)
        XCTAssertEqual(parsed.map(\.name), ["Wi-Fi"])
        XCTAssertEqual(parsed.map(\.serviceID), ["en0"])
        XCTAssertEqual(
            SystemText.dnsServers("There aren't any DNS Servers set on Wi-Fi.\n"),
            []
        )
        XCTAssertEqual(
            SystemText.dnsServers("192.0.2.1\n192.0.2.2\n"),
            ["192.0.2.1", "192.0.2.2"]
        )
        XCTAssertTrue(SystemText.listsAnchor("  com.apple/segue.ailock\n", name: "com.apple/segue.ailock"))
        XCTAssertFalse(SystemText.listsAnchor("  com.apple/segue.ailock.extra\n", name: "com.apple/segue.ailock"))
        XCTAssertFalse(SystemText.anchorHasRules(""))
        XCTAssertFalse(SystemText.anchorHasRules("No ALTQ support in kernel\nALTQ related functions disabled\n"))
        XCTAssertTrue(SystemText.anchorHasRules(
            "block drop out quick inet from any to 198.51.100.0/24 label \"segue-ai-0\"\n"
        ))
        XCTAssertEqual(AILayerController.kernelDNSPort("127.0.0.1:15353"), 15353)
        XCTAssertEqual(AILayerController.kernelDNSPort("127.0.0.1:53"), 53)
        XCTAssertNil(AILayerController.kernelDNSPort("192.0.2.53"))
        XCTAssertNil(AILayerController.kernelDNSPort("192.0.2.53:53"))
        XCTAssertNil(AILayerController.kernelDNSPort("127.0.0.1"))
        XCTAssertNil(AILayerController.kernelDNSPort("127.0.0.1:0"))
        XCTAssertEqual(
            AILayerController.portOfResolverFile(LayerRig.resolverBody(port: 15353)),
            15353
        )
        XCTAssertNil(AILayerController.portOfResolverFile("nameserver 127.0.0.1\nport 5354\n"))
        XCTAssertNil(AILayerController.utunName("en0"))
        XCTAssertEqual(AILayerController.utunName("utun4"), "utun4")
    }

    func testArmTunnelDownWritesGuardAndLeavesSystemDNS() throws {
        let rig = try LayerRig(tunnelUp: false)
        rig.commands.seedFile("/etc/pf.conf", contents: "anchor \"com.apple/*\"\n")
        try rig.controller.arm()

        XCTAssertEqual(rig.commands.files["/etc/pf.conf"], "anchor \"com.apple/*\"\n")
        let rules = try XCTUnwrap(rig.commands.anchorRules)
        XCTAssertFalse(rules.contains("pass quick on lo0\n"))
        XCTAssertFalse(rules.contains("utun"))
        XCTAssertTrue(rules.contains(
            "block drop out quick inet to 192.0.2.0/24 label \"segue-ai-0\""
        ))
        XCTAssertFalse(rules.contains("block drop all"))
        XCTAssertFalse(rules.contains("user "))
        XCTAssertEqual(
            rig.commands.files["/etc/resolver/example.com"],
            "# managed by segue.ailock\nnameserver 127.0.0.1\nport 5354\n"
        )
        XCTAssertNotNil(rig.commands.files["/etc/resolver/example.org"])
        XCTAssertEqual(rig.commands.guardPort, 5354)
        XCTAssertEqual(Set(rig.commands.guardSuffixes), Set(LayerRig.suffixes))
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])
        XCTAssertEqual(rig.servers("Ethernet"), [])
        XCTAssertTrue(rig.commands.invocations.contains("/sbin/pfctl -a com.apple/segue.ailock -f -"))
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains(" -F all") })

        let observed = try rig.controller.observe()
        XCTAssertEqual(observed.dnsMode, AILayerState.guardMode)
        XCTAssertTrue(observed.anchorLoaded)
        XCTAssertTrue(observed.resolverFilesPresent)
        XCTAssertTrue(observed.guardListening)
        XCTAssertEqual(observed.aiLayer, AILayerState.guardMode)
        XCTAssertTrue(observed.dnsReadback)
    }

    func testArmTunnelUpWritesKernelPortFiles() throws {
        let rig = try LayerRig(tunnelUp: true)
        try rig.controller.arm()

        let rules = try XCTUnwrap(rig.commands.anchorRules)
        XCTAssertTrue(rules.contains("block drop out quick on ! utun4 inet to 192.0.2.0/24"))
        XCTAssertFalse(rules.contains("pass quick on utun4"))
        XCTAssertTrue(rules.contains("label \"segue-ai-0\""))
        XCTAssertFalse(rules.contains("block drop all"))
        let kernelBody = LayerRig.resolverBody(port: LayerRig.kernelPort)
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], kernelBody)
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.org"], kernelBody)
        XCTAssertEqual(rig.commands.guardPort, 5354)
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])
        XCTAssertEqual(rig.servers("Ethernet"), [])
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("-setdnsservers") })

        let observed = try rig.controller.observe()
        XCTAssertEqual(observed.dnsMode, AILayerState.kernel)
        XCTAssertEqual(observed.aiLayer, AILayerState.tunnel)
        XCTAssertTrue(observed.anchorLoaded)
        XCTAssertTrue(observed.resolverFilesPresent)
        XCTAssertTrue(observed.guardListening)
        XCTAssertTrue(observed.dnsReadback)

        try rig.controller.arm()
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], kernelBody)
    }

    func testUnknownKernelDNSStaysOnTheGuard() throws {
        let rig = try LayerRig(tunnelUp: true)
        rig.kernel.snap.dnsAddress = "192.0.2.53"
        try rig.controller.arm()
        let guardBody = LayerRig.resolverBody(port: AILayerPaths.defaultGuardPort)
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], guardBody)
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])
        let observed = try rig.controller.observe()
        XCTAssertEqual(observed.dnsMode, AILayerState.guardMode)
        XCTAssertEqual(observed.aiLayer, AILayerState.guardMode)
        XCTAssertNotEqual(observed.aiLayer, AILayerState.system)

        rig.kernel.snap.dnsAddress = nil
        try rig.controller.kernelChanged()
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], guardBody)
        XCTAssertEqual(try rig.controller.observe().dnsMode, AILayerState.guardMode)
    }

    /// Rule 3: the AI layer never reads or writes per-service DNS, so it never
    /// has to decide whether a DNS setting is its own. A server list that looks
    /// like a leftover of ours and a legacy snapshot file are both left alone.
    func testRule3NeverTouchesPerServiceDNS() throws {
        let rig = try LayerRig(tunnelUp: true)
        let legacySnapshot = "/Library/Application Support/Segue/dns-snapshot.json"
        rig.commands.replaceServers(name: "Wi-Fi", servers: ["127.0.0.1"])
        rig.commands.seedFile(legacySnapshot, contents: "{}")

        try rig.controller.arm()
        try rig.controller.kernelChanged()
        _ = try rig.controller.observe()
        try rig.controller.disarm()

        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("networksetup") })
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("dns-snapshot") })
        XCTAssertEqual(rig.servers("Wi-Fi"), ["127.0.0.1"])
        XCTAssertEqual(rig.servers("Ethernet"), [])
        XCTAssertNotNil(rig.commands.files[legacySnapshot])
    }

    func testDisarmRemovesResolverFilesBeforeFlushingTheAnchor() throws {
        let rig = try LayerRig(tunnelUp: true)
        try rig.controller.arm()
        rig.commands.discardLog()
        try rig.controller.disarm()

        let flush = try XCTUnwrap(rig.commands.invocations.firstIndex { $0.contains("-F all") })
        let remove = try XCTUnwrap(
            rig.commands.invocations.firstIndex { $0.hasPrefix("remove /etc/resolver/") }
        )
        XCTAssertLessThan(remove, flush)
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains("-setdnsservers") })

        XCTAssertNil(rig.commands.anchorRules)
        XCTAssertNil(rig.commands.files["/etc/resolver/example.com"])
        XCTAssertNil(rig.commands.files["/etc/resolver/example.org"])
        XCTAssertNil(rig.commands.guardPort)
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])
        XCTAssertEqual(rig.servers("Ethernet"), [])
        let observed = try rig.controller.observe()
        XCTAssertEqual(observed.dnsMode, AILayerState.system)
        XCTAssertEqual(observed.aiLayer, AILayerState.system)
        XCTAssertFalse(observed.resolverFilesPresent)
        XCTAssertFalse(observed.anchorLoaded)

        try rig.controller.disarm()
        XCTAssertNil(rig.commands.anchorRules)
        XCTAssertEqual(try rig.controller.observe().dnsMode, AILayerState.system)
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])
    }

    func testKernelDeathFlipsToGuardFilesWithNoGap() throws {
        let rig = try LayerRig(tunnelUp: true)
        try rig.controller.arm()
        let kernelBody = LayerRig.resolverBody(port: LayerRig.kernelPort)
        let guardBody = LayerRig.resolverBody(port: AILayerPaths.defaultGuardPort)
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], kernelBody)
        rig.kernel.snap = KernelSnapshot(
            state: "stopped",
            pid: nil,
            lastExit: "clean_shutdown",
            tunInterface: nil,
            dnsAddress: nil
        )
        try rig.controller.kernelChanged()

        let rules = try XCTUnwrap(rig.commands.anchorRules)
        XCTAssertFalse(rules.contains("utun"))
        XCTAssertTrue(rules.contains("segue-ai-0"))
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.com"], guardBody)
        XCTAssertEqual(rig.commands.files["/etc/resolver/example.org"], guardBody)
        XCTAssertEqual(rig.commands.guardPort, 5354)
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])
        XCTAssertEqual(rig.servers("Ethernet"), [])
        for suffix in LayerRig.suffixes {
            let path = "/etc/resolver/\(suffix)"
            let writes = rig.commands.fileWrites.filter { $0.path == path }.map(\.contents)
            XCTAssertEqual(writes, [kernelBody, guardBody], suffix)
            let first = try XCTUnwrap(rig.commands.invocations.firstIndex(of: "write \(path)"))
            let second = try XCTUnwrap(rig.commands.invocations.lastIndex(of: "write \(path)"))
            XCTAssertGreaterThan(second, first)
            let between = rig.commands.invocations[first...second]
            XCTAssertFalse(between.contains("remove \(path)"), suffix)
        }
        let observed = try rig.controller.observe()
        XCTAssertEqual(observed.dnsMode, AILayerState.guardMode)
        XCTAssertEqual(observed.aiLayer, AILayerState.guardMode)
        XCTAssertTrue(observed.anchorLoaded)
        XCTAssertTrue(observed.resolverFilesPresent)
        XCTAssertTrue(observed.guardListening)
    }

    func testHelperRestartWhileArmedRearmsTheNarrowLayer() throws {
        let rig = try LayerRig(tunnelUp: true)
        try rig.controller.arm()
        let restartedKernel = FakeKernel(KernelSnapshot(state: "stopped", pid: nil, lastExit: nil))
        let restarted = AILayerController(
            commands: rig.commands,
            kernel: restartedKernel,
            list: rig.list,
            paths: rig.paths
        )
        rig.commands.discardLog()
        try restarted.reconcileOnLaunch()

        XCTAssertFalse(rig.commands.invocations.contains { $0.contains(" -F all") })
        XCTAssertFalse(rig.commands.invocations.contains { $0.hasPrefix("remove ") })
        XCTAssertNotNil(rig.commands.files["/etc/resolver/example.com"])
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])
        XCTAssertEqual(rig.servers("Ethernet"), [])
        let rules = try XCTUnwrap(rig.commands.anchorRules)
        XCTAssertFalse(rules.contains("utun"))
        XCTAssertTrue(rules.contains("block drop out quick"))
        XCTAssertEqual(try restarted.observe().dnsMode, AILayerState.guardMode)
        XCTAssertEqual(
            rig.commands.files["/etc/resolver/example.com"],
            LayerRig.resolverBody(port: AILayerPaths.defaultGuardPort)
        )
    }

    func testResolverWriteFailureIsDegradedNeverSystemWhileArmed() throws {
        let directory = try temporaryDirectory("layer-write-fail")
        defer { try? FileManager.default.removeItem(at: directory) }
        let rig = try LayerRig(tunnelUp: true)
        rig.commands.failResolverWrites = true
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel,
            layer: rig.controller,
            tunnelTimeout: 0
        )
        let status = try XCTUnwrap(try session.handle(try armEnvelope()).status)
        XCTAssertTrue(status.armed)
        XCTAssertEqual(status.aiLayer, AILayerState.degraded)
        XCTAssertNotEqual(status.aiLayer, AILayerState.system)
        XCTAssertNotEqual(status.dnsMode, AILayerState.system)
        XCTAssertEqual(status.dnsMode, AILayerState.guardMode)
        XCTAssertNotEqual(status.resolverFilesPresent, true)
        let observed = try rig.controller.observe()
        XCTAssertEqual(observed.aiLayer, AILayerState.degraded)
        XCTAssertNotEqual(observed.dnsMode, AILayerState.system)
        XCTAssertNotEqual(observed.aiLayer, AILayerState.system)
    }

    func testClearIntentOnStartInstallsNothing() throws {
        let rig = try LayerRig(tunnelUp: false)
        rig.commands.seedAnchor("pass quick on lo0\n")
        rig.commands.seedFile(
            "/etc/resolver/example.com",
            contents: "nameserver 127.0.0.1\nport 5354\n"
        )
        let directory = try temporaryDirectory("layer-clear")
        defer { try? FileManager.default.removeItem(at: directory) }
        _ = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel,
            layer: rig.controller
        )
        XCTAssertEqual(rig.commands.anchorRules, "pass quick on lo0\n")
        XCTAssertNotNil(rig.commands.files["/etc/resolver/example.com"])
        XCTAssertFalse(rig.commands.invocations.contains { $0.contains(" -F all") || $0.hasPrefix("remove ") })
    }

    func testSessionRestartWhileArmedReportsTheGuard() throws {
        let directory = try temporaryDirectory("layer-session")
        defer { try? FileManager.default.removeItem(at: directory) }
        let intentURL = directory.appendingPathComponent("state/ai-lock.intent")
        try IntentStore(fileURL: intentURL).save(
            StoredIntent(armed: true, generation: 9, name: "user_connect")
        )
        let rig = try LayerRig(tunnelUp: false)
        let session = HelperSession(
            store: IntentStore(fileURL: intentURL),
            kernel: rig.kernel,
            layer: rig.controller
        )
        let status = try XCTUnwrap(try session.handle(HelperEnvelope.statusRead()).status)
        XCTAssertTrue(status.armed)
        XCTAssertEqual(status.generation, 9)
        XCTAssertEqual(status.aiLayer, AILayerState.guardMode)
        XCTAssertEqual(status.dnsMode, "guard")
        XCTAssertEqual(status.anchorLoaded, true)
        XCTAssertEqual(status.resolverFilesPresent, true)
        XCTAssertEqual(status.guardListening, true)
        XCTAssertNotEqual(status.aiLayer, AILayerState.notImplemented)
        XCTAssertNil(status.lastError)
    }

    func testSessionArmFailureIsRetriedAndKeepsIntent() throws {
        let directory = try temporaryDirectory("layer-fail-arm")
        defer { try? FileManager.default.removeItem(at: directory) }
        let rig = try LayerRig(tunnelUp: true)
        rig.commands.failCallIndex = 0
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel,
            layer: rig.controller,
            tunnelTimeout: 0
        )
        let reply = try session.handle(try armEnvelope())
        let status = try XCTUnwrap(reply.status)
        XCTAssertTrue(status.armed)
        XCTAssertNotEqual(status.aiLayer, AILayerState.notImplemented)
        XCTAssertEqual(
            try IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")).load()?.armed,
            true
        )
        // The arm's install threw, the intent stayed, and the converge
        // that follows the kernel start (here the fake answers right
        // away) recovered the layer on the spot.
        XCTAssertNil(status.lastError)
        XCTAssertEqual(status.anchorLoaded, true)
        XCTAssertNotNil(rig.commands.anchorRules)
    }

    func testSessionPersistentArmFailureReportsLastError() throws {
        let directory = try temporaryDirectory("layer-fail-persistent")
        defer { try? FileManager.default.removeItem(at: directory) }
        let rig = try LayerRig(tunnelUp: true)
        rig.commands.failEveryCall = true
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel,
            layer: rig.controller,
            tunnelTimeout: 0
        )
        let reply = try session.handle(try armEnvelope())
        let status = try XCTUnwrap(reply.status)
        XCTAssertTrue(status.armed)
        XCTAssertEqual(status.lastError, "command_failed")
        XCTAssertEqual(status.aiLayer, AILayerState.degraded)
        XCTAssertNotEqual(status.dnsMode, AILayerState.system)
        XCTAssertNotEqual(status.aiLayer, AILayerState.system)
        XCTAssertEqual(status.anchorLoaded, false)
        XCTAssertEqual(
            try IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")).load()?.armed,
            true
        )
        XCTAssertNil(rig.commands.anchorRules)
    }

    func testSessionStatusReadBackAfterKernelDeath() throws {
        let directory = try temporaryDirectory("layer-death")
        defer { try? FileManager.default.removeItem(at: directory) }
        let rig = try LayerRig(tunnelUp: true)
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel,
            layer: rig.controller,
            tunnelTimeout: 0
        )
        let armed = try XCTUnwrap(try session.handle(try armEnvelope()).status)
        XCTAssertEqual(armed.dnsMode, AILayerState.kernel)
        XCTAssertEqual(armed.tunInterface, "utun4")
        XCTAssertEqual(armed.aiLayer, "tunnel")
        XCTAssertEqual(armed.resolverFilesPresent, true)
        XCTAssertTrue(armed.evidence.dnsReadback)

        rig.kernel.snap = KernelSnapshot(
            state: "kernel_failed",
            pid: nil,
            lastExit: "signal_9",
            tunInterface: nil,
            dnsAddress: nil
        )
        let after = try XCTUnwrap(try session.handle(HelperEnvelope.statusRead()).status)
        XCTAssertTrue(after.armed)
        XCTAssertEqual(after.dnsMode, AILayerState.guardMode)
        XCTAssertEqual(after.aiLayer, "guard")
        XCTAssertEqual(after.anchorLoaded, true)
        XCTAssertEqual(after.resolverFilesPresent, true)
        XCTAssertEqual(after.guardListening, true)
        XCTAssertNil(after.tunInterface)
        XCTAssertEqual(after.lastError, "kernel_failed")
        XCTAssertEqual(rig.servers("Wi-Fi"), ["192.0.2.1"])

        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(HelperEnvelope.status(after))) as? [String: Any]
        )
        let body = try XCTUnwrap(object["status"] as? [String: Any])
        XCTAssertEqual(body["ai_layer"] as? String, "guard")
        XCTAssertEqual(body["dns_mode"] as? String, "guard")
        XCTAssertEqual(body["anchor_loaded"] as? Bool, true)
        XCTAssertEqual(body["resolver_files"] as? Bool, true)
        XCTAssertEqual(body["guard_listening"] as? Bool, true)
        XCTAssertNotEqual(body["ai_layer"] as? String, "not_implemented")
    }

    func testFailureDuringArmIsNeverMoreOpen() throws {
        try assertFailuresNeverOpen(
            { try LayerRig(tunnelUp: true) },
            { try $0.controller.arm() }
        )
        try assertFailuresNeverOpen(
            { try LayerRig(tunnelUp: false) },
            { try $0.controller.arm() }
        )
    }

    func testFailureSwitchingToTunnelIsNeverMoreOpen() throws {
        try assertFailuresNeverOpen(
            {
                let rig = try LayerRig(tunnelUp: false)
                try rig.controller.arm()
                rig.kernel.snap = KernelSnapshot(
                    state: "running",
                    pid: 7,
                    lastExit: nil,
                    tunInterface: "utun4",
                    dnsAddress: LayerRig.kernelDNS
                )
                return rig
            },
            { try $0.controller.kernelChanged() }
        )
    }

    func testFailureDuringKernelDeathIsNeverMoreOpen() throws {
        try assertFailuresNeverOpen(
            {
                let rig = try LayerRig(tunnelUp: true)
                try rig.controller.arm()
                rig.kernel.snap = KernelSnapshot(
                    state: "stopped",
                    pid: nil,
                    lastExit: nil,
                    tunInterface: nil,
                    dnsAddress: nil
                )
                return rig
            },
            { try $0.controller.kernelChanged() }
        )
    }

    func testFailureDuringDisarmIsNeverMoreOpen() throws {
        try assertFailuresNeverOpen(
            {
                let rig = try LayerRig(tunnelUp: true)
                try rig.controller.arm()
                return rig
            },
            { try $0.controller.disarm() },
            tokenFailureAfterRelease: true
        )
        try assertFailuresNeverOpen(
            {
                let rig = try LayerRig(tunnelUp: false)
                try rig.controller.arm()
                return rig
            },
            { try $0.controller.disarm() },
            tokenFailureAfterRelease: true
        )
    }

    /// The matrix writes the fixture after the helper is already up. Arm
    /// must read it then. A later parse error is `ai_list_error` and must
    /// not replace the loaded anchor with an empty list.
    /// A suffix the list drops while armed still left its resolver file;
    /// the release must remove it too.
    func testReleaseRemovesTheFileOfASuffixTheListDropped() throws {
        let directory = try temporaryDirectory("list-drop")
        defer { try? FileManager.default.removeItem(at: directory) }
        let listURL = directory.appendingPathComponent("ai-lock.txt")
        try Data("suffix kept.example\nsuffix dropped.example\ncidr 198.51.100.0/24\n".utf8).write(to: listURL)
        let rig = try LayerRig(tunnelUp: false)
        let controller = AILayerController(
            commands: rig.commands, kernel: rig.kernel, list: AILockList(),
            paths: rig.paths, listPath: listURL.path
        )
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel, layer: controller, tunnelTimeout: 0
        )
        let armed = try XCTUnwrap(try session.handle(try armEnvelope(generation: 5)).status)
        XCTAssertNotNil(rig.commands.files["/etc/resolver/dropped.example"])

        try Data("suffix kept.example\ncidr 198.51.100.0/24\n".utf8).write(to: listURL)
        _ = try session.handle(HelperEnvelope.statusRead())
        let reply = try session.handle(try HelperEnvelope.disarm(
            DisarmIntent(generation: armed.generation, intent: .userDisconnect)
        ))
        XCTAssertNotNil(reply.status, "\(reply)")
        let marked = rig.commands.files.filter { $0.key.hasPrefix("/etc/resolver/") }
        XCTAssertEqual(marked, [:], "a disarm that answers status left Segue's files")
    }

    /// The helper crashed after saving the clear intent and before tearing
    /// the layer down. After the restart (empty list until a converge reads
    /// it), a Restore through the helper must not answer status while
    /// Segue's files and anchor are still installed.
    func testRestoreAfterACrashMidDisarmReleasesOrFails() throws {
        let directory = try temporaryDirectory("crash-mid-disarm")
        defer { try? FileManager.default.removeItem(at: directory) }
        let listURL = directory.appendingPathComponent("ai-lock.txt")
        try Data("suffix kept.example\ncidr 198.51.100.0/24\n".utf8).write(to: listURL)
        let intentURL = directory.appendingPathComponent("ai-lock.intent")
        let rig = try LayerRig(tunnelUp: false)
        let first = HelperSession(
            store: IntentStore(fileURL: intentURL), kernel: rig.kernel,
            layer: AILayerController(
                commands: rig.commands, kernel: rig.kernel, list: AILockList(),
                paths: rig.paths, listPath: listURL.path
            ),
            tunnelTimeout: 0
        )
        let armed = try XCTUnwrap(try first.handle(try armEnvelope(generation: 5)).status)
        XCTAssertNotNil(rig.commands.files["/etc/resolver/kept.example"])
        // The crash: intent saved clear, nothing torn down.
        try IntentStore(fileURL: intentURL).save(
            StoredIntent(armed: false, generation: armed.generation, name: "user_disconnect")
        )

        let restarted = HelperSession(
            store: IntentStore(fileURL: intentURL), kernel: rig.kernel,
            layer: AILayerController(
                commands: rig.commands, kernel: rig.kernel, list: AILockList(),
                paths: rig.paths, listPath: listURL.path
            ),
            reconcileOnInit: false, tunnelTimeout: 0
        )
        restarted.reconcileArmedIntent()
        let reply = try restarted.handle(try HelperEnvelope.disarm(
            DisarmIntent(generation: armed.generation, intent: .userDisconnect)
        ))
        if reply.status != nil {
            XCTAssertNil(rig.commands.files["/etc/resolver/kept.example"], "status, but the file is still there")
            XCTAssertNil(rig.commands.anchorRules, "status, but the anchor is still loaded")
        }
    }

    func testFixtureArrivingAfterStartIsArmedAndABadListIsNotEmptied() throws {
        let directory = try temporaryDirectory("list-late")
        defer { try? FileManager.default.removeItem(at: directory) }
        let listURL = directory.appendingPathComponent("ai-lock.fixture.txt")
        let rig = try LayerRig(tunnelUp: false)
        let controller = AILayerController(
            commands: rig.commands,
            kernel: rig.kernel,
            list: AILockList(),
            paths: rig.paths,
            listPath: listURL.path
        )
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel,
            layer: controller,
            tunnelTimeout: 0
        )

        let missing = try XCTUnwrap(try session.handle(try armEnvelope()).status)
        XCTAssertTrue(missing.armed)
        let missingError = try XCTUnwrap(missing.aiListError)
        XCTAssertTrue(missingError.contains("errno"), missingError)
        XCTAssertNil(rig.commands.anchorRules)
        XCTAssertNil(rig.commands.files["/etc/resolver/ailock-fixture.example.com"])

        // Same bytes the VM matrix writes in copy_fixture_list.
        let fixture = """
        # VM matrix fixture. Not the product ai-lock.txt (that file is not modified).
        # The kernel merges ailock-fixture.example.com and 198.51.100.0/24 from the signed
        # bundle. The helper reads this file because it does not merge a bundle yet.
        suffix ailock-fixture.example.com
        cidr 198.51.100.0/24

        """
        try Data(fixture.utf8).write(to: listURL)
        let armed = try XCTUnwrap(try session.handle(try armEnvelope(generation: 5)).status)
        XCTAssertNil(armed.aiListError)
        XCTAssertNil(armed.lastError)
        let rules = try XCTUnwrap(rig.commands.anchorRules)
        XCTAssertTrue(rules.contains("block drop out quick inet to 198.51.100.0/24"), rules)
        XCTAssertNotNil(rig.commands.files["/etc/resolver/ailock-fixture.example.com"])

        try Data("suffix not_a_name\n".utf8).write(to: listURL)
        let refused = try XCTUnwrap(try session.handle(HelperEnvelope.statusRead()).status)
        let refusedError = try XCTUnwrap(refused.aiListError)
        XCTAssertTrue(refusedError.contains("invalid suffix"), refusedError)
        XCTAssertTrue(refusedError.contains("not_a_name"), refusedError)
        let kept = try XCTUnwrap(rig.commands.anchorRules)
        XCTAssertTrue(kept.contains("198.51.100.0/24"), kept)
        XCTAssertNotNil(rig.commands.files["/etc/resolver/ailock-fixture.example.com"])
    }

    func testResolverWriteErrnoIsReportedWhileDegraded() throws {
        let directory = try temporaryDirectory("list-errno")
        defer { try? FileManager.default.removeItem(at: directory) }
        let rig = try LayerRig(tunnelUp: false)
        rig.commands.resolverWriteErrno = 13
        let session = HelperSession(
            store: IntentStore(fileURL: directory.appendingPathComponent("ai-lock.intent")),
            kernel: rig.kernel,
            layer: rig.controller,
            tunnelTimeout: 0
        )
        let status = try XCTUnwrap(try session.handle(try armEnvelope()).status)
        XCTAssertTrue(status.armed)
        XCTAssertEqual(status.aiLayer, AILayerState.degraded)
        XCTAssertTrue(status.lastError?.contains("errno 13") == true, status.lastError ?? "")
        XCTAssertNotEqual(status.dnsMode, AILayerState.system)
    }

    func testLiveResolverWriteCreatesDirectory0755() throws {
        let directory = try temporaryDirectory("resolver-mode")
        defer { try? FileManager.default.removeItem(at: directory) }
        let commands = LiveSystemCommands()
        let file = directory.appendingPathComponent("etc/resolver/ailock-fixture.example.com")
        let body = "nameserver 127.0.0.1\nport 5354\n"
        try commands.writeTextFile(file.path, body)
        XCTAssertEqual(try String(contentsOfFile: file.path, encoding: .utf8), body)
        let dir = file.deletingLastPathComponent().path
        let attrs = try FileManager.default.attributesOfItem(atPath: dir)
        let mode = try XCTUnwrap(attrs[.posixPermissions] as? NSNumber)
        XCTAssertEqual(mode.intValue, 0o755)

        let blocker = directory.appendingPathComponent("blocked")
        try Data("x".utf8).write(to: blocker)
        XCTAssertThrowsError(
            try commands.writeTextFile(blocker.appendingPathComponent("child").path, "z")
        ) { error in
            guard case SystemCommandError.io(let message) = error else {
                return XCTFail("\(error)")
            }
            XCTAssertTrue(message.contains("errno"), message)
        }
    }

    private func assertFailuresNeverOpen(
        _ prepare: () throws -> LayerRig,
        _ op: (LayerRig) throws -> Void,
        tokenFailureAfterRelease: Bool = false,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        var failures = 0
        for step in 0..<48 {
            let rig = try prepare()
            rig.commands.failCallIndex = step
            rig.commands.resetCounter()
            let before = rig.openness()
            do {
                try op(rig)
                if rig.commands.injected.isEmpty { break }
            } catch {
                failures += 1
                let after = rig.openness()
                // Disarm drops its PF reference only after the anchor and the
                // resolver files are gone. A failure there leaves the layer
                // fully released (what disarm asked for) and the token record
                // kept for the next release, so it is reported, not undone.
                let released = Openness(anchorLoaded: false, namesHeld: false)
                if tokenFailureAfterRelease, after == released,
                   rig.commands.injected.allSatisfy({
                       $0.contains(" -X ") || $0.contains("References") || $0.hasSuffix("pf.reference")
                   }) {
                    continue
                }
                XCTAssertFalse(
                    isMoreOpen(before, after),
                    "step \(step) \(rig.commands.injected) before \(before) after \(after)",
                    file: file,
                    line: line
                )
            }
        }
        XCTAssertGreaterThan(failures, 0, file: file, line: line)
    }
}
