import Foundation

/// Helper IPC, the shared wire contract.
///
/// Versioned JSON envelopes for the unix socket in the macOS design. The
/// contract version starts at 1. One message is one JSON object; the socket
/// puts that object on a single line. Arm and disarm carry an explicit
/// intent. Status is a read-back, including whether the helper sees a utun.
/// Nothing here opens a socket.

public enum HelperProtocolVersion {
    public static let current = 1
}

public enum HelperProtocolError: Error, Equatable {
    case unsupportedVersion(Int)
    case malformed
}

/// Refusal codes: the `error.code` of a `kind: "error"` reply. They are wire
/// strings and never change once shipped; a new refusal gets a new code.
/// The app maps each code to at most one action and offers that action only
/// when the next status read-back says it can succeed (rule 6).
///
/// | code | meaning | action the app can map |
/// | --- | --- | --- |
/// | `unsupported_version` | envelope `version` is not the helper's | update the app or helper |
/// | `malformed` | not a valid envelope for this verb | none; a bug, export diagnostics |
/// | `unauthorized` | the peer failed the uid or code-signing check | repair the helper install |
/// | `internal` | the request failed in a way with no code of its own | export diagnostics |
/// | `dev_verb_refused` | `kernel_pause` on a production helper | none |
/// | `intent_write_failed` | `arm` or `disarm` could not persist intent, so nothing changed | retry, then Restore network |
/// | `bundle_not_configured` | the helper has no bundle directory | repair the helper install |
/// | `bundle_kernel_config_invalid` | kernel config is empty, too large, or not a JSON object | sync the bootstrap again |
/// | `bundle_policy_invalid` | policy bundle is empty, too large, or not a JSON object | sync the bootstrap again |
/// | `bundle_ticket_invalid` | device ticket is empty, too long, or not `SGT1.` printable ASCII | sync the bootstrap again |
/// | `bundle_ai_list_invalid` | the extra AI lock list does not parse | sync the bootstrap again |
/// | `bundle_write_failed` | a bundle file could not be written | retry, then export diagnostics |
/// | `exit_invalid` | the exit name is not `auto` or 1 to 32 of `a-z0-9-` | choose another exit |
/// | `exit_select_failed` | the kernel did not switch exit | reconnect |
/// | `tono_active` | a Tono update is running, or Tono refused to hand off | wait for Tono or resolve Tono's refusal |
///
/// Status `last_error` is a second, separate set of codes (the AI layer's
/// `command_failed`, `pf_hook_rejected`, `invalid_interface`,
/// `dns_readback_mismatch`, `io_failed errno N: …`, plus `kernel_failed`
/// and `kernel_reconnect_timeout`). They describe the machine, not a refused
/// request, and every one of them keeps the AI lock held.
public enum HelperErrorCode {
    public static let unsupportedVersion = "unsupported_version"
    public static let malformed = "malformed"
    public static let unauthorized = "unauthorized"
    public static let internalError = "internal"
    public static let devVerbRefused = "dev_verb_refused"
    public static let intentWriteFailed = "intent_write_failed"
    public static let bundleNotConfigured = "bundle_not_configured"
    public static let bundleKernelConfigInvalid = "bundle_kernel_config_invalid"
    public static let bundlePolicyInvalid = "bundle_policy_invalid"
    public static let bundleTicketInvalid = "bundle_ticket_invalid"
    public static let bundleAIListInvalid = "bundle_ai_list_invalid"
    public static let bundleWriteFailed = "bundle_write_failed"
    public static let exitInvalid = "exit_invalid"
    public static let exitSelectFailed = "exit_select_failed"
    public static let disarmReasonRefused = "disarm_reason_refused"
    /// A disarm older than the stored arm; re-read status and retry.
    public static let staleGeneration = "stale_generation"
    /// Intent is clear, the layer release failed and is being retried.
    public static let releaseFailed = "release_failed"
    /// Tono is finishing an update or could not hand off its protection state.
    public static let tonoActive = "tono_active"

    /// Every refusal code, for a client that must map them exhaustively.
    public static let all: [String] = [
        unsupportedVersion, malformed, unauthorized, internalError, devVerbRefused,
        intentWriteFailed, bundleNotConfigured, bundleKernelConfigInvalid,
        bundlePolicyInvalid, bundleTicketInvalid, bundleAIListInvalid, bundleWriteFailed,
        exitInvalid, exitSelectFailed, disarmReasonRefused, staleGeneration, releaseFailed,
        tonoActive,
    ]
}

/// `last_error` values the helper reports in a status read-back besides the
/// AI layer's own codes.
public enum HelperStatusError {
    /// The supervisor gave up on the kernel (restart budget spent).
    public static let kernelFailed = "kernel_failed"
    /// The watchdog stopped a kernel that stayed in reconnect past its
    /// deadline. Intent is still armed and the AI layer is on the guard.
    public static let kernelReconnectTimeout = "kernel_reconnect_timeout"
}

/// Status strings for the AI layer. `ai_layer` is `tunnel` (resolver
/// files name the live kernel DNS port), `guard`, `degraded` (armed, but
/// the files are missing or a write failed), or `system` (not armed).
/// `dns_mode` is `kernel`, `guard`, or `system`. `system` is never sent
/// for either field while intent is armed. `not_implemented` is the
/// stage-0 sentinel; current replies do not use it.
public enum AILayerState {
    public static let notImplemented = "not_implemented"
    public static let tunnel = "tunnel"
    public static let guardMode = "guard"
    public static let system = "system"
    public static let kernel = "kernel"
    public static let degraded = "degraded"
}

public enum HelperMessageKind: String, Codable, Equatable, Sendable {
    case arm
    case disarm
    case statusRead = "status_read"
    /// Dev-only. Stops the kernel the way `disarm` does (SIGTERM, then
    /// SIGKILL) but does not release the layer: the anchor and the guard
    /// resolver stay. Production (no `--requirement` and no `--paths-root`)
    /// rejects it. An external kill is not this — that exit is the kernel's
    /// own clean shutdown, and the supervisor does not restart it.
    case kernelPause = "kernel_pause"
    /// Installs a verified kernel config, signed policy bundle, 0600 device
    /// ticket, and optional AI lock extra list atomically into the helper's
    /// config directory without ever disarming an active AI lock.
    case installBundle = "install_bundle"
    case selectExit = "select_exit"
    /// Turns off loopback system proxies and removes loopback per-service DNS
    /// entries where nothing is currently listening (design `docs/design/macos.md` §8.6).
    case clearBrokenLoopback = "clear_broken_loopback"
    case status
    case error
}

public struct SelectExitRequest: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let exit: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case exit
    }

    public init(exit: String) {
        self.schemaVersion = HelperProtocolVersion.current
        self.exit = exit
    }
}

public struct InstallBundleRequest: Codable, Equatable, Sendable, CustomDebugStringConvertible {
    public let schemaVersion: Int
    public let kernelConfigJSON: String
    public let policyBundleJSON: String
    public let deviceTicket: String
    public let aiLockExtraText: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case kernelConfigJSON = "kernel_config_json"
        case policyBundleJSON = "policy_bundle_json"
        case deviceTicket = "device_ticket"
        case aiLockExtraText = "ai_lock_extra_text"
    }

    public init(
        kernelConfigJSON: String,
        policyBundleJSON: String,
        deviceTicket: String,
        aiLockExtraText: String
    ) {
        self.schemaVersion = HelperProtocolVersion.current
        self.kernelConfigJSON = kernelConfigJSON
        self.policyBundleJSON = policyBundleJSON
        self.deviceTicket = deviceTicket
        self.aiLockExtraText = aiLockExtraText
    }

    public var debugDescription: String {
        "InstallBundleRequest(schemaVersion: \(schemaVersion), kernelConfigBytes: \(kernelConfigJSON.utf8.count), policyBundleBytes: \(policyBundleJSON.utf8.count), deviceTicket: <redacted-ticket>, aiLockExtraBytes: \(aiLockExtraText.utf8.count))"
    }
}

public enum ArmIntentName: String, Codable, Equatable, Sendable {
    case userConnect = "user_connect"
}

public enum DisarmReason: String, Codable, Equatable, Sendable {
    case userDisconnect = "user_disconnect"
    case signOut = "sign_out"
    case quit
}

public struct EgressEndpoint: Codable, Equatable, Sendable {
    public var ip: String
    public var port: UInt16

    public init(ip: String, port: UInt16) {
        self.ip = ip
        self.port = port
    }
}

public struct ArmEvidence: Codable, Equatable, Sendable {
    public var policyVersion: UInt64?
    public var posture: String

    enum CodingKeys: String, CodingKey {
        case policyVersion = "policy_version"
        case posture
    }

    public init(policyVersion: UInt64?, posture: String) {
        self.policyVersion = policyVersion
        self.posture = posture
    }
}

public struct ArmIntent: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let generation: UInt64
    public let intent: ArmIntentName
    public let anchorRevision: UInt64
    public let manifestDigest: String
    public let egress: [EgressEndpoint]
    public let exitIfaces: [String]
    public let strict: Bool
    public let evidence: ArmEvidence

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case generation
        case intent
        case anchorRevision = "anchor_revision"
        case manifestDigest = "manifest_digest"
        case egress
        case exitIfaces = "exit_ifaces"
        case strict
        case evidence
    }

    public init(
        generation: UInt64,
        anchorRevision: UInt64,
        manifestDigest: String,
        egress: [EgressEndpoint],
        exitIfaces: [String],
        strict: Bool,
        evidence: ArmEvidence
    ) {
        self.schemaVersion = HelperProtocolVersion.current
        self.generation = generation
        self.intent = .userConnect
        self.anchorRevision = anchorRevision
        self.manifestDigest = manifestDigest
        self.egress = egress
        self.exitIfaces = exitIfaces
        self.strict = strict
        self.evidence = evidence
    }
}

public struct DisarmIntent: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let generation: UInt64
    public let intent: DisarmReason

    public init(generation: UInt64, intent: DisarmReason) {
        self.schemaVersion = HelperProtocolVersion.current
        self.generation = generation
        self.intent = intent
    }
}

public struct StatusEvidence: Codable, Equatable, Sendable {
    public var tcpProofMs: UInt64?
    public var dnsReadback: Bool

    enum CodingKeys: String, CodingKey {
        case tcpProofMs = "tcp_proof_ms"
        case dnsReadback = "dns_readback"
    }

    public init(tcpProofMs: UInt64?, dnsReadback: Bool) {
        self.tcpProofMs = tcpProofMs
        self.dnsReadback = dnsReadback
    }
}

public struct HelperProcessReport: Codable, Equatable, Sendable {
    public var state: String

    public init(state: String) {
        self.state = state
    }
}

public struct KernelReport: Codable, Equatable, Sendable {
    public var state: String
    public var pid: Int32?
    public var lastExit: String?
    /// Tail of the captured `kernel.stderr` (≤2 KiB, redacted), present
    /// only when `state` is `kernel_failed`. Omitted by older helpers.
    public var lastStderr: String?

    enum CodingKeys: String, CodingKey {
        case state
        case pid
        case lastExit = "last_exit"
        case lastStderr = "last_stderr"
    }

    public init(state: String, pid: Int32?, lastExit: String?, lastStderr: String? = nil) {
        self.state = state
        self.pid = pid
        self.lastExit = lastExit
        self.lastStderr = lastStderr
    }
}

public struct HelperErrorBody: Codable, Equatable, Sendable {
    public var code: String
    public var message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public enum TonoProxyKind: String, Codable, Equatable, Sendable {
    case web
    case secureWeb = "secure_web"
    case socks
}

public struct TonoSystemProxyReport: Codable, Equatable, Sendable {
    public var service: String
    public var kind: TonoProxyKind
    public var enabled: Bool
    public var server: String
    public var port: UInt16
    /// Non-nil when `enabled` is true on a loopback address with `port > 0`.
    public var loopbackListening: Bool?

    enum CodingKeys: String, CodingKey {
        case service
        case kind
        case enabled
        case server
        case port
        case loopbackListening = "loopback_listening"
    }

    public init(
        service: String,
        kind: TonoProxyKind,
        enabled: Bool,
        server: String,
        port: UInt16,
        loopbackListening: Bool? = nil
    ) {
        self.service = service
        self.kind = kind
        self.enabled = enabled
        self.server = server
        self.port = port
        self.loopbackListening = loopbackListening
    }
}

public struct TonoServiceDNSReport: Codable, Equatable, Sendable {
    public var service: String
    public var servers: [String]
    /// Loopback entries in `servers` where nothing is listening on port 53.
    public var deadLoopbackServers: [String]

    enum CodingKeys: String, CodingKey {
        case service
        case servers
        case deadLoopbackServers = "dead_loopback_servers"
    }

    public init(
        service: String,
        servers: [String],
        deadLoopbackServers: [String] = []
    ) {
        self.service = service
        self.servers = servers
        self.deadLoopbackServers = deadLoopbackServers
    }
}

public enum TonoHandoffFailureKind: String, Codable, Equatable, Sendable {
    case refused
    case dnsRestoreFailed = "dns_restore_failed"
    case residualState = "residual_state"
}

public struct TonoHandoffFailure: Codable, Equatable, Sendable {
    public var kind: TonoHandoffFailureKind
    public var reason: String

    public init(kind: TonoHandoffFailureKind, reason: String) {
        self.kind = kind
        self.reason = reason
    }
}

/// Read-only Tono migration survey plus any last handoff refusal
/// (`docs/design/macos.md` §8). Never contains raw file bodies from Tono's
/// directory; reported in status read-backs and diagnostics exports.
public struct TonoMigrationStatus: Codable, Equatable, Sendable {
    public var loadedLabels: [String]
    public var executorRunning: Bool
    public var helperBinaryPresent: Bool
    public var supportDirectoryPresent: Bool
    public var ledgerPresent: Bool
    public var ledgerExecution: String?
    public var ledgerPhase: String?
    public var ledgerBlockedReason: String?
    public var ledgerCorrupt: Bool
    public var loadedAnchors: [String]
    public var resolverFiles: [String]
    public var blackholeRoutes: [String]
    public var pfConfHasTonoHook: Bool
    public var serviceDNS: [TonoServiceDNSReport]
    public var systemProxies: [TonoSystemProxyReport]
    public var handoffFailure: TonoHandoffFailure?

    enum CodingKeys: String, CodingKey {
        case loadedLabels = "loaded_labels"
        case executorRunning = "executor_running"
        case helperBinaryPresent = "helper_binary_present"
        case supportDirectoryPresent = "support_directory_present"
        case ledgerPresent = "ledger_present"
        case ledgerExecution = "ledger_execution"
        case ledgerPhase = "ledger_phase"
        case ledgerBlockedReason = "ledger_blocked_reason"
        case ledgerCorrupt = "ledger_corrupt"
        case loadedAnchors = "loaded_anchors"
        case resolverFiles = "resolver_files"
        case blackholeRoutes = "blackhole_routes"
        case pfConfHasTonoHook = "pf_conf_has_tono_hook"
        case serviceDNS = "service_dns"
        case systemProxies = "system_proxies"
        case handoffFailure = "handoff_failure"
    }

    public init(
        loadedLabels: [String] = [],
        executorRunning: Bool = false,
        helperBinaryPresent: Bool = false,
        supportDirectoryPresent: Bool = false,
        ledgerPresent: Bool = false,
        ledgerExecution: String? = nil,
        ledgerPhase: String? = nil,
        ledgerBlockedReason: String? = nil,
        ledgerCorrupt: Bool = false,
        loadedAnchors: [String] = [],
        resolverFiles: [String] = [],
        blackholeRoutes: [String] = [],
        pfConfHasTonoHook: Bool = false,
        serviceDNS: [TonoServiceDNSReport] = [],
        systemProxies: [TonoSystemProxyReport] = [],
        handoffFailure: TonoHandoffFailure? = nil
    ) {
        self.loadedLabels = loadedLabels
        self.executorRunning = executorRunning
        self.helperBinaryPresent = helperBinaryPresent
        self.supportDirectoryPresent = supportDirectoryPresent
        self.ledgerPresent = ledgerPresent
        self.ledgerExecution = ledgerExecution
        self.ledgerPhase = ledgerPhase
        self.ledgerBlockedReason = ledgerBlockedReason
        self.ledgerCorrupt = ledgerCorrupt
        self.loadedAnchors = loadedAnchors
        self.resolverFiles = resolverFiles
        self.blackholeRoutes = blackholeRoutes
        self.pfConfHasTonoHook = pfConfHasTonoHook
        self.serviceDNS = serviceDNS
        self.systemProxies = systemProxies
        self.handoffFailure = handoffFailure
    }

    /// True while Tono's update executor is running or the ledger records an
    /// active `replacing` / `rollingBack` execution (§8.2).
    public var updateRunning: Bool {
        if executorRunning { return true }
        guard ledgerPhase != "committed" else { return false }
        return ledgerExecution == "replacing" || ledgerExecution == "rollingBack"
    }

    /// True when any Tono update attempt is unretired on disk (§8.3).
    public var hasPendingUpdateAttempt: Bool {
        if ledgerCorrupt { return true }
        guard ledgerPresent else { return false }
        guard ledgerExecution != nil || ledgerPhase != nil || ledgerBlockedReason != nil else {
            return false
        }
        return ledgerPhase != "committed"
    }

    /// True when Tono still holds PF anchors, resolver files, or launchd jobs (§8.4).
    public var hasActiveState: Bool {
        !loadedLabels.isEmpty || !loadedAnchors.isEmpty || !resolverFiles.isEmpty
    }

    public var deadLoopbackProxies: [TonoSystemProxyReport] {
        systemProxies.filter { $0.enabled && $0.port > 0 && $0.loopbackListening == false }
    }

    public var servicesWithDeadLoopbackDNS: [TonoServiceDNSReport] {
        serviceDNS.filter { !$0.deadLoopbackServers.isEmpty }
    }

    public var hasDeadLoopbackSettings: Bool {
        !deadLoopbackProxies.isEmpty || !servicesWithDeadLoopbackDNS.isEmpty
    }
}

/// Helper read-back. `tunInterface` is set only when the helper sees a utun.
/// `aiLayer` is `tunnel`, `guard`, `degraded`, or `system`. `dnsMode` is
/// `kernel`, `guard`, or `system` (where the resolver files point). The
/// anchor, resolver-file, and listener flags are omitted by older peers.
public struct HelperStatus: Codable, Equatable, Sendable {
    public var armed: Bool
    public var generation: UInt64
    public var held: Bool
    public var tunInterface: String?
    public var rulesDigest: String
    public var evidence: StatusEvidence
    public var lastError: String?
    public var aiLayer: String?
    public var helper: HelperProcessReport?
    public var kernel: KernelReport?
    public var anchorLoaded: Bool?
    public var resolverFilesPresent: Bool?
    public var guardListening: Bool?
    public var dnsMode: String?
    /// Set while armed when the AI list file is missing or does not parse.
    /// A failed list is not installed as an empty one.
    public var aiListError: String?
    /// Raw JSON from the kernel control API (`GET /v1/status`), proxied by
    /// the helper so the non-root menu never has to read root's `control.json`.
    public var kernelStatusJSON: String?
    /// Read-only Tono migration survey and last handoff refusal, when present.
    public var tono: TonoMigrationStatus?

    enum CodingKeys: String, CodingKey {
        case armed
        case generation
        case held
        case tunInterface = "tun_interface"
        case rulesDigest = "rules_digest"
        case evidence
        case lastError = "last_error"
        case aiLayer = "ai_layer"
        case helper
        case kernel
        case anchorLoaded = "anchor_loaded"
        case resolverFilesPresent = "resolver_files"
        case guardListening = "guard_listening"
        case dnsMode = "dns_mode"
        case aiListError = "ai_list_error"
        case kernelStatusJSON = "kernel_status_json"
        case tono
    }

    public init(
        armed: Bool,
        generation: UInt64,
        held: Bool,
        tunInterface: String?,
        rulesDigest: String,
        evidence: StatusEvidence,
        lastError: String?,
        aiLayer: String? = nil,
        helper: HelperProcessReport? = nil,
        kernel: KernelReport? = nil,
        anchorLoaded: Bool? = nil,
        resolverFilesPresent: Bool? = nil,
        guardListening: Bool? = nil,
        dnsMode: String? = nil,
        aiListError: String? = nil,
        kernelStatusJSON: String? = nil,
        tono: TonoMigrationStatus? = nil
    ) {
        self.armed = armed
        self.generation = generation
        self.held = held
        self.tunInterface = tunInterface
        self.rulesDigest = rulesDigest
        self.evidence = evidence
        self.lastError = lastError
        self.aiLayer = aiLayer
        self.helper = helper
        self.kernel = kernel
        self.anchorLoaded = anchorLoaded
        self.resolverFilesPresent = resolverFilesPresent
        self.guardListening = guardListening
        self.dnsMode = dnsMode
        self.aiListError = aiListError
        self.kernelStatusJSON = kernelStatusJSON
        self.tono = tono
    }
}

/// One JSON envelope. One request is in flight on the socket; this type does
/// not implement that queue.
public struct HelperEnvelope: Codable, Equatable, Sendable {
    public let version: Int
    public let kind: HelperMessageKind
    public let arm: ArmIntent?
    public let disarm: DisarmIntent?
    public let installBundle: InstallBundleRequest?
    public let selectExit: SelectExitRequest?
    public let status: HelperStatus?
    public let error: HelperErrorBody?

    public static func arm(_ body: ArmIntent) throws -> HelperEnvelope {
        try checkSchema(body.schemaVersion)
        return HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .arm,
            arm: body,
            disarm: nil,
            installBundle: nil,
            selectExit: nil,
            status: nil,
            error: nil
        )
    }

    public static func disarm(_ body: DisarmIntent) throws -> HelperEnvelope {
        try checkSchema(body.schemaVersion)
        return HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .disarm,
            arm: nil,
            disarm: body,
            installBundle: nil,
            selectExit: nil,
            status: nil,
            error: nil
        )
    }

    public static func installBundle(_ body: InstallBundleRequest) throws -> HelperEnvelope {
        try checkSchema(body.schemaVersion)
        return HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .installBundle,
            arm: nil,
            disarm: nil,
            installBundle: body,
            selectExit: nil,
            status: nil,
            error: nil
        )
    }

    public static func selectExit(_ body: SelectExitRequest) throws -> HelperEnvelope {
        try checkSchema(body.schemaVersion)
        return HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .selectExit,
            arm: nil,
            disarm: nil,
            installBundle: nil,
            selectExit: body,
            status: nil,
            error: nil
        )
    }

    public static func status(_ body: HelperStatus) -> HelperEnvelope {
        HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .status,
            arm: nil,
            disarm: nil,
            installBundle: nil,
            selectExit: nil,
            status: body,
            error: nil
        )
    }

    public static func statusRead() -> HelperEnvelope {
        HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .statusRead,
            arm: nil,
            disarm: nil,
            installBundle: nil,
            selectExit: nil,
            status: nil,
            error: nil
        )
    }

    public static func clearBrokenLoopback() -> HelperEnvelope {
        HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .clearBrokenLoopback,
            arm: nil,
            disarm: nil,
            installBundle: nil,
            selectExit: nil,
            status: nil,
            error: nil
        )
    }

    public static func failure(code: String, message: String) -> HelperEnvelope {
        HelperEnvelope(
            version: HelperProtocolVersion.current,
            kind: .error,
            arm: nil,
            disarm: nil,
            installBundle: nil,
            selectExit: nil,
            status: nil,
            error: HelperErrorBody(code: code, message: message)
        )
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let version = try container.decode(Int.self, forKey: .version)
        guard version == HelperProtocolVersion.current else {
            throw HelperProtocolError.unsupportedVersion(version)
        }
        let kind = try container.decode(HelperMessageKind.self, forKey: .kind)
        let arm = try container.decodeIfPresent(ArmIntent.self, forKey: .arm)
        let disarm = try container.decodeIfPresent(DisarmIntent.self, forKey: .disarm)
        let installBundle = try container.decodeIfPresent(
            InstallBundleRequest.self,
            forKey: .installBundle
        )
        let selectExit = try container.decodeIfPresent(
            SelectExitRequest.self,
            forKey: .selectExit
        )
        let status = try container.decodeIfPresent(HelperStatus.self, forKey: .status)
        let error = try container.decodeIfPresent(HelperErrorBody.self, forKey: .error)
        if let arm, arm.schemaVersion != HelperProtocolVersion.current {
            throw HelperProtocolError.unsupportedVersion(arm.schemaVersion)
        }
        if let disarm, disarm.schemaVersion != HelperProtocolVersion.current {
            throw HelperProtocolError.unsupportedVersion(disarm.schemaVersion)
        }
        if let installBundle, installBundle.schemaVersion != HelperProtocolVersion.current {
            throw HelperProtocolError.unsupportedVersion(installBundle.schemaVersion)
        }
        if let selectExit, selectExit.schemaVersion != HelperProtocolVersion.current {
            throw HelperProtocolError.unsupportedVersion(selectExit.schemaVersion)
        }
        let envelope = HelperEnvelope(
            version: version,
            kind: kind,
            arm: arm,
            disarm: disarm,
            installBundle: installBundle,
            selectExit: selectExit,
            status: status,
            error: error
        )
        guard envelope.shapeIsValid else {
            throw HelperProtocolError.malformed
        }
        self = envelope
    }

    public func encode(to encoder: Encoder) throws {
        guard shapeIsValid, version == HelperProtocolVersion.current else {
            throw HelperProtocolError.malformed
        }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(version, forKey: .version)
        try container.encode(kind, forKey: .kind)
        try container.encodeIfPresent(arm, forKey: .arm)
        try container.encodeIfPresent(disarm, forKey: .disarm)
        try container.encodeIfPresent(installBundle, forKey: .installBundle)
        try container.encodeIfPresent(selectExit, forKey: .selectExit)
        try container.encodeIfPresent(status, forKey: .status)
        try container.encodeIfPresent(error, forKey: .error)
    }

    private init(
        version: Int,
        kind: HelperMessageKind,
        arm: ArmIntent?,
        disarm: DisarmIntent?,
        installBundle: InstallBundleRequest?,
        selectExit: SelectExitRequest?,
        status: HelperStatus?,
        error: HelperErrorBody?
    ) {
        self.version = version
        self.kind = kind
        self.arm = arm
        self.disarm = disarm
        self.installBundle = installBundle
        self.selectExit = selectExit
        self.status = status
        self.error = error
    }

    private var shapeIsValid: Bool {
        switch kind {
        case .arm:
            return arm != nil && disarm == nil && installBundle == nil && selectExit == nil && status == nil && error == nil
        case .disarm:
            return disarm != nil && arm == nil && installBundle == nil && selectExit == nil && status == nil && error == nil
        case .installBundle:
            return installBundle != nil && arm == nil && disarm == nil && selectExit == nil && status == nil && error == nil
        case .selectExit:
            return selectExit != nil && arm == nil && disarm == nil && installBundle == nil && status == nil && error == nil
        case .status:
            return status != nil && arm == nil && disarm == nil && installBundle == nil && selectExit == nil && error == nil
        case .statusRead, .kernelPause, .clearBrokenLoopback:
            return arm == nil && disarm == nil && installBundle == nil && selectExit == nil && status == nil && error == nil
        case .error:
            return error != nil && arm == nil && disarm == nil && installBundle == nil && selectExit == nil && status == nil
        }
    }

    private static func checkSchema(_ version: Int) throws {
        guard version == HelperProtocolVersion.current else {
            throw HelperProtocolError.unsupportedVersion(version)
        }
    }

    private enum CodingKeys: String, CodingKey {
        case version
        case kind
        case arm
        case disarm
        case installBundle = "install_bundle"
        case selectExit = "select_exit"
        case status
        case error
    }
}
