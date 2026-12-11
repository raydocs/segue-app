import CryptoKit
import Darwin
import Foundation
import SegueAILayer

public struct SequenceFloorRecord: Codable, Equatable, Sendable {
    public var sequence: UInt64
    public var digest: String

    public init(sequence: UInt64, digest: String) {
        self.sequence = sequence
        self.digest = digest
    }
}

public struct BootstrapFloorsState: Codable, Equatable, Sendable {
    public var catalogFloor: SequenceFloorRecord?
    public var policyFloor: SequenceFloorRecord?
    public var ticketFloor: SequenceFloorRecord?
    public var lastServerTime: UInt64
    public var lastPolicyVersion: UInt64?
    public var lastCatalogRevision: UInt64?
    public var lastTicketNotAfter: UInt64?

    public init(
        catalogFloor: SequenceFloorRecord? = nil,
        policyFloor: SequenceFloorRecord? = nil,
        ticketFloor: SequenceFloorRecord? = nil,
        lastServerTime: UInt64 = 0,
        lastPolicyVersion: UInt64? = nil,
        lastCatalogRevision: UInt64? = nil,
        lastTicketNotAfter: UInt64? = nil
    ) {
        self.catalogFloor = catalogFloor
        self.policyFloor = policyFloor
        self.ticketFloor = ticketFloor
        self.lastServerTime = lastServerTime
        self.lastPolicyVersion = lastPolicyVersion
        self.lastCatalogRevision = lastCatalogRevision
        self.lastTicketNotAfter = lastTicketNotAfter
    }
}

public enum BootstrapAdmissionError: Error, Equatable, Sendable {
    case noTrustedKeys
    case duplicateKey
    case badKey
    case unknownKey
    case badSignature
    case oversized
    case malformed(String)
    case schema
    case expired
    case rollback
    case digestConflict
    case wrongDevice
    case untrustedOutbound
    case nonPublicIP
    case invalidRelay
    case invalidName
    case stateUnreadable
    /// Rule 9: a `direct` rule covers an AI name or prefix.
    case directRuleCoversAI(rule: String, ai: String)

    public var userMessage: String {
        switch self {
        case .badSignature, .unknownKey, .badKey, .noTrustedKeys, .duplicateKey:
            return "Could not verify signed configuration from the cloud."
        case .expired:
            return "The configuration or device ticket from the cloud has expired."
        case .rollback, .digestConflict:
            return "Refused a stale or conflicting configuration update."
        case .wrongDevice:
            return "The cloud issued a ticket for a different device."
        case .untrustedOutbound, .nonPublicIP, .invalidRelay, .invalidName, .schema, .malformed, .oversized,
             .directRuleCoversAI:
            return "The cloud returned an invalid configuration."
        case .stateUnreadable:
            return "Stored security state on this Mac could not be read."
        }
    }
}

public struct AdmittedCatalogNode: Equatable, Sendable {
    public let id: UInt64
    public let name: String
    public let region: String
    public let relay: String
    public let egressGroup: String?
    public let outboundJSON: Data
    /// Carriers to the same server after `outboundJSON`, in fallback order.
    public let fallbackJSON: [Data]

    public init(
        id: UInt64,
        name: String,
        region: String,
        relay: String,
        egressGroup: String?,
        outboundJSON: Data,
        fallbackJSON: [Data] = []
    ) {
        self.id = id
        self.name = name
        self.region = region
        self.relay = relay
        self.egressGroup = egressGroup
        self.outboundJSON = outboundJSON
        self.fallbackJSON = fallbackJSON
    }
}

public struct AdmittedBootstrapBundle: Equatable, Sendable {
    public let catalogRevision: UInt64
    public let policyVersion: UInt64
    public let ticketNotAfter: UInt64
    public let kernelConfigJSON: String
    public let policyBundleJSON: String
    public let deviceTicket: String
    public let aiLockExtraText: String
    public let nextState: BootstrapFloorsState
}

public final class BootstrapStateStore {
    public static let fileName = "bootstrap-state.json"

    public let fileURL: URL

    public init(configFolder: URL) {
        self.fileURL = configFolder.appendingPathComponent(Self.fileName)
    }

    public func load(fileManager: FileManager = .default) throws -> BootstrapFloorsState {
        guard fileManager.fileExists(atPath: fileURL.path) else {
            return BootstrapFloorsState()
        }
        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch {
            throw BootstrapAdmissionError.stateUnreadable
        }
        do {
            return try JSONDecoder().decode(BootstrapFloorsState.self, from: data)
        } catch {
            throw BootstrapAdmissionError.stateUnreadable
        }
    }

    public func save(_ state: BootstrapFloorsState, fileManager: FileManager = .default) throws {
        try fileManager.createDirectory(
            at: fileURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(state)
        try BootstrapAdmission.writeAtomicFile(at: fileURL.path, data: data, mode: 0o600)
    }
}

public enum BootstrapAdmission {
    public static let maxCatalogBytes = 1 << 20
    public static let maxPolicyBytes = 8 << 20
    public static let maxTicketBytes = 2048
    public static let maxNodes = 200

    private static let catalogContext = Data("segue-catalog-v1\0".utf8)
    private static let policyContext = Data("segue-policy-v1\0".utf8)
    private static let ticketContext = Data("segue-ticket-v1\n".utf8)

    private static let reservedRouteNames: Set<String> = [
        "auto", "direct", "reject", "block", "proxy", "overseas",
    ]
    private static let forbiddenOutboundKeys: Set<String> = [
        "skip-cert-verify",
        "skip_cert_verify",
        "skipCertVerify",
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "danger_accept_invalid_certs",
    ]
    private static let catalogDocKeys: Set<String> = [
        "schemaVersion", "revision", "issued_at", "expires_at", "ai_route", "nodes",
    ]
    private static let catalogNodeKeys: Set<String> = [
        "id", "name", "region", "outbound", "relay", "node_id", "egress_group", "roles", "fallbacks",
    ]
    /// Carriers a node may list after its first; the kernel takes at most 3.
    static let maxFallbacks = 3

    public static func admitAndPrepare(
        response: BootstrapResponse,
        serverDateHeaderUnix: UInt64?,
        configuration: CloudConfiguration,
        previousState: BootstrapFloorsState,
        expectedDeviceId: UInt64,
        nowUnix: UInt64,
        builtInAILock: AILockList = AILockList()
    ) throws -> AdmittedBootstrapBundle {
        let catalogKeys = try buildKeyMap(configuration.catalogPublicKeys)
        let policyKeys = try buildKeyMap(configuration.policyPublicKeys)
        let ticketKeys = try buildKeyMap(configuration.ticketPublicKeys)

        let effectiveNow = max(
            nowUnix,
            max(previousState.lastServerTime, max(response.serverTime, serverDateHeaderUnix ?? 0))
        )

        // 1. Admit catalog
        let catalogBytes = try canonicalEnvelopeData(response.catalog)
        guard catalogBytes.count <= maxCatalogBytes else {
            throw BootstrapAdmissionError.oversized
        }
        let catalogDigest = sha256Hex(catalogBytes)
        let catalogBodyBytes = try openEnvelope(
            envelope: response.catalog,
            context: catalogContext,
            keys: catalogKeys
        )
        let catalogInfo = try validateCatalogBody(
            catalogBodyBytes,
            nowUnix: effectiveNow,
            floor: previousState.catalogFloor,
            digest: catalogDigest
        )

        // 2. Admit policy envelope (forward original envelope bytes untouched cleanly)
        let policyBytes = try canonicalEnvelopeData(response.policy)
        guard policyBytes.count <= maxPolicyBytes else {
            throw BootstrapAdmissionError.oversized
        }
        let policyDigest = sha256Hex(policyBytes)
        let policyBodyBytes = try openEnvelope(
            envelope: response.policy,
            context: policyContext,
            keys: policyKeys
        )
        let policyInfo = try validatePolicyBody(
            policyBodyBytes,
            effectiveNow: effectiveNow,
            floor: previousState.policyFloor,
            digest: policyDigest,
            builtInAILock: builtInAILock
        )

        // 3. Admit SGT1 ticket
        let ticketInfo = try admitTicket(
            response.ticket,
            nowUnix: effectiveNow,
            keys: ticketKeys,
            floor: previousState.ticketFloor,
            expectedDeviceId: expectedDeviceId
        )

        // 4. Prepare kernel.json matching segue-client::prepare (enable_tun = true)
        let kernelConfigJSON = try prepareKernelConfig(
            listen: "127.0.0.1:1080",
            dnsListen: "127.0.0.1:15353",
            dnsDomestic: configuration.effectiveDomesticDNS,
            aiRoute: catalogInfo.aiRoute,
            nodes: catalogInfo.nodes,
            policyPublicKeys: configuration.policyPublicKeys
        )

        let policyBundleJSON = String(decoding: policyBytes, as: UTF8.self)
        let aiLockExtraText = renderAILockExtra(
            domains: policyInfo.aiDomains,
            cidrs: policyInfo.aiCidrs
        )

        let nextState = BootstrapFloorsState(
            catalogFloor: SequenceFloorRecord(sequence: catalogInfo.revision, digest: catalogDigest),
            policyFloor: SequenceFloorRecord(sequence: policyInfo.version, digest: policyDigest),
            ticketFloor: SequenceFloorRecord(sequence: ticketInfo.notAfter, digest: ticketInfo.digest),
            lastServerTime: max(previousState.lastServerTime, max(response.serverTime, serverDateHeaderUnix ?? 0)),
            lastPolicyVersion: policyInfo.version,
            lastCatalogRevision: catalogInfo.revision,
            lastTicketNotAfter: ticketInfo.notAfter
        )

        return AdmittedBootstrapBundle(
            catalogRevision: catalogInfo.revision,
            policyVersion: policyInfo.version,
            ticketNotAfter: ticketInfo.notAfter,
            kernelConfigJSON: kernelConfigJSON,
            policyBundleJSON: policyBundleJSON,
            deviceTicket: response.ticket,
            aiLockExtraText: aiLockExtraText,
            nextState: nextState
        )
    }

    /// Writes the user-folder artifacts. `saveState: false` leaves the
    /// floors state on disk untouched so a caller that still has to hand
    /// the bundle to the helper can advance the state only after that
    /// succeeds; it must then call `stateStore.save(bundle.nextState, …)`
    /// itself. The default is `true` for callers that install in one step.
    public static func installToUserFolder(
        _ bundle: AdmittedBootstrapBundle,
        configFolder: URL,
        stateStore: BootstrapStateStore,
        fileManager: FileManager = .default,
        saveState: Bool = true
    ) throws {
        try fileManager.createDirectory(at: configFolder, withIntermediateDirectories: true)
        try writeAtomicFile(
            at: configFolder.appendingPathComponent("policy.bundle").path,
            data: Data(bundle.policyBundleJSON.utf8),
            mode: 0o644
        )
        try writeAtomicFile(
            at: configFolder.appendingPathComponent("device.ticket").path,
            data: Data(bundle.deviceTicket.utf8),
            mode: 0o600
        )
        try writeAtomicFile(
            at: configFolder.appendingPathComponent("kernel.json").path,
            data: Data(bundle.kernelConfigJSON.utf8),
            mode: 0o600
        )
        try writeAtomicFile(
            at: configFolder.appendingPathComponent("ai-lock.extra.txt").path,
            data: Data(bundle.aiLockExtraText.utf8),
            mode: 0o644
        )
        if saveState {
            try stateStore.save(bundle.nextState, fileManager: fileManager)
        }
    }

    // MARK: - envelope & crypto

    private static func buildKeyMap(
        _ keys: [CloudTrustedKey]
    ) throws -> [UInt32: Curve25519.Signing.PublicKey] {
        guard !keys.isEmpty else {
            throw BootstrapAdmissionError.noTrustedKeys
        }
        var map: [UInt32: Curve25519.Signing.PublicKey] = [:]
        for item in keys {
            if map[item.keyId] != nil {
                throw BootstrapAdmissionError.duplicateKey
            }
            guard let raw = Data(base64Encoded: item.publicKey.trimmingCharacters(in: .whitespacesAndNewlines)),
                  raw.count == 32,
                  let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
            else {
                throw BootstrapAdmissionError.badKey
            }
            map[item.keyId] = pub
        }
        return map
    }

    private static func canonicalEnvelopeData(_ envelope: SignedEnvelopeDTO) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(envelope)
    }

    private static func openEnvelope(
        envelope: SignedEnvelopeDTO,
        context: Data,
        keys: [UInt32: Curve25519.Signing.PublicKey]
    ) throws -> Data {
        guard let pubKey = keys[envelope.keyId] else {
            throw BootstrapAdmissionError.unknownKey
        }
        guard let bodyBytes = strictStandardBase64Decode(envelope.body),
              let sigBytes = strictStandardBase64Decode(envelope.sig),
              sigBytes.count == 64
        else {
            throw BootstrapAdmissionError.malformed("invalid envelope base64")
        }
        var signed = Data(capacity: context.count + bodyBytes.count)
        signed.append(context)
        signed.append(bodyBytes)
        guard pubKey.isValidSignature(sigBytes, for: signed) else {
            throw BootstrapAdmissionError.badSignature
        }
        return bodyBytes
    }

    // MARK: - catalog validation

    private struct CatalogInfo {
        var revision: UInt64
        var aiRoute: String
        var nodes: [AdmittedCatalogNode]
    }

    private static func validateCatalogBody(
        _ bodyBytes: Data,
        nowUnix: UInt64,
        floor: SequenceFloorRecord?,
        digest: String
    ) throws -> CatalogInfo {
        guard let rawObj = try? JSONSerialization.jsonObject(with: bodyBytes) as? [String: Any] else {
            throw BootstrapAdmissionError.malformed("catalog body not json object")
        }
        for key in rawObj.keys where !catalogDocKeys.contains(key) {
            throw BootstrapAdmissionError.malformed("unknown catalog field \(key)")
        }
        guard let schemaVersion = uint64Value(rawObj["schemaVersion"]), schemaVersion == 1 else {
            throw BootstrapAdmissionError.schema
        }
        guard let revision = uint64Value(rawObj["revision"]),
              let issuedAt = uint64Value(rawObj["issued_at"]),
              let expiresAt = uint64Value(rawObj["expires_at"])
        else {
            throw BootstrapAdmissionError.malformed("catalog timestamps missing")
        }
        guard issuedAt < expiresAt else {
            throw BootstrapAdmissionError.malformed("catalog issued_at >= expires_at")
        }
        guard nowUnix < expiresAt else {
            throw BootstrapAdmissionError.expired
        }
        guard let aiRoute = rawObj["ai_route"] as? String, isKernelExitName(aiRoute) else {
            throw BootstrapAdmissionError.invalidName
        }
        guard let rawNodes = rawObj["nodes"] as? [[String: Any]],
              !rawNodes.isEmpty,
              rawNodes.count <= maxNodes
        else {
            throw BootstrapAdmissionError.malformed("catalog nodes missing or oversized")
        }

        try checkFloor(sequence: revision, digest: digest, floor: floor)

        var seenIds = Set<UInt64>()
        var seenNames = Set<String>()
        var admitted: [AdmittedCatalogNode] = []
        for nodeObj in rawNodes {
            for key in nodeObj.keys where !catalogNodeKeys.contains(key) {
                throw BootstrapAdmissionError.malformed("unknown node field \(key)")
            }
            guard let id = uint64Value(nodeObj["id"]),
                  let nodeId = uint64Value(nodeObj["node_id"]),
                  id == nodeId,
                  let name = nodeObj["name"] as? String,
                  let region = nodeObj["region"] as? String,
                  let relayRaw = nodeObj["relay"] as? String,
                  let outboundRaw = nodeObj["outbound"] as? [String: Any]
            else {
                throw BootstrapAdmissionError.malformed("node missing required field")
            }
            guard isKernelExitName(name), name != aiRoute else {
                throw BootstrapAdmissionError.invalidName
            }
            guard seenNames.insert(name).inserted, seenIds.insert(id).inserted else {
                throw BootstrapAdmissionError.malformed("duplicate node id or name")
            }
            guard isValidLabel(region, max: 32) else {
                throw BootstrapAdmissionError.malformed("invalid region")
            }
            guard let normalizedRelay = normalizeSocketAddr(relayRaw) else {
                throw BootstrapAdmissionError.invalidRelay
            }
            var egressGroup: String?
            if let rawGroup = nodeObj["egress_group"] {
                if !(rawGroup is NSNull) {
                    guard let group = rawGroup as? String, isValidEgressGroup(group) else {
                        throw BootstrapAdmissionError.malformed("invalid egress_group")
                    }
                    egressGroup = group
                }
            }
            if let rawRoles = nodeObj["roles"] {
                guard let roles = rawRoles as? [String],
                      roles.allSatisfy({ $0 == "overseas" })
                else {
                    throw BootstrapAdmissionError.malformed("invalid roles")
                }
            }
            let sanitizedOutbound = try validateAndSanitizeOutbound(outboundRaw)
            let outboundData = try JSONSerialization.data(
                withJSONObject: sanitizedOutbound,
                options: [.sortedKeys, .withoutEscapingSlashes]
            )
            var fallbackData: [Data] = []
            if let rawFallbacks = nodeObj["fallbacks"] {
                guard let list = rawFallbacks as? [[String: Any]], list.count <= maxFallbacks else {
                    throw BootstrapAdmissionError.malformed("invalid fallbacks")
                }
                for raw in list {
                    fallbackData.append(try JSONSerialization.data(
                        withJSONObject: try validateAndSanitizeOutbound(raw),
                        options: [.sortedKeys, .withoutEscapingSlashes]
                    ))
                }
            }
            admitted.append(AdmittedCatalogNode(
                id: id,
                name: name,
                region: region,
                relay: normalizedRelay,
                egressGroup: egressGroup,
                outboundJSON: outboundData,
                fallbackJSON: fallbackData
            ))
        }
        return CatalogInfo(revision: revision, aiRoute: aiRoute, nodes: admitted)
    }

    private static func validateAndSanitizeOutbound(
        _ raw: [String: Any]
    ) throws -> [String: Any] {
        var sawPublicServer = false
        func walk(_ value: Any) throws {
            if let arr = value as? [Any] {
                for item in arr {
                    try walk(item)
                }
                return
            }
            if let dict = value as? [String: Any] {
                for (k, child) in dict {
                    if forbiddenOutboundKeys.contains(k) {
                        throw BootstrapAdmissionError.untrustedOutbound
                    }
                    if k == "role" {
                        guard let str = child as? String, str == "proxy" else {
                            throw BootstrapAdmissionError.untrustedOutbound
                        }
                    }
                    if k == "server" || k == "address" {
                        guard let ipStr = child as? String, isPublicLiteralIP(ipStr) else {
                            throw BootstrapAdmissionError.nonPublicIP
                        }
                        sawPublicServer = true
                    }
                    try walk(child)
                }
            }
        }
        try walk(raw)
        guard sawPublicServer else {
            throw BootstrapAdmissionError.nonPublicIP
        }
        var copy = raw
        copy.removeValue(forKey: "role")
        return copy
    }

    // MARK: - policy validation

    private struct PolicyInfo {
        var version: UInt64
        var expiresAt: UInt64
        var aiDomains: [String]
        var aiCidrs: [String]
    }

    private static func validatePolicyBody(
        _ bodyBytes: Data,
        effectiveNow: UInt64,
        floor: SequenceFloorRecord?,
        digest: String,
        builtInAILock: AILockList
    ) throws -> PolicyInfo {
        guard let obj = try? JSONSerialization.jsonObject(with: bodyBytes) as? [String: Any],
              let version = uint64Value(obj["version"]),
              let expiresAt = uint64Value(obj["expires_at"])
        else {
            throw BootstrapAdmissionError.malformed("policy body malformed")
        }
        guard effectiveNow < expiresAt else {
            throw BootstrapAdmissionError.expired
        }
        try checkFloor(sequence: version, digest: digest, floor: floor)

        let rawDomains = (obj["ai_domains"] as? [String]) ?? []
        let rawCidrs = (obj["ai_cidrs"] as? [String]) ?? []

        var seenDomains = Set<String>()
        var domains: [String] = []
        for raw in rawDomains {
            guard let canon = canonicalDomain(raw) else {
                throw BootstrapAdmissionError.malformed("invalid ai_domain")
            }
            if seenDomains.insert(canon).inserted {
                domains.append(canon)
            }
        }
        var seenCidrs = Set<String>()
        var cidrs: [String] = []
        for raw in rawCidrs {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isValidHostZeroCIDR(trimmed) else {
                throw BootstrapAdmissionError.malformed("invalid ai_cidr")
            }
            if seenCidrs.insert(trimmed).inserted {
                cidrs.append(trimmed)
            }
        }
        try checkDirectRules(
            obj["rules"],
            aiLock: try builtInAILock.merging(suffixes: domains, cidrs: cidrs)
        )
        return PolicyInfo(
            version: version,
            expiresAt: expiresAt,
            aiDomains: domains,
            aiCidrs: cidrs
        )
    }

    /// Rule 9 (`docs/design/macos.md`): refuse, never drop, a bundle whose
    /// `direct` rule covers an AI name or prefix, checked against the
    /// built-in list plus the bundle's own `ai_domains` and `ai_cidrs`. A
    /// correctly signed but wrong policy must not reach the helper.
    static func checkDirectRules(_ rawRules: Any?, aiLock: AILockList) throws {
        guard let rawRules else { return }
        guard let rules = rawRules as? [[String: Any]] else {
            throw BootstrapAdmissionError.malformed("policy rules malformed")
        }
        if let conflict = aiLock.firstDirectRuleConflict(rules: rules) {
            throw BootstrapAdmissionError.directRuleCoversAI(rule: conflict.rule, ai: conflict.ai)
        }
    }

    /// The built-in list shipped in the app (`Contents/Resources/ai-lock.txt`).
    /// A packaged app without a readable list fails closed: admitting a
    /// policy against an empty list would let a `direct` rule cover AI
    /// names. A bare build (tests, `swift run`) gets an empty list.
    public static func bundledAILock(bundle: Bundle = .main) throws -> AILockList {
        guard let url = bundle.url(forResource: "ai-lock", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8),
              let list = try? AILockList.parse(text)
        else {
            if bundle.isPackagedApp {
                throw BootstrapAdmissionError.malformed("built-in AI list missing")
            }
            return AILockList()
        }
        // A valid but empty or truncated list is no better than a missing
        // one: the shipped list must carry segue-core's floor.
        if bundle.isPackagedApp, !list.carriesProductFloor {
            throw BootstrapAdmissionError.malformed("built-in AI list lacks the product floor")
        }
        return list
    }

    // MARK: - ticket validation

    private struct TicketInfo {
        var notAfter: UInt64
        var digest: String
    }

    private struct TicketClaimsDTO: Decodable {
        var v: UInt64
        var keyId: UInt32
        var deviceId: UInt64
        var accountId: UInt64
        var plan: String
        var exitClasses: [String]
        var aiAnchorNodeId: UInt64
        var notBefore: UInt64
        var notAfter: UInt64

        enum CodingKeys: String, CodingKey {
            case v
            case keyId = "key_id"
            case deviceId = "device_id"
            case accountId = "account_id"
            case plan
            case exitClasses = "exit_classes"
            case aiAnchorNodeId = "ai_anchor_node_id"
            case notBefore = "not_before"
            case notAfter = "not_after"
        }
    }

    private static func admitTicket(
        _ ticket: String,
        nowUnix: UInt64,
        keys: [UInt32: Curve25519.Signing.PublicKey],
        floor: SequenceFloorRecord?,
        expectedDeviceId: UInt64
    ) throws -> TicketInfo {
        let ticketBytes = Data(ticket.utf8)
        guard !ticketBytes.isEmpty, ticketBytes.count <= maxTicketBytes else {
            throw BootstrapAdmissionError.oversized
        }
        let parts = ticket.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "SGT1" else {
            throw BootstrapAdmissionError.malformed("ticket format invalid")
        }
        let payloadStr = String(parts[1])
        let sigStr = String(parts[2])
        guard let payloadData = strictBase64UrlNoPadDecode(payloadStr),
              let sigData = strictBase64UrlNoPadDecode(sigStr),
              sigData.count == 64
        else {
            throw BootstrapAdmissionError.malformed("ticket base64url invalid")
        }
        let claims: TicketClaimsDTO
        do {
            claims = try JSONDecoder().decode(TicketClaimsDTO.self, from: payloadData)
        } catch {
            throw BootstrapAdmissionError.malformed("ticket claims invalid")
        }
        guard claims.v == 1 else {
            throw BootstrapAdmissionError.schema
        }
        guard let pubKey = keys[claims.keyId] else {
            throw BootstrapAdmissionError.unknownKey
        }
        var signed = Data(capacity: ticketContext.count + payloadData.count)
        signed.append(ticketContext)
        signed.append(payloadData)
        guard pubKey.isValidSignature(sigData, for: signed) else {
            throw BootstrapAdmissionError.badSignature
        }
        guard claims.deviceId == expectedDeviceId else {
            throw BootstrapAdmissionError.wrongDevice
        }
        guard claims.accountId > 0,
              !claims.exitClasses.isEmpty,
              claims.exitClasses.allSatisfy({ $0 == "overseas" || $0 == "ai" }),
              claims.notBefore < claims.notAfter
        else {
            throw BootstrapAdmissionError.malformed("ticket claims constraint failed")
        }
        guard nowUnix < claims.notAfter else {
            throw BootstrapAdmissionError.expired
        }
        let digest = sha256Hex(ticketBytes)
        try checkFloor(sequence: claims.notAfter, digest: digest, floor: floor)
        return TicketInfo(notAfter: claims.notAfter, digest: digest)
    }

    // MARK: - prepare kernel config

    public static func prepareKernelConfig(
        listen: String,
        dnsListen: String,
        dnsDomestic: [String],
        aiRoute: String,
        nodes: [AdmittedCatalogNode],
        policyPublicKeys: [CloudTrustedKey]
    ) throws -> String {
        var outbounds: [String: Any] = [:]
        var exits: [[String: Any]] = []
        for node in nodes {
            outbounds[node.name] = try JSONSerialization.jsonObject(with: node.outboundJSON)
            var exitEntry: [String: Any] = [
                "carrier": node.name,
                "name": node.name,
                "node_id": node.id,
                "relay": node.relay,
            ]
            if let group = node.egressGroup {
                exitEntry["egress_group"] = group
            }
            // Fallback carriers stay on this exit: the kernel moves down the
            // ladder on the same node, so AI traffic keeps its egress.
            if !node.fallbackJSON.isEmpty {
                var tags: [String] = []
                for (k, data) in node.fallbackJSON.enumerated() {
                    let tag = "\(node.name)#\(k + 1)"
                    outbounds[tag] = try JSONSerialization.jsonObject(with: data)
                    tags.append(tag)
                }
                exitEntry["fallbacks"] = tags
            }
            exits.append(exitEntry)
        }
        let keysArray: [[String: Any]] = policyPublicKeys.map { k in
            ["key_id": k.keyId, "public_key": k.publicKey]
        }
        let root: [String: Any] = [
            "control": [
                "listen": "127.0.0.1:0",
                "token_file": "control.json",
            ],
            "dns": [
                "domestic": dnsDomestic,
                "fake_ip_range": "198.18.0.0/15",
                "fake_ip_state": "fakeip.state",
                "listen": dnsListen,
            ],
            "exits": exits,
            "listen": listen,
            "outbounds": outbounds,
            "policy": [
                "ai_route": aiRoute,
                "bundle": "policy.bundle",
                "installed": "policy.installed",
                "public_keys": keysArray,
            ],
            "segue": [
                aiRoute: [
                    "exit_class": "ai",
                    "role": "home",
                    "ticket_file": "device.ticket",
                ],
                "overseas": [
                    "exit_class": "overseas",
                    "role": "proxy",
                    "ticket_file": "device.ticket",
                ],
            ],
            "sniff": [
                "max_bytes": 16384,
                "timeout_ms": 300,
            ],
            "tun": [String: Any](),
            "udp": [
                "idle_timeout_secs": 60,
            ],
        ]
        let data = try JSONSerialization.data(
            withJSONObject: root,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: - helpers

    private static func checkFloor(
        sequence: UInt64,
        digest: String,
        floor: SequenceFloorRecord?
    ) throws {
        guard let floor else { return }
        if sequence > floor.sequence {
            return
        }
        if sequence == floor.sequence {
            if digest == floor.digest {
                return
            }
            throw BootstrapAdmissionError.digestConflict
        }
        throw BootstrapAdmissionError.rollback
    }

    private static func renderAILockExtra(domains: [String], cidrs: [String]) -> String {
        var lines: [String] = []
        for d in domains {
            lines.append("suffix \(d)")
        }
        for c in cidrs {
            lines.append("cidr \(c)")
        }
        guard !lines.isEmpty else {
            return ""
        }
        return lines.joined(separator: "\n") + "\n"
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func uint64Value(_ raw: Any?) -> UInt64? {
        guard let num = raw as? NSNumber else { return nil }
        if CFGetTypeID(num) == CFBooleanGetTypeID() { return nil }
        let val = num.int64Value
        guard val >= 0 else { return nil }
        return UInt64(val)
    }

    private static func strictStandardBase64Decode(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count % 4 == 0 else { return nil }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        guard trimmed.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        return Data(base64Encoded: trimmed)
    }

    private static func strictBase64UrlNoPadDecode(_ raw: String) -> Data? {
        guard !raw.isEmpty, raw.count % 4 != 1 else { return nil }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard raw.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        var b64 = raw.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem == 2 { b64 += "==" } else if rem == 3 { b64 += "=" }
        return Data(base64Encoded: b64)
    }

    private static func isKernelExitName(_ name: String) -> Bool {
        guard (1...32).contains(name.count), !reservedRouteNames.contains(name) else {
            return false
        }
        return name.unicodeScalars.allSatisfy { s in
            (s.value >= 0x61 && s.value <= 0x7a) || (s.value >= 0x30 && s.value <= 0x39) || s == "-"
        }
    }

    private static func isValidLabel(_ value: String, max: Int) -> Bool {
        guard (1...max).contains(value.count) else { return false }
        return value.unicodeScalars.allSatisfy { s in
            (s.value >= 0x41 && s.value <= 0x5a) ||
                (s.value >= 0x61 && s.value <= 0x7a) ||
                (s.value >= 0x30 && s.value <= 0x39) ||
                s == "-" || s == "_"
        }
    }

    private static func isValidEgressGroup(_ value: String) -> Bool {
        isValidLabel(value, max: 64)
    }

    private static func canonicalDomain(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasPrefix(".") { s.removeFirst() }
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.count <= 253 else { return nil }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            guard (1...63).contains(label.count) else { return nil }
            guard label.first != "-", label.last != "-" else { return nil }
            let ok = label.unicodeScalars.allSatisfy { sc in
                (sc.value >= 0x61 && sc.value <= 0x7a) ||
                    (sc.value >= 0x30 && sc.value <= 0x39) ||
                    sc == "-"
            }
            guard ok else { return nil }
        }
        return s
    }

    private static func normalizeSocketAddr(_ raw: String) -> String? {
        guard !raw.contains(where: \.isWhitespace) else { return nil }
        let host: String
        let portStr: String
        if raw.hasPrefix("[") {
            guard let close = raw.range(of: "]:") else { return nil }
            host = String(raw[raw.index(after: raw.startIndex)..<close.lowerBound])
            portStr = String(raw[close.upperBound...])
            guard let v6 = parseIPv6(host), !v6.allSatisfy({ $0 == 0 }), !(v6[0] == 0xff) else {
                return nil
            }
            guard let port = UInt16(portStr), port > 0 else { return nil }
            return "[\(host)]:\(port)"
        } else {
            guard let colon = raw.lastIndex(of: ":") else { return nil }
            host = String(raw[..<colon])
            portStr = String(raw[raw.index(after: colon)...])
            guard let v4 = parseIPv4(host), !v4.allSatisfy({ $0 == 0 }), !(v4[0] >= 224 && v4[0] <= 239) else {
                return nil
            }
            guard let port = UInt16(portStr), port > 0 else { return nil }
            return "\(host):\(port)"
        }
    }

    private static func isPublicLiteralIP(_ raw: String) -> Bool {
        if let v4 = parseIPv4(raw) {
            return isPublicIPv4(v4)
        }
        if let v6 = parseIPv6(raw) {
            return isPublicIPv6(v6)
        }
        return false
    }

    private static func isPublicIPv4(_ o: [UInt8]) -> Bool {
        guard o.count == 4 else { return false }
        let a = o[0], b = o[1], c = o[2], d = o[3]
        if a == 10 { return false }
        if a == 172 && b >= 16 && b <= 31 { return false }
        if a == 192 && b == 168 { return false }
        if a == 127 { return false }
        if a == 169 && b == 254 { return false }
        if a == 255 && b == 255 && c == 255 && d == 255 { return false }
        if a == 0 || a >= 224 { return false }
        if a == 100 && (b & 0b1100_0000) == 64 { return false }
        if a == 198 && (b == 18 || b == 19) { return false }
        if a == 192 && b == 0 && c == 0 { return false }
        return true
    }

    private static func isPublicIPv6(_ b: [UInt8]) -> Bool {
        guard b.count == 16 else { return false }
        if b.allSatisfy({ $0 == 0 }) { return false }
        if b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1 { return false }
        if b[0] == 0xff { return false }
        if b[0] == 0xfe && (b[1] & 0xc0) == 0x80 { return false }
        if (b[0] & 0xfe) == 0xfc { return false }
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xff && b[11] == 0xff {
            return isPublicIPv4(Array(b[12..<16]))
        }
        return true
    }

    private static func parseIPv4(_ text: String) -> [UInt8]? {
        var addr = in_addr()
        guard text.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr.s_addr) { Array($0) }
    }

    private static func parseIPv6(_ text: String) -> [UInt8]? {
        guard !text.contains("%") else { return nil }
        var addr = in6_addr()
        guard text.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr) { Array($0.prefix(16)) }
    }

    private static func isValidHostZeroCIDR(_ raw: String) -> Bool {
        let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              String(prefix) == parts[1]
        else { return false }
        let ipStr = String(parts[0])
        if let v4 = parseIPv4(ipStr), prefix >= 0, prefix <= 32 {
            return hostBitsAreZero(v4, prefix: prefix)
        }
        if let v6 = parseIPv6(ipStr), prefix >= 0, prefix <= 128 {
            return hostBitsAreZero(v6, prefix: prefix)
        }
        return false
    }

    private static func hostBitsAreZero(_ bytes: [UInt8], prefix: Int) -> Bool {
        for (i, byte) in bytes.enumerated() {
            let bitBase = i * 8
            if bitBase >= prefix {
                if byte != 0 { return false }
            } else {
                let hostBits = bitBase + 8 - prefix
                if hostBits > 0, (byte & ((1 << UInt8(hostBits)) &- 1)) != 0 {
                    return false
                }
            }
        }
        return true
    }

    static func writeAtomicFile(at path: String, data: Data, mode: mode_t) throws {
        let tmp = "\(path).tmp.\(UUID().uuidString)"
        let fd = tmp.withCString { cPath in
            Darwin.open(cPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode)
        }
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var closed = false
        defer {
            if !closed {
                _ = Darwin.close(fd)
                _ = tmp.withCString { Darwin.unlink($0) }
            }
        }
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                written += n
            }
        }
        if Darwin.fchmod(fd, mode) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        if Darwin.fsync(fd) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        if Darwin.close(fd) != 0 {
            closed = true
            _ = tmp.withCString { Darwin.unlink($0) }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        closed = true
        if path.withCString({ dst in tmp.withCString { src in Darwin.rename(src, dst) } }) != 0 {
            let err = Int(errno)
            _ = tmp.withCString { Darwin.unlink($0) }
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }
    }
}
