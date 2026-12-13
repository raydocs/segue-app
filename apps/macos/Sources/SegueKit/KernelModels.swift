import Foundation

/// JSON the kernel control API returns.
///
/// `GET /v1/status` (and the POST replies) use this shape. `state` is the
/// coarse value the menu may show. `posture` is finer. `tun` says whether a
/// utun is actually up. A click is not a status.

public enum KernelState: String, Codable, Equatable, Sendable {
    case connected
    case reconnecting
    case disconnected
}

public enum KernelPosture: String, Codable, Equatable, Sendable {
    case connecting
    case connected
    case reconnecting
    case error
    case disconnected
}

public enum PolicySource: String, Codable, Equatable, Sendable {
    case inline
    case signed
}

public enum TunRoutes: String, Codable, Equatable, Sendable {
    case absent
    case installed
}

public struct ControlRefusal: Codable, Equatable, Sendable {
    public var exit: String
    /// Relay `REJECT` code. `1` is a version mismatch, `2` is auth.
    public var code: Int

    public init(exit: String, code: Int) {
        self.exit = exit
        self.code = code
    }
}

public struct KernelPolicyStatus: Codable, Equatable, Sendable {
    public var source: PolicySource
    public var valid: Bool
    public var version: UInt64?
    public var expiresAt: UInt64?
    public var highWater: UInt64

    enum CodingKeys: String, CodingKey {
        case source
        case valid
        case version
        case expiresAt = "expires_at"
        case highWater = "high_water"
    }

    public init(
        source: PolicySource,
        valid: Bool,
        version: UInt64?,
        expiresAt: UInt64?,
        highWater: UInt64
    ) {
        self.source = source
        self.valid = valid
        self.version = version
        self.expiresAt = expiresAt
        self.highWater = highWater
    }
}

public struct TunState: Codable, Equatable, Sendable {
    public var interfaceName: String?
    public var routes: TunRoutes

    enum CodingKeys: String, CodingKey {
        case interfaceName = "interface"
        case routes
    }

    public init(interfaceName: String?, routes: TunRoutes) {
        self.interfaceName = interfaceName
        self.routes = routes
    }
}

public struct KernelExitQuality: Codable, Equatable, Sendable {
    public var srttMs: UInt64?
    public var loss: Double?
    public var stalls: UInt64?

    enum CodingKeys: String, CodingKey {
        case srttMs = "srtt_ms"
        case loss
        case stalls
    }

    public init(srttMs: UInt64?, loss: Double, stalls: UInt64) {
        self.srttMs = srttMs
        self.loss = loss
        self.stalls = stalls
    }

    public init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        srttMs = try? fields.decode(UInt64.self, forKey: .srttMs)
        stalls = try? fields.decode(UInt64.self, forKey: .stalls)
        if let ratio = try? fields.decode(Double.self, forKey: .loss), (0...1).contains(ratio) {
            loss = ratio
        }
    }

    // Before the first control PONG the kernel also supplies two zero
    // counters. They alone are not evidence of a measured path.
    public var measured: Bool { srttMs != nil || (loss ?? 0) > 0 || (stalls ?? 0) > 0 }

    public var replayText: String? {
        guard measured, let loss else { return nil }
        return loss > 0 && loss < 0.001 ? "<0.1%" : String(format: "%.1f%%", loss * 100)
    }
}

/// The exit's carrier ladder: which carrier new dials use (`kind` is a
/// fixed code: `reality`, `hy2`, `xhttp_reality`, `other`) and how often
/// it fell back and recovered since the kernel started.
public struct KernelExitCarrier: Codable, Equatable, Sendable {
    public var rung: Int
    public var kind: String
    public var fallbacks: UInt64
    public var recoveries: UInt64

    public init(rung: Int, kind: String, fallbacks: UInt64, recoveries: UInt64) {
        self.rung = rung
        self.kind = kind
        self.fallbacks = fallbacks
        self.recoveries = recoveries
    }
}

public struct KernelExitInfo: Codable, Equatable, Sendable, Identifiable {
    public var name: String
    public var quality: KernelExitQuality?
    public var carrier: KernelExitCarrier?

    public var id: String { name }

    /// The kernel's name remains the selection key. Preserve custom names verbatim.
    public static func displayName(_ name: String) -> String {
        switch name {
        case "ny": return "纽约"
        case "la": return "洛杉矶"
        default: return name
        }
    }

    public init(name: String, quality: KernelExitQuality? = nil, carrier: KernelExitCarrier? = nil) {
        self.name = name
        self.quality = quality
        self.carrier = carrier
    }

    public init(from decoder: Decoder) throws {
        if let legacy = try? decoder.singleValueContainer().decode(String.self) {
            name = legacy
            return
        }
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        name = try fields.decode(String.self, forKey: .name)
        quality = try? fields.decode(KernelExitQuality.self, forKey: .quality)
        carrier = try? fields.decode(KernelExitCarrier.self, forKey: .carrier)
    }
}

public struct KernelStatus: Codable, Equatable, Sendable {
    public var state: KernelState
    public var posture: KernelPosture
    public var exitChoice: String
    public var currentExit: String?
    public var exits: [String]
    public var exitDetails: [KernelExitInfo]
    public var revoked: Bool
    public var controlRefused: [ControlRefusal]
    public var policy: KernelPolicyStatus
    public var tun: TunState

    enum CodingKeys: String, CodingKey {
        case state
        case posture
        case exitChoice = "exit_choice"
        case currentExit = "current_exit"
        case exits
        case revoked
        case controlRefused = "control_refused"
        case policy
        case tun
    }

    public init(
        state: KernelState,
        posture: KernelPosture,
        exitChoice: String,
        currentExit: String?,
        exits: [String],
        revoked: Bool,
        controlRefused: [ControlRefusal],
        policy: KernelPolicyStatus,
        tun: TunState,
        exitDetails: [KernelExitInfo]? = nil
    ) {
        self.state = state
        self.posture = posture
        self.exitChoice = exitChoice
        self.currentExit = currentExit
        if let exitDetails {
            self.exitDetails = exitDetails
            self.exits = exits.isEmpty ? exitDetails.map(\.name) : exits
        } else {
            self.exits = exits
            self.exitDetails = exits.map { KernelExitInfo(name: $0, quality: nil) }
        }
        self.revoked = revoked
        self.controlRefused = controlRefused
        self.policy = policy
        self.tun = tun
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        state = try container.decode(KernelState.self, forKey: .state)
        posture = try container.decode(KernelPosture.self, forKey: .posture)
        exitChoice = try container.decode(String.self, forKey: .exitChoice)
        currentExit = try container.decodeIfPresent(String.self, forKey: .currentExit)
        exitDetails = try container.decode([KernelExitInfo].self, forKey: .exits)
        exits = exitDetails.map(\.name)
        revoked = try container.decode(Bool.self, forKey: .revoked)
        controlRefused = try container.decode([ControlRefusal].self, forKey: .controlRefused)
        policy = try container.decode(KernelPolicyStatus.self, forKey: .policy)
        tun = try container.decode(TunState.self, forKey: .tun)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(state, forKey: .state)
        try container.encode(posture, forKey: .posture)
        try container.encode(exitChoice, forKey: .exitChoice)
        try container.encode(currentExit, forKey: .currentExit)
        if exitDetails.contains(where: { $0.quality != nil || $0.carrier != nil }) {
            try container.encode(exitDetails, forKey: .exits)
        } else {
            try container.encode(exits, forKey: .exits)
        }
        try container.encode(revoked, forKey: .revoked)
        try container.encode(controlRefused, forKey: .controlRefused)
        try container.encode(policy, forKey: .policy)
        try container.encode(tun, forKey: .tun)
    }

    /// The menu shows connected only from this snapshot: kernel `state` is
    /// `connected`, the device was not revoked, and a utun has its routes.
    public var showsConnected: Bool {
        guard !revoked, state == .connected, tun.routes == .installed else {
            return false
        }
        guard let name = tun.interfaceName, !name.isEmpty else {
            return false
        }
        return true
    }

    /// Short copy for the menu. Internal refusal codes stay off this line.
    public var statusLine: String {
        if revoked {
            return "此设备已被撤销。"
        }
        if showsConnected {
            if controlRefused.isEmpty {
                return "已连接。"
            }
            return "已连接。请重新连接或更新 Segue。"
        }
        switch state {
        case .connected:
            return "隧道尚未建立。"
        case .reconnecting:
            return "正在重新连接。"
        case .disconnected:
            return "未连接。"
        }
    }
}

public struct KernelErrorBody: Codable, Equatable, Sendable {
    public var error: String

    public init(error: String) {
        self.error = error
    }
}

/// `{"exit":"auto"}` body for `POST /v1/exit`.
public struct ExitSelection: Codable, Equatable, Sendable {
    public var exit: String

    public init(exit: String) {
        self.exit = exit
    }
}

/// On-disk token file the kernel writes: `{"addr":"127.0.0.1:port","token":"..."}`.
public struct ControlTokenFile: Codable, Equatable, Sendable {
    public var addr: String
    public var token: String

    public init(addr: String, token: String) {
        self.addr = addr
        self.token = token
    }
}
