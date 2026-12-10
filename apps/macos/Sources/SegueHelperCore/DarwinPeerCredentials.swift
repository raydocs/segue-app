import Darwin
import Foundation
import Security

public enum PeerCredentialError: Error, Equatable {
    case badRequirement(Int32)
}

/// Peer identity together with the on-disk bundle or binary path that the
/// kernel audit token resolved to (`SecCodeCopyStaticCode` + `SecCodeCopyPath`).
public struct AuthenticatedPeer: Equatable, Sendable {
    public var identity: PeerIdentity
    public var codePath: String?

    public init(identity: PeerIdentity, codePath: String? = nil) {
        self.identity = identity
        self.codePath = codePath
    }
}

/// Turns a connected unix socket into a `PeerIdentity`.
///
/// `getpeereid` supplies the uid. `LOCAL_PEERTOKEN` plus
/// `SecCodeCopyGuestWithAttributes` evaluates `requirement`. A uid we could
/// not read is `nil` (the server refuses). A signing failure is still an
/// identity, with `codeSigningSatisfied == false`, so the pure check can
/// tell the two refusals apart.
public protocol PeerCredentialSource: AnyObject {
    func identity(of socket: Int32) -> PeerIdentity?
    func authenticatedPeer(of socket: Int32) -> AuthenticatedPeer?
}

public extension PeerCredentialSource {
    func authenticatedPeer(of socket: Int32) -> AuthenticatedPeer? {
        guard let id = identity(of: socket) else {
            return nil
        }
        return AuthenticatedPeer(identity: id, codePath: nil)
    }
}

public final class DarwinPeerCredentials: PeerCredentialSource {
    private let requirement: SecRequirement

    public init(requirement requirementText: String) throws {
        var parsed: SecRequirement?
        let status = SecRequirementCreateWithString(
            requirementText as CFString,
            SecCSFlags(rawValue: 0),
            &parsed
        )
        guard status == errSecSuccess, let parsed else {
            throw PeerCredentialError.badRequirement(status)
        }
        requirement = parsed
    }

    public func identity(of socket: Int32) -> PeerIdentity? {
        authenticatedPeer(of: socket)?.identity
    }

    public func authenticatedPeer(of socket: Int32) -> AuthenticatedPeer? {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(socket, &uid, &gid) == 0 else {
            return nil
        }
        let (satisfied, codePath) = inspectGuest(socket)
        return AuthenticatedPeer(
            identity: PeerIdentity(uid: uid, codeSigningSatisfied: satisfied),
            codePath: codePath
        )
    }

    private func inspectGuest(_ socket: Int32) -> (satisfied: Bool, codePath: String?) {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        let tokenRC = withUnsafeMutablePointer(to: &token) { pointer in
            getsockopt(socket, SOL_LOCAL, LOCAL_PEERTOKEN, pointer, &length)
        }
        guard tokenRC == 0 else {
            return (false, nil)
        }
        let tokenData = Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)
        let attributes = [kSecGuestAttributeAudit as String: tokenData] as CFDictionary
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, SecCSFlags(rawValue: 0), &guest) == errSecSuccess,
              let guest
        else {
            return (false, nil)
        }
        let satisfied = SecCodeCheckValidity(guest, SecCSFlags(rawValue: 0), requirement) == errSecSuccess
        var staticCode: SecStaticCode?
        var url: CFURL?
        if SecCodeCopyStaticCode(guest, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess,
           let staticCode,
           SecCodeCopyPath(staticCode, SecCSFlags(rawValue: 0), &url) == errSecSuccess,
           let resolved = url as URL? {
            return (satisfied, resolved.path)
        }
        return (satisfied, nil)
    }
}
