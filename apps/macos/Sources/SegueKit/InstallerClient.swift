import Darwin
import Foundation
import SegueHelperProtocol

/// Failures from `/var/run/segue-installer.sock`.
public enum InstallerClientError: Error, Equatable {
    case notInstalled
    case versionMismatch(Int?)
    case unauthorized
    case malformed
    case rejected(code: String, message: String)
    case transport
}

/// Socket client interface for `com.segue.installer`.
public protocol InstallerControlling: Sendable {
    /// Whether `/var/run/segue-installer.sock` exists on disk.
    var isInstalled: Bool { get }
    func install() async throws -> InstallerResult
}

/// Versioned JSON lines to `segue-installer` on `/var/run/segue-installer.sock`.
/// Timeout is 90 s so an install waiting on `.install.lock` (`flock`, up to
/// 60 s) plus `ditto`, `codesign`, and `launchctl bootstrap` finishes cleanly.
public final class InstallerClient: InstallerControlling, @unchecked Sendable {
    public static let defaultTimeoutSeconds = 90

    private let lane: Lane
    private let socketPath: String?

    public init(socket: any HelperSocket, socketPath: String? = nil) {
        lane = Lane(socket: socket)
        self.socketPath = socketPath
    }

    public static func connectedToInstallerSocket(
        path: String = SeguePaths.installerSocketPath,
        timeoutSeconds: Int = defaultTimeoutSeconds
    ) -> InstallerClient {
        InstallerClient(
            socket: UnixHelperSocket(path: path, timeoutSeconds: timeoutSeconds),
            socketPath: path
        )
    }

    public var isInstalled: Bool {
        guard let socketPath else {
            return true
        }
        var info = stat()
        if socketPath.withCString({ lstat($0, &info) }) == 0 {
            return true
        }
        return errno != ENOENT && errno != ENOTDIR
    }

    public func install() async throws -> InstallerResult {
        try await lane.roundTrip(InstallerEnvelope.install())
    }

    private actor Lane {
        private let socket: any HelperSocket

        init(socket: any HelperSocket) {
            self.socket = socket
        }

        func roundTrip(_ envelope: InstallerEnvelope) async throws -> InstallerResult {
            let request = try JSONEncoder().encode(envelope)
            let replyData: Data
            do {
                replyData = try await socket.transact(request)
            } catch {
                throw InstallerClient.mapTransport(error)
            }
            let reply: InstallerEnvelope
            do {
                reply = try JSONDecoder().decode(InstallerEnvelope.self, from: replyData)
            } catch let error as InstallerProtocolError {
                throw InstallerClient.map(error)
            } catch {
                throw InstallerClientError.malformed
            }
            return try InstallerClient.result(from: reply)
        }
    }

    private static func result(from reply: InstallerEnvelope) throws -> InstallerResult {
        switch reply.kind {
        case .result:
            guard let body = reply.result else {
                throw InstallerClientError.malformed
            }
            return body
        case .error:
            let code = reply.error?.code ?? ""
            let message = reply.error?.message ?? ""
            if code == InstallerErrorCode.unauthorized {
                throw InstallerClientError.unauthorized
            }
            if code == InstallerErrorCode.unsupportedVersion {
                throw InstallerClientError.versionMismatch(nil)
            }
            if code == InstallerErrorCode.malformed {
                throw InstallerClientError.malformed
            }
            throw InstallerClientError.rejected(code: code, message: message)
        case .install:
            throw InstallerClientError.malformed
        }
    }

    private static func mapTransport(_ failure: Error) -> InstallerClientError {
        if let failure = failure as? HelperSocketFailure {
            switch failure {
            case .notInstalled:
                return .notInstalled
            case .accessDenied:
                return .unauthorized
            case .closed, .timedOut, .failed:
                return .transport
            }
        }
        return .transport
    }

    private static func map(_ error: InstallerProtocolError) -> InstallerClientError {
        switch error {
        case let .unsupportedVersion(version):
            return .versionMismatch(version)
        case .malformed:
            return .malformed
        }
    }
}
