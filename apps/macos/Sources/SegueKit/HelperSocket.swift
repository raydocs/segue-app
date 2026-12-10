import Darwin
import Foundation
import SegueHelperProtocol

/// One request, one reply, on the helper's unix socket.
///
/// Production connects to `SeguePaths.helperSocketPath`. Tests pass a
/// socketpair or a socket in a temp directory. One transaction is in flight
/// per socket value; callers that share a connection serialize themselves.
public protocol HelperSocket: Sendable {
    func transact(_ request: Data) async throws -> Data
}

public enum HelperSocketFailure: Error, Equatable {
    case notInstalled
    case accessDenied
    case closed
    case timedOut
    case failed
}

enum HelperLineIO {
    static let maxBytes = 12 * 1024 * 1024

    /// One transaction per socket value, so a stateless read never loses a
    /// pipelined line: nothing can follow on these descriptors.
    static func readLine(fd: Int32, limit: Int = maxBytes) throws -> Data? {
        do {
            return try BufferedLineSocketIO.readSingleLine(fd: fd, limit: limit)
        } catch BufferedLineSocketIOError.timeout {
            throw HelperSocketFailure.timedOut
        } catch BufferedLineSocketIOError.closed {
            throw HelperSocketFailure.closed
        } catch {
            throw HelperSocketFailure.failed
        }
    }

    static func writeLine(fd: Int32, _ payload: Data) throws {
        do {
            try BufferedLineSocketIO.writeLine(fd: fd, payload)
        } catch BufferedLineSocketIOError.closed {
            throw HelperSocketFailure.closed
        } catch {
            throw HelperSocketFailure.failed
        }
    }

    static func writeAll(_ fd: Int32, _ data: Data) throws {
        do {
            try BufferedLineSocketIO.writeAll(fd, data)
        } catch BufferedLineSocketIOError.closed {
            throw HelperSocketFailure.closed
        } catch {
            throw HelperSocketFailure.failed
        }
    }
}

/// Connects to a filesystem unix socket, exchanges one line, and closes.
public final class UnixHelperSocket: HelperSocket, @unchecked Sendable {
    private let path: String
    private let timeoutSeconds: Int
    private let queue = DispatchQueue(label: "segue.helper.socket")

    public init(path: String, timeoutSeconds: Int = 8) {
        self.path = path
        self.timeoutSeconds = max(1, timeoutSeconds)
    }

    public func transact(_ request: Data) async throws -> Data {
        let path = self.path
        let timeoutSeconds = self.timeoutSeconds
        return try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do {
                    let reply = try UnixHelperSocket.exchange(
                        path: path,
                        request: request,
                        timeoutSeconds: timeoutSeconds
                    )
                    continuation.resume(returning: reply)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func exchange(path: String, request: Data, timeoutSeconds: Int) throws -> Data {
        try requireSocketPath(path)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw HelperSocketFailure.failed
        }
        defer { _ = Darwin.close(fd) }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var noSignal: Int32 = 1
        _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSignal,
            socklen_t(MemoryLayout.size(ofValue: noSignal))
        )
        setTimeout(fd, seconds: timeoutSeconds)
        try connect(fd, path: path)
        try HelperLineIO.writeLine(fd: fd, request)
        guard let line = try HelperLineIO.readLine(fd: fd) else {
            throw HelperSocketFailure.closed
        }
        return line
    }

    private static func requireSocketPath(_ path: String) throws {
        var info = stat()
        let result = path.withCString { stat($0, &info) }
        if result == 0 {
            return
        }
        switch errno {
        case EACCES, EPERM:
            throw HelperSocketFailure.accessDenied
        default:
            throw HelperSocketFailure.notInstalled
        }
    }

    private static func connect(_ fd: Int32, path: String) throws {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard path.utf8.count < capacity else {
            throw HelperSocketFailure.failed
        }
        path.withCString { cString in
            withUnsafeMutablePointer(to: &address.sun_path) { pathPointer in
                pathPointer.withMemoryRebound(to: CChar.self, capacity: capacity) { dest in
                    _ = strncpy(dest, cString, capacity - 1)
                    dest[capacity - 1] = 0
                }
            }
        }
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sock in
                Darwin.connect(fd, sock, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if result == 0 {
            return
        }
        switch errno {
        case ENOENT, ECONNREFUSED, ENOTSOCK, ENOTDIR, ECONNRESET:
            throw HelperSocketFailure.notInstalled
        case EACCES, EPERM:
            throw HelperSocketFailure.accessDenied
        case EAGAIN, EWOULDBLOCK, ETIMEDOUT:
            throw HelperSocketFailure.timedOut
        default:
            throw HelperSocketFailure.failed
        }
    }

    private static func setTimeout(_ fd: Int32, seconds: Int) {
        var timeout = timeval(tv_sec: seconds, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    }
}

/// An already-connected descriptor, such as one end of a socketpair.
final class DescriptorHelperSocket: HelperSocket, @unchecked Sendable {
    private let fd: Int32
    private let queue = DispatchQueue(label: "segue.helper.fd")

    init(fd: Int32) {
        self.fd = fd
    }

    func transact(_ request: Data) async throws -> Data {
        let fd = self.fd
        return try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do {
                    try HelperLineIO.writeLine(fd: fd, request)
                    guard let line = try HelperLineIO.readLine(fd: fd) else {
                        throw HelperSocketFailure.closed
                    }
                    continuation.resume(returning: line)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
