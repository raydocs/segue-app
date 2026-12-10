import Darwin
import Foundation
import SegueHelperProtocol

public enum UnixSocketError: Error, Equatable {
    case pathTooLong(Int)
    case notASocket
    case failed(String, Int32)
}

public enum LineIOError: Error, Equatable {
    case read(Int32)
    case write(Int32)
    case timeout
    case tooLong
}

public enum LineIO {
    public static let maxBytes = 64 * 1024
    public static let maxBundleBytes = 12 * 1024 * 1024

    /// One-shot read. Connection-scoped readers (`BufferedSocketLineReader`)
    /// hold the bytes that follow a newline; use one of those when a caller
    /// reads several lines from the same descriptor.
    public static func readLine(fd: Int32, limit: Int = maxBytes) throws -> Data? {
        do {
            return try BufferedLineSocketIO.readSingleLine(fd: fd, limit: limit)
        } catch let BufferedLineSocketIOError.read(code) {
            throw LineIOError.read(code)
        } catch BufferedLineSocketIOError.timeout {
            throw LineIOError.timeout
        } catch BufferedLineSocketIOError.tooLong {
            throw LineIOError.tooLong
        } catch let BufferedLineSocketIOError.write(code) {
            throw LineIOError.write(code)
        } catch BufferedLineSocketIOError.closed {
            throw LineIOError.write(EPIPE)
        }
    }

    public static func writeLine(fd: Int32, payload: Data) throws {
        do {
            try BufferedLineSocketIO.writeLine(fd: fd, payload, newline: .always)
        } catch let BufferedLineSocketIOError.write(code) {
            throw LineIOError.write(code)
        } catch BufferedLineSocketIOError.closed {
            throw LineIOError.write(EPIPE)
        } catch {
            throw LineIOError.write(errno)
        }
    }

    public static func writeAll(_ fd: Int32, _ data: Data) throws {
        do {
            try BufferedLineSocketIO.writeAll(fd, data)
        } catch let BufferedLineSocketIOError.write(code) {
            throw LineIOError.write(code)
        } catch BufferedLineSocketIOError.closed {
            throw LineIOError.write(EPIPE)
        } catch {
            throw LineIOError.write(errno)
        }
    }
}

public func unixSocket() throws -> Int32 {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw UnixSocketError.failed("socket", errno)
    }
    _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    var nosig: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout.size(ofValue: nosig)))
    return fd
}

public func setNonBlocking(_ fd: Int32, _ enabled: Bool) {
    let flags = fcntl(fd, F_GETFL)
    guard flags >= 0 else { return }
    let updated = enabled ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK)
    _ = fcntl(fd, F_SETFL, updated)
}

public func setReceiveTimeout(_ fd: Int32, seconds: Int) {
    var tv = timeval(tv_sec: seconds, tv_usec: 0)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
}

public func bindUnixSocket(fd: Int32, path: String) throws {
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
    guard path.utf8.count <= maxLen else {
        throw UnixSocketError.pathTooLong(path.utf8.count)
    }
    let rc: Int32 = path.withCString { cString in
        withUnsafeMutablePointer(to: &addr.sun_path) { pathPointer in
            pathPointer.withMemoryRebound(to: CChar.self, capacity: maxLen + 1) { dest in
                _ = strncpy(dest, cString, maxLen)
            }
        }
        return withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sock in
                Darwin.bind(fd, sock, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }
    guard rc == 0 else {
        throw UnixSocketError.failed("bind", errno)
    }
}

public func connectUnixSocket(fd: Int32, path: String) throws {
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
    guard path.utf8.count <= maxLen else {
        throw UnixSocketError.pathTooLong(path.utf8.count)
    }
    let rc: Int32 = path.withCString { cString in
        withUnsafeMutablePointer(to: &addr.sun_path) { pathPointer in
            pathPointer.withMemoryRebound(to: CChar.self, capacity: maxLen + 1) { dest in
                _ = strncpy(dest, cString, maxLen)
            }
        }
        return withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sock in
                Darwin.connect(fd, sock, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }
    guard rc == 0 else {
        throw UnixSocketError.failed("connect", errno)
    }
}

public func unlinkSocketFile(_ path: String) throws {
    var info = stat()
    let exists = path.withCString { lstat($0, &info) }
    guard exists == 0 else { return }
    guard (info.st_mode & S_IFMT) == S_IFSOCK else {
        throw UnixSocketError.notASocket
    }
    _ = path.withCString { unlink($0) }
}

/// Blocks an accept thread until its listen socket is readable or another
/// thread calls `wake()`. A sleeping listener costs no wakeups, and `stop()`
/// still ends the wait at once without closing the socket under the thread.
public final class AcceptWaiter {
    private let readFD: Int32
    private let writeFD: Int32

    public init() throws {
        var fds: [Int32] = [-1, -1]
        guard Darwin.pipe(&fds) == 0 else {
            throw UnixSocketError.failed("pipe", errno)
        }
        readFD = fds[0]
        writeFD = fds[1]
        for fd in fds {
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            setNonBlocking(fd, true)
        }
    }

    deinit {
        _ = Darwin.close(readFD)
        _ = Darwin.close(writeFD)
    }

    public enum Outcome: Equatable {
        case readable
        case timedOut
        case stopped
    }

    /// True when `listenFD` is readable, false once woken or on a poll
    /// error other than EINTR.
    public func waitReadable(_ listenFD: Int32) -> Bool {
        wait(listenFD, timeoutMilliseconds: -1) == .readable
    }

    /// Sleeps until `listenFD` is readable, `wake()` is called, or
    /// `timeoutMilliseconds` elapses (`-1` waits indefinitely with zero idle
    /// wakeups).
    public func wait(_ listenFD: Int32, timeoutMilliseconds: Int32) -> Outcome {
        var fds = [
            pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0),
            pollfd(fd: readFD, events: Int16(POLLIN), revents: 0),
        ]
        while true {
            let ready = poll(&fds, 2, timeoutMilliseconds)
            if ready < 0 {
                if errno == EINTR { continue }
                return .stopped
            }
            if ready == 0 {
                return .timedOut
            }
            if fds[1].revents != 0 { return .stopped }
            if fds[0].revents != 0 { return .readable }
        }
    }

    public func wake() {
        var byte: UInt8 = 1
        _ = Darwin.write(writeFD, &byte, 1)
    }
}
