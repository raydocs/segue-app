import Darwin
import Foundation

/// Byte-level failures from buffered line IO. Callers translate these into
/// their own error types so the wire behaviour of each socket stays as it was.
public enum BufferedLineSocketIOError: Error, Equatable {
    case read(Int32)
    case write(Int32)
    case timeout
    case tooLong
    case closed
}

/// Line-oriented reads and writes over a stream socket.
///
/// Reads pull `chunkSize` bytes per `read(2)` instead of one byte per syscall.
/// A single read can return bytes past the first newline; `BufferedSocketLineReader`
/// keeps those bytes for the next `readLine(limit:)` call on the same fd.
/// `readSingleLine` is for one-shot transactions where no second line can
/// follow on the descriptor.
public enum BufferedLineSocketIO {
    /// One read per 64 KiB. A 12 MiB bundle then costs under 200 syscalls
    /// instead of 12 million.
    public static let chunkSize = 65_536

    public enum NewlinePolicy: Sendable {
        /// Append `\n` only when the payload does not already end with one.
        case ensure
        /// Append `\n` even when the payload already ends with one.
        case always
    }

    /// Read one line without keeping state. Only for descriptors where one
    /// transaction is in flight, so no bytes can follow the newline.
    public static func readSingleLine(fd: Int32, limit: Int) throws -> Data? {
        let reader = BufferedSocketLineReader(fd: fd)
        return try reader.readLine(limit: limit)
    }

    public static func writeLine(
        fd: Int32,
        _ payload: Data,
        newline: NewlinePolicy = .ensure
    ) throws {
        let alreadyTerminated = payload.last == 0x0A
        try writeAll(fd, payload)
        if !alreadyTerminated || newline == .always {
            var byte: UInt8 = 0x0A
            try withUnsafeBytes(of: &byte) { raw in
                try writeRaw(fd, raw)
            }
        }
    }

    public static func writeAll(_ fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { raw in
            try writeRaw(fd, raw)
        }
    }

    private static func writeRaw(_ fd: Int32, _ raw: UnsafeRawBufferPointer) throws {
        guard let base = raw.baseAddress else { return }
        var sent = 0
        while sent < raw.count {
            let count = Darwin.write(fd, base.advanced(by: sent), raw.count - sent)
            if count < 0 {
                if errno == EINTR { continue }
                throw BufferedLineSocketIOError.write(errno)
            }
            if count == 0 {
                throw BufferedLineSocketIOError.closed
            }
            sent += count
        }
    }
}

/// One line reader per connection.
///
/// Holds the bytes that the last `read(2)` returned after the newline, so a
/// client that pipelines two requests into one `write(2)` does not lose the
/// second request. A line may be at most `limit` bytes, excluding the
/// newline; a longer one throws `.tooLong`. A trailing `\r` before the
/// newline is stripped. EOF with an empty buffer returns `nil`; EOF after
/// bytes without a newline returns those bytes.
public final class BufferedSocketLineReader {
    private let fd: Int32
    private var carry: Data
    /// Bytes at the end of `carry` that have already been searched for a
    /// newline. Avoids rescanning a multi-megabyte line on every read.
    private var scanned: Int
    private var chunk: [UInt8]

    public init(fd: Int32) {
        self.fd = fd
        self.carry = Data()
        self.scanned = 0
        self.chunk = [UInt8](repeating: 0, count: BufferedLineSocketIO.chunkSize)
    }

    public func readLine(limit: Int = BufferedLineSocketIO.chunkSize) throws -> Data? {
        while true {
            if let newline = findNewline() {
                var line = Data(carry[carry.startIndex..<newline])
                carry = Data(carry[carry.index(after: newline)...])
                scanned = 0
                if line.count > limit {
                    throw BufferedLineSocketIOError.tooLong
                }
                if line.last == 0x0D {
                    line.removeLast()
                }
                return line
            }
            if carry.count > limit {
                throw BufferedLineSocketIOError.tooLong
            }
            let count = chunk.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, BufferedLineSocketIO.chunkSize)
            }
            if count == 0 {
                if carry.isEmpty {
                    return nil
                }
                let line = carry
                carry = Data()
                scanned = 0
                return line
            }
            if count < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT {
                    throw BufferedLineSocketIOError.timeout
                }
                throw BufferedLineSocketIOError.read(errno)
            }
            carry.append(contentsOf: chunk[0..<count])
        }
    }

    private func findNewline() -> Data.Index? {
        guard scanned < carry.count else { return nil }
        let tail = carry.index(carry.startIndex, offsetBy: scanned)..<carry.endIndex
        guard let newline = carry[tail].firstIndex(of: 0x0A) else {
            scanned = carry.count
            return nil
        }
        return newline
    }
}
