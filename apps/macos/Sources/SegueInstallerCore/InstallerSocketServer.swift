import Darwin
import Foundation
import SegueHelperCore
import SegueHelperProtocol

public enum InstallerSocketError: Error, Equatable {
    case alreadyStarted
    case activateFailed(Int32)
    case failed(String)
}

/// Decodes an `InstallerEnvelope` request into a reply for an already-admitted
/// peer (`bundlePath` and `uid` come from the peer's kernel credentials).
public final class InstallerSession {
    private let installer: any BundleInstalling

    public init(installer: any BundleInstalling) {
        self.installer = installer
    }

    public func handle(
        _ envelope: InstallerEnvelope,
        bundlePath: String,
        uid: uid_t
    ) -> InstallerEnvelope {
        guard envelope.kind == .install else {
            return InstallerEnvelope.failure(
                code: InstallerErrorCode.malformed,
                message: "the installer daemon only answers install"
            )
        }
        return InstallerEnvelope.result(installer.install(fromBundlePath: bundlePath, uid: uid))
    }
}

/// Line-oriented JSON server for `segue-installer`, one request at a time.
///
/// Evaluates the peer's uid and kernel audit-token signature before reading a
/// request line, and passes the peer's verified `.app` bundle path to
/// `InstallerSession`. Supports both filesystem bind (`--socket` in tests) and
/// an already-bound `launch_activate_socket` descriptor with an idle exit.
public final class InstallerSocketServer: @unchecked Sendable {
    public let path: String
    private let session: InstallerSession
    private let peers: PeerCredentialSource
    private let policyProvider: @Sendable () -> InstallerPeerPolicy
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var ownsSocketPath = false
    private var started = false
    private var stopped = false
    private var done: DispatchSemaphore?
    private var waiter: AcceptWaiter?

    public init(
        path: String,
        session: InstallerSession,
        peers: PeerCredentialSource,
        policy: InstallerPeerPolicy
    ) {
        self.path = path
        self.session = session
        self.peers = peers
        self.policyProvider = { policy }
    }

    public init(
        path: String,
        session: InstallerSession,
        peers: PeerCredentialSource,
        policyProvider: @escaping @Sendable () -> InstallerPeerPolicy
    ) {
        self.path = path
        self.session = session
        self.peers = peers
        self.policyProvider = policyProvider
    }

    public func start() throws {
        lock.lock()
        if started {
            lock.unlock()
            throw InstallerSocketError.alreadyStarted
        }
        started = true
        ownsSocketPath = true
        lock.unlock()

        let fd: Int32
        do {
            try unlinkSocketFile(path)
            fd = try unixSocket()
        } catch let error as UnixSocketError {
            throw InstallerSocketError.failed(String(describing: error))
        }
        var handedOff = false
        defer {
            if !handedOff {
                _ = Darwin.close(fd)
            }
        }
        do {
            setNonBlocking(fd, true)
            try bindUnixSocket(fd: fd, path: path)
            guard Darwin.listen(fd, 16) == 0 else {
                throw UnixSocketError.failed("listen", errno)
            }
        } catch let error as UnixSocketError {
            throw InstallerSocketError.failed(String(describing: error))
        }
        _ = path.withCString { chmod($0, 0o666) }

        let acceptWaiter: AcceptWaiter
        do {
            acceptWaiter = try AcceptWaiter()
        } catch {
            throw InstallerSocketError.failed(String(describing: error))
        }
        let semaphore = DispatchSemaphore(value: 0)
        lock.lock()
        listenFD = fd
        done = semaphore
        waiter = acceptWaiter
        handedOff = true
        lock.unlock()
        let thread = Thread { [weak self] in
            self?.acceptLoop(listenFD: fd, waiter: acceptWaiter, idleExitSeconds: nil)
            semaphore.signal()
        }
        thread.name = "segue-installer.accept"
        thread.start()
    }

    /// Serves a socket descriptor handed in by `launch_activate_socket` on a
    /// background thread, calling `onIdleExit` once `idleExitSeconds` pass
    /// without an active or new connection. Never unlinks `launchd`'s socket.
    public func startActivated(
        listenFD fd: Int32,
        idleExitSeconds: TimeInterval,
        onIdleExit: @escaping @Sendable () -> Void
    ) throws {
        let acceptWaiter: AcceptWaiter
        do {
            acceptWaiter = try AcceptWaiter()
        } catch {
            throw InstallerSocketError.failed(String(describing: error))
        }
        lock.lock()
        if started {
            lock.unlock()
            throw InstallerSocketError.alreadyStarted
        }
        started = true
        ownsSocketPath = false
        listenFD = fd
        let semaphore = DispatchSemaphore(value: 0)
        done = semaphore
        waiter = acceptWaiter
        lock.unlock()

        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        setNonBlocking(fd, true)

        let thread = Thread { [weak self] in
            self?.acceptLoop(
                listenFD: fd,
                waiter: acceptWaiter,
                idleExitSeconds: idleExitSeconds
            )
            semaphore.signal()
            if self?.isStopped() == false {
                onIdleExit()
            }
        }
        thread.name = "segue-installer.launchd"
        thread.start()
    }

    public func stop() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        let semaphore = done
        let acceptWaiter = waiter
        let shouldUnlink = ownsSocketPath
        lock.unlock()
        acceptWaiter?.wake()
        _ = semaphore?.wait(timeout: .now() + 5)
        lock.lock()
        let fd = listenFD
        listenFD = -1
        lock.unlock()
        if fd >= 0 {
            _ = Darwin.close(fd)
        }
        if shouldUnlink {
            _ = path.withCString { unlink($0) }
        }
    }

    private func isStopped() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func acceptLoop(
        listenFD: Int32,
        waiter: AcceptWaiter,
        idleExitSeconds: TimeInterval?
    ) {
        var lastActivity = ProcessInfo.processInfo.systemUptime
        while !isStopped() {
            let timeoutMS: Int32
            if let idleExitSeconds {
                let elapsed = ProcessInfo.processInfo.systemUptime - lastActivity
                let remaining = idleExitSeconds - elapsed
                if remaining <= 0 {
                    break
                }
                let millis = (remaining * 1000).rounded(.up)
                timeoutMS = Int32(clamping: max(1, Int(millis)))
            } else {
                timeoutMS = -1
            }
            switch waiter.wait(listenFD, timeoutMilliseconds: timeoutMS) {
            case .readable:
                guard !isStopped() else { return }
            case .timedOut, .stopped:
                return
            }
            let client = Darwin.accept(listenFD, nil, nil)
            if client < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                break
            }
            serve(client)
            lastActivity = ProcessInfo.processInfo.systemUptime
        }
    }

    private func serve(_ client: Int32) {
        defer { _ = Darwin.close(client) }
        _ = fcntl(client, F_SETFD, FD_CLOEXEC)
        setNonBlocking(client, false)
        var nosig: Int32 = 1
        _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout.size(ofValue: nosig)))
        setReceiveTimeout(client, seconds: 5)
        guard let admitted = admit(client) else { return }
        let reader = BufferedSocketLineReader(fd: client)
        while !isStopped() {
            do {
                guard let line = try reader.readLine(limit: LineIO.maxBytes) else { return }
                try handleLine(client, line, bundlePath: admitted.bundlePath, uid: admitted.uid)
            } catch BufferedLineSocketIOError.timeout, BufferedLineSocketIOError.tooLong,
                    LineIOError.timeout, LineIOError.tooLong {
                try? reply(client, InstallerEnvelope.failure(
                    code: InstallerErrorCode.malformed,
                    message: "request was empty, too long, or stalled"
                ))
                return
            } catch {
                try? reply(client, InstallerEnvelope.failure(
                    code: InstallerErrorCode.internalError,
                    message: "request failed"
                ))
                return
            }
        }
    }

    private func admit(_ client: Int32) -> (bundlePath: String, uid: uid_t)? {
        guard let peer = peers.authenticatedPeer(of: client) else {
            try? reply(client, InstallerEnvelope.failure(
                code: InstallerErrorCode.unauthorized,
                message: "peer identity unavailable"
            ))
            return nil
        }
        switch authorizeInstallerPeer(peer: peer, policy: policyProvider()) {
        case let .allow(bundlePath, uid):
            return (bundlePath, uid)
        case let .deny(reason):
            try? reply(client, InstallerEnvelope.failure(
                code: InstallerErrorCode.unauthorized,
                message: "peer denied: \(reason.rawValue)"
            ))
            return nil
        case .notAppBundle:
            try? reply(client, InstallerEnvelope.failure(
                code: InstallerErrorCode.unauthorized,
                message: "peer denied: not_app_bundle"
            ))
            return nil
        }
    }

    private func handleLine(
        _ client: Int32,
        _ line: Data,
        bundlePath: String,
        uid: uid_t
    ) throws {
        if line.isEmpty {
            try reply(client, InstallerEnvelope.failure(
                code: InstallerErrorCode.malformed,
                message: "empty request"
            ))
            return
        }
        do {
            let envelope = try JSONDecoder().decode(InstallerEnvelope.self, from: line)
            try reply(client, session.handle(envelope, bundlePath: bundlePath, uid: uid))
        } catch let error as InstallerProtocolError {
            switch error {
            case let .unsupportedVersion(version):
                try reply(client, InstallerEnvelope.failure(
                    code: InstallerErrorCode.unsupportedVersion,
                    message: "unsupported protocol version \(version)"
                ))
            case .malformed:
                try reply(client, InstallerEnvelope.failure(
                    code: InstallerErrorCode.malformed,
                    message: "malformed request"
                ))
            }
        } catch is DecodingError {
            try reply(client, InstallerEnvelope.failure(
                code: InstallerErrorCode.malformed,
                message: "malformed request"
            ))
        } catch {
            try reply(client, InstallerEnvelope.failure(
                code: InstallerErrorCode.internalError,
                message: "request failed"
            ))
        }
    }

    private func reply(_ client: Int32, _ envelope: InstallerEnvelope) throws {
        let data = try JSONEncoder().encode(envelope)
        try LineIO.writeLine(fd: client, payload: data)
    }
}
