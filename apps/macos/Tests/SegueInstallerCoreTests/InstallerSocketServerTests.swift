import Darwin
import Foundation
import SegueHelperCore
import SegueHelperProtocol
import XCTest

@testable import SegueInstallerCore

final class InstallerSocketServerTests: XCTestCase {
    func testAdmittedAppPeerInstallsFromVerifiedPeerBundleAndUid() throws {
        let harness = try InstallerHarness()
        defer { harness.stop() }
        harness.installer.nextResult = InstallerResult(outcome: InstallerOutcomeCode.installed)

        let reply = try harness.roundTrip(#"{"version":1,"kind":"install"}"#)
        XCTAssertEqual(reply.kind, .result)
        XCTAssertEqual(reply.result, InstallerResult(outcome: InstallerOutcomeCode.installed))
        XCTAssertEqual(harness.installer.calls.count, 1)
        XCTAssertEqual(harness.installer.calls.first?.bundlePath, "/Applications/Segue.app")
        XCTAssertEqual(harness.installer.calls.first?.uid, 501)
    }

    func testDeniedPeersAreRefusedWithoutCallingInstaller() throws {
        let harness = try InstallerHarness()
        defer { harness.stop() }

        // Non-admin user not in allowed-uid
        harness.peers.set(
            AuthenticatedPeer(
                identity: PeerIdentity(uid: 599, codeSigningSatisfied: true),
                codePath: "/Applications/Segue.app"
            )
        )
        let uidDenied = try harness.readRefusalOnConnect()
        XCTAssertEqual(uidDenied.error?.code, InstallerErrorCode.unauthorized)
        XCTAssertTrue(uidDenied.error?.message.contains("uid") == true)

        // Bad signature
        harness.peers.set(
            AuthenticatedPeer(
                identity: PeerIdentity(uid: 501, codeSigningSatisfied: false),
                codePath: "/Applications/Segue.app"
            )
        )
        let sigDenied = try harness.readRefusalOnConnect()
        XCTAssertEqual(sigDenied.error?.code, InstallerErrorCode.unauthorized)
        XCTAssertTrue(sigDenied.error?.message.contains("code_signing") == true)

        // Non-bundle peer
        harness.peers.set(
            AuthenticatedPeer(
                identity: PeerIdentity(uid: 501, codeSigningSatisfied: true),
                codePath: "/usr/bin/python3"
            )
        )
        let bundleDenied = try harness.readRefusalOnConnect()
        XCTAssertEqual(bundleDenied.error?.code, InstallerErrorCode.unauthorized)
        XCTAssertTrue(bundleDenied.error?.message.contains("not_app_bundle") == true)

        XCTAssertEqual(harness.installer.calls.count, 0)
    }

    func testUnsupportedVersionAndMalformedRequestsReturnErrors() throws {
        let harness = try InstallerHarness()
        defer { harness.stop() }

        let badVersion = try harness.roundTrip(#"{"version":99,"kind":"install"}"#)
        XCTAssertEqual(badVersion.kind, .error)
        XCTAssertEqual(badVersion.error?.code, InstallerErrorCode.unsupportedVersion)

        let junk = try harness.roundTrip("not-json")
        XCTAssertEqual(junk.kind, .error)
        XCTAssertEqual(junk.error?.code, InstallerErrorCode.malformed)
    }

    func testActivatedSocketServesRequestAndSignalsIdleExitWithoutUnlinking() throws {
        let dir = URL(fileURLWithPath: "/private/tmp")
            .appendingPathComponent("segue-act-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("inst.sock").path
        let listenFD = try unixSocket()
        try bindUnixSocket(fd: listenFD, path: sockPath)
        XCTAssertEqual(Darwin.listen(listenFD, 8), 0)

        let installer = RecordingBundleInstaller()
        let peers = StubPeerCredentials(
            peer: AuthenticatedPeer(
                identity: PeerIdentity(uid: 501, codeSigningSatisfied: true),
                codePath: "/Applications/Segue.app"
            )
        )
        let policy = InstallerPeerPolicy(
            allowedUIDs: [],
            requirement: SegueCodeSigning.requirement,
            isAdmin: { $0 == 501 }
        )
        let server = InstallerSocketServer(
            path: sockPath,
            session: InstallerSession(installer: installer),
            peers: peers,
            policy: policy
        )
        let idleExited = expectation(description: "idle exit")
        try server.startActivated(listenFD: listenFD, idleExitSeconds: 0.2) {
            server.stop()
            idleExited.fulfill()
        }

        let clientFD = try unixSocket()
        try connectUnixSocket(fd: clientFD, path: sockPath)
        try LineIO.writeLine(fd: clientFD, payload: Data(#"{"version":1,"kind":"install"}"#.utf8))
        let line = try XCTUnwrap(LineIO.readLine(fd: clientFD))
        _ = Darwin.close(clientFD)

        let decoded = try JSONDecoder().decode(InstallerEnvelope.self, from: line)
        XCTAssertEqual(decoded.result?.outcome, InstallerOutcomeCode.installed)
        wait(for: [idleExited], timeout: 3.0)

        // launchd owns the socket node on disk, so activated mode leaves it in place.
        XCTAssertTrue(FileManager.default.fileExists(atPath: sockPath))
    }
}

// MARK: - Test Support

private final class RecordingBundleInstaller: BundleInstalling, @unchecked Sendable {
    var calls: [(bundlePath: String, uid: uid_t)] = []
    var nextResult = InstallerResult(outcome: InstallerOutcomeCode.installed)

    func install(fromBundlePath bundlePath: String, uid: uid_t) -> InstallerResult {
        calls.append((bundlePath, uid))
        return nextResult
    }
}

private final class StubPeerCredentials: PeerCredentialSource {
    private let lock = NSLock()
    private var current: AuthenticatedPeer?

    init(peer: AuthenticatedPeer?) {
        current = peer
    }

    func set(_ peer: AuthenticatedPeer?) {
        lock.lock()
        current = peer
        lock.unlock()
    }

    func identity(of socket: Int32) -> PeerIdentity? {
        authenticatedPeer(of: socket)?.identity
    }

    func authenticatedPeer(of socket: Int32) -> AuthenticatedPeer? {
        lock.lock()
        defer { lock.unlock() }
        return current
    }
}

private final class InstallerHarness {
    let directory: URL
    let socketPath: String
    let installer = RecordingBundleInstaller()
    let peers: StubPeerCredentials
    private let server: InstallerSocketServer

    init() throws {
        directory = URL(fileURLWithPath: "/private/tmp")
            .appendingPathComponent("segue-inst-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        socketPath = directory.appendingPathComponent("i.sock").path
        peers = StubPeerCredentials(
            peer: AuthenticatedPeer(
                identity: PeerIdentity(uid: 501, codeSigningSatisfied: true),
                codePath: "/Applications/Segue.app"
            )
        )
        let policy = InstallerPeerPolicy(
            allowedUIDs: [],
            requirement: SegueCodeSigning.requirement,
            isAdmin: { $0 == 501 }
        )
        server = InstallerSocketServer(
            path: socketPath,
            session: InstallerSession(installer: installer),
            peers: peers,
            policy: policy
        )
        try server.start()
    }

    func stop() {
        server.stop()
        try? FileManager.default.removeItem(at: directory)
    }

    func roundTrip(_ line: String) throws -> InstallerEnvelope {
        let fd = try unixSocket()
        defer { _ = Darwin.close(fd) }
        setReceiveTimeout(fd, seconds: 3)
        try connectUnixSocket(fd: fd, path: socketPath)
        try LineIO.writeLine(fd: fd, payload: Data(line.utf8))
        let raw = try XCTUnwrap(LineIO.readLine(fd: fd))
        return try JSONDecoder().decode(InstallerEnvelope.self, from: raw)
    }

    func readRefusalOnConnect() throws -> InstallerEnvelope {
        let fd = try unixSocket()
        defer { _ = Darwin.close(fd) }
        setReceiveTimeout(fd, seconds: 3)
        try connectUnixSocket(fd: fd, path: socketPath)
        let raw = try XCTUnwrap(LineIO.readLine(fd: fd))
        return try JSONDecoder().decode(InstallerEnvelope.self, from: raw)
    }
}
