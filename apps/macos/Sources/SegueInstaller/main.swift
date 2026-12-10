import Darwin
import Foundation
import SegueHelperCore
import SegueInstallerCore

@_silgen_name("launch_activate_socket")
private func sys_launch_activate_socket(
    _ name: UnsafePointer<CChar>,
    _ fds: UnsafeMutablePointer<UnsafeMutablePointer<Int32>?>,
    _ count: UnsafeMutablePointer<Int>
) -> Int32

// launchd never trims the log files it opens for us (DaemonLogRotation).
DaemonLogRotation.rotateStandardStreams()

do {
    try runInstallerDaemon()
} catch {
    FileHandle.standardError.write(Data("segue-installer: \(error)\n".utf8))
    LastFailureStore(
        fileURL: LastFailureStore.url(
            daemon: LastFailureStore.installerDaemon,
            besideIntentPath: InstallerPaths.parse(CommandLine.arguments).intentPath
        ),
        daemon: LastFailureStore.installerDaemon
    ).record(.startup, error is InstallerSocketError ? .socketBindFailed : .unexpected)
    exit(1)
}

/// Privileged installer daemon registered with `SMAppService.daemon`
/// (`Contents/Library/LaunchDaemons/com.segue.installer.plist`). macOS verifies
/// this Mach-O binary before launching it as root; it then verifies the
/// connecting `Segue.app` peer by kernel audit token, copies that bundle into
/// a root-owned `0700` directory, verifies the copy against Segue's pinned
/// Developer ID team `YY57758GS7`, and runs `install-helper.sh --apply` from
/// the verified copy.
private func runInstallerDaemon() throws {
    let paths = InstallerPaths.parse(CommandLine.arguments)
    let requirement = paths.requirement.isEmpty ? SegueCodeSigning.requirement : paths.requirement
    let allowRootUID = !paths.requirement.isEmpty && paths.allowRootUID
    let peers = try DarwinPeerCredentials(requirement: requirement)
    let failures = LastFailureStore(
        fileURL: LastFailureStore.url(
            daemon: LastFailureStore.installerDaemon,
            besideIntentPath: paths.intentPath
        ),
        daemon: LastFailureStore.installerDaemon
    )
    let bundleInstaller = BundleInstaller(paths: paths, failureStore: failures)
    let session = InstallerSession(installer: bundleInstaller)
    let allowedUIDFile = paths.allowedUIDFile
    let server = InstallerSocketServer(
        path: paths.socketPath,
        session: session,
        peers: peers,
        policyProvider: {
            let uidText = (try? String(contentsOfFile: allowedUIDFile, encoding: .utf8)) ?? ""
            return InstallerPeerPolicy(
                allowedUIDs: parseAllowedUIDs(uidText),
                allowRootUID: allowRootUID,
                requirement: requirement
            )
        }
    )

    if paths.usesExplicitSocket {
        let socketDir = URL(fileURLWithPath: paths.socketPath).deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: socketDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int16(0o755))]
        )
        try server.start()
        FileHandle.standardError.write(Data("segue-installer: listening \(paths.socketPath)\n".utf8))
    } else {
        var fds: UnsafeMutablePointer<Int32>?
        var count: Int = 0
        let rc = paths.launchdSocketName.withCString { name in
            sys_launch_activate_socket(name, &fds, &count)
        }
        guard rc == 0, let fds, count > 0 else {
            throw InstallerSocketError.activateFailed(rc)
        }
        let listenFD = fds[0]
        if count > 1 {
            for idx in 1..<count {
                _ = Darwin.close(fds[idx])
            }
        }
        free(fds)
        try server.startActivated(
            listenFD: listenFD,
            idleExitSeconds: paths.idleExitSeconds
        ) {
            DispatchQueue.main.async {
                server.stop()
                exit(0)
            }
        }
        FileHandle.standardError.write(
            Data("segue-installer: activated \(paths.launchdSocketName)\n".utf8)
        )
    }

    signal(SIGPIPE, SIG_IGN)
    signal(SIGTERM, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
    let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
    let shutdown = {
        server.stop()
        exit(0)
    }
    term.setEventHandler(handler: shutdown)
    interrupt.setEventHandler(handler: shutdown)
    term.resume()
    interrupt.resume()
    dispatchMain()
}
