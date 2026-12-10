import Darwin
import Foundation
import SegueHelperCore

// launchd never trims the log files it opens for us (DaemonLogRotation).
DaemonLogRotation.rotateStandardStreams()

do {
    try runHelper()
} catch {
    FileHandle.standardError.write(Data("segue-core-helper: \(error)\n".utf8))
    // Rule 5: the stage and an allowlisted reason code reach disk before
    // the process exits. The stderr line above is for the log file.
    LastFailureStore(
        fileURL: LastFailureStore.url(
            daemon: LastFailureStore.helperDaemon,
            besideIntentPath: HelperPaths.parse(CommandLine.arguments).intentPath
        ),
        daemon: LastFailureStore.helperDaemon
    ).record(.startup, FailureReason(startupError: error))
    exit(1)
}

/// Root helper. It listens, checks the peer, stores arm intent, installs
/// or releases the narrow AI layer, and runs `segue-kernel` as a child.
private func runHelper() throws {
    let paths = HelperPaths.parse(CommandLine.arguments)
    let failures = LastFailureStore(
        fileURL: LastFailureStore.url(
            daemon: LastFailureStore.helperDaemon,
            besideIntentPath: paths.intentPath
        ),
        daemon: LastFailureStore.helperDaemon
    )
    let tonoMigrator = TonoMigrator.live(paths: paths)
    if paths.migrateTonoOnly {
        if let tonoMigrator {
            switch tonoMigrator.settleForSegue() {
            case .ready:
                break
            case .updateRunning:
                FileHandle.standardError.write(Data(
                    "segue-core-helper: tono update is running; migration deferred\n".utf8
                ))
            case let .handoffFailed(failure, _):
                failures.record(.tonoMigration, .tonoActive)
                FileHandle.standardError.write(Data(
                    "segue-core-helper: tono handoff deferred (\(failure.kind.rawValue)): \(failure.reason)\n".utf8
                ))
            }
        }
        return
    }
    let uidText = (try? String(contentsOfFile: paths.allowedUIDFile, encoding: .utf8)) ?? ""
    let uids = parseAllowedUIDs(uidText)
    if uids.isEmpty {
        FileHandle.standardError.write(Data(
            "segue-core-helper: no allowed uids; denying every peer\n".utf8
        ))
    }
    // Default is the Developer ID requirement. `--requirement` is how a dev
    // run and the throwaway VM matrix admit a peer that is not that identity.
    let requirement = paths.requirement.isEmpty ? SegueCodeSigning.requirement : paths.requirement
    let peers = try DarwinPeerCredentials(requirement: requirement)
    let policy = PeerPolicy(allowedUIDs: uids, requirement: requirement)
    let control = LiveKernelControlClient(tokenFilePath: paths.controlTokenPath)
    let supervisor = KernelSupervisor(
        kernelPath: paths.kernelPath,
        configPath: paths.configPath,
        stateDir: paths.stateDir,
        launcher: FoundationProcessLauncher(),
        logPath: paths.kernelLogPath,
        control: control
    )
    let session = HelperSession(
        store: IntentStore(fileURL: URL(fileURLWithPath: paths.intentPath)),
        kernel: supervisor,
        layer: AILayerController.live(kernel: supervisor, paths: paths),
        control: control,
        reconcileOnInit: false,
        allowDevVerbs: paths.devVerbs,
        bundlePaths: HelperBundlePaths.from(helperPaths: paths),
        failures: failures,
        tonoMigrator: tonoMigrator
    )
    let server = HelperSocketServer(
        path: paths.socketPath,
        session: session,
        peers: peers,
        policy: policy
    )
    let socketDir = URL(fileURLWithPath: paths.socketPath).deletingLastPathComponent()
    try FileManager.default.createDirectory(
        at: socketDir,
        withIntermediateDirectories: true
    )
    try server.start()
    FileHandle.standardError.write(Data(
        "segue-core-helper: listening \(paths.socketPath) guard \(paths.guardPort)\n".utf8
    ))
    // Socket is up before the anchor load. Reconcile can spend seconds in
    // pfctl; the matrix used to probe during that window and record a missing socket.
    session.reconcileArmedIntent()
    // An intent written after bootstrap (the matrix does this) is picked
    // up here. Restarting the helper to notice it SIGTERMs the kernel.
    session.startIntentWatch()
    // Stops a kernel stuck in reconnect past its deadline. After a wake or a
    // network change (the path watch) a stopped kernel is started again.
    session.startWatchdog()
    session.startNetworkPathWatch()

    signal(SIGPIPE, SIG_IGN)
    signal(SIGTERM, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
    let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
    let shutdown = {
        server.stop()
        supervisor.stop()
        exit(0)
    }
    term.setEventHandler(handler: shutdown)
    interrupt.setEventHandler(handler: shutdown)
    term.resume()
    interrupt.resume()
    dispatchMain()
}
