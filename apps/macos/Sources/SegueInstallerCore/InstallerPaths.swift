import Foundation
import SegueHelperCore

/// Configuration for `segue-installer`. Production runs from `SMAppService`
/// (`Contents/Library/LaunchDaemons/com.segue.installer.plist`) with no flags:
/// `launchd` hands it the `InstallerSocket` descriptor, live peers must pass
/// `SegueCodeSigning.requirement`, and the staged bundle copy must pass
/// `SeguePublisherSigning.requirement`.
public struct InstallerPaths: Equatable, Sendable {
    public var socketPath: String
    public var usesExplicitSocket: Bool
    public var launchdSocketName: String
    public var allowedUIDFile: String
    public var intentPath: String
    public var stagingParentDirectory: String
    /// Empty means production (`SegueCodeSigning.requirement` for peers and
    /// `SeguePublisherSigning.requirement` for the staged bundle). Non-empty
    /// overrides both for throwaway VM tests and forwards `--dev-requirement`
    /// to `install-helper.sh`.
    public var requirement: String
    public var allowRootUID: Bool
    public var helperArgs: [String]
    public var releaseArgs: [String]
    /// How long a launchd socket-activated instance waits for another request
    /// before exiting 0. Kept above launchd's default 10 s `ThrottleInterval`
    /// so back-to-back runs are never throttled while steady-state idle cost
    /// stays zero.
    public var idleExitSeconds: TimeInterval

    public init(
        socketPath: String = "/var/run/segue-installer.sock",
        usesExplicitSocket: Bool = false,
        launchdSocketName: String = "InstallerSocket",
        allowedUIDFile: String = HelperPaths.production.allowedUIDFile,
        intentPath: String = HelperPaths.production.intentPath,
        stagingParentDirectory: String = "/private/tmp",
        requirement: String = "",
        allowRootUID: Bool = false,
        helperArgs: [String] = [],
        releaseArgs: [String] = [],
        idleExitSeconds: TimeInterval = 15
    ) {
        self.socketPath = socketPath
        self.usesExplicitSocket = usesExplicitSocket
        self.launchdSocketName = launchdSocketName
        self.allowedUIDFile = allowedUIDFile
        self.intentPath = intentPath
        self.stagingParentDirectory = stagingParentDirectory
        self.requirement = requirement
        self.allowRootUID = allowRootUID
        self.helperArgs = helperArgs
        self.releaseArgs = releaseArgs
        self.idleExitSeconds = idleExitSeconds
    }

    public static let production = InstallerPaths()

    /// `arguments` includes argv0. Unknown tokens are skipped.
    public static func parse(
        _ arguments: [String],
        defaults: InstallerPaths = .production
    ) -> InstallerPaths {
        var paths = defaults
        var index = 1
        while index < arguments.count {
            let flag = arguments[index]
            let next = index + 1 < arguments.count ? arguments[index + 1] : nil
            switch flag {
            case "--socket":
                if let next {
                    paths.socketPath = next
                    paths.usesExplicitSocket = true
                    index += 1
                }
            case "--launchd-socket":
                if let next { paths.launchdSocketName = next; index += 1 }
            case "--allowed-uids":
                if let next { paths.allowedUIDFile = next; index += 1 }
            case "--intent":
                if let next { paths.intentPath = next; index += 1 }
            case "--staging-dir":
                if let next { paths.stagingParentDirectory = next; index += 1 }
            case "--requirement":
                if let next { paths.requirement = next; index += 1 }
            case "--allow-root-uid":
                paths.allowRootUID = true
            case "--helper-arg":
                if let next { paths.helperArgs.append(next); index += 1 }
            case "--release-arg":
                if let next { paths.releaseArgs.append(next); index += 1 }
            case "--idle-timeout":
                if let next, let seconds = TimeInterval(next), seconds >= 0 {
                    paths.idleExitSeconds = seconds
                    index += 1
                }
            default:
                break
            }
            index += 1
        }
        return paths
    }
}
