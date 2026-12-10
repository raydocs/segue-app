import Foundation

/// Paths the daemon uses when it is not given flags. Tests and a dev run
/// pass their own; nothing here creates the directories.
///
/// Production layout. Every privileged binary and the AI lock list live in
/// one build directory, and `bin/current` is a symlink to it. The
/// LaunchDaemon plists name `bin/current/...`, so moving to another build is
/// one `rename(2)` of that symlink and the installed set is always entirely
/// old or entirely new. `apps/macos/scripts/install-helper.sh` owns it.
///
///     /Library/Application Support/Segue/
///         bin/<build>/{segue-core-helper, segue-release, segue-kernel, ai-lock.txt}
///         bin/current -> <build>
///         allowed-uid, ai-lock.intent, kernel.json, kernel/, kernel.log
///     /Library/Logs/Segue/   launchd stdout and stderr
public struct HelperPaths: Equatable, Sendable {
    public var socketPath: String
    public var intentPath: String
    public var kernelPath: String
    public var configPath: String
    public var stateDir: String
    /// The kernel's own log (`--log`), under the helper's directory.
    public var kernelLogPath: String
    /// Where the kernel writes `{"addr": "...", "token": "..."}` for its
    /// control API: `control.token_file` from the config, resolved into
    /// the state dir when it is relative.
    public var controlTokenPath: String
    public var allowedUIDFile: String
    /// Built-in AI lock list (`suffix` / `cidr` lines). Reread on every arm.
    /// A missing file or a parse error while armed is `ai_list_error`, not
    /// an empty list.
    public var aiLockPath: String
    /// Loopback DNS guard. Production is 5354; a dev run passes a port above 1024.
    public var guardPort: UInt16
    /// `/etc/resolver` in production. A dev run points this at a temp directory.
    public var resolverDirectory: String
    /// `pfctl` binary. Production is `/sbin/pfctl`. `--pfctl` points a dev run
    /// at a recording stand-in so the anchor text can be checked without root.
    public var pfctlPath: String
    /// Empty means the production Developer ID requirement. A non-empty value
    /// is what the daemon evaluates instead (the same escape the release
    /// daemon has) so an unsigned dev build can answer `status_read`.
    public var requirement: String
    /// True when this process was started with `--requirement` or
    /// `--paths-root`. Gates dev-only verbs (`kernel_pause`). Production
    /// launchd sets neither, so the verb is refused.
    public var devVerbs: Bool
    /// Tono migration paths (`docs/design/macos.md` §8). Set in production and
    /// when `--tono-root` opts a sandboxed run in; nil under `--paths-root`
    /// alone so hermetic helper tests never inspect the host Mac.
    public var tonoPaths: TonoMigrationPaths?
    /// One-shot installer migration mode (`--migrate-tono`): runs §8 steps 1–5
    /// and exits without binding the helper socket.
    public var migrateTonoOnly: Bool

    public init(
        socketPath: String,
        intentPath: String,
        kernelPath: String,
        configPath: String,
        stateDir: String,
        kernelLogPath: String = "/Library/Application Support/Segue/kernel.log",
        controlTokenPath: String = "/Library/Application Support/Segue/kernel/control.json",
        allowedUIDFile: String,
        aiLockPath: String,
        guardPort: UInt16 = 5354,
        resolverDirectory: String = "/etc/resolver",
        pfctlPath: String = "/sbin/pfctl",
        requirement: String = "",
        devVerbs: Bool = false,
        tonoPaths: TonoMigrationPaths? = nil,
        migrateTonoOnly: Bool = false
    ) {
        self.socketPath = socketPath
        self.intentPath = intentPath
        self.kernelPath = kernelPath
        self.configPath = configPath
        self.stateDir = stateDir
        self.kernelLogPath = kernelLogPath
        self.controlTokenPath = controlTokenPath
        self.allowedUIDFile = allowedUIDFile
        self.aiLockPath = aiLockPath
        self.guardPort = guardPort
        self.resolverDirectory = resolverDirectory
        self.pfctlPath = pfctlPath
        self.requirement = requirement
        self.devVerbs = devVerbs
        self.tonoPaths = tonoPaths
        self.migrateTonoOnly = migrateTonoOnly
    }

    /// `bin/current`: the symlink the LaunchDaemon plists name.
    public static let productionBinDirectory = "/Library/Application Support/Segue/bin/current"

    public static let production = HelperPaths(
        socketPath: "/var/run/segue/service.sock",
        intentPath: "/Library/Application Support/Segue/ai-lock.intent",
        kernelPath: productionBinDirectory + "/segue-kernel",
        configPath: "/Library/Application Support/Segue/kernel.json",
        stateDir: "/Library/Application Support/Segue/kernel",
        kernelLogPath: "/Library/Application Support/Segue/kernel.log",
        controlTokenPath: "/Library/Application Support/Segue/kernel/control.json",
        allowedUIDFile: "/Library/Application Support/Segue/allowed-uid",
        aiLockPath: productionBinDirectory + "/ai-lock.txt",
        guardPort: 5354,
        resolverDirectory: "/etc/resolver",
        requirement: "",
        tonoPaths: TonoMigrationPaths()
    )

    /// `arguments` includes argv0. Unknown tokens are skipped.
    public static func parse(
        _ arguments: [String],
        defaults: HelperPaths = .production
    ) -> HelperPaths {
        var paths = defaults
        var index = 1
        var sawPathsRoot = false
        var tonoRoot: String?
        var launchctlOverride: String?
        var routeOverride: String?
        var networksetupOverride: String?
        var psOverride: String?
        while index < arguments.count {
            let flag = arguments[index]
            let next = index + 1 < arguments.count ? arguments[index + 1] : nil
            switch flag {
            case "--socket":
                if let next { paths.socketPath = next; index += 1 }
            case "--intent":
                if let next { paths.intentPath = next; index += 1 }
            case "--kernel":
                if let next { paths.kernelPath = next; index += 1 }
            case "--config":
                if let next { paths.configPath = next; index += 1 }
            case "--state-dir":
                if let next { paths.stateDir = next; index += 1 }
            case "--kernel-log":
                if let next { paths.kernelLogPath = next; index += 1 }
            case "--control-token":
                if let next { paths.controlTokenPath = next; index += 1 }
            case "--allowed-uids":
                if let next { paths.allowedUIDFile = next; index += 1 }
            case "--ai-lock":
                if let next { paths.aiLockPath = next; index += 1 }
            case "--guard-port":
                if let next, let port = UInt16(next), port > 0 {
                    paths.guardPort = port
                    index += 1
                }
            case "--pfctl":
                if let next { paths.pfctlPath = next; index += 1 }
            case "--resolver-dir":
                if let next { paths.resolverDirectory = next; index += 1 }
            case "--requirement":
                if let next { paths.requirement = next; index += 1 }
            case "--paths-root":
                if let next {
                    applyRoot(next, to: &paths)
                    sawPathsRoot = true
                    index += 1
                }
            case "--tono-root":
                if let next {
                    tonoRoot = next
                    index += 1
                }
            case "--launchctl":
                if let next { launchctlOverride = next; index += 1 }
            case "--route":
                if let next { routeOverride = next; index += 1 }
            case "--networksetup":
                if let next { networksetupOverride = next; index += 1 }
            case "--ps":
                if let next { psOverride = next; index += 1 }
            case "--migrate-tono":
                paths.migrateTonoOnly = true
            default:
                break
            }
            index += 1
        }
        let handoffPath = URL(fileURLWithPath: paths.intentPath)
            .deletingLastPathComponent()
            .appendingPathComponent("tono-handoff.json")
            .path
        if let tonoRoot {
            paths.tonoPaths = TonoMigrationPaths.rooted(
                at: tonoRoot,
                resolverDirectory: paths.resolverDirectory,
                handoffFailurePath: handoffPath,
                pfctlPath: paths.pfctlPath,
                launchctlPath: launchctlOverride ?? "/bin/launchctl",
                routePath: routeOverride ?? "/sbin/route",
                networksetupPath: networksetupOverride ?? "/usr/sbin/networksetup",
                psPath: psOverride ?? "/bin/ps"
            )
        } else if var tono = paths.tonoPaths {
            tono.resolverDirectory = paths.resolverDirectory
            tono.handoffFailurePath = handoffPath
            tono.pfctlPath = paths.pfctlPath
            if let launchctlOverride { tono.launchctlPath = launchctlOverride }
            if let routeOverride { tono.routePath = routeOverride }
            if let networksetupOverride { tono.networksetupPath = networksetupOverride }
            if let psOverride { tono.psPath = psOverride }
            paths.tonoPaths = tono
        }
        // `--requirement` (even a non-default one), `--paths-root`, and
        // `--tono-root` are the dev/test entries. Production plists pass none.
        if sawPathsRoot || tonoRoot != nil || !paths.requirement.isEmpty {
            paths.devVerbs = true
        }
        return paths
    }

    /// Dev/test base. Later flags still win, so `--paths-root` then
    /// `--socket` keeps the explicit socket. Every path the helper writes
    /// lands under `root`; production launchd does not pass this flag.
    private static func applyRoot(_ root: String, to paths: inout HelperPaths) {
        let base = root.hasSuffix("/") ? String(root.dropLast()) : root
        paths.socketPath = base + "/run/service.sock"
        paths.intentPath = base + "/ai-lock.intent"
        paths.kernelPath = base + "/bin/segue-kernel"
        paths.configPath = base + "/kernel.json"
        paths.stateDir = base + "/kernel"
        paths.kernelLogPath = base + "/kernel.log"
        paths.controlTokenPath = base + "/kernel/control.json"
        paths.allowedUIDFile = base + "/allowed-uid"
        paths.aiLockPath = base + "/ai-lock.txt"
        paths.resolverDirectory = base + "/etc/resolver"
        paths.tonoPaths = nil
    }
}
