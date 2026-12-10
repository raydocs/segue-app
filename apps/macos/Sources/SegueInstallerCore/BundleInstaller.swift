import Darwin
import Foundation
import Security
import SegueHelperCore
import SegueHelperProtocol

/// Checks whether a local uid belongs to the macOS `admin` group. Reentrant
/// POSIX lookups keep concurrent tests free of shared static buffers.
public enum DarwinAdminGroup {
    @Sendable
    public static func contains(uid: uid_t) -> Bool {
        var pwd = passwd()
        var pwdResult: UnsafeMutablePointer<passwd>?
        var pwdBuffer = [CChar](repeating: 0, count: 4096)
        let pwdRC = pwdBuffer.withUnsafeMutableBufferPointer { buf in
            getpwuid_r(uid, &pwd, buf.baseAddress, buf.count, &pwdResult)
        }
        guard pwdRC == 0, pwdResult != nil, let userName = pwd.pw_name else {
            return false
        }

        var grp = group()
        var grpResult: UnsafeMutablePointer<group>?
        var grpBuffer = [CChar](repeating: 0, count: 4096)
        let grpRC = grpBuffer.withUnsafeMutableBufferPointer { buf in
            "admin".withCString { name in
                getgrnam_r(name, &grp, buf.baseAddress, buf.count, &grpResult)
            }
        }
        guard grpRC == 0, grpResult != nil else {
            return false
        }

        let adminGID = Int32(bitPattern: grp.gr_gid)
        let baseGID = Int32(bitPattern: pwd.pw_gid)
        if baseGID == adminGID {
            return true
        }
        var count: Int32 = 64
        var groups = [Int32](repeating: 0, count: Int(count))
        let listRC = getgrouplist(userName, baseGID, &groups, &count)
        if listRC == -1, count > 64 {
            groups = [Int32](repeating: 0, count: Int(count))
            _ = getgrouplist(userName, baseGID, &groups, &count)
        }
        return groups.prefix(max(0, Int(count))).contains(adminGID)
    }
}

public struct InstallerPeerPolicy: Sendable {
    public var allowedUIDs: [uid_t]
    public var allowRootUID: Bool
    public var requirement: String
    private let adminCheck: @Sendable (uid_t) -> Bool

    public init(
        allowedUIDs: [uid_t],
        allowRootUID: Bool = false,
        requirement: String,
        isAdmin: @escaping @Sendable (uid_t) -> Bool = DarwinAdminGroup.contains(uid:)
    ) {
        self.allowedUIDs = allowedUIDs
        self.allowRootUID = allowRootUID
        self.requirement = requirement
        self.adminCheck = isAdmin
    }

    public func isAdmin(_ uid: uid_t) -> Bool {
        adminCheck(uid)
    }
}

public enum InstallerPeerDecision: Equatable, Sendable {
    case allow(bundlePath: String, uid: uid_t)
    case deny(DenyReason)
    case notAppBundle
}

/// Authorizes a socket peer for installation.
///
/// A non-root peer must already be listed in `allowed-uid` or belong to the
/// macOS `admin` group (so a non-admin local account on a shared Mac cannot
/// rewrite `allowed-uid` after an admin enabled Segue in System Settings).
/// Root peers are refused unless dev mode (`!requirement.isEmpty` and
/// `allowRootUID`) explicitly asked for them.
public func authorizeInstallerPeer(
    peer: AuthenticatedPeer,
    policy: InstallerPeerPolicy
) -> InstallerPeerDecision {
    let uid = peer.identity.uid
    if uid == 0 {
        guard policy.allowRootUID else {
            return .deny(.uid)
        }
    } else {
        guard policy.allowedUIDs.contains(uid) || policy.isAdmin(uid) else {
            return .deny(.uid)
        }
    }
    let trimmed = policy.requirement.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, peer.identity.codeSigningSatisfied else {
        return .deny(.codeSigning)
    }
    guard let bundlePath = peer.codePath, bundlePath.hasSuffix(".app") else {
        return .notAppBundle
    }
    return .allow(bundlePath: bundlePath, uid: uid)
}

/// Executes an install from an untrusted user-writable `.app` path safely:
/// copies the bundle into a fresh `0700` staging directory, verifies the
/// staged bundle's static code signature (including sealed `CodeResources`
/// such as `install-helper.sh` and nested Mach-O helpers) against the pinned
/// requirement, and runs `install-helper.sh` only from that verified copy.
public protocol BundleInstalling: Sendable {
    func install(fromBundlePath bundlePath: String, uid: uid_t) -> InstallerResult
}

public final class BundleInstaller: BundleInstalling, @unchecked Sendable {
    public static let cleanEnvironment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
    public static let scriptRelativePath = "Contents/Resources/install-helper.sh"

    private let paths: InstallerPaths
    private let failureStore: LastFailureStore?

    public init(paths: InstallerPaths, failureStore: LastFailureStore? = nil) {
        self.paths = paths
        self.failureStore = failureStore
    }

    public var effectiveBundleRequirement: String {
        paths.requirement.isEmpty ? SeguePublisherSigning.requirement : paths.requirement
    }

    public func install(fromBundlePath bundlePath: String, uid: uid_t) -> InstallerResult {
        guard bundlePath.hasSuffix(".app") else {
            failureStore?.record(.helperInstall, .publisherRejected)
            return InstallerResult(
                outcome: InstallerOutcomeCode.failed,
                detail: "error: peer path is not an app bundle"
            )
        }

        let workDir: String
        do {
            workDir = try createVerifiedWorkDirectory()
        } catch let error as StagingError {
            failureStore?.record(.helperInstall, .ioFailed)
            return InstallerResult(outcome: InstallerOutcomeCode.failed, detail: error.message)
        } catch {
            failureStore?.record(.helperInstall, .ioFailed)
            return InstallerResult(
                outcome: InstallerOutcomeCode.failed,
                detail: "error: could not create staging directory"
            )
        }
        defer {
            try? FileManager.default.removeItem(atPath: workDir)
        }

        let stagedApp = (workDir as NSString).appendingPathComponent("Segue.app")
        guard copyBundle(from: bundlePath, to: stagedApp) else {
            failureStore?.record(.helperInstall, .ioFailed)
            return InstallerResult(
                outcome: InstallerOutcomeCode.failed,
                detail: "error: could not copy Segue.app for verification"
            )
        }

        let verifyStatus = Self.verifyBundleSignature(
            atPath: stagedApp,
            requirementText: effectiveBundleRequirement
        )
        guard verifyStatus == errSecSuccess else {
            failureStore?.record(.helperInstall, .publisherRejected)
            return InstallerResult(
                outcome: InstallerOutcomeCode.failed,
                detail: "error: Segue.app failed publisher signature verification (\(verifyStatus))"
            )
        }

        guard let scriptPath = Self.verifiedInstallerScriptPath(inStagedApp: stagedApp) else {
            failureStore?.record(.helperInstall, .publisherRejected)
            return InstallerResult(
                outcome: InstallerOutcomeCode.failed,
                detail: "error: signed Segue.app has no valid install-helper.sh"
            )
        }

        let arguments = installerArguments(scriptPath: scriptPath, uid: uid)
        let run = Self.runProcess(
            executable: "/bin/bash",
            arguments: arguments,
            environment: Self.cleanEnvironment
        )
        return mapOutcome(status: run.status, output: run.output)
    }

    /// Strict static signature check covering all architectures, nested
    /// helpers, and sealed `CodeResources` (`install-helper.sh`, plists,
    /// `Info.plist`, and `ai-lock.txt`).
    public static func verifyBundleSignature(
        atPath appPath: String,
        requirementText: String
    ) -> OSStatus {
        let trimmed = requirementText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return errSecCSReqInvalid
        }
        var requirement: SecRequirement?
        let reqStatus = SecRequirementCreateWithString(
            trimmed as CFString,
            SecCSFlags(rawValue: 0),
            &requirement
        )
        guard reqStatus == errSecSuccess, let requirement else {
            return reqStatus
        }
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(
            URL(fileURLWithPath: appPath) as CFURL,
            SecCSFlags(rawValue: 0),
            &staticCode
        )
        guard createStatus == errSecSuccess, let staticCode else {
            return createStatus
        }
        let flags = SecCSFlags(
            rawValue: UInt32(
                kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate
            )
        )
        return SecStaticCodeCheckValidityWithErrors(staticCode, flags, requirement, nil)
    }

    /// Ensures none of `Segue.app`, `Contents`, `Contents/Resources`, or
    /// `install-helper.sh` inside the staged copy is a symlink.
    static func verifiedInstallerScriptPath(inStagedApp stagedApp: String) -> String? {
        let contents = (stagedApp as NSString).appendingPathComponent("Contents")
        let resources = (contents as NSString).appendingPathComponent("Resources")
        let script = (resources as NSString).appendingPathComponent("install-helper.sh")
        for dir in [stagedApp, contents, resources] {
            var info = stat()
            guard dir.withCString({ lstat($0, &info) }) == 0,
                  (info.st_mode & S_IFMT) == S_IFDIR else {
                return nil
            }
        }
        var scriptInfo = stat()
        guard script.withCString({ lstat($0, &scriptInfo) }) == 0,
              (scriptInfo.st_mode & S_IFMT) == S_IFREG,
              FileManager.default.isExecutableFile(atPath: script) else {
            return nil
        }
        return script
    }

    func installerArguments(scriptPath: String, uid: uid_t) -> [String] {
        var args = [scriptPath, "--apply", "--uid", String(uid)]
        if !paths.requirement.isEmpty {
            args.append(contentsOf: ["--dev-requirement", paths.requirement])
            if paths.allowRootUID {
                args.append("--allow-root-uid")
            }
            for item in paths.helperArgs {
                args.append(contentsOf: ["--helper-arg", item])
            }
            for item in paths.releaseArgs {
                args.append(contentsOf: ["--release-arg", item])
            }
        }
        return args
    }

    private enum StagingError: Error {
        case badParent
        case mkdtempFailed
        case badPermissions

        var message: String {
            switch self {
            case .badParent:
                return "error: staging parent directory is not a safe directory"
            case .mkdtempFailed:
                return "error: could not allocate staging directory"
            case .badPermissions:
                return "error: staging directory is not 0700 owned by the installer"
            }
        }
    }

    private func createVerifiedWorkDirectory() throws -> String {
        let expectedUID = geteuid()
        var parentInfo = stat()
        guard paths.stagingParentDirectory.withCString({ lstat($0, &parentInfo) }) == 0,
              (parentInfo.st_mode & S_IFMT) == S_IFDIR else {
            throw StagingError.badParent
        }
        if expectedUID == 0, parentInfo.st_uid != 0 {
            throw StagingError.badParent
        }

        let template = (paths.stagingParentDirectory as NSString)
            .appendingPathComponent("segue-installer.XXXXXX")
        var buffer = Array(template.utf8CString)
        let created = buffer.withUnsafeMutableBufferPointer { ptr -> String? in
            guard let base = ptr.baseAddress, mkdtemp(base) != nil else {
                return nil
            }
            return String(cString: base)
        }
        guard let workDir = created else {
            throw StagingError.mkdtempFailed
        }

        var workInfo = stat()
        guard workDir.withCString({ lstat($0, &workInfo) }) == 0,
              (workInfo.st_mode & S_IFMT) == S_IFDIR,
              workInfo.st_uid == expectedUID,
              (workInfo.st_mode & 0o777) == 0o700 else {
            try? FileManager.default.removeItem(atPath: workDir)
            throw StagingError.badPermissions
        }
        return workDir
    }

    private func copyBundle(from source: String, to destination: String) -> Bool {
        let run = Self.runProcess(
            executable: "/usr/bin/ditto",
            arguments: [source, destination],
            environment: Self.cleanEnvironment
        )
        return run.status == 0
    }

    private func mapOutcome(status: Int32, output: String) -> InstallerResult {
        switch status {
        case 0:
            return InstallerResult(outcome: InstallerOutcomeCode.installed, detail: nil)
        case 3:
            return InstallerResult(
                outcome: InstallerOutcomeCode.newerInstalled,
                detail: Self.extractDetail(from: output)
            )
        default:
            failureStore?.record(.helperInstall, .installerScriptFailed)
            return InstallerResult(
                outcome: InstallerOutcomeCode.failed,
                detail: Self.extractDetail(from: output) ?? "install-helper.sh exited \(status)"
            )
        }
    }

    static func extractDetail(from output: String) -> String? {
        let lines = output
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard let chosen = lines.last(where: { $0.hasPrefix("error:") }) ?? lines.last else {
            return nil
        }
        return String(chosen.prefix(240))
    }

    private static func runProcess(
        executable: String,
        arguments: [String],
        environment: [String: String]
    ) -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = environment
        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err
        do {
            try process.run()
        } catch {
            return (-1, "error: could not launch \(executable)")
        }
        var stderrData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            stderrData = err.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        let stdoutData = out.fileHandleForReading.readDataToEndOfFile()
        group.wait()
        process.waitUntilExit()
        let combined = String(decoding: stdoutData, as: UTF8.self)
            + "\n"
            + String(decoding: stderrData, as: UTF8.self)
        return (process.terminationStatus, combined)
    }
}
