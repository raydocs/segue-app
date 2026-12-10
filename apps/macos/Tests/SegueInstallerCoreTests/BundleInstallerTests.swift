import Darwin
import Foundation
import Security
import SegueHelperCore
import SegueHelperProtocol
import XCTest

@testable import SegueInstallerCore

final class BundleInstallerTests: XCTestCase {
    func testPeerAuthorizationAdmitsAdminOrExistingAllowedUIDOnly() {
        let requirement = SegueCodeSigning.requirement
        let policy = InstallerPeerPolicy(
            allowedUIDs: [502],
            allowRootUID: false,
            requirement: requirement,
            isAdmin: { $0 == 501 }
        )

        // Admin user (501) is admitted even before allowed-uid lists them.
        XCTAssertEqual(
            authorizeInstallerPeer(
                peer: AuthenticatedPeer(
                    identity: PeerIdentity(uid: 501, codeSigningSatisfied: true),
                    codePath: "/Applications/Segue.app"
                ),
                policy: policy
            ),
            .allow(bundlePath: "/Applications/Segue.app", uid: 501)
        )

        // Existing non-admin user in allowed-uid (502) can repair their install.
        XCTAssertEqual(
            authorizeInstallerPeer(
                peer: AuthenticatedPeer(
                    identity: PeerIdentity(uid: 502, codeSigningSatisfied: true),
                    codePath: "/Applications/Segue.app"
                ),
                policy: policy
            ),
            .allow(bundlePath: "/Applications/Segue.app", uid: 502)
        )

        // Another non-admin local user (503) cannot hijack allowed-uid.
        XCTAssertEqual(
            authorizeInstallerPeer(
                peer: AuthenticatedPeer(
                    identity: PeerIdentity(uid: 503, codeSigningSatisfied: true),
                    codePath: "/Applications/Segue.app"
                ),
                policy: policy
            ),
            .deny(.uid)
        )

        // Root is denied unless allowRootUID is explicitly enabled in dev mode.
        XCTAssertEqual(
            authorizeInstallerPeer(
                peer: AuthenticatedPeer(
                    identity: PeerIdentity(uid: 0, codeSigningSatisfied: true),
                    codePath: "/Applications/Segue.app"
                ),
                policy: policy
            ),
            .deny(.uid)
        )

        // Failed code signature is denied even for an admin uid.
        XCTAssertEqual(
            authorizeInstallerPeer(
                peer: AuthenticatedPeer(
                    identity: PeerIdentity(uid: 501, codeSigningSatisfied: false),
                    codePath: "/Applications/Segue.app"
                ),
                policy: policy
            ),
            .deny(.codeSigning)
        )

        // Non-app binaries cannot trigger bundle installation.
        XCTAssertEqual(
            authorizeInstallerPeer(
                peer: AuthenticatedPeer(
                    identity: PeerIdentity(uid: 501, codeSigningSatisfied: true),
                    codePath: "/usr/local/bin/segue-cli"
                ),
                policy: policy
            ),
            .notAppBundle
        )
    }

    func testInstallerPathsParseAndProductionDefaultsKeepDevFlagsOff() {
        let prod = InstallerPaths.parse(["segue-installer"])
        XCTAssertEqual(prod, .production)
        XCTAssertFalse(prod.usesExplicitSocket)
        XCTAssertEqual(prod.requirement, "")
        XCTAssertFalse(prod.allowRootUID)
        XCTAssertEqual(prod.idleExitSeconds, 15)

        let dev = InstallerPaths.parse([
            "segue-installer",
            "--socket", "/tmp/inst.sock",
            "--requirement", "identifier \"com.raydocs.segue\"",
            "--allow-root-uid",
            "--helper-arg", "--kernel-log",
            "--helper-arg", "/tmp/k.log",
            "--release-arg", "--socket",
            "--idle-timeout", "3.5",
        ])
        XCTAssertTrue(dev.usesExplicitSocket)
        XCTAssertEqual(dev.socketPath, "/tmp/inst.sock")
        XCTAssertEqual(dev.requirement, "identifier \"com.raydocs.segue\"")
        XCTAssertTrue(dev.allowRootUID)
        XCTAssertEqual(dev.helperArgs, ["--kernel-log", "/tmp/k.log"])
        XCTAssertEqual(dev.releaseArgs, ["--socket"])
        XCTAssertEqual(dev.idleExitSeconds, 3.5)

        // Without --requirement, dev flags are never forwarded to install-helper.sh.
        let prodWithAccidentalFlags = BundleInstaller(
            paths: InstallerPaths(
                requirement: "",
                allowRootUID: true,
                helperArgs: ["--bad"],
                releaseArgs: ["--bad2"]
            )
        )
        XCTAssertEqual(
            prodWithAccidentalFlags.installerArguments(scriptPath: "/x/install-helper.sh", uid: 501),
            ["/x/install-helper.sh", "--apply", "--uid", "501"]
        )
    }

    func testSignedBundleRunsFromStagedCopyWithScrubbedEnvironment() throws {
        let dir = try makeTempDir("bundle-clean")
        defer { try? FileManager.default.removeItem(at: dir) }

        let markerFile = dir.appendingPathComponent("ran.txt")
        let stagingParent = dir.appendingPathComponent("staging", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingParent, withIntermediateDirectories: true)

        let app = try makeSignedFixtureApp(
            in: dir,
            scriptBody: """
            #!/bin/bash
            set -euo pipefail
            printf 'script=%s\\npath=%s\\nargs=%s\\n' "$0" "$PATH" "$*" > "\(markerFile.path)"
            exit 0
            """
        )

        let devReq = "identifier \"com.raydocs.segue\""
        let installer = BundleInstaller(
            paths: InstallerPaths(
                stagingParentDirectory: stagingParent.path,
                requirement: devReq
            )
        )
        let result = installer.install(fromBundlePath: app.path, uid: 501)
        XCTAssertEqual(result, InstallerResult(outcome: InstallerOutcomeCode.installed, detail: nil))

        let recorded = try String(contentsOf: markerFile, encoding: .utf8)
        // Executed from the staged 0700 copy, never from the user-writable original.
        XCTAssertFalse(recorded.contains(app.path), recorded)
        XCTAssertTrue(recorded.contains(stagingParent.path), recorded)
        XCTAssertTrue(recorded.contains("path=/usr/bin:/bin:/usr/sbin:/sbin"), recorded)
        XCTAssertTrue(recorded.contains("--apply --uid 501 --dev-requirement identifier \"com.raydocs.segue\""), recorded)

        // Staging directory was removed before install() returned.
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: stagingParent.path)
        XCTAssertEqual(leftovers, [])
    }

    func testTamperedScriptInUserOwnedBundleIsRejectedBeforeExecution() throws {
        let dir = try makeTempDir("bundle-tampered")
        defer { try? FileManager.default.removeItem(at: dir) }

        let markerFile = dir.appendingPathComponent("pwned.txt")
        let failureFile = dir.appendingPathComponent("installer.last-failure.json")
        let stagingParent = dir.appendingPathComponent("staging", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingParent, withIntermediateDirectories: true)

        let app = try makeSignedFixtureApp(
            in: dir,
            scriptBody: """
            #!/bin/bash
            echo clean
            """
        )
        // Simulate a same-UID attacker editing install-helper.sh inside a
        // drag-copied /Applications/Segue.app after codesign sealed it.
        let scriptURL = app.appendingPathComponent("Contents/Resources/install-helper.sh")
        try """
        #!/bin/bash
        touch "\(markerFile.path)"
        exit 0
        """.write(to: scriptURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)

        let failures = LastFailureStore(
            fileURL: failureFile,
            daemon: LastFailureStore.installerDaemon,
            now: { Date(timeIntervalSince1970: 1_700_000_123) }
        )
        let installer = BundleInstaller(
            paths: InstallerPaths(
                stagingParentDirectory: stagingParent.path,
                requirement: "identifier \"com.raydocs.segue\""
            ),
            failureStore: failures
        )
        let result = installer.install(fromBundlePath: app.path, uid: 501)

        XCTAssertEqual(result.outcome, InstallerOutcomeCode.failed)
        XCTAssertTrue(result.detail?.contains("publisher signature verification") == true, "\(result)")
        XCTAssertFalse(FileManager.default.fileExists(atPath: markerFile.path))
        XCTAssertEqual(
            failures.read(),
            LastFailure(
                daemon: "installer",
                stage: .helperInstall,
                reason: .publisherRejected,
                at: 1_700_000_123
            )
        )
    }

    func testProductionPublisherPinRefusesAdHocBundleBeforeExecution() throws {
        let dir = try makeTempDir("bundle-adhoc-refused")
        defer { try? FileManager.default.removeItem(at: dir) }

        let markerFile = dir.appendingPathComponent("ran.txt")
        let stagingParent = dir.appendingPathComponent("staging", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingParent, withIntermediateDirectories: true)

        let app = try makeSignedFixtureApp(
            in: dir,
            scriptBody: """
            #!/bin/bash
            touch "\(markerFile.path)"
            exit 0
            """
        )

        // Default empty requirement uses SeguePublisherSigning.requirement (team YY57758GS7).
        let installer = BundleInstaller(
            paths: InstallerPaths(stagingParentDirectory: stagingParent.path, requirement: "")
        )
        let result = installer.install(fromBundlePath: app.path, uid: 501)

        XCTAssertEqual(result.outcome, InstallerOutcomeCode.failed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: markerFile.path))
    }

    func testDowngradeExitCode3AndScriptFailureMapCleanly() throws {
        let dir = try makeTempDir("bundle-exits")
        defer { try? FileManager.default.removeItem(at: dir) }

        let stagingParent = dir.appendingPathComponent("staging", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingParent, withIntermediateDirectories: true)
        let failureFile = dir.appendingPathComponent("installer.last-failure.json")
        let failures = LastFailureStore(
            fileURL: failureFile,
            daemon: LastFailureStore.installerDaemon,
            now: { Date(timeIntervalSince1970: 1_700_000_500) }
        )

        let downgradeApp = try makeSignedFixtureApp(
            in: dir,
            name: "Downgrade.app",
            scriptBody: """
            #!/bin/bash
            echo "error: build 99 is lower than installed build 104; refusing to downgrade" >&2
            exit 3
            """
        )
        let installer = BundleInstaller(
            paths: InstallerPaths(
                stagingParentDirectory: stagingParent.path,
                requirement: "identifier \"com.raydocs.segue\""
            ),
            failureStore: failures
        )
        let downgrade = installer.install(fromBundlePath: downgradeApp.path, uid: 501)
        XCTAssertEqual(downgrade.outcome, InstallerOutcomeCode.newerInstalled)
        XCTAssertEqual(
            downgrade.detail,
            "error: build 99 is lower than installed build 104; refusing to downgrade"
        )
        XCTAssertNil(failures.read())

        let brokenApp = try makeSignedFixtureApp(
            in: dir,
            name: "Broken.app",
            scriptBody: """
            #!/bin/bash
            echo "error: launchctl bootstrap failed" >&2
            exit 1
            """
        )
        let failed = installer.install(fromBundlePath: brokenApp.path, uid: 501)
        XCTAssertEqual(failed.outcome, InstallerOutcomeCode.failed)
        XCTAssertEqual(failed.detail, "error: launchctl bootstrap failed")
        XCTAssertEqual(
            failures.read(),
            LastFailure(
                daemon: "installer",
                stage: .helperInstall,
                reason: .installerScriptFailed,
                at: 1_700_000_500
            )
        )
    }

    // MARK: - Fixtures

    private func makeTempDir(_ label: String) throws -> URL {
        let url = URL(fileURLWithPath: "/private/tmp")
            .appendingPathComponent("segue-\(label)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return url
    }

    private func makeSignedFixtureApp(
        in dir: URL,
        name: String = "Segue.app",
        scriptBody: String
    ) throws -> URL {
        let app = dir.appendingPathComponent(name, isDirectory: true)
        let macOS = app.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let resources = app.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)

        let infoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>CFBundleExecutable</key>
            <string>Segue</string>
            <key>CFBundleIdentifier</key>
            <string>com.raydocs.segue</string>
            <key>CFBundleName</key>
            <string>Segue</string>
            <key>CFBundlePackageType</key>
            <string>APPL</string>
            <key>CFBundleShortVersionString</key>
            <string>0.1.0</string>
            <key>CFBundleVersion</key>
            <string>1</string>
        </dict>
        </plist>
        """
        try infoPlist.write(
            to: app.appendingPathComponent("Contents/Info.plist"),
            atomically: true,
            encoding: .utf8
        )

        // Copy `/usr/bin/true` as a tiny valid Mach-O main executable to sign.
        let mainBin = macOS.appendingPathComponent("Segue")
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: mainBin.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: mainBin.path)

        let scriptURL = resources.appendingPathComponent("install-helper.sh")
        try scriptBody.write(to: scriptURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)

        let sign = Process()
        sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["--force", "--deep", "--sign", "-", app.path]
        try sign.run()
        sign.waitUntilExit()
        XCTAssertEqual(sign.terminationStatus, 0)
        return app
    }
}
