import XCTest

@testable import SegueKit

final class HelperInstallerTests: XCTestCase {
    func testExitStatusComesFromTheMarkerNotOsascript() {
        // `do shell script` succeeds because the wrapper always echoes the
        // marker; the installer's own status decides.
        XCTAssertEqual(
            BundledHelperInstaller.outcome(
                status: 0,
                stdout: "Installed Segue build 104 (previous: none)\nsegue-install-exit=0\n",
                stderr: ""
            ),
            .installed
        )
        XCTAssertEqual(
            BundledHelperInstaller.outcome(
                status: 0,
                stdout: "error: build 99 is lower than installed build 104; refusing to downgrade\nsegue-install-exit=3\n",
                stderr: ""
            ),
            .newerInstalled
        )
        XCTAssertEqual(
            BundledHelperInstaller.outcome(
                status: 0,
                stdout: "error: /Applications/Segue.app is not Segue signed by team YY57758GS7 with Developer ID; refusing to install it\nwarning: later line\nsegue-install-exit=1\n",
                stderr: ""
            ),
            .failed("error: /Applications/Segue.app is not Segue signed by team YY57758GS7 with Developer ID; refusing to install it")
        )
    }

    func testCancelledPromptAndOsascriptFailure() {
        XCTAssertEqual(
            BundledHelperInstaller.outcome(
                status: 1,
                stdout: "",
                stderr: "0:180: execution error: User canceled. (-128)\n"
            ),
            .cancelled
        )
        XCTAssertEqual(
            BundledHelperInstaller.outcome(status: 1, stdout: "", stderr: "syntax error\n"),
            .failed("syntax error")
        )
    }

    func testPathAndUIDAreArgvNotScriptSource() {
        let path = "/Applications/Se\"gue $(x).app/Contents/Resources/install-helper.sh"
        let args = BundledHelperInstaller.osascriptArguments(scriptPath: path, uid: 501)
        XCTAssertEqual(Array(args.suffix(2)), [path, "501"])
        XCTAssertFalse(args.dropLast(2).contains { $0.contains(path) })
        XCTAssertTrue(args.contains { $0.contains("quoted form of item 1 of argv") })
        XCTAssertTrue(args.contains { $0.contains("--apply --uid") })
        XCTAssertTrue(args.contains { $0.contains("with administrator privileges") })
    }

    @MainActor
    func testRefusedDowngradeHidesTheButtonAndEveryRunRefreshes() async {
        let fake = FakeInstaller(outcomes: [.cancelled, .newerInstalled])
        var refreshes = 0
        let model = HelperInstallModel(installer: fake) { refreshes += 1 }
        XCTAssertTrue(model.canInstall(helper: .unauthorized))
        await model.install(helper: .unauthorized)
        XCTAssertEqual(model.lastOutcome, .cancelled)
        XCTAssertTrue(model.canInstall(helper: .unauthorized))
        XCTAssertEqual(refreshes, 0)
        await model.install(helper: .unauthorized)
        XCTAssertEqual(model.lastOutcome, .newerInstalled)
        XCTAssertFalse(model.canInstall(helper: .unauthorized))
        XCTAssertEqual(refreshes, 1)
        await model.install(helper: .unauthorized)
        XCTAssertEqual(fake.calls, 2)
    }

    /// Exit 3 means a newer helper is there. Once a read-back finds no
    /// helper at all, nothing is left to refuse the install.
    @MainActor
    func testInstallReturnsWhenTheNewerHelperIsGone() async {
        let fake = FakeInstaller(outcomes: [.newerInstalled, .installed])
        let model = HelperInstallModel(installer: fake) {}
        await model.install(helper: .versionMismatch)
        XCTAssertFalse(model.canInstall(helper: .versionMismatch))
        XCTAssertTrue(model.canInstall(helper: .notInstalled))
        await model.install(helper: .notInstalled)
        XCTAssertEqual(fake.calls, 2)
    }

    /// One rule for the banner and the diagnostics row: after an install
    /// that completed, a helper that still refuses this app is not helped
    /// by running the same installer again.
    @MainActor
    func testCompletedInstallStillRefusedOffersNoSecondRun() async {
        let fake = FakeInstaller(outcomes: [.installed, .installed])
        let model = HelperInstallModel(installer: fake) {}
        await model.install(helper: .unauthorized)
        XCTAssertFalse(model.canInstall(helper: .unauthorized))
        XCTAssertFalse(model.canInstall(helper: .versionMismatch))
        await model.install(helper: .unauthorized)
        XCTAssertEqual(fake.calls, 1)
        // A helper that is not answering yet can still be helped.
        XCTAssertTrue(model.canInstall(helper: .notInstalled))
        XCTAssertTrue(model.canInstall(helper: .ready))
    }

    @MainActor
    func testNoBundledInstallerOffersNothing() {
        let model = HelperInstallModel(installer: nil) {}
        XCTAssertFalse(model.canInstall(helper: .notInstalled))
        XCTAssertNil(BundledHelperInstaller.inBundle(Bundle(for: Self.self)))
    }

    /// The script runs as root, so it is offered only from a path no user
    /// but root can change. A copy the user dragged to /Applications is
    /// theirs to rewrite, and gets no button.
    func testUserWritableBundleOffersNoInstaller() throws {
        let app = FileManager.default.temporaryDirectory
            .appendingPathComponent("installer-\(UUID().uuidString)/Segue.app")
        let resources = app.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: app.deletingLastPathComponent()) }
        let script = resources.appendingPathComponent("install-helper.sh").path
        XCTAssertTrue(FileManager.default.createFile(
            atPath: script, contents: Data("#!/bin/bash\n".utf8), attributes: [.posixPermissions: 0o755]
        ))
        let bundle = try XCTUnwrap(Bundle(url: app))
        XCTAssertNil(BundledHelperInstaller.inBundle(bundle))
        XCTAssertFalse(BundledHelperInstaller.onlyRootCanModify(script))
        // Root's own files pass: root owns every directory above them.
        XCTAssertTrue(BundledHelperInstaller.onlyRootCanModify("/usr/bin/osascript"))
        // /tmp is root-owned but anyone can create entries in it.
        XCTAssertFalse(BundledHelperInstaller.onlyRootCanModify("/private/tmp"))
    }

    /// The installer starts with a fixed environment, so nothing the user
    /// set (such as BASH_ENV) reaches the root shell.
    func testOsascriptRunsWithAFixedEnvironment() {
        XCTAssertEqual(BundledHelperInstaller.environment, ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"])
    }
}

private final class FakeInstaller: HelperInstalling, @unchecked Sendable {
    private var outcomes: [HelperInstallOutcome]
    private(set) var calls = 0

    init(outcomes: [HelperInstallOutcome]) {
        self.outcomes = outcomes
    }

    func install() async -> HelperInstallOutcome {
        calls += 1
        return outcomes.removeFirst()
    }
}
