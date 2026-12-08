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
        XCTAssertTrue(model.canInstall)
        await model.install()
        XCTAssertEqual(model.lastOutcome, .cancelled)
        XCTAssertTrue(model.canInstall)
        XCTAssertEqual(refreshes, 0)
        await model.install()
        XCTAssertEqual(model.lastOutcome, .newerInstalled)
        XCTAssertFalse(model.canInstall)
        XCTAssertEqual(refreshes, 1)
        await model.install()
        XCTAssertEqual(fake.calls, 2)
    }

    @MainActor
    func testNoBundledInstallerOffersNothing() {
        let model = HelperInstallModel(installer: nil) {}
        XCTAssertFalse(model.canInstall)
        XCTAssertNil(BundledHelperInstaller.inBundle(Bundle(for: Self.self)))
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
