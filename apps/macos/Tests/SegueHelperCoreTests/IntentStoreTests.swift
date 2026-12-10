import XCTest

@testable import SegueHelperCore

final class IntentStoreTests: XCTestCase {
    func testSaveIsMode0600AndDirectory0700() throws {
        let root = try temporaryDirectory("segue-intent")
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("Segue/ai-lock.intent")
        let store = IntentStore(fileURL: url)
        let armed = StoredIntent(armed: true, generation: 4, name: "user_connect")
        try store.save(armed)
        XCTAssertEqual(try posixMode(at: url), 0o600)
        XCTAssertEqual(try posixMode(at: url.deletingLastPathComponent()), 0o700)
        XCTAssertEqual(try store.load(), armed)

        let disarmed = StoredIntent(armed: false, generation: 5, name: "user_disconnect")
        try store.save(disarmed)
        XCTAssertEqual(try posixMode(at: url), 0o600)
        XCTAssertEqual(try store.load(), disarmed)
    }

    func testMissingAndCorruptLoad() throws {
        let root = try temporaryDirectory("segue-intent")
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("ai-lock.intent")
        let store = IntentStore(fileURL: url)
        XCTAssertNil(try store.load())
        try Data("not-json".utf8).write(to: url)
        XCTAssertThrowsError(try store.load())
    }
}

final class HelperPathsTests: XCTestCase {
    func testProductionDefaults() {
        XCTAssertEqual(HelperPaths.production.socketPath, "/var/run/segue/service.sock")
        // Policy-added AI entries must outlive a build swap, so not bin/current.
        XCTAssertEqual(
            HelperBundlePaths.from(helperPaths: .production).aiLockExtraPath,
            "/Library/Application Support/Segue/ai-lock.extra.txt"
        )
        XCTAssertEqual(
            HelperPaths.production.intentPath,
            "/Library/Application Support/Segue/ai-lock.intent"
        )
        XCTAssertEqual(
            HelperPaths.production.kernelLogPath,
            "/Library/Application Support/Segue/kernel.log"
        )
        XCTAssertEqual(
            HelperPaths.production.controlTokenPath,
            "/Library/Application Support/Segue/kernel/control.json"
        )
        // Binaries and the built-in list come from `bin/current`, which an
        // update swaps by one rename; the allowed-uid file is not in `bin`.
        let current = "/Library/Application Support/Segue/bin/current"
        XCTAssertEqual(HelperPaths.productionBinDirectory, current)
        XCTAssertEqual(HelperPaths.production.kernelPath, current + "/segue-kernel")
        XCTAssertEqual(HelperPaths.production.aiLockPath, current + "/ai-lock.txt")
        XCTAssertEqual(
            HelperPaths.production.allowedUIDFile,
            "/Library/Application Support/Segue/allowed-uid"
        )
    }

    func testParseOverridesFlags() {
        let paths = HelperPaths.parse([
            "segue-core-helper",
            "--socket", "/tmp/segue.sock",
            "--intent", "/tmp/ai-lock.intent",
            "--kernel", "/tmp/segue-kernel",
            "--config", "/tmp/kernel.json",
            "--state-dir", "/tmp/state",
            "--kernel-log", "/tmp/kernel.log",
            "--control-token", "/tmp/control.json",
            "--allowed-uids", "/tmp/uids",
            "--unknown", "skip-me",
        ])
        XCTAssertEqual(paths.socketPath, "/tmp/segue.sock")
        XCTAssertEqual(paths.intentPath, "/tmp/ai-lock.intent")
        XCTAssertEqual(paths.kernelPath, "/tmp/segue-kernel")
        XCTAssertEqual(paths.configPath, "/tmp/kernel.json")
        XCTAssertEqual(paths.stateDir, "/tmp/state")
        XCTAssertEqual(paths.kernelLogPath, "/tmp/kernel.log")
        XCTAssertEqual(paths.controlTokenPath, "/tmp/control.json")
        XCTAssertEqual(paths.allowedUIDFile, "/tmp/uids")
        XCTAssertEqual(paths.guardPort, 5354)
        XCTAssertEqual(paths.resolverDirectory, "/etc/resolver")
        XCTAssertEqual(paths.pfctlPath, "/sbin/pfctl")
        XCTAssertEqual(paths.requirement, "")
    }

    func testPathsRootThenExplicitFlags() {
        let paths = HelperPaths.parse([
            "segue-core-helper",
            "--paths-root", "/tmp/segue-dev",
            "--socket", "/tmp/explicit.sock",
            "--guard-port", "15354",
            "--ai-lock", "/tmp/segue-dev/ai-lock.fixture.txt",
            "--pfctl", "/tmp/segue-dev/bin/pfctl",
            "--requirement", "identifier \"com.example.dev\"",
        ])
        XCTAssertEqual(paths.socketPath, "/tmp/explicit.sock")
        XCTAssertEqual(paths.intentPath, "/tmp/segue-dev/ai-lock.intent")
        XCTAssertEqual(paths.kernelPath, "/tmp/segue-dev/bin/segue-kernel")
        XCTAssertEqual(paths.configPath, "/tmp/segue-dev/kernel.json")
        XCTAssertEqual(paths.stateDir, "/tmp/segue-dev/kernel")
        XCTAssertEqual(paths.kernelLogPath, "/tmp/segue-dev/kernel.log")
        XCTAssertEqual(paths.controlTokenPath, "/tmp/segue-dev/kernel/control.json")
        XCTAssertEqual(paths.allowedUIDFile, "/tmp/segue-dev/allowed-uid")
        XCTAssertEqual(paths.aiLockPath, "/tmp/segue-dev/ai-lock.fixture.txt")
        XCTAssertEqual(paths.resolverDirectory, "/tmp/segue-dev/etc/resolver")
        XCTAssertEqual(paths.pfctlPath, "/tmp/segue-dev/bin/pfctl")
        XCTAssertEqual(paths.guardPort, 15354)
        XCTAssertEqual(paths.requirement, "identifier \"com.example.dev\"")
    }
}

final class FileChangeWatchTests: XCTestCase {
    /// The helper no longer polls the intent file. The matrix creates it
    /// after the daemon starts (possibly in a directory made later), copies
    /// over it in place, and the release daemon replaces it by rename
    /// during Restore; each must reach the helper.
    func testSeesLateDirectoryCreateInPlaceWriteAndRenameReplace() throws {
        let root = try temporaryDirectory("segue-watch")
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("Segue/ai-lock.intent")
        let changes = DispatchSemaphore(value: 0)
        let watch = FileChangeWatch(path: url.path, retryInterval: 0.1) { changes.signal() }
        defer { watch.cancel() }
        watch.start()
        // Drain the catch-up calls made while attaching.
        Thread.sleep(forTimeInterval: 0.3)
        while changes.wait(timeout: .now()) == .success {}

        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        XCTAssertEqual(changes.wait(timeout: .now() + 2), .success, "late directory")
        Thread.sleep(forTimeInterval: 0.3)
        while changes.wait(timeout: .now()) == .success {}

        let store = IntentStore(fileURL: url)
        try store.save(StoredIntent(armed: true, generation: 1, name: "user_connect"))
        XCTAssertEqual(changes.wait(timeout: .now() + 2), .success, "file created")
        Thread.sleep(forTimeInterval: 0.2)
        while changes.wait(timeout: .now()) == .success {}

        let handle = try FileHandle(forWritingTo: url)
        try handle.write(contentsOf: Data("{}".utf8))
        try handle.close()
        XCTAssertEqual(changes.wait(timeout: .now() + 2), .success, "in-place write")
        Thread.sleep(forTimeInterval: 0.2)
        while changes.wait(timeout: .now()) == .success {}

        try store.save(.disarmed)
        XCTAssertEqual(changes.wait(timeout: .now() + 2), .success, "rename replace")
        Thread.sleep(forTimeInterval: 0.2)
        while changes.wait(timeout: .now()) == .success {}

        // The replaced inode is watched too, not only the first one.
        let again = try FileHandle(forWritingTo: url)
        try again.write(contentsOf: Data("{}".utf8))
        try again.close()
        XCTAssertEqual(changes.wait(timeout: .now() + 2), .success, "write after replace")
    }
}
