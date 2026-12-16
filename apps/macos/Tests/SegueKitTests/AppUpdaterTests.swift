import CryptoKit
import Foundation
import SegueHelperProtocol
import XCTest

@testable import SegueKit

/// `crates/segue-client/vectors/cloud/keys.json` policy key: the cloud signs
/// the release feed with it under `segue-release-v1\0`.
private let contractPolicyKey = CloudTrustedKey(
    keyId: 1,
    publicKey: "DZO8PJK9lZ4Zh+8P8rdS3T8qz5JKxjil41/0nc2dfLY="
)

final class ReleaseFeedAdmissionTests: XCTestCase {
    func testAdmitsTheCloudContractVector() throws {
        let envelope = try JSONDecoder().decode(
            SignedEnvelopeDTO.self,
            from: Fixtures.data(named: "release-envelope")
        )
        let release = try ReleaseFeedAdmission.admit(envelope, keys: [contractPolicyKey])
        XCTAssertEqual(release.build, 42)
        XCTAssertEqual(release.minimumBuild, 40)
        XCTAssertEqual(release.version, "0.2.0")
        XCTAssertEqual(release.url.absoluteString, "https://downloads.example.test/Segue-42.zip")
        XCTAssertTrue(release.updateAvailable(installedBuild: 41))
        XCTAssertFalse(release.updateAvailable(installedBuild: 42))
        XCTAssertTrue(release.forced(installedBuild: 39))
        XCTAssertFalse(release.forced(installedBuild: 40))
    }

    func testRefusesAPolicySignatureAndUnknownKeys() throws {
        let key = Curve25519.Signing.PrivateKey()
        let body = canonicalBody()
        let policySigned = try sign(body, context: "segue-policy-v1\0", key: key)
        XCTAssertThrowsError(try ReleaseFeedAdmission.admit(policySigned, keys: [trusted(key)])) {
            XCTAssertEqual($0 as? ReleaseFeedError, .badSignature)
        }
        let releaseSigned = try sign(body, context: "segue-release-v1\0", key: key)
        XCTAssertNoThrow(try ReleaseFeedAdmission.admit(releaseSigned, keys: [trusted(key)]))
        XCTAssertThrowsError(try ReleaseFeedAdmission.admit(releaseSigned, keys: [contractPolicyKey])) {
            XCTAssertEqual($0 as? ReleaseFeedError, .badSignature)
        }
        let otherID = CloudTrustedKey(keyId: 9, publicKey: trusted(key).publicKey)
        XCTAssertThrowsError(try ReleaseFeedAdmission.admit(releaseSigned, keys: [otherID])) {
            XCTAssertEqual($0 as? ReleaseFeedError, .unknownKey)
        }
    }

    func testRefusesBodiesSegueClientRefuses() throws {
        let key = Curve25519.Signing.PrivateKey()
        let sha = String(repeating: "ab", count: 32)
        let bad = [
            // Not canonical: a space after the first colon.
            #"{"build": 42,"minimumBuild":40,"sha256":"\#(sha)","url":"https://d.example.test/S.zip","version":"0.2.0"}"#,
            #"{"build":42,"extra":1,"minimumBuild":40,"sha256":"\#(sha)","url":"https://d.example.test/S.zip","version":"0.2.0"}"#,
            #"{"build":42,"minimumBuild":40,"sha256":"\#(sha)","url":"http://d.example.test/S.zip","version":"0.2.0"}"#,
            #"{"build":42,"minimumBuild":40,"sha256":"\#(sha)","url":"https://user@d.example.test/S.zip","version":"0.2.0"}"#,
            #"{"build":42,"minimumBuild":40,"sha256":"\#(sha)","url":"https://d.example.test:99999/S.zip","version":"0.2.0"}"#,
            #"{"build":42,"minimumBuild":40,"sha256":"\#(sha.uppercased())","url":"https://d.example.test/S.zip","version":"0.2.0"}"#,
            #"{"build":42,"minimumBuild":43,"sha256":"\#(sha)","url":"https://d.example.test/S.zip","version":"0.2.0"}"#,
            #"{"build":0,"minimumBuild":0,"sha256":"\#(sha)","url":"https://d.example.test/S.zip","version":"0.2.0"}"#,
            #"{"build":42,"minimumBuild":40,"sha256":"\#(sha)","url":"https://d.example.test/S.zip","version":""}"#,
        ]
        for body in bad {
            let envelope = try sign(body, context: "segue-release-v1\0", key: key)
            XCTAssertThrowsError(try ReleaseFeedAdmission.admit(envelope, keys: [trusted(key)]), body) {
                XCTAssertEqual($0 as? ReleaseFeedError, .malformed, body)
            }
        }
        let good = #"{"build":42,"minimumBuild":40,"sha256":"\#(sha)","url":"https://[2001:db8::1]:8443/S.zip","version":"0.2.0"}"#
        XCTAssertNoThrow(try ReleaseFeedAdmission.admit(sign(good, context: "segue-release-v1\0", key: key), keys: [trusted(key)]))
    }
}

/// Real `codesign`, `ditto` and `renamex_np` on throwaway ad-hoc bundles.
final class AppUpdaterTests: XCTestCase {
    private var root: URL!

    override func setUpWithError() throws {
        root = try temporaryDirectory("app-updater")
    }

    override func tearDownWithError() throws {
        StubURLProtocol.setHandler(nil)
        try? FileManager.default.removeItem(at: root)
    }

    func testAppliesAVerifiedNewerBuildAndQueuesTheDaemonInstall() async throws {
        let app = try makeApp(build: 1, in: root.appendingPathComponent("Applications"))
        let zip = try zipApp(build: 2)
        let updater = makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#)
        serve(zip)

        try await updater.apply(release(build: 2, zip: zip))

        XCTAssertEqual(bundleBuild(app), "2")
        XCTAssertEqual(bundleBuild(root.appendingPathComponent("work/previous/Segue.app")), "1")
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: app.deletingLastPathComponent().path)
        XCTAssertEqual(leftovers, ["Segue.app"])
        XCTAssertFalse(updater.takePendingHelperInstall(), "build 1 must not run build 2's follow-up")
        let relaunched = makeUpdater(app: app, requirement: "", installedBuild: 2)
        XCTAssertTrue(relaunched.takePendingHelperInstall())
        XCTAssertFalse(relaunched.takePendingHelperInstall(), "the follow-up runs once")
    }

    func testLeavesTheAppAloneWhenTheDownloadFailsAChecks() async throws {
        let app = try makeApp(build: 1, in: root.appendingPathComponent("Applications"))
        let zip = try zipApp(build: 2)
        serve(zip)

        var wrongDigest = release(build: 2, zip: zip)
        wrongDigest.sha256 = String(repeating: "0", count: 64)
        await assertRefused(makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#), wrongDigest, .digestMismatch)

        // An ad-hoc bundle never passes Segue's Developer ID publisher pin.
        let publisher = makeUpdater(app: app, requirement: SeguePublisherSigning.requirement)
        do {
            try await publisher.apply(release(build: 2, zip: zip))
            XCTFail("an ad-hoc bundle passed the publisher requirement")
        } catch let AppUpdateError.signature(status) {
            XCTAssertNotEqual(status, 0)
        }

        // The feed says 3 but the zip holds build 2.
        await assertRefused(
            makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#),
            release(build: 3, zip: zip),
            .wrongBundle("CFBundleVersion is not the feed's build 3")
        )
        // Same build again is not an update.
        await assertRefused(
            makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#, installedBuild: 2),
            release(build: 2, zip: zip),
            .notNewer
        )

        XCTAssertEqual(bundleBuild(app), "1")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: app.deletingLastPathComponent().path), ["Segue.app"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("work/pending-helper-install").path))
    }

    func testDownloadFailsOverAcrossCloudEntriesUntilTheDigestMatches() async throws {
        let app = try makeApp(build: 1, in: root.appendingPathComponent("Applications"))
        let zip = try zipApp(build: 2)
        let good = try Data(contentsOf: zip)
        let hosts = HostLog()
        StubURLProtocol.setHandler { request in
            let host = request.url?.host ?? ""
            hosts.append(host + (request.url?.path ?? ""))
            switch host {
            case "a.example.test": throw URLError(.timedOut)
            case "b.example.test": return (200, Data("tampered".utf8))
            default: return (200, good)
            }
        }
        let entries = ["https://a.example.test", "https://b.example.test/", "https://c.example.test"]
            .compactMap(URL.init(string:))
        let updater = AppUpdater(
            appURL: app,
            workDirectory: root.appendingPathComponent("work"),
            requirement: #"identifier "com.raydocs.segue""#,
            installedBuild: 1,
            bundleIdentifier: "com.raydocs.segue",
            entries: entries,
            session: stubSession()
        )
        var onCloud = release(build: 2, zip: zip)
        onCloud.url = URL(string: "https://a.example.test/downloads/macos/0.2.0-2/Segue-0.2.0-2.zip")!

        try await updater.apply(onCloud)

        XCTAssertEqual(bundleBuild(app), "2")
        let path = "/downloads/macos/0.2.0-2/Segue-0.2.0-2.zip"
        XCTAssertEqual(hosts.items, ["a.example.test" + path, "b.example.test" + path, "c.example.test" + path])

        // No entry serves the signed bytes: refused, nothing changes.
        StubURLProtocol.setHandler { _ in (200, Data("tampered".utf8)) }
        let next = try zipApp(build: 3)
        var refused = release(build: 3, zip: next)
        refused.url = onCloud.url
        await assertRefused(
            AppUpdater(
                appURL: app,
                workDirectory: root.appendingPathComponent("work"),
                requirement: #"identifier "com.raydocs.segue""#,
                installedBuild: 2,
                bundleIdentifier: "com.raydocs.segue",
                entries: entries,
                session: stubSession()
            ),
            refused,
            .digestMismatch
        )
        XCTAssertEqual(bundleBuild(app), "2")

        // The error names why no entry served: an error status from one
        // entry outranks a later network failure, and all-offline says so.
        let later = AppUpdater(
            appURL: app,
            workDirectory: root.appendingPathComponent("work"),
            requirement: #"identifier "com.raydocs.segue""#,
            installedBuild: 2,
            bundleIdentifier: "com.raydocs.segue",
            entries: entries,
            session: stubSession()
        )
        StubURLProtocol.setHandler { request in
            if request.url?.host == "a.example.test" { return (503, Data()) }
            throw URLError(.notConnectedToInternet)
        }
        await assertRefused(later, refused, .download(.server))
        StubURLProtocol.setHandler { _ in throw URLError(.notConnectedToInternet) }
        await assertRefused(later, refused, .download(.offline))
        let offline = await AppUpdateModel.message(for: AppUpdateError.download(.offline))
        XCTAssertEqual(offline, "下载更新失败：无法连接更新服务器，请检查网络后重试。")

        // A URL off the cloud's download path is fetched as is.
        XCTAssertEqual(
            updater.downloadURLs(for: release(build: 2, zip: zip)).map(\.absoluteString),
            ["https://downloads.example.test/Segue-2.zip"]
        )
    }

    func testModelInstallsAForcedUpdateAndRecordsTheAttempt() async throws {
        let app = try makeApp(build: 1, in: root.appendingPathComponent("Applications"))
        let zip = try zipApp(build: 2)
        serve(zip)
        let key = Curve25519.Signing.PrivateKey()
        let digest = SHA256.hash(data: try Data(contentsOf: zip)).map { String(format: "%02x", $0) }.joined()
        let body = #"{"build":2,"minimumBuild":2,"sha256":"\#(digest)","url":"https://downloads.example.test/Segue-2.zip","version":"0.2.0"}"#
        let feed = FixedFeed(envelope: try sign(body, context: "segue-release-v1\0", key: key))
        var relaunched: URL?
        let model = await AppUpdateModel(
            updater: makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#),
            feed: feed,
            keys: [trusted(key)],
            relaunch: { relaunched = $0 }
        )
        await model.check()
        let forced = await model.isForced
        XCTAssertTrue(forced)

        XCTAssertEqual(bundleBuild(app), "1")

        await model.install()
        XCTAssertEqual(relaunched, app)
        XCTAssertEqual(bundleBuild(app), "2")

        // The relaunched build reads the attempt back for diagnostics.
        let reopened = await AppUpdateModel(
            updater: makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#, installedBuild: 2),
            feed: feed,
            keys: [trusted(key)],
            relaunch: { _ in }
        )
        let applied = await reopened.lastAttempt
        XCTAssertEqual(applied?.outcome, "applied")
        XCTAssertEqual(applied?.fromBuild, 1)
        XCTAssertEqual(applied?.toBuild, 2)
    }

    func testModelDownloadsInTheBackgroundAndTheClickOnlySwaps() async throws {
        let app = try makeApp(build: 1, in: root.appendingPathComponent("Applications"))
        let zip = try zipApp(build: 2)
        let data = try Data(contentsOf: zip)
        let hosts = HostLog()
        StubURLProtocol.setHandler { request in
            let name = request.url?.lastPathComponent ?? ""
            hosts.append(name)
            return name == "Segue-2.zip" ? (200, data) : (404, Data())
        }
        // Leftovers of an older offer and an interrupted download.
        let work = root.appendingPathComponent("work")
        for stale in ["1", "7"] {
            try FileManager.default.createDirectory(
                at: work.appendingPathComponent(stale), withIntermediateDirectories: true
            )
        }
        let key = Curve25519.Signing.PrivateKey()
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let body = #"{"build":2,"minimumBuild":1,"sha256":"\#(digest)","url":"https://downloads.example.test/Segue-2.zip","version":"0.2.0"}"#
        var relaunched: URL?
        let model = await AppUpdateModel(
            updater: makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#),
            feed: FixedFeed(envelope: try sign(body, context: "segue-release-v1\0", key: key)),
            keys: [trusted(key)],
            relaunch: { relaunched = $0 }
        )
        await model.check()
        // The background download lands without a click, and nothing swaps.
        for _ in 0 ..< 200 where !FileManager.default.fileExists(
            atPath: work.appendingPathComponent("2/unpacked/Segue.app").path
        ) {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(bundleBuild(app), "1", "nothing installs before the click")
        XCTAssertEqual(hosts.items, [AppUpdater.lzmaEnvelopeFile, "Segue-2.zip"])
        let left = try FileManager.default.contentsOfDirectory(atPath: work.path).sorted()
        XCTAssertEqual(left, ["2"], "only the offered build's download stays")
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: work.appendingPathComponent("2/Segue.zip").path),
            "the archive is removed once unpacked"
        )

        // Cancellation must also stop an install that needs no more network I/O.
        await Task { @MainActor in
            withUnsafeCurrentTask { $0?.cancel() }
            await model.install()
            XCTAssertEqual(model.phase, .idle)
            XCTAssertNil(model.lastAttempt)
        }.value
        XCTAssertNil(relaunched)
        XCTAssertEqual(bundleBuild(app), "1")
        XCTAssertFalse(FileManager.default.fileExists(atPath: work.appendingPathComponent("pending-helper-install").path))

        // A second check does not download again; the click fetches nothing.
        await model.check()
        await model.install()
        XCTAssertEqual(relaunched, app)
        XCTAssertEqual(bundleBuild(app), "2")
        XCTAssertEqual(hosts.items, [AppUpdater.lzmaEnvelopeFile, "Segue-2.zip"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: work.appendingPathComponent("2").path))
    }

    func testASwapRechecksTheCachedBundle() async throws {
        let app = try makeApp(build: 1, in: root.appendingPathComponent("Applications"))
        let zip = try zipApp(build: 2)
        serve(zip)
        let updater = makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#)
        let prepared = try await updater.prepare(release(build: 2, zip: zip))
        try await Task {
            withUnsafeCurrentTask { $0?.cancel() }
            XCTAssertThrowsError(try updater.swap(prepared)) { XCTAssertTrue($0 is CancellationError) }
        }.value
        XCTAssertEqual(bundleBuild(app), "1")
        // The cache is the user's: a bundle changed after prepare is refused.
        try Data("tampered".utf8).write(to: prepared.app.appendingPathComponent("Contents/MacOS/Segue"))
        XCTAssertThrowsError(try updater.swap(prepared)) { error in
            guard case .signature? = error as? AppUpdateError else {
                return XCTFail("expected a signature refusal, got \(error)")
            }
        }
        XCTAssertEqual(bundleBuild(app), "1")
    }

    func testModelPrefersTheSignedLZMAArchiveAndFallsBackToTheZip() async throws {
        let app = try makeApp(build: 1, in: root.appendingPathComponent("Applications"))
        let key = Curve25519.Signing.PrivateKey()
        let hosts = HostLog()
        let served = ServedFiles()
        StubURLProtocol.setHandler { request in
            let name = request.url?.lastPathComponent ?? ""
            hosts.append(name)
            return served[name].map { (200, $0) } ?? (404, Data())
        }
        func publish(build: Int, aarBytes: Data? = nil, sidecarBuild: Int? = nil) async throws -> AppUpdateModel {
            let zip = try zipApp(build: build)
            let aar = try aarApp(build: build)
            let zipData = try Data(contentsOf: zip)
            let aarData = try aarBytes ?? Data(contentsOf: aar)
            func body(_ build: Int, _ data: Data, _ name: String) -> String {
                let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
                return #"{"build":\#(build),"minimumBuild":1,"sha256":"\#(digest)","url":"https://downloads.example.test/\#(name)","version":"0.\#(build).0"}"#
            }
            let sidecar = try sign(
                body(sidecarBuild ?? build, try Data(contentsOf: aar), "Segue-\(build).aar"),
                context: "segue-release-v1\0", key: key
            )
            served.set([
                "Segue-\(build).zip": zipData,
                "Segue-\(build).aar": aarData,
                AppUpdater.lzmaEnvelopeFile: try JSONEncoder().encode(sidecar),
            ])
            let feed = FixedFeed(envelope: try sign(body(build, zipData, "Segue-\(build).zip"), context: "segue-release-v1\0", key: key))
            return await AppUpdateModel(
                updater: makeUpdater(app: app, requirement: #"identifier "com.raydocs.segue""#, installedBuild: UInt64(build - 1)),
                feed: feed,
                keys: [trusted(key)],
                relaunch: { _ in }
            )
        }

        // A signed sidecar for the same build: only the archive is fetched.
        var model = try await publish(build: 2)
        await model.check()
        await model.install()
        XCTAssertEqual(bundleBuild(app), "2")
        XCTAssertEqual(hosts.items, [AppUpdater.lzmaEnvelopeFile, "Segue-2.aar"])

        // The archive's bytes do not match its signed digest: the zip installs.
        hosts.clear()
        model = try await publish(build: 3, aarBytes: Data("tampered".utf8))
        await model.check()
        await model.install()
        XCTAssertEqual(bundleBuild(app), "3")
        XCTAssertEqual(hosts.items, [AppUpdater.lzmaEnvelopeFile, "Segue-3.aar", "Segue-3.zip"])

        // A sidecar signed for another build is ignored.
        hosts.clear()
        model = try await publish(build: 4, sidecarBuild: 5)
        await model.check()
        await model.install()
        XCTAssertEqual(bundleBuild(app), "4")
        XCTAssertEqual(hosts.items, [AppUpdater.lzmaEnvelopeFile, "Segue-4.zip"])
    }

    // MARK: - helpers

    private func makeUpdater(app: URL, requirement: String, installedBuild: UInt64 = 1) -> AppUpdater {
        AppUpdater(
            appURL: app,
            workDirectory: root.appendingPathComponent("work"),
            requirement: requirement,
            installedBuild: installedBuild,
            bundleIdentifier: "com.raydocs.segue",
            session: stubSession()
        )
    }

    private func assertRefused(_ updater: AppUpdater, _ release: ReleaseInfo, _ expected: AppUpdateError) async {
        do {
            try await updater.apply(release)
            XCTFail("expected \(expected)")
        } catch {
            XCTAssertEqual(error as? AppUpdateError, expected)
        }
    }

    private func release(build: UInt64, zip: URL) -> ReleaseInfo {
        let digest = SHA256.hash(data: (try? Data(contentsOf: zip)) ?? Data())
            .map { String(format: "%02x", $0) }.joined()
        return ReleaseInfo(
            build: build,
            version: "0.\(build).0",
            url: URL(string: "https://downloads.example.test/Segue-\(build).zip")!,
            sha256: digest,
            minimumBuild: 1
        )
    }

    private func serve(_ zip: URL) {
        let data = (try? Data(contentsOf: zip)) ?? Data()
        StubURLProtocol.setHandler { _ in (200, data) }
    }

    private func makeApp(build: Int, in directory: URL) throws -> URL {
        let app = directory.appendingPathComponent("Segue.app", isDirectory: true)
        let macOS = app.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.raydocs.segue",
            "CFBundleExecutable": "Segue",
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "0.\(build).0",
            "CFBundleVersion": String(build),
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: app.appendingPathComponent("Contents/Info.plist"))
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: macOS.appendingPathComponent("Segue").path)
        XCTAssertEqual(try run("/usr/bin/codesign", ["--force", "--sign", "-", app.path]), 0)
        return app
    }

    private func zipApp(build: Int) throws -> URL {
        let source = root.appendingPathComponent("build-\(build)", isDirectory: true)
        let app = try makeApp(build: build, in: source)
        let zip = root.appendingPathComponent("Segue-\(build).zip")
        XCTAssertEqual(try run("/usr/bin/ditto", ["-c", "-k", "--sequesterRsrc", "--keepParent", app.path, zip.path]), 0)
        return zip
    }

    private func aarApp(build: Int) throws -> URL {
        let source = root.appendingPathComponent("build-\(build)", isDirectory: true)
        let aar = root.appendingPathComponent("Segue-\(build).aar")
        XCTAssertEqual(try run("/usr/bin/aa", [
            "archive", "-a", "lzma", "-include-field", "xat", "-exclude-field", "uid,gid",
            "-d", source.path, "-subdir", "Segue.app", "-o", aar.path,
        ]), 0)
        return aar
    }

    private func bundleBuild(_ app: URL) -> String? {
        NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist"))?["CFBundleVersion"] as? String
    }

    private func run(_ executable: String, _ arguments: [String]) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus
    }
}

private final class HostLog: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [String] = []
    func append(_ item: String) {
        lock.lock()
        list.append(item)
        lock.unlock()
    }

    var items: [String] {
        lock.lock()
        defer { lock.unlock() }
        return list
    }

    func clear() {
        lock.lock()
        list.removeAll()
        lock.unlock()
    }
}

private final class ServedFiles: @unchecked Sendable {
    private let lock = NSLock()
    private var files: [String: Data] = [:]
    func set(_ files: [String: Data]) {
        lock.lock()
        self.files = files
        lock.unlock()
    }

    subscript(name: String) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return files[name]
    }
}

private struct FixedFeed: ReleaseFeedFetching {
    let envelope: SignedEnvelopeDTO
    func fetchReleaseEnvelope() async throws -> SignedEnvelopeDTO { envelope }
}

private func canonicalBody() -> String {
    #"{"build":42,"minimumBuild":40,"sha256":"\#(String(repeating: "ab", count: 32))","url":"https://downloads.example.test/Segue-42.zip","version":"0.2.0"}"#
}

private func trusted(_ key: Curve25519.Signing.PrivateKey) -> CloudTrustedKey {
    CloudTrustedKey(keyId: 1, publicKey: key.publicKey.rawRepresentation.base64EncodedString())
}

private func sign(_ body: String, context: String, key: Curve25519.Signing.PrivateKey) throws -> SignedEnvelopeDTO {
    let bytes = Data(body.utf8)
    let sig = try key.signature(for: Data(context.utf8) + bytes)
    return SignedEnvelopeDTO(keyId: 1, body: bytes.base64EncodedString(), sig: sig.base64EncodedString())
}
