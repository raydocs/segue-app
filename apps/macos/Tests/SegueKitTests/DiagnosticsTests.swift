import XCTest

@testable import SegueKit

final class DiagnosticsTests: XCTestCase {
    private let home = "/Users/example"
    private let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    func testRedactsHomeTokenAndPeerButKeepsInterface() {
        let raw = #"""
        {"token":"\#(secret)","path":"\#(home)/Library/Application Support/Segue","tun":"utun4","note":"utun peer 192.0.2.55","also":"Bearer \#(secret)","ifconfig":"inet 192.0.2.1 --> 192.0.2.8","encoded":"%2FUsers%2Fexample/Library","other":"/Users/example2/keep"}
        """#
        let out = DiagnosticsRedactor.redact(raw, home: home, secrets: [secret], peerAddresses: ["192.0.2.8"])
        XCTAssertFalse(out.contains(secret))
        XCTAssertFalse(out.contains(home + "/"))
        XCTAssertFalse(out.contains("%2FUsers%2Fexample"))
        XCTAssertFalse(out.contains("192.0.2.55"))
        XCTAssertFalse(out.contains("192.0.2.8"))
        XCTAssertTrue(out.contains("utun4"))
        XCTAssertTrue(out.contains("<home>"))
        XCTAssertTrue(out.contains("<redacted>"))
        XCTAssertTrue(out.contains("<peer>"))
        XCTAssertTrue(out.contains("/Users/example2/keep"))
        XCTAssertTrue(out.contains("192.0.2.1"))
    }

    func testListedPeerWithoutContext() {
        let out = DiagnosticsRedactor.redact(
            "saw 192.0.2.8 and left 192.0.2.9",
            home: home,
            peerAddresses: ["192.0.2.8"]
        )
        XCTAssertFalse(out.contains("192.0.2.8"))
        XCTAssertTrue(out.contains("192.0.2.9"))
        XCTAssertTrue(out.contains("<peer>"))
    }

    func testExportFileIsRedactedJSON() async throws {
        let directory = try temporaryDirectory("segue-export")
        addTeardownBlock {
            try? FileManager.default.removeItem(at: directory)
        }
        let model = await MainActor.run { () -> ConnectionModel in
            let fake = FakeControlClient()
            let folder = URL(fileURLWithPath: self.home, isDirectory: true)
                .appendingPathComponent("Library/Application Support/Segue", isDirectory: true)
            let model = ConnectionModel(client: fake, configFolder: folder, homePath: self.home)
            model.lastError = "Bearer \(self.secret) utun peer 2001:db8::7"
            return model
        }
        let when = Date(timeIntervalSince1970: 0)
        let url = try await MainActor.run {
            try model.exportDiagnostics(to: directory, now: when, secrets: [secret])
        }
        XCTAssertEqual(url.lastPathComponent, "segue-diagnostics-19700101T000000Z.json")
        let text = try String(contentsOf: url, encoding: .utf8)
        XCTAssertFalse(text.contains(secret))
        XCTAssertFalse(text.contains(home))
        XCTAssertFalse(text.contains("2001:db8::7"))
        XCTAssertTrue(text.contains("<home>"))
        XCTAssertTrue(text.contains("<redacted>"))
        XCTAssertTrue(text.contains("<peer>"))
        XCTAssertNotNil(try JSONSerialization.jsonObject(with: Data(text.utf8)))
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual((mode?.intValue ?? -1) & 0o777, 0o600)
    }

    func testExportRejectsMissingDirectory() async throws {
        let model = await MainActor.run {
            ConnectionModel(
                client: FakeControlClient(),
                configFolder: URL(fileURLWithPath: "/Users/example/Library/Application Support/Segue"),
                homePath: home
            )
        }
        let missing = FileManager.default.temporaryDirectory
            .appendingPathComponent("segue-missing-\(UUID().uuidString)", isDirectory: true)
        do {
            _ = try await MainActor.run {
                try model.exportDiagnostics(to: missing)
            }
            XCTFail("expected missing directory")
        } catch let error as DiagnosticsError {
            XCTAssertEqual(error, .directoryMissing)
        }
    }

    func testCRC32KnownVector() {
        XCTAssertEqual(CRC32.checksum(Data("123456789".utf8)), 0xCBF4_3926)
    }

    func testExportZipRedactsStatusAndLogs() async throws {
        let directory = try temporaryDirectory("segue-zip")
        addTeardownBlock {
            try? FileManager.default.removeItem(at: directory)
        }
        let when = Date(timeIntervalSince1970: 0)
        let url = try await MainActor.run { () -> URL in
            let folder = URL(fileURLWithPath: self.home, isDirectory: true)
                .appendingPathComponent("Library/Application Support/Segue", isDirectory: true)
            let model = ConnectionModel(
                client: FakeControlClient(),
                configFolder: folder,
                homePath: self.home
            )
            model.lastError = "Bearer \(self.secret) utun peer 2001:db8::7"
            return try model.exportDiagnosticsZip(
                to: directory,
                logs: [DiagnosticsLog(name: "helper.log", body: "token \(self.secret) \(self.home)/Library")],
                now: when,
                secrets: [self.secret],
                lastUpdate: UpdateAttempt(
                    at: "1970-01-01T00:00:00Z", fromBuild: 41, toBuild: 42, outcome: "failure",
                    step: "download", code: "download_offline", message: "下载更新失败：无法连接更新服务器，请检查网络后重试。"
                )
            )
        }
        XCTAssertEqual(url.lastPathComponent, "segue-diagnostics-19700101T000000Z.zip")
        let bytes = try Data(contentsOf: url)
        XCTAssertEqual([UInt8](bytes.prefix(4)), [0x50, 0x4B, 0x03, 0x04])
        let files = try ZipStore.read(bytes)
        let status = try XCTUnwrap(files["status.json"])
        let log = try XCTUnwrap(files["logs/helper.log"])
        XCTAssertNotNil(files["readbacks.json"])
        let statusText = String(decoding: status, as: UTF8.self)
        let logText = String(decoding: log, as: UTF8.self)
        XCTAssertFalse(statusText.contains(secret))
        XCTAssertFalse(statusText.contains(home))
        XCTAssertFalse(statusText.contains("2001:db8::7"))
        XCTAssertTrue(statusText.contains("<redacted>"))
        XCTAssertTrue(statusText.contains("<peer>"))
        let document = try JSONDecoder().decode(DiagnosticsDocument.self, from: status)
        XCTAssertEqual(document.lastUpdate?.code, "download_offline")
        XCTAssertEqual(document.lastUpdate?.toBuild, 42)
        XCTAssertFalse(logText.contains(secret))
        XCTAssertFalse(logText.contains(home))
        XCTAssertTrue(logText.contains("<redacted>"))
        XCTAssertTrue(logText.contains("<home>"))
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual((mode?.intValue ?? -1) & 0o777, 0o600)
        XCTAssertNotNil(try JSONSerialization.jsonObject(with: status))
    }

    func testRedactsTicketsAndOAuthTokens() {
        let ticket = "SGT1.eyJ2IjoxLCJkZXZpY2VfaWQiOjJ9.abcdef_0123456789-XYZ"
        let raw = #"""
        {"refreshToken":"ref-secret-value","accessToken":"acc-secret-value","device_ticket":"\#(ticket)"} bare \#(ticket)
        """#
        let out = DiagnosticsRedactor.redact(raw, home: home)
        XCTAssertFalse(out.contains(ticket))
        XCTAssertFalse(out.contains("ref-secret-value"))
        XCTAssertFalse(out.contains("acc-secret-value"))
        XCTAssertTrue(out.contains(#""refreshToken":"<redacted>""#))
        XCTAssertTrue(out.contains(#""accessToken":"<redacted>""#))
        XCTAssertTrue(out.contains(#""device_ticket":"<redacted>""#))
        XCTAssertTrue(out.contains("bare <redacted-ticket>"))
    }

    func testExportZipCollectsDaemonLogsLastFailuresAndVersionsWhileOmittingSecrets() async throws {
        let root = try temporaryDirectory("segue-zip-system")
        addTeardownBlock {
            try? FileManager.default.removeItem(at: root)
        }
        let exportDir = root.appendingPathComponent("export", isDirectory: true)
        let configDir = root.appendingPathComponent("user-config", isDirectory: true)
        let systemLogs = root.appendingPathComponent("Library/Logs/Segue", isDirectory: true)
        let systemSupport = root.appendingPathComponent("Library/Application Support/Segue", isDirectory: true)
        let binDir = systemSupport.appendingPathComponent("bin", isDirectory: true)
        for dir in [exportDir, configDir, systemLogs, binDir] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        // Installed helper build symlink: bin/current -> 42.
        try FileManager.default.createDirectory(
            at: binDir.appendingPathComponent("42", isDirectory: true),
            withIntermediateDirectories: true
        )
        try FileManager.default.createSymbolicLink(
            atPath: binDir.appendingPathComponent("current").path,
            withDestinationPath: "42"
        )

        // Launchd logs in /Library/Logs/Segue (including one oversized log > 1 MiB with multibyte UTF-8).
        let jwt = ["eyJ0eXAiOiJKV1QifQ", "eyJzdWIiOiJleGFtcGxlIn0", "sig_0123456789abcdef"].joined(separator: ".")
        let pemHeader = "-----BEGIN " + "PRIVATE KEY-----"
        let pemFooter = "-----END " + "PRIVATE KEY-----"
        let pemKey = [pemHeader, "synthetic-key-payload-for-redaction-test", pemFooter].joined(separator: "\n")
        try "helper launchd stderr: \(home)/Library password=super-secret-pw \(jwt)\n\(pemKey)\n"
            .write(to: systemLogs.appendingPathComponent("core-helper.err.log"), atomically: true, encoding: .utf8)
        try "release launchd stderr: clean\n"
            .write(to: systemLogs.appendingPathComponent("release.err.log"), atomically: true, encoding: .utf8)
        let oversizedPrefix = "OLD-PREFIX\n" + String(repeating: "日志填充行0123456789\n", count: 55_000)
        let oversizedTail = "RECENT-TAIL api_key=sk_live_secret_12345\n"
        try (oversizedPrefix + oversizedTail)
            .write(to: systemLogs.appendingPathComponent("core-helper.out.log"), atomically: true, encoding: .utf8)

        // Last-failure files and kernel.log in /Library/Application Support/Segue.
        try #"{"at":1700000123,"daemon":"helper","reason":"resolver_file_foreign","stage":"converge"}"#
            .write(to: systemSupport.appendingPathComponent("helper.last-failure.json"), atomically: true, encoding: .utf8)
        try #"{"at":1700000456,"daemon":"release","reason":"anchor_flush_failed","stage":"restore"}"#
            .write(to: systemSupport.appendingPathComponent("release.last-failure.json"), atomically: true, encoding: .utf8)
        try #"kernel log: {"private_key":"raw-private-key","psk":"raw-psk-secret"}"#
            .write(to: systemSupport.appendingPathComponent("kernel.log"), atomically: true, encoding: .utf8)

        // Secret files and symlinks that must never be archived.
        let controlSecret = "ctrl_tok_9876543210fedcba"
        try #"{"addr":"127.0.0.1:19090","token":"\#(controlSecret)"}"#
            .write(to: configDir.appendingPathComponent("control.json"), atomically: true, encoding: .utf8)
        try "SGT1.eyJ2IjoxfQ.device_ticket_on_disk_secret"
            .write(to: configDir.appendingPathComponent("device.ticket"), atomically: true, encoding: .utf8)
        try #"{"outbounds":{"ny":{"password":"outbound-secret-keep-out"}}}"#
            .write(to: systemSupport.appendingPathComponent("kernel.json"), atomically: true, encoding: .utf8)
        try "501\n"
            .write(to: systemSupport.appendingPathComponent("allowed-uid"), atomically: true, encoding: .utf8)
        try "app log saw unlabelled \(controlSecret)\n"
            .write(to: configDir.appendingPathComponent("app.log"), atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(
            atPath: systemLogs.appendingPathComponent("sneaky.log").path,
            withDestinationPath: systemSupport.appendingPathComponent("kernel.json").path
        )

        let when = Date(timeIntervalSince1970: 1_700_000_500)
        let url = try await MainActor.run { () -> URL in
            let model = ConnectionModel(
                client: FakeControlClient(),
                configFolder: configDir,
                homePath: self.home,
                systemLogsFolder: systemLogs,
                systemSupportFolder: systemSupport
            )
            return try model.exportDiagnosticsZip(to: exportDir, now: when)
        }

        let files = try ZipStore.read(Data(contentsOf: url))
        XCTAssertNotNil(files["status.json"])
        XCTAssertNotNil(files["readbacks.json"])
        XCTAssertEqual(
            String(decoding: try XCTUnwrap(files["last-failures/helper.last-failure.json"]), as: UTF8.self),
            #"{"at":1700000123,"daemon":"helper","reason":"resolver_file_foreign","stage":"converge"}"#
        )
        XCTAssertNotNil(files["last-failures/release.last-failure.json"])

        let helperErr = String(decoding: try XCTUnwrap(files["logs/core-helper.err.log"]), as: UTF8.self)
        XCTAssertTrue(helperErr.contains("<home>/Library"))
        XCTAssertTrue(helperErr.contains("password=<redacted>"))
        XCTAssertTrue(helperErr.contains("<redacted-key>"))
        XCTAssertFalse(helperErr.contains("super-secret-pw"))
        XCTAssertFalse(helperErr.contains(jwt))
        XCTAssertFalse(helperErr.contains("BEGIN PRIVATE KEY"))

        let helperOut = String(decoding: try XCTUnwrap(files["logs/core-helper.out.log"]), as: UTF8.self)
        XCTAssertLessThanOrEqual(helperOut.utf8.count, DiagnosticsArchive.maxLogBytes)
        XCTAssertFalse(helperOut.contains("OLD-PREFIX"))
        XCTAssertTrue(helperOut.contains("RECENT-TAIL api_key=<redacted>"))
        XCTAssertFalse(helperOut.contains("sk_live_secret_12345"))

        let releaseErr = String(decoding: try XCTUnwrap(files["logs/release.err.log"]), as: UTF8.self)
        XCTAssertTrue(releaseErr.contains("release launchd stderr: clean"))

        let kernelLog = String(decoding: try XCTUnwrap(files["logs/kernel.log"]), as: UTF8.self)
        XCTAssertFalse(kernelLog.contains("raw-private-key"))
        XCTAssertFalse(kernelLog.contains("raw-psk-secret"))
        XCTAssertTrue(kernelLog.contains(#""private_key":"<redacted>""#))
        XCTAssertTrue(kernelLog.contains(#""psk":"<redacted>""#))

        let appLog = String(decoding: try XCTUnwrap(files["logs/app.log"]), as: UTF8.self)
        XCTAssertFalse(appLog.contains(controlSecret))
        XCTAssertTrue(appLog.contains("unlabelled <redacted>"))

        // Secret files and symlinks are omitted completely.
        XCTAssertNil(files["logs/sneaky.log"])
        for key in files.keys {
            XCTAssertFalse(key.contains("kernel.json"), key)
            XCTAssertFalse(key.contains("device.ticket"), key)
            XCTAssertFalse(key.contains("control.json"), key)
            XCTAssertFalse(key.contains("allowed-uid"), key)
            let body = String(decoding: files[key]!, as: UTF8.self)
            XCTAssertFalse(body.contains("outbound-secret-keep-out"), key)
            XCTAssertFalse(body.contains("device_ticket_on_disk_secret"), key)
        }

        // Versions are present in status.json.
        let statusDoc = try JSONDecoder().decode(
            DiagnosticsDocument.self,
            from: try XCTUnwrap(files["status.json"])
        )
        let versions = try XCTUnwrap(statusDoc.versions)
        XCTAssertEqual(versions.installedHelperBuild, "42")
        XCTAssertEqual(versions.helperProtocolVersion, 1)
        XCTAssertFalse(versions.osVersion.isEmpty)
    }
}
