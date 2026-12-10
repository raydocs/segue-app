import CryptoKit
import Darwin
import Foundation
import Security
import SegueHelperProtocol

/// Where the signed release feed comes from. `LiveCloudClient` serves it.
public protocol ReleaseFeedFetching: Sendable {
    func fetchReleaseEnvelope() async throws -> SignedEnvelopeDTO
}

extension LiveCloudClient: ReleaseFeedFetching {}

/// Why no download entry served the update.
public enum DownloadCause: String, Codable, Equatable, Sendable {
    /// No network, or no entry could be reached.
    case offline
    case timedOut
    /// An entry answered with a status other than 200.
    case server
    case other

    static func of(_ error: Error) -> DownloadCause {
        guard let code = (error as? URLError)?.code else { return .other }
        switch code {
        case .notConnectedToInternet, .networkConnectionLost, .cannotFindHost, .cannotConnectToHost,
             .dnsLookupFailed, .internationalRoamingOff, .dataNotAllowed:
            return .offline
        case .timedOut:
            return .timedOut
        default:
            return .other
        }
    }
}

public enum AppUpdateError: Error, Equatable {
    case notNewer
    case download(DownloadCause)
    /// The disk is full while saving the download.
    case diskFull
    /// The update cache under `workDirectory` cannot be written.
    case cacheUnwritable
    case tooLarge
    case digestMismatch
    case unpack
    case wrongBundle(String)
    case signature(Int32)
    case notWritable
    case replace(Int32)
}

/// A newer build downloaded and verified into the update cache, ready to
/// swap in.
public struct PreparedUpdate: Equatable, Sendable {
    /// The release actually downloaded: the LZMA copy or the zip.
    public let release: ReleaseInfo
    /// `workDirectory/<build>/unpacked/<name>.app`.
    public let app: URL
}

/// Replaces the user-owned `Segue.app` with a newer build from the release
/// feed (`docs/design/macos.md` §4).
///
/// The app only swaps its own bundle. The daemons move to the new build
/// afterwards, when the relaunched app asks `segue-installer` to install
/// (the same `SMAppService` path as Install and Repair), so the root side
/// still verifies a root-owned copy against team `YY57758GS7`, takes
/// `.install.lock`, refuses a lower build (exit 3), and settles Tono first.
public struct AppUpdater: Sendable {
    public static let maxDownloadBytes = 512 << 20
    public static let pendingHelperInstallFile = "pending-helper-install"
    public static let lastAttemptFile = "last-attempt.json"
    /// The signed LZMA release beside the feed's zip (`scripts/release/feed.mjs`).
    public static let lzmaEnvelopeFile = "release-lzma.json"

    public let appURL: URL
    public let workDirectory: URL
    public let requirement: String
    public let installedBuild: UInt64
    public let bundleIdentifier: String
    /// The cloud entries (`cloud.json` `api_urls`, in order). A feed URL on
    /// the cloud's `/downloads/` path is fetched from each entry in turn, the
    /// way `LiveCloudClient` fails over its API calls.
    public let entries: [URL]
    private let session: URLSession

    public init(
        appURL: URL,
        workDirectory: URL,
        requirement: String,
        installedBuild: UInt64,
        bundleIdentifier: String,
        entries: [URL] = [],
        session: URLSession = AppUpdater.makeDownloadSession()
    ) {
        self.appURL = appURL
        self.workDirectory = workDirectory
        self.requirement = requirement
        self.installedBuild = installedBuild
        self.bundleIdentifier = bundleIdentifier
        self.entries = entries
        self.session = session
    }

    /// `LiveCloudClient.requestTimeout` (6 s) to connect and between bytes,
    /// so a silently dropped entry hands over quickly; a long overall budget
    /// for the download itself.
    public static func makeDownloadSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = LiveCloudClient.requestTimeout
        config.timeoutIntervalForResource = 15 * 60
        config.waitsForConnectivity = false
        return URLSession(configuration: config)
    }

    /// Where to fetch `release.url`: the same path on every entry, in
    /// `cloud.json` order, when it is a cloud download; otherwise the URL
    /// alone. The signed sha256 decides which bytes are accepted, so the
    /// host only picks a route.
    public func downloadURLs(for release: ReleaseInfo) -> [URL] {
        guard release.url.path.hasPrefix("/downloads/") else { return [release.url] }
        var urls: [URL] = []
        for entry in entries {
            guard var components = URLComponents(url: entry, resolvingAgainstBaseURL: false) else { continue }
            components.path = entry.path.replacingOccurrences(of: #"/+$"#, with: "", options: .regularExpression)
                + release.url.path
            components.query = nil
            components.fragment = nil
            if let url = components.url, !urls.contains(url) { urls.append(url) }
        }
        if !urls.contains(release.url) { urls.append(release.url) }
        return urls
    }

    /// An updater for the running packaged app, or `nil` for `swift run`.
    /// A Developer ID build only accepts bundles from Segue's publisher. A
    /// test build (ad-hoc or relaxed) accepts only what
    /// `SEGUE_UPDATE_REQUIREMENT` names and otherwise does not update.
    public static func forRunningApp(
        _ bundle: Bundle = .main,
        entries: [URL] = [],
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> AppUpdater? {
        guard bundle.isPackagedApp,
              let buildText = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
              let build = UInt64(buildText),
              let identifier = bundle.bundleIdentifier
        else {
            return nil
        }
        let publisher = SeguePublisherSigning.requirement
        let requirement: String
        if checkSignature(of: bundle.bundleURL, requirement: publisher) == errSecSuccess {
            requirement = publisher
        } else if let override = environment["SEGUE_UPDATE_REQUIREMENT"], !override.isEmpty {
            requirement = override
        } else {
            return nil
        }
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        return AppUpdater(
            appURL: bundle.bundleURL,
            workDirectory: caches.appendingPathComponent("Segue/updates", isDirectory: true),
            requirement: requirement,
            installedBuild: build,
            bundleIdentifier: identifier,
            entries: entries
        )
    }

    /// Downloads, verifies and swaps in `release`: [`prepare`] then
    /// [`swap`]. On return the bundle at `appURL` is the new build and the
    /// old one sits in `workDirectory/previous/`. The caller relaunches.
    public func apply(_ release: ReleaseInfo) async throws {
        let prepared = try await prepare(release)
        try swap(prepared)
    }

    /// Downloads `release` to disk, unpacks it, and checks the bundle into
    /// `workDirectory/<build>/unpacked/`, without touching the installed
    /// app. `AppUpdateModel` runs this in the background as soon as a check
    /// finds a newer build, so the click only swaps. A copy an earlier run
    /// left there is reused when it still verifies.
    public func prepare(_ release: ReleaseInfo) async throws -> PreparedUpdate {
        guard release.updateAvailable(installedBuild: installedBuild) else {
            throw AppUpdateError.notNewer
        }
        let fm = FileManager.default
        let buildDir = buildDirectory(release.build)
        let unpacked = buildDir.appendingPathComponent("unpacked", isDirectory: true)
        if let app = try? singleApp(in: unpacked), (try? checkBundle(app, build: release.build)) != nil {
            return PreparedUpdate(release: release, app: app)
        }
        try? fm.removeItem(at: buildDir)
        try Self.cacheWrite { try fm.createDirectory(at: buildDir, withIntermediateDirectories: true) }
        do {
            let file = buildDir.appendingPathComponent(
                release.url.pathExtension == "aar" ? "Segue.aar" : "Segue.zip"
            )
            try await download(release, to: file)
            try Self.unpack(archive: file, to: unpacked)
            try? fm.removeItem(at: file)
            let app = try singleApp(in: unpacked)
            try checkBundle(app, build: release.build)
            return PreparedUpdate(release: release, app: app)
        } catch {
            try? fm.removeItem(at: buildDir)
            throw error
        }
    }

    /// Swaps in a build [`prepare`] verified. The cache is user-writable,
    /// so the bundle is checked again first, and once more as the staged
    /// copy beside the app. The download folder goes either way.
    public func swap(_ prepared: PreparedUpdate) throws {
        let release = prepared.release
        guard release.updateAvailable(installedBuild: installedBuild) else {
            throw AppUpdateError.notNewer
        }
        let fm = FileManager.default
        defer { try? fm.removeItem(at: buildDirectory(release.build)) }
        try checkBundle(prepared.app, build: release.build)

        // Stage beside the app so the swap is one rename on one volume.
        let parent = appURL.deletingLastPathComponent()
        guard fm.isWritableFile(atPath: parent.path) else { throw AppUpdateError.notWritable }
        let staged = parent.appendingPathComponent(".Segue-update-\(release.build).app", isDirectory: true)
        try? fm.removeItem(at: staged)
        guard Self.run("/usr/bin/ditto", [prepared.app.path, staged.path]) == 0 else {
            try? fm.removeItem(at: staged)
            throw AppUpdateError.notWritable
        }
        do {
            try checkBundle(staged, build: release.build)
        } catch {
            try? fm.removeItem(at: staged)
            throw error
        }

        // RENAME_SWAP exchanges both names atomically: `appURL` is always a
        // whole app, old or new, never missing.
        let swapped = staged.path.withCString { from in
            appURL.path.withCString { to in
                renamex_np(from, to, UInt32(RENAME_SWAP))
            }
        }
        guard swapped == 0 else {
            let code = errno
            try? fm.removeItem(at: staged)
            throw AppUpdateError.replace(code)
        }
        let previous = workDirectory.appendingPathComponent("previous", isDirectory: true)
        try? fm.removeItem(at: previous)
        try? fm.createDirectory(at: previous, withIntermediateDirectories: true)
        if (try? fm.moveItem(at: staged, to: previous.appendingPathComponent("Segue.app"))) == nil {
            try? fm.removeItem(at: staged)
        }
        try? Data("\(release.build)\n".utf8).write(
            to: workDirectory.appendingPathComponent(Self.pendingHelperInstallFile)
        )
    }

    /// Removes every download folder but `build`'s: offers the feed moved
    /// past and downloads an earlier run left behind.
    public func removeStaleDownloads(keeping build: UInt64?) {
        let fm = FileManager.default
        let names = (try? fm.contentsOfDirectory(atPath: workDirectory.path)) ?? []
        for name in names where !name.isEmpty && name.allSatisfy(\.isASCII) && name.allSatisfy(\.isNumber) {
            if name != build.map(String.init) {
                try? fm.removeItem(at: workDirectory.appendingPathComponent(name, isDirectory: true))
            }
        }
    }

    private func buildDirectory(_ build: UInt64) -> URL {
        workDirectory.appendingPathComponent(String(build), isDirectory: true)
    }

    /// Streams the first entry that serves bytes matching the signed sha256
    /// to `file`, never holding the archive in memory. An entry that fails,
    /// times out or serves other bytes hands over to the next; only when
    /// none matches does the update fail.
    private func download(_ release: ReleaseInfo, to file: URL) async throws {
        let fm = FileManager.default
        var failure = AppUpdateError.download(.other)
        for url in downloadURLs(for: release) {
            var request = URLRequest(url: url)
            request.cachePolicy = .reloadIgnoringLocalCacheData
            // A bad body outranks an error status, which outranks a network cause.
            let temp: URL
            do {
                let (location, response) = try await session.download(for: request)
                guard (response as? HTTPURLResponse)?.statusCode == 200 else {
                    try? fm.removeItem(at: location)
                    if case .download = failure { failure = .download(.server) }
                    continue
                }
                temp = location
            } catch {
                if case let .download(cause) = failure, cause != .server {
                    failure = .download(DownloadCause.of(error))
                }
                continue
            }
            defer { try? fm.removeItem(at: temp) }
            let size = (try? fm.attributesOfItem(atPath: temp.path)[.size] as? NSNumber)?.intValue ?? Int.max
            guard size <= Self.maxDownloadBytes else {
                failure = .tooLarge
                continue
            }
            guard (try? Self.sha256(of: temp)) == release.sha256 else {
                failure = .digestMismatch
                continue
            }
            try? fm.removeItem(at: file)
            try Self.cacheWrite { try fm.moveItem(at: temp, to: file) }
            return
        }
        throw failure
    }

    /// Lowercase hex SHA-256 of a file, read 1 MiB at a time. Each chunk is
    /// released before the next: `FileHandle` hands back autoreleased data,
    /// which would otherwise pile up to the file's size.
    static func sha256(of file: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        var hasher = SHA256()
        var more = true
        while more {
            try autoreleasepool {
                let chunk = try handle.read(upToCount: 1 << 20) ?? Data()
                hasher.update(data: chunk)
                more = !chunk.isEmpty
            }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// The LZMA copy of `release`, when the release folder holds a
    /// `release-lzma.json` signed by the release key for the same build,
    /// version and floor, naming an `.aar` in the same folder. `nil` sends
    /// the update down the zip path, the one older builds use.
    public func lzmaRelease(for release: ReleaseInfo, keys: [CloudTrustedKey]) async -> ReleaseInfo? {
        guard release.url.pathExtension == "zip" else { return nil }
        var sidecar = release
        sidecar.url = release.url.deletingLastPathComponent().appendingPathComponent(Self.lzmaEnvelopeFile)
        for url in downloadURLs(for: sidecar) {
            var request = URLRequest(url: url)
            request.cachePolicy = .reloadIgnoringLocalCacheData
            guard let (body, response) = try? await session.data(for: request),
                  (response as? HTTPURLResponse)?.statusCode == 200, body.count <= 64 * 1024,
                  let envelope = try? JSONDecoder().decode(SignedEnvelopeDTO.self, from: body),
                  let lzma = try? ReleaseFeedAdmission.admit(envelope, keys: keys)
            else {
                continue
            }
            guard lzma.build == release.build, lzma.version == release.version,
                  lzma.minimumBuild == release.minimumBuild, lzma.url.pathExtension == "aar",
                  lzma.url.deletingLastPathComponent() == release.url.deletingLastPathComponent()
            else {
                return nil
            }
            return lzma
        }
        return nil
    }

    /// True once, in the first run of the build an update just installed:
    /// the relaunched app then moves the daemons to its build.
    public func takePendingHelperInstall() -> Bool {
        let marker = workDirectory.appendingPathComponent(Self.pendingHelperInstallFile)
        guard let text = try? String(contentsOf: marker, encoding: .utf8) else { return false }
        let build = UInt64(text.trimmingCharacters(in: .whitespacesAndNewlines))
        // The old build, still running, leaves the marker for the new one.
        if let build, build > installedBuild { return false }
        try? FileManager.default.removeItem(at: marker)
        return build == installedBuild
    }

    private func singleApp(in directory: URL) throws -> URL {
        let items = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        guard items.count == 1, let name = items.first, name.hasSuffix(".app") else {
            throw AppUpdateError.wrongBundle("the download does not hold exactly one app")
        }
        let url = directory.appendingPathComponent(name, isDirectory: true)
        var info = stat()
        guard url.path.withCString({ lstat($0, &info) }) == 0, (info.st_mode & S_IFMT) == S_IFDIR else {
            throw AppUpdateError.wrongBundle("the app in the download is not a directory")
        }
        return url
    }

    private func checkBundle(_ app: URL, build: UInt64) throws {
        let plist = app.appendingPathComponent("Contents/Info.plist")
        guard let info = NSDictionary(contentsOf: plist) else {
            throw AppUpdateError.wrongBundle("no Info.plist")
        }
        guard info["CFBundleIdentifier"] as? String == bundleIdentifier else {
            throw AppUpdateError.wrongBundle("bundle identifier is not \(bundleIdentifier)")
        }
        guard (info["CFBundleVersion"] as? String).flatMap(UInt64.init) == build else {
            throw AppUpdateError.wrongBundle("CFBundleVersion is not the feed's build \(build)")
        }
        let status = Self.checkSignature(of: app, requirement: requirement)
        guard status == errSecSuccess else { throw AppUpdateError.signature(status) }
    }

    /// The same strict static check `segue-installer` runs on its copy.
    public static func checkSignature(of app: URL, requirement text: String) -> OSStatus {
        var requirement: SecRequirement?
        var status = SecRequirementCreateWithString(text as CFString, SecCSFlags(rawValue: 0), &requirement)
        guard status == errSecSuccess, let requirement else { return status }
        var code: SecStaticCode?
        status = SecStaticCodeCreateWithPath(app as CFURL, SecCSFlags(rawValue: 0), &code)
        guard status == errSecSuccess, let code else { return status }
        let flags = SecCSFlags(rawValue: UInt32(
            kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate
        ))
        return SecStaticCodeCheckValidityWithErrors(code, flags, requirement, nil)
    }

    /// Extracts a downloaded update into `directory`: an `.aar` is an LZMA
    /// Apple Archive, anything else the ditto zip.
    static func unpack(archive: URL, to directory: URL) throws {
        try cacheWrite { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }
        let status = archive.pathExtension == "aar"
            ? run("/usr/bin/aa", ["extract", "-i", archive.path, "-d", directory.path])
            : run("/usr/bin/ditto", ["-x", "-k", archive.path, directory.path])
        guard status == 0 else { throw AppUpdateError.unpack }
    }

    /// A write into the update cache, with a full disk told apart.
    private static func cacheWrite(_ body: () throws -> Void) throws {
        do {
            try body()
        } catch {
            let ns = error as NSError
            let posix = (ns.userInfo[NSUnderlyingErrorKey] as? NSError).flatMap {
                $0.domain == NSPOSIXErrorDomain ? $0.code : nil
            }
            let full = (ns.domain == NSCocoaErrorDomain && ns.code == NSFileWriteOutOfSpaceError)
                || (ns.domain == NSPOSIXErrorDomain && ns.code == Int(ENOSPC))
                || posix == Int(ENOSPC)
            throw full ? AppUpdateError.diskFull : AppUpdateError.cacheUnwritable
        }
    }

    private static func run(_ executable: String, _ arguments: [String]) -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return -1
        }
        process.waitUntilExit()
        return process.terminationStatus
    }
}

/// The last install attempt on this Mac. It survives the relaunch after a
/// swap, so the exported diagnostics show how the latest update went.
public struct UpdateAttempt: Codable, Equatable, Sendable {
    public var at: String
    public var fromBuild: UInt64
    public var toBuild: UInt64
    /// `applied` (swapped, relaunching) or `failure`.
    public var outcome: String
    /// The failed step, as in the update telemetry event.
    public var step: String?
    public var code: String?
    /// What the menu showed.
    public var message: String?

    public init(
        at: String, fromBuild: UInt64, toBuild: UInt64, outcome: String,
        step: String? = nil, code: String? = nil, message: String? = nil
    ) {
        self.at = at
        self.fromBuild = fromBuild
        self.toBuild = toBuild
        self.outcome = outcome
        self.step = step
        self.code = code
        self.message = message
    }
}

/// The menu's update state: checks the feed, offers the newer build,
/// downloads and verifies it in the background, and swaps it in on click
/// (decision 7). Nothing installs without the click. A Tono update in flight blocks it,
/// the same gate the helper applies before arming (§8.2).
@MainActor
public final class AppUpdateModel: ObservableObject {
    public static let checkInterval: TimeInterval = 6 * 60 * 60

    public enum Phase: Equatable {
        case idle
        case installing
        case failed(String)
    }

    @Published public private(set) var available: ReleaseInfo?
    @Published public private(set) var phase: Phase = .idle
    @Published public private(set) var lastAttempt: UpdateAttempt?

    private let updater: AppUpdater?
    private let feed: (any ReleaseFeedFetching)?
    private let keys: [CloudTrustedKey]
    private let relaunch: @MainActor (URL) -> Void
    private var checkTask: Task<Void, Never>?
    /// The background download of `available`, while it runs.
    private var prepareTask: Task<Void, Never>?
    private var preparingBuild: UInt64?
    /// What the background download verified, ready to swap.
    private var prepared: PreparedUpdate?

    /// Update results for telemetry. Set by the app.
    public var telemetry: TelemetryReporter?

    public init(
        updater: AppUpdater?,
        feed: (any ReleaseFeedFetching)?,
        keys: [CloudTrustedKey],
        relaunch: @escaping @MainActor (URL) -> Void
    ) {
        self.updater = updater
        self.feed = feed
        self.keys = keys
        self.relaunch = relaunch
        if let file = attemptFile, let data = try? Data(contentsOf: file) {
            lastAttempt = try? JSONDecoder().decode(UpdateAttempt.self, from: data)
        }
    }

    private var attemptFile: URL? {
        updater?.workDirectory.appendingPathComponent(AppUpdater.lastAttemptFile)
    }

    private func recordAttempt(
        _ release: ReleaseInfo, outcome: String, step: String? = nil, code: String? = nil, message: String? = nil
    ) {
        guard let updater, let file = attemptFile else { return }
        let attempt = UpdateAttempt(
            at: DiagnosticsWriter.timestamp(Date()), fromBuild: updater.installedBuild, toBuild: release.build,
            outcome: outcome, step: step, code: code, message: message
        )
        lastAttempt = attempt
        try? FileManager.default.createDirectory(at: updater.workDirectory, withIntermediateDirectories: true)
        try? JSONEncoder().encode(attempt).write(to: file, options: .atomic)
    }

    deinit {
        checkTask?.cancel()
    }

    /// The installed build is below the feed's `minimumBuild`.
    public var isForced: Bool {
        guard let available, let updater else { return false }
        return available.forced(installedBuild: updater.installedBuild)
    }

    public func startPeriodicChecks(clock: any PollClock = SystemPollClock()) {
        guard updater != nil, feed != nil, checkTask == nil else { return }
        checkTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                await self?.check()
                await clock.wait(seconds: Self.checkInterval)
            }
        }
    }

    /// A failed or forged feed changes nothing; the next check retries.
    public func check() async {
        guard let updater, let feed else { return }
        guard let envelope = try? await feed.fetchReleaseEnvelope(),
              let release = try? ReleaseFeedAdmission.admit(envelope, keys: keys)
        else {
            return
        }
        available = release.updateAvailable(installedBuild: updater.installedBuild) ? release : nil
        if prepared?.release.build != available?.build { prepared = nil }
        if preparingBuild == nil { updater.removeStaleDownloads(keeping: available?.build) }
        if let available { startPreparing(available, with: updater) }
    }

    /// Downloads and verifies `release` in the background, unless it is
    /// ready or on its way. A failure shows nothing; the click retries.
    private func startPreparing(_ release: ReleaseInfo, with updater: AppUpdater) {
        guard prepared?.release.build != release.build, preparingBuild != release.build,
              phase != .installing
        else {
            return
        }
        preparingBuild = release.build
        prepareTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let started = Date()
            do {
                let ready = try await self.prepareBest(release, with: updater)
                if self.available?.build == release.build { self.prepared = ready }
            } catch {
                // Only failures: a ready download is not something to fix,
                // and the swap reports the update itself.
                self.telemetry?.record(TelemetryEvent(
                    kind: "update", code: Telemetry.caseName(error), step: "prefetch", outcome: "failure",
                    durationMs: Int(Date().timeIntervalSince(started) * 1000),
                    attrs: [
                        "from_build": .token(String(updater.installedBuild)),
                        "to_build": .token(String(release.build)),
                    ]
                ))
            }
            self.preparingBuild = nil
            self.prepareTask = nil
        }
    }

    public func install(tonoUpdateRunning: Bool) async {
        guard let updater, let release = available, phase != .installing else { return }
        let builds: [String: TelemetryValue] = [
            "from_build": .token(String(updater.installedBuild)),
            "to_build": .token(String(release.build)),
        ]
        guard !tonoUpdateRunning else {
            telemetry?.record(TelemetryEvent(kind: "update", code: "tono_update_running", step: "gate", outcome: "failure", attrs: builds))
            let message = "Tono 正在完成更新，完成后再更新 Segue。"
            recordAttempt(release, outcome: "failure", step: "gate", code: "tono_update_running", message: message)
            phase = .failed(message)
            return
        }
        phase = .installing
        let started = Date()
        // A background download under way finishes rather than racing a
        // second one into the same folder.
        if let prepareTask { await prepareTask.value }
        do {
            try await swapIn(release, with: updater)
            // Success is reported by the new build once it runs
            // (`recordUpdateFinished`); this marks the swap.
            telemetry?.record(TelemetryEvent(
                kind: "update", step: "swap", outcome: "applied",
                durationMs: Int(Date().timeIntervalSince(started) * 1000), attrs: builds
            ))
            recordAttempt(release, outcome: "applied")
            relaunch(updater.appURL)
        } catch {
            telemetry?.record(TelemetryEvent(
                kind: "update",
                code: Telemetry.caseName(error),
                step: Self.failedStep(error),
                outcome: "failure",
                durationMs: Int(Date().timeIntervalSince(started) * 1000),
                attrs: builds
            ))
            let message = Self.message(for: error)
            recordAttempt(
                release, outcome: "failure", step: Self.failedStep(error),
                code: Self.attemptCode(error), message: message
            )
            phase = .failed(message)
        }
    }

    /// Swaps in what the background download verified, or downloads it now
    /// when that did not finish. A cached copy that no longer verifies (the
    /// cache is the user's) is downloaded again once.
    private func swapIn(_ release: ReleaseInfo, with updater: AppUpdater) async throws {
        let cached = prepared.flatMap { $0.release.build == release.build ? $0 : nil }
        prepared = nil
        guard let cached else {
            try updater.swap(try await prepareBest(release, with: updater))
            return
        }
        do {
            try updater.swap(cached)
        } catch AppUpdateError.wrongBundle, AppUpdateError.signature {
            try updater.swap(try await prepareBest(release, with: updater))
        }
    }

    /// The LZMA archive when the release offers one, else the zip. A failed
    /// LZMA attempt that could be the archive's fault (missing, bad bytes,
    /// unpacking, verification) retries the zip; the zip's error stands.
    private func prepareBest(_ release: ReleaseInfo, with updater: AppUpdater) async throws -> PreparedUpdate {
        guard let lzma = await updater.lzmaRelease(for: release, keys: keys) else {
            return try await updater.prepare(release)
        }
        do {
            return try await updater.prepare(lzma)
        } catch let error as AppUpdateError {
            switch error {
            case .notNewer, .notWritable, .replace, .diskFull, .cacheUnwritable,
                 .download(.offline), .download(.timedOut):
                throw error
            default:
                return try await updater.prepare(release)
            }
        }
    }

    /// Which step of `AppUpdater.apply` an error comes from.
    static func failedStep(_ error: Error) -> String {
        switch error as? AppUpdateError {
        case .download, .diskFull, .cacheUnwritable, .tooLarge, .digestMismatch: return "download"
        case .unpack: return "unpack"
        case .wrongBundle, .signature: return "verify_signature"
        case .notWritable: return "stage"
        case .replace: return "swap"
        case .notNewer: return "check"
        case nil: return "unknown"
        }
    }

    /// The telemetry code plus the download cause, such as `download_offline`.
    static func attemptCode(_ error: Error) -> String {
        if case let .download(cause)? = error as? AppUpdateError { return "download_" + cause.rawValue }
        return Telemetry.caseName(error)
    }

    static func message(for error: Error) -> String {
        switch error as? AppUpdateError {
        case .digestMismatch, .signature, .wrongBundle:
            return "下载的更新未通过校验，已丢弃，当前版本未改动。"
        case .notWritable, .replace:
            return "没有权限替换 Segue.app，请从 DMG 手动安装新版本。"
        case .notNewer:
            return "已是最新版本。"
        case .download(.offline):
            return "下载更新失败：无法连接更新服务器，请检查网络后重试。"
        case .download(.timedOut):
            return "下载更新失败：连接超时，请检查网络后重试。"
        case .download(.server):
            return "下载更新失败：更新服务器暂时不可用，请稍后重试。"
        case .tooLarge:
            return "下载更新失败：更新文件大小异常，已丢弃，当前版本未改动。"
        case .diskFull:
            return "下载更新失败：磁盘空间不足，请清理空间后重试。"
        case .cacheUnwritable:
            return "下载更新失败：无法写入更新缓存目录，请稍后重试。"
        case .unpack:
            return "更新文件无法解压，已丢弃，当前版本未改动。"
        case .download(.other), nil:
            return "下载更新失败，请稍后重试。"
        }
    }
}
