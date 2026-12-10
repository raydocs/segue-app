import Foundation

/// Automatic telemetry (`docs/design/telemetry.md`).
///
/// Events carry closed-set codes and a few allowlisted attributes, never
/// free text: no domains, URLs, DNS names, traffic, IP addresses, emails or
/// paths. Recording never waits on the network: events go to a bounded
/// on-disk queue and a background loop posts them to `POST /api/v1/telemetry`
/// through `LiveCloudClient`'s endpoint failover. Turning telemetry off in
/// settings drops the queue and stops recording.
public enum TelemetryValue: Codable, Equatable, Sendable {
    case bool(Bool)
    case int(Int)
    case token(String)

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? c.decode(Int.self) {
            self = .int(i)
        } else {
            self = .token(try c.decode(String.self))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case let .bool(b): try c.encode(b)
        case let .int(i): try c.encode(i)
        case let .token(t): try c.encode(t)
        }
    }
}

public struct TelemetryEvent: Codable, Equatable, Sendable {
    public var id: String
    public var at: Int
    public var kind: String
    public var code: String?
    public var step: String?
    public var outcome: String?
    public var durationMs: Int?
    public var attrs: [String: TelemetryValue]

    enum CodingKeys: String, CodingKey {
        case id, at, kind, code, step, outcome, attrs
        case durationMs = "duration_ms"
    }

    public init(
        kind: String,
        code: String? = nil,
        step: String? = nil,
        outcome: String? = nil,
        durationMs: Int? = nil,
        attrs: [String: TelemetryValue] = [:],
        at: Date = Date(),
        id: String = UUID().uuidString.lowercased()
    ) {
        self.id = id
        self.at = Int(at.timeIntervalSince1970)
        self.kind = kind
        self.code = code.map(Telemetry.token)
        self.step = step.map(Telemetry.token)
        self.outcome = outcome.map(Telemetry.token)
        self.durationMs = durationMs.map { max(0, $0) }
        self.attrs = attrs.mapValues {
            if case let .token(t) = $0 { return .token(Telemetry.token(t)) }
            return $0
        }
    }
}

/// Builds and versions sent with every batch.
public struct TelemetryMetadata: Equatable, Sendable {
    public var appVersion: String?
    public var appBuild: String?
    public var helperBuild: String?
    public var kernelBuild: String?
    public var osVersion: String?

    public init(
        appVersion: String?,
        appBuild: String?,
        helperBuild: String?,
        kernelBuild: String?,
        osVersion: String?
    ) {
        self.appVersion = appVersion
        self.appBuild = appBuild
        self.helperBuild = helperBuild
        self.kernelBuild = kernelBuild
        self.osVersion = osVersion
    }
}

public enum Telemetry {
    /// `UserDefaults` key of the settings switch. Absent means on.
    public static let enabledKey = "segue.telemetryEnabled"
    public static let queueFileName = "telemetry-queue.json"
    public static let maxQueued = 500
    public static let maxBatch = 100

    public static func isEnabled(_ defaults: UserDefaults = .standard) -> Bool {
        defaults.object(forKey: enabledKey) as? Bool ?? true
    }

    /// A closed-set code as the cloud accepts it: `[A-Za-z0-9_.-]`, at most
    /// 64 characters. Anything else becomes `_`, so a stray value can never
    /// carry a path or an address through intact.
    public static func token(_ raw: String) -> String {
        var out = ""
        for scalar in raw.unicodeScalars.prefix(64) {
            let ok = (scalar.value < 128) && (CharacterSet.alphanumerics.contains(scalar) || "_.-".unicodeScalars.contains(scalar))
            out.unicodeScalars.append(ok ? scalar : "_")
        }
        if out.isEmpty { return "unknown" }
        // A dotted quad is an address, not a code.
        if out.split(separator: ".").count == 4, out.allSatisfy({ $0.isNumber || $0 == "." }) {
            return "redacted"
        }
        return out
    }

    /// The case name of an enum error, without any payload it carries.
    public static func caseName(_ value: Any) -> String {
        let text = String(describing: value)
        let head = text.split(separator: "(", maxSplits: 1).first.map(String.init) ?? text
        return token(head)
    }

    /// The event for an error a user action or poll hit.
    public static func errorEvent(_ error: Error, source: String) -> TelemetryEvent {
        if let helper = error as? HelperClientError {
            if case let .rejected(code) = helper {
                return TelemetryEvent(kind: "refusal", code: code, attrs: ["source": .token(source), "helper": .token("helper")])
            }
            return TelemetryEvent(kind: "error", code: "helper_" + caseName(helper), attrs: ["source": .token(source)])
        }
        if let release = error as? ReleaseClientError {
            if case let .rejected(code) = release {
                return TelemetryEvent(kind: "refusal", code: code, attrs: ["source": .token(source), "helper": .token("release")])
            }
            return TelemetryEvent(kind: "error", code: "release_" + caseName(release), attrs: ["source": .token(source)])
        }
        if let kernel = error as? KernelControlError {
            if case let .http(status, _) = kernel {
                return TelemetryEvent(kind: "error", code: "kernel_http_\(status)", attrs: ["source": .token(source)])
            }
            return TelemetryEvent(kind: "error", code: "kernel_" + caseName(kernel), attrs: ["source": .token(source)])
        }
        if let cloud = error as? CloudAPIError {
            switch cloud {
            case let .http(_, code, _), let .sessionEnded(code), let .planExpired(code), let .quotaExhausted(code):
                return TelemetryEvent(kind: "error", code: "cloud_" + code, attrs: ["source": .token(source)])
            default:
                return TelemetryEvent(kind: "error", code: "cloud_" + caseName(cloud), attrs: ["source": .token(source)])
            }
        }
        if let update = error as? AppUpdateError {
            return TelemetryEvent(kind: "error", code: "update_" + caseName(update), attrs: ["source": .token(source)])
        }
        return TelemetryEvent(kind: "error", code: caseName(error), attrs: ["source": .token(source)])
    }
}

/// The bounded on-disk queue. Oldest events are dropped first once it holds
/// `Telemetry.maxQueued`; the count of dropped events rides on the next
/// health sample.
public struct TelemetryQueueFile: Codable, Equatable, Sendable {
    public var events: [TelemetryEvent]
    public var dropped: Int

    public init(events: [TelemetryEvent] = [], dropped: Int = 0) {
        self.events = events
        self.dropped = dropped
    }

    public static func load(_ url: URL) -> TelemetryQueueFile {
        guard let data = try? Data(contentsOf: url),
              let queue = try? JSONDecoder().decode(TelemetryQueueFile.self, from: data)
        else {
            return TelemetryQueueFile()
        }
        return queue
    }

    public func save(_ url: URL) {
        guard let data = try? JSONEncoder().encode(self) else { return }
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try? data.write(to: url, options: .atomic)
    }

    public mutating func append(_ event: TelemetryEvent) {
        events.append(event)
        if events.count > Telemetry.maxQueued {
            dropped += events.count - Telemetry.maxQueued
            events.removeFirst(events.count - Telemetry.maxQueued)
        }
    }

    /// Records one event straight to disk, for a process that exits before
    /// a reporter could send it (`--unregister-installer`).
    public static func appendDirect(_ event: TelemetryEvent, to url: URL, defaults: UserDefaults = .standard) {
        guard Telemetry.isEnabled(defaults) else { return }
        var queue = load(url)
        queue.append(event)
        queue.save(url)
    }
}

/// Queues events and posts them in the background. Never throws into the
/// caller and never blocks protection: `record` returns at once.
public actor TelemetryReporter {
    public typealias Sender = @Sendable (_ accessToken: String, _ body: Data) async throws -> Void
    public typealias TokenProvider = @Sendable () async -> String?
    public typealias MetadataProvider = @Sendable () async -> TelemetryMetadata
    public typealias HealthProvider = @Sendable () async -> [TelemetryEvent]

    public static let flushInterval: TimeInterval = 60
    public static let healthInterval: TimeInterval = 30 * 60
    /// The same error or refusal is reported at most once in this window.
    public static let repeatWindow: TimeInterval = 10 * 60

    private let queueURL: URL
    private let defaults: UserDefaults
    private let send: Sender
    private let token: TokenProvider
    private let metadata: MetadataProvider
    private var health: HealthProvider?
    private var queue: TelemetryQueueFile
    private var lastSeen: [String: Date] = [:]
    private var loop: Task<Void, Never>?
    private var flushing = false

    public init(
        queueURL: URL,
        defaults: UserDefaults = .standard,
        send: @escaping Sender,
        token: @escaping TokenProvider,
        metadata: @escaping MetadataProvider
    ) {
        self.queueURL = queueURL
        self.defaults = defaults
        self.send = send
        self.token = token
        self.metadata = metadata
        self.queue = TelemetryQueueFile.load(queueURL)
    }

    public var isEnabled: Bool {
        Telemetry.isEnabled(defaults)
    }

    public var queuedEvents: [TelemetryEvent] {
        queue.events
    }

    public func setHealthProvider(_ provider: @escaping HealthProvider) {
        health = provider
    }

    /// Fire and forget.
    public nonisolated func record(_ event: TelemetryEvent) {
        Task { await self.enqueue(event) }
    }

    public func enqueue(_ event: TelemetryEvent) {
        guard isEnabled else {
            dropQueueIfDisabled()
            return
        }
        if event.kind == "error" || event.kind == "refusal" {
            let key = "\(event.kind):\(event.code ?? "")"
            let now = Date(timeIntervalSince1970: TimeInterval(event.at))
            if let seen = lastSeen[key], now.timeIntervalSince(seen) < Self.repeatWindow {
                return
            }
            lastSeen[key] = now
        }
        queue.append(event)
        queue.save(queueURL)
    }

    private func dropQueueIfDisabled() {
        guard !queue.events.isEmpty || queue.dropped > 0 else { return }
        queue = TelemetryQueueFile()
        queue.save(queueURL)
    }

    /// Sends what is queued, oldest first, `maxBatch` at a time. Returns the
    /// number of events the cloud took. A failed batch stays queued.
    @discardableResult
    public func flush() async -> Int {
        guard isEnabled else {
            dropQueueIfDisabled()
            return 0
        }
        guard !flushing, !queue.events.isEmpty else { return 0 }
        flushing = true
        defer { flushing = false }
        guard let accessToken = await token() else { return 0 }
        let meta = await metadata()
        var sent = 0
        while !queue.events.isEmpty {
            let batch = Array(queue.events.prefix(Telemetry.maxBatch))
            guard let body = Self.encode(batch, meta: meta) else { return sent }
            do {
                try await send(accessToken, body)
            } catch {
                return sent
            }
            let ids = Set(batch.map(\.id))
            queue.events.removeAll { ids.contains($0.id) }
            queue.save(queueURL)
            sent += batch.count
        }
        return sent
    }

    /// Records the health sample now and every `healthInterval`; flushes every
    /// `flushInterval`. Idempotent.
    public func start(clock: any PollClock = SystemPollClock()) {
        guard loop == nil else { return }
        loop = Task { [weak self] in
            var sinceHealth = TelemetryReporter.healthInterval
            while !Task.isCancelled {
                guard let self else { return }
                if sinceHealth >= TelemetryReporter.healthInterval {
                    await self.sampleHealth()
                    sinceHealth = 0
                }
                await self.flush()
                await clock.wait(seconds: TelemetryReporter.flushInterval)
                sinceHealth += TelemetryReporter.flushInterval
            }
        }
    }

    public func stop() {
        loop?.cancel()
        loop = nil
    }

    public func sampleHealth() async {
        guard isEnabled, let health else { return }
        for var event in await health() {
            if event.kind == "health", queue.dropped > 0 {
                event.attrs["telemetry_dropped"] = .int(queue.dropped)
                queue.dropped = 0
            }
            enqueue(event)
        }
    }

    static func encode(_ events: [TelemetryEvent], meta: TelemetryMetadata) -> Data? {
        struct Body: Encodable {
            var platform = "macos"
            var app_version: String?
            var app_build: String?
            var helper_build: String?
            var kernel_build: String?
            var os_version: String?
            var events: [TelemetryEvent]
        }
        return try? JSONEncoder().encode(Body(
            app_version: meta.appVersion,
            app_build: meta.appBuild.map(Telemetry.token),
            helper_build: meta.helperBuild.map(Telemetry.token),
            kernel_build: meta.kernelBuild.map(Telemetry.token),
            os_version: meta.osVersion,
            events: events
        ))
    }
}

/// Finds what a previous run left behind: an unclean exit of the app,
/// macOS crash reports for Segue's processes, and the daemons'
/// last-failure records. Each is reported once; what was reported is
/// remembered in `UserDefaults`.
public struct TelemetryScanner: Sendable {
    public static let runningMarker = "app.running"
    static let seenFailuresKey = "segue.telemetry.seenFailures"
    static let seenCrashesKey = "segue.telemetry.seenCrashes"
    static let crashProcesses = ["Segue", "segue-core-helper", "segue-release", "segue-installer", "segue-kernel"]

    public var configFolder: URL
    public var systemSupportFolder: URL
    public var crashReportFolders: [URL]

    public init(configFolder: URL, systemSupportFolder: URL, crashReportFolders: [URL]) {
        self.configFolder = configFolder
        self.systemSupportFolder = systemSupportFolder
        self.crashReportFolders = crashReportFolders
    }

    public static func live(configFolder: URL) -> TelemetryScanner {
        let home = FileManager.default.homeDirectoryForCurrentUser
        return TelemetryScanner(
            configFolder: configFolder,
            systemSupportFolder: ConnectionModel.defaultSystemSupportFolder,
            crashReportFolders: [
                home.appendingPathComponent("Library/Logs/DiagnosticReports", isDirectory: true),
                URL(fileURLWithPath: "/Library/Logs/DiagnosticReports", isDirectory: true),
            ]
        )
    }

    /// Call once at launch: a marker still on disk means the last run did
    /// not quit cleanly. Leaves a fresh marker for this run.
    public func takeUncleanExit(now: Date = Date()) -> TelemetryEvent? {
        let marker = configFolder.appendingPathComponent(Self.runningMarker)
        let existed = FileManager.default.fileExists(atPath: marker.path)
        try? FileManager.default.createDirectory(at: configFolder, withIntermediateDirectories: true)
        try? Data("\(Int(now.timeIntervalSince1970))\n".utf8).write(to: marker, options: .atomic)
        guard existed else { return nil }
        return TelemetryEvent(kind: "crash", code: "unclean_exit", attrs: ["process": .token("Segue")], at: now)
    }

    public func clearRunningMarker() {
        try? FileManager.default.removeItem(at: configFolder.appendingPathComponent(Self.runningMarker))
    }

    /// New `<daemon>.last-failure.json` records. Stage `watchdog` is
    /// reported as a watchdog event.
    public func newLastFailures(defaults: UserDefaults = .standard) -> [TelemetryEvent] {
        struct Record: Decodable {
            var daemon: String
            var stage: String
            var reason: String
            var at: Int
        }
        var seen = defaults.dictionary(forKey: Self.seenFailuresKey) as? [String: Int] ?? [:]
        var out: [TelemetryEvent] = []
        let names = (try? FileManager.default.contentsOfDirectory(atPath: systemSupportFolder.path)) ?? []
        for name in names.sorted() where name.hasSuffix(".last-failure.json") {
            let url = systemSupportFolder.appendingPathComponent(name)
            guard let data = try? Data(contentsOf: url), data.count <= 64 * 1024,
                  let record = try? JSONDecoder().decode(Record.self, from: data),
                  seen[record.daemon] != record.at
            else {
                continue
            }
            seen[record.daemon] = record.at
            out.append(TelemetryEvent(
                kind: record.stage == "watchdog" ? "watchdog" : "last_failure",
                code: record.reason,
                step: record.stage,
                attrs: ["daemon": .token(record.daemon), "stage": .token(record.stage), "reason": .token(record.reason)],
                at: Date(timeIntervalSince1970: TimeInterval(record.at))
            ))
        }
        defaults.set(seen, forKey: Self.seenFailuresKey)
        return out
    }

    /// New macOS crash reports (`.ips`) for Segue's processes. Only the
    /// process name and the exception type and signal are read.
    public func newCrashReports(defaults: UserDefaults = .standard) -> [TelemetryEvent] {
        var seen = Set(defaults.stringArray(forKey: Self.seenCrashesKey) ?? [])
        let initialized = defaults.object(forKey: Self.seenCrashesKey) != nil
        var out: [TelemetryEvent] = []
        for folder in crashReportFolders {
            let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
            for name in names.sorted() where name.hasSuffix(".ips") {
                guard let process = Self.crashProcesses.first(where: { name.hasPrefix($0 + "-") || name.hasPrefix($0 + "_") }),
                      seen.insert(name).inserted
                else {
                    continue
                }
                // The first scan only learns what is already there.
                guard initialized else { continue }
                let url = folder.appendingPathComponent(name)
                let info = Self.exceptionInfo(url)
                var attrs: [String: TelemetryValue] = ["process": .token(process)]
                if let signal = info.signal { attrs["signal"] = .token(signal) }
                if let type = info.type { attrs["exception"] = .token(type) }
                let modified = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                out.append(TelemetryEvent(
                    kind: "crash",
                    code: info.type ?? "crash_report",
                    attrs: attrs,
                    at: modified ?? Date()
                ))
            }
        }
        // An ArraySlice is not a property-list type: UserDefaults would throw.
        defaults.set(Array(Array(seen).sorted().suffix(500)), forKey: Self.seenCrashesKey)
        return out
    }

    /// `.ips` is a JSON header line then a JSON body with
    /// `exception: {type, signal}`.
    static func exceptionInfo(_ url: URL) -> (type: String?, signal: String?) {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return (nil, nil) }
        defer { try? handle.close() }
        let data = (try? handle.read(upToCount: 512 * 1024)) ?? Data()
        let text = String(decoding: data, as: UTF8.self)
        guard let newline = text.firstIndex(of: "\n"),
              let body = try? JSONSerialization.jsonObject(with: Data(text[text.index(after: newline)...].utf8)) as? [String: Any],
              let exception = body["exception"] as? [String: Any]
        else {
            return (nil, nil)
        }
        return (exception["type"] as? String, exception["signal"] as? String)
    }
}
