import Foundation
import SegueAILayer

@testable import SegueHelperCore

struct RecordingFault: Error, Equatable {
    var label: String
}

/// In-memory pfctl, networksetup, and files. Never touches the real system.
final class RecordingSystemCommands: SystemCommands {
    private(set) var files: [String: String] = [:]
    private(set) var anchorRules: String?
    /// The live main ruleset has stock `anchor "com.apple/*"`, which calls
    /// Segue's `com.apple/segue.ailock`. True on a stock Mac.
    var mainCallsAppleWildcard = true
    private(set) var pfEnabled = false
    private(set) var pfTokens: [String] = []
    /// `pfctl -k` pairs, in order.
    private(set) var killedStates: [[String]] = []
    private var nextToken = 4_000_000_000_000_000_001
    private(set) var services: [DNSServiceRecord]
    private(set) var guardPort: UInt16?
    private(set) var guardSuffixes: [String] = []
    private(set) var invocations: [String] = []
    /// Successful `writeTextFile` calls, in order, including the body.
    /// A thrown write is not recorded: the previous body is still there.
    private(set) var fileWrites: [(path: String, contents: String)] = []
    private(set) var injected: [String] = []
    var failCallIndex: Int?
    /// Throw from `writeTextFile` when the path is a resolver file, after
    /// the call is counted. The file is left unchanged.
    var failResolverWrites = false
    /// When set, a resolver `writeTextFile` throws `SystemCommandError` with
    /// this errno so status_read can be checked for the number.
    var resolverWriteErrno: Int32?
    /// Fail every call, not just one index: a layer whose commands never
    /// succeed keeps its `last_error` instead of recovering on the retry.
    var failEveryCall = false
    /// `pfctl -k` exits non-zero and kills nothing.
    var failKills = false
    /// `pfctl -s References` exits non-zero.
    var failReferences = false
    /// `pfctl -X` exits non-zero and releases nothing.
    var failReleases = false
    /// `writeTextFile` throws for a path containing this text.
    var failWritesContaining: String?
    /// Another process owns the guard port: `startGuardListener` throws.
    var guardPortTaken = false
    private var callsSoFar = 0

    init() {
        services = [
            DNSServiceRecord(serviceID: "en0", name: "Wi-Fi", servers: ["192.0.2.1"]),
            DNSServiceRecord(serviceID: "en1", name: "Ethernet", servers: []),
        ]
    }

    func resetCounter() {
        callsSoFar = 0
        injected.removeAll()
    }

    func discardLog() {
        invocations.removeAll()
        fileWrites.removeAll()
    }

    func replaceServers(name: String, servers: [String]) {
        guard let index = services.firstIndex(where: { $0.name == name }) else { return }
        let existing = services[index]
        services[index] = DNSServiceRecord(
            serviceID: existing.serviceID,
            name: existing.name,
            servers: servers
        )
    }

    func seedFile(_ path: String, contents: String) {
        files[path] = contents
    }

    func seedAnchor(_ rules: String?) {
        anchorRules = rules
    }

    /// `pfctl -d`: PF off, references kept.
    func disablePF() {
        pfEnabled = false
    }

    func run(program: String, arguments: [String], standardInput: String?) throws -> SystemCommandOutput {
        try check("\(program) \(arguments.joined(separator: " "))")
        if program == SystemPrograms.pfctl {
            return pfctl(arguments, standardInput)
        }
        if program == SystemPrograms.networksetup {
            return networksetup(arguments)
        }
        return SystemCommandOutput(status: 127, stdout: "", stderr: "unexpected program \(program)")
    }

    func readTextFile(_ path: String) throws -> String {
        try check("read \(path)")
        guard let text = files[path] else { throw RecordingFault(label: "missing \(path)") }
        return text
    }

    func writeTextFile(_ path: String, _ contents: String) throws {
        try check("write \(path)")
        if let resolverWriteErrno, path.contains("/resolver/") {
            throw SystemCommandError.io("errno \(resolverWriteErrno): Permission denied \(path)")
        }
        if let failWritesContaining, path.contains(failWritesContaining) {
            throw RecordingFault(label: "write \(path)")
        }
        if failResolverWrites && path.contains("/resolver/") {
            throw RecordingFault(label: "resolver write \(path)")
        }
        fileWrites.append((path, contents))
        files[path] = contents
    }

    func removeFile(_ path: String) throws {
        try check("remove \(path)")
        files[path] = nil
    }

    func fileExists(_ path: String) -> Bool {
        files[path] != nil
    }

    func listDirectory(_ path: String) throws -> [String] {
        try check("list \(path)")
        let prefix = path.hasSuffix("/") ? path : path + "/"
        return files.keys
            .filter { $0.hasPrefix(prefix) }
            .map { String($0.dropFirst(prefix.count)) }
            .sorted()
    }

    func startGuardListener(address: String, port: UInt16, responder: GuardResponder) throws {
        try check("guard-start \(address):\(port)")
        if guardPortTaken { throw RecordingFault(label: "guard port taken") }
        guardPort = port
        guardSuffixes = responder.armedSuffixes
    }

    func stopGuardListener() throws {
        try check("guard-stop")
        guardPort = nil
        guardSuffixes = []
    }

    func guardIsListening() -> Bool {
        guardPort != nil
    }

    private func check(_ label: String) throws {
        let index = callsSoFar
        callsSoFar += 1
        invocations.append(label)
        if failEveryCall || index == failCallIndex {
            injected.append(label)
            throw RecordingFault(label: label)
        }
    }

    private func pfctl(_ arguments: [String], _ stdin: String?) -> SystemCommandOutput {
        if arguments == ["-s", "Anchors"] {
            let stdout = anchorRules == nil ? "" : "  \(PFAnchorRenderer.anchorName)\n"
            return SystemCommandOutput(status: 0, stdout: stdout, stderr: "")
        }
        if arguments == ["-a", PFAnchorRenderer.anchorName, "-sr"] {
            let stdout = anchorRules ?? ""
            return SystemCommandOutput(status: 0, stdout: stdout, stderr: "")
        }
        if arguments == ["-a", PFAnchorRenderer.anchorName, "-F", "all"] {
            anchorRules = nil
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments == ["-a", PFAnchorRenderer.anchorName, "-f", "-"] {
            anchorRules = stdin ?? ""
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments == ["-sr"] {
            var lines = ["scrub-anchor \"com.apple/*\" all fragment reassemble"]
            if mainCallsAppleWildcard { lines.append("anchor \"com.apple/*\" all") }
            return SystemCommandOutput(status: 0, stdout: lines.joined(separator: "\n") + "\n", stderr: "")
        }
        if arguments == ["-s", "info"] {
            let status = pfEnabled ? "Status: Enabled for 0 days" : "Status: Disabled"
            return SystemCommandOutput(status: 0, stdout: status + "\n", stderr: "")
        }
        if arguments == ["-s", "References"] {
            if failReferences {
                return SystemCommandOutput(status: 1, stdout: "", stderr: "pfctl: ioctl failed")
            }
            let rows = pfTokens.map { "1  pfctl  \($0)  0 days" }
            return SystemCommandOutput(status: 0, stdout: (["TOKENS:"] + rows).joined(separator: "\n"), stderr: "")
        }
        if arguments == ["-E"] {
            let token = String(nextToken)
            nextToken += 1
            pfTokens.append(token)
            pfEnabled = true
            return SystemCommandOutput(status: 0, stdout: "", stderr: "pf enabled\nToken : \(token)\n")
        }
        if arguments.count == 2, arguments[0] == "-X" {
            if failReleases {
                return SystemCommandOutput(status: 1, stdout: "", stderr: "pfctl: release failed")
            }
            pfTokens.removeAll { $0 == arguments[1] }
            if pfTokens.isEmpty { pfEnabled = false }
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        if arguments.count == 4, arguments[0] == "-k", arguments[2] == "-k" {
            if failKills {
                return SystemCommandOutput(status: 1, stdout: "", stderr: "pfctl: kill failed")
            }
            killedStates.append([arguments[1], arguments[3]])
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        return SystemCommandOutput(status: 1, stdout: "", stderr: "unexpected pfctl \(arguments)")
    }

    private func networksetup(_ arguments: [String]) -> SystemCommandOutput {
        if arguments == ["-listnetworkserviceorder"] {
            return SystemCommandOutput(status: 0, stdout: serviceOrderText(), stderr: "")
        }
        if arguments.first == "-getdnsservers", arguments.count == 2 {
            guard let service = services.first(where: { $0.name == arguments[1] }) else {
                return SystemCommandOutput(status: 1, stdout: "", stderr: "service not found")
            }
            if service.servers.isEmpty {
                let stdout = "There aren't any DNS Servers set on \(service.name).\n"
                return SystemCommandOutput(status: 0, stdout: stdout, stderr: "")
            }
            return SystemCommandOutput(
                status: 0,
                stdout: service.servers.joined(separator: "\n") + "\n",
                stderr: ""
            )
        }
        if arguments.first == "-setdnsservers", arguments.count >= 3 {
            guard let index = services.firstIndex(where: { $0.name == arguments[1] }) else {
                return SystemCommandOutput(status: 1, stdout: "", stderr: "service not found")
            }
            let existing = services[index]
            let requested = Array(arguments.dropFirst(2))
            let servers = requested == ["Empty"] ? [] : requested
            services[index] = DNSServiceRecord(
                serviceID: existing.serviceID,
                name: existing.name,
                servers: servers
            )
            return SystemCommandOutput(status: 0, stdout: "", stderr: "")
        }
        return SystemCommandOutput(status: 1, stdout: "", stderr: "unexpected networksetup \(arguments)")
    }

    private func serviceOrderText() -> String {
        var lines = ["An asterisk (*) denotes that a network service is disabled.", ""]
        for (offset, service) in services.enumerated() {
            lines.append("(\(offset + 1)) \(service.name)")
            lines.append("(Hardware Port: \(service.name), Device: \(service.serviceID))")
            lines.append("")
        }
        return lines.joined(separator: "\n")
    }
}
