import Foundation
import SegueAILayer

/// What one bounded command printed. A non-zero `status` is not thrown here;
/// the caller decides whether that is a failure.
public struct SystemCommandOutput: Equatable, Sendable {
    public var status: Int32
    public var stdout: String
    public var stderr: String

    public init(status: Int32, stdout: String, stderr: String) {
        self.status = status
        self.stdout = stdout
        self.stderr = stderr
    }
}

public enum SystemCommandError: Error, Equatable {
    case io(String)
}

/// Every side effect the AI layer is allowed to perform. `LiveSystemCommands`
/// is the process and file implementation. Tests use a recording stand-in and
/// never construct the live type.
public protocol SystemCommands: AnyObject {
    func run(program: String, arguments: [String], standardInput: String?) throws -> SystemCommandOutput

    func readTextFile(_ path: String) throws -> String
    func writeTextFile(_ path: String, _ contents: String) throws
    func removeFile(_ path: String) throws
    func fileExists(_ path: String) -> Bool

    func startGuardListener(address: String, port: UInt16, responder: GuardResponder) throws
    func stopGuardListener() throws
    func guardIsListening() -> Bool

    /// Entry names directly inside a directory, sorted. A directory that does
    /// not exist is an empty list, not an error: the release daemon scans
    /// `/etc/resolver`, which a machine may not have.
    func listDirectory(_ path: String) throws -> [String]
}

public enum SystemPrograms {
    public static let pfctl = "/sbin/pfctl"
    public static let networksetup = "/usr/sbin/networksetup"
}

/// Parsers for the command text the controller sends and reads back.
public enum SystemText {
    public static func listsAnchor(_ text: String, name: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { line in
            line.trimmingCharacters(in: .whitespacesAndNewlines) == name
        }
    }

    /// `pfctl -sr` on the main ruleset lists `anchor "<name>" all` for each
    /// anchor it calls, such as stock `com.apple/*`.
    public static func mainRulesetCallsAnchor(_ text: String, name: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { raw in
            raw.trimmingCharacters(in: .whitespaces).hasPrefix("anchor \"\(name)\"")
        }
    }

    /// `pfctl -s info`: `Status: Enabled for …`.
    public static func pfIsEnabled(_ text: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { raw in
            raw.trimmingCharacters(in: .whitespaces).hasPrefix("Status: Enabled")
        }
    }

    /// `pfctl -E` prints `Token : <digits>`.
    public static func pfEnableToken(_ text: String) -> String? {
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("Token") else { continue }
            let value = line.split(separator: ":", maxSplits: 1).last?
                .trimmingCharacters(in: .whitespaces) ?? ""
            if !value.isEmpty, value.allSatisfy(\.isNumber) { return value }
        }
        return nil
    }

    /// `pfctl -s References` lists each held token as a column.
    public static func listsPFToken(_ text: String, token: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { line in
            line.split(whereSeparator: { $0 == " " || $0 == "\t" }).contains { $0 == token }
        }
    }

    /// `pfctl -a com.apple/segue.ailock -sr`. `pfctl -s Anchors` can keep
    /// the name after `-F all`, so a listed name is not a hold.
    /// ALTQ banners that some pfctl builds mix into the rule listing are not rules.
    public static func anchorHasRules(_ text: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { raw in
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { return false }
            if line.hasPrefix("No ALTQ") || line.hasPrefix("ALTQ related") { return false }
            return true
        }
    }

    /// The destination prefixes of the `block` rules in a `pfctl -sr`
    /// listing. pfctl prints a host route without its length, so a bare
    /// address is read as /32 or /128.
    public static func blockedCIDRs(_ text: String) -> Set<CIDR> {
        var found = Set<CIDR>()
        for raw in text.split(whereSeparator: \.isNewline) {
            let tokens = raw.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            // Only an outbound quick drop counts: `block in`, a non-quick
            // block a later pass could override, or one limited to a single
            // interface (`on en0`) is not a hold. `on ! <if>` (skip the
            // utun) still covers every other interface.
            guard tokens.first == "block", tokens.contains("out"), tokens.contains("quick"),
                  let to = tokens.firstIndex(of: "to"), to + 1 < tokens.count
            else { continue }
            if let on = tokens.firstIndex(of: "on"), on + 1 < tokens.count, tokens[on + 1] != "!" {
                continue
            }
            var target = tokens[to + 1]
            if !target.contains("/") {
                target += target.contains(":") ? "/128" : "/32"
            }
            if let cidr = try? CIDR(parsing: target) {
                found.insert(cidr)
            }
        }
        return found
    }

    /// `networksetup -listnetworkserviceorder`. Disabled services (a leading
    /// `*` on the name) are skipped. The hardware device is the stable id;
    /// networksetup itself addresses services by display name.
    public static func serviceOrder(_ text: String) -> [DNSServiceRecord] {
        var records: [DNSServiceRecord] = []
        var pending: String?
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(raw).trimmingCharacters(in: .whitespacesAndNewlines)
            if let name = indexedServiceName(line) {
                pending = name
                continue
            }
            if let pendingName = pending, let device = deviceName(line) {
                records.append(DNSServiceRecord(serviceID: device, name: pendingName, servers: []))
                pending = nil
            }
        }
        return records
    }

    /// `networksetup -getdnsservers`. The "aren't any" sentence is an empty
    /// list, which is a real restore target (DHCP), not a missing service.
    public static func dnsServers(_ text: String) -> [String] {
        if text.contains("aren't any") { return [] }
        return text.split(whereSeparator: \.isNewline).map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
        }.filter { !$0.isEmpty }
    }

    public static func isDNSToken(_ text: String) -> Bool {
        guard !text.isEmpty, text != "Empty", !text.hasPrefix("-") else { return false }
        return !text.contains(where: \.isWhitespace)
    }

    private static func indexedServiceName(_ line: String) -> String? {
        guard line.hasPrefix("("), let close = line.firstIndex(of: ")") else { return nil }
        let head = line[line.index(after: line.startIndex)..<close]
        guard !head.isEmpty, head.allSatisfy({ ("0"..."9").contains($0) }) else { return nil }
        let name = line[line.index(after: close)...].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !name.hasPrefix("*") else { return nil }
        return name
    }

    private static func deviceName(_ line: String) -> String? {
        guard let range = line.range(of: "Device: ") else { return nil }
        let tail = line[range.upperBound...]
        let device = tail.prefix(while: { $0 != ")" && $0 != "," })
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !device.isEmpty else { return nil }
        return String(device)
    }
}
