import Darwin
import Foundation

/// One IP prefix from the AI lock list, normalized for PF `to <cidr>`
/// rendering. IPv4 and IPv6; the address text is canonical (`::` compressed)
/// and host bits below the prefix length are rejected, not silently masked.
public struct CIDR: Equatable, Hashable, Sendable, CustomStringConvertible {
    public enum Version: Equatable, Hashable, Sendable {
        case ipv4
        case ipv6
    }

    public enum ParseProblem: Equatable, Sendable {
        case notAnAddress
        case missingPrefixLength
        case extraSlashes
        case prefixNotNumeric
        case prefixOutOfRange(max: Int)
        case hostBitsSet
    }

    public let version: Version
    /// Network-order address bytes: 4 for IPv4, 16 for IPv6.
    public let bytes: [UInt8]
    public let prefixLength: Int

    public var description: String { text }

    /// Canonical `address/length` text (the form the renderer emits).
    public var text: String {
        switch version {
        case .ipv4:
            return "\(bytes.map(String.init).joined(separator: "."))/\(prefixLength)"
        case .ipv6:
            return "\(CIDR.ipv6Text(bytes))/\(prefixLength)"
        }
    }

    public init(version: Version, bytes: [UInt8], prefixLength: Int) {
        self.version = version
        self.bytes = bytes
        self.prefixLength = prefixLength
    }

    /// Parses `address/length`. Host bits set below the prefix length are an
    /// error (`hostBitsSet`), not a rounding step.
    public init(parsing raw: String) throws {
        let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2 else { throw ParseError(.extraSlashes, raw) }
        guard parts.count == 2 else { throw ParseError(.missingPrefixLength, raw) }
        let addressText = String(parts[0]).trimmingCharacters(in: .whitespaces)
        let prefixText = String(parts[1]).trimmingCharacters(in: .whitespaces)

        guard !prefixText.isEmpty, prefixText.allSatisfy({ ("0"..."9").contains($0) }),
            let prefixValue = UInt(prefixText)
        else { throw ParseError(.prefixNotNumeric, raw) }

        if let v4 = CIDR.ipv4Bytes(addressText) {
            guard prefixValue <= 32 else { throw ParseError(.prefixOutOfRange(max: 32), raw) }
            let prefixLength = Int(prefixValue)
            guard CIDR.hostBitsAreClear(v4, prefixLength: prefixLength) else {
                throw ParseError(.hostBitsSet, raw)
            }
            self.init(version: .ipv4, bytes: v4, prefixLength: prefixLength)
        } else if let v6 = CIDR.ipv6Bytes(addressText) {
            guard prefixValue <= 128 else { throw ParseError(.prefixOutOfRange(max: 128), raw) }
            let prefixLength = Int(prefixValue)
            guard CIDR.hostBitsAreClear(v6, prefixLength: prefixLength) else {
                throw ParseError(.hostBitsSet, raw)
            }
            self.init(version: .ipv6, bytes: v6, prefixLength: prefixLength)
        } else {
            throw ParseError(.notAnAddress, raw)
        }
    }

    /// true when the two prefixes share an address: same family, and the
    /// shorter prefix equals the longer one's leading bits (so either may be
    /// the wider one).
    public func overlaps(_ other: CIDR) -> Bool {
        guard version == other.version else { return false }
        var bitsLeft = min(prefixLength, other.prefixLength)
        for (mine, theirs) in zip(bytes, other.bytes) {
            guard bitsLeft > 0 else { break }
            let take = min(8, bitsLeft)
            let shift = UInt8(8 - take)
            if mine >> shift != theirs >> shift { return false }
            bitsLeft -= take
        }
        return true
    }

    public struct ParseError: Error, Equatable {
        public let problem: ParseProblem
        public let input: String

        public init(_ problem: ParseProblem, _ input: String) {
            self.problem = problem
            self.input = input
        }
    }

    static func ipv4Bytes(_ text: String) -> [UInt8]? {
        var addr = in_addr()
        guard text.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr.s_addr) { Array($0) }
    }

    static func ipv6Bytes(_ text: String) -> [UInt8]? {
        var addr = in6_addr()
        guard text.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr) { Array($0.prefix(16)) }
    }

    static func ipv6Text(_ bytes: [UInt8]) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: bytes) }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            return bytes.map { String(format: "%02x", $0) }.joined()
        }
        return String(cString: buffer)
    }

    /// true when every bit below `prefixLength`'s network part is zero: the
    /// value is a prefix, not an address inside one.
    static func hostBitsAreClear(_ bytes: [UInt8], prefixLength: Int) -> Bool {
        for (index, byte) in bytes.enumerated() {
            let bitBase = index * 8
            if bitBase >= prefixLength {
                // This byte and everything after it is host bits.
                if byte != 0 { return false }
            } else {
                let hostBits = bitBase + 8 - prefixLength  // 0...7
                if hostBits > 0, byte & ((1 << UInt8(hostBits)) &- 1) != 0 { return false }
            }
        }
        return true
    }
}

/// Normalizes one armed name suffix. The same rules serve the kernel list
/// parser, `/etc/resolver` filenames, and the DNS guard's name matching, so a
/// suffix that parses is safe to use everywhere the lock names it.
enum AILockSuffix {
    /// `Anthropic.COM.` → `anthropic.com`. nil when the text is not a plain
    /// DNS name: empty, a path, a wildcard, a label over 63 bytes or with
    /// characters outside letters, digits and interior hyphens.
    static func normalize(_ raw: String) -> String? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if text.hasPrefix(".") { text.removeFirst() }
        if text.hasSuffix(".") { text.removeLast() }
        guard !text.isEmpty, text.count <= 253, !text.contains("/") else { return nil }
        let labels = text.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            guard (1...63).contains(label.count) else { return nil }
            guard label.first != "-", label.last != "-" else { return nil }
            for character in label where !isAllowed(character) { return nil }
        }
        return text
    }

    private static func isAllowed(_ character: Character) -> Bool {
        ("a"..."z").contains(character) || ("0"..."9").contains(character) || character == "-"
    }
}

/// The armed destinations of the AI lock: name suffixes plus IP prefixes.
/// Suffixes match the name and every subdomain; CIDRs are outbound block
/// targets for the PF anchor. Order is significant (the renderer emits one
/// labeled rule per CIDR, in list order), and both kinds are deduped on
/// construction so a bundle cannot widen a rule by repeating it.
public struct AILockList: Equatable, Sendable {
    public let suffixes: [String]
    public let cidrs: [CIDR]

    public init(suffixes: [String] = [], cidrs: [CIDR] = []) {
        var seenSuffixes = Set<String>()
        self.suffixes = suffixes.filter { seenSuffixes.insert($0).inserted }
        var seenCIDRs = Set<CIDR>()
        self.cidrs = cidrs.filter { seenCIDRs.insert($0).inserted }
    }

    public enum Error: Swift.Error, Equatable {
        /// `nil` line numbers come from bundle-supplied entries, which have no
        /// file position to report.
        case unknownDirective(lineNumber: Int?, directive: String)
        case missingValue(lineNumber: Int?, directive: String)
        case extraTokens(lineNumber: Int?)
        case invalidSuffix(lineNumber: Int?, value: String)
        case invalidCIDR(lineNumber: Int?, value: String, problem: CIDR.ParseProblem)
    }

    /// Parses the kernel's built-in list (`segue-kernel/data/ai-lock.txt`).
    /// A line is `suffix <domain>` or `cidr <prefix>`; `#` starts a comment
    /// that runs to the end of the line.
    public static func parse(_ text: String) throws -> AILockList {
        var suffixes: [String] = []
        var cidrs: [CIDR] = []
        var lineNumber = 0
        var pendingError: Error?

        text.enumerateLines { rawLine, _ in
            lineNumber += 1
            var line = rawLine
            if let comment = line.firstIndex(of: "#") {
                line = String(line[..<comment])
            }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard !tokens.isEmpty else { return }
            let directive = String(tokens[0])
            let valueText = tokens.count > 1 ? String(tokens[1]) : nil

            func record(_ error: Error) {
                if pendingError == nil { pendingError = error }
            }

            switch directive {
            case "suffix":
                guard let valueText else {
                    record(.missingValue(lineNumber: lineNumber, directive: directive))
                    return
                }
                guard tokens.count == 2 else { record(.extraTokens(lineNumber: lineNumber)); return }
                if let normalized = AILockSuffix.normalize(valueText) {
                    suffixes.append(normalized)
                } else {
                    record(.invalidSuffix(lineNumber: lineNumber, value: valueText))
                }
            case "cidr":
                guard let valueText else {
                    record(.missingValue(lineNumber: lineNumber, directive: directive))
                    return
                }
                guard tokens.count == 2 else { record(.extraTokens(lineNumber: lineNumber)); return }
                do {
                    cidrs.append(try CIDR(parsing: valueText))
                } catch let error as CIDR.ParseError {
                    record(
                        .invalidCIDR(
                            lineNumber: lineNumber, value: valueText, problem: error.problem
                        ))
                } catch {
                    record(.invalidCIDR(lineNumber: lineNumber, value: valueText, problem: .notAnAddress))
                }
            default:
                record(.unknownDirective(lineNumber: lineNumber, directive: directive))
            }
        }

        if let pendingError { throw pendingError }
        return AILockList(suffixes: suffixes, cidrs: cidrs)
    }

    /// Merges a signed bundle's extra `ai_domains` and `ai_cidrs` into this
    /// list. Built-ins keep their order and position; bundle entries follow
    /// and duplicates of either side appear once. Everything the bundle adds
    /// is validated with the same rules as the file.
    public func merging(suffixes extraSuffixes: [String], cidrs extraCIDRs: [String]) throws
        -> AILockList
    {
        var normalizedSuffixes: [String] = []
        for raw in extraSuffixes {
            guard let normalized = AILockSuffix.normalize(raw) else {
                throw Error.invalidSuffix(lineNumber: nil, value: raw)
            }
            normalizedSuffixes.append(normalized)
        }
        var parsedCIDRs: [CIDR] = []
        for raw in extraCIDRs {
            do {
                parsedCIDRs.append(try CIDR(parsing: raw))
            } catch let error as CIDR.ParseError {
                throw Error.invalidCIDR(lineNumber: nil, value: raw, problem: error.problem)
            } catch {
                throw Error.invalidCIDR(lineNumber: nil, value: raw, problem: .notAnAddress)
            }
        }
        return AILockList(
            suffixes: suffixes + normalizedSuffixes,
            cidrs: cidrs + parsedCIDRs
        )
    }
}

/// Rule 9: a `direct` rule that covers an AI destination.
public struct DirectRuleConflict: Equatable, Sendable {
    /// Position of the rule in the bundle's `rules` array.
    public let ruleIndex: Int
    /// The rule's matcher text as written.
    public let rule: String
    /// The AI suffix, keyword host or prefix it covers.
    public let ai: String
}

extension AILockList {
    /// First `direct` rule that covers an AI name or prefix, or nil.
    ///
    /// Call it on the built-in list merged with the bundle's `ai_domains` and
    /// `ai_cidrs`, so a bundle that leaves a name out cannot make it routable.
    /// A domain rule covers a name when it is equal to, a parent of, or a child
    /// of an AI suffix. A keyword covers a name that contains it. A prefix rule
    /// covers a prefix it overlaps, wider or narrower. Rules this cannot read
    /// are left to the kernel, which is the verifier of the rule table.
    public func firstDirectRuleConflict(rules: [[String: Any]]) -> DirectRuleConflict? {
        for (index, rule) in rules.enumerated() {
            guard let action = rule["action"] as? [String: Any], action["type"] as? String == "direct"
            else { continue }
            for key in ["domain_suffix", "domain"] {
                guard let raw = rule[key] as? String, let name = AILockSuffix.normalize(raw) else {
                    continue
                }
                if let ai = suffixes.first(where: { Self.suffixesOverlap(name, $0) }) {
                    return DirectRuleConflict(ruleIndex: index, rule: raw, ai: ai)
                }
            }
            if let raw = rule["domain_keyword"] as? String, !raw.isEmpty {
                let keyword = raw.lowercased()
                if let ai = suffixes.first(where: { $0.contains(keyword) }) {
                    return DirectRuleConflict(ruleIndex: index, rule: raw, ai: ai)
                }
            }
            if let raw = rule["ip_cidr"] as? String, let cidr = try? CIDR(parsing: raw),
                let ai = cidrs.first(where: { $0.overlaps(cidr) })
            {
                return DirectRuleConflict(ruleIndex: index, rule: raw, ai: ai.text)
            }
        }
        return nil
    }

    private static func suffixesOverlap(_ a: String, _ b: String) -> Bool {
        a == b || a.hasSuffix("." + b) || b.hasSuffix("." + a)
    }
}

extension AILockList {
    /// The names and prefixes segue-core's `ai-lock.txt` must always carry:
    /// its whole built-in list at core main (`apps/macos/scripts/ai-lock.floor.txt`,
    /// which packaging reads; a test keeps the two equal). Packaging,
    /// admission and the VM matrix check a shipped list against this, so a
    /// truncated list cannot pass by being its own reference.
    public static let productFloorSuffixes = [
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "claudeusercontent.com",
        "claudemcpcontent.com",
        "anthropic.ai",
        "claude.app",
        "claude.site",
        "clau.de",
        "claudestudio.com",
        "claudemcpclient.com",
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "o33249.ingest.us.sentry.io",
        "cursor.sh",
        "cursor.com",
        "cursor-cdn.com",
        "cursorapi.com",
        "cursorvm.com",
        "anysphere-binaries.s3.us-east-1.amazonaws.com",
        "agent-stores.s3.us-east-1.amazonaws.com",
        "agent-stores.s3.amazonaws.com",
        "cursor.blob.core.windows.net",
        "accounts.spacex.ai",
        "spacexsi.com",
        "x.ai",
        "grok.com",
        "grokusercontent.com",
        "grokipedia.com",
        "grok.x.com",
        "perplexity.ai",
        "perplexity.com",
        "pplx.ai",
        "dashscope-intl.aliyuncs.com",
        "dashscope-us.aliyuncs.com",
        "maas.aliyuncs.com",
        "githubcopilot.com",
        "copilot-proxy.githubusercontent.com",
        "origin-tracker.githubusercontent.com",
        "copilot-telemetry.githubusercontent.com",
        "copilot-reports.github.com",
        "production-copilot-host.webpubsub.azure.com",
        "production-copilot-host-centralus.webpubsub.azure.com",
        "production-copilot-host-centralus-02.webpubsub.azure.com",
        "production-copilot-host-eastasia.webpubsub.azure.com",
        "production-copilot-host-austriaeast.webpubsub.azure.com",
        "production-copilot-host-westus.webpubsub.azure.com",
        "production-copilot-host-westus3.webpubsub.azure.com",
        "gemini.google.com",
        "aistudio.google.com",
        "codeassist.google.com",
        "generativelanguage.googleapis.com",
        "cloudcode-pa.googleapis.com",
    ]
    public static let productFloorCIDRs = ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"]

    public var carriesProductFloor: Bool {
        let cidrTexts = Set(cidrs.map(\.text))
        return Self.productFloorSuffixes.allSatisfy(suffixes.contains)
            && Self.productFloorCIDRs.allSatisfy(cidrTexts.contains)
    }
}
