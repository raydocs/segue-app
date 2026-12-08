import Foundation

/// Whether the AI lock is armed. The renderer is pure: it produces the text
/// for the anchor, and the helper decides when to load it.
public enum AILockIntent: Equatable, Sendable {
    case disarmed
    case armed
}

public enum PFAnchorError: Error, Equatable {
    /// The utun name is not a kernel interface name. It goes into a pf rule
    /// verbatim, so anything but `utun<digits>` is refused here.
    case invalidInterface(String)
}

/// Renders the body of PF anchor `com.apple/segue.ailock` (design
/// `docs/design/macos.md` §2). Rule order is fixed:
///
/// 1. `pass quick on lo0`
/// 2. `pass quick on <utun>` — only while a tunnel interface exists
/// 3. one `block drop out quick <family> to <cidr> label "segue-ai-<n>"` per
///    armed CIDR, in list order, each with its own label so pfctl cannot
///    collapse them
///
/// and nothing else: no `user` clause (the kernel reaches the AI exit by IP,
/// never by dialling an AI address), no `block drop all`. An empty CIDR list
/// arms the name guard only, and the anchor passes everything.
public enum PFAnchorRenderer {
    /// A child of `com.apple`, so the stock `anchor "com.apple/*"` line in
    /// `/etc/pf.conf` already evaluates it. Segue never edits or reloads
    /// pf.conf: a reload drops every anchor call another product loaded at
    /// runtime (for example a VPN's top-level anchor).
    public static let anchorName = "com.apple/segue.ailock"
    /// The stock pf.conf wildcard that calls `anchorName`.
    public static let parentWildcard = "com.apple/*"
    static let headerComment = "# segue.ailock — managed by Segue; do not edit"

    public static func render(intent: AILockIntent, utun: String?, list: AILockList) throws
        -> String
    {
        if let utun {
            guard Self.isUtunName(utun) else { throw PFAnchorError.invalidInterface(utun) }
        }
        guard intent == .armed else {
            return headerComment + "\n"
        }

        var lines = [headerComment, "pass quick on lo0"]
        if let utun {
            lines.append("pass quick on \(utun)")
        }
        for (index, cidr) in list.cidrs.enumerated() {
            let family = cidr.version == .ipv4 ? "inet" : "inet6"
            lines.append(
                "block drop out quick \(family) to \(cidr.text) label \"segue-ai-\(index)\"")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// `utun<digits>`, nothing else; also capped at IFNAMSIZ (16, minus the
    /// terminating NUL).
    static func isUtunName(_ name: String) -> Bool {
        guard name.hasPrefix("utun"), name.count <= 15 else { return false }
        let digits = name.dropFirst("utun".count)
        guard !digits.isEmpty, digits.allSatisfy({ ("0"..."9").contains($0) }) else {
            return false
        }
        return true
    }
}
