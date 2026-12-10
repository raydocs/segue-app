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
/// `docs/design/macos.md` §2): one
/// `block drop out quick [on ! <utun>] <family> to <cidr> label "segue-ai-<n>"`
/// per armed CIDR, in list order, each with its own label so pfctl cannot
/// collapse them. While a tunnel interface exists the block skips it, so
/// the kernel's own AI traffic leaves through the utun.
///
/// Before each block, `pass out quick on lo0 <family> to <cidr> no state`:
/// loopback delivery to an AI prefix never leaves the machine. Stateless,
/// because a lo0 flow whose source is also in the prefix sends its SYN-ACK
/// out on lo0 to the prefix; a stateful pass only matches the SYN (`flags
/// S/SA`), so the reply would hit the block. Nothing broader: a
/// `quick` pass in a child of `com.apple/*` ends evaluation for the whole
/// ruleset, so an unscoped `pass quick on lo0` or `on <utun>` would
/// override a VPN's or host firewall's later rules for all traffic. No
/// `user` clause, no `block drop all`. An empty CIDR list renders no rules
/// and arms the name guard only.
public enum PFAnchorRenderer {
    /// A child of `com.apple`, so the stock `anchor "com.apple/*"` line in
    /// `/etc/pf.conf` already evaluates it. Segue never edits or reloads
    /// pf.conf: a reload drops every anchor call another product loaded at
    /// runtime (for example a VPN's top-level anchor).
    public static let anchorName = "com.apple/segue.ailock"
    /// The top-level anchor builds before this one loaded. Retired on
    /// upgrade and flushed by Restore.
    public static let legacyAnchorName = "segue.ailock"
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

        var lines = [headerComment]
        let on = utun.map { "on ! \($0) " } ?? ""
        for (index, cidr) in list.cidrs.enumerated() {
            let family = cidr.version == .ipv4 ? "inet" : "inet6"
            lines.append(
                "pass out quick on lo0 \(family) to \(cidr.text) no state label \"segue-ai-lo-\(index)\"")
            lines.append(
                "block drop out quick \(on)\(family) to \(cidr.text) label \"segue-ai-\(index)\"")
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
