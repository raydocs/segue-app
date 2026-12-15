//! Other programs in Segue's way: another VPN or proxy that took over part
//! of the network. Found by what each one does to the machine (a WFP block,
//! a route through a virtual adapter, an NRPT rule, a DNS override), never
//! by a list of app names, then named after the program where the machine
//! says who it is. Nothing here changes another program's settings.
//!
//! The wire shape (`kind`, `owner`, `detail`) is the macOS helper's
//! `NetworkConflict`. `kind` is a closed set and the only part telemetry
//! sends; `owner` and `detail` are for the person at the machine.
//!
//! This module has no Windows types: the service reads BFE, the routing
//! table and the adapters, and passes plain data in.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::ai_list::normalize_suffix;
use crate::guid::Guid;
use crate::nrpt::{is_segue_key, ObservedNrptRule};
use crate::wfp::PROVIDER_KEY;

/// Another virtual adapter holds the default route or a public route of /8
/// or shorter: a TUN mode such as Clash's, or a full-tunnel VPN.
pub const TUN_ROUTE: &str = "tun_route";
/// A tunnel wins both halves of one address family without Segue.
pub const TUN_DEFAULT: &str = "tun_default";
/// A system (WinINet) proxy points at a live local listener.
pub const SYSTEM_PROXY: &str = "system_proxy";
/// The automatic proxy (PAC) URL is served by a live local listener.
pub const PAC_PROXY: &str = "pac_proxy";
/// An adapter's DNS points at a live local resolver or the fake-IP range.
pub const DNS_OVERRIDE: &str = "dns_override";
/// Another provider's WFP block filter that can veto Segue's tunnel permit.
pub const WFP_BLOCK: &str = "wfp_block";
/// Another provider's WFP block on remote port 53, such as mihomo's strict
/// route: it stops Segue's own loopback DNS, so AI names do not resolve
/// even while the tunnel is up.
pub const DNS_BLOCK: &str = "dns_block";
/// Another program's NRPT rule names a suffix Segue locks
/// (`nrpt_rule_foreign` when armed).
pub const NRPT_RULE: &str = "nrpt_rule";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub kind: String,
    /// The program behind it when the machine says: a WFP provider's name,
    /// a virtual adapter's description, a listening process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// What it holds: an adapter, a suffix, `proxy host:port`.
    pub detail: String,
}

impl Conflict {
    pub fn new(kind: &str, owner: Option<String>, detail: impl Into<String>) -> Self {
        Self {
            kind: kind.to_owned(),
            owner: owner.filter(|o| !o.trim().is_empty()),
            detail: detail.into(),
        }
    }
}

// ---- WFP -------------------------------------------------------------------

/// One condition of another provider's filter, reduced to what decides
/// whether it can reach Segue's traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterField {
    /// `ALE_APP_ID`, `ALE_USER_ID`, `ALE_PACKAGE_ID`: one program, service
    /// or package, such as Windows Service Hardening's rules.
    Caller,
    /// `IP_REMOTE_ADDRESS` with this prefix length (a range is its width).
    RemoteAddress(u8),
    RemotePort(u16),
    /// A remote address or port that must not equal a value
    /// (`FWP_MATCH_NOT_EQUAL`): every other one, Segue's traffic included.
    AllButRemote,
    LocalPort,
    /// `IP_LOCAL_INTERFACE` and the like: a kill switch scopes its block to
    /// every interface but its own, which includes Segue's.
    Interface,
    Protocol,
    /// Anything else: treated as narrowing, so an unknown condition never
    /// turns an ordinary firewall rule into a reported conflict.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignFilter {
    pub provider: Option<Guid>,
    /// Display name of the filter's provider, else of its sublayer.
    pub owner: Option<String>,
    pub block: bool,
    pub fields: Vec<FilterField>,
    /// The program an `ALE_APP_ID` condition names, as BFE stores it (a
    /// lowercase native path).
    pub app: Option<String>,
}

/// A block at the connect layer that is not limited to one program, a
/// narrow address range or a port (other than DNS) applies to Segue's
/// kernel and tunnel too, and a block in any sublayer vetoes Segue's soft
/// tunnel permit.
pub fn vetoes(filter: &ForeignFilter) -> bool {
    if !filter.block || filter.provider == Some(PROVIDER_KEY) {
        return false;
    }
    filter.fields.iter().all(|field| match field {
        FilterField::Caller | FilterField::LocalPort | FilterField::Other => false,
        FilterField::RemoteAddress(prefix) => *prefix <= 8,
        FilterField::RemotePort(port) => *port == 53,
        FilterField::AllButRemote | FilterField::Interface | FilterField::Protocol => true,
    })
}

/// One conflict per owner of vetoing filters, with how many there are:
/// `dns_block` for the ones on remote port 53, `wfp_block` for the rest.
/// A kill switch lets its own program through: when every program the
/// owner's permits name is one program (`program` turns BFE's path into
/// its name), the conflict names that program rather than the provider or
/// sublayer (mihomo's TUN strict route calls its sublayer `Meta`).
pub fn wfp_conflicts(
    filters: &[ForeignFilter],
    program: impl Fn(&str) -> Option<String>,
) -> Vec<Conflict> {
    let mut groups: Vec<(bool, Option<String>, usize)> = Vec::new();
    for filter in filters.iter().filter(|f| vetoes(f)) {
        let dns = filter.fields.contains(&FilterField::RemotePort(53));
        match groups
            .iter_mut()
            .find(|(d, owner, _)| *d == dns && *owner == filter.owner)
        {
            Some((_, _, count)) => *count += 1,
            None => groups.push((dns, filter.owner.clone(), 1)),
        }
    }
    groups
        .into_iter()
        .map(|(dns, owner, count)| {
            let mut exempt: Vec<String> = Vec::new();
            for filter in filters {
                if filter.block || filter.owner != owner {
                    continue;
                }
                if let Some(name) = filter.app.as_deref().and_then(&program) {
                    if !exempt.contains(&name) {
                        exempt.push(name);
                    }
                }
            }
            let owner = match exempt.as_slice() {
                [one] => Some(one.clone()),
                _ => owner,
            };
            if dns {
                Conflict::new(DNS_BLOCK, owner, format!("{count} 条拦截 DNS 的规则"))
            } else {
                Conflict::new(WFP_BLOCK, owner, format!("{count} 条拦截规则"))
            }
        })
        .collect()
}

// ---- Routes ----------------------------------------------------------------

/// One row of the routing table, with what its interface is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub luid: u64,
    pub destination: IpAddr,
    pub prefix: u8,
    /// The adapter's friendly name (`Clash`, `wg0`).
    pub alias: String,
    /// The adapter's description (`Meta Tunnel`, `WireGuard Tunnel`).
    pub description: String,
    /// A WinTun, TUN, tunnel or PPP interface rather than a network card.
    pub virtual_adapter: bool,
    /// Only a confirmed tunnel can block connection, not e.g. virtual Ethernet.
    pub tunnel: bool,
    /// Route plus family-specific interface metric, if both are available.
    pub cost: Option<u64>,
    /// The program that created the adapter, when the machine says (a
    /// WinTun adapter belongs to the process that made it).
    pub program: Option<String>,
}

/// The default route, or a public route of /8 or shorter.
pub fn is_takeover_route(destination: IpAddr, prefix: u8) -> bool {
    if prefix > 8 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    match destination {
        IpAddr::V4(v4) => {
            let first = v4.octets()[0];
            first != 10 && first != 127 && !(224..=239).contains(&first)
        }
        IpAddr::V6(v6) => {
            let head = v6.segments()[0];
            // Link-local, multicast and unique-local are not internet routes.
            !(head & 0xffc0 == 0xfe80 || head & 0xff00 == 0xff00 || head & 0xfe00 == 0xfc00)
        }
    }
}

/// Compare defaults and split defaults without our own /1s, so starting
/// Segue first doesn't hide another VPN. Ties and missing costs are advisory.
fn winner(routes: &[RouteEntry], own: Option<u64>, v4: bool, high: bool) -> Option<u64> {
    let candidates = routes.iter().filter(|r| {
        Some(r.luid) != own
            && r.destination.is_ipv4() == v4
            && r.prefix <= 1
            && (r.prefix == 0
                || match r.destination {
                    IpAddr::V4(a) => a.octets()[0] >= 128,
                    IpAddr::V6(a) => a.octets()[0] >= 128,
                } == high)
    });
    let prefix = candidates.clone().map(|r| r.prefix).max()?;
    let mut best = u64::MAX;
    let mut luid = None;
    for r in candidates.filter(|r| r.prefix == prefix) {
        let cost = r.cost?;
        if cost < best {
            best = cost;
            luid = Some(r.luid);
        } else if cost == best && luid != Some(r.luid) {
            luid = None;
        }
    }
    luid
}

/// One conflict per virtual adapter other than Segue's.
pub fn tun_conflicts(routes: &[RouteEntry], own_luid: Option<u64>) -> Vec<Conflict> {
    let defaults = [true, false].map(|v4| {
        let low = winner(routes, own_luid, v4, false)?;
        (winner(routes, own_luid, v4, true) == Some(low)).then_some(low)
    });
    let mut seen: Vec<u64> = Vec::new();
    let mut found = Vec::new();
    for route in routes {
        if !route.virtual_adapter
            || Some(route.luid) == own_luid
            || seen.contains(&route.luid)
            || !is_takeover_route(route.destination, route.prefix)
        {
            continue;
        }
        seen.push(route.luid);
        let owner = route
            .program
            .clone()
            .or_else(|| adapter_owner(&route.description, &route.alias));
        let kind = if route.tunnel && defaults.contains(&Some(route.luid)) {
            TUN_DEFAULT
        } else {
            TUN_ROUTE
        };
        found.push(Conflict::new(kind, owner, route.alias.clone()));
    }
    found
}

/// What a virtual adapter calls its program: the description without a
/// trailing `Tunnel` or `Adapter` (`WireGuard Tunnel` is WireGuard), else
/// the adapter's name when the description is a driver's generic text.
pub fn adapter_owner(description: &str, alias: &str) -> Option<String> {
    let mut name = description.trim();
    for suffix in [" Tunnel", " Adapter", " Virtual Adapter", " Interface"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            name = stripped.trim();
        }
    }
    let generic = name.is_empty()
        || name.to_ascii_lowercase().starts_with("wintun")
        || name.to_ascii_lowercase().starts_with("tap-windows");
    let chosen = if generic { alias.trim() } else { name };
    let chosen = known_app(chosen).unwrap_or(chosen);
    (!chosen.is_empty()).then(|| chosen.to_owned())
}

fn is_segue_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with("segue")
}

// ---- NRPT ------------------------------------------------------------------

/// Another program's NRPT rule for a suffix Segue locks, armed or not, so
/// it is named before an arm runs into `nrpt_rule_foreign`.
pub fn nrpt_conflicts(locked: &[String], local: &[ObservedNrptRule]) -> Vec<Conflict> {
    let mut found: Vec<Conflict> = Vec::new();
    for rule in local.iter().filter(|r| !is_segue_key(&r.key)) {
        for name in &rule.names {
            let Some(suffix) = normalize_suffix(name) else {
                continue;
            };
            if locked.contains(&suffix) && !found.iter().any(|c| c.detail == suffix) {
                found.push(Conflict::new(NRPT_RULE, None, suffix));
            }
        }
    }
    found
}

// ---- DNS -------------------------------------------------------------------

/// 198.18.0.0/15: the range TUN-mode proxies hand out as fake IPs.
pub fn is_fake_ip(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
}

/// One adapter's DNS servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterDns {
    pub luid: u64,
    pub alias: String,
    pub servers: Vec<IpAddr>,
}

/// A DNS server on a physical or other adapter that is a live local
/// resolver (owner from its listener) or in the fake-IP range (owner from
/// the TUN that hands those out). Segue's adapter is skipped.
pub fn dns_conflicts(
    adapters: &[AdapterDns],
    own_luid: Option<u64>,
    local_resolver: Option<&(bool, Option<String>)>,
    tun_owner: Option<&str>,
) -> Vec<Conflict> {
    let mut found = Vec::new();
    for adapter in adapters {
        if Some(adapter.luid) == own_luid || is_segue_name(&adapter.alias) {
            continue;
        }
        for &server in &adapter.servers {
            let owner = if server.is_loopback() {
                match local_resolver {
                    Some((true, owner)) => owner.clone(),
                    _ => continue,
                }
            } else if is_fake_ip(server) {
                tun_owner.map(str::to_owned)
            } else {
                continue;
            };
            found.push(Conflict::new(
                DNS_OVERRIDE,
                owner,
                format!("{} {server}", adapter.alias),
            ));
        }
    }
    found
}

// ---- Owners ----------------------------------------------------------------

/// Proxy and VPN apps by a name their files carry, folded as [`fold`]
/// does, with the name people know them by. Many apps ship the same engine
/// (mihomo, sing-box, Xray), so the app is found from the folder or bundle
/// it runs from, not from the engine. Kept in step with
/// `NetworkConflictScanner.knownApps` in the macOS helper.
pub const KNOWN_APPS: &[(&str, &str)] = &[
    ("clash verge", "Clash Verge"),
    ("verge mihomo", "Clash Verge"),
    ("io github clash verge rev", "Clash Verge"),
    ("clash party", "Clash Party"),
    ("mihomo party", "Clash Party"),
    ("sparkle", "Sparkle"),
    ("flclash", "FlClash"),
    ("bettbox", "Bettbox"),
    ("clash nyanpasu", "Clash Nyanpasu"),
    ("clash for windows", "Clash for Windows"),
    ("clashx meta", "ClashX Meta"),
    ("com metacubex clashx", "ClashX Meta"),
    ("clashx", "ClashX"),
    ("com west2online clashx", "ClashX"),
    ("clash mi", "Clash Mi"),
    ("gui for clash", "GUI.for.Clash"),
    ("gui for singbox", "GUI.for.SingBox"),
    ("v2rayn", "v2rayN"),
    ("v2rayu", "V2rayU"),
    ("nekoray", "NekoRay"),
    ("nekobox", "NekoBox"),
    ("throne", "Throne"),
    ("hiddify", "Hiddify"),
    ("karing", "Karing"),
    ("shadowsocks", "Shadowsocks"),
    ("netch", "Netch"),
    ("surge", "Surge"),
    ("com nssurge", "Surge"),
    ("ws stash", "Stash"),
    ("quantumult", "Quantumult X"),
    ("com crossutility quantumult", "Quantumult X"),
    ("shadowrocket", "Shadowrocket"),
    ("com liguangming shadowrocket", "Shadowrocket"),
];

/// Lowercase, with `-`, `_`, `.` and runs of spaces as one space, so
/// `clash-verge-rev`, `Clash Verge` and `io.github.clash-verge-rev` compare.
pub fn fold(name: &str) -> String {
    name.to_lowercase()
        .split(|c: char| c == '-' || c == '_' || c == '.' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The known app a file or folder name belongs to: the longest entry of
/// [`KNOWN_APPS`] it starts with, word for word (`v2rayN-windows-64`). A
/// one-word entry may also start a longer word (`FlClashCore.exe`); a
/// longer one may not (`clash mi` is not `clash mihomo`).
pub fn known_app(name: &str) -> Option<&'static str> {
    let folded = fold(name);
    KNOWN_APPS
        .iter()
        .filter(|(key, _)| {
            folded.starts_with(key)
                && (!key.contains(' ')
                    || folded.len() == key.len()
                    || folded[key.len()..].starts_with(' '))
        })
        .max_by_key(|(key, _)| key.len())
        .map(|(_, display)| *display)
}

/// What to call a program from its executable path: the outermost folder
/// or file that names a known app (`C:\Users\x\Downloads\v2rayN-windows-64
/// \bin\sing_box\sing-box.exe` is v2rayN), else the folder right under
/// `Program Files` or `AppData\Local\Programs` (`C:\Program Files\Clash
/// Verge\verge-mihomo.exe` is Clash Verge), else the file name without
/// `.exe`. The user folder's own name is never read as an app.
pub fn program_name(path: &str) -> String {
    let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    let lower: Vec<String> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();
    let user_folder = |i: usize| i > 0 && lower[i - 1] == "users";
    if let Some(app) = (0..parts.len())
        .filter(|&i| !user_folder(i))
        .find_map(|i| known_app(parts[i]))
    {
        return app.to_owned();
    }
    for (i, part) in lower.iter().enumerate() {
        let install_root = part == "program files"
            || part == "program files (x86)"
            || (part == "programs" && i > 0 && lower[i - 1] == "local");
        if install_root && i + 2 < parts.len() {
            return parts[i + 1].to_owned();
        }
    }
    let file = parts.last().copied().unwrap_or(path);
    file.strip_suffix(".exe")
        .or_else(|| file.strip_suffix(".EXE"))
        .unwrap_or(file)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn filter(owner: &str, block: bool, fields: Vec<FilterField>) -> ForeignFilter {
        ForeignFilter {
            provider: Some(Guid::from_u128(1)),
            owner: Some(owner.into()),
            block,
            fields,
            app: None,
        }
    }

    /// A kill switch's block on every other interface vetoes Segue; a
    /// per-app firewall block, a narrow range, a port rule, a permit and
    /// Segue's own block do not.
    #[test]
    fn only_broad_foreign_blocks_veto() {
        let filters = vec![
            filter("Mullvad VPN", true, vec![FilterField::Interface]),
            filter(
                "Mullvad VPN",
                true,
                vec![FilterField::RemotePort(53), FilterField::Protocol],
            ),
            filter("Windows Firewall", true, vec![FilterField::Caller]),
            filter("Corp", true, vec![FilterField::RemoteAddress(24)]),
            filter("Corp", true, vec![FilterField::RemotePort(445)]),
            filter("Corp", true, vec![FilterField::Other]),
            filter("Corp", false, vec![]),
            ForeignFilter {
                provider: Some(PROVIDER_KEY),
                owner: Some("Segue AI lock".into()),
                block: true,
                fields: vec![FilterField::RemoteAddress(23)],
                app: None,
            },
            ForeignFilter {
                provider: None,
                owner: None,
                block: true,
                fields: vec![FilterField::RemoteAddress(0)],
                app: None,
            },
        ];
        assert_eq!(
            wfp_conflicts(&filters, |_| None),
            vec![
                Conflict::new(WFP_BLOCK, Some("Mullvad VPN".into()), "1 条拦截规则"),
                Conflict::new(DNS_BLOCK, Some("Mullvad VPN".into()), "1 条拦截 DNS 的规则"),
                Conflict::new(WFP_BLOCK, None, "1 条拦截规则"),
            ]
        );
    }

    /// mihomo's strict route: a provider-less sublayer `Meta` blocks DNS
    /// and all IPv6 and lets only its own binary through, so the conflict
    /// names that program. Two different exempt programs name nobody.
    #[test]
    fn a_kill_switch_is_named_after_the_one_program_it_exempts() {
        let mihomo = r"\device\harddiskvolume3\program files\clash verge\verge-mihomo.exe";
        let exempt = |owner: &str, app: &str| ForeignFilter {
            provider: None,
            owner: Some(owner.into()),
            block: false,
            fields: vec![FilterField::Caller],
            app: Some(app.into()),
        };
        let unprovided = |owner: &str, fields| ForeignFilter {
            provider: None,
            ..filter(owner, true, fields)
        };
        let filters = vec![
            exempt("Meta", mihomo),
            unprovided("Meta", vec![FilterField::RemotePort(53)]),
            unprovided("Meta", vec![]),
            exempt("Meta", mihomo),
            unprovided("Other", vec![]),
            exempt("Other", r"\device\harddiskvolume3\program files\a\a.exe"),
            exempt("Other", r"\device\harddiskvolume3\program files\b\b.exe"),
        ];
        let program = |path: &str| {
            Some(if path == mihomo {
                "Clash Verge".to_owned()
            } else {
                path.to_owned()
            })
        };
        assert_eq!(
            wfp_conflicts(&filters, program),
            vec![
                Conflict::new(DNS_BLOCK, Some("Clash Verge".into()), "1 条拦截 DNS 的规则"),
                Conflict::new(WFP_BLOCK, Some("Clash Verge".into()), "1 条拦截规则"),
                Conflict::new(WFP_BLOCK, Some("Other".into()), "1 条拦截规则"),
            ]
        );
    }

    #[test]
    fn a_tunnel_must_win_both_halves_in_the_same_family() {
        let row = |luid, ip: &str, prefix, cost| RouteEntry {
            luid,
            destination: ip.parse().unwrap(),
            prefix,
            cost: Some(cost),
            alias: "tun".into(),
            description: String::new(),
            program: None,
            virtual_adapter: luid != 1,
            tunnel: luid != 1,
        };
        let blocked = |rows: &[RouteEntry]| {
            tun_conflicts(rows, Some(9))
                .iter()
                .any(|c| c.kind == TUN_DEFAULT)
        };
        let mut rows = vec![
            row(1, "0.0.0.0", 0, 20),
            row(2, "100.64.0.0", 10, 1),
            row(2, "fd7a:115c:a1e0::", 48, 1),
            row(2, "192.0.2.0", 24, 1),
        ];
        assert!(tun_conflicts(&rows, None).is_empty());
        rows.push(row(2, "0.0.0.0", 0, 30));
        assert!(!blocked(&rows));
        rows[0].cost = Some(30);
        assert!(!blocked(&rows));
        rows[0].cost = Some(31);
        assert!(blocked(&rows));
        rows[0].cost = None;
        assert!(!blocked(&rows));
        rows.push(row(2, "128.0.0.0", 1, 50));
        rows.push(row(2, "::", 1, 50));
        assert!(!blocked(&rows));
        rows.push(row(9, "8000::", 1, 1));
        rows.push(row(2, "8000::", 1, 50));
        assert!(blocked(&rows));
        rows.pop();
        rows.push(row(2, "0.0.0.0", 1, 50));
        assert!(blocked(&rows));
        rows.push(row(1, "0.0.0.0", 1, 49));
        assert!(!blocked(&rows));
    }

    #[test]
    fn virtual_adapters_with_takeover_routes_are_named() {
        let route = |luid, dest: IpAddr, prefix, alias: &str, desc: &str, virt| RouteEntry {
            luid,
            destination: dest,
            prefix,
            alias: alias.into(),
            description: desc.into(),
            virtual_adapter: virt,
            tunnel: virt,
            cost: None,
            program: None,
        };
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let routes = vec![
            // The physical NIC's default route is normal.
            route(1, v4(0, 0, 0, 0), 0, "Ethernet", "Intel(R) Ethernet", false),
            // Clash Verge's TUN: split default, named after the program
            // that created the adapter rather than mihomo's tunnel type.
            RouteEntry {
                program: Some("Clash Verge".into()),
                ..route(2, v4(1, 0, 0, 0), 8, "Meta", "Meta Tunnel", true)
            },
            route(2, v4(128, 0, 0, 0), 1, "Meta", "Meta Tunnel", true),
            // A private /8 through a corporate adapter is not a takeover.
            route(3, v4(10, 0, 0, 0), 8, "Corp", "Corp Tunnel", true),
            // Segue's own adapter, by LUID and by name.
            route(4, v4(0, 0, 0, 0), 1, "Segue", "Segue Tunnel", true),
            route(5, v4(0, 0, 0, 0), 0, "wg0", "WireGuard Tunnel", true),
            route(
                6,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                0,
                "tun-x",
                "Wintun Userspace Tunnel",
                true,
            ),
            route(7, "fe80::".parse().unwrap(), 8, "ll", "Other", true),
        ];
        assert_eq!(
            tun_conflicts(&routes, Some(4)),
            vec![
                Conflict::new(TUN_ROUTE, Some("Clash Verge".into()), "Meta"),
                Conflict::new(TUN_ROUTE, Some("WireGuard".into()), "wg0"),
                Conflict::new(TUN_ROUTE, Some("tun-x".into()), "tun-x"),
            ]
        );
    }

    #[test]
    fn foreign_nrpt_rules_for_locked_suffixes() {
        let rule = |key: &str, names: &[&str]| ObservedNrptRule {
            key: key.into(),
            names: names.iter().map(|n| (*n).to_owned()).collect(),
            servers: "192.0.2.53".into(),
            config_options: Some(8),
        };
        let local = vec![
            rule("{corp-1}", &[".example.com", "example.com"]),
            rule("{corp-2}", &[".example.org"]),
            rule("{b49cb245-13a2-4cb5-0000-000000000000}", &[".example.net"]),
        ];
        let locked = vec!["example.com".to_owned(), "example.net".to_owned()];
        assert_eq!(
            nrpt_conflicts(&locked, &local),
            vec![Conflict::new(NRPT_RULE, None, "example.com")]
        );
    }

    #[test]
    fn dns_on_a_live_local_resolver_or_fake_ip() {
        let adapters = vec![
            AdapterDns {
                luid: 1,
                alias: "Wi-Fi".into(),
                servers: vec!["127.0.0.1".parse().unwrap(), "192.0.2.53".parse().unwrap()],
            },
            AdapterDns {
                luid: 2,
                alias: "Clash".into(),
                servers: vec!["198.18.0.2".parse().unwrap()],
            },
            AdapterDns {
                luid: 9,
                alias: "Segue".into(),
                servers: vec!["198.18.0.2".parse().unwrap()],
            },
        ];
        let live = (true, Some("sing-box".to_owned()));
        assert_eq!(
            dns_conflicts(&adapters, Some(9), Some(&live), Some("Meta")),
            vec![
                Conflict::new(DNS_OVERRIDE, Some("sing-box".into()), "Wi-Fi 127.0.0.1"),
                Conflict::new(DNS_OVERRIDE, Some("Meta".into()), "Clash 198.18.0.2"),
            ]
        );
        // A dead loopback DNS is not a conflict (nothing to name).
        let dead = (false, None);
        assert_eq!(
            dns_conflicts(&adapters[..1], None, Some(&dead), None),
            vec![]
        );
        assert!(is_fake_ip("198.19.255.1".parse().unwrap()));
        assert!(!is_fake_ip("198.20.0.1".parse().unwrap()));
    }

    #[test]
    fn program_names() {
        assert_eq!(
            program_name(r"C:\Program Files\Clash Verge\verge-mihomo.exe"),
            "Clash Verge"
        );
        assert_eq!(
            program_name(
                r"C:\Users\x\AppData\Local\Programs\Clash for Windows\resources\static\files\win\x64\clash-win64.exe"
            ),
            "Clash for Windows"
        );
        assert_eq!(program_name(r"C:\tools\sing-box.exe"), "sing-box");
        // Portable and per-user installs of apps that share an engine.
        let named = [
            (
                r"C:\Users\surge\Downloads\v2rayN-windows-64\bin\sing_box\sing-box.exe",
                "v2rayN",
            ),
            (
                r"D:\v2rayN-windows-64-SelfContained\bin\xray\xray.exe",
                "v2rayN",
            ),
            (
                r"C:\Users\x\AppData\Local\Programs\clash-party\resources\sidecar\mihomo.exe",
                "Clash Party",
            ),
            (
                r"C:\Users\x\AppData\Local\Programs\mihomo-party\resources\sidecar\mihomo-alpha.exe",
                "Clash Party",
            ),
            (r"C:\Program Files\FlClash\FlClashCore.exe", "FlClash"),
            (r"C:\Users\x\Desktop\Hiddify\HiddifyCli.exe", "Hiddify"),
            (
                r"C:\Users\x\Desktop\Shadowsocks-4.4.1.0\Shadowsocks.exe",
                "Shadowsocks",
            ),
            (r"C:\tools\nekoray\nekobox_core.exe", "NekoRay"),
            (
                r"C:\Program Files\Clash Verge\resources\clash-verge-service.exe",
                "Clash Verge",
            ),
            (r"C:\Program Files\WireGuard\wireguard.exe", "WireGuard"),
            (r"C:\Program Files\Tailscale\tailscaled.exe", "Tailscale"),
        ];
        for (path, name) in named {
            assert_eq!(program_name(path), name, "{path}");
        }
        assert_eq!(known_app("clashx-meta"), Some("ClashX Meta"));
        assert_eq!(known_app("ClashX Pro"), Some("ClashX"));
        assert_eq!(known_app("clash"), None);
        assert_eq!(known_app("clash-mihomo"), None);
        assert_eq!(program_name(r"C:\Program Files\v2rayN.exe"), "v2rayN");
        let wire = serde_json::to_string(&Conflict::new(TUN_ROUTE, None, "wg0")).unwrap();
        assert_eq!(wire, r#"{"kind":"tun_route","detail":"wg0"}"#);
    }
}
