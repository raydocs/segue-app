//! The AI lock's two layers as macOS holds them: a PF anchor for the CIDR
//! filters and `/etc/resolver` files for the names. Text only; `mac` does
//! the I/O. The input is the same filter and name set the Windows service
//! applies, so one [`crate::service::Service`] drives both.
//!
//! - A block filter becomes `block drop out quick` on every interface but
//!   the tunnel while the tunnel permit exists.
//! - Loopback delivery to a blocked prefix passes, scoped to that prefix.
//!   No broader `pass`: a `quick` pass inside `com.apple/*` ends evaluation
//!   for the whole ruleset.
//! - DHCP and NDP permits need no rule: nothing here blocks them.

use std::net::Ipv4Addr;

use segue_helper::nrpt::{rule_key, CONFIG_OPTIONS_GENERIC_DNS, GUARD_DNS, KERNEL_DNS};
use segue_helper::wfp::{Action, Condition, FilterSpec, Lifetime};
use segue_helper::{NrptRule, ObservedNrptRule};

/// First line of every resolver file this writes; only such files are read
/// or removed.
pub const MARKER: &str = "# managed by segue.ailock";

/// macOS configures only `127.0.0.1` on `lo0`, and a resolver file can name
/// a port, so the two listeners share the address.
pub const GUARD_PORT: u16 = 53_531;
pub const KERNEL_PORT: u16 = 53_532;

/// The anchor body, or `None` when a tunnel filter exists but `tunnel` is
/// not a plain `utun<digits>` name, which goes into the rules verbatim.
pub fn anchor<'a>(
    filters: impl IntoIterator<Item = &'a FilterSpec>,
    tunnel: &str,
) -> Option<String> {
    let mut through_tunnel = false;
    let mut blocked = Vec::new();
    for filter in filters {
        for condition in &filter.conditions {
            match (filter.action, condition) {
                (Action::Permit, Condition::LocalInterface(_)) => through_tunnel = true,
                // Each block also comes as a boot-time twin.
                (Action::Block, Condition::RemoteAddress(cidr))
                    if filter.lifetime == Lifetime::Persistent =>
                {
                    blocked.push(cidr)
                }
                _ => {}
            }
        }
    }
    let digits = tunnel.strip_prefix("utun").unwrap_or_default();
    if through_tunnel
        && (digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let except = if through_tunnel {
        format!("on ! {tunnel} ")
    } else {
        String::new()
    };
    let mut rules = String::new();
    for (index, cidr) in blocked.into_iter().enumerate() {
        let family = if cidr.is_ipv4() { "inet" } else { "inet6" };
        rules.push_str(&format!(
            "pass out quick on lo0 {family} to {cidr} no state label \"segue-ai-lo-{index}\"\n\
             block drop out quick {except}{family} to {cidr} label \"segue-ai-{index}\"\n"
        ));
    }
    Some(rules)
}

/// The body of `/etc/resolver/<suffix>`.
pub fn resolver_file(rule: &NrptRule) -> String {
    let port = if rule.server == KERNEL_DNS {
        KERNEL_PORT
    } else {
        GUARD_PORT
    };
    format!(
        "{MARKER}\nnameserver {}\nport {port}\n",
        Ipv4Addr::LOCALHOST
    )
}

/// What the service reads back from one resolver file, or `None` when it is
/// not one of ours. An edited file reads back with no server, so it never
/// matches the rule it should hold and is written again.
pub fn observe(suffix: &str, text: &str) -> Option<ObservedNrptRule> {
    if text.lines().next() != Some(MARKER) {
        return None;
    }
    let server = [(GUARD_DNS, GUARD_PORT), (KERNEL_DNS, KERNEL_PORT)]
        .into_iter()
        .find(|(_, port)| {
            text == format!(
                "{MARKER}\nnameserver {}\nport {port}\n",
                Ipv4Addr::LOCALHOST
            )
        })
        .map(|(server, _)| server.to_string());
    Some(ObservedNrptRule {
        key: rule_key(suffix),
        names: vec![format!(".{suffix}"), suffix.to_owned()],
        servers: server.unwrap_or_default(),
        config_options: Some(CONFIG_OPTIONS_GENERIC_DNS),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use segue_helper::nrpt::{check, render};
    use segue_helper::wfp::{expected_filters, TunnelIdentity};
    use segue_helper::{AiLockList, DnsTarget};

    fn list() -> AiLockList {
        AiLockList::default()
            .merging(
                &["ai.example".into()],
                &["203.0.113.0/24".into(), "2001:db8::/32".into()],
            )
            .unwrap()
    }

    #[test]
    fn blocks_every_prefix_and_opens_only_a_live_tunnel() {
        let down = expected_filters(true, &list(), &TunnelIdentity::default());
        let text = anchor(&down, "utun199").unwrap();
        assert_eq!(text.matches("block drop out quick inet").count(), 2);
        assert!(!text.contains("on ! utun"), "{text}");

        let up = TunnelIdentity {
            kernel_alive: true,
            published_luid: Some(9),
            live_luid: Some(9),
        };
        let up = expected_filters(true, &list(), &up);
        let text = anchor(&up, "utun199").unwrap();
        assert!(
            text.contains("block drop out quick on ! utun199 inet to 203.0.113.0/24 "),
            "{text}"
        );
        assert_eq!(anchor(&up, "en0"), None);
        assert_eq!(anchor(&up, "utun1 all"), None);
        assert_eq!(anchor(&[], "utun199").as_deref(), Some(""));
    }

    #[test]
    fn resolver_files_read_back_as_the_rules_they_hold() {
        for target in [DnsTarget::Guard, DnsTarget::Kernel] {
            let rules = render(true, &list(), target);
            let seen: Vec<_> = rules
                .iter()
                .map(|r| observe(&r.suffix, &resolver_file(r)).unwrap())
                .collect();
            assert!(check(&rules, &seen, 0).names_held());
        }
        let rules = render(true, &list(), DnsTarget::Guard);
        let edited = resolver_file(&rules[0]).replace("127.0.0.1", "192.0.2.53");
        let seen = [observe("ai.example", &edited).unwrap()];
        assert!(!check(&rules, &seen, 0).names_held());
        assert_eq!(observe("ai.example", "nameserver 192.0.2.53\n"), None);
    }
}
