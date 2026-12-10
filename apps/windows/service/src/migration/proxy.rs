//! WinINet loopback proxy inspection (step 1 and step 6 of `docs/design/windows.md` §9).
//!
//! `SegueService` only surveys the proxy; it never writes WinINet settings
//! (rule 3). A proxy that is enabled, points exclusively at loopback ports,
//! and has no listener on any of them is reported as [`LoopbackProxy::Dead`]
//! so the UI can offer a one-click button to disable it. A loopback proxy with
//! a live listener (such as Clash Verge) is reported as [`LoopbackProxy::Live`]
//! and left alone. Non-loopback or mixed proxies are [`LoopbackProxy::None`].

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// A loopback host named in `ProxyServer`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoopbackHost {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Localhost,
}

/// One `host:port` target from `ProxyServer` whose host is loopback.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LoopbackEndpoint {
    pub host: LoopbackHost,
    pub port: u16,
}

/// Read-only classification of the user's WinINet proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LoopbackProxy {
    /// Proxy disabled, empty, or includes a non-loopback host.
    #[default]
    None,
    /// Loopback proxy with at least one listening port (e.g. Clash Verge).
    Live { server: String, ports: Vec<u16> },
    /// Loopback proxy with nothing listening on any configured port.
    Dead { server: String, ports: Vec<u16> },
}

/// Parses `ProxyServer` when every entry targets a loopback host and a non-zero
/// port. Returns `None` if empty, malformed, or any entry points off-machine.
pub fn parse_loopback_proxy(proxy_server: &str) -> Option<Vec<LoopbackEndpoint>> {
    let trimmed = proxy_server.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut endpoints = Vec::new();
    for entry in trimmed.split([';', ' ', '\t']) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let target = match entry.split_once('=') {
            Some((scheme, rest)) => {
                if scheme.trim().is_empty() {
                    return None;
                }
                rest.trim()
            }
            None => entry,
        };
        let target = strip_url_scheme(target);
        let target = target.split('/').next().unwrap_or(target);
        let endpoint = parse_endpoint(target)?;
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    (!endpoints.is_empty()).then_some(endpoints)
}

/// Classifies `(proxy_enable, proxy_server)` using `is_listening` to test each
/// unique loopback endpoint.
pub fn classify_proxy(
    proxy_enable: bool,
    proxy_server: &str,
    mut is_listening: impl FnMut(&LoopbackEndpoint) -> bool,
) -> LoopbackProxy {
    if !proxy_enable {
        return LoopbackProxy::None;
    }
    let Some(endpoints) = parse_loopback_proxy(proxy_server) else {
        return LoopbackProxy::None;
    };
    let mut ports = Vec::new();
    for ep in &endpoints {
        if !ports.contains(&ep.port) {
            ports.push(ep.port);
        }
    }
    let server = proxy_server.trim().to_owned();
    if endpoints.iter().any(&mut is_listening) {
        LoopbackProxy::Live { server, ports }
    } else {
        LoopbackProxy::Dead { server, ports }
    }
}

fn strip_url_scheme(raw: &str) -> &str {
    match raw.split_once("://") {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) =>
        {
            rest
        }
        _ => raw,
    }
}

fn parse_endpoint(raw: &str) -> Option<LoopbackEndpoint> {
    let (host_str, port_str) = if let Some(bracketed) = raw.strip_prefix('[') {
        let (inside, after) = bracketed.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        (inside, port_str)
    } else {
        raw.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    if port == 0 || host_str.is_empty() {
        return None;
    }
    let host = if host_str.eq_ignore_ascii_case("localhost") {
        LoopbackHost::Localhost
    } else if let Ok(v4) = host_str.parse::<Ipv4Addr>() {
        if !v4.is_loopback() {
            return None;
        }
        LoopbackHost::Ipv4(v4)
    } else if let Ok(v6) = host_str.parse::<Ipv6Addr>() {
        if !v6.is_loopback() {
            return None;
        }
        LoopbackHost::Ipv6(v6)
    } else {
        return None;
    };
    Some(LoopbackEndpoint { host, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_per_scheme_loopback_proxies() {
        let single = parse_loopback_proxy("127.0.0.1:7897").unwrap();
        assert_eq!(
            single,
            vec![LoopbackEndpoint {
                host: LoopbackHost::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
                port: 7897,
            }]
        );

        let multi =
            parse_loopback_proxy("http=127.0.0.1:7890;https=127.0.0.1:7890;socks=[::1]:7891")
                .unwrap();
        assert_eq!(
            multi,
            vec![
                LoopbackEndpoint {
                    host: LoopbackHost::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
                    port: 7890,
                },
                LoopbackEndpoint {
                    host: LoopbackHost::Ipv6(Ipv6Addr::LOCALHOST),
                    port: 7891,
                },
            ]
        );

        let with_scheme = parse_loopback_proxy("http://localhost:1080/").unwrap();
        assert_eq!(
            with_scheme,
            vec![LoopbackEndpoint {
                host: LoopbackHost::Localhost,
                port: 1080,
            }]
        );
    }

    #[test]
    fn rejects_non_loopback_mixed_or_malformed_proxies() {
        for ignored in [
            "",
            "   ",
            "198.51.100.10:8080",
            "proxy.example:8080",
            "http=127.0.0.1:7890;https=proxy.example:8080",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1",
            "=127.0.0.1:7890",
        ] {
            assert_eq!(parse_loopback_proxy(ignored), None, "{ignored:?}");
        }
    }

    #[test]
    fn classifies_dead_vs_live_and_deduplicates_probed_endpoints() {
        assert_eq!(
            classify_proxy(false, "127.0.0.1:7890", |_| panic!(
                "disabled must not probe"
            )),
            LoopbackProxy::None
        );

        let mut probes = 0usize;
        let dead = classify_proxy(true, "http=127.0.0.1:7890;https=127.0.0.1:7890", |_| {
            probes += 1;
            false
        });
        assert_eq!(probes, 1, "identical host:port probed once");
        assert_eq!(
            dead,
            LoopbackProxy::Dead {
                server: "http=127.0.0.1:7890;https=127.0.0.1:7890".into(),
                ports: vec![7890],
            }
        );

        let live = classify_proxy(true, "http=127.0.0.1:7890;socks=127.0.0.1:7897", |ep| {
            ep.port == 7897
        });
        assert_eq!(
            live,
            LoopbackProxy::Live {
                server: "http=127.0.0.1:7890;socks=127.0.0.1:7897".into(),
                ports: vec![7890, 7897],
            }
        );
    }
}
