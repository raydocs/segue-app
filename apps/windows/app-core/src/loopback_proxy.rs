//! Dead loopback WinINet proxy, whichever app left it (`docs/design/windows.md` §9).
//!
//! An app that sets a loopback system proxy and quits without undoing it leaves
//! every app offline. `SegueService` (LocalSystem) never writes WinINet proxy
//! settings (rule 3), so `Segue.exe`, running as the logged-in user, turns off
//! `ProxyEnable` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
//! on the user's click, only after re-checking that `ProxyServer` points
//! exclusively at loopback with no listener on any configured port. A live
//! loopback proxy such as Clash Verge is left untouched.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackHost {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Localhost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackEndpoint {
    pub host: LoopbackHost,
    pub port: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalSurvey {
    /// `ProxyServer` string when `ProxyEnable != 0`, every endpoint is loopback,
    /// and no listener answers on any listed port.
    pub dead_proxy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearProxyOutcome {
    Cleared(String),
    AlreadyOff,
    LiveUntouched,
}

pub trait UserEnv: Send + Sync {
    fn survey(&self) -> LocalSurvey;
    fn clear_dead_proxy(&self) -> Result<ClearProxyOutcome, String>;
}

/// Parses `ProxyServer` when every entry targets a loopback host and non-zero port.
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
        let target = match target.split_once("://") {
            Some((scheme, rest))
                if !scheme.is_empty()
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) =>
            {
                rest
            }
            _ => target,
        };
        let target = target.split('/').next().unwrap_or(target);
        let endpoint = parse_endpoint(target)?;
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    (!endpoints.is_empty()).then_some(endpoints)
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

pub fn from_env() -> Arc<dyn UserEnv> {
    let scenario = std::env::var("SEGUE_FAKE_PIPE").ok();
    #[cfg(windows)]
    if !cfg!(debug_assertions) || scenario.is_none() {
        return Arc::new(win::WinUserEnv);
    }
    Arc::new(FakeUserEnv::from_scenario(
        scenario.as_deref().unwrap_or("off"),
    ))
}

// ---- fake user environment ------------------------------------------------

#[derive(Default)]
struct FakeState {
    proxy_enable: bool,
    proxy_server: String,
    listening_ports: Vec<u16>,
}

pub struct FakeUserEnv {
    state: Mutex<FakeState>,
}

impl FakeUserEnv {
    pub fn from_scenario(scenario: &str) -> Self {
        let mut state = FakeState::default();
        for token in scenario.split(',') {
            match token.trim() {
                "dead_proxy" => {
                    state.proxy_enable = true;
                    state.proxy_server = "127.0.0.1:7890".into();
                }
                "live_proxy" => {
                    state.proxy_enable = true;
                    state.proxy_server = "127.0.0.1:7897".into();
                    state.listening_ports = vec![7897];
                }
                _ => {}
            }
        }
        Self {
            state: Mutex::new(state),
        }
    }

    #[cfg(test)]
    pub fn set_proxy(&self, enabled: bool, server: &str, listening: &[u16]) {
        let mut s = self.state.lock().unwrap();
        s.proxy_enable = enabled;
        s.proxy_server = server.into();
        s.listening_ports = listening.to_vec();
    }

    #[cfg(test)]
    pub fn proxy_enabled(&self) -> bool {
        self.state.lock().unwrap().proxy_enable
    }
}

impl UserEnv for FakeUserEnv {
    fn survey(&self) -> LocalSurvey {
        let s = self.state.lock().unwrap();
        let dead_proxy = if s.proxy_enable {
            parse_loopback_proxy(&s.proxy_server).and_then(|eps| {
                let live = eps.iter().any(|ep| s.listening_ports.contains(&ep.port));
                (!live).then(|| s.proxy_server.trim().to_owned())
            })
        } else {
            None
        };
        LocalSurvey { dead_proxy }
    }

    fn clear_dead_proxy(&self) -> Result<ClearProxyOutcome, String> {
        let mut s = self.state.lock().unwrap();
        if !s.proxy_enable {
            return Ok(ClearProxyOutcome::AlreadyOff);
        }
        let Some(eps) = parse_loopback_proxy(&s.proxy_server) else {
            return Ok(ClearProxyOutcome::LiveUntouched);
        };
        if eps.iter().any(|ep| s.listening_ports.contains(&ep.port)) {
            return Ok(ClearProxyOutcome::LiveUntouched);
        }
        s.proxy_enable = false;
        Ok(ClearProxyOutcome::Cleared(s.proxy_server.trim().to_owned()))
    }
}

// ---- Windows implementation -----------------------------------------------

#[cfg(windows)]
mod win {
    use std::ffi::OsStr;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, KEY_SET_VALUE, REG_DWORD, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };

    use super::{
        parse_loopback_proxy, ClearProxyOutcome, LocalSurvey, LoopbackEndpoint, LoopbackHost,
        UserEnv,
    };

    const WININET_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const PROBE_TIMEOUT: Duration = Duration::from_millis(100);

    pub struct WinUserEnv;

    struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
        text.as_ref().encode_wide().chain(Some(0)).collect()
    }

    fn from_wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn open_reg(root: HKEY, subkey: &str, access: u32) -> Option<RegKey> {
        let mut key: HKEY = null_mut();
        let code = unsafe { RegOpenKeyExW(root, wide(subkey).as_ptr(), 0, access, &mut key) };
        (code == 0 && !key.is_null()).then_some(RegKey(key))
    }

    fn reg_sz(key: &RegKey, name: &str) -> Option<String> {
        let name = wide(name);
        let mut size = 0u32;
        if unsafe {
            RegGetValueW(
                key.0,
                null(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                &mut size,
            )
        } != 0
        {
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
        let code = unsafe {
            RegGetValueW(
                key.0,
                null(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        (code == 0).then(|| {
            buf.truncate(size as usize / 2);
            from_wide(&buf)
        })
    }

    fn reg_dword(key: &RegKey, name: &str) -> Option<u32> {
        let name = wide(name);
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        let code = unsafe {
            RegGetValueW(
                key.0,
                null(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        (code == 0).then_some(value)
    }

    fn endpoint_listening(endpoint: &LoopbackEndpoint) -> bool {
        let probe = |addr: SocketAddr| TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok();
        match endpoint.host {
            LoopbackHost::Ipv4(ip) => probe(SocketAddr::from((ip, endpoint.port))),
            LoopbackHost::Ipv6(ip) => probe(SocketAddr::from((ip, endpoint.port))),
            LoopbackHost::Localhost => {
                probe(SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.port)))
                    || probe(SocketAddr::from((Ipv6Addr::LOCALHOST, endpoint.port)))
            }
        }
    }

    fn read_dead_proxy() -> Option<String> {
        let key = open_reg(HKEY_CURRENT_USER, WININET_KEY, KEY_READ)?;
        if reg_dword(&key, "ProxyEnable").unwrap_or(0) == 0 {
            return None;
        }
        let server = reg_sz(&key, "ProxyServer")?;
        let endpoints = parse_loopback_proxy(&server)?;
        if endpoints.iter().any(endpoint_listening) {
            return None;
        }
        Some(server.trim().to_owned())
    }

    impl UserEnv for WinUserEnv {
        fn survey(&self) -> LocalSurvey {
            LocalSurvey {
                dead_proxy: read_dead_proxy(),
            }
        }

        fn clear_dead_proxy(&self) -> Result<ClearProxyOutcome, String> {
            let key = open_reg(HKEY_CURRENT_USER, WININET_KEY, KEY_READ | KEY_SET_VALUE)
                .ok_or_else(|| "无法打开当前用户的系统代理注册表项。".to_owned())?;
            if reg_dword(&key, "ProxyEnable").unwrap_or(0) == 0 {
                return Ok(ClearProxyOutcome::AlreadyOff);
            }
            let server = reg_sz(&key, "ProxyServer").unwrap_or_default();
            let Some(endpoints) = parse_loopback_proxy(&server) else {
                return Ok(ClearProxyOutcome::LiveUntouched);
            };
            if endpoints.iter().any(endpoint_listening) {
                return Ok(ClearProxyOutcome::LiveUntouched);
            }
            let zero = 0u32.to_le_bytes();
            let code = unsafe {
                RegSetValueExW(
                    key.0,
                    wide("ProxyEnable").as_ptr(),
                    0,
                    REG_DWORD,
                    zero.as_ptr(),
                    zero.len() as u32,
                )
            };
            if code != 0 {
                return Err(format!("无法关闭系统代理（错误码 {code}）。"));
            }
            unsafe {
                InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
                InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
            }
            if reg_dword(&key, "ProxyEnable").unwrap_or(1) != 0 {
                return Err("系统代理写回校验未通过。".into());
            }
            Ok(ClearProxyOutcome::Cleared(server.trim().to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_dead_proxy_leaves_live_and_remote_proxies_untouched() {
        let env = FakeUserEnv::from_scenario("off");
        env.set_proxy(true, "127.0.0.1:7897", &[7897]);
        assert_eq!(env.survey().dead_proxy, None);
        assert_eq!(
            env.clear_dead_proxy().unwrap(),
            ClearProxyOutcome::LiveUntouched
        );
        assert!(env.proxy_enabled(), "Clash Verge port stays enabled");

        env.set_proxy(true, "proxy.example:8080", &[]);
        assert_eq!(env.survey().dead_proxy, None);
        assert_eq!(
            env.clear_dead_proxy().unwrap(),
            ClearProxyOutcome::LiveUntouched
        );
        assert!(env.proxy_enabled(), "remote proxy stays enabled");

        env.set_proxy(true, "127.0.0.1:7890", &[]);
        assert_eq!(env.survey().dead_proxy.as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(
            env.clear_dead_proxy().unwrap(),
            ClearProxyOutcome::Cleared("127.0.0.1:7890".into())
        );
        assert!(!env.proxy_enabled());
        assert_eq!(env.survey().dead_proxy, None);
    }
}
