//! Dead loopback WinINet proxy, whichever app left it (`docs/design/windows.md` §9).
//!
//! An app that sets a loopback system proxy and quits without undoing it leaves
//! every app offline. `SegueService` (LocalSystem) never writes WinINet proxy
//! settings (rule 3), so `Segue.exe`, running as the logged-in user, turns off
//! `ProxyEnable` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
//! on the user's click, only after re-checking that `ProxyServer` points
//! exclusively at loopback with no listener on any configured port. A live
//! loopback proxy such as Clash Verge is left untouched, and reported as a
//! conflict (`crate::conflict`) named after the program that listens, as is
//! an automatic proxy (PAC) URL served on a live loopback port.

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
    /// A live loopback system proxy or PAC server: another program's
    /// system-proxy mode, with its owner when the listener's process is
    /// readable.
    pub conflicts: Vec<crate::conflict::Conflict>,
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

/// `AutoConfigURL` (`http://127.0.0.1:33331/pac`) when it is served on a
/// loopback host; the port defaults by scheme.
pub fn parse_pac_url(url: &str) -> Option<LoopbackEndpoint> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    parse_endpoint(authority).or_else(|| parse_endpoint(&format!("{authority}:{default_port}")))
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
        let endpoints = s
            .proxy_enable
            .then(|| parse_loopback_proxy(&s.proxy_server))
            .flatten();
        let live = endpoints
            .as_ref()
            .and_then(|eps| eps.iter().find(|ep| s.listening_ports.contains(&ep.port)));
        let dead_proxy = endpoints
            .as_ref()
            .filter(|_| live.is_none())
            .map(|_| s.proxy_server.trim().to_owned());
        let conflicts = live
            .map(|ep| {
                crate::conflict::Conflict::new(
                    crate::conflict::SYSTEM_PROXY,
                    Some("Clash Verge".into()),
                    format!("127.0.0.1:{}", ep.port),
                )
            })
            .into_iter()
            .collect();
        LocalSurvey {
            dead_proxy,
            conflicts,
        }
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

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use crate::conflict::{Conflict, PAC_PROXY, SYSTEM_PROXY};
    use segue_helper::conflict::program_name;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, KEY_SET_VALUE, REG_DWORD, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };

    use super::{
        parse_loopback_proxy, parse_pac_url, ClearProxyOutcome, LocalSurvey, LoopbackEndpoint,
        LoopbackHost, UserEnv,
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

    /// Live loopback system proxy and PAC server, named after the process
    /// that listens. A dead proxy is `read_dead_proxy`'s, not a conflict.
    fn read_live_proxies() -> Vec<Conflict> {
        let Some(key) = open_reg(HKEY_CURRENT_USER, WININET_KEY, KEY_READ) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        if reg_dword(&key, "ProxyEnable").unwrap_or(0) != 0 {
            let server = reg_sz(&key, "ProxyServer").unwrap_or_default();
            if let Some(live) = parse_loopback_proxy(&server)
                .and_then(|eps| eps.into_iter().find(endpoint_listening))
            {
                found.push(Conflict::new(
                    SYSTEM_PROXY,
                    listener_program(live.port),
                    format!("127.0.0.1:{}", live.port),
                ));
            }
        }
        if let Some(pac) = reg_sz(&key, "AutoConfigURL")
            .as_deref()
            .and_then(parse_pac_url)
            .filter(endpoint_listening)
        {
            found.push(Conflict::new(
                PAC_PROXY,
                listener_program(pac.port),
                format!("127.0.0.1:{}", pac.port),
            ));
        }
        found
    }

    /// The program listening on an IPv4 TCP port, from the owner PID table.
    fn listener_program(port: u16) -> Option<String> {
        let mut size = 0u32;
        let mut buffer: Vec<u64> = Vec::new();
        for _ in 0..3 {
            let rc = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            match rc {
                NO_ERROR if !buffer.is_empty() => break,
                ERROR_INSUFFICIENT_BUFFER | NO_ERROR => buffer = vec![0u64; size as usize / 8 + 1],
                _ => return None,
            }
        }
        if buffer.is_empty() {
            return None;
        }
        let table = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let count = unsafe { (*table).dwNumEntries } as usize;
        let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
        let pid = rows
            .iter()
            .find(|row| u16::from_be(row.dwLocalPort as u16) == port)?
            .dwOwningPid;
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } != 0;
        unsafe { CloseHandle(handle) };
        ok.then(|| program_name(&String::from_utf16_lossy(&buf[..len as usize])))
    }

    impl UserEnv for WinUserEnv {
        fn survey(&self) -> LocalSurvey {
            LocalSurvey {
                dead_proxy: read_dead_proxy(),
                conflicts: read_live_proxies(),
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
    fn pac_urls_on_loopback() {
        let ep = parse_pac_url("http://127.0.0.1:33331/commands/pac").unwrap();
        assert_eq!(
            (ep.host, ep.port),
            (LoopbackHost::Ipv4([127, 0, 0, 1].into()), 33331)
        );
        assert_eq!(
            parse_pac_url("http://localhost/proxy.pac").unwrap().port,
            80
        );
        assert_eq!(
            parse_pac_url("https://[::1]:8443/x.pac").unwrap().port,
            8443
        );
        assert_eq!(parse_pac_url("http://proxy.example/x.pac"), None);
        assert_eq!(parse_pac_url("file://C:/x.pac"), None);
    }

    #[test]
    fn clear_dead_proxy_leaves_live_and_remote_proxies_untouched() {
        let env = FakeUserEnv::from_scenario("off");
        env.set_proxy(true, "127.0.0.1:7897", &[7897]);
        assert_eq!(env.survey().dead_proxy, None);
        assert_eq!(
            env.survey().conflicts[0].kind,
            crate::conflict::SYSTEM_PROXY
        );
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
