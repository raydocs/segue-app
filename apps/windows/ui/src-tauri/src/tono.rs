//! Unprivileged user-session side of Tono migration (`docs/design/windows.md` §9, steps 6–7).
//!
//! `SegueService` (LocalSystem) never writes WinINet proxy settings (rule 3) and
//! runs in Session 0 where interactive dialogs cannot appear. `Segue.exe` runs
//! as the logged-in user, so on the user's explicit click it:
//!
//! - turns off `ProxyEnable` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
//!   only after re-checking that `ProxyServer` points exclusively at loopback
//!   with no listener on any configured port (a live loopback proxy such as
//!   Clash Verge is left untouched);
//! - launches Tono's registered NSIS uninstaller (`HKLM\...\Uninstall\Tono`)
//!   interactively on the user's desktop, leaving `%ProgramData%\Tono` intact.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Component, PathBuf};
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
    /// True when Tono's registered `UninstallString` points to an `.exe` on disk.
    pub tono_uninstallable: bool,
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
    fn launch_tono_uninstaller(&self) -> Result<(), String>;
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

/// Splits a Windows `UninstallString` into `(executable, arguments)` without shell expansion.
pub fn split_uninstall_command(raw: &str) -> Option<(PathBuf, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (exe_raw, args_raw) = if let Some(rest) = trimmed.strip_prefix('"') {
        let (inside, after) = rest.split_once('"')?;
        (inside.trim(), after.trim())
    } else if let Some(idx) = find_exe_boundary(trimmed) {
        (&trimmed[..idx], trimmed[idx..].trim())
    } else {
        return None;
    };
    let is_exe = exe_raw.len() > 4 && exe_raw[exe_raw.len() - 4..].eq_ignore_ascii_case(".exe");
    if exe_raw.is_empty() || !is_exe || exe_raw.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }
    let path = PathBuf::from(exe_raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some((path, args_raw.to_owned()))
}

fn find_exe_boundary(raw: &str) -> Option<usize> {
    if raw.len() > 4 && raw[raw.len() - 4..].eq_ignore_ascii_case(".exe") {
        return Some(raw.len());
    }
    let lower = raw.to_ascii_lowercase();
    let mut start = 0;
    while let Some(pos) = lower[start..].find(".exe") {
        let end = start + pos + 4;
        if raw.as_bytes().get(end).is_none_or(u8::is_ascii_whitespace) {
            return Some(end);
        }
        start = end;
    }
    None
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
    tono_uninstallable: bool,
    uninstaller_launches: usize,
    fail_uninstall: Option<String>,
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
                "tono_installed" => {
                    state.tono_uninstallable = true;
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
    pub fn set_tono_uninstallable(&self, installed: bool, fail: Option<&str>) {
        let mut s = self.state.lock().unwrap();
        s.tono_uninstallable = installed;
        s.fail_uninstall = fail.map(Into::into);
    }

    #[cfg(test)]
    pub fn proxy_enabled(&self) -> bool {
        self.state.lock().unwrap().proxy_enable
    }

    #[cfg(test)]
    pub fn uninstaller_launches(&self) -> usize {
        self.state.lock().unwrap().uninstaller_launches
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
        LocalSurvey {
            dead_proxy,
            tono_uninstallable: s.tono_uninstallable,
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

    fn launch_tono_uninstaller(&self) -> Result<(), String> {
        let mut s = self.state.lock().unwrap();
        if let Some(err) = &s.fail_uninstall {
            return Err(err.clone());
        }
        if !s.tono_uninstallable {
            return Err("未找到已注册的 Tono 卸载程序。".into());
        }
        s.uninstaller_launches += 1;
        Ok(())
    }
}

// ---- Windows implementation -----------------------------------------------

#[cfg(windows)]
mod win {
    use std::ffi::OsStr;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, RRF_RT_REG_DWORD,
        RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use super::{
        parse_loopback_proxy, split_uninstall_command, ClearProxyOutcome, LocalSurvey,
        LoopbackEndpoint, LoopbackHost, UserEnv,
    };

    const WININET_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const TONO_UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Tono";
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

    fn regular_file(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|meta| {
            meta.file_type().is_file()
                && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        })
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

    fn find_tono_uninstaller() -> Option<(std::path::PathBuf, String)> {
        for (root, extra) in [
            (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
            (HKEY_CURRENT_USER, 0),
        ] {
            if let Some(key) = open_reg(root, TONO_UNINSTALL_KEY, KEY_READ | extra) {
                if let Some(raw) = reg_sz(&key, "UninstallString") {
                    if let Some((exe, args)) = split_uninstall_command(&raw) {
                        if exe.is_absolute() && regular_file(&exe) {
                            return Some((exe, args));
                        }
                    }
                }
            }
        }
        None
    }

    impl UserEnv for WinUserEnv {
        fn survey(&self) -> LocalSurvey {
            LocalSurvey {
                dead_proxy: read_dead_proxy(),
                tono_uninstallable: find_tono_uninstaller().is_some(),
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

        fn launch_tono_uninstaller(&self) -> Result<(), String> {
            let Some((exe, args)) = find_tono_uninstaller() else {
                return Err("未找到已注册的 Tono 卸载程序。".into());
            };
            let verb = wide("open");
            let file = wide(&exe);
            let params = (!args.is_empty()).then(|| wide(&args));
            let dir = exe.parent().map(wide);
            let mut info = SHELLEXECUTEINFOW {
                cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
                lpVerb: verb.as_ptr(),
                lpFile: file.as_ptr(),
                lpParameters: params.as_ref().map_or(null(), |p| p.as_ptr()),
                lpDirectory: dir.as_ref().map_or(null(), |d| d.as_ptr()),
                nShow: SW_SHOWNORMAL,
                ..Default::default()
            };
            if unsafe { ShellExecuteExW(&mut info) } == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_CANCELLED {
                    return Err("已取消管理员授权，Tono 未卸载。".into());
                }
                return Err(format!("无法启动 Tono 卸载程序（错误码 {err}）。"));
            }
            Ok(())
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
