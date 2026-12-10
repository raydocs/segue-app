//! Moving Tono users on Windows (`docs/design/windows.md` §9).
//!
//! Tono's block-all WFP sublayer would veto Segue's WinTun permit, and Tono's
//! NRPT rules overlap Segue's armed suffixes, so the two can never be armed
//! together. Written fresh from Tono's external keys and CLI contract, with no
//! Tono code and no writes into `%ProgramData%\Tono`:
//!
//! 1. [`survey`]: read-only inspection of `TonoService` / `TonoRelease`, an
//!    in-flight or pending Tono update, WFP objects under
//!    [`TONO_WFP_PROVIDER_KEY`], Tono NRPT keys, Tono's binaries and uninstaller,
//!    captured DNS/DoH files in `%ProgramData%\Tono`, and the user's loopback
//!    WinINet proxy.
//! 2. Wait while a Tono update is in flight: [`prepare_for_arm`] refuses arm
//!    with `tono_active` (`tono_update_in_flight`) and changes nothing.
//! 3. Hand off to Tono when its binaries exist:
//!    - No pending update: run `tono-service-uninstall.exe` (exit codes `0`,
//!      `2`, `4` report the barrier removed; `3` or any other code refuses),
//!      falling back to `tono-service.exe --emergency-disarm` plus service
//!      deletion only when `tono-service-uninstall.exe` is absent and
//!      `tono-service.exe` is still present.
//!    - Pending update: stop `TonoService` and `TonoRelease`, run
//!      `tono-service.exe --emergency-disarm`, and once WFP and NRPT read back
//!      clear, set both services to disabled while keeping `%ProgramData%\Tono`
//!      (and `state.json`) untouched. If Tono refuses, restart whichever
//!      service was running and leave Tono as it was.
//! 4. Check by observation: arm proceeds only when no filter carries Tono's
//!    provider key, no Tono NRPT key remains, no Tono service runs, and no
//!    Tono update is in flight.
//! 5. Clean up by key only when Tono's binaries (`tono-service-uninstall.exe`
//!    and `tono-service.exe`) are both gone: delete Tono NRPT keys and WFP
//!    objects under [`TONO_WFP_PROVIDER_KEY`], disable any dangling SCM
//!    entries, and report captured DNS/DoH files without restoring them.

pub mod proxy;

use std::collections::BTreeSet;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use segue_helper::{Guid, RefusalCode};

pub use proxy::{
    classify_proxy, parse_loopback_proxy, LoopbackEndpoint, LoopbackHost, LoopbackProxy,
};

pub const TONO_SERVICE_NAME: &str = "TonoService";
pub const TONO_RELEASE_NAME: &str = "TonoRelease";

/// Tono's WFP provider (`2f7c9d41-8b3e-4a6c-9d52-1e7f0a4b6c8d`).
pub const TONO_WFP_PROVIDER_KEY: Guid = Guid::from_u128(0x2f7c9d41_8b3e_4a6c_9d52_1e7f0a4b6c8d);
/// Tono's WFP sublayer (`2f7c9d42-8b3e-4a6c-9d52-1e7f0a4b6c8d`).
pub const TONO_WFP_SUBLAYER_KEY: Guid = Guid::from_u128(0x2f7c9d42_8b3e_4a6c_9d52_1e7f0a4b6c8d);

/// Tono's NRPT catch-all rule key.
pub const TONO_NRPT_CATCH_ALL_KEY: &str = "{8f3c2b91-4a6e-4d17-9c1a-198018000002}";
/// Prefix shared by Tono's 25 selective fail-open NRPT keys (`...0010`..`0029`).
pub const TONO_NRPT_SELECTIVE_PREFIX: &str = "{a17e4c10-5b21-4e08-9c1a-1980180000";

/// Add/Remove Programs subkey registered by Tono's NSIS installer.
pub const TONO_UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Tono";
/// Per-user WinINet proxy subkey.
pub const WININET_SETTINGS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// DNS and DoH snapshot files Tono writes under `%ProgramData%\Tono`.
/// Segue never restores or modifies them; it only reports their presence.
pub const TONO_CAPTURED_DNS_FILES: [&str; 3] = [
    "protected-dns.json",
    "protected-secure-dns.json",
    "protected-interface-doh.json",
];

/// True when `key` is Tono's NRPT catch-all key or one of Tono's selective
/// fail-open NRPT keys.
pub fn is_tono_nrpt_key(key: &str) -> bool {
    if key.eq_ignore_ascii_case(TONO_NRPT_CATCH_ALL_KEY) {
        return true;
    }
    let bytes = key.as_bytes();
    bytes.len() == 38
        && key[..TONO_NRPT_SELECTIVE_PREFIX.len()].eq_ignore_ascii_case(TONO_NRPT_SELECTIVE_PREFIX)
        && bytes[35].is_ascii_hexdigit()
        && bytes[36].is_ascii_hexdigit()
        && bytes[37] == b'}'
}

/// Extracts `(executable_path, arguments)` from a Windows `UninstallString`
/// without shell expansion. Rejects non-`.exe` targets and `..` segments.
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
    if exe_raw.is_empty()
        || !has_exe_extension(exe_raw)
        || exe_raw.split(['/', '\\']).any(|seg| seg == "..")
    {
        return None;
    }
    let path = PathBuf::from(exe_raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some((path, args_raw.to_owned()))
}

fn has_exe_extension(path: &str) -> bool {
    path.len() > 4 && path[path.len() - 4..].eq_ignore_ascii_case(".exe")
}

fn find_exe_boundary(raw: &str) -> Option<usize> {
    if has_exe_extension(raw) {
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

/// SCM registration and runtime state of one Tono service.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScmState {
    #[default]
    Absent,
    /// Registered (not disabled) and currently `SERVICE_STOPPED`.
    Stopped,
    /// Registered with `SERVICE_DISABLED` and currently `SERVICE_STOPPED`.
    Disabled,
    /// Any active or transitional SCM state (`RUNNING`, `START_PENDING`, `STOP_PENDING`, `PAUSED`, …).
    Running,
}

impl ScmState {
    pub fn is_present(self) -> bool {
        self != Self::Absent
    }

    pub fn is_running(self) -> bool {
        self == Self::Running
    }
}

/// Read-only view of Tono's update state (`%ProgramData%\Tono\updates-v1\state.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TonoUpdate {
    #[default]
    None,
    /// An update executor or installer runs now, or Tono is mid-replacement.
    InFlight {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        execution: Option<String>,
        executor_running: bool,
    },
    /// An uncommitted attempt remains on disk with no live executor process.
    Pending {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        execution: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blocked_reason: Option<String>,
    },
}

/// WFP objects owned by [`TONO_WFP_PROVIDER_KEY`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TonoWfpState {
    pub filters: BTreeSet<Guid>,
    pub sublayers: BTreeSet<Guid>,
    pub provider: bool,
}

/// Installed Tono binaries discovered on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TonoBinaries {
    pub service_uninstaller: Option<PathBuf>,
    pub service_binary: Option<PathBuf>,
    pub app_uninstallable: bool,
}

/// Exit status and captured output from running one of Tono's recovery tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn summary(&self) -> String {
        for stream in [&self.stderr, &self.stdout] {
            if let Some(line) = stream.lines().map(str::trim).rfind(|line| !line.is_empty()) {
                let clipped: String = line.chars().filter(|c| !c.is_control()).take(180).collect();
                if !clipped.is_empty() {
                    return clipped;
                }
            }
        }
        match self.code {
            Some(code) => format!("exit code {code}"),
            None => "terminated without exit code".into(),
        }
    }
}

/// Read-only snapshot of Tono state and loopback proxy on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TonoSurvey {
    pub tono_service: ScmState,
    pub tono_release: ScmState,
    pub update: TonoUpdate,
    pub wfp_filters: usize,
    pub wfp_provider: bool,
    pub nrpt_keys: Vec<String>,
    pub has_service_uninstaller: bool,
    pub has_service_binary: bool,
    pub app_uninstallable: bool,
    pub state_dir_present: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub captured_dns_files: Vec<String>,
    pub proxy: LoopbackProxy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refusal: Option<String>,
}

impl TonoSurvey {
    pub fn clean() -> Self {
        Self::default()
    }

    pub fn update_in_flight(&self) -> bool {
        matches!(self.update, TonoUpdate::InFlight { .. })
    }

    pub fn update_pending(&self) -> bool {
        matches!(self.update, TonoUpdate::Pending { .. })
    }

    /// Neither `tono-service-uninstall.exe` nor `tono-service.exe` exists on disk.
    pub fn binary_gone(&self) -> bool {
        !self.has_service_uninstaller && !self.has_service_binary
    }

    /// Step 4 observation gate: Segue may arm only when no Tono update is in
    /// flight, no WFP filter carries Tono's provider key, no Tono NRPT key
    /// remains, and neither Tono service is running.
    pub fn can_arm_observed(&self) -> bool {
        !self.update_in_flight()
            && self.wfp_filters == 0
            && self.nrpt_keys.is_empty()
            && !self.tono_service.is_running()
            && !self.tono_release.is_running()
    }

    /// True when Tono still holds WFP objects, NRPT rules, or enabled services
    /// that must be handed off or cleaned up before Segue arms.
    pub fn needs_handoff(&self) -> bool {
        self.wfp_filters > 0
            || self.wfp_provider
            || !self.nrpt_keys.is_empty()
            || matches!(self.tono_service, ScmState::Running | ScmState::Stopped)
            || matches!(self.tono_release, ScmState::Running | ScmState::Stopped)
    }

    /// True when any Tono artifact, refusal, or loopback proxy is present so
    /// `status_read` includes the `tono` report.
    pub fn is_notable(&self) -> bool {
        self.tono_service.is_present()
            || self.tono_release.is_present()
            || self.update != TonoUpdate::None
            || self.wfp_filters > 0
            || self.wfp_provider
            || !self.nrpt_keys.is_empty()
            || self.has_service_uninstaller
            || self.has_service_binary
            || self.app_uninstallable
            || self.state_dir_present
            || !self.captured_dns_files.is_empty()
            || self.proxy != LoopbackProxy::None
            || self.last_refusal.is_some()
    }
}

/// Why Segue refused to arm alongside Tono. Always maps to [`RefusalCode::TonoActive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TonoRefusalKind {
    UpdateInFlight,
    HandoffRefused,
    ResidualActive,
    SurveyFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationRefusal {
    pub kind: TonoRefusalKind,
    pub reason: String,
}

impl MigrationRefusal {
    pub fn code(&self) -> RefusalCode {
        RefusalCode::TonoActive
    }

    /// Wire `error.message` sent over the service pipe; prefixes let the UI
    /// distinguish an in-flight update from a Tono disarm refusal while keeping
    /// Tono's own reason text.
    pub fn wire_message(&self) -> String {
        match self.kind {
            TonoRefusalKind::UpdateInFlight => {
                format!("tono_update_in_flight: {}", self.reason)
            }
            TonoRefusalKind::HandoffRefused
            | TonoRefusalKind::ResidualActive
            | TonoRefusalKind::SurveyFailed => {
                format!("tono_refused: {}", self.reason)
            }
        }
    }
}

/// OS boundary for Tono survey, handoff, and binary-gone key cleanup.
pub trait Host {
    fn service_state(&mut self, name: &str) -> io::Result<ScmState>;
    fn read_update_state_bytes(&mut self) -> io::Result<Option<Vec<u8>>>;
    fn process_alive(&mut self, pid: u32, started_at: u64) -> bool;
    fn executor_process_running(&mut self) -> bool;
    fn tono_wfp(&mut self) -> io::Result<TonoWfpState>;
    fn tono_nrpt_keys(&mut self) -> io::Result<Vec<String>>;
    fn binaries(&mut self) -> TonoBinaries;
    /// `(state_dir_present, captured_dns_files)` in `%ProgramData%\Tono`.
    fn state_files(&mut self) -> (bool, Vec<String>);
    /// `(proxy_enable, proxy_server)` for the user's WinINet settings.
    fn wininet_proxy(&mut self) -> Option<(bool, String)>;
    fn loopback_listening(&mut self, endpoint: &LoopbackEndpoint) -> bool;

    /// Runs `tono-service-uninstall.exe` with no arguments (`%ProgramData%\Tono` stays).
    fn run_service_uninstaller(&mut self, path: &Path) -> io::Result<CommandOutput>;
    /// Runs `tono-service.exe --emergency-disarm`.
    fn run_emergency_disarm(&mut self, path: &Path) -> io::Result<CommandOutput>;
    fn stop_service(&mut self, name: &str) -> io::Result<()>;
    fn start_service(&mut self, name: &str) -> io::Result<()>;
    fn disable_service(&mut self, name: &str) -> io::Result<()>;
    fn delete_service(&mut self, name: &str) -> io::Result<()>;
    fn delete_tono_wfp_by_key(&mut self, state: &TonoWfpState) -> io::Result<()>;
    fn delete_tono_nrpt_key(&mut self, key: &str) -> io::Result<()>;
    fn flush_resolver_cache(&mut self) -> io::Result<()>;
}

/// Step 1: read-only survey of Tono services, update state, WFP objects, NRPT
/// keys, binaries, captured DNS files, and loopback WinINet proxy.
pub fn survey(host: &mut impl Host) -> io::Result<TonoSurvey> {
    let tono_service = host.service_state(TONO_SERVICE_NAME)?;
    let tono_release = host.service_state(TONO_RELEASE_NAME)?;
    let executor_running = host.executor_process_running();
    let update = match host.read_update_state_bytes() {
        Ok(raw) => inspect_update_state(
            raw.as_deref(),
            executor_running,
            tono_service.is_running(),
            |pid, started_at| host.process_alive(pid, started_at),
        ),
        // An unreadable update file is uncertainty, never absence.
        Err(_) if executor_running => TonoUpdate::InFlight {
            phase: Some("unreadable".into()),
            execution: None,
            executor_running: true,
        },
        Err(_) => TonoUpdate::Pending {
            phase: Some("unreadable".into()),
            execution: None,
            blocked_reason: None,
        },
    };
    let wfp = host.tono_wfp()?;
    let mut nrpt_keys = host.tono_nrpt_keys()?;
    nrpt_keys.retain(|k| is_tono_nrpt_key(k));
    nrpt_keys.sort();
    let bins = host.binaries();
    let (state_dir_present, mut captured_dns_files) = host.state_files();
    captured_dns_files.sort();
    let proxy = match host.wininet_proxy() {
        Some((enabled, server)) => {
            classify_proxy(enabled, &server, |ep| host.loopback_listening(ep))
        }
        None => LoopbackProxy::None,
    };

    Ok(TonoSurvey {
        tono_service,
        tono_release,
        update,
        wfp_filters: wfp.filters.len(),
        wfp_provider: wfp.provider || !wfp.sublayers.is_empty(),
        nrpt_keys,
        has_service_uninstaller: bins.service_uninstaller.is_some(),
        has_service_binary: bins.service_binary.is_some(),
        app_uninstallable: bins.app_uninstallable,
        state_dir_present,
        captured_dns_files,
        proxy,
        last_refusal: None,
    })
}

/// Steps 1–5 before Segue arms: survey, refuse if a Tono update is in flight,
/// hand off to Tono (or clean up by key only when Tono's binaries are gone),
/// and re-survey to prove no Tono filters, NRPT keys, or running services remain.
pub fn prepare_for_arm(host: &mut impl Host) -> Result<TonoSurvey, MigrationRefusal> {
    let initial = survey(host).map_err(|e| MigrationRefusal {
        kind: TonoRefusalKind::SurveyFailed,
        reason: format!("could not survey Tono state ({e})"),
    })?;

    // Step 2: wait while a Tono update is in flight.
    if let TonoUpdate::InFlight {
        phase, execution, ..
    } = &initial.update
    {
        let label = execution
            .as_deref()
            .or(phase.as_deref())
            .unwrap_or("active");
        return Err(MigrationRefusal {
            kind: TonoRefusalKind::UpdateInFlight,
            reason: format!("Tono update in flight ({label})"),
        });
    }

    if !initial.needs_handoff() {
        return verify_observed(initial, None);
    }

    let bins = host.binaries();
    let handoff_note = if initial.binary_gone() {
        // Step 5: clean up by key only when Tono's binaries are gone.
        clean_up_by_key(host, &initial)?
    } else if initial.update_pending() {
        // Step 3 (pending update): `--emergency-disarm`, then disable both
        // services and keep `%ProgramData%\Tono`.
        match bins.service_binary.as_deref() {
            Some(service_exe) => handoff_pending_update(host, &initial, service_exe)?,
            None => {
                return Err(MigrationRefusal {
                    kind: TonoRefusalKind::HandoffRefused,
                    reason: "Tono update is pending and tono-service.exe is missing".into(),
                })
            }
        }
    } else if let Some(uninstaller) = bins.service_uninstaller.as_deref() {
        // Step 3 (no pending update): Tono's own service uninstaller.
        handoff_service_uninstaller(host, uninstaller)?
    } else if let Some(service_exe) = bins.service_binary.as_deref() {
        // `tono-service-uninstall.exe` was removed while `tono-service.exe`
        // remains: still hand off to Tono rather than cleaning up by key.
        handoff_service_binary_without_pending(host, &initial, service_exe)?
    } else {
        clean_up_by_key(host, &initial)?
    };

    // Step 4: check by observation.
    let after = survey(host).map_err(|e| MigrationRefusal {
        kind: TonoRefusalKind::SurveyFailed,
        reason: format!("could not re-read Tono state ({e})"),
    })?;
    verify_observed(after, handoff_note)
}

/// Exit codes from `tono-service-uninstall.exe` that report WFP and NRPT
/// cleared (`0` clean, `2` cosmetic debris, `4` DNS reset to DHCP). Exit `3`
/// and every other code mean protection may still be active.
fn uninstaller_exit_allows_arm(code: Option<i32>) -> bool {
    matches!(code, Some(0 | 2 | 4))
}

fn handoff_service_uninstaller(
    host: &mut impl Host,
    uninstaller: &Path,
) -> Result<Option<String>, MigrationRefusal> {
    let output = host
        .run_service_uninstaller(uninstaller)
        .map_err(|e| MigrationRefusal {
            kind: TonoRefusalKind::HandoffRefused,
            reason: format!("tono-service-uninstall.exe failed to run ({e})"),
        })?;
    if !uninstaller_exit_allows_arm(output.code) {
        return Err(MigrationRefusal {
            kind: TonoRefusalKind::HandoffRefused,
            reason: output.summary(),
        });
    }
    Ok(Some(output.summary()))
}

fn handoff_pending_update(
    host: &mut impl Host,
    initial: &TonoSurvey,
    service_exe: &Path,
) -> Result<Option<String>, MigrationRefusal> {
    let was_service_running = initial.tono_service.is_running();
    let was_release_running = initial.tono_release.is_running();

    stop_for_disarm(host, initial, was_service_running, was_release_running)?;

    let disarm = host.run_emergency_disarm(service_exe);
    let output = match disarm {
        Ok(out) if out.code == Some(0) => out,
        Ok(out) => {
            restore_running_services(host, was_service_running, was_release_running);
            return Err(MigrationRefusal {
                kind: TonoRefusalKind::HandoffRefused,
                reason: out.summary(),
            });
        }
        Err(e) => {
            restore_running_services(host, was_service_running, was_release_running);
            return Err(MigrationRefusal {
                kind: TonoRefusalKind::HandoffRefused,
                reason: format!("tono-service.exe --emergency-disarm failed ({e})"),
            });
        }
    };

    // Confirm WFP filters and NRPT keys are gone before disabling Tono's
    // services; otherwise restart Tono so it keeps its own release path.
    let cleared = host.tono_wfp().is_ok_and(|w| w.filters.is_empty())
        && host
            .tono_nrpt_keys()
            .is_ok_and(|keys| !keys.iter().any(|k| is_tono_nrpt_key(k)));
    if !cleared {
        restore_running_services(host, was_service_running, was_release_running);
        return Err(MigrationRefusal {
            kind: TonoRefusalKind::ResidualActive,
            reason: output.summary(),
        });
    }

    for (name, state) in [
        (TONO_SERVICE_NAME, initial.tono_service),
        (TONO_RELEASE_NAME, initial.tono_release),
    ] {
        if state.is_present() {
            host.disable_service(name).map_err(|e| MigrationRefusal {
                kind: TonoRefusalKind::HandoffRefused,
                reason: format!("could not disable {name} ({e})"),
            })?;
        }
    }
    Ok(Some(output.summary()))
}

fn handoff_service_binary_without_pending(
    host: &mut impl Host,
    initial: &TonoSurvey,
    service_exe: &Path,
) -> Result<Option<String>, MigrationRefusal> {
    let was_service_running = initial.tono_service.is_running();
    let was_release_running = initial.tono_release.is_running();

    stop_for_disarm(host, initial, was_service_running, was_release_running)?;

    let output = match host.run_emergency_disarm(service_exe) {
        Ok(out) if out.code == Some(0) => out,
        Ok(out) => {
            restore_running_services(host, was_service_running, was_release_running);
            return Err(MigrationRefusal {
                kind: TonoRefusalKind::HandoffRefused,
                reason: out.summary(),
            });
        }
        Err(e) => {
            restore_running_services(host, was_service_running, was_release_running);
            return Err(MigrationRefusal {
                kind: TonoRefusalKind::HandoffRefused,
                reason: format!("tono-service.exe --emergency-disarm failed ({e})"),
            });
        }
    };

    let cleared = host.tono_wfp().is_ok_and(|w| w.filters.is_empty())
        && host
            .tono_nrpt_keys()
            .is_ok_and(|keys| !keys.iter().any(|k| is_tono_nrpt_key(k)));
    if !cleared {
        restore_running_services(host, was_service_running, was_release_running);
        return Err(MigrationRefusal {
            kind: TonoRefusalKind::ResidualActive,
            reason: output.summary(),
        });
    }

    for (name, state) in [
        (TONO_RELEASE_NAME, initial.tono_release),
        (TONO_SERVICE_NAME, initial.tono_service),
    ] {
        if state.is_present() && host.delete_service(name).is_err() {
            let _ = host.disable_service(name);
        }
    }
    Ok(Some(output.summary()))
}

fn stop_for_disarm(
    host: &mut impl Host,
    initial: &TonoSurvey,
    was_service_running: bool,
    was_release_running: bool,
) -> Result<(), MigrationRefusal> {
    if initial.tono_release.is_running() {
        if let Err(e) = host.stop_service(TONO_RELEASE_NAME) {
            return Err(MigrationRefusal {
                kind: TonoRefusalKind::HandoffRefused,
                reason: format!("could not stop TonoRelease ({e})"),
            });
        }
    }
    if initial.tono_service.is_running() {
        if let Err(e) = host.stop_service(TONO_SERVICE_NAME) {
            restore_running_services(host, was_service_running, was_release_running);
            return Err(MigrationRefusal {
                kind: TonoRefusalKind::HandoffRefused,
                reason: format!("could not stop TonoService ({e})"),
            });
        }
    }
    Ok(())
}

fn restore_running_services(host: &mut impl Host, service: bool, release: bool) {
    if service {
        let _ = host.start_service(TONO_SERVICE_NAME);
    }
    if release {
        let _ = host.start_service(TONO_RELEASE_NAME);
    }
}

/// Step 5: clean up by key only when Tono's binaries are gone.
/// Never touches `%ProgramData%\Tono` or restores captured DNS/DoH settings.
fn clean_up_by_key(
    host: &mut impl Host,
    initial: &TonoSurvey,
) -> Result<Option<String>, MigrationRefusal> {
    debug_assert!(initial.binary_gone());
    for (name, state) in [
        (TONO_RELEASE_NAME, initial.tono_release),
        (TONO_SERVICE_NAME, initial.tono_service),
    ] {
        if state.is_running() {
            let _ = host.stop_service(name);
        }
        if state.is_present() && (initial.update_pending() || host.delete_service(name).is_err()) {
            let _ = host.disable_service(name);
        }
    }

    let keys = host.tono_nrpt_keys().map_err(|e| MigrationRefusal {
        kind: TonoRefusalKind::SurveyFailed,
        reason: format!("could not read Tono NRPT keys ({e})"),
    })?;
    for key in keys.iter().filter(|k| is_tono_nrpt_key(k)) {
        host.delete_tono_nrpt_key(key)
            .map_err(|e| MigrationRefusal {
                kind: TonoRefusalKind::ResidualActive,
                reason: format!("could not remove Tono NRPT key {key} ({e})"),
            })?;
    }

    let wfp = host.tono_wfp().map_err(|e| MigrationRefusal {
        kind: TonoRefusalKind::SurveyFailed,
        reason: format!("could not read Tono WFP objects ({e})"),
    })?;
    if !wfp.filters.is_empty() || !wfp.sublayers.is_empty() || wfp.provider {
        host.delete_tono_wfp_by_key(&wfp)
            .map_err(|e| MigrationRefusal {
                kind: TonoRefusalKind::ResidualActive,
                reason: format!("could not remove Tono WFP objects ({e})"),
            })?;
    }
    let _ = host.flush_resolver_cache();
    Ok(None)
}

fn verify_observed(
    observed: TonoSurvey,
    handoff_note: Option<String>,
) -> Result<TonoSurvey, MigrationRefusal> {
    if observed.can_arm_observed() {
        return Ok(observed);
    }
    if observed.update_in_flight() {
        return Err(MigrationRefusal {
            kind: TonoRefusalKind::UpdateInFlight,
            reason: "Tono update started during handoff".into(),
        });
    }
    let mut parts = Vec::new();
    if observed.wfp_filters > 0 {
        parts.push(format!(
            "{} Tono WFP filter(s) remain",
            observed.wfp_filters
        ));
    }
    if !observed.nrpt_keys.is_empty() {
        parts.push(format!(
            "{} Tono NRPT key(s) remain",
            observed.nrpt_keys.len()
        ));
    }
    if observed.tono_service.is_running() {
        parts.push("TonoService is still running".into());
    }
    if observed.tono_release.is_running() {
        parts.push("TonoRelease is still running".into());
    }
    let detail = match handoff_note {
        Some(note) if !note.is_empty() => format!("{} ({note})", parts.join(", ")),
        _ => parts.join(", "),
    };
    Err(MigrationRefusal {
        kind: TonoRefusalKind::ResidualActive,
        reason: detail,
    })
}

/// Classifies Tono's `updates-v1\state.json` bytes without writing or locking.
pub fn inspect_update_state(
    raw: Option<&[u8]>,
    executor_process_running: bool,
    tono_service_running: bool,
    mut process_alive: impl FnMut(u32, u64) -> bool,
) -> TonoUpdate {
    let Some(bytes) = raw else {
        return if executor_process_running {
            TonoUpdate::InFlight {
                phase: None,
                execution: None,
                executor_running: true,
            }
        } else {
            TonoUpdate::None
        };
    };

    let Ok(root) = serde_json::from_slice::<Value>(bytes) else {
        return if executor_process_running {
            TonoUpdate::InFlight {
                phase: Some("unreadable".into()),
                execution: None,
                executor_running: true,
            }
        } else {
            TonoUpdate::Pending {
                phase: Some("unreadable".into()),
                execution: None,
                blocked_reason: None,
            }
        };
    };

    let manual_live = image_is_live(root.get("manual_installer"), &mut process_alive);
    let Some(attempt) = root.get("attempt").filter(|v| !v.is_null()) else {
        return if executor_process_running || manual_live {
            TonoUpdate::InFlight {
                phase: None,
                execution: None,
                executor_running: true,
            }
        } else {
            TonoUpdate::None
        };
    };

    let receipt = attempt.get("receipt");
    let phase = receipt
        .and_then(|r| r.get("phase"))
        .or_else(|| attempt.get("phase"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let blocked_reason = receipt
        .and_then(|r| r.get("blockedReason").or_else(|| r.get("blocked_reason")))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let execution = attempt
        .get("execution")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let recorded_executor_live = image_is_live(attempt.get("executor"), &mut process_alive);
    let any_executor_live = executor_process_running || manual_live || recorded_executor_live;

    if phase
        .as_deref()
        .is_some_and(|p| p.eq_ignore_ascii_case("committed"))
    {
        return if any_executor_live {
            TonoUpdate::InFlight {
                phase,
                execution,
                executor_running: true,
            }
        } else {
            TonoUpdate::None
        };
    }

    let named_active = execution.as_deref().is_some_and(|e| {
        e.eq_ignore_ascii_case("replacing") || e.eq_ignore_ascii_case("rollingBack")
    }) || phase.as_deref().is_some_and(|p| {
        p.eq_ignore_ascii_case("replacing") || p.eq_ignore_ascii_case("rollingBack")
    });
    let service_preparing_launch = tono_service_running
        && attempt.get("executor").is_none_or(Value::is_null)
        && execution.as_deref().is_some_and(|e| {
            e.eq_ignore_ascii_case("extracting") || e.eq_ignore_ascii_case("launching")
        });

    if any_executor_live || named_active || service_preparing_launch {
        TonoUpdate::InFlight {
            phase,
            execution,
            executor_running: any_executor_live,
        }
    } else {
        TonoUpdate::Pending {
            phase,
            execution,
            blocked_reason,
        }
    }
}

fn image_is_live(image: Option<&Value>, process_alive: &mut impl FnMut(u32, u64) -> bool) -> bool {
    let Some(obj) = image.filter(|v| !v.is_null()) else {
        return false;
    };
    let pid = obj
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok());
    let started_at = obj
        .get("started_at")
        .or_else(|| obj.get("startedAt"))
        .and_then(Value::as_u64);
    match (pid, started_at) {
        (Some(pid), Some(started_at)) => process_alive(pid, started_at),
        // Malformed non-null holder record fails closed as possibly alive.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_tono_catch_all_and_selective_nrpt_keys_only() {
        assert!(is_tono_nrpt_key("{8f3c2b91-4a6e-4d17-9c1a-198018000002}"));
        assert!(is_tono_nrpt_key("{8F3C2B91-4A6E-4D17-9C1A-198018000002}"));
        for tail in 0x10u8..=0x29u8 {
            if tail == 0x26 {
                continue;
            }
            let key = format!("{{a17e4c10-5b21-4e08-9c1a-1980180000{tail:02x}}}");
            assert!(is_tono_nrpt_key(&key), "{key}");
            assert!(is_tono_nrpt_key(&key.to_ascii_uppercase()), "{key}");
        }
        assert!(!is_tono_nrpt_key("{b49cb245-13a2-4cb5-0102-030405060708}"));
        assert!(!is_tono_nrpt_key("{a17e4c10-5b21-4e08-9c1a-1980180000zz}"));
        assert!(!is_tono_nrpt_key("8f3c2b91-4a6e-4d17-9c1a-198018000002"));
    }

    #[test]
    fn splits_quoted_and_unquoted_uninstall_commands() {
        assert_eq!(
            split_uninstall_command(r#""C:\Program Files\Tono\uninstall.exe""#),
            Some((
                PathBuf::from(r"C:\Program Files\Tono\uninstall.exe"),
                String::new()
            ))
        );
        assert_eq!(
            split_uninstall_command(r#""C:\Program Files\Tono\uninstall.exe" /S"#),
            Some((
                PathBuf::from(r"C:\Program Files\Tono\uninstall.exe"),
                "/S".into()
            ))
        );
        assert_eq!(
            split_uninstall_command(r"C:\Tono\uninstall.exe --quiet"),
            Some((PathBuf::from(r"C:\Tono\uninstall.exe"), "--quiet".into()))
        );
        assert_eq!(split_uninstall_command(""), None);
        assert_eq!(split_uninstall_command("msiexec /x {1234}"), None);
        assert_eq!(
            split_uninstall_command(r#""C:\Program Files\Tono\..\evil.exe""#),
            None
        );
    }

    #[test]
    fn classifies_committed_inflight_and_pending_update_ledgers() {
        assert_eq!(
            inspect_update_state(None, false, false, |_, _| false),
            TonoUpdate::None
        );
        assert!(matches!(
            inspect_update_state(None, true, false, |_, _| false),
            TonoUpdate::InFlight {
                executor_running: true,
                ..
            }
        ));

        let committed = br#"{"consumed_sequence":74,"generation":92,"attempt":{"receipt":{"phase":"committed"},"execution":"Replaced","executor":null},"manual_installer":null}"#;
        assert_eq!(
            inspect_update_state(Some(committed), false, true, |_, _| false),
            TonoUpdate::None
        );

        let live_exec = br#"{"consumed_sequence":74,"generation":91,"attempt":{"receipt":{"phase":"installationAuthorized"},"execution":"Consumed","executor":{"pid":4200,"started_at":999}},"manual_installer":null}"#;
        assert_eq!(
            inspect_update_state(Some(live_exec), false, false, |pid, at| {
                pid == 4200 && at == 999
            }),
            TonoUpdate::InFlight {
                phase: Some("installationAuthorized".into()),
                execution: Some("Consumed".into()),
                executor_running: true,
            }
        );

        // Same record once PID 4200 has exited or been recycled with another start time: pending.
        assert_eq!(
            inspect_update_state(Some(live_exec), false, true, |_, _| false),
            TonoUpdate::Pending {
                phase: Some("installationAuthorized".into()),
                execution: Some("Consumed".into()),
                blocked_reason: None,
            }
        );

        // Corrupt state.json fails closed as pending rather than clean.
        assert_eq!(
            inspect_update_state(Some(b"{truncated"), false, false, |_, _| false),
            TonoUpdate::Pending {
                phase: Some("unreadable".into()),
                execution: None,
                blocked_reason: None,
            }
        );
    }
}
