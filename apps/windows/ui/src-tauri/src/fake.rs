//! A stand-in for SegueService and SegueRelease until they exist. It serves
//! the same line-framed envelopes on an in-process pipe and builds every reply
//! from the macOS fixtures, changing only what is Windows-specific (the WinTun
//! adapter name) or what a scenario needs.
//!
//! Scenarios (`SEGUE_FAKE_PIPE=<name>`): `off`, `connected`, `guard`,
//! `kernel_failed`, `degraded`, `not_installed`, `unauthorized`, `version`,
//! `wedged` (the service never answers, so Restore goes to the release pipe),
//! and `refuse:<code>` (the service refuses the verb that code belongs to:
//! `bundle_*` refuses `install_bundle`, `exit_*` refuses `select_exit`, any
//! other code refuses `arm`).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::time::Instant;

use crate::pipe::{PipeError, RELEASE_PIPE};
use crate::protocol::{
    ai_layer, fixtures, release, DiagnosticsFile, DiagnosticsPayload, DisarmReason, Envelope,
    HelperStatus, KernelReport, Kind, ProcessReport, ProtocolError, StatusEvidence,
    TonoProxyStatus, TonoStatus, TonoUpdateStatus, KERNEL_FAILED,
};

/// How long an arm stays in the reconnecting fixture before it connects.
pub const CONNECT_DELAY: Duration = Duration::from_millis(1500);
/// The adapter name the Windows kernel will create, in place of `utun4`.
const WINTUN: &str = "Segue";
const WINTUN_LUID: u64 = 0x0006_0000_0100_0000;
/// `exits` in `status-connected.json`.
const FIXTURE_EXITS: [&str; 2] = ["la", "ny"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Scenario {
    Off,
    Connected,
    Guard,
    KernelFailed,
    Degraded,
    NotInstalled,
    Unauthorized,
    VersionMismatch,
    Wedged,
    TonoUpdating,
    TonoRefused(String),
    Refuse(String),
}

impl Scenario {
    fn parse(name: &str) -> Self {
        let base = name.split(',').next().unwrap_or(name).trim();
        match base {
            "connected" => Self::Connected,
            "guard" => Self::Guard,
            "kernel_failed" => Self::KernelFailed,
            "degraded" => Self::Degraded,
            "not_installed" => Self::NotInstalled,
            "unauthorized" => Self::Unauthorized,
            "version" => Self::VersionMismatch,
            "wedged" => Self::Wedged,
            "tono_updating" => Self::TonoUpdating,
            other => {
                if let Some(reason) = other.strip_prefix("tono_refused:") {
                    Self::TonoRefused(reason.to_owned())
                } else {
                    other
                        .strip_prefix("refuse:")
                        .map_or(Self::Off, |code| Self::Refuse(code.to_owned()))
                }
            }
        }
    }
}

struct State {
    scenario: Scenario,
    tono: Option<TonoStatus>,
    generation: u64,
    connecting_until: Option<Instant>,
    /// Set by `select_exit`; `None` keeps the fixture's choice.
    exit_choice: Option<String>,
    bundles: u32,
}

pub struct FakeService {
    state: Mutex<State>,
}

impl FakeService {
    pub fn new(scenario: &str) -> Self {
        let parsed = Scenario::parse(scenario);
        let mut tono = TonoStatus::default();
        let mut has_tono = false;
        if parsed == Scenario::TonoUpdating {
            has_tono = true;
            tono.tono_service = "running".into();
            tono.update = TonoUpdateStatus {
                state: "in_flight".into(),
                phase: Some("installationAuthorized".into()),
                execution: Some("Consumed".into()),
            };
            tono.app_uninstallable = true;
            tono.state_dir_present = true;
        }
        for token in scenario.split(',') {
            match token.trim() {
                "tono_installed" => {
                    has_tono = true;
                    tono.app_uninstallable = true;
                    tono.state_dir_present = true;
                }
                "tono_dns_leftover" => {
                    has_tono = true;
                    tono.state_dir_present = true;
                    tono.captured_dns_files = vec!["protected-dns.json".into()];
                }
                "dead_proxy" => {
                    has_tono = true;
                    tono.proxy = TonoProxyStatus {
                        state: "dead".into(),
                        server: Some("127.0.0.1:7890".into()),
                    };
                }
                _ => {}
            }
        }
        Self {
            state: Mutex::new(State {
                scenario: parsed,
                tono: has_tono.then_some(tono),
                generation: 4,
                connecting_until: None,
                exit_choice: None,
                bundles: 0,
            }),
        }
    }

    /// How many `install_bundle` requests were accepted.
    #[cfg(test)]
    pub fn bundles(&self) -> u32 {
        self.state().bundles
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("fake service state")
    }

    /// Opens one connection. A missing service fails here, as opening a pipe
    /// that does not exist fails on Windows.
    pub fn open(self: &Arc<Self>, pipe: &str) -> Result<DuplexStream, PipeError> {
        if pipe != RELEASE_PIPE && self.state().scenario == Scenario::NotInstalled {
            return Err(PipeError::NotInstalled);
        }
        let (client, server) = duplex(64 * 1024);
        let service = Arc::clone(self);
        let release = pipe == RELEASE_PIPE;
        tokio::spawn(async move { service.serve(release, server).await });
        Ok(client)
    }

    async fn serve(&self, release: bool, stream: DuplexStream) {
        let mut stream = BufReader::new(stream);
        let mut line = Vec::new();
        if stream.read_until(b'\n', &mut line).await.is_err() {
            return;
        }
        let mut reply = if release {
            self.restore()
        } else if self.state().scenario == Scenario::Wedged {
            // Hold the connection open without answering until the app
            // gives up and drops it.
            let _ = stream.read_until(b'\n', &mut line).await;
            return;
        } else {
            self.handle(line.strip_suffix(b"\n").unwrap_or(&line))
        };
        reply.push(b'\n');
        let _ = stream.get_mut().write_all(&reply).await;
    }

    fn handle(&self, line: &[u8]) -> Vec<u8> {
        let mut state = self.state();
        match state.scenario {
            Scenario::Unauthorized => {
                return Envelope::failure("unauthorized", "caller failed the publisher check")
                    .encode()
            }
            Scenario::VersionMismatch => {
                return fixtures::HELPER_VERSION_2.trim().as_bytes().to_vec();
            }
            _ => {}
        }
        let request = match Envelope::decode(line) {
            Ok(request) => request,
            Err(ProtocolError::UnsupportedVersion(_)) => {
                return Envelope::failure("unsupported_version", "version").encode()
            }
            Err(ProtocolError::Malformed) => {
                return Envelope::failure("malformed", "malformed").encode()
            }
        };
        let refusal = match &state.scenario {
            Scenario::Refuse(code) => Some(code.clone()),
            _ => None,
        };
        let refuses = |prefix: Option<&str>| {
            refusal.as_deref().filter(|code| match prefix {
                Some(prefix) => code.starts_with(prefix),
                None => !code.starts_with("bundle_") && !code.starts_with("exit_"),
            })
        };
        match request.kind {
            Kind::StatusRead | Kind::StatusWait => {}
            Kind::DiagnosticsRead => {
                return Envelope::diagnostics(state.diagnostics()).encode();
            }
            Kind::Arm if request.arm.is_some() => {
                match &state.scenario {
                    Scenario::TonoUpdating => {
                        return Envelope::failure(
                            "tono_active",
                            "tono_update_in_flight: Tono update in flight (Consumed)",
                        )
                        .encode();
                    }
                    Scenario::TonoRefused(reason) => {
                        return Envelope::failure(
                            "tono_active",
                            &format!("tono_refused: {reason}"),
                        )
                        .encode();
                    }
                    _ => {}
                }
                if let Some(code) = refuses(None) {
                    return Envelope::failure(code, "refused by the fake service").encode();
                }
                let generation = request.arm.map_or(0, |a| a.generation);
                if generation < state.generation
                    || (generation == state.generation && !state.is_armed())
                {
                    return Envelope::failure("stale_generation", "stale generation").encode();
                }
                if generation > state.generation {
                    state.generation = generation;
                    state.scenario = Scenario::Connected;
                    state.connecting_until = Some(Instant::now() + CONNECT_DELAY);
                }
            }
            Kind::Disarm if request.disarm.is_some() => {
                let disarm = request.disarm.unwrap();
                if disarm.intent == DisarmReason::Quit {
                    return Envelope::failure(
                        "disarm_reason_refused",
                        "quit does not release the AI lock",
                    )
                    .encode();
                }
                if disarm.generation < state.generation
                    || (disarm.generation == state.generation && state.is_armed())
                {
                    return Envelope::failure("stale_generation", "stale generation").encode();
                }
                state.generation = disarm.generation;
                if refusal.is_none()
                    && !matches!(
                        state.scenario,
                        Scenario::TonoUpdating | Scenario::TonoRefused(_)
                    )
                {
                    state.scenario = Scenario::Off;
                }
                state.connecting_until = None;
            }
            Kind::InstallBundle => {
                if let Some(code) = refuses(Some("bundle_")) {
                    return Envelope::failure(code, "refused by the fake service").encode();
                }
                state.bundles += 1;
            }
            Kind::SelectExit => {
                let exit = request
                    .select_exit
                    .as_ref()
                    .and_then(|body| body["exit"].as_str())
                    .unwrap_or_default()
                    .to_owned();
                if let Some(code) = refuses(Some("exit_")) {
                    return Envelope::failure(code, "refused by the fake service").encode();
                }
                if exit != "auto" && !FIXTURE_EXITS.contains(&exit.as_str()) {
                    return Envelope::failure("exit_invalid", "invalid exit name").encode();
                }
                if state.scenario != Scenario::Connected {
                    return Envelope::failure("exit_select_failed", "no kernel").encode();
                }
                state.exit_choice = Some(exit);
            }
            _ => return Envelope::failure("malformed", "unexpected verb").encode(),
        }
        Envelope::status(state.status()).encode()
    }

    /// SegueRelease kills the service's job and clears what it wrote; SCM
    /// then restarts the service, which comes back disarmed.
    fn restore(&self) -> Vec<u8> {
        let mut state = self.state();
        state.scenario = Scenario::Off;
        state.connecting_until = None;
        state.generation += 1;
        release::Envelope::report(release::Report {
            outcome: release::RESTORED.into(),
            failures: Vec::new(),
        })
        .encode()
    }
}

impl State {
    fn is_armed(&self) -> bool {
        matches!(
            self.scenario,
            Scenario::Connected | Scenario::Guard | Scenario::KernelFailed | Scenario::Degraded
        )
    }

    fn status(&self) -> HelperStatus {
        let mut status = Envelope::decode(fixtures::HELPER_STATUS.as_bytes())
            .ok()
            .and_then(|reply| reply.status)
            .expect("helper-status.json is a status reply");
        status.generation = self.generation;
        status.tun_interface = None;
        status.anchor_loaded = None;
        status.resolver_files = None;
        status.filters_exact = Some(true);
        status.names_held = Some(true);
        status.tun_luid = Some(WINTUN_LUID);
        status.helper = Some(ProcessReport {
            state: "running".into(),
        });
        status.kernel = Some(kernel("running", Some(4242), None, None));
        let held_on_guard = |status: &mut HelperStatus| {
            status.tun_luid = None;
            status.ai_layer = Some(ai_layer::GUARD.into());
            status.dns_mode = Some(ai_layer::GUARD.into());
        };
        match &self.scenario {
            Scenario::Connected if self.connecting_until.is_some_and(|t| Instant::now() < t) => {
                held_on_guard(&mut status);
                status.kernel_status_json = Some(fixtures::KERNEL_RECONNECTING.into());
            }
            Scenario::Connected => {
                status.ai_layer = Some(ai_layer::TUNNEL.into());
                status.dns_mode = Some(ai_layer::KERNEL.into());
                status.kernel_status_json =
                    Some(connected_kernel_json(self.exit_choice.as_deref()));
            }
            Scenario::Guard => {
                held_on_guard(&mut status);
                status.kernel = Some(kernel("stopped", None, Some("watchdog"), None));
                status.last_error = Some("kernel_reconnect_timeout".into());
            }
            Scenario::KernelFailed => {
                held_on_guard(&mut status);
                status.kernel = Some(kernel(
                    KERNEL_FAILED,
                    None,
                    Some("exit code 1"),
                    Some("segue-kernel: wintun: create adapter failed (os error 5)"),
                ));
                status.last_error = Some(KERNEL_FAILED.into());
            }
            Scenario::Degraded => {
                held_on_guard(&mut status);
                status.held = false;
                status.names_held = Some(false);
                status.ai_layer = Some(ai_layer::DEGRADED.into());
                status.last_error = Some("dns_readback_mismatch".into());
            }
            _ => {
                status.armed = false;
                status.held = false;
                status.tun_luid = None;
                status.evidence = StatusEvidence {
                    tcp_proof_ms: None,
                    dns_readback: false,
                };
                status.ai_layer = Some(ai_layer::SYSTEM.into());
                status.dns_mode = Some(ai_layer::SYSTEM.into());
                status.kernel = Some(kernel("stopped", None, None, None));
            }
        }
        status.tono = self.tono.clone();
        status
    }

    fn diagnostics(&self) -> DiagnosticsPayload {
        let mut last_failures = Vec::new();
        if matches!(
            self.scenario,
            Scenario::KernelFailed | Scenario::Degraded | Scenario::Guard | Scenario::Refuse(_)
        ) {
            last_failures.push(DiagnosticsFile {
                name: "service.last-failure.json".into(),
                body: r#"{"daemon":"service","stage":"kernel_run","reason":"kernel_failed","at":1700000000}"#.into(),
            });
        }
        let logs = vec![
            DiagnosticsFile {
                name: "service.stderr.log".into(),
                body: "SegueService: fixture pipe ready\n".into(),
            },
            DiagnosticsFile {
                name: "kernel.stderr.log".into(),
                body: "segue-kernel: wintun: create adapter failed (os error 5)\n".into(),
            },
        ];
        DiagnosticsPayload {
            service_version: env!("CARGO_PKG_VERSION").into(),
            installed_build: Some("dev".into()),
            last_failures,
            logs,
        }
    }
}

fn kernel(
    state: &str,
    pid: Option<u32>,
    last_exit: Option<&str>,
    stderr: Option<&str>,
) -> KernelReport {
    KernelReport {
        state: state.into(),
        pid,
        last_exit: last_exit.map(Into::into),
        last_stderr: stderr.map(Into::into),
    }
}

/// `status-connected.json` on the WinTun adapter. Its `control_refused`
/// entry is cleared so the default connected state has no relay warning. A
/// chosen exit becomes the current one; `auto` keeps the fixture's `ny`.
fn connected_kernel_json(choice: Option<&str>) -> String {
    let mut kernel: Value =
        serde_json::from_str(fixtures::KERNEL_CONNECTED).expect("status-connected.json");
    kernel["control_refused"] = Value::Array(Vec::new());
    kernel["tun"]["interface"] = Value::String(WINTUN.into());
    if let Some(choice) = choice {
        kernel["exit_choice"] = Value::String(choice.into());
        if choice != "auto" {
            kernel["current_exit"] = Value::String(choice.into());
        }
    }
    kernel.to_string()
}
