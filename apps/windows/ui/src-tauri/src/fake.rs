//! A stand-in for SegueService and SegueRelease until they exist. It serves
//! the same line-framed envelopes on an in-process pipe and builds every reply
//! from the macOS fixtures, changing only what is Windows-specific (the WinTun
//! adapter name) or what a scenario needs.
//!
//! Scenarios (`SEGUE_FAKE_PIPE=<name>`): `off`, `connected`, `guard`,
//! `kernel_failed`, `degraded`, `not_installed`, `unauthorized`, `version`,
//! `wedged` (the service never answers, so Restore goes to the release pipe),
//! and `refuse:<code>` (the service refuses `arm` with that code).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::time::Instant;

use crate::pipe::{PipeError, RELEASE_PIPE};
use crate::protocol::{
    ai_layer, fixtures, release, DisarmReason, Envelope, HelperStatus, KernelReport, Kind,
    ProcessReport, ProtocolError, StatusEvidence, KERNEL_FAILED,
};

/// How long an arm stays in the reconnecting fixture before it connects.
pub const CONNECT_DELAY: Duration = Duration::from_millis(1500);
/// The adapter name the Windows kernel will create, in place of `utun4`.
const WINTUN: &str = "Segue";
const WINTUN_LUID: u64 = 0x0006_0000_0100_0000;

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
    Refuse(String),
}

impl Scenario {
    fn parse(name: &str) -> Self {
        match name {
            "connected" => Self::Connected,
            "guard" => Self::Guard,
            "kernel_failed" => Self::KernelFailed,
            "degraded" => Self::Degraded,
            "not_installed" => Self::NotInstalled,
            "unauthorized" => Self::Unauthorized,
            "version" => Self::VersionMismatch,
            "wedged" => Self::Wedged,
            other => other
                .strip_prefix("refuse:")
                .map_or(Self::Off, |code| Self::Refuse(code.to_owned())),
        }
    }
}

struct State {
    scenario: Scenario,
    generation: u64,
    connecting_until: Option<Instant>,
}

pub struct FakeService {
    state: Mutex<State>,
}

impl FakeService {
    pub fn new(scenario: &str) -> Self {
        Self {
            state: Mutex::new(State {
                scenario: Scenario::parse(scenario),
                generation: 4,
                connecting_until: None,
            }),
        }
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
        match (request.kind, request.arm, request.disarm) {
            (Kind::StatusRead, _, _) => {}
            (Kind::Arm, Some(arm), _) => {
                if let Scenario::Refuse(code) = &state.scenario {
                    return Envelope::failure(code, "refused by the fake service").encode();
                }
                if arm.generation < state.generation
                    || (arm.generation == state.generation && !state.is_armed())
                {
                    return Envelope::failure("stale_generation", "stale generation").encode();
                }
                if arm.generation > state.generation {
                    state.generation = arm.generation;
                    state.scenario = Scenario::Connected;
                    state.connecting_until = Some(Instant::now() + CONNECT_DELAY);
                }
            }
            (Kind::Disarm, _, Some(disarm)) => {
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
                if !matches!(state.scenario, Scenario::Refuse(_)) {
                    state.scenario = Scenario::Off;
                }
                state.connecting_until = None;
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
                status.kernel_status_json = Some(connected_kernel_json());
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
        status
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
/// entry is cleared so the default connected state has no relay warning.
fn connected_kernel_json() -> String {
    let mut kernel: Value =
        serde_json::from_str(fixtures::KERNEL_CONNECTED).expect("status-connected.json");
    kernel["control_refused"] = Value::Array(Vec::new());
    kernel["tun"]["interface"] = Value::String(WINTUN.into());
    kernel.to_string()
}
