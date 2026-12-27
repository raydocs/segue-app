//! `SegueService`'s state: the intent (through `segue-helper`'s
//! [`HelperCore`]), the kernel supervisor, and the machine it converges.
//!
//! Every request ends in [`Service::converge`], which reads the machine,
//! applies what the intent asks for, reads the machine again, and answers
//! with that read-back (rule 4). A watchdog tick converges when something it
//! can see without enumerating WFP or NRPT has moved, and otherwise every
//! [`DRIFT_REPAIR_MS`]. Order:
//!
//! - Armed: WFP, then NRPT, then the guard, then the kernel. The tunnel
//!   permit and the kernel DNS target appear only after the kernel has
//!   published a LUID that matches the live adapter and reports connected.
//! - Clear: delete Segue's NRPT rules and read them back; only when none is
//!   left, delete Segue's WFP objects; flush the resolver cache; stop the
//!   guard and the kernel. Names are released before CIDRs.
//!
//! Only [`HelperCore::arm`] and [`HelperCore::disarm`], called from a pipe
//! request, change intent (rule 1). The watchdog, a kernel crash, a bundle
//! install and a service start do not. Nothing here reads update state
//! (rule 8).

use std::fs;

use sha2::{Digest, Sha256};

use segue_helper::conflict::nrpt_conflicts;
use segue_helper::last_failure::{FailureReason, FailureStage};
use segue_helper::nrpt::is_segue_key;
use segue_helper::wfp;
use segue_helper::{
    AiLayer, AiLockList, ArmRequest, Conflict, Desired, DisarmRequest, HelperCore, KernelState,
    KernelWant, LastFailureStore, Observation, RefusalCode, TunnelIdentity,
};

use crate::bundle::{self, Installed};
use crate::diagnostics;
use crate::kernel::{KernelControl, KernelLauncher, KernelStatus, LaunchRequest};
use crate::machine::Machine;
use crate::paths::Paths;
use crate::protocol::{
    diagnostics_reply, error_reply, status_reply, InstallBundle, ProcessReport, Request,
    StatusBody, StatusEvidence,
};
use crate::supervisor::{Supervisor, TickEvent};

/// How often the service host calls [`Service::tick`].
pub const TICK_MS: u64 = 1_000;

/// How long a network-recovery trigger waits for
/// [`Machine::physical_route_ready`] before it restarts the kernel anyway.
pub const ROUTE_WAIT_MS: u64 = 5_000;

/// How often a tick converges when nothing it watches has moved: the repair
/// of foreign WFP or NRPT edits, as the macOS helper's drift repair.
pub const DRIFT_REPAIR_MS: u64 = 5_000;

/// How long a scan for other programs in Segue's way is reused. An arm
/// always scans again.
pub const CONFLICT_SCAN_MS: u64 = 10_000;

/// What differs between products that run this service: the core it
/// launches, how a bundle for that core is checked and written, and the
/// names it locks. Everything else (intent, generations, the lock, the
/// supervisor, the watchdog) is the same for each.
pub struct Product {
    pub launch: LaunchRequest,
    /// Checks everything before it writes anything, like [`bundle::install`].
    pub install: InstallFn,
    /// The built-in AI list; `None` reads `ai-lock.txt` beside the service.
    pub ai_list: Option<AiLockList>,
}

pub type InstallFn = fn(&Paths, &InstallBundle, u64) -> Result<Installed, bundle::Refusal>;

impl Product {
    /// Segue itself: `segue-kernel` and the signed `/bootstrap` bundle.
    pub fn segue(paths: &Paths) -> Self {
        Self {
            launch: kernel_launch(paths),
            install: bundle::install,
            ai_list: None,
        }
    }
}

pub struct Service<M: Machine> {
    paths: Paths,
    core: HelperCore,
    machine: M,
    supervisor: Supervisor,
    install: InstallFn,
    ai_list: Option<AiLockList>,
    control: Box<dyn KernelControl>,
    allow_dev_verbs: bool,
    /// What the last converging tick saw, when, and its read-back.
    last_tick: Option<(TickSeen, u64, StatusBody)>,
    /// A wake or route change is waiting for a usable route; the deadline
    /// is set on the first tick after it.
    recovery: Option<Option<u64>>,
    /// The last scan for other programs' takeovers: when, for which Segue
    /// adapter, and what it found. `None` scans on the next read-back.
    conflict_scan: Option<(std::time::Instant, Option<u64>, Vec<Conflict>)>,
    /// A bundle write failed halfway: the files may be newer than what the
    /// kernel runs, so the next accepted bundle restarts it.
    bundle_half_written: bool,
}

/// What a tick reads without touching WFP or NRPT. A change converges now.
#[derive(PartialEq, Eq)]
struct TickSeen {
    kernel_alive: bool,
    kernel: Option<(KernelState, Option<u64>)>,
    live_luid: Option<u64>,
    armed: bool,
    generation: u64,
}

/// What one converge saw before it wrote anything.
struct Inputs {
    list: Result<AiLockList, ()>,
    kernel: Option<KernelStatus>,
    tunnel: TunnelIdentity,
}

impl<M: Machine> Service<M> {
    /// A starting service: intent from the file, nothing from a previous
    /// process (rule 2). The host calls [`Service::converge`] once its pipe
    /// is listening.
    pub fn start(
        paths: Paths,
        machine: M,
        launcher: Box<dyn KernelLauncher>,
        control: Box<dyn KernelControl>,
        allow_dev_verbs: bool,
    ) -> Self {
        let product = Product::segue(&paths);
        Self::start_product(paths, product, machine, launcher, control, allow_dev_verbs)
    }

    /// [`Service::start`] for another product.
    pub fn start_product(
        paths: Paths,
        product: Product,
        machine: M,
        launcher: Box<dyn KernelLauncher>,
        control: Box<dyn KernelControl>,
        allow_dev_verbs: bool,
    ) -> Self {
        let core = HelperCore::start(
            paths.intent_store(),
            paths.failures(LastFailureStore::SERVICE_DAEMON),
        );
        let supervisor = Supervisor::new(launcher, product.launch);
        Self {
            paths,
            core,
            machine,
            supervisor,
            install: product.install,
            ai_list: product.ai_list,
            control,
            allow_dev_verbs,
            last_tick: None,
            recovery: None,
            conflict_scan: None,
            bundle_half_written: false,
        }
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// One request line from an authorized caller; the reply line.
    pub fn handle(&mut self, request: Request) -> Vec<u8> {
        let mut kernel_json = None;
        let disarmed = matches!(request, Request::Disarm(_));
        match request {
            Request::Arm(body) => {
                let arm = ArmRequest {
                    generation: body.generation,
                    intent: body.intent,
                };
                if let Err(code) = self.core.arm(arm) {
                    return error_reply(code, "arm refused");
                }
                diagnostics::event(&format!("arm generation {}", body.generation));
                // Name whatever is in the way in this arm's own reply.
                self.conflict_scan = None;
                // A user's connect may start a kernel that settled, failed
                // or was paused.
                self.supervisor.release_settled();
            }
            Request::Disarm(body) => {
                let disarm = DisarmRequest {
                    generation: body.generation,
                    intent: body.intent,
                };
                if let Err(code) = self.core.disarm(disarm) {
                    return error_reply(code, "disarm refused");
                }
                diagnostics::event(&format!("disarm generation {}", body.generation));
            }
            Request::StatusRead | Request::StatusWait(_) => {}
            // The host serves it: it needs the caller's process.
            Request::UpdateRun(_) => {
                return error_reply(RefusalCode::Internal, "update_run is served by the host");
            }
            // Dump bytes depend on the caller's token, so the host serves
            // `include_dumps` itself; this lists dumps without bytes.
            Request::DiagnosticsRead { .. } => {
                return diagnostics_reply(&diagnostics::collect(&self.paths, None));
            }
            Request::KernelPause => {
                if !self.allow_dev_verbs {
                    return error_reply(RefusalCode::DevVerbRefused, "kernel_pause is dev only");
                }
                self.supervisor.pause();
            }
            Request::InstallBundle(body) => {
                let installed = match (self.install)(&self.paths, &body, unix_now()) {
                    Ok(installed) => installed,
                    Err(refusal) => {
                        if refusal.code == RefusalCode::BundleWriteFailed {
                            self.bundle_half_written = true;
                            self.core
                                .failures()
                                .record(FailureStage::BundleInstall, FailureReason::IoFailed);
                        }
                        diagnostics::event(&format!(
                            "install_bundle refused: {}",
                            refusal.code.as_str()
                        ));
                        return error_reply(refusal.code, &refusal.message);
                    }
                };
                // Never a disarm: the layer stays and converges to the new
                // list. A renewed ticket alone goes into the running kernel;
                // anything else, or a kernel that does not take it, restarts
                // it, which cuts every connection.
                let live = installed == Installed::TicketOnly && !self.bundle_half_written;
                self.bundle_half_written = false;
                if !self.core.intent().armed {
                    diagnostics::event("install_bundle accepted");
                } else if live && self.supervisor.is_alive() && self.control.renew_ticket() {
                    diagnostics::event("install_bundle accepted: ticket renewed in place");
                } else {
                    diagnostics::event("install_bundle accepted: kernel restarts");
                    self.supervisor.stop();
                    // One that is down may be down for its old ticket.
                    self.network_may_have_recovered();
                }
            }
            Request::SelectExit(body) => {
                if !valid_exit_name(&body.exit) {
                    return error_reply(RefusalCode::ExitInvalid, "invalid exit name");
                }
                match self.control.select_exit(&body.exit) {
                    Some(json) => kernel_json = Some(json),
                    None => {
                        return error_reply(RefusalCode::ExitSelectFailed, "could not switch exit")
                    }
                }
            }
        }
        let mut status = self.converge();
        if disarmed && status.ai_layer != AiLayer::System {
            return error_reply(
                RefusalCode::ReleaseFailed,
                "intent is clear but the AI layer could not be released yet",
            );
        }
        if kernel_json.is_some() {
            status.kernel_status_json = kernel_json;
        }
        status_reply(&status)
    }

    /// The supervisor and the 12 s reconnect watchdog on every tick, then a
    /// converge when the kernel, the tunnel adapter or the intent moved, the
    /// supervisor or watchdog acted, or [`DRIFT_REPAIR_MS`] passed. Otherwise
    /// it answers with the last converge's read-back.
    pub fn tick(&mut self, now_ms: u64) -> StatusBody {
        let recovered = self.recover_when_routable(now_ms) || self.retry_stopped_kernel(now_ms);
        let mut moved = match self.supervisor.tick(now_ms) {
            TickEvent::Nothing => false,
            TickEvent::BudgetSpent => {
                diagnostics::event("kernel restart budget spent: kernel_failed");
                self.core.kernel_failed();
                true
            }
            TickEvent::Restarted => {
                diagnostics::event(&format!(
                    "kernel exited ({}), restarted",
                    self.last_exit_name()
                ));
                true
            }
            TickEvent::Settled => {
                diagnostics::event(&format!(
                    "kernel exited ({}), not restarted",
                    self.last_exit_name()
                ));
                true
            }
        } || recovered;
        let kernel_alive = self.supervisor.is_alive();
        let mut kernel = None;
        if kernel_alive {
            let status = self.control.status();
            let state = status
                .as_ref()
                .map_or(KernelState::Other, |status| status.state);
            if state == KernelState::Connected {
                self.supervisor.connected();
            } else {
                // As the macOS helper: ask on every tick until connected,
                // or the kernel waits for traffic the watchdog never sees.
                self.control.connect();
            }
            // A timeout makes the desired kernel `Stop`; the converge below
            // stops it. Intent is untouched.
            if self.core.kernel_tick(state, now_ms) {
                diagnostics::event(
                    "kernel reconnecting for 12 s: stopped (kernel_reconnect_timeout)",
                );
                moved = true;
            }
            kernel = status.map(|status| (status.state, status.luid));
        }
        let intent = self.core.intent();
        let seen = TickSeen {
            kernel_alive,
            kernel,
            live_luid: if kernel_alive {
                self.machine.tunnel_luid()
            } else {
                None
            },
            armed: intent.armed,
            generation: intent.generation,
        };
        if let Some((last, at, status)) = &self.last_tick {
            if !moved && *last == seen && now_ms.saturating_sub(*at) < DRIFT_REPAIR_MS {
                return status.clone();
            }
        }
        let status = self.converge();
        self.last_tick = Some((seen, now_ms, status.clone()));
        status
    }

    /// After a wake or a physical default-route change: a kernel that is
    /// down starts again, so nobody has to press Connect. The
    /// next ticks wait up to [`ROUTE_WAIT_MS`] for a usable physical route
    /// first; a kernel started before that fails its own route lookup.
    pub fn network_may_have_recovered(&mut self) {
        self.recovery.get_or_insert(None);
    }

    /// The machine woke from sleep: the running kernel hears it at once
    /// (`POST /v1/wake`), then the usual recovery runs.
    pub fn system_woke(&mut self) {
        self.control.wake();
        self.network_may_have_recovered();
    }

    /// A pending recovery whose route is usable, or whose wait ran out:
    /// a reconnecting kernel gets a fresh window, and a kernel that is down
    /// is wanted again. true when the kernel should start now.
    fn recover_when_routable(&mut self, now_ms: u64) -> bool {
        let Some(pending) = self.recovery else {
            return false;
        };
        let deadline = pending.unwrap_or(now_ms + ROUTE_WAIT_MS);
        self.recovery = Some(Some(deadline));
        let ready = self.machine.physical_route_ready();
        if !ready && now_ms < deadline {
            return false;
        }
        self.recovery = None;
        if !self.core.network_may_have_recovered() {
            return false;
        }
        diagnostics::event(if ready {
            "network recovered: restarting the stopped kernel"
        } else {
            "network may have recovered (no usable route after 5 s): restarting the stopped kernel"
        });
        self.supervisor.forgive_next_crash();
        true
    }

    /// A kernel that is down has waited out its backoff: true when it should
    /// start now. Without a usable physical route it stays due, since
    /// a kernel started then only crashes on its own route lookup.
    fn retry_stopped_kernel(&mut self, now_ms: u64) -> bool {
        if !self.core.retry_due(now_ms) || !self.machine.physical_route_ready() {
            return false;
        }
        if !self.core.retry_kernel() {
            return false;
        }
        diagnostics::event("backoff ended: restarting the stopped kernel");
        self.supervisor.forgive_next_crash();
        true
    }

    /// Service stop: the kernel ends with the service; WFP and NRPT stay
    /// where BFE and the registry keep them.
    pub fn shutdown(&mut self) {
        self.supervisor.stop();
        let _ = self.machine.set_guard(false);
    }

    fn last_exit_name(&self) -> String {
        self.supervisor
            .last_exit()
            .map_or_else(|| "unknown".to_owned(), |exit| exit.state_name())
    }

    pub fn converge(&mut self) -> StatusBody {
        let inputs = self.inputs();
        let armed = self.core.intent().armed;
        let desired = self.desired(&inputs);
        if !armed || inputs.list.is_ok() {
            self.apply_layer(&desired, armed);
        }
        let guard_ok = self.machine.set_guard(armed).is_ok() || !armed;
        match desired.kernel {
            KernelWant::Run if !self.supervisor.wanted() => {
                if self.supervisor.start().is_err() {
                    self.core.kernel_failed();
                    self.core
                        .failures()
                        .record(FailureStage::KernelStart, FailureReason::KernelStartFailed);
                }
            }
            KernelWant::Stop if self.supervisor.wanted() || self.supervisor.is_alive() => {
                self.supervisor.stop();
            }
            _ => {}
        }
        self.status(&inputs, guard_ok)
    }

    fn inputs(&mut self) -> Inputs {
        let alive = self.supervisor.is_alive();
        let kernel = alive.then(|| self.control.status()).flatten();
        let tunnel = TunnelIdentity {
            kernel_alive: alive,
            published_luid: kernel.as_ref().and_then(|k| k.luid),
            live_luid: self.machine.tunnel_luid(),
        };
        Inputs {
            list: self.ai_list(),
            kernel,
            tunnel,
        }
    }

    /// With an unreadable list the desired set is rendered from an empty
    /// list for the status only; it is never applied, so a broken list never
    /// replaces the held one with a narrower set.
    fn desired(&self, inputs: &Inputs) -> Desired {
        let empty = AiLockList::default();
        let list = inputs.list.as_ref().unwrap_or(&empty);
        let connected = inputs
            .kernel
            .as_ref()
            .is_some_and(|k| k.state == KernelState::Connected);
        self.core.desired(list, &inputs.tunnel, connected)
    }

    /// The built-in list next to the binary plus the bundle's extra list.
    fn ai_list(&self) -> Result<AiLockList, ()> {
        let builtin = match &self.ai_list {
            Some(list) => list.clone(),
            None => {
                let text = fs::read_to_string(self.paths.builtin_ai_list()).map_err(|_| ())?;
                AiLockList::parse(&text).map_err(|_| ())?
            }
        };
        let extra = match fs::read_to_string(self.paths.ai_lock_extra()) {
            Ok(text) => AiLockList::parse(&text).map_err(|_| ())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => AiLockList::default(),
            Err(_) => return Err(()),
        };
        Ok(AiLockList::new(
            [builtin.suffixes(), extra.suffixes()].concat(),
            [builtin.cidrs(), extra.cidrs()].concat(),
        ))
    }

    fn apply_layer(&mut self, desired: &Desired, armed: bool) {
        if armed {
            self.apply_wfp(desired);
            if self.apply_nrpt(desired).0 {
                self.flush();
            }
            return;
        }
        let (names_changed, names_released) = self.apply_nrpt(desired);
        // CIDRs go only after the names read back released.
        let cidrs_changed = names_released && self.apply_wfp(desired);
        if names_changed || cidrs_changed {
            self.flush();
        }
    }

    /// true when it wrote something.
    fn apply_wfp(&mut self, desired: &Desired) -> bool {
        let state = match self.machine.wfp_read() {
            Ok(state) => state,
            Err(_) => {
                self.record(FailureReason::WfpInstallFailed);
                return false;
            }
        };
        let mut plan = wfp::plan(&desired.filters, &state.filters);
        plan.remove_provider &= state.provider;
        if plan.is_empty() {
            return false;
        }
        if self.machine.wfp_apply(&plan).is_err() {
            self.record(if desired.filters.is_empty() {
                FailureReason::WfpRemoveFailed
            } else {
                FailureReason::WfpInstallFailed
            });
        }
        true
    }

    /// (wrote something, no Segue rule is left that `desired` does not name).
    fn apply_nrpt(&mut self, desired: &Desired) -> (bool, bool) {
        let Ok(state) = self.machine.nrpt_read() else {
            self.record(FailureReason::IoFailed);
            return (false, false);
        };
        let observed = Observation {
            filter_keys: Default::default(),
            nrpt_local: state.local,
            nrpt_policy_rules: state.policy_rules,
        };
        let plan = self.core.nrpt_check(desired, &observed).plan;
        for rule in &plan.write {
            if self.machine.nrpt_write(rule).is_err() {
                self.record(FailureReason::NrptWriteFailed);
            }
        }
        for key in &plan.delete {
            if self.machine.nrpt_delete(key).is_err() {
                self.record(FailureReason::NrptRemoveFailed);
            }
        }
        let changed = !plan.write.is_empty() || !plan.delete.is_empty();
        let released = self.machine.nrpt_read().is_ok_and(|after| {
            !after.local.iter().any(|rule| {
                is_segue_key(&rule.key)
                    && !desired
                        .nrpt
                        .iter()
                        .any(|r| r.key.eq_ignore_ascii_case(&rule.key))
            })
        });
        (changed, released)
    }

    fn flush(&mut self) {
        let _ = self.machine.flush_resolver_cache();
    }

    fn record(&self, reason: FailureReason) {
        self.core.failures().record(FailureStage::Converge, reason);
    }

    /// The read-back after the writes.
    fn status(&mut self, inputs: &Inputs, guard_ok: bool) -> StatusBody {
        let desired = self.desired(inputs);
        let wfp = self.machine.wfp_read();
        let nrpt = self.machine.nrpt_read();
        let conflicts = self.conflicts(inputs, nrpt.as_ref().ok());
        let provider_left = !self.core.intent().armed && wfp.as_ref().is_ok_and(|s| s.provider);
        let wfp_ok = wfp.is_ok();
        let nrpt_ok = nrpt.is_ok();
        let observed = Observation {
            filter_keys: wfp.map(|s| s.filters).unwrap_or_default(),
            nrpt_local: nrpt.as_ref().map(|s| s.local.clone()).unwrap_or_default(),
            nrpt_policy_rules: nrpt.map(|s| s.policy_rules).unwrap_or_default(),
        };
        let mut layer = self.core.status(&desired, &observed);
        if !wfp_ok || provider_left {
            layer.filters_exact = false;
            layer.held = false;
            layer.ai_layer = AiLayer::Degraded;
            if layer.last_error.is_none() {
                layer.last_error = Some(
                    if !wfp_ok {
                        FailureReason::IoFailed
                    } else {
                        FailureReason::WfpSetMismatch
                    }
                    .as_str()
                    .to_owned(),
                );
            }
        }
        if !nrpt_ok {
            layer.names_held = false;
            layer.held = false;
            layer.ai_layer = AiLayer::Degraded;
            if layer.last_error.is_none() {
                layer.last_error = Some(FailureReason::IoFailed.as_str().to_owned());
            }
        }
        let list_ok = inputs.list.is_ok();
        let mut held = layer.held;
        let mut ai_layer = layer.ai_layer;
        if layer.armed && !(list_ok && guard_ok) {
            held = false;
            ai_layer = AiLayer::Degraded;
        }
        let last_error = if layer.armed && !list_ok {
            Some(FailureReason::AiListInvalid.as_str().to_owned())
        } else if layer.last_error.is_some() {
            layer.last_error
        } else if !guard_ok {
            Some(RefusalCode::GuardPortTaken.as_str().to_owned())
        } else {
            None
        };
        if !guard_ok {
            self.record(FailureReason::GuardPortTaken);
        }
        StatusBody {
            armed: layer.armed,
            generation: layer.generation,
            held,
            rules_digest: rules_digest(&desired),
            evidence: StatusEvidence {
                tcp_proof_ms: None,
                dns_readback: layer.names_held,
            },
            last_error,
            ai_layer,
            helper: ProcessReport {
                state: "running".into(),
            },
            kernel: self.supervisor.report(),
            guard_listening: layer.armed && guard_ok,
            dns_mode: layer.dns_mode,
            ai_list_error: (layer.armed && !list_ok).then(|| "ai_list_invalid".to_owned()),
            kernel_status_json: inputs.kernel.as_ref().map(|k| k.raw.clone()),
            filters_exact: layer.filters_exact,
            names_held: layer.names_held,
            tun_luid: inputs.tunnel.permitted_luid(),
            build: self.paths.build_name(),
            conflicts,
        }
    }

    /// Foreign NRPT rules for locked suffixes, from the table just read,
    /// then the machine's scan, reused for [`CONFLICT_SCAN_MS`].
    fn conflicts(
        &mut self,
        inputs: &Inputs,
        nrpt: Option<&crate::machine::NrptState>,
    ) -> Vec<Conflict> {
        let own = inputs.tunnel.live_luid;
        let fresh = self.conflict_scan.as_ref().is_some_and(|(at, luid, _)| {
            *luid == own && at.elapsed().as_millis() < u128::from(CONFLICT_SCAN_MS)
        });
        if !fresh {
            let found = self.machine.conflicts(own);
            self.conflict_scan = Some((std::time::Instant::now(), own, found));
        }
        let mut conflicts = match (inputs.list.as_ref(), nrpt) {
            (Ok(list), Some(state)) => nrpt_conflicts(list.suffixes(), &state.local),
            _ => Vec::new(),
        };
        if let Some((_, _, found)) = &self.conflict_scan {
            conflicts.extend(found.iter().cloned());
        }
        conflicts
    }
}

/// `segue-kernel.exe run --state-dir <dir> --log <file> <kernel.json>`, with
/// stdout and stderr appended under `logs\` (rule 5).
pub fn kernel_launch(paths: &Paths) -> LaunchRequest {
    let logs = paths.logs_dir();
    LaunchRequest {
        program: paths.kernel_exe(),
        args: vec![
            "run".into(),
            "--state-dir".into(),
            paths.kernel_state_dir().into(),
            "--log".into(),
            logs.join("kernel.log").into(),
            paths.kernel_config().into(),
        ],
        stdout: logs.join("kernel.stdout.log"),
        stderr: logs.join("kernel.stderr.log"),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `auto`, or 1 to 32 of `a-z0-9-`.
pub fn valid_exit_name(name: &str) -> bool {
    name == "auto"
        || ((1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

/// SHA-256 over the filter keys and the NRPT rules the intent asks for.
fn rules_digest(desired: &Desired) -> String {
    let mut hash = Sha256::new();
    for filter in &desired.filters {
        hash.update(filter.key.to_string());
        hash.update(b"\n");
    }
    for rule in &desired.nrpt {
        hash.update(format!("{} {}\n", rule.key, rule.server));
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
