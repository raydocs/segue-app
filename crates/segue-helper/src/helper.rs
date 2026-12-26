//! The service's decisions, without the OS calls.
//!
//! [`HelperCore`] owns the in-memory intent and its file, the kernel
//! reconnect watchdog, and the last-failure file. The service asks it what
//! the machine should look like ([`HelperCore::desired`]), applies that with
//! WFP and registry calls, then reads the machine back into an
//! [`Observation`] and asks for the status ([`HelperCore::status`]).
//!
//! - Rule 1: only [`HelperCore::arm`] and [`HelperCore::disarm`] write the
//!   intent file; the watchdog and kernel failures stop the kernel and record
//!   a failure, nothing else. An unreadable file at start is a clear bit in
//!   memory and is never rewritten.
//! - Rule 2: a starting service computes the full desired state from the
//!   intent file alone; nothing is handed over from a previous process.
//! - Rule 4: status is computed from the observation passed in on each call;
//!   nothing here remembers that something was verified.
//! - Rule 8: nothing here reads update state.
//!
//! Apply order. Arm: intent (done by [`HelperCore::arm`]) → WFP → NRPT →
//! kernel. Disarm: intent → delete NRPT rules and read back → delete WFP
//! objects → flush the resolver cache. Names are released before CIDRs.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ai_list::AiLockList;
use crate::guid::Guid;
use crate::intent::{
    fence, ArmRequest, DisarmReason, DisarmRequest, Fence, IntentStore, StoredIntent,
};
use crate::last_failure::{FailureReason, FailureStage, LastFailureStore};
use crate::nrpt::{self, DnsTarget, NrptCheck, NrptRule, ObservedNrptRule};
use crate::refusal::{RefusalCode, StatusError};
use crate::wfp::{self, FilterSpec, TunnelIdentity};

/// How long the kernel may stay in `reconnecting` before the watchdog stops
/// it. Same value as `WAIT_DEADLINE` in segue-core's `killswitch.rs`; change
/// both together.
pub const WAIT_DEADLINE_MS: u64 = 12_000;

/// How long the kernel stays down after each stop in a row before it
/// is started again; the last wait repeats. While a kernel reconnects its
/// tunnel holds the default route, so each attempt can stall ordinary traffic
/// for [`WAIT_DEADLINE_MS`]; the growing wait bounds that cost. The macOS
/// helper carries the same values (`HelperSession.retryDelays`).
pub const RETRY_DELAYS_MS: [u64; 4] = [30_000, 60_000, 120_000, 300_000];

/// How long a kernel must stay connected before the retry waits start over.
/// A path that connects and drops again keeps backing off.
pub const RETRY_RESET_MS: u64 = 60_000;

/// The kernel's carrier state as its control API reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelState {
    Connected,
    Reconnecting,
    /// Anything else, including no answer.
    Other,
}

/// Stops a kernel stuck in `reconnecting`. It has no access to intent.
#[derive(Debug, Clone, Default)]
pub struct ReconnectWatchdog {
    reconnecting_since_ms: Option<u64>,
}

impl ReconnectWatchdog {
    /// true when the kernel must be stopped now. The window starts at the
    /// first `reconnecting` tick and resets on any other state.
    pub fn tick(&mut self, state: KernelState, now_ms: u64) -> bool {
        if state != KernelState::Reconnecting {
            self.reconnecting_since_ms = None;
            return false;
        }
        let since = *self.reconnecting_since_ms.get_or_insert(now_ms);
        let expired = now_ms.saturating_sub(since) >= WAIT_DEADLINE_MS;
        if expired {
            self.reconnecting_since_ms = None;
        }
        expired
    }
}

/// When a kernel that is down, stopped by the watchdog or out of restarts, is
/// started again. It has no access to intent.
#[derive(Debug, Clone, Default)]
struct RetryBackoff {
    stops: usize,
    due_ms: Option<u64>,
    connected_since_ms: Option<u64>,
}

impl RetryBackoff {
    fn stopped(&mut self, now_ms: u64) {
        let delay = RETRY_DELAYS_MS[self.stops.min(RETRY_DELAYS_MS.len() - 1)];
        self.stops = self.stops.saturating_add(1);
        self.due_ms = Some(now_ms.saturating_add(delay));
    }

    fn observe(&mut self, state: KernelState, now_ms: u64) {
        if state != KernelState::Connected {
            self.connected_since_ms = None;
            return;
        }
        let since = *self.connected_since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= RETRY_RESET_MS {
            self.stops = 0;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelWant {
    Run,
    Stop,
}

/// What the machine should hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    pub filters: Vec<FilterSpec>,
    pub nrpt: Vec<NrptRule>,
    pub dns_target: DnsTarget,
    pub kernel: KernelWant,
}

/// What the service read from the machine for this request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observation {
    /// Every filter key enumerated under [`wfp::PROVIDER_KEY`].
    pub filter_keys: BTreeSet<Guid>,
    /// Every rule key in the local NRPT table, Segue's and others'.
    pub nrpt_local: Vec<ObservedNrptRule>,
    /// Rules in the Group Policy NRPT table.
    pub nrpt_policy_rules: usize,
}

impl Observation {
    /// The read-back of a machine that holds exactly `desired`.
    pub fn of(desired: &Desired) -> Self {
        Self {
            filter_keys: desired.filters.iter().map(|f| f.key).collect(),
            nrpt_local: desired.nrpt.iter().map(ObservedNrptRule::of).collect(),
            nrpt_policy_rules: 0,
        }
    }
}

/// `ai_layer` in the status, same strings as macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiLayer {
    /// Held, names on the kernel.
    Tunnel,
    /// Held, names on the guard.
    Guard,
    /// Not what intent asks for: armed and not held, or clear with Segue
    /// objects left behind.
    Degraded,
    /// Clear and nothing of Segue's left.
    System,
}

/// `dns_mode` in the status. Never `system` while armed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    Kernel,
    Guard,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LayerStatus {
    pub armed: bool,
    pub generation: u64,
    pub held: bool,
    pub ai_layer: AiLayer,
    pub dns_mode: DnsMode,
    /// The enumerated filters equal the expected set.
    pub filters_exact: bool,
    pub names_held: bool,
    pub last_error: Option<String>,
}

#[derive(Debug)]
pub struct HelperCore {
    store: IntentStore,
    failures: LastFailureStore,
    intent: StoredIntent,
    watchdog: ReconnectWatchdog,
    retry: RetryBackoff,
    kernel_error: Option<StatusError>,
}

impl HelperCore {
    /// Loads the intent file. A missing file is clear. An unreadable one is
    /// clear in memory only, recorded as `intent_load`/`intent_unreadable`,
    /// and left on disk as it is for diagnostics and for the user's next arm.
    pub fn start(store: IntentStore, failures: LastFailureStore) -> Self {
        let intent = match store.load() {
            Ok(Some(intent)) => intent,
            Ok(None) => StoredIntent::disarmed(),
            Err(_) => {
                failures.record(FailureStage::IntentLoad, FailureReason::IntentUnreadable);
                StoredIntent::disarmed()
            }
        };
        Self {
            store,
            failures,
            intent,
            watchdog: ReconnectWatchdog::default(),
            retry: RetryBackoff::default(),
            kernel_error: None,
        }
    }

    pub fn intent(&self) -> &StoredIntent {
        &self.intent
    }

    pub fn failures(&self) -> &LastFailureStore {
        &self.failures
    }

    /// A user's connect. On success the service converges toward
    /// [`HelperCore::desired`] and starts the kernel.
    pub fn arm(&mut self, request: ArmRequest) -> Result<Fence, RefusalCode> {
        self.remember(StoredIntent {
            armed: true,
            generation: request.generation,
            name: request.intent.as_str().to_owned(),
        })
    }

    /// A user's disconnect or sign-out: the one place intent is cleared.
    /// `quit` is refused, since quitting the app keeps the hold. A refused
    /// request or a failed write releases nothing.
    pub fn disarm(&mut self, request: DisarmRequest) -> Result<Fence, RefusalCode> {
        if request.intent == DisarmReason::Quit {
            return Err(RefusalCode::DisarmReasonRefused);
        }
        self.remember(StoredIntent {
            armed: false,
            generation: request.generation,
            name: request.intent.as_str().to_owned(),
        })
    }

    fn remember(&mut self, next: StoredIntent) -> Result<Fence, RefusalCode> {
        let verdict = fence(&self.intent, &next)?;
        if verdict == Fence::Apply {
            if self.store.save(&next).is_err() {
                self.failures
                    .record(FailureStage::IntentWrite, FailureReason::IntentWriteFailed);
                return Err(RefusalCode::IntentWriteFailed);
            }
            self.intent = next;
        }
        self.kernel_error = None;
        self.watchdog = ReconnectWatchdog::default();
        self.retry = RetryBackoff::default();
        Ok(verdict)
    }

    /// The network may be usable again: the machine woke, or a physical
    /// default route appeared or changed. A kernel still reconnecting gets a
    /// fresh window, since the old one ran through the sleep or the dead
    /// network. true when a kernel that is down may run again (armed
    /// intent); the service converges, which starts it. Intent is untouched.
    pub fn network_may_have_recovered(&mut self) -> bool {
        self.retry = RetryBackoff::default();
        self.restart_down_kernel()
    }

    /// true when a kernel that is down has waited out its backoff
    /// ([`RETRY_DELAYS_MS`]). For one that spent its restart budget the wait
    /// starts at the first call. Never true while intent is clear.
    pub fn retry_due(&mut self, now_ms: u64) -> bool {
        if !self.kernel_down() {
            return false;
        }
        if self.retry.due_ms.is_none() {
            self.retry.stopped(now_ms);
        }
        self.retry.due_ms.is_some_and(|due| now_ms >= due)
    }

    /// Lets the kernel run again. The backoff keeps growing if it goes down
    /// again. true when the service should start the kernel. Intent is
    /// untouched.
    pub fn retry_kernel(&mut self) -> bool {
        self.retry.due_ms = None;
        self.restart_down_kernel()
    }

    /// Intent wants a kernel that the watchdog stopped or that spent its
    /// restart budget.
    fn kernel_down(&self) -> bool {
        self.intent.armed && self.kernel_error.is_some()
    }

    fn restart_down_kernel(&mut self) -> bool {
        self.watchdog = ReconnectWatchdog::default();
        let restart = self.kernel_down();
        if restart {
            self.kernel_error = None;
        }
        restart
    }

    /// Feed the kernel's carrier state. true when the service must stop the
    /// kernel now; it stays stopped until its backoff ends
    /// ([`HelperCore::retry_due`]), the next arm, service start, or
    /// [`HelperCore::network_may_have_recovered`], and the layer converges
    /// to the guard. Intent is untouched.
    pub fn kernel_tick(&mut self, state: KernelState, now_ms: u64) -> bool {
        self.retry.observe(state, now_ms);
        let stop = self.intent.armed && self.watchdog.tick(state, now_ms);
        if stop {
            self.retry.stopped(now_ms);
            self.kernel_error = Some(StatusError::KernelReconnectTimeout);
            self.failures.record(
                FailureStage::Watchdog,
                FailureReason::KernelReconnectTimeout,
            );
        }
        stop
    }

    /// The supervisor spent its restart budget. The kernel stays down until
    /// its backoff ends or the network may have recovered: a kernel started
    /// before the network is up exits at once. Intent is untouched.
    pub fn kernel_failed(&mut self) {
        self.kernel_error = Some(StatusError::KernelFailed);
        self.failures
            .record(FailureStage::KernelRun, FailureReason::KernelFailed);
    }

    /// The machine state the intent asks for. `kernel_connected` is the
    /// kernel control API reporting `connected` on this read.
    pub fn desired(
        &self,
        list: &AiLockList,
        tunnel: &TunnelIdentity,
        kernel_connected: bool,
    ) -> Desired {
        let armed = self.intent.armed;
        let dns_target = if tunnel.permitted_luid().is_some() && kernel_connected {
            DnsTarget::Kernel
        } else {
            DnsTarget::Guard
        };
        Desired {
            filters: wfp::expected_filters(armed, list, tunnel),
            nrpt: nrpt::render(armed, list, dns_target),
            dns_target,
            kernel: if armed && self.kernel_error.is_none() {
                KernelWant::Run
            } else {
                KernelWant::Stop
            },
        }
    }

    /// The name-layer read-back, with the registry writes that would repair it.
    pub fn nrpt_check(&self, desired: &Desired, observed: &Observation) -> NrptCheck {
        nrpt::check(
            &desired.nrpt,
            &observed.nrpt_local,
            observed.nrpt_policy_rules,
        )
    }

    /// Status from this observation only.
    pub fn status(&self, desired: &Desired, observed: &Observation) -> LayerStatus {
        let armed = self.intent.armed;
        let filters_exact = wfp::verify(&desired.filters, &observed.filter_keys).is_ok();
        let names = self.nrpt_check(desired, observed);
        let names_held = names.names_held();
        let held = armed && filters_exact && names_held;
        let (ai_layer, dns_mode) = match (armed, held, desired.dns_target) {
            (true, true, DnsTarget::Kernel) => (AiLayer::Tunnel, DnsMode::Kernel),
            (true, true, DnsTarget::Guard) => (AiLayer::Guard, DnsMode::Guard),
            (true, false, DnsTarget::Kernel) => (AiLayer::Degraded, DnsMode::Kernel),
            (true, false, DnsTarget::Guard) => (AiLayer::Degraded, DnsMode::Guard),
            (false, _, _) if filters_exact && names_held => (AiLayer::System, DnsMode::System),
            (false, _, _) => (AiLayer::Degraded, DnsMode::System),
        };
        let last_error = if let Some(problem) = names.problem {
            Some(problem.as_str())
        } else if !filters_exact {
            Some(FailureReason::WfpSetMismatch.as_str())
        } else if !names_held {
            Some(FailureReason::NrptReadbackMismatch.as_str())
        } else {
            self.kernel_error.map(StatusError::as_str)
        };
        LayerStatus {
            armed,
            generation: self.intent.generation,
            held,
            ai_layer,
            dns_mode,
            filters_exact,
            names_held,
            last_error: last_error.map(str::to_owned),
        }
    }
}
