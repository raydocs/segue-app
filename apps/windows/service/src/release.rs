//! Restore network: `SegueRelease`'s one verb.
//!
//! It works without `SegueService`'s help, and when that service is wedged.
//! Order:
//!
//! 1. Clear intent first. If the main service has to be killed, SCM recovery
//!    restarts it within 5 s, and a restarted service converges from the file:
//!    clear intent means it removes rather than re-adds.
//! 2. Stop `SegueService` (SCM stop, then terminate its process) and end the
//!    kernel's job, so nothing re-adds a filter or keeps the tunnel's routes.
//! 3. Delete every WFP object under Segue's provider, then every NRPT key
//!    with Segue's prefix (the user asked for the network back, so CIDRs and
//!    names go together, as on the Mac), and flush the resolver cache.
//! 4. Start `SegueService` again so the app can reach it.
//!
//! The reply is a read-back of the machine, not a receipt: `restored` only
//! when every step proved itself and nothing of Segue's is left. Running it
//! twice finishes what the first run could not; on a clean machine it writes
//! nothing. Same report keys as the macOS release daemon.

use serde::Serialize;

use segue_helper::last_failure::FailureReason;
use segue_helper::nrpt::is_segue_key;
use segue_helper::wfp;
use segue_helper::{
    DisarmReason, DisarmRequest, DnsMode, FailureStage, HelperCore, LastFailureStore,
};

use crate::machine::Machine;
use crate::paths::Paths;

/// The OS side of step 2 and 4.
pub trait ServiceControl {
    /// true when `SegueService` is not running afterwards.
    fn stop_service(&mut self) -> bool;
    /// true when no kernel process is left.
    fn stop_kernel(&mut self) -> bool;
    /// Best effort.
    fn start_service(&mut self);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseReport {
    /// Any filter, or the provider, of Segue's is still in BFE.
    pub anchor_loaded: bool,
    /// NRPT keys deleted by this run.
    pub resolver_files_removed: Vec<String>,
    /// Segue NRPT keys still present.
    pub resolver_files_remaining: Vec<String>,
    /// macOS restores per-service DNS; Windows never writes it (rule 3).
    pub dns_restored_services: Vec<String>,
    pub dns_missing_services: Vec<String>,
    pub dns_mode: DnsMode,
    pub intent_cleared: bool,
    /// No DNS snapshot exists on Windows.
    pub snapshot_cleared: bool,
    pub failures: Vec<String>,
    /// `restored` or `partial`.
    pub outcome: &'static str,
    // Windows.
    pub filters_remaining: usize,
}

pub struct Restorer<M: Machine, C: ServiceControl> {
    paths: Paths,
    machine: M,
    services: C,
}

impl<M: Machine, C: ServiceControl> Restorer<M, C> {
    pub fn new(paths: Paths, machine: M, services: C) -> Self {
        Self {
            paths,
            machine,
            services,
        }
    }

    pub fn restore(&mut self) -> ReleaseReport {
        let mut failures: Vec<String> = Vec::new();
        let mut intent_cleared = self.clear_intent();
        if !intent_cleared {
            failures.push(FailureReason::IntentWriteFailed.as_str().into());
        }
        if !self.services.stop_service() {
            failures.push(FailureReason::ServiceStopFailed.as_str().into());
        }
        if !self.services.stop_kernel() {
            failures.push(FailureReason::KernelStopFailed.as_str().into());
        }

        match self.machine.wfp_read() {
            Ok(state) => {
                let mut plan = wfp::plan(&[], &state.filters);
                plan.remove_provider = state.provider;
                if !plan.is_empty() && self.machine.wfp_apply(&plan).is_err() {
                    failures.push(FailureReason::WfpRemoveFailed.as_str().into());
                }
            }
            Err(_) => failures.push(FailureReason::IoFailed.as_str().into()),
        }

        let mut removed = Vec::new();
        match self.machine.nrpt_read() {
            Ok(state) => {
                for rule in state.local.iter().filter(|r| is_segue_key(&r.key)) {
                    match self.machine.nrpt_delete(&rule.key) {
                        Ok(()) => removed.push(rule.key.clone()),
                        Err(_) => failures.push(format!(
                            "{}:{}",
                            FailureReason::NrptRemoveFailed.as_str(),
                            rule.key
                        )),
                    }
                }
            }
            Err(_) => failures.push(FailureReason::IoFailed.as_str().into()),
        }
        let _ = self.machine.flush_resolver_cache();

        // Read-back.
        let (filters_remaining, provider) = match self.machine.wfp_read() {
            Ok(state) => (state.filters.len(), state.provider),
            Err(_) => {
                failures.push(FailureReason::IoFailed.as_str().into());
                (0, true)
            }
        };
        let remaining: Vec<String> = match self.machine.nrpt_read() {
            Ok(state) => state
                .local
                .into_iter()
                .map(|r| r.key)
                .filter(|k| is_segue_key(k))
                .collect(),
            Err(_) => {
                failures.push(FailureReason::IoFailed.as_str().into());
                vec!["unreadable".into()]
            }
        };
        intent_cleared &= self.intent_is_clear();
        self.services.start_service();

        let anchor_loaded = filters_remaining > 0 || provider;
        let restored =
            failures.is_empty() && !anchor_loaded && remaining.is_empty() && intent_cleared;
        failures.dedup();
        if let Some(first) = failures.first() {
            self.paths
                .failures(LastFailureStore::RELEASE_DAEMON)
                .record(
                    FailureStage::Restore,
                    FailureReason::from_release_step(first),
                );
        }
        removed.sort();
        ReleaseReport {
            anchor_loaded,
            resolver_files_removed: removed,
            dns_mode: if remaining.is_empty() {
                DnsMode::System
            } else {
                DnsMode::Guard
            },
            resolver_files_remaining: remaining,
            dns_restored_services: Vec::new(),
            dns_missing_services: Vec::new(),
            intent_cleared,
            snapshot_cleared: true,
            failures,
            outcome: if restored { "restored" } else { "partial" },
            filters_remaining,
        }
    }

    /// Restore network is a user action, so it may clear intent: a disarm
    /// one generation past the stored one, through the same fence as the
    /// pipe. A clear or unreadable file is left as it is.
    fn clear_intent(&self) -> bool {
        let mut core = HelperCore::start(
            self.paths.intent_store(),
            self.paths.failures(LastFailureStore::RELEASE_DAEMON),
        );
        let stored = core.intent().clone();
        if !stored.armed {
            return true;
        }
        core.disarm(DisarmRequest {
            generation: stored.generation.saturating_add(1),
            intent: DisarmReason::UserDisconnect,
        })
        .is_ok()
    }

    /// What a starting service would read: missing or unreadable is clear.
    fn intent_is_clear(&self) -> bool {
        !matches!(self.paths.intent_store().load(), Ok(Some(i)) if i.armed)
    }
}
