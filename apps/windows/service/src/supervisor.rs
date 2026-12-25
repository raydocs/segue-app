//! Owns one `segue-kernel` child.
//!
//! A crash (listener or tun setup failure, any unknown exit) is restarted up
//! to `limit` times inside `window`; the next crash stays down as
//! `kernel_failed` until [`Supervisor::start`] is called again, by a user's
//! arm or by the service's own retry. A clean exit, bad arguments or a rejected config is not restarted:
//! repeating them cannot help. None of this touches intent; the service
//! reports the failure and keeps the AI layer held on the guard.

use std::collections::VecDeque;
use std::io;

use crate::kernel::{KernelChild, KernelExit, KernelLauncher, LaunchRequest};
use crate::protocol::KernelReport;

pub const RESTART_LIMIT: usize = 10;
pub const RESTART_WINDOW_MS: u64 = 600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Stopped,
    Running,
    /// Paused by the dev verb; not restarted until the next start.
    Paused,
    /// Ended in a way that does not restart.
    Settled(KernelExit),
    /// Restart budget spent, or the launch itself failed.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickEvent {
    Nothing,
    Restarted,
    Settled,
    BudgetSpent,
}

pub struct Supervisor {
    launcher: Box<dyn KernelLauncher>,
    request: LaunchRequest,
    child: Option<Box<dyn KernelChild>>,
    phase: Phase,
    last_exit: Option<KernelExit>,
    /// The service asked for a kernel and has not asked to stop since. A
    /// settled or failed kernel stays wanted, so it is not started again
    /// until the service releases it.
    wanted: bool,
    crashes: VecDeque<u64>,
    limit: usize,
    window_ms: u64,
    /// The next crash is restarted without counting against the budget:
    /// set for a relaunch after network recovery, cleared once the kernel
    /// connects or is stopped.
    forgive_next_crash: bool,
}

impl Supervisor {
    pub fn new(launcher: Box<dyn KernelLauncher>, request: LaunchRequest) -> Self {
        Self::with_budget(launcher, request, RESTART_LIMIT, RESTART_WINDOW_MS)
    }

    pub fn with_budget(
        launcher: Box<dyn KernelLauncher>,
        request: LaunchRequest,
        limit: usize,
        window_ms: u64,
    ) -> Self {
        Self {
            launcher,
            request,
            child: None,
            phase: Phase::Stopped,
            last_exit: None,
            wanted: false,
            crashes: VecDeque::new(),
            limit,
            window_ms,
            forgive_next_crash: false,
        }
    }

    pub fn wanted(&self) -> bool {
        self.wanted
    }

    pub fn is_alive(&self) -> bool {
        self.child.is_some()
    }

    pub fn last_exit(&self) -> Option<KernelExit> {
        self.last_exit
    }

    pub fn failed(&self) -> bool {
        self.phase == Phase::Failed
    }

    /// Starts a kernel unless one runs, with a fresh budget.
    pub fn start(&mut self) -> io::Result<()> {
        self.wanted = true;
        self.crashes.clear();
        if self.child.is_some() {
            return Ok(());
        }
        self.launch()
    }

    fn launch(&mut self) -> io::Result<()> {
        match self.launcher.launch(&self.request) {
            Ok(child) => {
                self.child = Some(child);
                self.phase = Phase::Running;
                Ok(())
            }
            Err(error) => {
                self.phase = Phase::Failed;
                Err(error)
            }
        }
    }

    /// Ends the kernel and stops wanting one. A failed kernel keeps its
    /// `kernel_failed` state for the status.
    pub fn stop(&mut self) {
        self.wanted = false;
        self.forgive_next_crash = false;
        self.kill();
        if self.phase != Phase::Failed {
            self.phase = Phase::Stopped;
        }
    }

    /// The kernel about to start is a relaunch after network recovery: if
    /// it crashes before it connects (the network is often still settling),
    /// restart it without spending the budget.
    pub fn forgive_next_crash(&mut self) {
        self.forgive_next_crash = true;
    }

    /// The kernel reported connected; later crashes count again.
    pub fn connected(&mut self) {
        self.forgive_next_crash = false;
    }

    /// The dev verb: end the kernel but keep wanting it, so it is not started
    /// again until the next arm.
    pub fn pause(&mut self) {
        self.kill();
        self.phase = Phase::Paused;
    }

    /// A user's arm: a settled, paused or failed kernel may be started again.
    pub fn release_settled(&mut self) {
        if self.child.is_none() {
            self.wanted = false;
        }
    }

    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            child.terminate();
        }
    }

    pub fn tick(&mut self, now_ms: u64) -> TickEvent {
        let Some(child) = self.child.as_mut() else {
            return TickEvent::Nothing;
        };
        let Some(code) = child.try_exit() else {
            return TickEvent::Nothing;
        };
        self.child = None;
        let exit = KernelExit::from_code(code);
        self.last_exit = Some(exit);
        if !exit.restarts() {
            self.phase = Phase::Settled(exit);
            return TickEvent::Settled;
        }
        if std::mem::take(&mut self.forgive_next_crash) {
            return match self.launch() {
                Ok(()) => TickEvent::Restarted,
                Err(_) => TickEvent::BudgetSpent,
            };
        }
        while self
            .crashes
            .front()
            .is_some_and(|&at| now_ms.saturating_sub(at) >= self.window_ms)
        {
            self.crashes.pop_front();
        }
        if self.crashes.len() >= self.limit {
            self.phase = Phase::Failed;
            return TickEvent::BudgetSpent;
        }
        self.crashes.push_back(now_ms);
        match self.launch() {
            Ok(()) => TickEvent::Restarted,
            Err(_) => TickEvent::BudgetSpent,
        }
    }

    pub fn report(&self) -> KernelReport {
        let failed = self.phase == Phase::Failed;
        let state = match self.phase {
            Phase::Stopped => "stopped".to_owned(),
            Phase::Running => "running".to_owned(),
            Phase::Paused => "paused".to_owned(),
            Phase::Settled(exit) => exit.state_name(),
            Phase::Failed => "kernel_failed".to_owned(),
        };
        KernelReport {
            state,
            pid: self.child.as_ref().map(|c| c.pid()),
            last_exit: self.last_exit.map(KernelExit::state_name),
            last_stderr: failed
                .then(|| crate::diagnostics::redacted_stderr_tail(&self.request.stderr))
                .flatten(),
        }
    }
}
