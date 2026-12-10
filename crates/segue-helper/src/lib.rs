//! Portable core of Segue's privileged helper.
//!
//! The Windows service (`apps/windows/service`) links this crate and does the
//! OS work around it: BFE and `Fwpm*` calls, registry writes, the pipe, the
//! kernel process. Everything here is plain data and file I/O, so it builds
//! and tests on any host. The macOS helper in `apps/macos` is the contract
//! (same intent file, same refusal codes, same last-failure format), not the
//! source: nothing here is ported from it.
//!
//! - [`intent`]: the intent file and the generation fence (rule 1).
//! - [`helper`]: the state a starting service converges from (rule 2), the
//!   status it reads from the machine on every request (rule 4), and the
//!   kernel reconnect watchdog.
//! - [`wfp`]: the filter set that holds AI CIDRs, its install plan, and the
//!   exact-set check behind `held`.
//! - [`nrpt`]: the NRPT rules that hold AI names, and their read-back.
//! - [`last_failure`]: the per-daemon last-failure file (rule 5).
//! - [`refusal`]: the wire refusal codes (rule 6).
//! - [`ai_list`]: the AI destination list both layers render from.
//! - [`conflict`]: other VPNs and proxies in Segue's way, by what they do.

#![forbid(unsafe_code)]

pub mod ai_list;
pub mod conflict;
pub mod guid;
pub mod helper;
pub mod intent;
pub mod last_failure;
pub mod nrpt;
pub mod redact;
pub mod refusal;
pub mod wfp;

pub use ai_list::{AiListError, AiLockList, Cidr, CidrError};
pub use conflict::Conflict;
pub use guid::Guid;
pub use helper::{
    AiLayer, Desired, DnsMode, HelperCore, KernelState, KernelWant, LayerStatus, Observation,
    ReconnectWatchdog, WAIT_DEADLINE_MS,
};
pub use intent::{
    fence, ArmIntent, ArmRequest, DisarmReason, DisarmRequest, Fence, IntentError, IntentStore,
    StoredIntent, INTENT_FILE_NAME,
};
pub use last_failure::{FailureReason, FailureStage, LastFailure, LastFailureStore};
pub use nrpt::{DnsTarget, NrptCheck, NrptPlan, NrptRule, ObservedNrptRule, RegValue};
pub use redact::redact;
pub use refusal::{RefusalCode, StatusError};
pub use wfp::{
    Action, Condition, FilterSpec, Layer, Lifetime, TunnelIdentity, WfpMismatch, WfpPlan,
};
