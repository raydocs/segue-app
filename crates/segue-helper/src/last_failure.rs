//! Last-failure files (rule 5).
//!
//! One file per daemon, `<state_dir>/<daemon>.last-failure.json`, naming the
//! stage and an allowlisted reason code of the daemon's last failure. It is
//! written when the failure happens, since a killed process never reaches an
//! exit path. Both fields are closed sets, so the file cannot carry a path, an
//! OS error text, a ticket or anything else a failing call printed, and the
//! non-admin app may read it into diagnostics. A later success does not erase
//! it; `at` lets a reader compare it with what it sees now.
//!
//! Same JSON shape as the macOS helper. The stage and reason sets are the
//! macOS ones plus the Windows reasons at the end of [`FailureReason`].

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::refusal::codes;

codes!(FailureStage {
    Startup => "startup",
    IntentLoad => "intent_load",
    IntentWrite => "intent_write",
    Converge => "converge",
    KernelStart => "kernel_start",
    KernelRun => "kernel_run",
    Watchdog => "watchdog",
    BundleInstall => "bundle_install",
    Restore => "restore",
});

codes!(FailureReason {
    // macOS, same order. Some name macOS mechanisms (PF, /etc/resolver, the
    // per-service DNS snapshot); they stay so one reader decodes both.
    CommandFailed => "command_failed",
    PfHookRejected => "pf_hook_rejected",
    InvalidInterface => "invalid_interface",
    DnsReadbackMismatch => "dns_readback_mismatch",
    ResolverFileForeign => "resolver_file_foreign",
    GuardPortTaken => "guard_port_taken",
    IoFailed => "io_failed",
    AiListInvalid => "ai_list_invalid",
    KernelStartFailed => "kernel_start_failed",
    KernelFailed => "kernel_failed",
    KernelReconnectTimeout => "kernel_reconnect_timeout",
    IntentUnreadable => "intent_unreadable",
    IntentWriteFailed => "intent_write_failed",
    SocketBindFailed => "socket_bind_failed",
    KernelStopFailed => "kernel_stop_failed",
    AnchorReadFailed => "anchor_read_failed",
    AnchorFlushFailed => "anchor_flush_failed",
    ResolverReadFailed => "resolver_read_failed",
    ResolverRemoveFailed => "resolver_remove_failed",
    DnsSnapshotUnreadable => "dns_snapshot_unreadable",
    DnsCaptureFailed => "dns_capture_failed",
    DnsRestoreFailed => "dns_restore_failed",
    DnsSnapshotRemoveFailed => "dns_snapshot_remove_failed",
    PfReferenceReleaseFailed => "pf_reference_release_failed",
    Unexpected => "unexpected",
    // Windows.
    PipeCreateFailed => "pipe_create_failed",
    WfpInstallFailed => "wfp_install_failed",
    WfpSetMismatch => "wfp_set_mismatch",
    WfpRemoveFailed => "wfp_remove_failed",
    NrptWriteFailed => "nrpt_write_failed",
    NrptReadbackMismatch => "nrpt_readback_mismatch",
    NrptRemoveFailed => "nrpt_remove_failed",
    NrptRuleForeign => "nrpt_rule_foreign",
    NrptOverriddenByPolicy => "nrpt_overridden_by_policy",
    WintunFailed => "wintun_failed",
    TonoActive => "tono_active",
    /// Restore network could not stop `SegueService`, gracefully or by force.
    ServiceStopFailed => "service_stop_failed",
});

impl FailureReason {
    /// The reason for an error code the layer reported. Only the leading word
    /// counts (`io_failed os error 5: Access is denied` → `io_failed`);
    /// anything not on the list is `unexpected`.
    pub fn from_layer_code(code: &str) -> Self {
        Self::head(code, ' ')
    }

    /// A release step label such as `nrpt_remove_failed:anthropic.com` keeps
    /// only the part before the colon.
    pub fn from_release_step(label: &str) -> Self {
        Self::head(label, ':')
    }

    fn head(text: &str, separator: char) -> Self {
        let head = text.split(separator).next().unwrap_or(text);
        head.parse().unwrap_or(FailureReason::Unexpected)
    }
}

/// The file's contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastFailure {
    pub daemon: String,
    pub stage: FailureStage,
    pub reason: FailureReason,
    /// Seconds since the Unix epoch.
    pub at: u64,
}

/// Writes and reads one daemon's last-failure file.
#[derive(Debug)]
pub struct LastFailureStore {
    path: PathBuf,
    daemon: String,
    last_written: Mutex<Option<(FailureStage, FailureReason)>>,
}

impl LastFailureStore {
    /// The main Windows service (`SegueService`).
    pub const SERVICE_DAEMON: &'static str = "service";
    /// The release service (`SegueRelease`).
    pub const RELEASE_DAEMON: &'static str = "release";

    /// `<state_dir>/<daemon>.last-failure.json`.
    pub fn in_dir(state_dir: impl AsRef<Path>, daemon: &str) -> Self {
        Self {
            path: state_dir
                .as_ref()
                .join(format!("{daemon}.last-failure.json")),
            daemon: daemon.to_owned(),
            last_written: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, stage: FailureStage, reason: FailureReason) {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.record_at(stage, reason, at);
    }

    /// Persist the failure. A repeat of the failure this process last wrote
    /// is skipped, so a converge that fails on every poll does not rewrite
    /// the file. A write that fails is dropped: recording a failure must
    /// never become a second failure.
    pub fn record_at(&self, stage: FailureStage, reason: FailureReason, at: u64) {
        let mut last = self
            .last_written
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *last == Some((stage, reason)) {
            return;
        }
        let record = LastFailure {
            daemon: self.daemon.clone(),
            stage,
            reason,
            at,
        };
        if self.write(&record).is_ok() {
            *last = Some((stage, reason));
        }
    }

    /// The file as it is on disk now; `None` when absent or not a record
    /// this build understands.
    pub fn read(&self) -> Option<LastFailure> {
        let bytes = fs::read(&self.path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn write(&self, record: &LastFailure) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        fs::write(&tmp, bytes)?;
        set_readable(&tmp)?;
        fs::rename(&tmp, &self.path).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
    }
}

/// 0644 on Unix: the content is the closed set above. On Windows the state
/// directory's DACL gives Users read.
#[cfg(unix)]
fn set_readable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
}

#[cfg(not(unix))]
fn set_readable(_path: &Path) -> io::Result<()> {
    Ok(())
}
