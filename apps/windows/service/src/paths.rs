//! Where the services read and write. Two roots: the state directory
//! (`%ProgramData%\Segue`, survives updates) and the build's own binary
//! directory (`%ProgramFiles%\Segue\bin\<build>`, read-only, holds the kernel
//! and the built-in AI list next to the service executable).

use std::path::{Path, PathBuf};

use segue_helper::{Guid, IntentStore, LastFailureStore};

/// The main service's pipe. Same JSON envelopes as the macOS helper socket.
pub const PIPE_SERVICE: &str = r"\\.\pipe\segue-service";
/// The release service's pipe (Restore network only).
pub const PIPE_RELEASE: &str = r"\\.\pipe\segue-release";
/// The job object `segue-kernel.exe` runs in. `Global\` needs
/// `SeCreateGlobalPrivilege`, which services have and ordinary users do not,
/// so a user cannot create it first.
pub const KERNEL_JOB_NAME: &str = r"Global\SegueKernel";

/// The WinTun adapter's fixed GUID. Contract with lane W1: `segue-kernel`
/// creates the "Segue" adapter with exactly this GUID, and the service reads
/// the live adapter's LUID from it to render the tunnel permit.
pub const WINTUN_ADAPTER_GUID: Guid = Guid::from_u128(0x64673d17_fba6_42f1_8e2a_306b38a97233);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    state_dir: PathBuf,
    bin_dir: PathBuf,
}

impl Paths {
    pub fn new(state_dir: impl Into<PathBuf>, bin_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            bin_dir: bin_dir.into(),
        }
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    pub fn intent_store(&self) -> IntentStore {
        IntentStore::in_dir(&self.state_dir)
    }

    pub fn failures(&self, daemon: &str) -> LastFailureStore {
        LastFailureStore::in_dir(&self.state_dir, daemon)
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }

    pub fn daemon_stdout_log(&self, daemon: &str) -> PathBuf {
        self.logs_dir().join(format!("{daemon}.stdout.log"))
    }

    pub fn daemon_stderr_log(&self, daemon: &str) -> PathBuf {
        self.logs_dir().join(format!("{daemon}.stderr.log"))
    }

    /// Plain build identifier from `%ProgramData%\Segue\current`, falling back
    /// to the service binary's parent directory name when valid.
    pub fn installed_build(&self) -> Option<String> {
        if let Ok(text) = std::fs::read_to_string(self.current_pointer()) {
            let build = text.trim();
            if Self::is_plain_build_name(build) {
                return Some(build.to_owned());
            }
        }
        let dir_name = self.bin_dir.file_name()?.to_str()?.trim();
        Self::is_plain_build_name(dir_name).then(|| dir_name.to_owned())
    }

    fn is_plain_build_name(build: &str) -> bool {
        !build.is_empty()
            && build
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            && build != "."
            && build != ".."
    }

    /// `--state-dir` of the kernel; it writes `control.json` here.
    pub fn kernel_state_dir(&self) -> PathBuf {
        self.state_dir.join("kernel")
    }

    /// `{"addr": "127.0.0.1:port", "token": "…"}`, rewritten by every kernel
    /// start.
    pub fn control_token(&self) -> PathBuf {
        self.kernel_state_dir().join("control.json")
    }

    pub fn config_dir(&self) -> PathBuf {
        self.state_dir.join("config")
    }

    pub fn kernel_config(&self) -> PathBuf {
        self.config_dir().join("kernel.json")
    }

    /// The policy-added AI list, beside the intent file so it survives a
    /// build swap (the macOS lesson in `HelperBundlePaths`).
    pub fn ai_lock_extra(&self) -> PathBuf {
        self.state_dir.join("ai-lock.extra.txt")
    }

    /// One SID per line: the user who installed Segue.
    pub fn allowed_sid(&self) -> PathBuf {
        self.state_dir.join("allowed-sid")
    }

    /// The installed build's name, one line (written by `segue-update`, W4).
    pub fn current_pointer(&self) -> PathBuf {
        self.state_dir.join("current")
    }

    /// The cloud endpoints and the policy and ticket signing keys, the same
    /// `cloud.json` the app reads. Shipped with the build, so only an
    /// administrator can change which keys the service trusts.
    pub fn cloud_config(&self) -> PathBuf {
        self.bin_dir.join("cloud.json")
    }

    pub fn builtin_ai_list(&self) -> PathBuf {
        self.bin_dir.join("ai-lock.txt")
    }

    pub fn kernel_exe(&self) -> PathBuf {
        self.bin_dir.join("segue-kernel.exe")
    }

    /// The installed `Segue.exe` for the build `current` names, under
    /// `program_files` (`%ProgramFiles%\Segue`). `None` when the pointer is
    /// missing or not one plain folder name, which denies every caller.
    pub fn app_image(&self, program_files: &Path) -> Option<PathBuf> {
        let text = std::fs::read_to_string(self.current_pointer()).ok()?;
        let build = text.trim();
        let plain = !build.is_empty()
            && build
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            && build != "."
            && build != "..";
        plain.then(|| program_files.join("app").join(build).join("Segue.exe"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_image_rejects_a_pointer_that_leaves_the_app_folder() {
        let dir = std::env::temp_dir().join(format!("segue-paths-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::new(&dir, &dir);
        let pf = Path::new("PF");
        assert_eq!(paths.app_image(pf), None, "no pointer, no app");
        for bad in ["..", "../x", "a\\b", "", " "] {
            std::fs::write(paths.current_pointer(), bad).unwrap();
            assert_eq!(paths.app_image(pf), None, "{bad:?}");
        }
        std::fs::write(paths.current_pointer(), "2026.12.8-1\r\n").unwrap();
        assert_eq!(
            paths.app_image(pf),
            Some(pf.join("app").join("2026.12.8-1").join("Segue.exe"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
