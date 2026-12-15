//! The intent file and the generation fence.
//!
//! `ai-lock.intent` holds three fields and nothing else: whether the AI lock
//! is armed, the generation of the request that set it, and that request's
//! name. Every converge starts from it (rule 2). No status, no "verified"
//! flag, no update state lives here (rules 4 and 8).
//!
//! Rule 1 is structural: [`IntentStore::save`] is private to this crate and
//! the only callers are [`crate::HelperCore::arm`] and
//! [`crate::HelperCore::disarm`]. A watchdog, a restart, an update or a status
//! read has no way to write `armed=false`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::refusal::RefusalCode;

/// File name inside the state directory (`%ProgramData%\Segue\` on Windows,
/// `/Library/Application Support/Segue/` on macOS).
pub const INTENT_FILE_NAME: &str = "ai-lock.intent";

/// The bytes on disk. Field names and the `none` name of the clear state are
/// the macOS helper's, so one diagnostics reader serves both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredIntent {
    pub armed: bool,
    pub generation: u64,
    pub name: String,
}

impl StoredIntent {
    /// What a missing or unreadable file means in memory. Never written back.
    pub fn disarmed() -> Self {
        Self {
            armed: false,
            generation: 0,
            name: "none".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArmIntent {
    #[serde(rename = "user_connect")]
    UserConnect,
}

impl ArmIntent {
    pub const fn as_str(self) -> &'static str {
        "user_connect"
    }
}

/// Why the user released the lock. `quit` exists on the wire for older
/// clients and is refused: quitting the app keeps the hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisarmReason {
    UserDisconnect,
    SignOut,
    Quit,
}

impl DisarmReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            DisarmReason::UserDisconnect => "user_disconnect",
            DisarmReason::SignOut => "sign_out",
            DisarmReason::Quit => "quit",
        }
    }
}

/// The fields of an `arm` envelope body the fence reads. The service decodes
/// and validates the rest of the body (egress, evidence) itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmRequest {
    pub generation: u64,
    pub intent: ArmIntent,
}

/// The fields of a `disarm` envelope body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmRequest {
    pub generation: u64,
    pub intent: DisarmReason,
}

/// What the fence lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fence {
    /// Newer than the stored generation: write it, then converge.
    Apply,
    /// The stored request again, such as a retry after a lost reply: do not
    /// rewrite the file, converge again and answer with status.
    Replay,
}

/// The generation fence. A request older than the stored one, or a different
/// request reusing the stored generation, is late and must not touch the
/// newer session; it gets [`RefusalCode::StaleGeneration`].
pub fn fence(stored: &StoredIntent, next: &StoredIntent) -> Result<Fence, RefusalCode> {
    if next.generation > stored.generation {
        Ok(Fence::Apply)
    } else if next == stored {
        Ok(Fence::Replay)
    } else {
        Err(RefusalCode::StaleGeneration)
    }
}

#[derive(Debug)]
pub enum IntentError {
    Io(io::Error),
    /// The file exists and is not a [`StoredIntent`].
    Unreadable,
}

/// The intent file. Saves are atomic: write a sibling temp file, flush it to
/// disk, rename over the old file (on Windows `std::fs::rename` is
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`). On Unix the file is 0600 and a
/// directory this store creates is 0700; on Windows the service's installer
/// sets the directory's DACL and the file inherits it.
#[derive(Debug, Clone)]
pub struct IntentStore {
    path: PathBuf,
}

impl IntentStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `<state_dir>/ai-lock.intent`.
    pub fn in_dir(state_dir: impl AsRef<Path>) -> Self {
        Self::new(state_dir.as_ref().join(INTENT_FILE_NAME))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `Ok(None)` when the file does not exist.
    pub fn load(&self) -> Result<Option<StoredIntent>, IntentError> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(IntentError::Io(error)),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| IntentError::Unreadable)
    }

    pub(crate) fn save(&self, intent: &StoredIntent) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                create_private_dir(parent)?;
            }
        }
        let bytes = serde_json::to_vec(intent).map_err(io::Error::other)?;
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut file = open_private(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &self.path)
    }
}

#[cfg(unix)]
fn open_private(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` only applies on create; an old temp file keeps its bits.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(armed: bool, generation: u64, name: &str) -> StoredIntent {
        StoredIntent {
            armed,
            generation,
            name: name.to_owned(),
        }
    }

    #[test]
    fn fence_orders_by_generation_and_replays_only_the_same_request() {
        let stored = intent(true, 4, "user_connect");
        assert_eq!(
            fence(&stored, &intent(false, 5, "user_disconnect")),
            Ok(Fence::Apply)
        );
        assert_eq!(
            fence(&stored, &intent(true, 4, "user_connect")),
            Ok(Fence::Replay)
        );
        assert_eq!(
            fence(&stored, &intent(false, 4, "user_disconnect")),
            Err(RefusalCode::StaleGeneration),
            "a disarm reusing the arm's generation is not that arm's retry"
        );
        assert_eq!(
            fence(&stored, &intent(true, 3, "user_connect")),
            Err(RefusalCode::StaleGeneration)
        );
    }

    #[test]
    fn extra_fields_are_unreadable() {
        let dir = std::env::temp_dir().join(format!("segue-intent-{}", std::process::id()));
        let store = IntentStore::in_dir(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            store.path(),
            br#"{"armed":true,"generation":1,"name":"user_connect","verified":true}"#,
        )
        .unwrap();
        assert!(matches!(store.load(), Err(IntentError::Unreadable)));
        fs::remove_dir_all(&dir).unwrap();
    }
}
