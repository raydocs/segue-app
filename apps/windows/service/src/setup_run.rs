//! `update_run`: SegueService runs a SegueSetup it verified itself, so an
//! in-app update needs no UAC prompt (`docs/design/windows.md` §4.4). A
//! first install still runs SegueSetup behind UAC.
//!
//! The pipe's caller check (`crate::caller`) already limits the verb to the
//! installed `Segue.exe` of an allowed user, but nothing that caller sends is
//! trusted. A user who controls that process must not be able to make SYSTEM
//! run anything but a Segue-signed setup of a newer build:
//!
//! 1. The release envelope verifies under the policy keys in the service's
//!    own `cloud.json`, and its build is newer than the running service's.
//!    Until then the caller's bytes are not read.
//! 2. The bytes are copied out of the caller's handle into `dir`
//!    (`%ProgramData%\Segue\setup\`), which only SYSTEM and
//!    Administrators can write. Every later check reads that copy, so
//!    changing the user's file afterwards changes nothing.
//! 3. The copy is opened without write or delete sharing and stays open
//!    until the setup process exists. Through that handle it must hash to
//!    the release's sha256, and its Authenticode publisher must be the
//!    service's own.
//! 4. The setup runs with [`SETUP_ARGS`] only and its TEMP inside `dir`, so
//!    NSIS unpacks `segue-update.exe` and its plugins where no user can plant
//!    or swap a file (SYSTEM's own TEMP, `C:\Windows\Temp`, lets any user
//!    create files). `segue-update` refuses a lower build again (exit 3).

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use segue_client::{admit_release, TrustedKey};
use segue_helper::RefusalCode;
use sha2::{Digest, Sha256};

use crate::protocol::UpdateStarted;

/// The tray app's download cap.
pub const MAX_SETUP_BYTES: u64 = 512 << 20;
/// The whole command line after the setup's own path. Nothing comes from
/// the caller: `/SID=` or `/DEV` would change who the pipe trusts.
pub const SETUP_ARGS: &str = "/S";

/// The machine side, faked in tests.
pub trait SetupHost {
    /// The verified Authenticode publisher of `file`, `None` when unsigned
    /// or the signature does not verify.
    fn publisher(&self, file: &Path) -> Option<String>;
    /// Starts `setup` [`SETUP_ARGS`] as this service's account with TMP and
    /// TEMP set to `temp`, detached from the service so stopping the service
    /// does not stop it. Returns what the caller gets back: a handle to the
    /// process, valid in the caller's process.
    fn start(&mut self, setup: &Path, temp: &Path) -> io::Result<u64>;
    /// A setup this host started is still running.
    fn busy(&mut self) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub code: RefusalCode,
    pub message: &'static str,
}

fn reject(message: &'static str) -> Rejected {
    Rejected {
        code: RefusalCode::SetupRejected,
        message,
    }
}

pub struct SetupRunner {
    /// `%ProgramData%\Segue\setup`, inheriting the state folder's
    /// SYSTEM and Administrators only DACL.
    pub dir: PathBuf,
    /// The policy keys from the service's own `cloud.json`.
    pub keys: Vec<TrustedKey>,
    /// The running service's build (`bin\<build>`).
    pub own_build: Option<u64>,
    /// The running service's own publisher.
    pub publisher: Option<String>,
    pub max_bytes: u64,
    /// What the copy is called, around the build: `("SegueSetup-", ".exe")`.
    pub file_name: (&'static str, &'static str),
}

impl SetupRunner {
    pub fn run(
        &self,
        host: &mut dyn SetupHost,
        release: &str,
        source: &mut dyn Read,
    ) -> Result<UpdateStarted, Rejected> {
        let Some(publisher) = self.publisher.as_deref().filter(|p| !p.trim().is_empty()) else {
            return Err(reject("the service is not signed"));
        };
        let release = admit_release(release.as_bytes(), &self.keys)
            .map_err(|_| reject("the release does not verify"))?;
        match self.own_build {
            Some(own) if release.build > own => {}
            _ => return Err(reject("the release is not newer than this build")),
        }
        if host.busy() {
            return Err(Rejected {
                code: RefusalCode::SetupBusy,
                message: "a setup is still running",
            });
        }
        // A setup that just finished may still be on its way out.
        if self.dir.exists() && fs::remove_dir_all(&self.dir).is_err() {
            return Err(Rejected {
                code: RefusalCode::SetupBusy,
                message: "the last setup is still in use",
            });
        }
        let temp = self.dir.join("tmp");
        let setup = self.dir.join(format!(
            "{}{}{}",
            self.file_name.0, release.build, self.file_name.1
        ));
        let internal = |message| Rejected {
            code: RefusalCode::Internal,
            message,
        };
        fs::create_dir_all(&temp).map_err(|_| internal("cannot create the setup folder"))?;
        let copied = copy_capped(source, &setup, self.max_bytes);
        let result = match copied {
            Ok(true) => self.verify_and_start(host, &setup, &temp, &release.sha256, publisher),
            Ok(false) => Err(reject("the setup is too large")),
            Err(_) => Err(reject("the setup could not be read")),
        };
        if result.is_err() {
            let _ = fs::remove_dir_all(&self.dir);
        }
        result.map(|process_handle| UpdateStarted {
            build: release.build,
            process_handle,
        })
    }

    fn verify_and_start(
        &self,
        host: &mut dyn SetupHost,
        setup: &Path,
        temp: &Path,
        sha256: &str,
        publisher: &str,
    ) -> Result<u64, Rejected> {
        // Held until the process exists: nobody can write, rename or delete
        // the copy between these checks and the run.
        let mut locked =
            open_locked(setup).map_err(|_| reject("the setup copy cannot be opened"))?;
        if sha256_hex(&mut locked).ok().as_deref() != Some(sha256) {
            return Err(reject("the setup does not match the release sha256"));
        }
        if host.publisher(setup).as_deref() != Some(publisher) {
            return Err(reject(
                "the setup is not signed by this service's publisher",
            ));
        }
        let started = host.start(setup, temp).map_err(|_| Rejected {
            code: RefusalCode::Internal,
            message: "the setup did not start",
        });
        drop(locked);
        started
    }
}

/// `Ok(false)` when `source` holds more than `max` bytes.
fn copy_capped(source: &mut dyn Read, to: &Path, max: u64) -> io::Result<bool> {
    let mut file = File::create(to)?;
    let written = io::copy(&mut source.take(max + 1), &mut file)?;
    if written > max {
        return Ok(false);
    }
    file.flush()?;
    file.sync_all()?;
    Ok(true)
}

fn sha256_hex(file: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Read access, shared for reading only: while open nobody can write,
/// rename or delete the file, but a process can still start from it.
#[cfg(windows)]
fn open_locked(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

#[cfg(not(windows))]
fn open_locked(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use segue_client::seal;
    use serde_json::json;

    use super::*;

    const PUBLISHER: &str = "CN=Segue Test";
    const SETUP: &[u8] = b"MZ signed SegueSetup bytes";

    fn key(label: &str) -> ([u8; 32], TrustedKey) {
        let seed = seal::seed_from_label(label);
        let key = TrustedKey {
            key_id: 1,
            public_key: seal::public_key(&seed),
        };
        (seed, key)
    }

    fn envelope(label: &str, build: u64, sha256: &str) -> String {
        let body = json!({
            "build": build,
            "minimumBuild": 1,
            "sha256": sha256,
            "url": "https://downloads.example.test/SegueSetup.exe",
            "version": "0.2.0",
        });
        let seed = seal::seed_from_label(label);
        let bytes = seal::envelope(
            segue_client::envelope::RELEASE_SIG_CONTEXT,
            &seed,
            1,
            segue_client::canonical::canonical_json(&body).as_bytes(),
        );
        String::from_utf8(bytes).unwrap()
    }

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// What the fake machine saw.
    #[derive(Default)]
    struct Seen {
        started: Vec<(PathBuf, PathBuf, Vec<u8>)>,
        publisher_checks: usize,
    }

    struct Host {
        publisher: Option<String>,
        busy: bool,
        seen: Rc<RefCell<Seen>>,
        /// Runs during the publisher check, between the digest and the run.
        meddle: Box<dyn Fn()>,
    }

    impl Host {
        fn signed() -> Self {
            Self {
                publisher: Some(PUBLISHER.into()),
                busy: false,
                seen: Rc::default(),
                meddle: Box::new(|| {}),
            }
        }
    }

    impl SetupHost for Host {
        fn publisher(&self, _: &Path) -> Option<String> {
            self.seen.borrow_mut().publisher_checks += 1;
            (self.meddle)();
            self.publisher.clone()
        }
        fn start(&mut self, setup: &Path, temp: &Path) -> io::Result<u64> {
            let bytes = fs::read(setup)?;
            self.seen
                .borrow_mut()
                .started
                .push((setup.to_owned(), temp.to_owned(), bytes));
            Ok(0x1234)
        }
        fn busy(&mut self) -> bool {
            self.busy
        }
    }

    fn runner(tag: &str) -> SetupRunner {
        let dir =
            std::env::temp_dir().join(format!("segue-setup-run-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        SetupRunner {
            dir: dir.join("state").join("setup"),
            keys: vec![key("release-ok").1],
            own_build: Some(41),
            publisher: Some(PUBLISHER.into()),
            max_bytes: 64,
            file_name: ("SegueSetup-", ".exe"),
        }
    }

    /// A reader that fails the test if the service reads the caller's file.
    struct Untouchable;
    impl Read for Untouchable {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read the caller's bytes before the release verified");
        }
    }

    #[test]
    fn a_signed_newer_setup_runs_from_the_protected_copy_with_its_temp_there() {
        let runner = runner("ok");
        let mut host = Host::signed();
        let started = runner
            .run(
                &mut host,
                &envelope("release-ok", 42, &digest(SETUP)),
                &mut &SETUP[..],
            )
            .unwrap();
        assert_eq!(
            started,
            UpdateStarted {
                build: 42,
                process_handle: 0x1234
            }
        );
        let seen = host.seen.borrow();
        let (setup, temp, bytes) = &seen.started[0];
        assert_eq!(setup, &runner.dir.join("SegueSetup-42.exe"));
        assert_eq!(temp, &runner.dir.join("tmp"));
        assert_eq!(bytes, SETUP);
        assert_eq!(SETUP_ARGS, "/S");
    }

    #[test]
    fn a_forged_old_or_foreign_release_is_refused_before_the_bytes_are_read() {
        let release_runner = runner("release");
        let sha = digest(SETUP);
        for (tag, release) in [
            ("unknown key", envelope("someone-else", 42, &sha)),
            ("same build", envelope("release-ok", 41, &sha)),
            ("older build", envelope("release-ok", 7, &sha)),
            ("not json", "{}".to_owned()),
        ] {
            let mut host = Host::signed();
            let refused = release_runner
                .run(&mut host, &release, &mut Untouchable)
                .unwrap_err();
            assert_eq!(refused.code, RefusalCode::SetupRejected, "{tag}");
            assert!(host.seen.borrow().started.is_empty(), "{tag}");
        }
        // A tampered signature over a valid body.
        let mut value: serde_json::Value =
            serde_json::from_str(&envelope("release-ok", 42, &sha)).unwrap();
        value["sig"] = json!("A".repeat(86) + "==");
        let refused = release_runner
            .run(&mut Host::signed(), &value.to_string(), &mut Untouchable)
            .unwrap_err();
        assert_eq!(refused.code, RefusalCode::SetupRejected);
        // A service that cannot name its own build or publisher runs nothing.
        for broken in [
            SetupRunner {
                own_build: None,
                ..runner("no-build")
            },
            SetupRunner {
                publisher: None,
                ..runner("no-publisher")
            },
            SetupRunner {
                publisher: Some(" ".into()),
                ..runner("blank-publisher")
            },
        ] {
            let refused = broken
                .run(
                    &mut Host::signed(),
                    &envelope("release-ok", 42, &sha),
                    &mut Untouchable,
                )
                .unwrap_err();
            assert_eq!(refused.code, RefusalCode::SetupRejected);
        }
    }

    #[test]
    fn other_bytes_another_publisher_or_too_many_bytes_never_run() {
        let release = envelope("release-ok", 42, &digest(SETUP));
        let cases: [(&str, &[u8], Option<&str>); 5] = [
            ("other bytes", b"MZ evil", Some(PUBLISHER)),
            (
                "one byte more",
                b"MZ signed SegueSetup bytes!",
                Some(PUBLISHER),
            ),
            ("other publisher", SETUP, Some("CN=Segue Test Evil")),
            ("unsigned", SETUP, None),
            ("too large", &[0u8; 65], Some(PUBLISHER)),
        ];
        for (tag, bytes, publisher) in cases {
            let runner = runner("bytes");
            let mut host = Host {
                publisher: publisher.map(String::from),
                ..Host::signed()
            };
            let refused = runner
                .run(&mut host, &release, &mut &bytes[..])
                .unwrap_err();
            assert_eq!(refused.code, RefusalCode::SetupRejected, "{tag}");
            assert!(host.seen.borrow().started.is_empty(), "{tag}");
            assert!(!runner.dir.exists(), "{tag}: the rejected copy is removed");
        }
    }

    #[test]
    fn swapping_the_users_file_after_the_copy_does_not_change_what_runs() {
        // The caller's file is a real file the attacker keeps writing to.
        let runner = runner("swap");
        let user_dir = runner.dir.parent().unwrap().parent().unwrap().join("user");
        fs::create_dir_all(&user_dir).unwrap();
        let user_file = user_dir.join("SegueSetup-42.exe");
        fs::write(&user_file, SETUP).unwrap();
        let swapped = user_file.clone();
        let mut host = Host {
            // Between the digest and the run, the attacker replaces the
            // download with other bytes, as a non-admin user can.
            meddle: Box::new(move || fs::write(&swapped, b"MZ evil payload").unwrap()),
            ..Host::signed()
        };
        let mut source = File::open(&user_file).unwrap();
        runner
            .run(
                &mut host,
                &envelope("release-ok", 42, &digest(SETUP)),
                &mut source,
            )
            .unwrap();
        assert_eq!(fs::read(&user_file).unwrap(), b"MZ evil payload");
        let seen = host.seen.borrow();
        assert_eq!(seen.publisher_checks, 1);
        assert_eq!(
            seen.started[0].2, SETUP,
            "the verified copy ran, not the swap"
        );
    }

    #[test]
    fn a_running_setup_blocks_another_and_the_next_replaces_its_copy() {
        let runner = runner("busy");
        let mut host = Host::signed();
        runner
            .run(
                &mut host,
                &envelope("release-ok", 42, &digest(SETUP)),
                &mut &SETUP[..],
            )
            .unwrap();
        host.busy = true;
        let refused = runner
            .run(
                &mut host,
                &envelope("release-ok", 43, &digest(SETUP)),
                &mut Untouchable,
            )
            .unwrap_err();
        assert_eq!(refused.code, RefusalCode::SetupBusy);
        assert!(runner.dir.join("SegueSetup-42.exe").exists());
        // Once it exits, the next run replaces its copy.
        host.busy = false;
        runner
            .run(
                &mut host,
                &envelope("release-ok", 43, &digest(SETUP)),
                &mut &SETUP[..],
            )
            .unwrap();
        assert!(!runner.dir.join("SegueSetup-42.exe").exists());
        assert!(runner.dir.join("SegueSetup-43.exe").exists());
    }
}
