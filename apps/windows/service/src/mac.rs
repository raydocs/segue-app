//! The service core on macOS: PF, `/etc/resolver`, a plain child process for
//! the core, and a Unix socket. Runs as root. The rule text is [`crate::pf`].

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{chown, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use segue_helper::wfp::{Condition, FilterSpec, WfpPlan};
use segue_helper::{Guid, NrptRule, RefusalCode};

use crate::guard_dns::GuardRunner;
use crate::kernel::{KernelChild, KernelLauncher, LaunchRequest};
use crate::machine::{Machine, NrptState, WfpState};
use crate::pf;
use crate::protocol::{error_reply, MAX_LINE_BYTES};

const PFCTL: &str = "/sbin/pfctl";
const RESOLVERS: &str = "/etc/resolver";

pub struct MacMachine {
    /// A child of `com.apple`, which the stock `/etc/pf.conf` evaluates, so
    /// that file is never edited.
    anchor: String,
    /// The interface name the core is configured to create.
    tunnel: String,
    installed: BTreeMap<Guid, FilterSpec>,
    /// Holds the `pfctl -E` reference taken while filters are installed, so
    /// a later process can release it. PF references and `/var/run` both end
    /// with a reboot.
    pf_token: PathBuf,
    guard: GuardRunner,
}

impl MacMachine {
    pub fn new(anchor_child: &str, tunnel: &str) -> Self {
        Self {
            anchor: format!("com.apple/{anchor_child}"),
            tunnel: tunnel.to_owned(),
            installed: BTreeMap::new(),
            pf_token: Path::new("/var/run").join(format!("{anchor_child}.pf-token")),
            guard: GuardRunner::default(),
        }
    }

    fn load(&self, rules: &str) -> io::Result<()> {
        let mut child = Command::new(PFCTL)
            .args(["-q", "-a", &self.anchor, "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(rules.as_bytes())?;
        succeeded(child.wait()?.success(), "pfctl could not load the anchor")
    }

    /// How many blocks the live anchor holds.
    fn live_blocks(&self) -> io::Result<usize> {
        let output = Command::new(PFCTL)
            .args(["-a", &self.anchor, "-sr"])
            .output()?;
        succeeded(output.status.success(), "pfctl could not read the anchor")?;
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.starts_with("block"))
            .count())
    }

    fn blocks(filters: &BTreeMap<Guid, FilterSpec>, tunnel: &str) -> Option<usize> {
        pf::anchor(filters.values(), tunnel).map(|text| text.matches("block drop").count())
    }

    fn enable(&self) -> io::Result<()> {
        if self.pf_token.exists() && pf_enabled()? {
            return Ok(());
        }
        let output = Command::new(PFCTL).arg("-E").output()?;
        succeeded(output.status.success(), "pfctl could not enable PF")?;
        let text = String::from_utf8_lossy(&output.stderr);
        match text.lines().find_map(|line| line.strip_prefix("Token : ")) {
            Some(token) => fs::write(&self.pf_token, token.trim()),
            None => Ok(()),
        }
    }

    /// Gives the reference back, so PF is as it was before the first filter.
    fn release(&self) -> io::Result<()> {
        if let Ok(token) = fs::read_to_string(&self.pf_token) {
            quiet(PFCTL, &["-X", token.trim()])?;
            fs::remove_file(&self.pf_token)?;
        }
        Ok(())
    }
}

fn pf_enabled() -> io::Result<bool> {
    let info = Command::new(PFCTL).args(["-s", "info"]).output()?;
    Ok(String::from_utf8_lossy(&info.stdout).contains("Status: Enabled"))
}

fn succeeded(ok: bool, what: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(what.to_owned()))
    }
}

fn quiet(program: &str, args: &[&str]) -> io::Result<bool> {
    Ok(Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success())
}

impl Machine for MacMachine {
    /// PF has no per-rule keys. The anchor is always loaded whole, so what
    /// was last loaded counts as present while the live anchor still holds
    /// that many blocks and PF is enabled; anything else reads as empty and
    /// is installed again.
    fn wfp_read(&mut self) -> io::Result<WfpState> {
        let live = self.live_blocks()?;
        let intact = pf_enabled()?
            && !self.installed.is_empty()
            && Self::blocks(&self.installed, &self.tunnel) == Some(live);
        if !intact {
            self.installed.clear();
        }
        Ok(WfpState {
            filters: self.installed.keys().copied().collect(),
            provider: live > 0 || !self.installed.is_empty(),
        })
    }

    fn wfp_apply(&mut self, plan: &WfpPlan) -> io::Result<()> {
        let mut next = self.installed.clone();
        for key in &plan.remove {
            next.remove(key);
        }
        for filter in &plan.install {
            next.insert(filter.key, filter.clone());
        }
        let rules = pf::anchor(next.values(), &self.tunnel)
            .ok_or_else(|| io::Error::other("not a tunnel interface name"))?;
        self.load(&rules)?;
        if next.is_empty() {
            self.release()?;
        } else {
            self.enable()?;
        }
        // A connection opened before the block has a state that outlives it.
        for filter in &plan.install {
            for condition in &filter.conditions {
                if let Condition::RemoteAddress(cidr) = condition {
                    let from = if cidr.is_ipv4() { "0.0.0.0/0" } else { "::/0" };
                    quiet(PFCTL, &["-q", "-k", from, "-k", &cidr.to_string()])?;
                }
            }
        }
        self.installed = next;
        Ok(())
    }

    fn nrpt_read(&mut self) -> io::Result<NrptState> {
        let mut state = NrptState::default();
        let entries = match fs::read_dir(RESOLVERS) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(state),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let Ok(suffix) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(text) = fs::read_to_string(entry.path()) else {
                continue;
            };
            state.local.extend(pf::observe(&suffix, &text));
        }
        Ok(state)
    }

    fn nrpt_write(&mut self, rule: &NrptRule) -> io::Result<()> {
        fs::create_dir_all(RESOLVERS)?;
        let path = Path::new(RESOLVERS).join(&rule.suffix);
        // Another program's file for the name is not ours to replace.
        if fs::read_to_string(&path).is_ok_and(|text| pf::observe(&rule.suffix, &text).is_none()) {
            return Err(io::Error::other("another program owns this resolver file"));
        }
        crate::bundle::write_atomic(&path, &pf::resolver_file(rule))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
    }

    fn nrpt_delete(&mut self, key: &str) -> io::Result<()> {
        for entry in fs::read_dir(RESOLVERS)? {
            let entry = entry?;
            let suffix = entry.file_name().to_string_lossy().into_owned();
            let ours = fs::read_to_string(entry.path())
                .ok()
                .and_then(|text| pf::observe(&suffix, &text))
                .is_some_and(|rule| rule.key == key);
            if ours {
                return fs::remove_file(entry.path());
            }
        }
        Ok(())
    }

    fn flush_resolver_cache(&mut self) -> io::Result<()> {
        quiet("/usr/bin/dscacheutil", &["-flushcache"])?;
        quiet("/usr/bin/killall", &["-HUP", "mDNSResponder"])?;
        Ok(())
    }

    /// The interface index stands in for the Windows LUID: the service only
    /// compares it with what the core reports.
    fn tunnel_luid(&mut self) -> Option<u64> {
        interface_index(&self.tunnel)
    }

    fn set_guard(&mut self, listen: bool) -> io::Result<()> {
        self.guard
            .set(([127, 0, 0, 1], pf::GUARD_PORT).into(), listen)
    }
}

/// The index of a live interface.
pub fn interface_index(name: &str) -> Option<u64> {
    let name = CString::new(name).ok()?;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(u64::from(index))
}

/// Runs the core as a direct child. It is ended with the service; a service
/// that is killed leaves it running until the next launch ends it.
pub struct ProcessLauncher {
    pid_file: PathBuf,
}

impl ProcessLauncher {
    pub fn new(pid_file: PathBuf) -> Self {
        Self { pid_file }
    }

    /// Ends the core a killed service left behind, if the recorded process
    /// is still the same program.
    pub fn end_leftover(&self, program: &Path) {
        let Ok(pid) = fs::read_to_string(&self.pid_file) else {
            return;
        };
        let pid = pid.trim();
        let command = Command::new("/bin/ps")
            .args(["-o", "comm=", "-p", pid])
            .output();
        if command.is_ok_and(|o| Path::new(String::from_utf8_lossy(&o.stdout).trim()) == program) {
            let _ = quiet("/bin/kill", &["-9", pid]);
        }
    }
}

impl KernelLauncher for ProcessLauncher {
    fn launch(&mut self, request: &LaunchRequest) -> io::Result<Box<dyn KernelChild>> {
        self.end_leftover(&request.program);
        let child = Command::new(&request.program)
            .args(&request.args)
            .stdin(Stdio::null())
            .stdout(crate::diagnostics::open_log_append(&request.stdout)?)
            .stderr(crate::diagnostics::open_log_append(&request.stderr)?)
            .spawn()?;
        fs::write(&self.pid_file, child.id().to_string())?;
        Ok(Box::new(Running(child)))
    }
}

struct Running(Child);

impl KernelChild for Running {
    fn pid(&self) -> u32 {
        self.0.id()
    }

    fn try_exit(&mut self) -> Option<i64> {
        let status = self.0.try_wait().ok().flatten()?;
        Some(status.code().map_or(-1, i64::from))
    }

    /// `SIGTERM` first, so the core can take its routes down.
    fn terminate(&mut self) {
        let _ = quiet("/bin/kill", &[&self.0.id().to_string()]);
        for _ in 0..30 {
            if matches!(self.0.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Turns one request line into its reply line.
pub type Handler = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// Accepts connections on `path` forever, one thread each, one reply line
/// per request line. The socket belongs to `owner` with mode 0600, so only
/// that user and root can connect. It does not check the caller's code
/// signature.
pub fn listen(path: &Path, owner: u32, handle: Handler) -> io::Result<()> {
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    chown(path, Some(owner), None)?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let handle = Arc::clone(&handle);
            std::thread::spawn(move || {
                let Ok(mut writer) = stream.try_clone() else {
                    return;
                };
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = Vec::new();
                    let read = (&mut reader)
                        .take(MAX_LINE_BYTES as u64 + 1)
                        .read_until(b'\n', &mut line);
                    let reply = match read {
                        Ok(0) | Err(_) => return,
                        Ok(_) if line.len() > MAX_LINE_BYTES => {
                            let _ =
                                writer.write_all(&error_reply(RefusalCode::Malformed, "too long"));
                            return;
                        }
                        Ok(_) => handle(&line),
                    };
                    if writer.write_all(&reply).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok(())
}
