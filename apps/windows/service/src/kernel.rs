//! The service's view of `segue-kernel.exe`: how to launch it, how it ends,
//! and what its control API says. The real launcher (a job object,
//! `win::job`) and the real control client ([`HttpControl`]) implement the
//! traits here; tests use fakes, since the WinTun kernel (lane W1) does not
//! exist yet.
//!
//! Contract with W1, beyond the macOS kernel's: `GET /v1/status` adds
//! `tun_luid`, the `NET_LUID` value of the Segue WinTun adapter while it is
//! open, and exit code 4 covers WinTun adapter, address and route failures.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use segue_helper::KernelState;

/// How a kernel run ended, from its exit code (`macos.md` appendix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelExit {
    Clean,
    ListenerFailed,
    BadArguments,
    ConfigRejected,
    /// Exit 4: WinTun adapter, address or route setup failed.
    TunSetupFailed,
    Other(i64),
}

impl KernelExit {
    pub fn from_code(code: i64) -> Self {
        match code {
            0 => KernelExit::Clean,
            1 => KernelExit::ListenerFailed,
            2 => KernelExit::BadArguments,
            3 => KernelExit::ConfigRejected,
            4 => KernelExit::TunSetupFailed,
            other => KernelExit::Other(other),
        }
    }

    pub fn state_name(self) -> String {
        match self {
            KernelExit::Clean => "clean_shutdown".into(),
            KernelExit::ListenerFailed => "listener_failed".into(),
            KernelExit::BadArguments => "bad_arguments".into(),
            KernelExit::ConfigRejected => "config_rejected".into(),
            KernelExit::TunSetupFailed => "tun_setup_failed".into(),
            KernelExit::Other(code) => format!("exit_{code}"),
        }
    }

    /// Crashes restart inside the budget. A clean exit, bad arguments or a
    /// rejected config cannot succeed by repeating.
    pub fn restarts(self) -> bool {
        matches!(
            self,
            KernelExit::ListenerFailed | KernelExit::TunSetupFailed | KernelExit::Other(_)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchRequest {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// Appended, never truncated (rule 5).
    pub stdout: PathBuf,
    pub stderr: PathBuf,
}

pub trait KernelChild: Send {
    fn pid(&self) -> u32;
    /// The exit code once the process has ended.
    fn try_exit(&mut self) -> Option<i64>;
    /// Ends the process and waits for it.
    fn terminate(&mut self);
}

pub trait KernelLauncher: Send {
    fn launch(&mut self, request: &LaunchRequest) -> io::Result<Box<dyn KernelChild>>;
}

/// One `GET /v1/status` read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelStatus {
    pub state: KernelState,
    pub luid: Option<u64>,
    /// The body as the kernel sent it, proxied to the app.
    pub raw: String,
}

pub trait KernelControl: Send {
    /// `None` when the token file is missing or the kernel does not answer.
    fn status(&self) -> Option<KernelStatus>;
    /// `POST /v1/exit`; the status body on success.
    fn select_exit(&self, exit: &str) -> Option<String>;
    /// `POST /v1/connect`, reply ignored. A kernel starts `reconnecting`
    /// and waits for its first proxied flow; this makes it establish a
    /// carrier now. It finishes the probe after the caller has timed out.
    fn connect(&self);
    /// `POST /v1/wake`, reply ignored: the machine just woke, so the kernel
    /// re-reads routes and replaces carriers now instead of noticing the
    /// clock jump on its next 10 s check.
    fn wake(&self);
    /// `POST /v1/ticket`: the kernel reads `device.ticket` again and presents
    /// it from now on, closing nothing. `false` when it does not answer,
    /// refuses the file, or is too old to know the request.
    fn renew_ticket(&self) -> bool;
}

pub fn parse_status(body: &str) -> Option<KernelStatus> {
    #[derive(Deserialize)]
    struct Body {
        state: String,
        #[serde(default)]
        tun_luid: Option<u64>,
    }
    let parsed: Body = serde_json::from_str(body).ok()?;
    let state = match parsed.state.as_str() {
        "connected" => KernelState::Connected,
        "reconnecting" => KernelState::Reconnecting,
        _ => KernelState::Other,
    };
    Some(KernelStatus {
        state,
        luid: parsed.tun_luid,
        raw: body.to_owned(),
    })
}

/// The kernel's loopback control API: one request per connection,
/// `Host: localhost`, a Bearer token from `control.json`, no `Origin`.
pub struct HttpControl {
    token_file: PathBuf,
    timeout: Duration,
}

#[derive(Deserialize)]
struct Token {
    addr: String,
    token: String,
}

const MAX_REPLY: u64 = 1024 * 1024;

impl HttpControl {
    pub fn new(token_file: impl Into<PathBuf>) -> Self {
        Self {
            token_file: token_file.into(),
            timeout: Duration::from_secs(1),
        }
    }

    /// One authorized `GET`; the JSON object it answers with 200, or `None`.
    pub fn get(&self, path: &str, timeout: Duration) -> Option<String> {
        self.call("GET", path, None, timeout)
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Option<String> {
        let token: Token = serde_json::from_slice(&fs::read(&self.token_file).ok()?).ok()?;
        let addr: SocketAddr = token.addr.parse().ok()?;
        if !addr.ip().is_loopback() || token.token.contains(['\r', '\n']) {
            return None;
        }
        let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
        stream.set_read_timeout(Some(timeout)).ok()?;
        stream.set_write_timeout(Some(timeout)).ok()?;
        let body = body.unwrap_or_default();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            token.token,
            body.len()
        );
        if !body.is_empty() {
            request.push_str("Content-Type: application/json\r\n");
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).ok()?;
        stream.write_all(body).ok()?;
        let mut reply = Vec::new();
        stream.take(MAX_REPLY).read_to_end(&mut reply).ok()?;
        let split = reply.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&reply[..split]).ok()?;
        let mut body = reply[split + 4..].to_vec();
        if chunked(head) {
            body = join_chunks(&body)?;
        }
        let body = String::from_utf8(body).ok()?;
        let status = head.lines().next()?;
        let mut parts = status.split_whitespace();
        if !parts.next()?.starts_with("HTTP/1.") || parts.next()? != "200" {
            return None;
        }
        let body = match content_length(head) {
            Some(len) => body.get(..len)?,
            None => &body,
        };
        matches!(serde_json::from_str::<Value>(body), Ok(Value::Object(_))).then(|| body.to_owned())
    }
}

fn chunked(head: &str) -> bool {
    head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    })
}

/// A chunked body without its framing; `None` when it is cut short. Go
/// servers, sing-box among them, chunk any reply over 2 KB.
fn join_chunks(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&rest[..line]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(body);
        }
        rest = &rest[line + 2..];
        body.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size..)?.strip_prefix(b"\r\n")?;
    }
}

fn content_length(head: &str) -> Option<usize> {
    head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())?
    })
}

impl KernelControl for HttpControl {
    fn status(&self) -> Option<KernelStatus> {
        parse_status(&self.call("GET", "/v1/status", None, self.timeout)?)
    }

    fn select_exit(&self, exit: &str) -> Option<String> {
        let body = serde_json::to_vec(&serde_json::json!({ "exit": exit })).ok()?;
        self.call("POST", "/v1/exit", Some(&body), Duration::from_secs(6))
    }

    fn connect(&self) {
        let _ = self.call("POST", "/v1/connect", None, self.timeout);
    }

    fn wake(&self) {
        let _ = self.call("POST", "/v1/wake", None, self.timeout);
    }

    fn renew_ticket(&self) -> bool {
        self.call("POST", "/v1/ticket", None, self.timeout)
            .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;

    #[test]
    fn exit_codes_map_to_the_macos_states() {
        assert_eq!(KernelExit::from_code(4), KernelExit::TunSetupFailed);
        assert!(KernelExit::from_code(4).restarts());
        assert!(KernelExit::from_code(1).restarts());
        assert!(KernelExit::from_code(-1073741510).restarts());
        for code in [0, 2, 3] {
            assert!(!KernelExit::from_code(code).restarts(), "{code}");
        }
        assert_eq!(KernelExit::from_code(9).state_name(), "exit_9");
    }

    #[test]
    fn status_reads_state_and_luid() {
        let s = parse_status(r#"{"state":"connected","tun_luid":1689399632855040,"x":1}"#).unwrap();
        assert_eq!(s.state, KernelState::Connected);
        assert_eq!(s.luid, Some(1689399632855040));
        assert_eq!(
            parse_status(r#"{"state":"disconnected"}"#).unwrap().state,
            KernelState::Other
        );
        assert_eq!(parse_status("[]"), None);
    }

    #[test]
    fn a_chunked_body_is_joined_and_a_cut_one_is_refused() {
        // The first chunk ends inside a character.
        let whole = b"6\r\n{\"a\":\"\r\n1\r\n\xe7\r\n4;x=1\r\n\xba\xbd\"}\r\n0\r\n\r\n";
        assert_eq!(join_chunks(whole).unwrap(), "{\"a\":\"纽\"}".as_bytes());
        for end in 0..whole.len() - 5 {
            assert_eq!(join_chunks(&whole[..end]), None, "{end}");
        }
        assert!(chunked("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked"));
        assert!(!chunked("HTTP/1.1 200 OK\r\nContent-Length: 2"));
    }

    /// One request against a local server that checks the token.
    #[test]
    fn http_control_sends_the_token_and_reads_the_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!("segue-ctl-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let token_file = dir.join("control.json");
        fs::write(&token_file, format!(r#"{{"addr":"{addr}","token":"t0k"}}"#)).unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = io::BufReader::new(stream.try_clone().unwrap());
                let mut lines = Vec::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    lines.push(line);
                }
                let authorized = lines.iter().any(|l| l == "Authorization: Bearer t0k\r\n")
                    && lines.iter().any(|l| l == "Host: localhost\r\n");
                let body = r#"{"state":"reconnecting"}"#;
                let reply = if authorized {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".into()
                };
                let mut stream = stream;
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        let control = HttpControl::new(&token_file);
        assert_eq!(control.status().unwrap().state, KernelState::Reconnecting);
        fs::write(
            &token_file,
            format!(r#"{{"addr":"{addr}","token":"wrong"}}"#),
        )
        .unwrap();
        assert_eq!(control.status(), None, "a 401 is no answer");
        server.join().unwrap();

        fs::write(&token_file, r#"{"addr":"192.0.2.1:9","token":"t"}"#).unwrap();
        assert_eq!(control.status(), None, "never dials off loopback");
        fs::remove_dir_all(&dir).unwrap();
    }
}
