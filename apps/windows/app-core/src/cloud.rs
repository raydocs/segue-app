//! The Segue cloud over HTTPS: `cloud.json` and the app's
//! [`segue_client::HttpTransport`]. Same endpoints, timeouts and failover as
//! the macOS `LiveCloudClient`: each endpoint in `api_urls` (then
//! `base_url`) is tried in order, starting from the one that last answered;
//! an endpoint gets 6 s to connect and to send each byte, first byte
//! included, and 60 s for the whole response. A transport failure or a 502,
//! 503 or 504 moves on to the next endpoint with the same session token.
//! No proxy, no cookies, no redirects.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use segue_client::{
    ApiRequest, ApiResponse, HttpTransport, Method, PolicyKeyRef, Secret, TransportError,
    TrustedKey,
};
use serde::Deserialize;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const DEFAULT_DOMESTIC_DNS: [&str; 2] = ["223.5.5.5:53", "119.29.29.29:53"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KeyJson {
    pub key_id: u32,
    pub public_key: String,
}

/// `cloud.json`, the same file as the Mac app's. The installer puts it next
/// to `Segue.exe` (and next to `SegueService.exe`, whose copy decides what
/// the service trusts), so a user-writable file never chooses the keys or
/// the endpoints that receive credentials.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CloudConfig {
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_urls: Option<Vec<String>>,
    pub catalog_public_keys: Vec<KeyJson>,
    pub policy_public_keys: Vec<KeyJson>,
    pub ticket_public_keys: Vec<KeyJson>,
    #[serde(default)]
    pub dns_domestic: Option<Vec<String>>,
    #[serde(default)]
    pub allow_insecure_loopback: Option<bool>,
}

impl CloudConfig {
    /// `cloud.json` beside the executable. Debug builds may name another
    /// file in `SEGUE_CLOUD_JSON`.
    pub fn load() -> Option<Self> {
        let path = cfg!(debug_assertions)
            .then(|| std::env::var_os("SEGUE_CLOUD_JSON").map(PathBuf::from))
            .flatten()
            .or_else(|| Some(std::env::current_exe().ok()?.parent()?.join("cloud.json")))?;
        Self::read(&path)
    }

    pub fn read(path: &Path) -> Option<Self> {
        if std::fs::metadata(path).ok()?.len() > MAX_CONFIG_BYTES {
            return None;
        }
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    }

    /// `api_urls` then `base_url`, each `https://` (or `http://` to a
    /// loopback host when `allow_insecure_loopback`), without credentials,
    /// fragment or trailing slash, duplicates dropped.
    pub fn base_urls(&self) -> Result<Vec<String>, ()> {
        let mut out: Vec<String> = Vec::new();
        let raw = self.api_urls.iter().flatten().chain(self.base_url.iter());
        for url in raw {
            let url = self.validate(url.trim())?;
            if !out.contains(&url) {
                out.push(url);
            }
        }
        if out.is_empty() {
            return Err(());
        }
        Ok(out)
    }

    fn validate(&self, raw: &str) -> Result<String, ()> {
        let parsed = reqwest::Url::parse(raw).map_err(|_| ())?;
        let host = parsed.host_str().ok_or(())?.to_ascii_lowercase();
        if raw.contains('@') || raw.contains('#') || parsed.query().is_some() {
            return Err(());
        }
        let loopback = matches!(host.as_str(), "127.0.0.1" | "[::1]" | "::1" | "localhost");
        match parsed.scheme() {
            "https" => {}
            "http" if loopback && self.allow_insecure_loopback == Some(true) => {}
            _ => return Err(()),
        }
        Ok(parsed.as_str().trim_end_matches('/').to_owned())
    }

    pub fn domestic_dns(&self) -> Vec<String> {
        match &self.dns_domestic {
            Some(list) if !list.is_empty() => list.clone(),
            _ => DEFAULT_DOMESTIC_DNS.map(String::from).to_vec(),
        }
    }

    /// Where the credential store files this account.
    pub fn account_key(&self) -> String {
        self.base_urls()
            .ok()
            .and_then(|urls| urls.into_iter().next())
            .unwrap_or_else(|| "default".into())
    }

    pub fn policy_key_refs(&self) -> Vec<PolicyKeyRef> {
        self.policy_public_keys
            .iter()
            .map(|k| PolicyKeyRef {
                key_id: k.key_id,
                public_key: k.public_key.trim().to_owned(),
            })
            .collect()
    }
}

/// Keys as `segue-client` takes them. A key that is not 32 bytes of base64
/// is left out, so admission fails closed with `unknown_key` or `no_key`.
pub fn trusted(keys: &[KeyJson]) -> Vec<TrustedKey> {
    use base64::Engine;
    keys.iter()
        .filter_map(|k| {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(k.public_key.trim())
                .ok()?;
            Some(TrustedKey {
                key_id: k.key_id,
                public_key: raw.try_into().ok()?,
            })
        })
        .collect()
}

/// The app's HTTP client. Holds the signed-in session's access token in
/// memory and sends it on every request outside `/api/v1/auth/`, whichever
/// endpoint answers.
pub struct CloudTransport {
    urls: Vec<String>,
    client: reqwest::Client,
    runtime: tokio::runtime::Runtime,
    client_header: String,
    preferred: Mutex<usize>,
    access_token: Mutex<Option<Secret>>,
}

impl CloudTransport {
    pub fn new(config: &CloudConfig) -> Result<Self, TransportError> {
        Self::with_timeouts(config, CONNECT_TIMEOUT, RESPONSE_TIMEOUT)
    }

    pub fn with_timeouts(
        config: &CloudConfig,
        connect: Duration,
        response: Duration,
    ) -> Result<Self, TransportError> {
        let urls = config.base_urls().map_err(|()| TransportError::Refused)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect)
            .read_timeout(connect)
            .timeout(response)
            .build()
            .map_err(|_| TransportError::Unavailable)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| TransportError::Unavailable)?;
        Ok(Self {
            urls,
            client,
            runtime,
            client_header: format!("windows/{}", env!("CARGO_PKG_VERSION")),
            preferred: Mutex::new(0),
            access_token: Mutex::new(None),
        })
    }

    pub fn set_access_token(&self, token: Option<&str>) {
        *self.access_token.lock().expect("token lock") = token.map(Secret::new);
    }

    async fn attempt(&self, base: &str, req: &ApiRequest) -> Result<ApiResponse, TransportError> {
        let url = format!("{base}{}", req.path);
        let method = match req.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut request = self
            .client
            .request(method, url)
            .header("Accept", "application/json")
            .header("X-Segue-Client", &self.client_header);
        if !req.path.starts_with("/api/v1/auth/") {
            if let Some(token) = self.access_token.lock().expect("token lock").as_ref() {
                let mut value = b"Bearer ".to_vec();
                value.extend_from_slice(token.expose());
                let value = reqwest::header::HeaderValue::from_bytes(&value)
                    .map_err(|_| TransportError::Refused)?;
                request = request.header(reqwest::header::AUTHORIZATION, value);
            }
        }
        if let Some(body) = &req.body {
            request = request
                .header("Content-Type", "application/json")
                .body(body.clone());
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| TransportError::Unavailable)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| TransportError::Unavailable)?
        {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(TransportError::Refused);
            }
        }
        Ok(ApiResponse { status, body })
    }
}

impl HttpTransport for CloudTransport {
    /// Blocks; call it off the UI's async runtime (`spawn_blocking`).
    fn send(&self, req: &ApiRequest) -> Result<ApiResponse, TransportError> {
        let start = *self.preferred.lock().expect("preferred lock") % self.urls.len();
        let mut last = Err(TransportError::Unavailable);
        for offset in 0..self.urls.len() {
            let index = (start + offset) % self.urls.len();
            let result = self.runtime.block_on(self.attempt(&self.urls[index], req));
            match result {
                Ok(response) if matches!(response.status, 502..=504) => last = Ok(response),
                Ok(response) => {
                    *self.preferred.lock().expect("preferred lock") = index;
                    return Ok(response);
                }
                Err(TransportError::Refused) => return Err(TransportError::Refused),
                Err(error) => last = Err(error),
            }
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use super::*;

    type Seen = Arc<Mutex<Vec<(u16, String)>>>;

    /// A loopback HTTP server. `reply` is `None` to accept and never answer.
    fn server(reply: Option<(u16, &'static str)>, seen: &Seen) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::clone(seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                seen.lock().unwrap().push((port, head));
                let Some((status, body)) = reply else {
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        port
    }

    fn config(ports: &[u16]) -> CloudConfig {
        CloudConfig {
            base_url: None,
            api_urls: Some(
                ports
                    .iter()
                    .map(|p| format!("http://127.0.0.1:{p}/"))
                    .collect(),
            ),
            catalog_public_keys: Vec::new(),
            policy_public_keys: Vec::new(),
            ticket_public_keys: Vec::new(),
            dns_domestic: None,
            allow_insecure_loopback: Some(true),
        }
    }

    fn get(path: &str) -> ApiRequest {
        ApiRequest {
            method: Method::Get,
            path: path.into(),
            body: None,
        }
    }

    #[test]
    fn fails_over_in_order_keeps_the_session_and_remembers_the_endpoint() {
        let seen: Seen = Arc::default();
        let silent = server(None, &seen);
        let busy = server(Some((503, "{}")), &seen);
        let good = server(Some((200, r#"{"ok":true}"#)), &seen);
        let cloud = CloudTransport::with_timeouts(
            &config(&[silent, busy, good]),
            Duration::from_millis(300),
            Duration::from_secs(2),
        )
        .unwrap();
        cloud.set_access_token(Some("tok-1"));

        let started = Instant::now();
        let reply = cloud.send(&get("/api/v1/bootstrap")).unwrap();
        assert_eq!(
            (reply.status, reply.body.as_slice()),
            (200, &br#"{"ok":true}"#[..])
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the silent endpoint was given up after the first-byte timeout"
        );
        let order: Vec<u16> = seen.lock().unwrap().iter().map(|(p, _)| *p).collect();
        assert_eq!(order, [silent, busy, good]);
        assert!(seen.lock().unwrap().iter().all(|(_, head)| head
            .to_ascii_lowercase()
            .contains("authorization: bearer tok-1")));

        // The next request starts at the endpoint that answered, and an
        // auth request carries no bearer.
        seen.lock().unwrap().clear();
        cloud.send(&get("/api/v1/auth/refresh")).unwrap();
        let after = seen.lock().unwrap().clone();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].0, good);
        assert!(!after[0].1.to_ascii_lowercase().contains("authorization"));
    }

    #[test]
    fn a_client_error_does_not_fail_over() {
        let seen: Seen = Arc::default();
        let first = server(
            Some((401, r#"{"error":{"code":"X","message":"m"}}"#)),
            &seen,
        );
        let second = server(Some((200, "{}")), &seen);
        let cloud = CloudTransport::new(&config(&[first, second])).unwrap();
        assert_eq!(cloud.send(&get("/api/v1/bootstrap")).unwrap().status, 401);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn base_urls_refuse_plain_http_credentials_and_fragments() {
        let mut c = config(&[]);
        c.api_urls = Some(vec![
            "https://a.example/".into(),
            "https://a.example".into(),
            "https://b.example/v".into(),
        ]);
        c.allow_insecure_loopback = None;
        assert_eq!(
            c.base_urls().unwrap(),
            ["https://a.example", "https://b.example/v"]
        );
        for bad in [
            "http://a.example",
            "http://127.0.0.1:8787",
            "https://u:p@a.example",
            "https://a.example/#x",
            "ftp://a.example",
        ] {
            c.api_urls = Some(vec![bad.into()]);
            assert!(c.base_urls().is_err(), "{bad}");
        }
    }
}
