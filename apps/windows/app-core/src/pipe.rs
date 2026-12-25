//! Line-framed transport to the service and release pipes: write one JSON
//! object and a newline, read one line back. Each request opens its own pipe
//! connection, so a wedged service can only stall the request that met it.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::fake::FakeService;

pub const SERVICE_PIPE: &str = r"\\.\pipe\segue-service";
pub const RELEASE_PIPE: &str = r"\\.\pipe\segue-release";
/// `diagnostics_read` with `include_dumps` carries up to 16 MiB of crash
/// dumps as base64.
pub const MAX_REPLY_BYTES: u64 = 32 << 20;
pub const TRANSACT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeError {
    /// No pipe by that name: the service is not installed or not running.
    NotInstalled,
    /// The pipe DACL refused this user.
    AccessDenied,
    /// The peer closed before a full reply line.
    Closed,
    TimedOut,
    Failed,
}

#[cfg(test)]
type DuplexOpener = dyn Fn(&str) -> Result<tokio::io::DuplexStream, PipeError> + Send + Sync;

pub enum Transport {
    #[cfg(windows)]
    NamedPipe,
    /// The same envelopes to a service with other endpoint names: a pipe on
    /// Windows, a Unix socket path elsewhere.
    Endpoints { service: String, release: String },
    /// The fixture-backed service in `fake.rs`, on an in-process pipe.
    Fake(Arc<FakeService>),
    #[cfg(test)]
    Duplex(Arc<DuplexOpener>),
}

impl Transport {
    /// Windows release builds always use the real pipes. Debug builds use the
    /// fake when `SEGUE_FAKE_PIPE` names a scenario; other platforms, which
    /// have no service at all, always use it.
    pub fn from_env() -> Self {
        let scenario = std::env::var("SEGUE_FAKE_PIPE").ok();
        #[cfg(windows)]
        if !cfg!(debug_assertions) || scenario.is_none() {
            return Transport::NamedPipe;
        }
        Transport::Fake(Arc::new(FakeService::new(
            scenario.as_deref().unwrap_or("off"),
        )))
    }

    pub async fn transact(&self, pipe: &str, request: &[u8]) -> Result<Vec<u8>, PipeError> {
        self.transact_within(pipe, request, TRANSACT_TIMEOUT).await
    }

    /// [`Transport::transact`] with its own deadline, for `status_wait`.
    pub async fn transact_within(
        &self,
        pipe: &str,
        request: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, PipeError> {
        let round_trip = async {
            match self {
                #[cfg(windows)]
                Transport::NamedPipe => exchange(named::open(pipe).await?, request).await,
                Transport::Endpoints { service, release } => {
                    let name = if pipe == RELEASE_PIPE {
                        release
                    } else {
                        service
                    };
                    exchange(named::open(name).await?, request).await
                }
                Transport::Fake(service) => exchange(service.open(pipe)?, request).await,
                #[cfg(test)]
                Transport::Duplex(open) => exchange(open(pipe)?, request).await,
            }
        };
        tokio::time::timeout(timeout, round_trip)
            .await
            .unwrap_or(Err(PipeError::TimedOut))
    }
}

/// One request line out, one reply line back, without the newline.
pub async fn exchange<S>(stream: S, request: &[u8]) -> Result<Vec<u8>, PipeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = BufReader::new(stream);
    let mut framed = Vec::with_capacity(request.len() + 1);
    framed.extend_from_slice(request);
    framed.push(b'\n');
    let writer = stream.get_mut();
    writer
        .write_all(&framed)
        .await
        .map_err(|_| PipeError::Closed)?;
    writer.flush().await.map_err(|_| PipeError::Closed)?;
    let mut line = Vec::new();
    (&mut stream)
        .take(MAX_REPLY_BYTES + 1)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| PipeError::Failed)?;
    match line.pop() {
        Some(b'\n') => Ok(line),
        _ if line.len() as u64 >= MAX_REPLY_BYTES => Err(PipeError::Failed),
        _ => Err(PipeError::Closed),
    }
}

#[cfg(unix)]
mod named {
    use std::io::ErrorKind;

    use tokio::net::UnixStream;

    use super::PipeError;

    pub async fn open(path: &str) -> Result<UnixStream, PipeError> {
        UnixStream::connect(path).await.map_err(|e| match e.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => PipeError::NotInstalled,
            ErrorKind::PermissionDenied => PipeError::AccessDenied,
            _ => PipeError::Failed,
        })
    }
}

#[cfg(windows)]
mod named {
    use std::io::ErrorKind;
    use std::time::Duration;

    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

    use super::PipeError;

    const ERROR_PIPE_BUSY: i32 = 231;

    /// Opens with tokio's default `SECURITY_IDENTIFICATION` quality of
    /// service, so the service can read this caller's token but never
    /// impersonate it. A busy pipe is retried until the caller's timeout.
    pub async fn open(name: &str) -> Result<NamedPipeClient, PipeError> {
        loop {
            match ClientOptions::new().open(name) {
                Ok(client) => return Ok(client),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => {
                    return Err(match e.kind() {
                        ErrorKind::NotFound => PipeError::NotInstalled,
                        ErrorKind::PermissionDenied => PipeError::AccessDenied,
                        _ => PipeError::Failed,
                    })
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::windows::named_pipe::ServerOptions;

        use super::super::{exchange, PipeError};
        use super::open;
        use crate::protocol::{fixtures, Envelope};

        #[tokio::test]
        async fn round_trips_the_status_fixture_over_a_real_named_pipe() {
            let name = format!(r"\\.\pipe\segue-ui-test-{}", std::process::id());
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&name)
                .unwrap();
            let service = tokio::spawn(async move {
                server.connect().await.unwrap();
                let mut server = BufReader::new(server);
                let mut request = Vec::new();
                server.read_until(b'\n', &mut request).await.unwrap();
                let reply: serde_json::Value =
                    serde_json::from_str(fixtures::HELPER_STATUS).unwrap();
                let mut line = serde_json::to_vec(&reply).unwrap();
                line.push(b'\n');
                server.get_mut().write_all(&line).await.unwrap();
                request
            });
            let reply = exchange(
                open(&name).await.unwrap(),
                &Envelope::status_read().encode(),
            )
            .await
            .unwrap();
            let status = Envelope::decode(&reply).unwrap().status.unwrap();
            assert!(status.armed);
            let request = service.await.unwrap();
            assert_eq!(request.last(), Some(&b'\n'));
            assert!(Envelope::decode(&request[..request.len() - 1]).is_ok());

            let missing = format!(r"\\.\pipe\segue-ui-missing-{}", std::process::id());
            assert_eq!(open(&missing).await.err(), Some(PipeError::NotInstalled));
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn a_reply_needs_its_newline_and_a_bounded_size() {
        let (client, mut server) = duplex(1 << 16);
        let service = tokio::spawn(async move {
            let mut request = vec![0; 5];
            server.read_exact(&mut request).await.unwrap();
            server.write_all(b"{\"a\":").await.unwrap();
            request
        });
        assert_eq!(exchange(client, b"ping").await, Err(PipeError::Closed));
        assert_eq!(service.await.unwrap(), b"ping\n");

        let (client, mut server) = duplex(1 << 16);
        tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..=(MAX_REPLY_BYTES / chunk.len() as u64) {
                if server.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        });
        assert_eq!(exchange(client, b"ping").await, Err(PipeError::Failed));
    }
}
