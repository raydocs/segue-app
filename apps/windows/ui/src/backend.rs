//! The tray app's core (`segue-app-core`) on a tokio runtime of its own:
//! named pipes, HTTPS and timers run there, never on NSH's engine thread.
//! The window reads one `Screen` signal; actions and the status push write
//! it when their future ends.

use std::future::Future;
use std::sync::{Arc, OnceLock};

use segue_app_core::account::{self, Account};
use segue_app_core::app::App;
use segue_app_core::cloud::{self, CloudConfig, CloudTransport};
use segue_app_core::{loopback_proxy, pipe, telemetry, update};
use tokio::runtime::Runtime;

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static CORE: OnceLock<Arc<App>> = OnceLock::new();

pub fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("segue-core")
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// The app's core: the real one `main` installs, else (tests, non-Windows
/// runs) one on the fixture pipe that `SEGUE_FAKE_PIPE` names.
pub fn core() -> Arc<App> {
    Arc::clone(CORE.get_or_init(|| {
        Arc::new(App::with_env(
            pipe::Transport::from_env(),
            loopback_proxy::from_env(),
            Account::unconfigured(),
        ))
    }))
}

/// Builds the real core once, before the window opens.
pub fn install() {
    let app = App::with_env(
        pipe::Transport::from_env(),
        loopback_proxy::from_env(),
        account(),
    )
    .with_telemetry(telemetry::Telemetry::new(telemetry::default_dir()));
    let _ = CORE.set(Arc::new(app));
}

/// Runs `work` on the core's runtime; `done` gets its result back on the
/// engine thread.
pub fn run<T, Fut>(work: Fut, done: impl FnOnce(T) + 'static)
where
    T: Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let handle = runtime().spawn(work);
    nsh_core::prelude::spawn(async move {
        if let Ok(value) = handle.await {
            done(value);
        }
    });
}

/// Status is pushed, not polled: one `status_wait` stays open and a new
/// screen comes only when the service's status changes. The update check
/// and telemetry run beside it, never on a protection action's path.
pub fn start_loops(changes: tokio::sync::mpsc::UnboundedSender<()>) {
    let rt = runtime();
    let status = core();
    rt.spawn(async move {
        let mut since = String::new();
        loop {
            let (_, digest) = status.wait_status(&since).await;
            if changes.send(()).is_err() {
                return;
            }
            // After an outage request a fresh snapshot, even if the service
            // recovered to exactly the same state as before the failure.
            let next = digest.unwrap_or_default();
            if next.is_empty() || since == next {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            since = next;
        }
    });
    let updates = core();
    rt.spawn(async move {
        // Its signature check reads all of Segue.exe: not before the
        // window shows.
        if let Ok(updater) = tokio::task::spawn_blocking(updater).await {
            updates.set_updater(updater);
        }
        loop {
            updates.check_update().await;
            tokio::time::sleep(update::CHECK_INTERVAL).await;
        }
    });
    let tickets = core();
    rt.spawn(async move {
        loop {
            let wait = tickets.renew_ticket_if_due().await;
            tokio::time::sleep(wait).await;
        }
    });
    let shared = core();
    rt.spawn(async move {
        if let Some(event) = shared.telemetry().take_unclean_exit() {
            shared.telemetry().record(event);
        }
        let mut since_health = telemetry::HEALTH_INTERVAL;
        loop {
            let health = since_health >= telemetry::HEALTH_INTERVAL;
            if health {
                since_health = std::time::Duration::ZERO;
            }
            shared.telemetry_tick(health).await;
            tokio::time::sleep(telemetry::FLUSH_INTERVAL).await;
            since_health += telemetry::FLUSH_INTERVAL;
        }
    });
}

/// `Segue.exe --survey <file>`: this user's proxy conflicts as JSON, for
/// the W7 matrix (a windows-subsystem exe has no stdout). `None` when the
/// arguments ask for something else.
pub fn survey_mode() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let [_, flag, path] = args.as_slice() else {
        return None;
    };
    if flag != "--survey" {
        return None;
    }
    let conflicts = loopback_proxy::from_env().survey().conflicts;
    let json = serde_json::to_string(&conflicts).unwrap_or_default();
    Some(if std::fs::write(path, json).is_ok() {
        0
    } else {
        1
    })
}

/// The account for this build's `cloud.json`; without one, no account
/// section and no sign-in gate. The refresh token lives in Credential
/// Manager, the sync floors in `%LOCALAPPDATA%\Segue\account.json`.
fn account() -> Account {
    let Some(config) = CloudConfig::load() else {
        return Account::unconfigured();
    };
    let Ok(cloud) = CloudTransport::new(&config, runtime().handle()) else {
        return Account::unconfigured();
    };
    #[cfg(windows)]
    let credentials: Box<dyn account::Credentials> =
        Box::new(account::WindowsCredentials::new(&config.account_key()));
    #[cfg(not(windows))]
    let credentials: Box<dyn account::Credentials> =
        Box::new(account::MemoryCredentials::default());
    let state_file = std::env::var_os("LOCALAPPDATA").map(|dir| {
        std::path::PathBuf::from(dir)
            .join("Segue")
            .join("account.json")
    });
    let device = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|name| !name.trim().is_empty())
        .map_or_else(
            || "Windows PC".to_owned(),
            |name| name.chars().take(64).collect(),
        );
    Account::new(
        Some(config),
        Some(Box::new(cloud)),
        credentials,
        state_file,
        account::unix_now,
        device,
    )
}

/// The release feed reader for this build's `cloud.json`, verified with its
/// policy keys. Its own transport, so the feed request never carries the
/// account's session, as on the Mac.
fn updater() -> Option<update::Updater> {
    let config = CloudConfig::load()?;
    let feed = CloudTransport::new(&config, runtime().handle()).ok()?;
    update::Updater::for_running_app(Box::new(feed), cloud::trusted(&config.policy_public_keys))
        .map(|updater| updater.with_entries(config.base_urls().unwrap_or_default()))
}
