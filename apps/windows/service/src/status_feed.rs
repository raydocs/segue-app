//! The latest `status` reply line, for `status_wait`. The service loop
//! publishes after every tick; a waiting pipe connection gets the line as
//! soon as it differs from the one its app already has, or the current one
//! when the wait runs out. The tray app then needs no timer: it holds one
//! wait open and re-renders only on change.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::protocol::{status_digest, STATUS_WAIT_MAX_MS};

#[derive(Default)]
pub struct StatusFeed {
    /// The line and its digest; empty until the first publish.
    latest: Mutex<(Vec<u8>, String)>,
    changed: Condvar,
}

impl StatusFeed {
    pub fn publish(&self, line: Vec<u8>) {
        let digest = status_digest(&line);
        let mut latest = self.latest.lock().unwrap_or_else(|p| p.into_inner());
        if latest.1 != digest {
            *latest = (line, digest);
            self.changed.notify_all();
        }
    }

    /// The latest line once its digest differs from `since`, or whatever is
    /// latest when `timeout_ms` (capped) runs out. `None` when nothing was
    /// ever published.
    pub fn wait(&self, since: &str, timeout_ms: u64) -> Option<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(STATUS_WAIT_MAX_MS));
        let mut latest = self.latest.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if !latest.0.is_empty() && latest.1 != since {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            latest = self
                .changed
                .wait_timeout(latest, left)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        (!latest.0.is_empty()).then(|| latest.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_wait_returns_on_change_and_holds_while_unchanged() {
        let feed = Arc::new(StatusFeed::default());
        assert_eq!(feed.wait("", 10), None, "nothing published yet");
        feed.publish(b"{\"a\":1}\n".to_vec());
        let a = status_digest(b"{\"a\":1}");
        assert_eq!(feed.wait("", 10_000).as_deref(), Some(&b"{\"a\":1}\n"[..]));

        // Republishing the same line wakes nobody; a waiter on it times out
        // with the same line.
        let started = Instant::now();
        feed.publish(b"{\"a\":1}\n".to_vec());
        assert_eq!(feed.wait(&a, 150).as_deref(), Some(&b"{\"a\":1}\n"[..]));
        assert!(started.elapsed() >= Duration::from_millis(150));

        // A change wakes a waiter long before its timeout.
        let waiter = {
            let feed = Arc::clone(&feed);
            let a = a.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                (feed.wait(&a, 60_000), started.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        feed.publish(b"{\"a\":2}\n".to_vec());
        let (line, took) = waiter.join().unwrap();
        assert_eq!(line.as_deref(), Some(&b"{\"a\":2}\n"[..]));
        assert!(took < Duration::from_secs(5));
    }
}
