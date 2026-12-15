//! The latest `status` reply line, for `status_wait`. The service loop
//! publishes after every tick. Path measurements ride the next state change
//! or timeout instead of waking a waiting tray on every control PONG.

use std::sync::{Condvar, Mutex};
use std::time::Duration;

use serde_json::Value;

use crate::protocol::{status_digest, STATUS_WAIT_MAX_MS};

#[derive(Default)]
struct Latest {
    line: Vec<u8>,
    digest: String,
    state: Option<Value>,
    revision: u64,
}

// Keep the wire digest byte-exact for both old and new clients. Only mask
// numeric jitter in the private comparison; missing samples, lost carriers,
// changed exits and all protection fields still break the wait.
fn wake_state(line: &[u8]) -> Option<Value> {
    let mut reply: Value = serde_json::from_slice(line).ok()?;
    let raw = reply.get_mut("status")?.get_mut("kernel_status_json")?;
    let mut kernel: Value = serde_json::from_str(raw.as_str()?).ok()?;
    for exit in kernel.get_mut("exits")?.as_array_mut()? {
        if let Some(quality) = exit.get_mut("quality") {
            for name in ["srtt_ms", "loss"] {
                if let Some(Value::Number(n)) = quality.get_mut(name) {
                    *n = 0.into();
                }
            }
        }
    }
    *raw = kernel;
    Some(reply)
}

#[derive(Default)]
pub struct StatusFeed {
    latest: Mutex<Latest>,
    changed: Condvar,
}

impl StatusFeed {
    pub fn publish(&self, line: Vec<u8>) {
        let mut latest = self.latest.lock().unwrap_or_else(|p| p.into_inner());
        if latest.line == line {
            return;
        }
        let state = wake_state(&line);
        if state.is_none() || latest.state != state {
            latest.revision = latest.revision.wrapping_add(1);
            self.changed.notify_all();
        }
        latest.state = state;
        latest.digest = status_digest(&line);
        latest.line = line;
    }

    /// Catch a client up immediately on entry. Once parked, even a spurious
    /// wake must wait for a state change or the client's original deadline.
    pub fn wait(&self, since: &str, timeout_ms: u64) -> Option<Vec<u8>> {
        let mut latest = self.latest.lock().unwrap_or_else(|p| p.into_inner());
        if latest.line.is_empty() || latest.digest == since {
            let revision = latest.revision;
            let timeout = Duration::from_millis(timeout_ms.min(STATUS_WAIT_MAX_MS));
            latest = self
                .changed
                .wait_timeout_while(latest, timeout, |s| s.revision == revision)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        (!latest.line.is_empty()).then(|| latest.line.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn measurements_ride_the_timeout_but_protection_faults_and_nodes_wake() {
        let line = |kernel: &Value, held: bool| {
            json!({"status":{"held":held, "kernel_status_json":kernel.to_string()}})
                .to_string()
                .into_bytes()
        };
        let feed = Arc::new(StatusFeed::default());
        let mut k = json!({"current_exit":"ny", "exits":["old", {"name":"ny",
            "quality":{"srtt_ms":32,"loss":0.0,"stalls":0}, "carrier":{"rung":0}}]});
        let first = line(&k, true);
        feed.publish(first.clone());
        k["exits"][1]["quality"]["srtt_ms"] = json!(42);
        k["exits"][1]["quality"]["loss"] = json!(0.01);
        let next = line(&k, true);
        assert_eq!(wake_state(&first), wake_state(&next));
        let publisher = Arc::clone(&feed);
        let sample = next.clone();
        let task = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            publisher.publish(sample);
        });
        let start = Instant::now();
        let received = feed.wait(&status_digest(&first), 200);
        task.join().unwrap();
        assert_eq!(received, Some(next.clone()));
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert_ne!(wake_state(&next), wake_state(&line(&k, false)));
        for (path, value) in [
            ("/current_exit", json!("old")),
            ("/exits/1/quality/stalls", json!(1)),
            ("/exits/1/quality/srtt_ms", Value::Null),
            ("/exits/1/carrier/rung", json!(1)),
        ] {
            let mut changed = k.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert_ne!(
                wake_state(&next),
                wake_state(&line(&changed, true)),
                "{path}"
            );
        }
    }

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
