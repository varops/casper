//! Versioned outbound webhook events with a persistent queue, HMAC-SHA256
//! signatures, and bounded retries. At-least-once delivery: receivers must
//! deduplicate on the `X-Casper-Delivery` header.
use crate::{
    config::{Webhook, duration},
    store::Store,
};
use anyhow::{Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::blocking::Client;
use rusqlite::params;
use sha2::Sha256;
use std::{thread, time::Duration};
use uuid::Uuid;

/// Significant transitions worth notifying about. Internal bookkeeping
/// activity (inventory refreshes, cursor resets) never leaves the host.
const CURATED: [&str; 5] = [
    "incident.detected",
    "incident.reopened",
    "incident.resolved",
    "service.restarted",
    "container.restarted",
];
const MAX_ATTEMPTS: u32 = 8;
const DELIVERED_KEEP: usize = 256;

#[derive(Debug, Clone, serde::Serialize)]
pub struct OutboxRow {
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub payload: serde_json::Value,
    pub attempts: u32,
    pub created_at: i64,
    pub next_at: i64,
    pub status: String,
    pub last_error: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn signature(secret: &str, timestamp: i64, body: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    Mac::update(&mut mac, format!("{timestamp}.{body}").as_bytes());
    hex(&mac.finalize().into_bytes())
}

/// Retry delay after the nth failed attempt (0-based): the configured base
/// doubling to a one-hour ceiling.
fn backoff(base: i64, attempts: u32) -> i64 {
    (base << attempts.min(7)).min(3600)
}

impl Store {
    /// Move new curated activity rows and terminal investigations into the
    /// outbox. The cursor only advances once events are durably queued, so a
    /// crash before this transaction commits loses nothing.
    fn claim_events(&mut self, max_pending: usize, now: i64) -> Result<usize> {
        let tx = self.write()?;
        let pending: i64 = tx.query_row(
            "SELECT count(*) FROM webhook_outbox WHERE status='pending'",
            [],
            |r| r.get(0),
        )?;
        if pending >= max_pending as i64 {
            // Leave the cursor in place; capacity frees as deliveries prune.
            return Ok(0);
        }
        let cursor: i64 = tx
            .query_row(
                "SELECT activity_id FROM webhook_cursor WHERE id=1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let latest: i64 =
            tx.query_row("SELECT COALESCE(max(id),0) FROM activity", [], |r| r.get(0))?;
        let host: Option<String> = tx
            .query_row("SELECT data FROM inventory WHERE id=1", [], |r| {
                r.get::<_, String>(0)
            })
            .ok()
            .and_then(|data| {
                serde_json::from_str::<serde_json::Value>(&data)
                    .ok()?
                    .get("hostname")?
                    .as_str()
                    .map(str::to_owned)
            });
        let curated = CURATED
            .iter()
            .map(|event| format!("'{event}'"))
            .collect::<Vec<_>>()
            .join(",");
        let mut statement = tx.prepare(&format!(
            "SELECT id,timestamp,event,incident_id,details FROM activity
             WHERE id>?1 AND event IN ({curated}) ORDER BY id LIMIT 64"
        ))?;
        let rows: Vec<(i64, i64, String, Option<String>, String)> = statement
            .query_map([cursor], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        drop(statement);
        let mut claimed = 0;
        let mut exhausted_capacity = false;
        let mut last_claimed = cursor;
        for (row, timestamp, event, incident_id, details) in rows {
            if pending + claimed >= max_pending as i64 {
                // Advance only past claimed rows; the rest stay claimable.
                exhausted_capacity = true;
                break;
            }
            last_claimed = row;
            let id = format!("evt_{}", Uuid::new_v4().simple());
            let details: serde_json::Value =
                serde_json::from_str(&details).unwrap_or(serde_json::Value::String(details));
            let mut payload = serde_json::json!({
                "version": 1,
                "id": id,
                "type": event,
                "timestamp": timestamp,
                "details": details,
            });
            if let Some(host) = &host {
                payload["host"] = serde_json::Value::String(host.clone());
            }
            if let Some(incident_id) = &incident_id {
                payload["incident_id"] = serde_json::Value::String(incident_id.clone());
            }
            tx.execute(
                "INSERT OR IGNORE INTO webhook_outbox(id,source,type,payload,created_at,next_at)
                 VALUES(?1,?2,?3,?4,?5,?5)",
                params![
                    id,
                    format!("activity:{row}"),
                    event,
                    payload.to_string(),
                    now
                ],
            )?;
            claimed += 1;
        }
        // Terminal investigations are events too. `INSERT OR IGNORE` on the
        // unique source key keeps restarts from duplicating them.
        let mut statement = tx.prepare(
            "SELECT id,incident_id,status,updated_at FROM investigations
             WHERE status IN ('completed','failed') LIMIT 256",
        )?;
        let investigations: Vec<(String, Option<String>, String, i64)> = statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        drop(statement);
        for (id, incident_id, status, updated_at) in investigations {
            if pending + claimed >= max_pending as i64 {
                break;
            }
            let event = format!("investigation.{status}");
            let event_id = format!("evt_{}", Uuid::new_v4().simple());
            let mut payload = serde_json::json!({
                "version": 1,
                "id": event_id,
                "type": event,
                "timestamp": updated_at,
                "details": {"investigation_id": id, "status": status},
            });
            if let Some(host) = &host {
                payload["host"] = serde_json::Value::String(host.clone());
            }
            if let Some(incident_id) = &incident_id {
                payload["incident_id"] = serde_json::Value::String(incident_id.clone());
            }
            claimed += tx.execute(
                "INSERT OR IGNORE INTO webhook_outbox(id,source,type,payload,created_at,next_at)
                 VALUES(?1,?2,?3,?4,?5,?5)",
                params![
                    event_id,
                    format!("investigation:{id}"),
                    event,
                    payload.to_string(),
                    now
                ],
            )? as i64;
        }
        let new_cursor = if exhausted_capacity {
            last_claimed
        } else {
            latest
        };
        if new_cursor > cursor {
            tx.execute(
                "INSERT INTO webhook_cursor VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET activity_id=excluded.activity_id",
                [new_cursor],
            )?;
        }
        tx.commit()?;
        Ok(claimed as usize)
    }

    fn due_events(&self, now: i64, limit: usize) -> Result<Vec<OutboxRow>> {
        let mut statement = self.conn.prepare(
            "SELECT id,type,payload,attempts,created_at,next_at,status,last_error
             FROM webhook_outbox WHERE status='pending' AND next_at<=?1
             ORDER BY created_at LIMIT ?2",
        )?;
        let rows = statement
            .query_map(params![now, limit as i64], |r| {
                Ok(OutboxRow {
                    id: r.get(0)?,
                    event_type: r.get(1)?,
                    payload: serde_json::from_str(&r.get::<_, String>(2)?)
                        .unwrap_or(serde_json::Value::Null),
                    attempts: r.get(3)?,
                    created_at: r.get(4)?,
                    next_at: r.get(5)?,
                    status: r.get(6)?,
                    last_error: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    fn mark_delivered(&mut self, id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE webhook_outbox SET status='delivered',last_error=NULL WHERE id=?1",
            [id],
        )?;
        Ok(())
    }

    fn mark_attempt_failed(
        &mut self,
        row: &OutboxRow,
        error: &str,
        now: i64,
        retry_base: i64,
    ) -> Result<()> {
        let attempts = row.attempts + 1;
        let (status, next_at) = if attempts >= MAX_ATTEMPTS {
            ("failed", now)
        } else {
            ("pending", now + backoff(retry_base, row.attempts))
        };
        self.conn.execute(
            "UPDATE webhook_outbox SET attempts=?1,status=?2,next_at=?3,last_error=?4 WHERE id=?5",
            params![
                attempts,
                status,
                next_at,
                &error[..error.len().min(200)],
                row.id
            ],
        )?;
        Ok(())
    }

    /// Earliest scheduled delivery time across the pending queue.
    fn next_pending_at(&self) -> Result<Option<i64>> {
        let next = self.conn.query_row(
            "SELECT min(next_at) FROM webhook_outbox WHERE status='pending'",
            [],
            |r| r.get(0),
        )?;
        Ok(next)
    }

    fn prune_delivered(&mut self) -> Result<()> {
        self.conn.execute(
            "DELETE FROM webhook_outbox WHERE status='delivered' AND id NOT IN
             (SELECT id FROM webhook_outbox WHERE status='delivered' ORDER BY created_at DESC LIMIT ?1)",
            [DELIVERED_KEEP as i64],
        )?;
        Ok(())
    }

    pub fn webhooks(&self, limit: usize) -> Result<Vec<OutboxRow>> {
        let mut statement = self.conn.prepare(
            "SELECT id,type,payload,attempts,created_at,next_at,status,last_error
             FROM webhook_outbox ORDER BY created_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = statement
            .query_map([limit as i64], |r| {
                Ok(OutboxRow {
                    id: r.get(0)?,
                    event_type: r.get(1)?,
                    payload: serde_json::from_str(&r.get::<_, String>(2)?)
                        .unwrap_or(serde_json::Value::Null),
                    attempts: r.get(3)?,
                    created_at: r.get(4)?,
                    next_at: r.get(5)?,
                    status: r.get(6)?,
                    last_error: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Requeue every dead-lettered event for a fresh set of attempts.
    pub fn retry_failed_webhooks(&mut self, now: i64) -> Result<usize> {
        let changed = self.conn.execute(
            "UPDATE webhook_outbox SET status='pending',attempts=0,next_at=?1,last_error=NULL
             WHERE status='failed'",
            [now],
        )?;
        Ok(changed)
    }
}

/// One claim/deliver pass. Returns the earliest scheduled retry, if any, so
/// the worker can sleep until the next delivery is actually due.
fn cycle(path: &std::path::Path, webhook: &Webhook) -> Result<Option<i64>> {
    let now = chrono::Utc::now().timestamp();
    let mut store = Store::open(path)?;
    store.claim_events(webhook.max_pending, now)?;
    let due = store.due_events(now, 8)?;
    if due.is_empty() {
        store.prune_delivered()?;
        return store.next_pending_at();
    }
    let timeout = duration(&webhook.timeout)?;
    casper_net::crypto_provider();
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout)
        .build()
        .context("cannot build webhook client")?;
    let url = webhook.url.as_deref().unwrap_or_default();
    let secret = webhook.secret.as_deref().unwrap_or_default();
    let retry_base = duration(&webhook.retry_interval)?.as_secs() as i64;
    for row in &due {
        let body = row.payload.to_string();
        let result = client
            .post(url)
            .header("content-type", "application/json")
            .header("user-agent", concat!("casper/", env!("CARGO_PKG_VERSION")))
            .header("x-casper-event", &row.event_type)
            .header("x-casper-delivery", &row.id)
            .header("x-casper-timestamp", now.to_string())
            .header(
                "x-casper-signature",
                format!("sha256={}", signature(secret, now, &body)),
            )
            .body(body)
            .send();
        match result {
            Ok(response) if response.status().is_success() => store.mark_delivered(&row.id)?,
            Ok(response) => store.mark_attempt_failed(
                row,
                &format!("receiver returned HTTP {}", response.status().as_u16()),
                now,
                retry_base,
            )?,
            Err(_) => store.mark_attempt_failed(
                row,
                "transport, TLS, or timeout error",
                now,
                retry_base,
            )?,
        }
    }
    store.prune_delivered()?;
    store.next_pending_at()
}

/// Delivery runs only while monitoring runs, in one thread, without blocking
/// detection. No HTTP client exists until an event is actually queued.
pub struct Worker {
    stop: tokio::sync::watch::Sender<bool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub fn start(config: &crate::config::Config) -> Option<Self> {
        let webhook = config.webhook.clone();
        webhook.url.as_ref()?;
        let path = config.storage.path.clone();
        let (stop, receiver) = tokio::sync::watch::channel(false);
        let handle = thread::spawn(move || {
            while !*receiver.borrow() {
                match cycle(&path, &webhook) {
                    Ok(next) => {
                        let wait = match next {
                            Some(at) => (at - chrono::Utc::now().timestamp()).clamp(0, 5),
                            None => 5,
                        };
                        if wait > 0 {
                            thread::park_timeout(Duration::from_secs(wait as u64));
                        }
                    }
                    Err(_) => {
                        eprintln!("Casper webhook delivery is temporarily unavailable");
                        thread::park_timeout(Duration::from_secs(5));
                    }
                }
            }
        });
        Some(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn setup() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut store = Store::open(&path).unwrap();
        let config = Config::parse(
            "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 0\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\n",
        )
        .unwrap();
        let sample = crate::collect::Sample {
            timestamp: chrono::Utc::now().timestamp(),
            metrics: [("memory".to_string(), 50.0)].into_iter().collect(),
            capacity: crate::collect::Capacity::default(),
            warnings: Vec::new(),
            services: None,
            boot_id: None,
            network: None,
            containers: None,
            dependencies: None,
        };
        store.record(&sample, &config).unwrap();
        let mut sample = sample;
        sample.timestamp += 1;
        store.record(&sample, &config).unwrap();
        (dir, store)
    }

    #[test]
    fn claims_curated_events_once_and_respects_capacity() {
        let (_dir, mut store) = setup();
        let now = chrono::Utc::now().timestamp();
        assert_eq!(store.claim_events(16, now).unwrap(), 1);
        let rows = store.due_events(now, 8).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_type, "incident.detected");
        assert_eq!(rows[0].payload["version"], 1);
        assert_eq!(rows[0].payload["type"], "incident.detected");
        assert!(
            rows[0].payload["incident_id"]
                .as_str()
                .unwrap()
                .starts_with("inc_")
        );
        // A second claim finds nothing new; the cursor advanced past the row.
        assert_eq!(store.claim_events(16, now).unwrap(), 0);
        // Full queue leaves the cursor untouched so nothing is dropped.
        store
            .conn
            .execute("UPDATE webhook_cursor SET activity_id=0", [])
            .unwrap();
        assert_eq!(store.claim_events(1, now).unwrap(), 0);
        assert_eq!(store.due_events(now, 8).unwrap().len(), 1);
    }

    #[test]
    fn failures_back_off_and_dead_letter_then_retry() {
        let (_dir, mut store) = setup();
        let now = chrono::Utc::now().timestamp();
        store.claim_events(16, now).unwrap();
        let mut at = now;
        for attempt in 0..MAX_ATTEMPTS {
            let due = store.due_events(at, 8).unwrap();
            assert_eq!(due.len(), 1, "attempt {attempt}");
            assert_eq!(due[0].attempts, attempt);
            // Backoff never becomes due before its scheduled time.
            if attempt > 0 {
                assert!(store.due_events(at - 1, 8).unwrap().is_empty());
            }
            store
                .mark_attempt_failed(&due[0], "receiver down", at, 30)
                .unwrap();
            at += backoff(30, attempt);
        }
        assert!(store.due_events(at, 8).unwrap().is_empty());
        let failed = store.webhooks(10).unwrap();
        assert_eq!(failed[0].status, "failed");
        assert_eq!(failed[0].attempts, MAX_ATTEMPTS);
        assert_eq!(failed[0].last_error.as_deref(), Some("receiver down"));
        assert_eq!(store.retry_failed_webhooks(now).unwrap(), 1);
        let due = store.due_events(now, 8).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].attempts, 0);
    }

    #[test]
    fn signature_matches_rfc2104_vector_style() {
        // Independently computable: HMAC-SHA256(secret, "timestamp.body").
        let expected = {
            use hmac::{Hmac, KeyInit, Mac};
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"s").unwrap();
            Mac::update(&mut mac, b"1.{}");
            hex(&mac.finalize().into_bytes())
        };
        assert_eq!(signature("s", 1, "{}"), expected);
        assert_eq!(signature("s", 1, "{}").len(), 64);
        assert!(CURATED.contains(&"incident.detected"));
        assert_eq!(backoff(30, 0), 30);
        assert_eq!(backoff(30, 7), 3600);
        assert_eq!(backoff(30, 20), 3600);
        assert_eq!(backoff(1, 3), 8);
    }
}
