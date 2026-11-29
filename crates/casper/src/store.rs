use crate::{
    collect::{Inventory, Sample},
    config::{Config, duration},
    operational::{JournalBatch, JournalEntry, JournalPosition},
};
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct Incident {
    pub id: String,
    pub metric: String,
    pub severity: String,
    pub status: String,
    pub summary: String,
    pub detected_at: i64,
    pub updated_at: i64,
    pub resolved_at: Option<i64>,
    pub reopen_count: u32,
    pub evidence: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct Activity {
    pub id: i64,
    pub timestamp: i64,
    pub event: String,
    pub incident_id: Option<String>,
    pub details: serde_json::Value,
}

pub struct Store {
    conn: Connection,
}

fn secure_directory(path: &Path, create: bool) -> Result<()> {
    if create && !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder
            .recursive(true)
            .mode(0o700)
            .create(path)
            .context("cannot create private state directory")?;
    }
    let meta = fs::symlink_metadata(path).context("state is not initialized; run start first")?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.uid() != rustix::process::getuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        bail!("state directory must be owned by the current user, mode 0700, and not a symlink");
    }
    Ok(())
}

fn private_file(path: &Path, create: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::getuid().as_raw()
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        bail!("state files must be private regular files owned by the current user");
    }
    Ok(file)
}

pub struct MonitoringLock(File);

impl Drop for MonitoringLock {
    fn drop(&mut self) {
        // Release explicitly: a concurrent spawn can briefly inherit the open
        // descriptor before exec closes it, delaying close-only lock release.
        let _ = self.0.unlock();
    }
}

pub fn monitoring_lock(path: &Path) -> Result<MonitoringLock> {
    secure_directory(path, true)?;
    let file = private_file(&path.join("casper.lock"), true)?;
    file.try_lock()
        .context("another Casper monitor is already running for this state directory")?;
    Ok(MonitoringLock(file))
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        secure_directory(path, true)?;
        let db = path.join("casper.db");
        private_file(&db, true)?;
        let conn = Connection::open(db)?;
        conn.busy_timeout(std::time::Duration::from_secs(2))?;
        let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > 2 {
            bail!("database schema is newer than this Casper version");
        }
        conn.execute_batch("
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS inventory (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS samples (id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, data TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS samples_time ON samples(timestamp);
            CREATE TABLE IF NOT EXISTS signals (
              metric TEXT PRIMARY KEY, failures INTEGER NOT NULL, healthy INTEGER NOT NULL,
              last_at INTEGER NOT NULL, policy TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incidents (
              id TEXT PRIMARY KEY, metric TEXT NOT NULL UNIQUE, severity TEXT NOT NULL,
              status TEXT NOT NULL, summary TEXT NOT NULL, detected_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL, resolved_at INTEGER, reopen_count INTEGER NOT NULL,
              evidence TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activity (
              id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, event TEXT NOT NULL,
              incident_id TEXT, details TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS service_state (
              unit TEXT PRIMARY KEY, boot_id TEXT NOT NULL, restarts INTEGER NOT NULL, last_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS journal_position (
              id INTEGER PRIMARY KEY CHECK(id=1), cursor TEXT NOT NULL, timestamp_us INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS journal_entries (
              id INTEGER PRIMARY KEY, cursor TEXT NOT NULL UNIQUE, timestamp_us INTEGER NOT NULL,
              priority INTEGER, unit TEXT, message TEXT NOT NULL, error_group TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS journal_time ON journal_entries(timestamp_us);
            PRAGMA user_version=2;
        ")?;
        Ok(Self { conn })
    }

    pub fn read_only(path: &Path) -> Result<Self> {
        secure_directory(path, false)?;
        // Validate without write access; queries never create or migrate state.
        let db = path.join("casper.db");
        let meta = fs::symlink_metadata(&db)?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
        {
            bail!("state database is not a private regular file");
        }
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(2))?;
        Ok(Self { conn })
    }

    pub fn save_inventory(&mut self, inventory: &Inventory, timestamp: i64) -> Result<bool> {
        let data = serde_json::to_string(inventory)?;
        let tx = self.conn.transaction()?;
        let old: Option<String> = tx
            .query_row("SELECT data FROM inventory WHERE id=1", [], |r| r.get(0))
            .optional()?;
        let changed = old.as_ref() != Some(&data);
        if changed {
            tx.execute("INSERT INTO inventory VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET data=excluded.data", [&data])?;
            tx.execute("INSERT INTO activity(timestamp,event,details) VALUES(?1,'inventory.changed',?2)",
                params![timestamp, serde_json::json!({"hostname":inventory.hostname,"processes_truncated":inventory.processes_truncated}).to_string()])?;
        }
        tx.commit()?;
        Ok(changed)
    }

    pub fn record(&mut self, sample: &Sample, config: &Config) -> Result<Vec<String>> {
        if sample
            .metrics
            .values()
            .any(|value| !value.is_finite() || !(0.0..=100.0).contains(value))
        {
            bail!("invalid diagnostic percentage");
        }
        let interval = duration(&config.monitoring.interval)?.as_secs() as i64;
        let retention = duration(&config.storage.diagnostic_retention)?.as_secs() as i64;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO samples(timestamp,data) VALUES(?1,?2)",
            params![sample.timestamp, serde_json::to_string(sample)?],
        )?;
        let mut transitions = Vec::new();
        for metric in ["cpu", "memory", "disk", "inodes"] {
            let threshold = config.monitoring.thresholds.for_metric(metric).unwrap();
            let policy = format!(
                "{threshold}:{}:{}:{interval}",
                config.monitoring.sustained_samples, config.monitoring.recovery_samples
            );
            let prior: Option<(u32, u32, i64, String)> = tx
                .query_row(
                    "SELECT failures,healthy,last_at,policy FROM signals WHERE metric=?1",
                    [metric],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            if prior
                .as_ref()
                .is_some_and(|(_, _, last, _)| sample.timestamp <= *last)
            {
                continue;
            }
            // Closely spaced manual checks are not independent monitoring intervals.
            if prior
                .as_ref()
                .is_some_and(|(_, _, last, p)| sample.timestamp - *last < interval && p == &policy)
            {
                continue;
            }
            let (mut failures, mut healthy) = match prior {
                Some((f, h, last, p)) if sample.timestamp - last <= 2 * interval && p == policy => {
                    (f, h)
                }
                _ => (0, 0),
            };
            let Some(&value) = sample.metrics.get(metric) else {
                tx.execute("INSERT INTO signals VALUES(?1,0,0,?2,?3) ON CONFLICT(metric) DO UPDATE SET failures=0,healthy=0,last_at=excluded.last_at,policy=excluded.policy", params![metric,sample.timestamp,policy])?;
                continue;
            };
            if value >= threshold {
                failures = failures.saturating_add(1);
                healthy = 0;
            } else {
                healthy = healthy.saturating_add(1);
                failures = 0;
            }
            tx.execute("INSERT INTO signals VALUES(?1,?2,?3,?4,?5) ON CONFLICT(metric) DO UPDATE SET failures=excluded.failures,healthy=excluded.healthy,last_at=excluded.last_at,policy=excluded.policy", params![metric,failures,healthy,sample.timestamp,policy])?;
            let existing: Option<(String, String, u32)> = tx
                .query_row(
                    "SELECT id,status,reopen_count FROM incidents WHERE metric=?1",
                    [metric],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if failures >= config.monitoring.sustained_samples {
                let evidence = serde_json::json!({"metric":metric,"value_percent":value,"threshold_percent":threshold,"consecutive_violations":failures,"observed_at":sample.timestamp,"source":"deterministic_collector"});
                let (id, event) = match existing {
                    None => {
                        let id = format!("inc_{}", Uuid::new_v4().simple());
                        tx.execute("INSERT INTO incidents VALUES(?1,?2,'high','awaiting_recovery',?3,?4,?4,NULL,0,?5)",
                            params![id,metric,format!("Sustained {metric} utilization at or above {threshold}%"),sample.timestamp,evidence.to_string()])?;
                        (id, Some("incident.detected"))
                    }
                    Some((id, status, _)) if status != "resolved" => {
                        tx.execute(
                            "UPDATE incidents SET updated_at=?1,evidence=?2 WHERE id=?3",
                            params![sample.timestamp, evidence.to_string(), id],
                        )?;
                        (id, None)
                    }
                    Some((id, _, reopens)) => {
                        tx.execute("UPDATE incidents SET status='awaiting_recovery',updated_at=?1,resolved_at=NULL,reopen_count=?2,evidence=?3,summary=?4 WHERE id=?5",
                            params![sample.timestamp,reopens+1,evidence.to_string(),format!("Sustained {metric} utilization at or above {threshold}%"),id])?;
                        (id, Some("incident.reopened"))
                    }
                };
                if let Some(event) = event {
                    tx.execute("INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,?2,?3,?4)",params![sample.timestamp,event,id,evidence.to_string()])?;
                    transitions.push(format!("{event} {id} ({metric})"));
                }
            } else if healthy >= config.monitoring.recovery_samples
                && let Some((id, status, _)) = existing
                && status != "resolved"
            {
                let verification = serde_json::json!({"metric":metric,"value_percent":value,"threshold_percent":threshold,"consecutive_healthy":healthy,"verified_at":sample.timestamp,"criterion":"consecutive observations below threshold"});
                tx.execute("UPDATE incidents SET status='resolved',updated_at=?1,resolved_at=?1,evidence=?2 WHERE id=?3",params![sample.timestamp,verification.to_string(),id])?;
                tx.execute("INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,'incident.resolved',?2,?3)",params![sample.timestamp,id,verification.to_string()])?;
                transitions.push(format!("incident.resolved {id} ({metric})"));
            }
        }
        if let Some(services) = &sample.services {
            let prior_units: Vec<String> = tx
                .prepare("SELECT unit FROM service_state")?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for unit in prior_units {
                if !services.iter().any(|s| s.unit == unit) {
                    tx.execute("DELETE FROM service_state WHERE unit=?1", [&unit])?;
                }
            }
            let prior_signals: Vec<String> = tx
                .prepare("SELECT metric FROM signals WHERE metric LIKE 'service:%'")?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for key in prior_signals {
                if !services
                    .iter()
                    .any(|s| key == format!("service:{}", s.unit))
                {
                    tx.execute("DELETE FROM signals WHERE metric=?1", [&key])?;
                }
            }
            for service in services {
                let key = format!("service:{}", service.unit);
                if let Some(boot_id) = &sample.boot_id
                    && let Some(restarts) = service.restarts
                {
                    let prior: Option<(String, u32, i64)> = tx
                        .query_row(
                            "SELECT boot_id,restarts,last_at FROM service_state WHERE unit=?1",
                            [&service.unit],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    if prior
                        .as_ref()
                        .is_none_or(|(_, _, last)| sample.timestamp > *last)
                    {
                        if let Some((old_boot, old_restarts, _)) = prior
                            && old_boot == *boot_id
                            && restarts > old_restarts
                        {
                            tx.execute("INSERT INTO activity(timestamp,event,details) VALUES(?1,'service.restarted',?2)",
                                params![sample.timestamp, serde_json::json!({"unit":service.unit,"automatic_restarts":restarts-old_restarts,"total_automatic_restarts":restarts}).to_string()])?;
                        }
                        tx.execute("INSERT INTO service_state VALUES(?1,?2,?3,?4) ON CONFLICT(unit) DO UPDATE SET boot_id=excluded.boot_id,restarts=excluded.restarts,last_at=excluded.last_at",
                            params![service.unit,boot_id,restarts,sample.timestamp])?;
                    }
                }
                observe_service(
                    &tx,
                    &key,
                    service,
                    sample.timestamp,
                    config,
                    &mut transitions,
                )?;
            }
        } else {
            // A collection gap breaks consecutive evidence, never proves recovery.
            tx.execute("DELETE FROM signals WHERE metric LIKE 'service:%'", [])?;
        }
        tx.execute(
            "DELETE FROM samples WHERE timestamp < ?1",
            [sample.timestamp.saturating_sub(retention)],
        )?;
        tx.execute("DELETE FROM samples WHERE id NOT IN (SELECT id FROM samples ORDER BY id DESC LIMIT ?1)", [config.storage.max_samples as i64])?;
        tx.commit()?;
        Ok(transitions)
    }

    pub fn journal_position(&self) -> Result<Option<JournalPosition>> {
        Ok(self
            .conn
            .query_row(
                "SELECT cursor,timestamp_us FROM journal_position WHERE id=1",
                [],
                |r| {
                    Ok(JournalPosition {
                        cursor: r.get(0)?,
                        timestamp_us: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn record_journal(
        &mut self,
        batch: &JournalBatch,
        timestamp: i64,
        config: &Config,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        for entry in &batch.entries {
            tx.execute("INSERT OR IGNORE INTO journal_entries(cursor,timestamp_us,priority,unit,message,error_group) VALUES(?1,?2,?3,?4,?5,?6)",
                params![entry.cursor,entry.timestamp_us,entry.priority,entry.unit,entry.message,entry.group])?;
        }
        if let Some(position) = &batch.position {
            tx.execute("INSERT INTO journal_position VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET cursor=excluded.cursor,timestamp_us=excluded.timestamp_us",
                params![position.cursor,position.timestamp_us])?;
        }
        if batch.cursor_reset {
            tx.execute("INSERT INTO activity(timestamp,event,details) VALUES(?1,'journal.cursor_reset',?2)",
                params![timestamp, serde_json::json!({"reason":"cursor unavailable; replay from last timestamp","possible_gap":true}).to_string()])?;
        }
        let retention = duration(&config.storage.diagnostic_retention)?.as_secs() as i64;
        tx.execute(
            "DELETE FROM journal_entries WHERE timestamp_us < ?1",
            [timestamp
                .saturating_sub(retention)
                .saturating_mul(1_000_000)],
        )?;
        tx.execute("DELETE FROM journal_entries WHERE id NOT IN (SELECT id FROM journal_entries ORDER BY timestamp_us DESC,id DESC LIMIT ?1)", [config.journal.max_entries as i64])?;
        tx.commit()?;
        Ok(())
    }

    pub fn logs(&self, limit: usize, errors_only: bool) -> Result<Vec<JournalEntry>> {
        let mut statement = self.conn.prepare("SELECT cursor,timestamp_us,priority,unit,message,error_group FROM journal_entries WHERE (?1=0 OR priority<=3) ORDER BY timestamp_us DESC,id DESC LIMIT ?2")?;
        Ok(statement
            .query_map(params![errors_only, limit as i64], |r| {
                Ok(JournalEntry {
                    cursor: r.get(0)?,
                    timestamp_us: r.get(1)?,
                    priority: r.get(2)?,
                    unit: r.get(3)?,
                    message: r.get(4)?,
                    group: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn error_groups(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let mut statement = self.conn.prepare("SELECT error_group,count(*),min(timestamp_us),max(timestamp_us) FROM journal_entries WHERE priority<=3 GROUP BY error_group ORDER BY count(*) DESC,error_group LIMIT ?1")?;
        Ok(statement
            .query_map([limit as i64], |r| {
                Ok(serde_json::json!({
                    "group":r.get::<_,String>(0)?, "count":r.get::<_,i64>(1)?,
                    "first_seen_us":r.get::<_,i64>(2)?, "last_seen_us":r.get::<_,i64>(3)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn inventory(&self) -> Result<Option<Inventory>> {
        let data: Option<String> = self
            .conn
            .query_row("SELECT data FROM inventory WHERE id=1", [], |r| r.get(0))
            .optional()?;
        let mut inventory: Option<Inventory> = data
            .map(|s| serde_json::from_str(&s).map_err(anyhow::Error::from))
            .transpose()?;
        if let Some(inventory) = &mut inventory {
            inventory.services = self.latest()?.and_then(|s| s.services);
        }
        Ok(inventory)
    }
    pub fn latest(&self) -> Result<Option<Sample>> {
        let data: Option<String> = self
            .conn
            .query_row(
                "SELECT data FROM samples ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|s| serde_json::from_str(&s).map_err(Into::into))
            .transpose()
    }
    pub fn incidents(&self, id: Option<&str>) -> Result<Vec<Incident>> {
        let mut statement = self.conn.prepare("SELECT id,metric,severity,status,summary,detected_at,updated_at,resolved_at,reopen_count,evidence FROM incidents WHERE (?1 IS NULL OR id=?1) ORDER BY updated_at DESC,id")?;
        let rows = statement.query_map([id], |r| {
            Ok(Incident {
                id: r.get(0)?,
                metric: r.get(1)?,
                severity: r.get(2)?,
                status: r.get(3)?,
                summary: r.get(4)?,
                detected_at: r.get(5)?,
                updated_at: r.get(6)?,
                resolved_at: r.get(7)?,
                reopen_count: r.get(8)?,
                evidence: serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(9)?)
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            9,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    pub fn activity(&self, limit: usize) -> Result<Vec<Activity>> {
        let mut statement = self.conn.prepare(
            "SELECT id,timestamp,event,incident_id,details FROM activity ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([limit as i64], |r| {
            Ok(Activity {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                event: r.get(2)?,
                incident_id: r.get(3)?,
                details: serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(4)?)
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            4,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn observe_service(
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    service: &crate::operational::Service,
    timestamp: i64,
    config: &Config,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let interval = duration(&config.monitoring.interval)?.as_secs() as i64;
    let policy = format!(
        "service:{}:{}:{interval}",
        config.monitoring.sustained_samples, config.monitoring.recovery_samples
    );
    let prior: Option<(u32, u32, i64, String)> = tx
        .query_row(
            "SELECT failures,healthy,last_at,policy FROM signals WHERE metric=?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    if prior.as_ref().is_some_and(|(_, _, last, p)| {
        timestamp <= *last || (timestamp - *last < interval && p == &policy)
    }) {
        return Ok(());
    }
    let (failures, healthy) = match prior {
        Some((f, h, last, p)) if timestamp - last <= 2 * interval && p == policy => (f, h),
        _ => (0, 0),
    };
    let (failures, healthy) = match service.failed() {
        Some(true) => (failures.saturating_add(1), 0),
        Some(false) => (0, healthy.saturating_add(1)),
        None => (0, 0),
    };
    tx.execute("INSERT INTO signals VALUES(?1,?2,?3,?4,?5) ON CONFLICT(metric) DO UPDATE SET failures=excluded.failures,healthy=excluded.healthy,last_at=excluded.last_at,policy=excluded.policy",
        params![key,failures,healthy,timestamp,policy])?;
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT id,status FROM incidents WHERE metric=?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let evidence = serde_json::json!({"source":"systemd","service":service,"observed_at":timestamp,"consecutive_failures":failures,"consecutive_healthy":healthy});
    let evidence = evidence.to_string();
    let summary = format!("Sustained systemd failure: {}", service.unit);
    let transition = if failures >= config.monitoring.sustained_samples {
        match existing {
            None => {
                let id = format!("inc_{}", Uuid::new_v4().simple());
                tx.execute("INSERT INTO incidents VALUES(?1,?2,'high','awaiting_recovery',?3,?4,?4,NULL,0,?5)",params![id,key,summary,timestamp,evidence])?;
                Some((id, "incident.detected"))
            }
            Some((id, status)) if status == "resolved" => {
                tx.execute("UPDATE incidents SET status='awaiting_recovery',updated_at=?1,resolved_at=NULL,reopen_count=reopen_count+1,evidence=?2 WHERE id=?3",params![timestamp,evidence,id])?;
                Some((id, "incident.reopened"))
            }
            Some((id, _)) => {
                tx.execute(
                    "UPDATE incidents SET updated_at=?1,evidence=?2 WHERE id=?3",
                    params![timestamp, evidence, id],
                )?;
                None
            }
        }
    } else if healthy >= config.monitoring.recovery_samples {
        if let Some((id, status)) = existing
            && status != "resolved"
        {
            tx.execute("UPDATE incidents SET status='resolved',updated_at=?1,resolved_at=?1,evidence=?2 WHERE id=?3",params![timestamp,evidence,id])?;
            Some((id, "incident.resolved"))
        } else {
            None
        }
    } else {
        None
    };
    if let Some((id, event)) = transition {
        tx.execute(
            "INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,?2,?3,?4)",
            params![timestamp, event, id, evidence],
        )?;
        transitions.push(format!("{event} {id} ({key})"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn sample(timestamp: i64, value: Option<f64>) -> Sample {
        Sample {
            timestamp,
            metrics: value
                .map(|v| [("memory".into(), v)].into())
                .unwrap_or_default(),
            warnings: vec![],
            services: None,
            boot_id: None,
        }
    }
    fn setup() -> (tempfile::TempDir, Store, Config) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        (dir, store, Config::default())
    }
    fn service_sample(timestamp: i64, failed: bool, restarts: u32) -> Sample {
        let mut sample = sample(timestamp, Some(20.0));
        sample.boot_id = Some("boot1".into());
        sample.services = Some(vec![crate::operational::Service {
            unit: "test.service".into(),
            load: "loaded".into(),
            active: if failed { "failed" } else { "active" }.into(),
            sub: if failed { "failed" } else { "running" }.into(),
            result: Some(if failed { "exit-code" } else { "success" }.into()),
            restarts: Some(restarts),
            exit_status: Some(i32::from(failed)),
            main_pid: Some(0),
            unit_file_state: Some("static".into()),
        }]);
        sample
    }
    #[test]
    fn service_lifecycle_restarts_boot_change_and_collection_gaps() {
        let (dir, mut s, c) = setup();
        s.record(&service_sample(30, true, 3), &c).unwrap();
        assert!(
            s.record(&service_sample(31, true, 3), &c)
                .unwrap()
                .is_empty()
        );
        assert_eq!(s.record(&service_sample(60, true, 4), &c).unwrap().len(), 1);
        let id = s.incidents(None).unwrap()[0].id.clone();
        drop(s);
        let mut s = Store::open(&dir.path().join("state")).unwrap();
        s.record(&service_sample(90, true, 4), &c).unwrap();
        assert_eq!(s.incidents(None).unwrap().len(), 1);
        s.record(&service_sample(120, false, 4), &c).unwrap();
        s.record(&sample(150, Some(20.0)), &c).unwrap();
        s.record(&service_sample(180, false, 4), &c).unwrap();
        assert_eq!(s.incidents(None).unwrap()[0].status, "awaiting_recovery");
        s.record(&service_sample(210, false, 4), &c).unwrap();
        assert_eq!(s.incidents(None).unwrap()[0].status, "resolved");
        s.record(&service_sample(240, true, 5), &c).unwrap();
        s.record(&service_sample(270, true, 5), &c).unwrap();
        assert_eq!(s.incidents(None).unwrap()[0].id, id);
        assert_eq!(s.incidents(None).unwrap()[0].reopen_count, 1);
        let mut next_boot = service_sample(300, true, 10);
        next_boot.boot_id = Some("boot2".into());
        s.record(&next_boot, &c).unwrap();
        let restarts: Vec<_> = s
            .activity(100)
            .unwrap()
            .into_iter()
            .filter(|a| a.event == "service.restarted")
            .collect();
        assert_eq!(restarts.len(), 2);
        assert_eq!(restarts[0].details["automatic_restarts"], 1);
        let mut absent = service_sample(330, false, 0);
        absent.services = Some(vec![]);
        s.record(&absent, &c).unwrap();
        s.record(&service_sample(360, false, 0), &c).unwrap();
        assert_eq!(s.incidents(None).unwrap()[0].status, "awaiting_recovery");
    }
    #[test]
    fn journal_resume_dedup_redaction_groups_and_retention() {
        let (dir, mut s, mut c) = setup();
        c.journal.max_entries = 2;
        c.storage.diagnostic_retention = "60s".into();
        let text: String = (1..=3).map(|i| format!("{}\n",serde_json::json!({
            "__CURSOR":format!("cursor{i}"),"__REALTIME_TIMESTAMP":format!("{}",i*30_000_000),
            "PRIORITY":if i==1 {"6"} else {"3"},"MESSAGE":format!("worker {i} failed password=testing123"),
            "_SYSTEMD_UNIT":"test.service"
        }))).collect();
        let batch = crate::operational::parse_journal(text.as_bytes(), 10, false).unwrap();
        s.record_journal(&batch, 90, &c).unwrap();
        s.record_journal(&batch, 90, &c).unwrap();
        assert_eq!(s.logs(100, false).unwrap().len(), 2);
        assert_eq!(s.logs(100, true).unwrap().len(), 2);
        assert!(
            !s.logs(100, false).unwrap()[0]
                .message
                .contains("testing123")
        );
        assert_eq!(s.error_groups(10).unwrap()[0]["count"], 2);
        drop(s);
        let mut s = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(s.journal_position().unwrap().unwrap().cursor, "cursor3");
        let mut empty = crate::operational::parse_journal(b"", 10, false).unwrap();
        empty.cursor_reset = true;
        s.record_journal(&empty, 151, &c).unwrap();
        assert!(s.logs(100, false).unwrap().is_empty());
        assert_eq!(s.journal_position().unwrap().unwrap().cursor, "cursor3");
        assert_eq!(s.activity(100).unwrap()[0].event, "journal.cursor_reset");
    }
    #[test]
    fn schema_one_migrates_without_losing_incidents_or_old_samples() {
        let (dir, mut s, c) = setup();
        s.record(&sample(30, Some(95.0)), &c).unwrap();
        s.record(&sample(60, Some(95.0)), &c).unwrap();
        let id = s.incidents(None).unwrap()[0].id.clone();
        s.conn.execute_batch("DROP TABLE service_state; DROP TABLE journal_position; DROP TABLE journal_entries; PRAGMA user_version=1;").unwrap();
        s.conn
            .execute(
                "UPDATE samples SET data=?1 WHERE timestamp=60",
                [r#"{"timestamp":60,"metrics":{"memory":95},"warnings":[]}"#],
            )
            .unwrap();
        drop(s);
        let s = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(s.incidents(None).unwrap()[0].id, id);
        assert!(s.latest().unwrap().unwrap().services.is_none());
        assert!(s.journal_position().unwrap().is_none());
        assert_eq!(
            s.conn
                .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            2
        );
    }
    #[test]
    fn sustained_dedup_verification_reopen_and_restart() {
        let (dir, mut s, c) = setup();
        assert!(s.record(&sample(30, Some(95.0)), &c).unwrap().is_empty());
        assert_eq!(s.record(&sample(60, Some(95.0)), &c).unwrap().len(), 1);
        let id = s.incidents(None).unwrap()[0].id.clone();
        for time in [90, 120, 150] {
            assert!(s.record(&sample(time, Some(95.0)), &c).unwrap().is_empty());
        }
        drop(s);
        let mut s = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(s.incidents(None).unwrap()[0].id, id);
        assert!(s.record(&sample(180, Some(20.0)), &c).unwrap().is_empty());
        assert_eq!(s.incidents(None).unwrap()[0].status, "awaiting_recovery");
        assert_eq!(s.record(&sample(210, Some(20.0)), &c).unwrap().len(), 1);
        assert_eq!(s.incidents(None).unwrap()[0].status, "resolved");
        s.record(&sample(240, Some(95.0)), &c).unwrap();
        s.record(&sample(270, Some(95.0)), &c).unwrap();
        let incidents = s.incidents(None).unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].reopen_count, 1);
        assert_eq!(s.activity(100).unwrap().len(), 3);
    }
    #[test]
    fn transient_and_missing_observations_do_not_close_incidents() {
        let (_dir, mut s, c) = setup();
        for (t, v) in [
            (30, Some(95.0)),
            (60, Some(20.0)),
            (90, Some(95.0)),
            (120, None),
            (150, Some(95.0)),
        ] {
            assert!(s.record(&sample(t, v), &c).unwrap().is_empty());
        }
        assert!(s.incidents(None).unwrap().is_empty());
        s.record(&sample(180, Some(95.0)), &c).unwrap();
        for (t, v) in [(210, Some(20.0)), (240, None), (270, Some(20.0))] {
            s.record(&sample(t, v), &c).unwrap();
        }
        assert_eq!(s.incidents(None).unwrap()[0].status, "awaiting_recovery");
    }
    #[test]
    fn healthy_silence_retention_and_policy_changes() {
        let (_dir, mut s, mut c) = setup();
        c.storage.max_samples = 3;
        c.storage.diagnostic_retention = "60s".into();
        for t in (30..=300).step_by(30) {
            s.record(&sample(t, Some(20.0)), &c).unwrap();
        }
        assert!(s.activity(100).unwrap().is_empty());
        assert!(s.incidents(None).unwrap().is_empty());
        let count: i64 = s
            .conn
            .query_row("SELECT count(*) FROM samples", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 3);
        s.record(&sample(330, Some(95.0)), &c).unwrap();
        c.monitoring.thresholds.memory = 94.0;
        assert!(s.record(&sample(360, Some(95.0)), &c).unwrap().is_empty());
        assert_eq!(s.record(&sample(390, Some(95.0)), &c).unwrap().len(), 1);
    }
    #[test]
    fn gaps_and_repeated_checks_do_not_establish_sustained_failure() {
        let (_dir, mut s, c) = setup();
        s.record(&sample(30, Some(95.0)), &c).unwrap();
        s.record(&sample(31, Some(95.0)), &c).unwrap();
        assert!(s.incidents(None).unwrap().is_empty());
        s.record(&sample(300, Some(95.0)), &c).unwrap();
        assert!(s.incidents(None).unwrap().is_empty());
        s.record(&sample(330, Some(95.0)), &c).unwrap();
        assert_eq!(s.incidents(None).unwrap().len(), 1);
    }
    #[test]
    fn exclusive_monitor_and_private_state() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let lock = monitoring_lock(&state).unwrap();
        assert!(monitoring_lock(&state).is_err());
        drop(lock);
        assert!(monitoring_lock(&state).is_ok());
        let other = tempfile::tempdir().unwrap();
        fs::set_permissions(other.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(other.path()).is_err());
        std::os::unix::fs::symlink(dir.path(), other.path().join("link")).unwrap();
        assert!(Store::open(&other.path().join("link")).is_err());
    }
}
