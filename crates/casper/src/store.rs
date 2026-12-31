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

#[derive(Debug, Clone, Serialize)]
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub related_incidents: Vec<Incident>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation: Option<crate::correlation::Link>,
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
    pub(crate) conn: Connection,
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
    check_private_file(&file.metadata()?)?;
    Ok(file)
}

fn check_private_file(meta: &fs::Metadata) -> Result<()> {
    if !meta.is_file()
        || meta.uid() != rustix::process::getuid().as_raw()
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        bail!("state files must be private regular files owned by the current user");
    }
    Ok(())
}

/// Validate the database file without ever opening it outside SQLite. Closing
/// a descriptor opened outside SQLite's VFS releases every POSIX lock this
/// process holds on the inode (POSIX locks are per-process), which can tear a
/// concurrent checkpoint or recovery in another connection.
fn check_database_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).context("cannot inspect state database")?;
    if meta.file_type().is_symlink() {
        bail!("state files must be private regular files owned by the current user");
    }
    check_private_file(&meta)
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

pub fn investigation_lock(path: &Path) -> Result<MonitoringLock> {
    secure_directory(path, true)?;
    let file = private_file(&path.join("investigation.lock"), true)?;
    file.try_lock()
        .context("another Casper investigation is running for this state directory")?;
    Ok(MonitoringLock(file))
}

impl Store {
    /// Take the write lock up front. With the investigation worker writing
    /// concurrently, a deferred transaction that reads before writing fails
    /// at once with SQLITE_BUSY instead of waiting on the busy timeout.
    pub(crate) fn write(&mut self) -> rusqlite::Result<rusqlite::Transaction<'_>> {
        self.conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
    }

    pub fn open(path: &Path) -> Result<Self> {
        // A first concurrent open can race the one-time migration and hit
        // SQLITE_BUSY_SNAPSHOT, which busy_timeout deliberately does not
        // retry; a short bounded retry here covers exactly that window.
        let mut attempt = 0;
        loop {
            match Self::open_once(path) {
                Ok(store) => return Ok(store),
                Err(error) => {
                    let locked = error.downcast_ref::<rusqlite::Error>().is_some_and(|e| {
                        matches!(
                            e,
                            rusqlite::Error::SqliteFailure(failure, _)
                                if matches!(
                                    failure.code,
                                    rusqlite::ErrorCode::DatabaseBusy
                                        | rusqlite::ErrorCode::DatabaseLocked
                                )
                        )
                    });
                    attempt += 1;
                    if !locked || attempt > 20 {
                        return Err(error);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }

    fn open_once(path: &Path) -> Result<Self> {
        secure_directory(path, true)?;
        let db = path.join("casper.db");
        if db.exists() {
            check_database_file(&db)?;
        } else {
            // The file cannot exist elsewhere yet, so no process holds locks
            // on it; creating it here fixes ownership and mode before SQLite
            // first opens it (SQLite gives WAL sidecar files the same mode).
            drop(private_file(&db, true)?);
        }
        let conn = Connection::open(db)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Per-connection pragmas apply to every open; the schema version and
        // journal mode are persisted in the database itself.
        conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
        let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > 10 {
            bail!("database schema is newer than this Casper version");
        }
        // The migration batch runs only when the schema predates this binary;
        // running it on every open would dirty page 1 on each worker cycle.
        if version < 10 {
            // Re-check the version inside the write transaction: a process
            // that waited on BEGIN IMMEDIATE sees the finished migration and
            // must not re-run the ALTERs (duplicate columns).
            conn.execute_batch("PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;")?;
            let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if version < 9 {
                conn.execute_batch("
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
            CREATE TABLE IF NOT EXISTS journal_coverage (
              id INTEGER PRIMARY KEY CHECK(id=1), since_at INTEGER NOT NULL,
              last_at INTEGER NOT NULL, policy TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operational_snapshot (
              id INTEGER PRIMARY KEY CHECK(id=1), sample_id INTEGER NOT NULL, services TEXT NOT NULL, network TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS network_state (
              name TEXT PRIMARY KEY, boot_id TEXT NOT NULL, rx TEXT NOT NULL, tx TEXT NOT NULL, last_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS investigations (
              id TEXT PRIMARY KEY, source_key TEXT UNIQUE, incident_id TEXT,
              question TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
              created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, next_at INTEGER NOT NULL,
              lease TEXT, result TEXT, error TEXT
            );
            CREATE INDEX IF NOT EXISTS investigations_due ON investigations(status,next_at);
            CREATE TABLE IF NOT EXISTS file_positions (
              name TEXT PRIMARY KEY, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS file_coverage (
              name TEXT PRIMARY KEY, since_at INTEGER NOT NULL, last_at INTEGER NOT NULL, policy TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS file_error_counts (
              name TEXT NOT NULL, timestamp INTEGER NOT NULL, count INTEGER NOT NULL,
              PRIMARY KEY(name,timestamp)
            );
            CREATE TABLE IF NOT EXISTS container_state (
              id TEXT PRIMARY KEY, restarts TEXT NOT NULL, last_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS webhook_outbox (
              id TEXT PRIMARY KEY, source TEXT NOT NULL UNIQUE, type TEXT NOT NULL,
              payload TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
              created_at INTEGER NOT NULL, next_at INTEGER NOT NULL,
              status TEXT NOT NULL DEFAULT 'pending', last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS webhook_due ON webhook_outbox(status,next_at);
            CREATE TABLE IF NOT EXISTS webhook_cursor (
              id INTEGER PRIMARY KEY CHECK(id=1), activity_id INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS slack_cursor (
              id INTEGER PRIMARY KEY CHECK(id=1), activity_id INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS slack_jobs (
              id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS slack_threads (
              incident_id TEXT PRIMARY KEY, thread_ts TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shell_requests (
              id TEXT PRIMARY KEY, requested_by TEXT NOT NULL, command TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'pending',
              created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
              decided_by TEXT, decided_at INTEGER,
              started_at INTEGER, finished_at INTEGER,
              exit_code INTEGER, output TEXT
            );
        ")?;
                if version < 3 {
                    conn.execute_batch("
                ALTER TABLE journal_entries ADD COLUMN source TEXT NOT NULL DEFAULT 'host';
                UPDATE journal_entries SET source=unit WHERE unit IS NOT NULL;
                CREATE INDEX IF NOT EXISTS journal_source_time ON journal_entries(source,timestamp_us);
                INSERT OR REPLACE INTO operational_snapshot(id,sample_id,services,network)
                  SELECT 1,id,COALESCE(json_extract(data,'$.services'),'null'),'null'
                  FROM samples ORDER BY id DESC LIMIT 1;
                UPDATE samples SET data=json_remove(data,'$.services')
                  WHERE json_type(data,'$.services') IS NOT NULL;
            ")?;
                }
                let has_containers: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('operational_snapshot') WHERE name='containers')",
            [], |r| r.get(0))?;
                if !has_containers {
                    conn.execute_batch("ALTER TABLE operational_snapshot ADD COLUMN containers TEXT NOT NULL DEFAULT 'null';")?;
                }
                let has_dependencies: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('operational_snapshot') WHERE name='dependencies')",
            [], |r| r.get(0))?;
                if !has_dependencies {
                    conn.execute_batch("ALTER TABLE operational_snapshot ADD COLUMN dependencies TEXT NOT NULL DEFAULT 'null';")?;
                }
                conn.execute_batch("PRAGMA user_version=9;")?;
            }
            conn.execute_batch("CREATE INDEX IF NOT EXISTS activity_incident ON activity(incident_id,timestamp,id); PRAGMA user_version=10;")?;
            conn.execute_batch("COMMIT;")?;
        }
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
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Self { conn })
    }

    pub fn save_inventory(&mut self, inventory: &Inventory, timestamp: i64) -> Result<bool> {
        let data = serde_json::to_string(inventory)?;
        let tx = self.write()?;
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
        let tx = self.write()?;
        let compact = Sample {
            timestamp: sample.timestamp,
            metrics: sample.metrics.clone(),
            capacity: sample.capacity.clone(),
            warnings: sample.warnings.clone(),
            services: None,
            boot_id: sample.boot_id.clone(),
            network: None,
            containers: None,
            dependencies: None,
        };
        tx.execute(
            "INSERT INTO samples(timestamp,data) VALUES(?1,?2)",
            params![sample.timestamp, serde_json::to_string(&compact)?],
        )?;
        tx.execute(
            "INSERT INTO operational_snapshot(id,sample_id,services,network,containers,dependencies)
            VALUES(1,?1,?2,?3,?4,?5) ON CONFLICT(id)
            DO UPDATE SET sample_id=excluded.sample_id,services=excluded.services,network=excluded.network,
            containers=excluded.containers,dependencies=excluded.dependencies",
            params![
                tx.last_insert_rowid(),
                serde_json::to_string(&sample.services)?,
                serde_json::to_string(&sample.network)?,
                serde_json::to_string(&sample.containers)?,
                serde_json::to_string(&sample.dependencies)?
            ],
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
        observe_network(&tx, sample, config, &mut transitions)?;
        observe_containers(&tx, sample, config, &mut transitions)?;
        observe_dependencies(&tx, sample, config, &mut transitions)?;
        tx.execute(
            "DELETE FROM samples WHERE timestamp < ?1",
            [sample.timestamp.saturating_sub(retention)],
        )?;
        tx.execute("DELETE FROM samples WHERE id NOT IN (SELECT id FROM samples ORDER BY id DESC LIMIT ?1)", [config.storage.max_samples as i64])?;
        crate::investigation::queue_transitions(&tx, &transitions, config, sample.timestamp)?;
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
    ) -> Result<Vec<String>> {
        let tx = self.write()?;
        let mut transitions = Vec::new();
        for entry in &batch.entries {
            let inserted = tx.execute("INSERT OR IGNORE INTO journal_entries(cursor,timestamp_us,priority,unit,message,error_group,source) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![entry.cursor,entry.timestamp_us,entry.priority,entry.unit,entry.message,entry.group,entry.source])?;
            if inserted != 0
                && let Some(kind) = entry.kernel_event()
            {
                let key = format!("kernel:{kind}");
                let evidence = serde_json::json!({"source":"kernel","kind":kind,"entry":entry,
                    "observed_at":timestamp,"recovery":"requires investigation; log silence is not proof of recovery"});
                journal_incident(
                    &tx,
                    &key,
                    &format!("Kernel {kind} event"),
                    "needs_review",
                    timestamp,
                    &evidence,
                    &mut transitions,
                )?;
            }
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
        let window = duration(&config.journal.error_window)?.as_secs() as i64;
        let cutoff = timestamp.saturating_sub(window).saturating_mul(1_000_000);
        // Entry-count eviction inside the active window means silence cannot
        // establish recovery, even when journalctl has caught up.
        let evicted_in_window: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM journal_entries WHERE timestamp_us>?1 AND id NOT IN
             (SELECT id FROM journal_entries ORDER BY timestamp_us DESC,id DESC LIMIT ?2))",
            params![cutoff, config.journal.max_entries as i64],
            |r| r.get(0),
        )?;
        observe_error_rates(
            &tx,
            batch,
            timestamp,
            config,
            evicted_in_window,
            &mut transitions,
        )?;
        tx.execute(
            "DELETE FROM journal_entries WHERE timestamp_us < ?1",
            [timestamp
                .saturating_sub(retention)
                .saturating_mul(1_000_000)],
        )?;
        tx.execute("DELETE FROM journal_entries WHERE id NOT IN (SELECT id FROM journal_entries ORDER BY timestamp_us DESC,id DESC LIMIT ?1)", [config.journal.max_entries as i64])?;
        crate::investigation::queue_transitions(&tx, &transitions, config, timestamp)?;
        tx.commit()?;
        Ok(transitions)
    }

    pub fn logs(&self, limit: usize, errors_only: bool) -> Result<Vec<JournalEntry>> {
        let version: u32 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let source = if version >= 3 {
            "source"
        } else {
            "COALESCE(unit,'host')"
        };
        let mut statement = self.conn.prepare(&format!("SELECT cursor,timestamp_us,priority,unit,message,error_group,{source} FROM journal_entries WHERE (?1=0 OR priority<=3) ORDER BY timestamp_us DESC,id DESC LIMIT ?2"))?;
        Ok(statement
            .query_map(params![errors_only, limit as i64], |r| {
                Ok(JournalEntry {
                    cursor: r.get(0)?,
                    timestamp_us: r.get(1)?,
                    priority: r.get(2)?,
                    unit: r.get(3)?,
                    message: r.get(4)?,
                    group: r.get(5)?,
                    source: r.get(6)?,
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
        if let Some(inventory) = &mut inventory
            && let Some(sample) = self.latest()?
        {
            inventory.services = sample.services;
            inventory.network = sample.network;
            inventory.containers = sample.containers;
        }
        Ok(inventory)
    }
    pub fn latest(&self) -> Result<Option<Sample>> {
        let version: u32 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let query = if version >= 6 {
            "SELECT s.data,o.services,o.network,o.containers,o.dependencies FROM samples s LEFT JOIN operational_snapshot o
             ON o.id=1 AND o.sample_id=s.id ORDER BY s.id DESC LIMIT 1"
        } else if version >= 3 {
            "SELECT s.data,o.services,o.network,NULL,NULL FROM samples s LEFT JOIN operational_snapshot o
             ON o.id=1 AND o.sample_id=s.id ORDER BY s.id DESC LIMIT 1"
        } else {
            "SELECT data,NULL,NULL,NULL,NULL FROM samples ORDER BY id DESC LIMIT 1"
        };
        #[allow(clippy::type_complexity)]
        let row: Option<(
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        )> = self
            .conn
            .query_row(query, [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;
        let Some((data, services, network, containers, dependencies)) = row else {
            return Ok(None);
        };
        let mut sample: Sample = serde_json::from_str(&data)?;
        if let Some(services) = services {
            sample.services = serde_json::from_str(&services)?;
        }
        if let Some(network) = network {
            sample.network = serde_json::from_str(&network)?;
        }
        if let Some(containers) = containers {
            sample.containers = serde_json::from_str(&containers)?;
        }
        if let Some(dependencies) = dependencies {
            sample.dependencies = serde_json::from_str(&dependencies)?;
        }
        Ok(Some(sample))
    }

    pub fn journal_gap(&mut self) -> Result<()> {
        let tx = self.write()?;
        tx.execute("DELETE FROM journal_coverage", [])?;
        tx.execute("DELETE FROM signals WHERE metric LIKE 'journal:%'", [])?;
        tx.commit()?;
        Ok(())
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
                related_incidents: Vec::new(),
                correlation: None,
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
    pub fn grouped_incidents(&self) -> Result<Vec<Incident>> {
        let incidents = self.incidents(None)?;
        if !incidents
            .iter()
            .any(|i| i.metric.starts_with("dependency:"))
        {
            return Ok(crate::correlation::group(incidents, &[]));
        }
        let version: u32 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let source = if version >= 3 {
            "source"
        } else {
            "COALESCE(unit,'host')"
        };
        // Read only the relevant bounded evidence, not every retained log.
        let mut logs = Vec::new();
        for incident in incidents.iter().filter(|i| {
            i.metric.starts_with("service:")
                || i.metric.starts_with("journal:") && i.metric.ends_with(".service")
        }) {
            let unit = incident.metric.split_once(':').unwrap().1;
            let mut statement = self.conn.prepare(&format!(
                "SELECT cursor,timestamp_us,priority,unit,message,error_group,{source} FROM journal_entries
                 WHERE {source}=?1 AND priority<=3 AND timestamp_us BETWEEN ?2 AND ?3
                 ORDER BY timestamp_us DESC LIMIT 32"))?;
            let rows = statement.query_map(
                params![
                    unit,
                    incident
                        .updated_at
                        .saturating_sub(60)
                        .saturating_mul(1_000_000),
                    incident
                        .updated_at
                        .saturating_add(60)
                        .saturating_mul(1_000_000)
                ],
                |r| {
                    Ok(JournalEntry {
                        cursor: r.get(0)?,
                        timestamp_us: r.get(1)?,
                        priority: r.get(2)?,
                        unit: r.get(3)?,
                        message: r.get(4)?,
                        group: r.get(5)?,
                        source: r.get(6)?,
                    })
                },
            )?;
            logs.extend(rows.collect::<rusqlite::Result<Vec<_>>>()?);
        }
        Ok(crate::correlation::group(incidents, &logs))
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

    /// Newest first; filtering happens before the bound so unrelated
    /// activity cannot hide this incident's timeline. Reads never mutate state.
    pub fn incident_activity(
        &self,
        incident: &str,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<Activity>> {
        let mut statement = self.conn.prepare(
            "SELECT id,timestamp,event,incident_id,details FROM activity
             WHERE incident_id=?1 AND (?2 IS NULL OR (timestamp,id) <
               (SELECT timestamp,id FROM activity WHERE id=?2 AND incident_id=?1))
             ORDER BY timestamp DESC,id DESC LIMIT ?3",
        )?;
        let rows = statement.query_map(params![incident, before, limit.min(201) as i64], |r| {
            let details: String = r.get(4)?;
            Ok(Activity {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                event: r.get(2)?,
                incident_id: r.get(3)?,
                details: serde_json::from_str(&details).map_err(|e| {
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

    pub fn recent_samples(&self, since: i64, limit: usize) -> Result<Vec<Sample>> {
        let mut statement = self.conn.prepare(
            "SELECT data FROM samples WHERE timestamp>=?1 ORDER BY timestamp DESC,id DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![since, limit.min(10000) as i64], |r| {
            let data: String = r.get(0)?;
            serde_json::from_str(&data).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

pub(crate) fn journal_incident(
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    summary: &str,
    status: &str,
    timestamp: i64,
    evidence: &serde_json::Value,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT id,status FROM incidents WHERE metric=?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let data = evidence.to_string();
    let (id, event) = match existing {
        None => {
            let id = format!("inc_{}", Uuid::new_v4().simple());
            tx.execute(
                "INSERT INTO incidents VALUES(?1,?2,'high',?3,?4,?5,?5,NULL,0,?6)",
                params![id, key, status, summary, timestamp, data],
            )?;
            (id, Some("incident.detected"))
        }
        Some((id, old_status)) if old_status == "resolved" => {
            tx.execute(
                "UPDATE incidents SET status=?1,updated_at=?2,resolved_at=NULL,
                reopen_count=reopen_count+1,evidence=?3,summary=?4 WHERE id=?5",
                params![status, timestamp, data, summary, id],
            )?;
            (id, Some("incident.reopened"))
        }
        Some((id, _)) => {
            tx.execute(
                "UPDATE incidents SET updated_at=?1,evidence=?2 WHERE id=?3",
                params![timestamp, data, id],
            )?;
            (id, None)
        }
    };
    if let Some(event) = event {
        tx.execute(
            "INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,?2,?3,?4)",
            params![timestamp, event, id, data],
        )?;
        transitions.push(format!("{event} {id} ({key})"));
    }
    Ok(())
}

fn observe_error_rates(
    tx: &rusqlite::Transaction<'_>,
    batch: &JournalBatch,
    timestamp: i64,
    config: &Config,
    evicted: bool,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let window = duration(&config.journal.error_window)?.as_secs() as i64;
    let interval = duration(&config.monitoring.interval)?.as_secs() as i64;
    let policy = format!(
        "{window}:{}:{}:{interval}",
        config.journal.errors_per_window, config.monitoring.recovery_samples
    );
    let prior: Option<(i64, i64, String)> = tx
        .query_row(
            "SELECT since_at,last_at,policy FROM journal_coverage WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if prior.as_ref().is_some_and(|(_, last, _)| timestamp < *last) {
        return Ok(());
    }
    // Do not let a repeated/manual or out-of-order poll manufacture recovery.
    let independent = prior
        .as_ref()
        .is_none_or(|(_, last, _)| timestamp - last >= interval);
    let continuous = prior.as_ref().is_some_and(|(_, last, p)| {
        timestamp >= *last && timestamp - last <= 2 * interval && *p == policy
    });
    let incomplete = batch.truncated || batch.cursor_reset || evicted;
    let since = if continuous && !incomplete {
        prior.as_ref().unwrap().0
    } else {
        timestamp
    };
    if prior.as_ref().is_none_or(|(_, last, _)| timestamp >= *last) {
        tx.execute("INSERT INTO journal_coverage VALUES(1,?1,?2,?3) ON CONFLICT(id)
            DO UPDATE SET since_at=excluded.since_at,last_at=excluded.last_at,policy=excluded.policy",
            params![since,timestamp,policy])?;
    }
    if !continuous || incomplete {
        tx.execute("DELETE FROM signals WHERE metric LIKE 'journal:%'", [])?;
    }
    let cutoff = timestamp.saturating_sub(window).saturating_mul(1_000_000);
    let end = timestamp.saturating_mul(1_000_000);
    let counts: std::collections::BTreeMap<String, u32> = tx
        .prepare(
            "SELECT source,count(*) FROM journal_entries WHERE priority<=3 AND source NOT LIKE 'file:%'
         AND timestamp_us>?1 AND timestamp_us<=?2 GROUP BY source",
        )?
        .query_map(params![cutoff, end], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let active: Vec<String> = tx
        .prepare(
            "SELECT metric FROM incidents WHERE metric LIKE 'journal:%' AND status!='resolved'",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let sources: std::collections::BTreeSet<String> = counts
        .keys()
        .cloned()
        .chain(active.iter().map(|key| key["journal:".len()..].to_owned()))
        .collect();
    for source in sources {
        let count = counts.get(&source).copied().unwrap_or(0);
        let key = format!("journal:{source}");
        let evidence = serde_json::json!({"source":source,"errors_in_window":count,
            "threshold":config.journal.errors_per_window,"window_seconds":window,
            "observed_at":timestamp,"complete_since":since,"coverage_complete":!incomplete});
        if count >= config.journal.errors_per_window {
            tx.execute("DELETE FROM signals WHERE metric=?1", [&key])?;
            journal_incident(
                tx,
                &key,
                &format!("High journal error frequency: {source}"),
                "awaiting_recovery",
                timestamp,
                &evidence,
                transitions,
            )?;
        } else if active.contains(&key) && independent && !incomplete && timestamp - since >= window
        {
            let healthy: u32 = tx
                .query_row("SELECT healthy FROM signals WHERE metric=?1", [&key], |r| {
                    r.get(0)
                })
                .optional()?
                .unwrap_or(0);
            let healthy = healthy.saturating_add(1);
            tx.execute("INSERT INTO signals VALUES(?1,0,?2,?3,?4) ON CONFLICT(metric)
                DO UPDATE SET healthy=excluded.healthy,last_at=excluded.last_at,policy=excluded.policy",
                params![key,healthy,timestamp,policy])?;
            if healthy >= config.monitoring.recovery_samples {
                let id: Option<String> = tx
                    .query_row(
                        "SELECT id FROM incidents WHERE metric=?1 AND status!='resolved'",
                        [&key],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(id) = id {
                    tx.execute(
                        "UPDATE incidents SET status='resolved',updated_at=?1,
                        resolved_at=?1,evidence=?2 WHERE id=?3",
                        params![timestamp, evidence.to_string(), id],
                    )?;
                    tx.execute(
                        "INSERT INTO activity(timestamp,event,incident_id,details)
                        VALUES(?1,'incident.resolved',?2,?3)",
                        params![timestamp, id, evidence.to_string()],
                    )?;
                    transitions.push(format!("incident.resolved {id} ({key})"));
                    tx.execute("DELETE FROM signals WHERE metric=?1", [&key])?;
                }
            }
        }
    }
    Ok(())
}

fn observe_network(
    tx: &rusqlite::Transaction<'_>,
    sample: &Sample,
    config: &Config,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let Some(network) = &sample.network else {
        tx.execute("DELETE FROM signals WHERE metric LIKE 'network:%'", [])?;
        tx.execute("DELETE FROM network_state", [])?;
        return Ok(());
    };
    let interval = duration(&config.monitoring.interval)?.as_secs() as i64;
    let mut observations = Vec::new();
    let states: Vec<String> = tx
        .prepare("SELECT name FROM network_state")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for name in states {
        if !network.interfaces.iter().any(|i| i.name == name) {
            tx.execute("DELETE FROM network_state WHERE name=?1", [&name])?;
        }
    }
    for interface in &network.interfaces {
        let evidence = serde_json::json!({"source":"network_interface","interface":interface});
        observations.push(Observation {
            key: format!("network:link:{}", interface.name),
            failed: if interface.idle_bridge {
                Some(false)
            } else if interface.admin_up {
                interface.carrier.map(|up| !up)
            } else {
                None
            },
            summary: format!("Sustained link failure: {}", interface.name),
            evidence: evidence.clone(),
        });
        let prior: Option<(String, String, String, i64)> = tx
            .query_row(
                "SELECT boot_id,rx,tx,last_at FROM network_state WHERE name=?1",
                [&interface.name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let failed = prior.as_ref().and_then(|(boot, rx, tx, last)| {
            if sample.boot_id.as_ref() != Some(boot)
                || sample.timestamp - *last < interval
                || sample.timestamp - *last > 2 * interval
            {
                return None;
            }
            let rx = interface.rx_errors.checked_sub(rx.parse().ok()?)?;
            let tx = interface.tx_errors.checked_sub(tx.parse().ok()?)?;
            Some(rx > 0 || tx > 0)
        });
        if let Some(boot) = &sample.boot_id
            && prior
                .as_ref()
                .is_none_or(|(_, _, _, last)| sample.timestamp - *last >= interval)
        {
            tx.execute("INSERT INTO network_state VALUES(?1,?2,?3,?4,?5) ON CONFLICT(name)
                DO UPDATE SET boot_id=excluded.boot_id,rx=excluded.rx,tx=excluded.tx,last_at=excluded.last_at",
                params![interface.name,boot,interface.rx_errors.to_string(),interface.tx_errors.to_string(),sample.timestamp])?;
        }
        observations.push(Observation {
            key: format!("network:errors:{}", interface.name),
            failed,
            summary: format!("Sustained interface error increments: {}", interface.name),
            evidence,
        });
    }
    for (name, resolved) in &network.dns {
        observations.push(Observation {
            key: format!("network:dns:{name}"),
            failed: resolved.map(|ok| !ok),
            summary: format!("Sustained name-resolution failure: {name}"),
            evidence: serde_json::json!({"source":"host_resolver","name":name,"resolved":resolved}),
        });
    }
    let prior_keys: Vec<String> = tx
        .prepare("SELECT metric FROM signals WHERE metric LIKE 'network:%'")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for key in prior_keys {
        if !observations.iter().any(|o| o.key == key) {
            tx.execute("DELETE FROM signals WHERE metric=?1", [&key])?;
        }
    }
    for observation in observations {
        observe_state(tx, &observation, sample.timestamp, config, transitions)?;
    }
    Ok(())
}

fn observe_dependencies(
    tx: &rusqlite::Transaction<'_>,
    sample: &Sample,
    config: &Config,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let checks = sample.dependencies.as_deref().unwrap_or_default();
    let keys: Vec<String> = tx
        .prepare("SELECT metric FROM signals WHERE metric LIKE 'dependency:%'")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for key in keys {
        if !checks
            .iter()
            .any(|c| key == format!("dependency:{}", c.name))
        {
            tx.execute("DELETE FROM signals WHERE metric=?1", [key])?;
        }
    }
    for check in checks {
        observe_state(
            tx,
            &Observation {
                key: format!("dependency:{}", check.name),
                failed: check.ok.map(|ok| !ok),
                summary: format!(
                    "Sustained dependency failure: {} ({})",
                    check.name, check.kind
                ),
                evidence: serde_json::json!({"source":"dependency_check","check":check}),
            },
            sample.timestamp,
            config,
            transitions,
        )?;
    }
    Ok(())
}

fn observe_containers(
    tx: &rusqlite::Transaction<'_>,
    sample: &Sample,
    config: &Config,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let containers = sample.containers.as_deref().unwrap_or_default();
    let keys: Vec<String> = tx
        .prepare("SELECT metric FROM signals WHERE metric LIKE 'container:%'")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for key in keys {
        if !containers.iter().any(|c| {
            key == format!("container:state:{}", c.id)
                || key == format!("container:restarts:{}", c.id)
        }) {
            tx.execute("DELETE FROM signals WHERE metric=?1", [key])?;
        }
    }
    let ids: Vec<String> = tx
        .prepare("SELECT id FROM container_state")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in ids {
        if !containers
            .iter()
            .any(|c| c.id == id && c.restarts.is_some())
        {
            tx.execute("DELETE FROM container_state WHERE id=?1", [id])?;
        }
    }
    let interval = duration(&config.monitoring.interval)?.as_secs() as i64;
    for container in containers {
        let evidence = serde_json::json!({"source":"docker_read_only_proxy","container":container});
        observe_state(
            tx,
            &Observation {
                key: format!("container:state:{}", container.id),
                failed: container.failed(),
                summary: format!("Sustained Docker container failure: {}", container.name),
                evidence: evidence.clone(),
            },
            sample.timestamp,
            config,
            transitions,
        )?;
        let mut restart_failed = None;
        if let Some(restarts) = container.restarts {
            let prior: Option<(String, i64)> = tx
                .query_row(
                    "SELECT restarts,last_at FROM container_state WHERE id=?1",
                    [&container.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if prior
                .as_ref()
                .is_none_or(|(_, last)| sample.timestamp - *last >= interval)
            {
                if let Some((old, last)) = &prior {
                    let old: u64 = old.parse()?;
                    if sample.timestamp - *last <= 2 * interval && restarts >= old {
                        restart_failed = Some(restarts > old);
                        if restarts > old {
                            tx.execute("INSERT INTO activity(timestamp,event,details) VALUES(?1,'container.restarted',?2)",
                                params![sample.timestamp,serde_json::json!({"id":container.id,"name":container.name,
                                    "automatic_restarts":restarts-old,"total_automatic_restarts":restarts}).to_string()])?;
                        }
                    }
                }
                tx.execute("INSERT INTO container_state VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET restarts=excluded.restarts,last_at=excluded.last_at",
                    params![container.id,restarts.to_string(),sample.timestamp])?;
            }
        } else {
            tx.execute("DELETE FROM container_state WHERE id=?1", [&container.id])?;
        }
        observe_state(
            tx,
            &Observation {
                key: format!("container:restarts:{}", container.id),
                failed: restart_failed,
                summary: format!(
                    "Sustained Docker automatic restart increments: {}",
                    container.name
                ),
                evidence,
            },
            sample.timestamp,
            config,
            transitions,
        )?;
    }
    Ok(())
}

fn observe_service(
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    service: &crate::operational::Service,
    timestamp: i64,
    config: &Config,
    transitions: &mut Vec<String>,
) -> Result<()> {
    observe_state(
        tx,
        &Observation {
            key: key.into(),
            failed: service.failed(),
            summary: format!("Sustained systemd failure: {}", service.unit),
            evidence: serde_json::json!({"source":"systemd","service":service}),
        },
        timestamp,
        config,
        transitions,
    )
}

struct Observation {
    key: String,
    failed: Option<bool>,
    summary: String,
    evidence: serde_json::Value,
}

fn observe_state(
    tx: &rusqlite::Transaction<'_>,
    observation: &Observation,
    timestamp: i64,
    config: &Config,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let key = observation.key.as_str();
    let interval = duration(&config.monitoring.interval)?.as_secs() as i64;
    let policy = format!(
        "state:{}:{}:{interval}",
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
    let (failures, healthy) = match observation.failed {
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
    let mut evidence = observation.evidence.clone();
    evidence["observed_at"] = timestamp.into();
    evidence["consecutive_failures"] = failures.into();
    evidence["consecutive_healthy"] = healthy.into();
    let evidence = evidence.to_string();
    let summary = &observation.summary;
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
    fn journal_batch(timestamp: i64, source: &str, count: u32) -> JournalBatch {
        let text: String = (0..count).map(|i| format!("{}\n", serde_json::json!({
            "__CURSOR":format!("{source}-{timestamp}-{i}"),
            "__REALTIME_TIMESTAMP":(timestamp*1_000_000).to_string(),
            "PRIORITY":"3","SYSLOG_IDENTIFIER":source,
            "MESSAGE":format!("error {i}: {}", ["timeout","refused","failed"][i as usize % 3])
        }))).collect();
        crate::operational::parse_journal(text.as_bytes(), 100, false).unwrap()
    }

    #[test]
    fn dependency_failures_detect_recover_and_unknown_never_resolves() {
        let (_dir, mut store, config) = setup();
        let status = |ok: Option<bool>| crate::dependencies::Status {
            name: "db".into(),
            kind: "tcp".into(),
            target: "db.internal:5432".into(),
            ok,
            latency_ms: Some(1),
            status_code: None,
            indicator: None,
            error: ok.is_some_and(|ok| !ok).then(|| "connect".into()),
        };
        let mut sample = sample(30, None);
        for (t, ok) in [(30, Some(false)), (60, Some(false))] {
            sample.timestamp = t;
            sample.dependencies = Some(vec![status(ok)]);
            store.record(&sample, &config).unwrap();
        }
        let incident = store.incidents(None).unwrap().remove(0);
        assert_eq!(incident.metric, "dependency:db");
        assert_eq!(incident.evidence["check"]["error"], "connect");
        for (t, deps) in [
            (90, Some(vec![status(Some(true))])),
            (120, Some(vec![status(None)])),
            (150, Some(vec![status(Some(true))])),
            (180, None),
            (210, Some(vec![])),
            (240, Some(vec![status(Some(true))])),
        ] {
            sample.timestamp = t;
            sample.dependencies = deps;
            store.record(&sample, &config).unwrap();
            assert_eq!(
                store.incidents(None).unwrap()[0].status,
                "awaiting_recovery",
                "{t}"
            );
        }
        sample.timestamp = 270;
        store.record(&sample, &config).unwrap();
        assert_eq!(store.incidents(None).unwrap()[0].status, "resolved");
        assert_eq!(
            store.latest().unwrap().unwrap().dependencies.unwrap()[0].ok,
            Some(true)
        );
    }

    #[test]
    fn container_lifecycle_requires_complete_present_recovery() {
        let (dir, mut store, config) = setup();
        let container = crate::containers::Container {
            id: "a".repeat(64),
            name: "/worker".into(),
            image: "fixture".into(),
            state: Some("running".into()),
            health: Some("unhealthy".into()),
            exit_code: Some(0),
            oom_killed: Some(false),
            restarts: Some(0),
            logs: Some(vec!["failure token=[REDACTED]".into()]),
        };
        let mut sample = sample(30, None);
        sample.containers = Some(vec![container]);
        store.record(&sample, &config).unwrap();
        sample.timestamp = 31;
        store.record(&sample, &config).unwrap();
        assert!(store.incidents(None).unwrap().is_empty());
        for (t, restarts) in [(60, 1), (90, 2)] {
            sample.timestamp = t;
            sample.containers.as_mut().unwrap()[0].restarts = Some(restarts);
            store.record(&sample, &config).unwrap();
        }
        assert_eq!(store.incidents(None).unwrap().len(), 2);
        let state_id = store
            .incidents(None)
            .unwrap()
            .into_iter()
            .find(|i| i.metric.starts_with("container:state:"))
            .unwrap()
            .id;
        drop(store);
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(
            store
                .latest()
                .unwrap()
                .unwrap()
                .containers
                .as_ref()
                .unwrap()[0]
                .restarts,
            Some(2)
        );
        sample.containers.as_mut().unwrap()[0].health = Some("healthy".into());
        for t in [120, 150] {
            sample.timestamp = t;
            if t == 150 {
                sample.containers.as_mut().unwrap()[0].state = None;
                sample.containers.as_mut().unwrap()[0].restarts = None;
            }
            store.record(&sample, &config).unwrap();
        }
        sample.containers.as_mut().unwrap()[0].state = Some("running".into());
        sample.containers.as_mut().unwrap()[0].restarts = Some(2);
        sample.timestamp = 180;
        store.record(&sample, &config).unwrap();
        assert_eq!(
            store.incidents(Some(&state_id)).unwrap()[0].status,
            "awaiting_recovery"
        );
        let saved = sample.containers.take();
        for t in [210, 240] {
            sample.timestamp = t;
            sample.containers = if t == 210 { None } else { Some(vec![]) };
            store.record(&sample, &config).unwrap();
        }
        sample.containers = saved;
        for t in [270, 300, 330] {
            sample.timestamp = t;
            store.record(&sample, &config).unwrap();
        }
        assert!(
            store
                .incidents(None)
                .unwrap()
                .iter()
                .all(|i| i.status == "resolved")
        );
        sample.containers.as_mut().unwrap()[0].health = Some("unhealthy".into());
        for t in [360, 390] {
            sample.timestamp = t;
            store.record(&sample, &config).unwrap();
        }
        let reopened = store.incidents(Some(&state_id)).unwrap().remove(0);
        assert_eq!(reopened.reopen_count, 1);
        assert_eq!(
            reopened.evidence["container"]["logs"][0],
            "failure token=[REDACTED]"
        );
        let restarts: Vec<_> = store
            .activity(100)
            .unwrap()
            .into_iter()
            .filter(|a| a.event == "container.restarted")
            .collect();
        assert_eq!(restarts.len(), 2);
        assert_eq!(restarts[0].details["automatic_restarts"], 1);
        let bytes: i64 = store
            .conn
            .query_row("SELECT max(length(data)) FROM samples", [], |r| r.get(0))
            .unwrap();
        assert!(bytes < 1024);
    }

    #[test]
    fn schema_five_migration_preserves_evidence() {
        let (dir, mut store, config) = setup();
        for t in [30, 60] {
            store.record(&service_sample(t, true, 0), &config).unwrap();
        }
        let id = store.incidents(None).unwrap()[0].id.clone();
        store.conn.execute_batch("ALTER TABLE operational_snapshot DROP COLUMN containers; ALTER TABLE operational_snapshot DROP COLUMN dependencies; DROP TABLE container_state; PRAGMA user_version=5;").unwrap();
        drop(store);
        let old = Store::read_only(&dir.path().join("state")).unwrap();
        assert!(old.latest().unwrap().unwrap().containers.is_none());
        assert_eq!(old.latest().unwrap().unwrap().services.unwrap().len(), 1);
        drop(old);
        let store = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(store.incidents(None).unwrap()[0].id, id);
        assert!(store.latest().unwrap().unwrap().containers.is_none());
    }

    #[test]
    fn network_state_detects_recovers_and_breaks_evidence_on_gaps_and_resets() {
        let (_dir, mut s, c) = setup();
        let mut sample = sample(30, None);
        sample.boot_id = Some("boot1".into());
        sample.network = Some(crate::network::Snapshot {
            inferred_dependencies: Vec::new(),
            inference_warnings: Vec::new(),
            interfaces: vec![crate::network::Interface {
                name: "eth0".into(),
                admin_up: true,
                carrier: Some(false),
                idle_bridge: false,
                rx_errors: 0,
                tx_errors: 0,
            }],
            listeners: vec![],
            dns: [("example.invalid".into(), Some(false))].into(),
        });
        s.record(&sample, &c).unwrap();
        sample.timestamp = 60;
        sample.network.as_mut().unwrap().interfaces[0].rx_errors = 1;
        s.record(&sample, &c).unwrap();
        assert_eq!(s.incidents(None).unwrap().len(), 2); // link and DNS
        sample.timestamp = 90;
        sample.network.as_mut().unwrap().interfaces[0].rx_errors = 2;
        s.record(&sample, &c).unwrap();
        assert_eq!(s.incidents(None).unwrap().len(), 3);
        let network = sample.network.as_mut().unwrap();
        network.interfaces[0].carrier = Some(true);
        network.dns.insert("example.invalid".into(), Some(true));
        sample.timestamp = 120;
        s.record(&sample, &c).unwrap();
        let saved = sample.network.take();
        sample.timestamp = 150;
        s.record(&sample, &c).unwrap();
        sample.network = saved;
        for t in [180, 210, 240] {
            sample.timestamp = t;
            s.record(&sample, &c).unwrap();
        }
        assert!(
            s.incidents(None)
                .unwrap()
                .iter()
                .all(|i| i.status == "resolved")
        );
        sample.timestamp = 270;
        sample.network.as_mut().unwrap().interfaces[0].rx_errors = 0; // reset, not increment
        s.record(&sample, &c).unwrap();
        assert!(
            s.incidents(None)
                .unwrap()
                .iter()
                .all(|i| i.status == "resolved")
        );
        assert!(s.latest().unwrap().unwrap().network.is_some());
    }

    #[test]
    fn idle_bridge_is_healthy_and_resolves_an_open_link_incident() {
        let (_dir, mut s, c) = setup();
        let mut sample = sample(30, None);
        sample.boot_id = Some("boot1".into());
        let bridge = |idle_bridge| crate::network::Snapshot {
            inferred_dependencies: Vec::new(),
            inference_warnings: Vec::new(),
            interfaces: vec![crate::network::Interface {
                name: "docker0".into(),
                admin_up: true,
                carrier: Some(false),
                idle_bridge,
                rx_errors: 0,
                tx_errors: 0,
            }],
            listeners: vec![],
            dns: Default::default(),
        };
        sample.network = Some(bridge(true));
        for t in [30, 60, 90] {
            sample.timestamp = t;
            s.record(&sample, &c).unwrap();
        }
        assert!(s.incidents(None).unwrap().is_empty());
        // A bridge whose ports all lost carrier is a real link failure.
        sample.network = Some(bridge(false));
        for t in [120, 150] {
            sample.timestamp = t;
            s.record(&sample, &c).unwrap();
        }
        assert_eq!(s.incidents(None).unwrap()[0].status, "awaiting_recovery");
        sample.network = Some(bridge(true));
        for t in [180, 210] {
            sample.timestamp = t;
            s.record(&sample, &c).unwrap();
        }
        assert_eq!(s.incidents(None).unwrap()[0].status, "resolved");
    }

    #[test]
    fn same_unit_correlation_preserves_independent_lifecycles_and_active_primary() {
        let (_dir, mut s, mut c) = setup();
        c.journal.errors_per_window = 2;
        for t in [30, 60] {
            s.record(&service_sample(t, true, 0), &c).unwrap();
        }
        let mut batch = journal_batch(60, "worker", 2);
        for entry in &mut batch.entries {
            entry.source = "test.service".into();
            entry.unit = Some("test.service".into());
        }
        s.record_journal(&batch, 60, &c).unwrap();
        assert_eq!(s.incidents(None).unwrap().len(), 2);
        let grouped = s.grouped_incidents().unwrap();
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].metric, "service:test.service");
        assert_eq!(grouped[0].related_incidents.len(), 1);
        let child = grouped[0].related_incidents[0].id.clone();
        for t in [90, 120] {
            s.record(&service_sample(t, false, 0), &c).unwrap();
        }
        let grouped = s.grouped_incidents().unwrap();
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].id, child);
        assert_eq!(grouped[0].status, "awaiting_recovery");
        assert_eq!(grouped[0].related_incidents[0].status, "resolved");
        assert_eq!(s.incidents(Some(&child)).unwrap().len(), 1);
        s.record_journal(&journal_batch(120, "unrelated", 2), 120, &c)
            .unwrap();
        assert_eq!(s.grouped_incidents().unwrap().len(), 2);
    }

    #[test]
    fn kernel_events_deduplicate_persist_and_do_not_resolve_on_silence() {
        let (dir, mut s, c) = setup();
        let text = serde_json::json!({"__CURSOR":"oom1","__REALTIME_TIMESTAMP":"30000000",
            "_TRANSPORT":"kernel","MESSAGE":"Out of memory: Killed process 1 token=synthetic123"})
        .to_string();
        let batch = crate::operational::parse_journal(text.as_bytes(), 10, false).unwrap();
        assert_eq!(s.record_journal(&batch, 30, &c).unwrap().len(), 1);
        assert!(s.record_journal(&batch, 60, &c).unwrap().is_empty());
        let incident = s.incidents(None).unwrap().remove(0);
        assert_eq!(incident.metric, "kernel:oom");
        assert_eq!(incident.status, "needs_review");
        assert!(!incident.evidence.to_string().contains("synthetic123"));
        drop(s);
        let mut s = Store::open(&dir.path().join("state")).unwrap();
        for t in (90..=600).step_by(30) {
            s.record_journal(&journal_batch(t, "worker", 0), t, &c)
                .unwrap();
        }
        assert_eq!(s.incidents(None).unwrap()[0].id, incident.id);
        assert_eq!(s.incidents(None).unwrap()[0].status, "needs_review");
        assert_eq!(s.activity(100).unwrap().len(), 1);
    }

    #[test]
    fn error_rates_aggregate_by_source_recover_and_reopen_across_restart() {
        let (dir, mut s, mut c) = setup();
        c.journal.error_window = "60s".into();
        c.journal.errors_per_window = 3;
        s.record_journal(&journal_batch(30, "worker", 2), 30, &c)
            .unwrap();
        s.record_journal(&journal_batch(30, "other", 2), 30, &c)
            .unwrap();
        assert!(s.incidents(None).unwrap().is_empty());
        let batch = journal_batch(60, "worker", 1);
        assert_eq!(s.record_journal(&batch, 60, &c).unwrap().len(), 1);
        assert!(s.record_journal(&batch, 60, &c).unwrap().is_empty());
        assert!(
            s.record_journal(&journal_batch(59, "worker", 0), 59, &c)
                .unwrap()
                .is_empty()
        );
        let id = s.incidents(None).unwrap()[0].id.clone();
        drop(s);
        let mut s = Store::open(&dir.path().join("state")).unwrap();
        assert!(
            s.record_journal(&journal_batch(90, "worker", 0), 90, &c)
                .unwrap()
                .is_empty()
        );
        assert!(
            s.record_journal(&journal_batch(91, "worker", 0), 91, &c)
                .unwrap()
                .is_empty()
        );
        assert_eq!(s.incidents(None).unwrap()[0].status, "awaiting_recovery");
        assert_eq!(
            s.record_journal(&journal_batch(121, "worker", 0), 121, &c)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(s.incidents(None).unwrap()[0].status, "resolved");
        assert_eq!(
            s.record_journal(&journal_batch(150, "worker", 3), 150, &c)
                .unwrap()
                .len(),
            1
        );
        let incident = s.incidents(None).unwrap().remove(0);
        assert_eq!(incident.id, id);
        assert_eq!(incident.reopen_count, 1);
        assert_eq!(incident.evidence["errors_in_window"], 3);
    }

    #[test]
    fn journal_gaps_resets_backlogs_and_eviction_never_prove_recovery() {
        for mode in [
            "gap",
            "unavailable",
            "reset",
            "backlog",
            "eviction",
            "policy",
        ] {
            let (_dir, mut s, mut c) = setup();
            c.journal.error_window = "60s".into();
            c.journal.errors_per_window = 3;
            c.journal.max_entries = 3;
            s.record_journal(&journal_batch(30, "worker", 3), 30, &c)
                .unwrap();
            s.record_journal(&journal_batch(60, "worker", 0), 60, &c)
                .unwrap();
            let mut empty = journal_batch(90, "worker", 0);
            let t = match mode {
                "gap" => 180,
                "unavailable" => {
                    s.journal_gap().unwrap();
                    90
                }
                "reset" => {
                    empty.cursor_reset = true;
                    90
                }
                "backlog" => {
                    empty.truncated = true;
                    90
                }
                "eviction" => {
                    empty = journal_batch(90, "other", 4);
                    90
                }
                "policy" => {
                    c.journal.errors_per_window = 2;
                    90
                }
                _ => unreachable!(),
            };
            s.record_journal(&empty, t, &c).unwrap();
            s.record_journal(&journal_batch(t + 30, "worker", 0), t + 30, &c)
                .unwrap();
            let incident = s
                .incidents(None)
                .unwrap()
                .into_iter()
                .find(|i| i.metric == "journal:syslog:worker")
                .unwrap();
            assert_eq!(incident.status, "awaiting_recovery", "{mode}");
        }
    }
    fn sample(timestamp: i64, value: Option<f64>) -> Sample {
        Sample {
            timestamp,
            metrics: value
                .map(|v| [("memory".into(), v)].into())
                .unwrap_or_default(),
            capacity: crate::collect::Capacity::default(),
            warnings: vec![],
            services: None,
            boot_id: None,
            network: None,
            containers: None,
            dependencies: None,
        }
    }
    fn setup() -> (tempfile::TempDir, Store, Config) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        (dir, store, Config::default())
    }
    #[test]
    fn compact_samples_keep_latest_services_at_maximum_inventory_size() {
        let (dir, mut s, c) = setup();
        let mut sample = service_sample(30, false, 0);
        let service = sample.services.as_ref().unwrap()[0].clone();
        sample.services = Some(
            (0..4096)
                .map(|i| {
                    let mut service = service.clone();
                    service.unit = format!("fixture-{i}.service");
                    service
                })
                .collect(),
        );
        for t in [30, 60, 90] {
            sample.timestamp = t;
            s.record(&sample, &c).unwrap();
        }
        let max_bytes: i64 = s
            .conn
            .query_row("SELECT max(length(data)) FROM samples", [], |r| r.get(0))
            .unwrap();
        assert!(max_bytes < 1024, "{max_bytes}");
        assert_eq!(s.latest().unwrap().unwrap().services.unwrap().len(), 4096);
        drop(s);
        let mut s = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(s.latest().unwrap().unwrap().services.unwrap().len(), 4096);
        s.record(
            &Sample {
                services: None,
                ..sample
            },
            &c,
        )
        .unwrap();
        assert!(s.latest().unwrap().unwrap().services.is_none());
    }

    #[test]
    fn schema_two_migration_preserves_latest_snapshot_logs_and_incidents() {
        let (dir, mut s, c) = setup();
        for t in [30, 60] {
            s.record(&service_sample(t, true, 2), &c).unwrap();
        }
        s.record_journal(&journal_batch(60, "worker", 1), 60, &c)
            .unwrap();
        let id = s.incidents(None).unwrap()[0].id.clone();
        for t in [30, 60] {
            s.conn
                .execute(
                    "UPDATE samples SET data=?1 WHERE timestamp=?2",
                    params![
                        serde_json::to_string(&service_sample(t, true, 2)).unwrap(),
                        t
                    ],
                )
                .unwrap();
        }
        s.conn
            .execute_batch(
                "DROP INDEX journal_source_time;
            ALTER TABLE journal_entries DROP COLUMN source;
            DROP TABLE journal_coverage; DROP TABLE operational_snapshot; PRAGMA user_version=2;",
            )
            .unwrap();
        drop(s);
        let old = Store::read_only(&dir.path().join("state")).unwrap();
        assert_eq!(
            old.latest().unwrap().unwrap().services.unwrap()[0].unit,
            "test.service"
        );
        assert_eq!(old.logs(10, true).unwrap()[0].source, "host");
        assert_eq!(old.grouped_incidents().unwrap()[0].id, id);
        drop(old);
        let s = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(s.incidents(None).unwrap()[0].id, id);
        assert_eq!(
            s.latest().unwrap().unwrap().services.unwrap()[0].unit,
            "test.service"
        );
        assert_eq!(s.logs(10, true).unwrap().len(), 1);
        let compact: bool = s
            .conn
            .query_row(
                "SELECT NOT EXISTS(
            SELECT 1 FROM samples WHERE json_type(data,'$.services') IS NOT NULL)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(compact);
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
            10
        );
        // Migration also creates the webhook, Slack, and shell queues on older databases.
        assert_eq!(
            s.conn
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name IN ('webhook_outbox','webhook_cursor','slack_cursor','slack_jobs','slack_threads','shell_requests')",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            6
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
    fn concurrent_first_opens_migrate_exactly_once() {
        // Two processes opening a fresh database at the same time must not
        // re-run migrations (duplicate columns) or fail with lock errors.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut handles = Vec::new();
        for _ in 0..8 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..20 {
                    Store::open(&path).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            10
        );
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
