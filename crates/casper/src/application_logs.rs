//! Opt-in regular-file tails. Positions and redacted evidence commit together.
use crate::{
    config::{ApplicationLogs, Config, LogFile, duration},
    operational::{JournalEntry, error_group, redact},
    store::Store,
};
use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
struct Position {
    policy: String,
    device: u64,
    inode: u64,
    generation: String,
    offset: u64,
    anchor: String,
    dropping: bool,
    /// Set once the tail has caught up since its last reset. Records read
    /// before that are historical backlog stamped at ingestion time, so they
    /// must not count as a current error burst.
    #[serde(default)]
    counting: bool,
}

struct Batch {
    position: Position,
    entries: Vec<JournalEntry>,
    warnings: Vec<&'static str>,
    gap: bool,
    counted: bool,
    complete: bool,
}

fn open(path: &Path) -> Result<File> {
    // NONBLOCK prevents a substituted FIFO from hanging before fstat.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        bail!("not a regular log file");
    }
    Ok(file)
}

fn identity(file: &File) -> Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn anchor(file: &mut File, offset: u64) -> Result<String> {
    let length = offset.min(64);
    file.seek(SeekFrom::Start(offset - length))?;
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes)?;
    Ok(digest(&bytes))
}

fn fresh(file: &File, policy: &str) -> Result<Position> {
    let (device, inode) = identity(file)?;
    Ok(Position {
        policy: policy.into(),
        device,
        inode,
        generation: Uuid::new_v4().to_string(),
        offset: 0,
        anchor: digest(&[]),
        dropping: false,
        counting: false,
    })
}

fn renamed_file(path: &Path, position: &Position) -> Result<Option<File>> {
    // Only inspect the configured file's directory, never recursively or through
    // symlinks. A bounded search can recover a renamed inode after a restart.
    for entry in fs::read_dir(path.parent().unwrap())?.take(128) {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.is_file()
            && (meta.dev(), meta.ino()) == (position.device, position.inode)
            && let Ok(file) = open(&entry.path())
            && identity(&file)? == (position.device, position.inode)
        {
            return Ok(Some(file));
        }
    }
    Ok(None)
}

fn entry(
    source: &LogFile,
    pattern: Option<&regex::Regex>,
    bytes: &[u8],
    cursor: String,
    timestamp: i64,
) -> (JournalEntry, bool) {
    let text = std::str::from_utf8(bytes);
    let (message, priority, invalid) = match text {
        Err(_) => ("[non-UTF-8 log record]".into(), None, true),
        Ok(text) if source.format == "json" => {
            match serde_json::from_str::<serde_json::Value>(text) {
                Ok(value) if value["message"].is_string() => {
                    let priority = value["level"].as_str().and_then(|level| {
                        match level.to_ascii_lowercase().as_str() {
                            "fatal" | "critical" => Some(2),
                            "error" => Some(3),
                            "warn" | "warning" => Some(4),
                            "info" => Some(6),
                            "debug" | "trace" => Some(7),
                            _ => None,
                        }
                    });
                    (redact(value["message"].as_str().unwrap()), priority, false)
                }
                _ => ("[unparseable JSON log record]".into(), None, true),
            }
        }
        Ok(text) => {
            let priority = pattern.filter(|r| r.is_match(text)).map(|_| 3);
            (redact(text.trim_end_matches('\r')), priority, false)
        }
    };
    let source = format!("file:{}", source.name);
    (
        JournalEntry {
            cursor,
            timestamp_us: timestamp.saturating_mul(1_000_000),
            priority,
            unit: None,
            group: error_group(&source, &message),
            source,
            message,
        },
        invalid,
    )
}

fn collect(
    source: &LogFile,
    prior: Option<Position>,
    timestamp: i64,
    bytes_limit: usize,
    lines_limit: usize,
) -> Result<Batch> {
    let policy = digest(&serde_json::to_vec(&(
        &source.path,
        &source.format,
        &source.error_pattern,
    ))?);
    let mut current = open(&source.path).ok();
    let pattern = source
        .error_pattern
        .as_ref()
        .map(|pattern| {
            regex::RegexBuilder::new(pattern)
                .size_limit(1048576)
                .build()
        })
        .transpose()?;
    let mut gap = prior.as_ref().is_some_and(|p| p.policy != policy);
    let mut warnings = Vec::new();
    if gap {
        warnings.push("source policy changed; cursor reset");
    }
    let (mut file, mut position, rotated) = match prior.filter(|p| p.policy == policy) {
        Some(position) => {
            if current
                .as_ref()
                .is_some_and(|file| identity(file).ok() == Some((position.device, position.inode)))
            {
                (current.take().unwrap(), position, false)
            } else if let Some(old) = renamed_file(&source.path, &position)? {
                (old, position, true)
            } else {
                let file = current
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("log unavailable"))?;
                gap = true;
                warnings.push("rotated inode unavailable; possible evidence gap");
                let position = fresh(&file, &policy)?;
                (file, position, false)
            }
        }
        None => {
            let file = current
                .take()
                .ok_or_else(|| anyhow::anyhow!("log unavailable"))?;
            let position = fresh(&file, &policy)?;
            (file, position, false)
        }
    };
    if file.metadata()?.len() < position.offset
        || anchor(&mut file, position.offset)? != position.anchor
    {
        gap = true;
        warnings.push("file truncated or rewritten; possible evidence gap");
        position = fresh(&file, &policy)?;
    }
    file.seek(SeekFrom::Start(position.offset))?;
    let counted = position.counting;
    let mut bytes = Vec::new();
    (&mut file)
        .take(bytes_limit as u64)
        .read_to_end(&mut bytes)?;
    let mut entries = Vec::new();
    let mut consumed = 0;
    let line_limit = bytes_limit.min(65536);
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        if entries.len() >= lines_limit {
            break;
        }
        let complete = line.ends_with(b"\n");
        if position.dropping || line.len() > line_limit || (!complete && line.len() == bytes_limit)
        {
            if !position.dropping {
                warnings.push("oversized record discarded");
            }
            gap = true;
            consumed += line.len();
            position.dropping = !complete;
            continue;
        }
        if !complete {
            break; // Never persist a partial record or its unredacted bytes.
        }
        consumed += line.len();
        let cursor = format!(
            "file:{}:{}:{}",
            source.name,
            position.generation,
            position.offset + consumed as u64
        );
        let (entry, invalid) = entry(
            source,
            pattern.as_ref(),
            &line[..line.len() - 1],
            cursor,
            timestamp,
        );
        if invalid {
            warnings.push("record encoding or JSON format unsupported");
            gap = true;
        }
        entries.push(entry);
    }
    position.offset += consumed as u64;
    position.anchor = anchor(&mut file, position.offset)?;
    let unread = file.metadata()?.len().saturating_sub(position.offset);
    // Caught up: every complete record has been consumed; at most an
    // unterminated suffix remains.
    let caught_up = unread == 0
        || (unread == (bytes.len() - consumed) as u64
            && consumed < bytes_limit
            && entries.len() < lines_limit
            && !bytes[consumed..].contains(&b'\n'));
    let mut switched = false;
    if rotated && caught_up {
        // Discard an old file's unterminated suffix before switching generations.
        if unread > 0 || position.dropping {
            gap = true;
            warnings.push("unterminated rotated record discarded");
        }
        if let Some(file) = current {
            position = fresh(&file, &policy)?;
            // A rename rotation creates the replacement; its contents are new.
            position.counting = true;
            switched = true;
            warnings.push("rotation drained; replacement will be read next poll");
        } else {
            warnings.push("replacement log file unavailable");
        }
    } else {
        if caught_up && !position.dropping {
            position.counting = true;
        }
        if unread > 0 {
            warnings.push("backlog or partial record remains");
        }
    }
    warnings.sort_unstable();
    warnings.dedup();
    Ok(Batch {
        complete: counted && !gap && !switched && caught_up,
        counted,
        position,
        entries,
        warnings,
        gap,
    })
}

/// Per-source rolling error frequency. Counts live outside the shared entry
/// table, so evidence eviction cannot undercount, and recovery needs a
/// complete observed window plus the configured healthy polls.
fn observe_rate(
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    complete: bool,
    timestamp: i64,
    config: &Config,
    transitions: &mut Vec<String>,
) -> Result<()> {
    let key = format!("file:{name}");
    let window = duration(&config.journal.error_window)?.as_secs() as i64;
    let interval = duration(&config.monitoring.interval)?.as_secs() as i64;
    let threshold = config.journal.errors_per_window;
    let policy = format!(
        "{window}:{threshold}:{}:{interval}",
        config.monitoring.recovery_samples
    );
    let prior: Option<(i64, i64, String)> = tx
        .query_row(
            "SELECT since_at,last_at,policy FROM file_coverage WHERE name=?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if prior.as_ref().is_some_and(|(_, last, _)| timestamp < *last) {
        return Ok(());
    }
    // Repeated or manual polls must not manufacture recovery.
    let independent = prior
        .as_ref()
        .is_none_or(|(_, last, _)| timestamp - last >= interval);
    let continuous = prior
        .as_ref()
        .is_some_and(|(_, last, p)| timestamp - last <= 2 * interval && *p == policy);
    let since = match &prior {
        Some((since, _, _)) if continuous && complete => *since,
        _ => timestamp,
    };
    tx.execute(
        "INSERT INTO file_coverage VALUES(?1,?2,?3,?4) ON CONFLICT(name)
         DO UPDATE SET since_at=excluded.since_at,last_at=excluded.last_at,policy=excluded.policy",
        params![name, since, timestamp, policy],
    )?;
    if !continuous || !complete {
        tx.execute("DELETE FROM signals WHERE metric=?1", [&key])?;
    }
    tx.execute(
        "DELETE FROM file_error_counts WHERE name=?1 AND timestamp<=?2",
        params![name, timestamp.saturating_sub(window)],
    )?;
    let count: u32 = tx.query_row(
        "SELECT COALESCE(SUM(count),0) FROM file_error_counts WHERE name=?1 AND timestamp<=?2",
        params![name, timestamp],
        |r| r.get(0),
    )?;
    let active: Option<String> = tx
        .query_row(
            "SELECT id FROM incidents WHERE metric=?1 AND status!='resolved'",
            [&key],
            |r| r.get(0),
        )
        .optional()?;
    let evidence = serde_json::json!({"source":key,"errors_in_window":count,
        "threshold":threshold,"window_seconds":window,"observed_at":timestamp,
        "complete_since":since,"coverage_complete":complete,
        "timestamps":"ingestion time, not parsed event time"});
    if count >= threshold {
        tx.execute("DELETE FROM signals WHERE metric=?1", [&key])?;
        crate::store::journal_incident(
            tx,
            &key,
            &format!("High application log error frequency: {name}"),
            "awaiting_recovery",
            timestamp,
            &evidence,
            transitions,
        )?;
    } else if let Some(id) = active
        && independent
        && complete
        && timestamp - since >= window
    {
        let healthy: u32 = tx
            .query_row("SELECT healthy FROM signals WHERE metric=?1", [&key], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(0)
            + 1;
        if healthy >= config.monitoring.recovery_samples {
            tx.execute("DELETE FROM signals WHERE metric=?1", [&key])?;
            tx.execute(
                "UPDATE incidents SET status='resolved',updated_at=?1,resolved_at=?1,evidence=?2 WHERE id=?3",
                params![timestamp, evidence.to_string(), id],
            )?;
            tx.execute(
                "INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,'incident.resolved',?2,?3)",
                params![timestamp, id, evidence.to_string()],
            )?;
            transitions.push(format!("incident.resolved {id} ({key})"));
        } else {
            tx.execute(
                "INSERT INTO signals VALUES(?1,0,?2,?3,?4) ON CONFLICT(metric)
                 DO UPDATE SET healthy=excluded.healthy,last_at=excluded.last_at,policy=excluded.policy",
                params![key, healthy, timestamp, policy],
            )?;
        }
    }
    Ok(())
}

impl Store {
    /// Returns coverage warnings and incident transitions.
    pub fn collect_application_logs(
        &mut self,
        logs: &ApplicationLogs,
        timestamp: i64,
        config: &Config,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let mut warnings = Vec::new();
        let mut transitions = Vec::new();
        let count = logs.sources.len();
        // Divide the total budget fairly to prevent noisy-source starvation.
        for source in &logs.sources {
            let data: Option<String> = self
                .conn
                .query_row(
                    "SELECT data FROM file_positions WHERE name=?1",
                    [&source.name],
                    |r| r.get(0),
                )
                .optional()?;
            let prior = data.map(|data| serde_json::from_str(&data)).transpose()?;
            let batch = match collect(
                source,
                prior,
                timestamp,
                logs.max_bytes_per_poll / count,
                logs.max_lines_per_poll / count,
            ) {
                Ok(batch) => batch,
                Err(_) => {
                    warnings.push(format!(
                        "Application log {} unavailable (regular file and read access required)",
                        source.name
                    ));
                    let tx = self.write()?;
                    tx.execute("DELETE FROM file_coverage WHERE name=?1", [&source.name])?;
                    tx.execute(
                        "DELETE FROM signals WHERE metric=?1",
                        [format!("file:{}", source.name)],
                    )?;
                    tx.commit()?;
                    continue;
                }
            };
            warnings.extend(
                batch
                    .warnings
                    .iter()
                    .map(|warning| format!("Application log {}: {warning}", source.name)),
            );
            let tx = self.write()?;
            for entry in &batch.entries {
                tx.execute("INSERT OR IGNORE INTO journal_entries(cursor,timestamp_us,priority,unit,message,error_group,source) VALUES(?1,?2,?3,NULL,?4,?5,?6)",
                    params![entry.cursor,entry.timestamp_us,entry.priority,entry.message,entry.group,entry.source])?;
            }
            tx.execute("INSERT INTO file_positions VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
                params![source.name,serde_json::to_string(&batch.position)?])?;
            if batch.gap {
                tx.execute("INSERT INTO activity(timestamp,event,details) VALUES(?1,'application_log.gap',?2)",
                    params![timestamp,serde_json::json!({"source":source.name,"possible_gap":true}).to_string()])?;
            }
            let errors = batch
                .entries
                .iter()
                .filter(|e| e.priority.is_some_and(|p| p <= 3))
                .count() as i64;
            if batch.counted && errors > 0 {
                tx.execute(
                    "INSERT INTO file_error_counts VALUES(?1,?2,?3) ON CONFLICT(name,timestamp)
                     DO UPDATE SET count=count+excluded.count",
                    params![source.name, timestamp, errors],
                )?;
            }
            let before = transitions.len();
            observe_rate(
                &tx,
                &source.name,
                batch.complete,
                timestamp,
                config,
                &mut transitions,
            )?;
            crate::investigation::queue_transitions(
                &tx,
                &transitions[before..],
                config,
                timestamp,
            )?;
            // Shared retention must not let file traffic manufacture journal recovery.
            let evicted: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM journal_entries WHERE timestamp_us>?1 AND id NOT IN
                 (SELECT id FROM journal_entries ORDER BY timestamp_us DESC,id DESC LIMIT ?2))",
                params![
                    timestamp
                        .saturating_sub(duration(&config.journal.error_window)?.as_secs() as i64)
                        .saturating_mul(1000000),
                    config.journal.max_entries as i64
                ],
                |r| r.get(0),
            )?;
            if evicted {
                tx.execute("DELETE FROM journal_coverage", [])?;
                tx.execute("DELETE FROM signals WHERE metric LIKE 'journal:%'", [])?;
            }
            tx.execute(
                "DELETE FROM journal_entries WHERE timestamp_us<?1 OR id NOT IN
                (SELECT id FROM journal_entries ORDER BY timestamp_us DESC,id DESC LIMIT ?2)",
                params![
                    timestamp
                        .saturating_sub(
                            duration(&config.storage.diagnostic_retention)?.as_secs() as i64
                        )
                        .saturating_mul(1000000),
                    config.journal.max_entries as i64
                ],
            )?;
            tx.commit()?;
        }
        // Retire cursors even when all file sources have been removed.
        let names: Vec<String> = self
            .conn
            .prepare("SELECT name FROM file_positions")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for name in names {
            if !logs.sources.iter().any(|s| s.name == name) {
                self.conn
                    .execute("DELETE FROM file_positions WHERE name=?1", [&name])?;
            }
        }
        // Removing a source never proves recovery; its open incident remains.
        self.conn.execute_batch(
            "DELETE FROM file_coverage WHERE name NOT IN (SELECT name FROM file_positions);
             DELETE FROM file_error_counts WHERE name NOT IN (SELECT name FROM file_positions);",
        )?;
        Ok((warnings, transitions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture() -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.application_logs.sources.push(LogFile {
            name: "worker".into(),
            path: dir.path().join("worker.log"),
            format: "text".into(),
            error_pattern: Some(r"^ERROR\b".into()),
        });
        (dir, config)
    }

    fn poll(store: &mut Store, config: &Config, timestamp: i64) -> Vec<String> {
        store
            .collect_application_logs(&config.application_logs, timestamp, config)
            .unwrap()
            .0
    }

    fn transitions(store: &mut Store, config: &Config, timestamp: i64) -> Vec<String> {
        store
            .collect_application_logs(&config.application_logs, timestamp, config)
            .unwrap()
            .1
    }

    fn append(path: &Path, text: &str) {
        OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }

    #[test]
    fn error_rate_ignores_initial_backlog_detects_recovers_and_reopens() {
        let (dir, mut config) = fixture();
        config.journal.error_window = "60s".into();
        config.journal.errors_per_window = 3;
        let path = config.application_logs.sources[0].path.clone();
        fs::write(&path, "ERROR old\n".repeat(20)).unwrap();
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        assert!(transitions(&mut store, &config, 100).is_empty());
        append(&path, "ERROR a\nERROR b\nERROR c\n");
        let detected = transitions(&mut store, &config, 130);
        assert_eq!(detected.len(), 1, "{detected:?}");
        assert!(detected[0].contains("(file:worker)"));
        assert!(transitions(&mut store, &config, 160).is_empty());
        assert!(transitions(&mut store, &config, 190).is_empty());
        let resolved = transitions(&mut store, &config, 220);
        assert!(resolved[0].starts_with("incident.resolved"), "{resolved:?}");

        // A backlog beyond the line budget still detects, but blocks recovery
        // until a fully observed window has passed.
        config.application_logs.max_lines_per_poll = 2;
        append(&path, &"ERROR burst\n".repeat(6));
        assert!(transitions(&mut store, &config, 250).is_empty());
        assert!(transitions(&mut store, &config, 280)[0].starts_with("incident.reopened"));
        transitions(&mut store, &config, 310);
        // Backlog drained at 310 is stamped then, so coverage counts from the
        // incomplete poll at 280 and needs a full window to 340.
        assert!(transitions(&mut store, &config, 340).is_empty());
        let incident = store.incidents(None).unwrap().remove(0);
        assert_eq!(incident.status, "awaiting_recovery");
        assert_eq!(incident.reopen_count, 1);
        assert!(transitions(&mut store, &config, 370)[0].starts_with("incident.resolved"));
    }

    #[test]
    fn unavailable_or_removed_sources_never_prove_recovery() {
        let (dir, mut config) = fixture();
        config.journal.error_window = "60s".into();
        config.journal.errors_per_window = 2;
        let path = config.application_logs.sources[0].path.clone();
        fs::write(&path, "").unwrap();
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        poll(&mut store, &config, 100);
        append(&path, "ERROR a\nERROR b\n");
        assert_eq!(transitions(&mut store, &config, 130).len(), 1);
        fs::remove_file(&path).unwrap();
        for t in [160, 190, 220, 250] {
            assert!(transitions(&mut store, &config, t).is_empty());
        }
        fs::write(&path, "").unwrap();
        // A recreated file restarts coverage; a full window is needed again.
        for t in [280, 310, 340] {
            assert!(transitions(&mut store, &config, t).is_empty(), "{t}");
        }
        config.application_logs.sources.clear();
        for t in [370, 400, 430] {
            assert!(transitions(&mut store, &config, t).is_empty());
        }
        assert_eq!(
            store.incidents(None).unwrap()[0].status,
            "awaiting_recovery"
        );
    }

    #[test]
    fn resumes_complete_lines_and_redacts_before_persisting() {
        let (dir, config) = fixture();
        let path = &config.application_logs.sources[0].path;
        fs::write(path, "ERROR worker 123 password=synthetic123\nERROR worker 456 password=synthetic456\npartial token=synthetic789").unwrap();
        let state = dir.path().join("state");
        let mut store = Store::open(&state).unwrap();
        assert!(!poll(&mut store, &config, 100).is_empty());
        let logs = store.logs(100, true).unwrap();
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].group, logs[1].group);
        let position: String = store
            .conn
            .query_row("SELECT data FROM file_positions", [], |r| r.get(0))
            .unwrap();
        assert!(!position.contains("synthetic"));
        assert!(!serde_json::to_string(&logs).unwrap().contains("synthetic"));
        drop(store);
        let mut store = Store::open(&state).unwrap();
        poll(&mut store, &config, 101);
        assert_eq!(store.logs(100, false).unwrap().len(), 2);
        OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(b"\n")
            .unwrap();
        assert!(poll(&mut store, &config, 102).is_empty());
        let logs = store.logs(100, false).unwrap();
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0].priority, None);
        assert_eq!(logs[0].source, "file:worker");
        assert!(!logs[0].message.contains("synthetic789"));
        assert_eq!(store.error_groups(100).unwrap().len(), 1);
    }

    #[test]
    fn rotation_drains_old_inode_across_restarts_without_dropping_backlog() {
        let (dir, mut config) = fixture();
        config.application_logs.max_lines_per_poll = 1;
        let path = &config.application_logs.sources[0].path;
        fs::write(path, "one\ntwo\nthree\nfour\nunfinished").unwrap();
        let state = dir.path().join("state");
        let mut store = Store::open(&state).unwrap();
        poll(&mut store, &config, 100);
        fs::rename(path, dir.path().join("renamed.log")).unwrap();
        fs::write(path, "replacement\n").unwrap();
        drop(store);
        let mut store = Store::open(&state).unwrap();
        for time in 101..=106 {
            poll(&mut store, &config, time);
        }
        let messages: Vec<_> = store
            .logs(100, false)
            .unwrap()
            .into_iter()
            .map(|l| l.message)
            .collect();
        assert_eq!(messages, ["replacement", "four", "three", "two", "one"]);
        assert!(
            store
                .activity(100)
                .unwrap()
                .iter()
                .any(|a| a.event == "application_log.gap")
        );
    }

    #[test]
    fn detects_copytruncate_regrowth_and_missing_rotation_with_new_generation() {
        let (dir, config) = fixture();
        let path = &config.application_logs.sources[0].path;
        fs::write(path, "first\n").unwrap();
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        poll(&mut store, &config, 100);
        // Same inode, new contents longer than the old offset.
        fs::write(path, "second-longer\n").unwrap();
        assert!(
            poll(&mut store, &config, 101)
                .iter()
                .any(|s| s.contains("truncated"))
        );
        let messages: Vec<_> = store
            .logs(100, false)
            .unwrap()
            .into_iter()
            .map(|l| l.message)
            .collect();
        assert_eq!(messages, ["second-longer", "first"]);
        fs::rename(path, dir.path().join("hidden")).unwrap();
        fs::remove_file(dir.path().join("hidden")).unwrap();
        fs::write(path, "third\n").unwrap();
        assert!(
            poll(&mut store, &config, 102)
                .iter()
                .any(|s| s.contains("possible evidence gap"))
        );
        assert_eq!(store.logs(100, false).unwrap().len(), 3);
    }

    #[test]
    fn bounded_oversized_records_do_not_stall_or_persist_fragments() {
        let (dir, mut config) = fixture();
        config.application_logs.max_bytes_per_poll = 1024;
        let mut bytes = b"ERROR token=synthetic123 ".to_vec();
        bytes.extend(vec![b'x'; 3000]);
        bytes.extend_from_slice(b"\nERROR recovered\n");
        fs::write(&config.application_logs.sources[0].path, bytes).unwrap();
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        for time in 100..=104 {
            poll(&mut store, &config, time);
        }
        let logs = store.logs(100, false).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].message, "ERROR recovered");
        assert!(!serde_json::to_string(&logs).unwrap().contains("synthetic"));
    }

    #[test]
    fn json_levels_are_explicit_and_extra_fields_are_not_retained() {
        let (dir, mut config) = fixture();
        let source = &mut config.application_logs.sources[0];
        source.format = "json".into();
        source.error_pattern = None;
        fs::write(&source.path, concat!(
            "{\"level\":\"ERROR\",\"message\":\"failed token=synthetic123\",\"environment\":\"synthetic456\"}\n",
            "{\"level\":\"info\",\"message\":\"no errors\"}\n",
            "{\"level\":\"made-up\",\"message\":\"unknown\"}\n",
            "malformed token=synthetic789\n",
            "{\"message\":{\"token\":\"synthetic000\"}}\n"
        )).unwrap();
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        assert!(!poll(&mut store, &config, 100).is_empty());
        assert_eq!(store.logs(100, false).unwrap().len(), 5);
        assert_eq!(store.logs(100, true).unwrap().len(), 1);
        assert!(
            !serde_json::to_string(&store.logs(100, false).unwrap())
                .unwrap()
                .contains("synthetic")
        );
        // The journal collector must not infer file coverage or recover file errors.
        let batch = crate::operational::parse_journal(b"", 10, false).unwrap();
        store.record_journal(&batch, 100, &config).unwrap();
        assert!(store.incidents(None).unwrap().is_empty());
    }

    #[test]
    fn file_sources_are_opt_in_strict_and_do_not_accept_special_files() {
        let (dir, mut config) = fixture();
        let path = &config.application_logs.sources[0].path;
        std::os::unix::fs::symlink("/dev/null", path).unwrap();
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        assert!(poll(&mut store, &config, 100)[0].contains("unavailable"));
        assert!(store.logs(100, false).unwrap().is_empty());
        assert!(open(dir.path()).is_err());
        assert!(open(Path::new("/dev/null")).is_err());
        #[cfg(target_os = "linux")]
        {
            let fifo = dir.path().join("fifo");
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                0,
            )
            .unwrap();
            assert!(open(&fifo).is_err());
        }
        config.application_logs.sources[0].path = Path::new("relative.log").into();
        assert!(config.validate().is_err());
        for text in [
            "application_logs:\n  max_lines_per_poll: 0",
            "application_logs:\n  sources: [{name: bad, path: /tmp/bad, format: xml}]",
            "application_logs:\n  sources: [{name: bad, path: /tmp/bad, error_pattern: '['}]",
            "application_logs:\n  sources: [{name: bad, path: /tmp/../bad}]",
            "application_logs:\n  sources: [{name: bad, path: /tmp/a}, {name: bad, path: /tmp/b}]",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn shared_retention_breaks_journal_coverage_and_retired_cursors_are_removed() {
        let (dir, mut config) = fixture();
        config.journal.max_entries = 2;
        config.journal.errors_per_window = 2;
        fs::write(
            &config.application_logs.sources[0].path,
            "ERROR one\nERROR two\nERROR three\n",
        )
        .unwrap();
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        let batch = crate::operational::parse_journal(b"", 10, false).unwrap();
        store.record_journal(&batch, 100, &config).unwrap();
        poll(&mut store, &config, 100);
        assert_eq!(store.logs(100, true).unwrap().len(), 2);
        let coverage: i64 = store
            .conn
            .query_row("SELECT count(*) FROM journal_coverage", [], |r| r.get(0))
            .unwrap();
        assert_eq!(coverage, 0);
        config.application_logs.sources.clear();
        poll(&mut store, &config, 101);
        let positions: i64 = store
            .conn
            .query_row("SELECT count(*) FROM file_positions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(positions, 0);
    }

    #[test]
    fn schema_four_migration_preserves_evidence_and_incidents() {
        assert_eq!(
            digest(&[]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let (dir, config) = fixture();
        fs::write(&config.application_logs.sources[0].path, "ERROR retained\n").unwrap();
        let state = dir.path().join("state");
        let mut store = Store::open(&state).unwrap();
        poll(&mut store, &config, 100);
        let record = serde_json::json!({
            "__CURSOR":"migration-kernel", "__REALTIME_TIMESTAMP":"100000000",
            "_TRANSPORT":"kernel", "MESSAGE":"Out of memory: Killed process 1"
        })
        .to_string();
        let batch = crate::operational::parse_journal(record.as_bytes(), 10, false).unwrap();
        store.record_journal(&batch, 100, &config).unwrap();
        let id = store.incidents(None).unwrap()[0].id.clone();
        store
            .conn
            .execute_batch("DROP TABLE file_positions; PRAGMA user_version=4;")
            .unwrap();
        drop(store);
        let store = Store::open(&state).unwrap();
        assert_eq!(store.incidents(None).unwrap()[0].id, id);
        assert_eq!(store.logs(100, false).unwrap().len(), 2);
        let positions: i64 = store
            .conn
            .query_row("SELECT count(*) FROM file_positions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(positions, 0);
    }
}
