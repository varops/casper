//! Read-only host adapters. Raw command output is never persisted or printed.
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    process::{Command, Stdio},
    sync::{OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

const OUTPUT_LIMIT: usize = 1024 * 1024;

struct Output {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    success: bool,
    truncated: bool,
}

fn command(program: &str, args: &[String], timeout: Duration, limit: usize) -> Result<Output> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("{program} is unavailable"))?;
    let (send, receive) = mpsc::channel();
    let pipes: Vec<(Box<dyn Read + Send>, usize)> = vec![
        (Box::new(child.stdout.take().unwrap()), limit),
        (Box::new(child.stderr.take().unwrap()), 16384),
    ];
    let readers: Vec<_> = pipes
        .into_iter()
        .enumerate()
        .map(|(index, (pipe, cap))| {
            let send = send.clone();
            thread::spawn(move || {
                let mut bytes = Vec::new();
                let result = pipe.take(cap as u64 + 1).read_to_end(&mut bytes);
                let _ = send.send((index, result, bytes, cap));
            })
        })
        .collect();
    drop(send);
    let start = Instant::now();
    let mut streams = [None, None];
    let mut truncated = false;
    let mut timed_out = false;
    loop {
        while let Ok((index, result, mut bytes, cap)) = receive.try_recv() {
            if result.is_err() || bytes.len() > cap {
                truncated = true;
                let _ = child.kill();
            }
            bytes.truncate(cap);
            streams[index] = Some(bytes);
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
        }
        if timed_out || (streams.iter().all(Option::is_some) && child.try_wait()?.is_some()) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let status = child.wait()?;
    for reader in readers {
        let _ = reader.join();
    }
    if timed_out {
        bail!("{program} exceeded collection timeout");
    }
    Ok(Output {
        stdout: streams[0].take().unwrap_or_default(),
        stderr: streams[1].take().unwrap_or_default(),
        success: status.success(),
        truncated,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Service {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    /// Detail fields are `None` for inactive units, which are not queried:
    /// systemd marks an unsuccessful result as failed rather than inactive.
    pub result: Option<String>,
    pub restarts: Option<u32>,
    pub exit_status: Option<i32>,
    pub main_pid: Option<u32>,
    pub unit_file_state: Option<String>,
}

impl Service {
    pub fn failed(&self) -> Option<bool> {
        if self.load != "loaded" {
            return None;
        }
        let result = self.result.as_deref();
        if self.active == "failed" || (self.sub == "auto-restart" && result != Some("success")) {
            Some(true)
        } else if (self.active == "inactive" && result.is_none_or(|r| r == "success"))
            || (self.active == "active" && result == Some("success"))
        {
            Some(false)
        } else {
            None
        }
    }
}

fn valid_unit(unit: &str) -> bool {
    unit.ends_with(".service")
        && unit.len() <= 255
        && !unit.starts_with('-')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@_.:\\-".contains(&b))
}

pub fn parse_services(text: &str, expected: &[String]) -> Result<Vec<Service>> {
    let mut services = BTreeMap::new();
    for block in text.split("\n\n").filter(|s| !s.trim().is_empty()) {
        let fields: BTreeMap<_, _> = block
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let field = |key| {
            fields
                .get(key)
                .copied()
                .context("incomplete systemd properties")
        };
        let unit = field("Id")?;
        if !valid_unit(unit) || !expected.iter().any(|s| s == unit) || services.contains_key(unit) {
            bail!("unexpected systemd unit");
        }
        services.insert(
            unit.to_owned(),
            Service {
                unit: unit.into(),
                load: field("LoadState")?.into(),
                active: field("ActiveState")?.into(),
                sub: field("SubState")?.into(),
                result: Some(field("Result")?.into()),
                restarts: Some(field("NRestarts")?.parse()?),
                exit_status: Some(field("ExecMainStatus")?.parse()?),
                main_pid: Some(field("MainPID")?.parse()?),
                unit_file_state: Some(field("UnitFileState")?.into()),
            },
        );
    }
    if services.len() != expected.len() {
        bail!("systemd properties are incomplete");
    }
    Ok(services.into_values().collect())
}

pub fn services(max_units: usize) -> Result<Vec<Service>> {
    let output = command(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--all",
            "--output=json",
            "--no-pager",
        ]
        .map(String::from),
        Duration::from_secs(5),
        OUTPUT_LIMIT,
    )?;
    if !output.success || output.truncated || !output.stderr.is_empty() {
        bail!("systemd discovery is unavailable or exceeds output limits");
    }
    #[derive(Deserialize)]
    struct Unit {
        unit: String,
        load: String,
        active: String,
        sub: String,
    }
    let mut listed = serde_json::from_slice::<Vec<Unit>>(&output.stdout)?;
    listed.sort_by(|a, b| a.unit.cmp(&b.unit));
    listed.dedup_by(|a, b| a.unit == b.unit);
    if listed.len() > max_units || listed.iter().any(|u| !valid_unit(&u.unit)) {
        bail!("systemd inventory exceeds configured limits or contains unsupported unit names");
    }
    // Property reads cost a D-Bus round trip per unit; skip the inactive majority.
    let units: Vec<String> = listed
        .iter()
        .filter(|u| u.load == "loaded" && u.active != "inactive")
        .map(|u| u.unit.clone())
        .collect();
    let mut details: BTreeMap<String, Service> = BTreeMap::new();
    if !units.is_empty() {
        details = show_services(&units)?
            .into_iter()
            .map(|s| (s.unit.clone(), s))
            .collect();
    }
    Ok(listed
        .into_iter()
        .map(|u| {
            details.remove(&u.unit).unwrap_or(Service {
                unit: u.unit,
                load: u.load,
                active: u.active,
                sub: u.sub,
                result: None,
                restarts: None,
                exit_status: None,
                main_pid: None,
                unit_file_state: None,
            })
        })
        .collect())
}

fn show_services(units: &[String]) -> Result<Vec<Service>> {
    let mut args: Vec<String> = [
        "show", "--no-pager",
        "--property=Id,LoadState,ActiveState,SubState,Result,NRestarts,ExecMainStatus,MainPID,UnitFileState",
        "--",
    ].map(String::from).into();
    args.extend(units.iter().cloned());
    let output = command("systemctl", &args, Duration::from_secs(5), OUTPUT_LIMIT)?;
    if !output.success || output.truncated || !output.stderr.is_empty() {
        bail!("systemd properties are unavailable or exceed output limits");
    }
    parse_services(std::str::from_utf8(&output.stdout)?, units)
}

pub fn resolve_name(name: &str, timeout: Duration) -> Option<bool> {
    let output = match command("getent", &["ahosts".into(), name.into()], timeout, 16384) {
        Ok(output) => output,
        Err(error) if error.to_string().ends_with("exceeded collection timeout") => {
            return Some(false);
        }
        Err(_) => return None,
    };
    if output.truncated || !output.stderr.is_empty() {
        return None;
    }
    if output.success {
        Some(String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
        }))
    } else {
        Some(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub cursor: String,
    pub timestamp_us: i64,
    pub priority: Option<u8>,
    pub unit: Option<String>,
    pub message: String,
    pub group: String,
    #[serde(default = "host_source")]
    pub source: String,
}

fn host_source() -> String {
    "host".into()
}

impl JournalEntry {
    pub fn kernel_event(&self) -> Option<&'static str> {
        if self.source != "kernel" {
            return None;
        }
        let message = self.message.to_lowercase();
        if message.contains("out of memory: killed process")
            || message.contains("memory cgroup out of memory: killed process")
            || message.contains("oom-kill:")
        {
            Some("oom")
        } else if message.contains("i/o error, dev ")
            || message.contains("i/o error on dev ")
            || message.contains("blk_update_request:") && message.contains("error")
        {
            Some("disk_io")
        } else if message.contains("ext4-fs error")
            || message.contains("btrfs error")
            || message.contains("xfs") && message.contains("corruption")
            || message.contains("remounting filesystem read-only")
        {
            Some("filesystem")
        } else if message.contains("hardware error")
            || message.contains("machine check exception")
            || message.contains("uncorrected") && message.contains("edac")
        {
            Some("hardware")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct JournalPosition {
    pub cursor: String,
    pub timestamp_us: i64,
}

pub struct JournalBatch {
    pub entries: Vec<JournalEntry>,
    pub position: Option<JournalPosition>,
    pub cursor_reset: bool,
    pub truncated: bool,
}

fn patterns() -> &'static (Regex, Regex, Regex, Regex) {
    static PATTERNS: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    PATTERNS.get_or_init(|| (
        Regex::new(r#"(?i)\b(password|passwd|token|api[_-]?key|secret|authorization)\s*[:=]\s*(?:"[^"]*"|'[^']*'|(?:Bearer\s+|Basic\s+)?[^\s,;]+)"#).unwrap(),
        Regex::new(r#"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9_./+=-]+"#).unwrap(),
        Regex::new(r#"(?:sk-|ghp_|github_pat_|xox[baprs]-)[A-Za-z0-9_-]{8,}|[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@]+:[^\s/@]+@"#).unwrap(),
        Regex::new(r"\b(?:0x[0-9a-fA-F]+|[0-9]+)\b").unwrap(),
    ))
}

pub fn redact(text: &str) -> String {
    redact_text(text).chars().take(2048).collect()
}

pub(crate) fn error_group(source: &str, message: &str) -> String {
    let normalized = patterns().3.replace_all(message, "<n>").to_lowercase();
    format!("{source}:{normalized}")
}

pub(crate) fn redact_text(text: &str) -> String {
    let (credentials, auth, tokens, _) = patterns();
    // Multi-line secrets and binary messages are not useful diagnostic summaries.
    if text.contains("PRIVATE KEY") {
        return "[REDACTED private key]".into();
    }
    let text = credentials.replace_all(text, "$1=[REDACTED]");
    let text = auth.replace_all(&text, "$1 [REDACTED]");
    let text = tokens.replace_all(&text, "[REDACTED]");
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

pub fn parse_journal(bytes: &[u8], max_entries: usize, truncated: bool) -> Result<JournalBatch> {
    let mut entries = Vec::new();
    let mut position = None;
    let mut more = truncated;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        if truncated && !line.ends_with(b"\n") {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if entries.len() == max_entries {
            more = true;
            break;
        }
        let value: serde_json::Value =
            serde_json::from_slice(line).context("malformed journal record")?;
        let cursor = value["__CURSOR"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() < 4096)
            .context("journal record has no valid cursor")?
            .to_owned();
        let timestamp_us: i64 = value["__REALTIME_TIMESTAMP"]
            .as_str()
            .context("journal record has no timestamp")?
            .parse()?;
        let priority = value["PRIORITY"]
            .as_str()
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|p| *p <= 7);
        let unit = value["_SYSTEMD_UNIT"]
            .as_str()
            .filter(|s| valid_unit(s))
            .map(str::to_owned);
        // _TRANSPORT is a trusted journald field. Never infer kernel origin
        // from user-controlled message text or SYSLOG_IDENTIFIER.
        let source = if value["_TRANSPORT"].as_str() == Some("kernel") {
            "kernel".to_owned()
        } else if let Some(unit) = &unit {
            unit.clone()
        } else {
            value["SYSLOG_IDENTIFIER"]
                .as_str()
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                })
                .map(|s| format!("syslog:{s}"))
                .unwrap_or_else(host_source)
        };
        let message = value["MESSAGE"]
            .as_str()
            .map(redact)
            .unwrap_or_else(|| "[non-text journal message]".into());
        let group = error_group(&source, &message);
        entries.push(JournalEntry {
            cursor: cursor.clone(),
            timestamp_us,
            priority,
            unit,
            message,
            group,
            source,
        });
        position = Some(JournalPosition {
            cursor,
            timestamp_us,
        });
    }
    Ok(JournalBatch {
        entries,
        position,
        cursor_reset: false,
        truncated: more,
    })
}

pub fn journal(
    position: Option<&JournalPosition>,
    now: i64,
    config: &crate::config::Journal,
) -> Result<JournalBatch> {
    let since = position.map(|p| p.timestamp_us / 1_000_000).unwrap_or(
        now.saturating_sub(crate::config::duration(&config.initial_lookback)?.as_secs() as i64),
    );
    let base: Vec<String> = ["--output=json", "--no-pager", "--no-tail", "--quiet"]
        .map(String::from)
        .into();
    let mut args = base.clone();
    args.push(match position.filter(|p| !p.cursor.is_empty()) {
        Some(p) => format!("--after-cursor={}", p.cursor),
        None => format!("--since=@{since}"),
    });
    let mut output = command("journalctl", &args, Duration::from_secs(5), OUTPUT_LIMIT)?;
    let cursor_reset = position.is_some()
        && String::from_utf8_lossy(&output.stderr).contains("Failed to seek to cursor");
    if cursor_reset {
        args = base;
        args.push(format!("--since=@{since}"));
        output = command("journalctl", &args, Duration::from_secs(5), OUTPUT_LIMIT)?;
    }
    if (!output.success && !output.truncated) || !output.stderr.is_empty() {
        bail!("journal access is unavailable; check systemd-journal membership");
    }
    let mut batch = parse_journal(
        &output.stdout,
        config.max_entries_per_poll,
        output.truncated,
    )?;
    if batch.truncated && batch.entries.is_empty() {
        bail!("journal record exceeds collection output limit");
    }
    batch.cursor_reset = cursor_reset;
    if cursor_reset && batch.position.is_none() {
        batch.position = Some(JournalPosition {
            cursor: String::new(),
            timestamp_us: since.saturating_mul(1_000_000),
        });
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_detection_requires_trusted_origin_and_specific_failures() {
        for (message, kind) in [
            ("Out of memory: Killed process 123 (worker)", Some("oom")),
            (
                "Memory cgroup out of memory: Killed process 123",
                Some("oom"),
            ),
            ("oom-kill:constraint=CONSTRAINT_MEMCG", Some("oom")),
            ("blk_update_request: I/O error, dev vda", Some("disk_io")),
            ("EXT4-fs error (device vda): corruption", Some("filesystem")),
            (
                "BTRFS error (device vda): bad tree block",
                Some("filesystem"),
            ),
            (
                "XFS (vda): Metadata corruption detected",
                Some("filesystem"),
            ),
            (
                "EXT4-fs: Remounting filesystem read-only",
                Some("filesystem"),
            ),
            ("mce: [Hardware Error]: events logged", Some("hardware")),
            ("EDAC MC0: 1 Uncorrected error", Some("hardware")),
            ("Machine check: initializing support", None),
            ("EXT4-fs: mounted filesystem", None),
            ("EDAC: corrected error", None),
            ("worker reports out of memory", None),
            ("no I/O errors", None),
        ] {
            let text = serde_json::json!({"__CURSOR":"k","__REALTIME_TIMESTAMP":"1000000",
                "_TRANSPORT":"kernel","MESSAGE":message})
            .to_string();
            let mut entry = parse_journal(text.as_bytes(), 10, false)
                .unwrap()
                .entries
                .remove(0);
            assert_eq!(entry.kernel_event(), kind, "{message}");
            entry.source = "syslog:kernel".into();
            assert_eq!(entry.kernel_event(), None);
        }
        let text = serde_json::json!({"__CURSOR":"h","__REALTIME_TIMESTAMP":"1000000",
            "SYSLOG_IDENTIFIER":"kernel","MESSAGE":"Out of memory: Killed process 123"})
        .to_string();
        let entry = parse_journal(text.as_bytes(), 10, false)
            .unwrap()
            .entries
            .remove(0);
        assert_eq!(entry.source, "syslog:kernel");
        assert_eq!(entry.kernel_event(), None);
    }

    #[test]
    fn command_bounds_output_and_time() {
        let output = command(
            "printf",
            &["%0200d".into(), "0".into()],
            Duration::from_secs(1),
            64,
        )
        .unwrap();
        assert!(output.truncated);
        assert_eq!(output.stdout.len(), 64);
        let start = Instant::now();
        assert!(command("sleep", &["2".into()], Duration::from_millis(50), 64).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(
            command(
                "sh",
                &["-c".into(), "exec 1>&- 2>&-; exec sleep 2".into()],
                Duration::from_millis(50),
                64
            )
            .is_err()
        );
    }

    #[test]
    fn service_properties_and_unknown_states() {
        let text = "SubState=dead\nId=test.service\nLoadState=loaded\nActiveState=failed\nResult=exit-code\nNRestarts=3\nExecMainStatus=1\nMainPID=0\nUnitFileState=static\n";
        let mut service = parse_services(text, &["test.service".into()])
            .unwrap()
            .remove(0);
        assert_eq!(service.failed(), Some(true));
        service.active = "activating".into();
        assert_eq!(service.failed(), None);
        service.sub = "auto-restart".into();
        assert_eq!(service.failed(), Some(true));
        service.active = "inactive".into();
        service.result = Some("success".into());
        assert_eq!(service.failed(), Some(false));
        service.sub = "dead".into();
        service.result = None;
        assert_eq!(service.failed(), Some(false));
        service.active = "active".into();
        assert_eq!(service.failed(), None);
        service.load = "not-found".into();
        assert_eq!(service.failed(), None);
        assert!(parse_services(text, &["other.service".into()]).is_err());
        assert!(parse_services("Id=test.service", &["test.service".into()]).is_err());
    }

    #[test]
    fn redaction_precedes_truncation_and_grouping() {
        for secret in [
            "password=hunter2",
            "token: 'hello world'",
            "Authorization: Bearer abcdef",
            "https://bob:password@example.com",
            "ghp_abcdefghijk",
        ] {
            let result = redact(secret);
            assert!(result.contains("[REDACTED]"), "{result}");
            assert!(!result.contains("hunter2"));
            assert!(!result.contains("hello world"));
            assert!(!result.contains("abcdef"));
        }
        assert_eq!(
            redact("-----BEGIN PRIVATE KEY-----\nsecret"),
            "[REDACTED private key]"
        );
        assert!(redact(&"é".repeat(3000)).chars().count() <= 2048);
    }

    fn record(cursor: &str, message: &str) -> String {
        format!(
            "{}\n",
            serde_json::json!({"__CURSOR":cursor,"__REALTIME_TIMESTAMP":"123456789","PRIORITY":"3","_SYSTEMD_UNIT":"test.service","MESSAGE":message})
        )
    }

    #[test]
    fn journal_bounds_complete_records_and_groups_errors() {
        let data = record("a", "worker 123 failed token=secret123")
            + &record("b", "worker 456 failed token=secret456");
        let batch = parse_journal(data.as_bytes(), 2, false).unwrap();
        assert_eq!(batch.entries[0].group, batch.entries[1].group);
        assert!(!batch.entries[0].message.contains("secret123"));
        assert_eq!(batch.position.unwrap().cursor, "b");
        let batch = parse_journal(data.as_bytes(), 1, false).unwrap();
        assert!(batch.truncated);
        assert_eq!(batch.position.unwrap().cursor, "a");
        let partial = record("a", "ok") + "{\"__CURSOR\":";
        let batch = parse_journal(partial.as_bytes(), 10, true).unwrap();
        assert_eq!(batch.position.unwrap().cursor, "a");
        assert!(parse_journal(b"{}\n", 10, false).is_err());
        assert!(parse_journal(b"", 10, false).unwrap().position.is_none());
    }
}
