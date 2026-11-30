//! Opt-in discovery of application log files. Read-only and bounded: only
//! `*.log` regular files, never through symlinks in the scanned folders,
//! never security logs or copies of what journald already collects, and a
//! fixed number of directory entries per pass.
use crate::{
    config::{ApplicationLogs, LogFile},
    store::Store,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

const ENTRY_BUDGET: usize = 8192;
const RECENT: Duration = Duration::from_secs(86400);
pub const DEFAULT_ERROR_PATTERN: &str =
    r"(?i)\b(error|err|fatal|critical|crit|panic|exception|traceback)\b";

fn excluded(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let text = path.to_string_lossy();
    [
        "auth.log",
        "secure.log",
        "kern.log",
        "syslog.log",
        "messages.log",
        "daemon.log",
        "user.log",
        "dpkg.log",
        "alternatives.log",
        "bootstrap.log",
        "cloud-init.log",
        "cloud-init-output.log",
        "ubuntu-advantage.log",
        "fontconfig.log",
    ]
    .contains(&name)
        || [
            "/var/log/journal/",
            "/var/log/apt/",
            "/var/log/installer/",
            "/var/log/audit/",
            "/var/log/private/",
            "/proc/",
            "/sys/",
            "/dev/",
        ]
        .iter()
        .any(|prefix| text.starts_with(prefix))
}

fn candidate(path: &Path) -> bool {
    path.is_absolute()
        && path.extension().is_some_and(|e| e == "log")
        && !excluded(path)
        && fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

/// Stable, unique source name: `auto-`, the tail of the path, and a digest of
/// the whole path so different paths never share a cursor.
pub fn source_name(path: &Path) -> String {
    let slug: String = path
        .to_string_lossy()
        .trim_start_matches('/')
        .trim_end_matches(".log")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let hash: String = Sha256::digest(path.to_string_lossy().as_bytes())[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("auto-{}-{hash}", &slug[slug.len().saturating_sub(50)..])
}

fn detect_format(path: &Path) -> &'static str {
    let mut head = Vec::new();
    let read = fs::File::open(path).and_then(|f| f.take(4096).read_to_end(&mut head));
    let first = head.split(|b| *b == b'\n').next().unwrap_or_default();
    match (read, serde_json::from_slice::<serde_json::Value>(first)) {
        (Ok(_), Ok(v)) if v["message"].is_string() || v["msg"].is_string() => "json",
        _ => "text",
    }
}

/// Log files that running processes hold open. Only processes Casper may
/// already inspect are visible; discovery adds no privileges.
fn open_by_processes(proc_root: &Path, budget: &mut usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(processes) = fs::read_dir(proc_root) else {
        return found;
    };
    for process in processes.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        if !process
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit())
        {
            continue;
        }
        let Ok(fds) = fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            if let Ok(target) = fs::read_link(fd.path())
                && candidate(&target)
            {
                found.push(target);
            }
        }
    }
    found
}

/// Logs written in the last day, in each root and one folder below it.
fn recent_in_roots(
    roots: &[PathBuf],
    now: SystemTime,
    budget: &mut usize,
) -> Vec<(SystemTime, PathBuf)> {
    let mut found = Vec::new();
    let mut folders: Vec<(PathBuf, bool)> = roots.iter().map(|r| (r.clone(), true)).collect();
    let mut next = 0;
    while next < folders.len() {
        let (folder, descend) = folders[next].clone();
        next += 1;
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            if *budget == 0 {
                return found;
            }
            *budget -= 1;
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if descend && !excluded(&path.join("x")) {
                    folders.push((path, false));
                }
            } else if candidate(&path)
                && let Ok(modified) = meta.modified()
                && now.duration_since(modified).is_ok_and(|age| age <= RECENT)
            {
                found.push((modified, path));
            }
        }
    }
    found
}

/// Discovered sources, open-by-process first, then most recently written.
/// Configured paths are left to their configured sources.
pub fn discover(logs: &ApplicationLogs, proc_root: &Path, now: SystemTime) -> Vec<LogFile> {
    if !logs.discover || logs.max_discovered == 0 {
        return Vec::new();
    }
    let configured: BTreeSet<PathBuf> = logs
        .sources
        .iter()
        .map(|s| s.path.canonicalize().unwrap_or_else(|_| s.path.clone()))
        .collect();
    let mut budget = ENTRY_BUDGET;
    let mut paths = open_by_processes(proc_root, &mut budget);
    let mut recent = recent_in_roots(&logs.discovery_roots, now, &mut budget);
    recent.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    paths.extend(recent.into_iter().map(|(_, path)| path));
    let mut seen = BTreeSet::new();
    let mut sources = Vec::new();
    for path in paths {
        if sources.len() >= logs.max_discovered {
            break;
        }
        let Ok(real) = path.canonicalize() else {
            continue;
        };
        if configured.contains(&real)
            || !seen.insert(real.clone())
            || !candidate(&real)
            || fs::File::open(&real).is_err()
        {
            continue;
        }
        let format = detect_format(&real);
        sources.push(LogFile {
            name: source_name(&real),
            format: format.into(),
            error_pattern: (format == "text").then(|| DEFAULT_ERROR_PATTERN.into()),
            timestamp: "auto".into(),
            path: real,
        });
    }
    sources
}

impl Store {
    pub fn record_discovered_logs(&mut self, sources: &[LogFile], timestamp: i64) -> Result<()> {
        let details = serde_json::json!({"sources":sources.iter()
            .map(|s| serde_json::json!({"name":s.name,"path":s.path,"format":s.format}))
            .collect::<Vec<_>>()});
        self.conn.execute(
            "INSERT INTO activity(timestamp,event,details) VALUES(?1,'application_log.discovered',?2)",
            rusqlite::params![timestamp, details.to_string()],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_open_and_recent_logs_but_not_security_symlinks_or_configured() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let logs_root = root.join("logs");
        let app = logs_root.join("app");
        let deep = app.join("deeper");
        fs::create_dir_all(&deep).unwrap();
        fs::write(
            app.join("api.log"),
            "{\"msg\":\"started\",\"level\":\"info\"}\n",
        )
        .unwrap();
        fs::write(
            logs_root.join("worker.log"),
            "2026-01-02 03:04:05,123 ERROR boom\n",
        )
        .unwrap();
        fs::write(logs_root.join("auth.log"), "sshd: accepted\n").unwrap();
        fs::write(logs_root.join("worker.log.1"), "rotated\n").unwrap();
        fs::write(logs_root.join("empty.log"), "").unwrap();
        fs::write(deep.join("too-deep.log"), "x\n").unwrap();
        fs::write(logs_root.join("configured.log"), "x\n").unwrap();
        let outside = root.join("outside.log");
        fs::write(&outside, "secret\n").unwrap();
        std::os::unix::fs::symlink(&outside, logs_root.join("link.log")).unwrap();
        // A fake /proc: process 42 holds a log open outside the roots.
        let held = root.join("srv-app.log");
        fs::write(&held, "ERROR held open\n").unwrap();
        let fd = root.join("proc/42/fd");
        fs::create_dir_all(&fd).unwrap();
        std::os::unix::fs::symlink(&held, fd.join("3")).unwrap();

        let mut logs = ApplicationLogs {
            discover: true,
            discovery_roots: vec![logs_root.clone()],
            ..ApplicationLogs::default()
        };
        logs.sources.push(LogFile {
            name: "configured".into(),
            path: logs_root.join("configured.log"),
            format: "text".into(),
            error_pattern: None,
            timestamp: "none".into(),
        });
        let found = discover(&logs, &root.join("proc"), SystemTime::now());
        let paths: Vec<_> = found.iter().map(|s| s.path.clone()).collect();
        assert_eq!(paths[0], held, "open-by-process first: {paths:?}");
        assert_eq!(
            paths.iter().collect::<BTreeSet<_>>(),
            [&held, &app.join("api.log"), &logs_root.join("worker.log")]
                .into_iter()
                .collect()
        );
        let api = found.iter().find(|s| s.path.ends_with("api.log")).unwrap();
        assert_eq!(
            (api.format.as_str(), api.error_pattern.is_none()),
            ("json", true)
        );
        let worker = found
            .iter()
            .find(|s| s.path.ends_with("worker.log"))
            .unwrap();
        assert_eq!(worker.format, "text");
        assert_eq!(worker.timestamp, "auto");
        for source in &found {
            assert!(
                source.name.starts_with("auto-") && source.name.len() <= 64,
                "{}",
                source.name
            );
        }
        logs.max_discovered = 1;
        assert_eq!(
            discover(&logs, &root.join("proc"), SystemTime::now()).len(),
            1
        );
        // Stale files are not "recent".
        let later = SystemTime::now() + Duration::from_secs(3 * 86400);
        let stale = discover(&logs, &root.join("missing-proc"), later);
        assert!(stale.is_empty(), "{} stale sources", stale.len());
    }

    #[test]
    fn names_are_unique_bounded_and_stable() {
        let a = source_name(Path::new("/var/log/a/b-c.log"));
        let b = source_name(Path::new("/var/log/a-b/c.log"));
        assert_ne!(a, b);
        assert_eq!(a, source_name(Path::new("/var/log/a/b-c.log")));
        let long = source_name(
            &Path::new("/srv")
                .join("x".repeat(300))
                .with_extension("log"),
        );
        assert!(long.len() <= 64 && long.starts_with("auto-"), "{long}");
    }
}
