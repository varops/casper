use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Process {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Inventory {
    pub hostname: String,
    pub os: BTreeMap<String, String>,
    pub architecture: String,
    pub logical_cpus: usize,
    pub memory_bytes: Option<u64>,
    pub processes: Vec<Process>,
    pub processes_truncated: bool,
    pub scope: String,
    #[serde(default)]
    pub services: Option<Vec<crate::operational::Service>>,
    #[serde(default)]
    pub network: Option<crate::network::Snapshot>,
    #[serde(default)]
    pub containers: Option<Vec<crate::containers::Container>>,
}

/// Sizes behind the memory and disk percentages. Absent when unreadable.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Capacity {
    pub memory_total_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    /// The filesystem mounted at `/`.
    pub disk_total_bytes: Option<u64>,
    pub disk_available_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub timestamp: i64,
    pub metrics: BTreeMap<String, f64>,
    #[serde(default)]
    pub capacity: Capacity,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub services: Option<Vec<crate::operational::Service>>,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub network: Option<crate::network::Snapshot>,
    #[serde(default)]
    pub containers: Option<Vec<crate::containers::Container>>,
    #[serde(default)]
    pub dependencies: Option<Vec<crate::dependencies::Status>>,
}

pub fn read_bounded(path: &Path) -> Result<String> {
    let mut data = String::new();
    File::open(path)?.take(131073).read_to_string(&mut data)?;
    if data.len() > 131072 {
        bail!("diagnostic file exceeds 128 KiB");
    }
    Ok(data)
}

/// Changes with every restart of the host.
pub fn boot_id() -> Option<String> {
    #[cfg(target_os = "macos")]
    return crate::macos::sysctl_text(c"kern.bootsessionuuid");
    #[cfg(not(target_os = "macos"))]
    read_bounded(Path::new("/proc/sys/kernel/random/boot_id"))
        .ok()
        .map(|s| s.trim().to_owned())
}

fn memory(text: &str) -> Option<(u64, u64)> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(key), Some(value), Some("kB")) = (parts.next(), parts.next(), parts.next())
            && let Ok(value) = value.parse::<u64>()
        {
            fields.insert(key, value);
        }
    }
    let total = *fields.get("MemTotal:")?;
    let available = *fields.get("MemAvailable:")?;
    (total > 0 && available <= total).then_some((total, available))
}

fn cpu(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|line| line.starts_with("cpu "))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()
        .ok()?;
    if fields.len() < 5 {
        return None;
    }
    let total = fields
        .iter()
        .try_fold(0_u64, |sum, n| sum.checked_add(*n))?;
    let idle = fields[3].checked_add(fields[4])?;
    Some((total, idle))
}

pub struct Collector {
    /// `None` reads the macOS kernel instead of a Linux `/proc`.
    proc_root: Option<PathBuf>,
    previous_cpu: Option<(u64, u64)>,
}

impl Default for Collector {
    fn default() -> Self {
        Self {
            proc_root: (!cfg!(target_os = "macos")).then(|| "/proc".into()),
            previous_cpu: None,
        }
    }
}

impl Collector {
    pub fn new(proc_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: Some(proc_root.into()),
            previous_cpu: None,
        }
    }

    fn cpu(&self) -> Option<(u64, u64)> {
        match &self.proc_root {
            Some(root) => read_bounded(&root.join("stat")).ok().and_then(|s| cpu(&s)),
            #[cfg(target_os = "macos")]
            None => crate::macos::cpu(),
            #[cfg(not(target_os = "macos"))]
            None => None,
        }
    }

    /// Total and available bytes.
    fn memory(&self) -> Option<(u64, u64)> {
        match &self.proc_root {
            Some(root) => {
                let (total, available) = memory(&read_bounded(&root.join("meminfo")).ok()?)?;
                Some((total.checked_mul(1024)?, available.checked_mul(1024)?))
            }
            #[cfg(target_os = "macos")]
            None => crate::macos::memory(),
            #[cfg(not(target_os = "macos"))]
            None => None,
        }
    }

    pub fn discover(&self, max_processes: usize) -> Result<Inventory> {
        match &self.proc_root {
            Some(root) => self.discover_proc(root, max_processes),
            #[cfg(target_os = "macos")]
            None => Ok(self.discover_macos(max_processes)),
            #[cfg(not(target_os = "macos"))]
            None => bail!("no host readings on this platform"),
        }
    }

    #[cfg(target_os = "macos")]
    fn discover_macos(&self, max_processes: usize) -> Inventory {
        use crate::macos;
        let mut processes: Vec<Process> = macos::processes()
            .into_iter()
            .map(|(pid, name)| Process {
                pid,
                name: name.trim().chars().take(64).collect(),
            })
            .collect();
        processes.sort_by_key(|p| p.pid);
        let truncated = processes.len() > max_processes;
        processes.truncate(max_processes);
        let version = macos::sysctl_text(c"kern.osproductversion");
        Inventory {
            hostname: macos::sysctl_text(c"kern.hostname")
                .unwrap_or_else(|| "unknown".into())
                .chars()
                .take(255)
                .collect(),
            os: [
                ("NAME", Some("macOS".to_owned())),
                ("ID", Some("macos".to_owned())),
                ("VERSION", version.clone()),
                ("VERSION_ID", version),
            ]
            .into_iter()
            .filter_map(|(key, value)| Some((key.to_owned(), value?)))
            .collect(),
            architecture: std::env::consts::ARCH.into(),
            logical_cpus: macos::logical_cpus(),
            memory_bytes: self.memory().map(|(total, _)| total),
            processes,
            processes_truncated: truncated,
            scope: "host-wide; filesystem readings refer to the APFS container of /".into(),
            services: None,
            network: None,
            containers: None,
        }
    }

    fn discover_proc(&self, proc_root: &Path, max_processes: usize) -> Result<Inventory> {
        let stat = read_bounded(&proc_root.join("stat")).context("Linux /proc is unavailable")?;
        let hostname = read_bounded(&proc_root.join("sys/kernel/hostname"))
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .chars()
            .take(255)
            .collect();
        let os = read_bounded(Path::new("/etc/os-release"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let (key, value) = line.split_once('=')?;
                ["NAME", "VERSION", "ID", "VERSION_ID"]
                    .contains(&key)
                    .then(|| (key.into(), value.trim_matches('"').into()))
            })
            .collect();
        let mut processes = Vec::new();
        let mut truncated = false;
        for entry in fs::read_dir(proc_root)? {
            let entry = entry?;
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Ok(name) = read_bounded(&entry.path().join("comm")) {
                if processes.len() == max_processes {
                    truncated = true;
                    break;
                }
                processes.push(Process {
                    pid,
                    name: name.trim().chars().take(64).collect(),
                });
            }
        }
        processes.sort_by_key(|p| p.pid);
        let memory_bytes = self.memory().map(|(total, _)| total);
        Ok(Inventory {
            hostname,
            os,
            architecture: std::env::consts::ARCH.into(),
            logical_cpus: stat
                .lines()
                .filter(|s| {
                    s.starts_with("cpu") && s.as_bytes().get(3).is_some_and(u8::is_ascii_digit)
                })
                .count(),
            memory_bytes,
            processes,
            processes_truncated: truncated,
            scope: "kernel-visible; filesystem readings refer to /; not cgroup-normalized".into(),
            services: None,
            network: None,
            containers: None,
        })
    }

    pub fn sample(&mut self, timestamp: i64) -> Sample {
        let mut metrics = BTreeMap::new();
        let mut warnings = Vec::new();
        let mut capacity = Capacity::default();
        let current = self.cpu();
        if let (Some((total, idle)), Some((old_total, old_idle))) = (current, self.previous_cpu)
            && let (Some(delta), Some(idle_delta)) =
                (total.checked_sub(old_total), idle.checked_sub(old_idle))
            && delta > 0
            && idle_delta <= delta
        {
            metrics.insert(
                "cpu".into(),
                100.0 * (delta - idle_delta) as f64 / delta as f64,
            );
        }
        self.previous_cpu = current;
        if !metrics.contains_key("cpu") {
            warnings
                .push("CPU utilization unknown until valid counter deltas are available".into());
        }
        match self.memory() {
            Some((total, available)) => {
                capacity.memory_total_bytes = Some(total);
                capacity.memory_available_bytes = Some(available);
                metrics.insert(
                    "memory".into(),
                    100.0 * (total - available) as f64 / total as f64,
                );
            }
            None => warnings.push("Memory availability is unknown".into()),
        }
        match rustix::fs::statvfs("/") {
            Ok(disk) => {
                if disk.f_blocks > 0 && disk.f_bavail <= disk.f_blocks {
                    capacity.disk_total_bytes = disk.f_blocks.checked_mul(disk.f_frsize);
                    capacity.disk_available_bytes = disk.f_bavail.checked_mul(disk.f_frsize);
                    metrics.insert(
                        "disk".into(),
                        100.0 * (disk.f_blocks - disk.f_bavail) as f64 / disk.f_blocks as f64,
                    );
                }
                if disk.f_files > 0 && disk.f_ffree <= disk.f_files {
                    metrics.insert(
                        "inodes".into(),
                        100.0 * (disk.f_files - disk.f_ffree) as f64 / disk.f_files as f64,
                    );
                }
            }
            Err(_) => warnings.push("Root filesystem capacity is unknown".into()),
        }
        Sample {
            timestamp,
            metrics,
            capacity,
            warnings,
            services: None,
            boot_id: None,
            network: None,
            containers: None,
            dependencies: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_uses_available_not_free() {
        assert_eq!(
            memory("MemTotal: 1000 kB\nMemAvailable: 250 kB\nMemFree: 10 kB"),
            Some((1000, 250))
        );
        assert_eq!(memory("MemTotal: 1000 kB\nMemFree: 10 kB"), None);
        assert_eq!(memory("MemTotal: 1000 kB\nMemAvailable: 2000 kB"), None);
    }
    #[test]
    fn cpu_excludes_guest_double_counting() {
        assert_eq!(
            cpu("cpu 100 0 50 750 100 0 0 0 20 0\ncpu0 1"),
            Some((1000, 850))
        );
    }
    #[test]
    fn first_sample_reset_and_missing_data_stay_unknown() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("meminfo"),
            "MemTotal: 1000 kB\nMemAvailable: 250 kB",
        )
        .unwrap();
        fs::write(dir.path().join("stat"), "cpu 100 0 0 900 0 0 0 0").unwrap();
        let mut c = Collector::new(dir.path());
        let first = c.sample(1);
        assert!(!first.metrics.contains_key("cpu"));
        assert_eq!(first.capacity.memory_total_bytes, Some(1000 * 1024));
        assert_eq!(first.capacity.memory_available_bytes, Some(250 * 1024));
        fs::write(dir.path().join("stat"), "cpu 150 0 0 950 0 0 0 0").unwrap();
        assert_eq!(c.sample(2).metrics["cpu"], 50.0);
        fs::write(dir.path().join("stat"), "cpu 1 0 0 9 0 0 0 0").unwrap();
        assert!(!c.sample(3).metrics.contains_key("cpu"));
        fs::remove_file(dir.path().join("meminfo")).unwrap();
        let last = c.sample(4);
        assert!(!last.metrics.contains_key("memory"));
        assert_eq!(last.capacity.memory_total_bytes, None);
    }
}
