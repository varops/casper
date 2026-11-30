//! Passive endpoint inference. Never connects to an inferred target, reads
//! process environments, or retains configuration bodies/URL credentials.
use crate::{
    collect::read_bounded,
    config::Dependencies,
    network::{Snapshot, endpoint},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet, fs::OpenOptions, io::Read, net::SocketAddr,
    os::unix::fs::OpenOptionsExt, path::Path, sync::LazyLock,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Endpoint {
    pub target: String,
    /// local_listener, connection_candidate, configured_check, config_endpoint.
    /// A connection is not proof of direction, service ownership, or need.
    pub role: String,
    pub source: String,
}

fn socket(target: &str) -> Option<String> {
    if let Ok(address) = target.parse::<SocketAddr>() {
        return (address.port() != 0
            && !address.ip().is_unspecified()
            && !address.ip().is_multicast())
        .then(|| address.to_string());
    }
    let (host, port) = target.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (port != 0
        && !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }))
    .then(|| format!("{}:{port}", host.to_ascii_lowercase()))
}

fn url_endpoint(text: &str) -> Option<String> {
    let url = url::Url::parse(text).ok()?;
    let default_port = match url.scheme() {
        "http" => 80,
        "https" => 443,
        "postgres" | "postgresql" => 5432,
        "mysql" => 3306,
        "redis" => 6379,
        "rediss" => 6380,
        "amqp" => 5672,
        "amqps" => 5671,
        "mongodb" => 27017,
        _ => return None,
    };
    // Keep only the authority endpoint. No userinfo, path, query, fragment.
    let host = match url.host()? {
        url::Host::Ipv6(ip) => format!("[{ip}]"),
        host => host.to_string(),
    };
    socket(&format!("{host}:{}", url.port().unwrap_or(default_port)))
}

static URLS: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)\b(?:https?|postgres(?:ql)?|mysql|rediss?|amqps?|mongodb)://[^\s"'<>;,]+"#,
    )
    .unwrap()
});
// Endpoint values only on recognizable configuration directives, not arbitrary
// password/secret values that happen to look like host:port.
static DIRECTIVE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)^\s*(?:server|upstream|proxy_pass|(?:[a-z0-9_]+_)?(?:host|endpoint|address|url))\s*[:= ]\s*([^;#\s]+)").unwrap()
});

fn config_endpoints(path: &Path) -> Option<BTreeSet<String>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(131073).read_to_string(&mut text).ok()?;
    if text.len() > 131072 {
        return None;
    }
    let mut targets = BTreeSet::new();
    for line in text
        .lines()
        .filter(|l| !l.trim_start().starts_with(['#', ';']))
    {
        // Ignore secret/password directives entirely.
        let key = line
            .split(['=', ':', ' '])
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ["password", "secret", "token", "api_key", "apikey"]
            .iter()
            .any(|s| key.contains(s))
        {
            continue;
        }
        for hit in URLS.find_iter(line) {
            if let Some(target) = url_endpoint(hit.as_str()) {
                targets.insert(target);
                if targets.len() > 129 {
                    targets.pop_last();
                }
            }
        }
        if let Some(hit) = DIRECTIVE.captures(line)
            && let Some(target) = socket(hit[1].trim_matches(['"', '\'']))
        {
            targets.insert(target);
            if targets.len() > 129 {
                targets.pop_last();
            }
        }
    }
    Some(targets)
}

pub fn discover(config: &Dependencies, proc_root: &Path, snapshot: &mut Snapshot) {
    snapshot.inferred_dependencies.clear();
    snapshot.inference_warnings.clear();
    if !config.infer {
        return;
    }
    let mut found = BTreeSet::new();
    let mut insert = |value| {
        found.insert(value);
        // Keep one extra entry as explicit evidence of truncation.
        if found.len() > config.max_inferred + 1 {
            found.pop_last();
        }
    };
    for check in &config.checks {
        let target = if check.kind == "tcp" {
            socket(&check.target)
        } else {
            url_endpoint(&check.target)
        };
        if let Some(target) = target {
            insert(Endpoint {
                target,
                role: "configured_check".into(),
                source: check.name.clone(),
            });
        }
    }
    for listener in &snapshot.listeners {
        if listener.protocol != "tcp" {
            continue;
        }
        insert(Endpoint {
            target: SocketAddr::new(listener.address, listener.port).to_string(),
            role: "local_listener".into(),
            source: "network_namespace".into(),
        });
    }
    for (name, ipv6) in [("tcp", false), ("tcp6", true)] {
        let path = proc_root.join("net").join(name);
        if ipv6 && !path.exists() {
            continue;
        }
        let Ok(text) = read_bounded(&path) else {
            snapshot.inference_warnings.push(format!(
                "Dependency inference: {name} table unavailable or over 128 KiB"
            ));
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 4 {
                snapshot
                    .inference_warnings
                    .push("Dependency inference: malformed socket table".into());
                break;
            }
            if !["01", "02"].contains(&fields[3]) {
                continue;
            } // established / SYN_SENT
            let (Ok((local, port)), Ok((remote, remote_port))) =
                (endpoint(fields[1], ipv6), endpoint(fields[2], ipv6))
            else {
                continue;
            };
            // Connections accepted on known listening ports are clients, not
            // dependency candidates. Wildcard listeners cover every local IP.
            if snapshot.listeners.iter().any(|l| {
                l.protocol == "tcp"
                    && l.port == port
                    && (l.address == local || l.address.is_unspecified())
            }) {
                continue;
            }
            if remote_port == 0 || remote.is_unspecified() || remote.is_multicast() {
                continue;
            }
            insert(Endpoint {
                target: SocketAddr::new(remote, remote_port).to_string(),
                role: "connection_candidate".into(),
                source: format!("proc_net_{name}"),
            });
        }
    }
    for path in &config.config_paths {
        match config_endpoints(path) {
            Some(targets) => {
                for target in targets {
                    insert(Endpoint {
                        target,
                        role: "config_endpoint".into(),
                        source: path.display().to_string(),
                    });
                }
            }
            None => snapshot.inference_warnings.push(
                "Dependency inference: configured file unavailable, non-regular, or over 128 KiB"
                    .into(),
            ),
        }
    }
    if found.len() > config.max_inferred {
        snapshot
            .inference_warnings
            .push("Dependency inference: endpoint limit reached; inventory truncated".into());
    }
    snapshot.inferred_dependencies = found.into_iter().take(config.max_inferred).collect();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn passive_candidates_filter_inbound_deduplicate_and_strip_configuration_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        std::fs::create_dir_all(proc.join("net")).unwrap();
        std::fs::write(
            proc.join("net/tcp"),
            concat!(
                "header\n",
                "0: 0100007F:C000 0100007F:1538 01\n",
                "1: 0100007F:C001 0100007F:1538 02\n",
                "2: 0100007F:1F90 0200007F:C002 01\n",
                "3: 0100007F:C003 0200007F:1538 06\n"
            ),
        )
        .unwrap();
        let file = dir.path().join("app.conf");
        std::fs::write(
            &file,
            concat!(
                "DATABASE_URL=postgres://user:synthetic@db.example:5433/private?token=synthetic\n",
                "proxy_pass https://api.example/secret?key=synthetic;\n",
                "server cache.example:6379;\n",
                "password=hidden.example:5555\n",
                "# https://comment.example/ignored\n"
            ),
        )
        .unwrap();
        let mut snapshot = Snapshot {
            interfaces: vec![],
            dns: Default::default(),
            listeners: vec![crate::network::Listener {
                protocol: "tcp".into(),
                address: "0.0.0.0".parse().unwrap(),
                port: 8080,
            }],
            inferred_dependencies: vec![],
            inference_warnings: vec![],
        };
        let mut config = Dependencies {
            infer: true,
            config_paths: vec![file],
            ..Dependencies::default()
        };
        discover(&config, &proc, &mut snapshot);
        let targets: Vec<_> = snapshot
            .inferred_dependencies
            .iter()
            .map(|e| e.target.as_str())
            .collect();
        assert_eq!(
            targets,
            [
                "0.0.0.0:8080",
                "127.0.0.1:5432",
                "api.example:443",
                "cache.example:6379",
                "db.example:5433"
            ]
        );
        let json = serde_json::to_string(&snapshot).unwrap();
        for secret in [
            "synthetic",
            "/private",
            "hidden.example",
            "comment.example",
            "127.0.0.2",
        ] {
            assert!(!json.contains(secret), "{json}");
        }
        config.max_inferred = 2;
        discover(&config, &proc, &mut snapshot);
        assert_eq!(snapshot.inferred_dependencies.len(), 2);
        assert!(snapshot.inference_warnings[0].contains("truncated"));
        config.infer = false;
        discover(&config, &proc, &mut snapshot);
        assert!(snapshot.inferred_dependencies.is_empty());
    }
    #[test]
    fn config_files_are_bounded_and_special_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, "x".repeat(131073)).unwrap();
        assert!(config_endpoints(&path).is_none());
        assert!(config_endpoints(Path::new("/dev/null")).is_none());
        std::os::unix::fs::symlink("/dev/null", dir.path().join("link")).unwrap();
        assert!(config_endpoints(&dir.path().join("link")).is_none());
        assert_eq!(
            url_endpoint("postgres://u:p@[::1]:5432/database"),
            Some("[::1]:5432".into())
        );
    }
}
