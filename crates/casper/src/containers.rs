//! Docker GETs only, through an operator-configured read-only proxy.
//! Never open a Unix socket or retain environment, labels, mounts, or commands.
use crate::{config::Docker, operational::redact};
use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, io::Read, time::Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: Option<String>,
    pub health: Option<String>,
    pub exit_code: Option<i64>,
    pub oom_killed: Option<bool>,
    pub restarts: Option<u64>,
    pub logs: Option<Vec<String>>,
}

impl Container {
    pub fn failed(&self) -> Option<bool> {
        match self.state.as_deref()? {
            "dead" | "restarting" => Some(true),
            "exited" => self.exit_code.map(|code| code != 0),
            "running" => match self.health.as_deref() {
                Some("unhealthy") => Some(true),
                Some("starting") => None,
                Some("healthy") | None => Some(false),
                _ => None,
            },
            _ => None,
        }
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn listed(bytes: &[u8], max: usize) -> Result<Vec<Container>> {
    let values: Vec<Value> = serde_json::from_slice(bytes)?;
    if values.len() > max {
        bail!("Docker inventory exceeds limit");
    }
    let mut ids = BTreeSet::new();
    let mut containers = Vec::new();
    for value in values {
        let id = value["Id"].as_str().context("missing container ID")?;
        if !valid_id(id) || !ids.insert(id.to_owned()) {
            bail!("invalid or duplicate container ID");
        }
        let name = value["Names"][0]
            .as_str()
            .context("missing container name")?;
        let image = value["Image"].as_str().context("missing container image")?;
        containers.push(Container {
            id: id.into(),
            name: redact(name).chars().take(256).collect(),
            image: redact(image).chars().take(256).collect(),
            state: None,
            health: None,
            exit_code: None,
            oom_killed: None,
            restarts: None,
            logs: None,
        });
    }
    containers.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(containers)
}

fn inspect(container: &mut Container, bytes: &[u8]) -> Result<bool> {
    let value: Value = serde_json::from_slice(bytes)?;
    if value["Id"].as_str() != Some(&container.id) {
        bail!("mismatched container ID");
    }
    let state = value["State"]["Status"].as_str().context("missing state")?;
    if ![
        "created",
        "running",
        "paused",
        "restarting",
        "removing",
        "exited",
        "dead",
    ]
    .contains(&state)
    {
        bail!("unsupported container state");
    }
    let health = if value["State"]["Health"].is_null() {
        None
    } else {
        let status = value["State"]["Health"]["Status"]
            .as_str()
            .context("missing health status")?;
        if !["healthy", "unhealthy", "starting"].contains(&status) {
            bail!("unsupported health status");
        }
        Some(status.to_owned())
    };
    let exit = value["State"]["ExitCode"]
        .as_i64()
        .context("missing exit code")?;
    let oom = value["State"]["OOMKilled"]
        .as_bool()
        .context("missing OOM flag")?;
    let restarts = value["RestartCount"]
        .as_u64()
        .context("missing restart count")?;
    let tty = value["Config"]["Tty"]
        .as_bool()
        .context("missing TTY flag")?;
    container.state = Some(state.into());
    container.health = health;
    container.exit_code = Some(exit);
    container.oom_killed = Some(oom);
    container.restarts = Some(restarts);
    Ok(tty)
}

fn log_lines(bytes: &[u8], tty: bool) -> Result<Vec<String>> {
    let mut text = Vec::new();
    if tty {
        text.extend_from_slice(bytes);
    } else {
        let mut rest = bytes;
        while !rest.is_empty() {
            if rest.len() < 8 || ![1, 2].contains(&rest[0]) || rest[1..4] != [0, 0, 0] {
                bail!("invalid Docker log frame");
            }
            let size = u32::from_be_bytes(rest[4..8].try_into().unwrap()) as usize;
            if size > rest.len() - 8 {
                bail!("incomplete Docker log frame");
            }
            text.extend_from_slice(&rest[8..8 + size]);
            rest = &rest[8 + size..];
        }
    }
    // Redact the whole bounded response before splitting or truncating.
    let text = crate::operational::redact_text(std::str::from_utf8(&text)?);
    Ok(text
        .lines()
        .rev()
        .take(50)
        .map(|line| line.chars().take(2048).collect())
        .collect())
}

struct Poll {
    client: Client,
    base: url::Url,
    deadline: Instant,
    remaining: usize,
}

impl Poll {
    fn get(&mut self, path: &str, cap: usize) -> Result<Vec<u8>> {
        let timeout = self
            .deadline
            .checked_duration_since(Instant::now())
            .context("Docker poll timeout")?;
        let cap = cap.min(self.remaining);
        if cap == 0 {
            bail!("Docker poll byte budget exhausted");
        }
        let response = self
            .client
            .get(self.base.join(path)?)
            .timeout(timeout)
            .send()?;
        if !response.status().is_success() {
            bail!("Docker read unavailable");
        }
        let mut bytes = Vec::new();
        response.take(cap as u64 + 1).read_to_end(&mut bytes)?;
        self.remaining = self.remaining.saturating_sub(bytes.len());
        if bytes.len() > cap {
            bail!("Docker response exceeds budget");
        }
        Ok(bytes)
    }
}

pub struct Batch {
    pub containers: Vec<Container>,
    pub warnings: Vec<String>,
}

pub fn collect(config: &Docker) -> Result<Batch> {
    let started = Instant::now();
    let base = url::Url::parse(
        config
            .read_only_proxy_url
            .as_deref()
            .context("Docker disabled")?,
    )?;
    casper_net::crypto_provider();
    let mut poll = Poll {
        client: Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        base,
        deadline: started + crate::config::duration(&config.timeout)?,
        remaining: config.max_bytes_per_poll,
    };
    let mut containers = listed(
        &poll.get("/v1.44/containers/json?all=true", 1048576)?,
        config.max_containers,
    )?;
    let mut warnings: Vec<String> = Vec::new();
    let mut logs_read = 0;
    for container in &mut containers {
        let details = poll
            .get(&format!("/v1.44/containers/{}/json", container.id), 262144)
            .and_then(|bytes| inspect(container, &bytes));
        let Ok(tty) = details else {
            if !warnings.iter().any(|w| w.starts_with("Docker detail")) {
                warnings.push(
                    "Docker detail coverage incomplete; reads failed or poll budget exhausted"
                        .into(),
                );
            }
            continue;
        };
        if container.failed() == Some(true) && config.max_log_containers > 0 {
            if logs_read >= config.max_log_containers {
                if !warnings.iter().any(|w| w.starts_with("Docker log")) {
                    warnings
                        .push("Docker log coverage incomplete; failure-log limit reached".into());
                }
                continue;
            }
            logs_read += 1;
            match poll
                .get(
                    &format!(
                        "/v1.44/containers/{}/logs?stdout=true&stderr=true&timestamps=true&tail=50",
                        container.id
                    ),
                    16384,
                )
                .and_then(|bytes| log_lines(&bytes, tty))
            {
                Ok(logs) => container.logs = Some(logs),
                Err(_) => {
                    if !warnings.iter().any(|w| w.starts_with("Docker log")) {
                        warnings.push(
                            "Docker log coverage incomplete; logs unavailable or exceed budget"
                                .into(),
                        );
                    }
                }
            }
        }
    }
    Ok(Batch {
        containers,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_and_untrusted_inspection_fields() {
        let id = "a".repeat(64);
        let list = serde_json::json!([{"Id":id,"Names":["/worker"],"Image":"fixture","Labels":{"secret":"never-retain"}}]);
        let mut container = listed(list.to_string().as_bytes(), 1).unwrap().remove(0);
        assert_eq!(container.failed(), None);
        let mut value = serde_json::json!({"Id":id,"State":{"Status":"running","ExitCode":0,"OOMKilled":false},
            "RestartCount":0,"Config":{"Tty":false,"Env":["PASSWORD=never-retain"]}});
        inspect(&mut container, value.to_string().as_bytes()).unwrap();
        assert_eq!(container.failed(), Some(false));
        assert!(
            !serde_json::to_string(&container)
                .unwrap()
                .contains("never-retain")
        );
        for (state, health, exit, expected) in [
            ("running", Some("unhealthy"), 0, Some(true)),
            ("running", Some("starting"), 0, None),
            ("running", Some("healthy"), 0, Some(false)),
            ("exited", None, 1, Some(true)),
            ("exited", None, 0, Some(false)),
            ("paused", None, 0, None),
            ("created", None, 0, None),
            ("dead", None, 0, Some(true)),
            ("restarting", None, 0, Some(true)),
        ] {
            value["State"]["Status"] = state.into();
            value["State"]["ExitCode"] = exit.into();
            value["State"]["Health"] = health
                .map(|h| serde_json::json!({"Status":h}))
                .unwrap_or(Value::Null);
            inspect(&mut container, value.to_string().as_bytes()).unwrap();
            assert_eq!(container.failed(), expected, "{state} {health:?}");
        }
        value["Id"] = "b".repeat(64).into();
        assert!(inspect(&mut container, value.to_string().as_bytes()).is_err());
        assert!(listed(list.to_string().as_bytes(), 0).is_err());
        assert!(listed(br#"[{"Id":"../../secrets","Names":["a"],"Image":"b"}]"#, 1).is_err());
    }

    #[test]
    fn framed_and_tty_logs_redact_before_retention() {
        let bytes = b"error password=synthetic123\n";
        let mut framed = vec![2, 0, 0, 0];
        framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        framed.extend_from_slice(bytes);
        for (data, tty) in [(framed.as_slice(), false), (bytes.as_slice(), true)] {
            let lines = log_lines(data, tty).unwrap();
            assert_eq!(lines, ["error password=[REDACTED]"]);
        }
        framed.pop();
        assert!(log_lines(&framed, false).is_err());
        assert!(log_lines(b"invalid", false).is_err());
        assert_eq!(log_lines(b"", false).unwrap().len(), 0);
    }
}
