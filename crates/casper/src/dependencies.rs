//! Operator-configured external dependency checks. Bounded, parallel, read-only.
use crate::config::{Dependencies, DependencyCheck};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    net::{TcpStream, ToSocketAddrs},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Status {
    pub name: String,
    pub kind: String,
    pub target: String,
    /// `None` means the check could not establish either outcome.
    pub ok: Option<bool>,
    pub latency_ms: Option<u64>,
    pub status_code: Option<u16>,
    pub indicator: Option<String>,
    pub error: Option<String>,
}

fn status(check: &DependencyCheck) -> Status {
    Status {
        name: check.name.clone(),
        kind: check.kind.clone(),
        target: check.target.clone(),
        ok: None,
        latency_ms: None,
        status_code: None,
        indicator: None,
        error: None,
    }
}

/// Atlassian Statuspage-style `status.indicator`.
pub fn indicator(body: &[u8]) -> Option<(String, Option<bool>)> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let indicator = value["status"]["indicator"].as_str()?;
    let ok = match indicator {
        "none" => Some(true),
        "minor" | "major" | "critical" => Some(false),
        _ => None,
    };
    Some((indicator.chars().take(32).collect(), ok))
}

fn http_error(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else {
        "request"
    }
}

fn run(check: &DependencyCheck, client: &Client, timeout: Duration) -> Status {
    let mut result = status(check);
    let started = Instant::now();
    match check.kind.as_str() {
        "tcp" => {
            let addresses: Vec<_> = match check.target.to_socket_addrs() {
                Ok(a) => a.collect(),
                Err(_) => {
                    result.ok = Some(false);
                    result.error = Some("resolve".into());
                    return result;
                }
            };
            let mut error = "resolve";
            result.ok = Some(false);
            for address in addresses {
                let remaining = timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    error = "timeout";
                    break;
                }
                match TcpStream::connect_timeout(&address, remaining) {
                    Ok(_) => {
                        result.ok = Some(true);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => error = "timeout",
                    Err(_) => error = "connect",
                }
            }
            if result.ok == Some(false) {
                result.error = Some(error.into());
            }
        }
        kind => match client.get(&check.target).timeout(timeout).send() {
            Ok(response) => {
                let code = response.status().as_u16();
                result.status_code = Some(code);
                if kind == "http" {
                    result.ok = Some(match check.expect_status {
                        Some(expected) => code == expected,
                        None => (200..400).contains(&code),
                    });
                } else if code == 200 {
                    let mut body = Vec::new();
                    let read = response.take(65537).read_to_end(&mut body);
                    match (read, body.len() <= 65536) {
                        (Ok(_), true) => match indicator(&body) {
                            Some((name, ok)) => {
                                result.indicator = Some(name);
                                result.ok = ok;
                            }
                            None => result.error = Some("unrecognized status page".into()),
                        },
                        _ => result.error = Some("status page exceeds 64 KiB".into()),
                    }
                } else {
                    result.error = Some("status page unavailable".into());
                }
                if result.ok == Some(false) && result.error.is_none() {
                    result.error = Some(if kind == "http" { "status" } else { "degraded" }.into());
                }
            }
            Err(error) => {
                // A status page we cannot reach says nothing about the provider.
                if kind == "http" {
                    result.ok = Some(false);
                }
                result.error = Some(http_error(&error).into());
            }
        },
    }
    result.latency_ms = Some(started.elapsed().as_millis() as u64);
    result
}

pub fn collect(config: &Dependencies) -> Vec<Status> {
    let timeout = crate::config::duration(&config.timeout).unwrap_or(Duration::from_secs(3));
    casper_net::crypto_provider();
    let Ok(client) = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return config.checks.iter().map(status).collect();
    };
    let (send, receive) = mpsc::channel();
    for (index, check) in config.checks.iter().cloned().enumerate() {
        let (send, client) = (send.clone(), client.clone());
        // Detached: a resolver that ignores the deadline cannot stall monitoring.
        thread::spawn(move || {
            let _ = send.send((index, run(&check, &client, timeout)));
        });
    }
    drop(send);
    let mut results: Vec<Status> = config.checks.iter().map(status).collect();
    let deadline = Instant::now() + timeout + Duration::from_secs(1);
    let mut pending = results.len();
    while pending > 0 {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match receive.recv_timeout(left) {
            Ok((index, result)) => {
                results[index] = result;
                pending -= 1;
            }
            Err(_) => break,
        }
    }
    for (result, check) in results.iter_mut().zip(&config.checks) {
        if result.latency_ms.is_none() && result.error.is_none() && check.kind != "statuspage" {
            result.ok = Some(false);
            result.error = Some("timeout".into());
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuspage_indicators_are_explicit() {
        for (body, expected) in [
            (r#"{"status":{"indicator":"none"}}"#, Some(Some(true))),
            (r#"{"status":{"indicator":"major"}}"#, Some(Some(false))),
            (r#"{"status":{"indicator":"maintenance"}}"#, Some(None)),
            (r#"{"status":{}}"#, None),
            ("not json", None),
        ] {
            assert_eq!(
                indicator(body.as_bytes()).map(|(_, ok)| ok),
                expected,
                "{body}"
            );
        }
    }

    #[test]
    fn tcp_checks_connect_refuse_and_bound_time() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().to_string();
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let check = |name: &str, target: &str| DependencyCheck {
            name: name.into(),
            kind: "tcp".into(),
            target: target.into(),
            expect_status: None,
        };
        let config = Dependencies {
            timeout: "1s".into(),
            checks: vec![check("open", &open), check("closed", &closed)],
            ..Dependencies::default()
        };
        let started = Instant::now();
        let results = collect(&config);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(results[0].ok, Some(true));
        assert_eq!(results[1].ok, Some(false));
        assert_eq!(results[1].error.as_deref(), Some("connect"));
    }
}
