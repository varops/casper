//! Evidence-backed associations, never changes incident lifecycles.
use crate::{operational::JournalEntry, store::Incident};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Link {
    pub rule: &'static str,
    pub certainty: &'static str,
    pub cause_id: Option<String>,
    pub evidence_cursors: Vec<String>,
}

fn unit(incident: &Incident) -> Option<&str> {
    incident.metric.strip_prefix("service:").or_else(|| {
        incident
            .metric
            .strip_prefix("journal:")
            .filter(|s| s.ends_with(".service"))
    })
}

fn host(target: &str) -> Option<String> {
    if target.contains("://") {
        Some(
            url::Url::parse(target)
                .ok()?
                .host_str()?
                .trim_matches(['[', ']'])
                .to_ascii_lowercase(),
        )
    } else {
        Some(
            target
                .rsplit_once(':')?
                .0
                .trim_matches(['[', ']'])
                .to_ascii_lowercase(),
        )
    }
}

fn mentions(text: &str, target: &str, port: Option<u16>) -> bool {
    // Exact host token: "db.example" does not match "not-db.example" or
    // "db.example.evil". Log content remains untrusted evidence.
    text.split(|c: char| !(c.is_ascii_alphanumeric() || ".-_:".contains(c)))
        .any(|word| {
            word.eq_ignore_ascii_case(target)
                || word.rsplit_once(':').is_some_and(|(h, p)| {
                    h.eq_ignore_ascii_case(target)
                        && p.parse::<u16>()
                            .is_ok_and(|p| port.is_none_or(|expected| p == expected))
                })
        })
}

pub fn link(a: &Incident, b: &Incident, logs: &[JournalEntry]) -> Option<Link> {
    if a.updated_at.abs_diff(b.updated_at) > 60 {
        return None;
    }
    if unit(a).is_some() && unit(a) == unit(b) {
        return Some(Link {
            rule: "same_systemd_unit",
            certainty: "association",
            cause_id: None,
            evidence_cursors: vec![],
        });
    }
    for (cause, symptom) in [(a, b), (b, a)] {
        if cause.metric == "kernel:oom" {
            let time = cause.evidence["entry"]["timestamp_us"].as_i64()? / 1_000_000;
            if time.abs_diff(symptom.updated_at) > 60 {
                continue;
            }
            let oom = symptom.evidence["service"]["result"] == "oom-kill"
                || symptom.evidence["container"]["oom_killed"] == true;
            if oom {
                return Some(Link {
                    rule: "kernel_oom_and_explicit_oom_failure",
                    certainty: "hypothesis",
                    cause_id: Some(cause.id.clone()),
                    evidence_cursors: cause.evidence["entry"]["cursor"]
                        .as_str()
                        .map(|s| vec![s.into()])
                        .unwrap_or_default(),
                });
            }
        }
        if !symptom.metric.starts_with("dependency:") {
            continue;
        }
        let check = &symptom.evidence["check"];
        let Some(host) = check["target"].as_str().and_then(host) else {
            continue;
        };
        if let Some(dns) = cause.metric.strip_prefix("network:dns:")
            && dns.eq_ignore_ascii_case(&host)
            && check["error"] == "resolve"
        {
            return Some(Link {
                rule: "dns_failure_and_matching_dependency_resolution",
                certainty: "hypothesis",
                cause_id: Some(cause.id.clone()),
                evidence_cursors: vec![],
            });
        }
    }
    for (dependency, service) in [(a, b), (b, a)] {
        if !dependency.metric.starts_with("dependency:") {
            continue;
        }
        let Some(unit) = unit(service) else {
            continue;
        };
        let check = &dependency.evidence["check"];
        if !check["error"]
            .as_str()
            .is_some_and(|e| ["resolve", "connect", "timeout"].contains(&e))
        {
            continue;
        }
        let Some(host) = check["target"].as_str().and_then(host) else {
            continue;
        };
        let target = check["target"].as_str().unwrap();
        let port = if target.contains("://") {
            url::Url::parse(target)
                .ok()
                .and_then(|u| u.port_or_known_default())
        } else {
            target.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
        };
        let evidence: Vec<_> = logs
            .iter()
            .filter(|e| {
                e.source == unit
                    && e.priority.is_some_and(|p| p <= 3)
                    && (e.timestamp_us / 1_000_000).abs_diff(dependency.updated_at) <= 60
                    && (e.timestamp_us / 1_000_000).abs_diff(service.updated_at) <= 60
                    && mentions(&e.message, &host, port)
                    && [
                        "connection refused",
                        "connection failed",
                        "timed out",
                        "timeout",
                        "name or service not known",
                        "could not resolve",
                        "temporary failure in name resolution",
                    ]
                    .iter()
                    .any(|s| e.message.to_ascii_lowercase().contains(s))
            })
            .take(4)
            .map(|e| e.cursor.clone())
            .collect();
        if !evidence.is_empty() {
            return Some(Link {
                rule: "dependency_failure_and_matching_service_error",
                certainty: "hypothesis",
                cause_id: Some(dependency.id.clone()),
                evidence_cursors: evidence,
            });
        }
    }
    None
}

pub fn group(mut incidents: Vec<Incident>, logs: &[JournalEntry]) -> Vec<Incident> {
    incidents.sort_by_key(|i| {
        (
            i.status == "resolved",
            rank(i),
            std::cmp::Reverse(i.updated_at),
            i.id.clone(),
        )
    });
    let mut groups: Vec<Incident> = Vec::new();
    for mut incident in incidents {
        let root = groups.iter_mut().find_map(|root| {
            link(root, &incident, logs)
                .or_else(|| {
                    root.related_incidents
                        .iter()
                        .find_map(|child| link(child, &incident, logs))
                })
                .map(|link| (root, link))
        });
        if let Some((root, link)) = root {
            incident.correlation = Some(link);
            root.related_incidents.push(incident);
        } else {
            groups.push(incident);
        }
    }
    groups.sort_by_key(|i| std::cmp::Reverse(i.updated_at));
    groups
}

fn rank(i: &Incident) -> u8 {
    if i.metric.starts_with("kernel:") {
        0
    } else if i.metric.starts_with("network:") {
        1
    } else if i.metric.starts_with("dependency:") {
        2
    } else if i.metric.starts_with("service:") {
        3
    } else {
        4
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn incident(metric: &str, evidence: serde_json::Value) -> Incident {
        Incident {
            id: metric.into(),
            metric: metric.into(),
            severity: "high".into(),
            status: "awaiting_recovery".into(),
            summary: metric.into(),
            detected_at: 100,
            updated_at: 100,
            resolved_at: None,
            reopen_count: 0,
            evidence,
            related_incidents: vec![],
            correlation: None,
        }
    }
    #[test]
    fn requires_explicit_oom_dns_or_service_evidence_not_just_coincidence() {
        let oom = incident(
            "kernel:oom",
            json!({"entry":{"timestamp_us":100000000,"cursor":"oom"}}),
        );
        let mut service = incident(
            "service:api.service",
            json!({"service":{"result":"exit-code"}}),
        );
        assert!(link(&oom, &service, &[]).is_none());
        service.evidence["service"]["result"] = json!("oom-kill");
        assert_eq!(link(&oom, &service, &[]).unwrap().certainty, "hypothesis");
        let mut stale = incident("kernel:oom", json!({"entry":{"timestamp_us":1000000}}));
        assert!(link(&stale, &service, &[]).is_none());
        stale.updated_at = 1000;
        assert!(link(&stale, &service, &[]).is_none());
        let dns = incident("network:dns:db.example", json!({}));
        let dep = incident(
            "dependency:db",
            json!({"check":{"target":"db.example:5432","error":"resolve"}}),
        );
        assert!(link(&dns, &dep, &[]).is_some());
        assert!(link(&incident("network:dns:other.example", json!({})), &dep, &[]).is_none());
        let mut log = JournalEntry {
            cursor: "connection".into(),
            timestamp_us: 100000000,
            priority: Some(3),
            unit: Some("api.service".into()),
            source: "api.service".into(),
            message: "connection refused to db.example:5432".into(),
            group: "error".into(),
        };
        assert!(link(&dep, &service, &[]).is_none());
        assert!(link(&dep, &service, &[log.clone()]).is_some());
        log.message = "connection refused to db.example:8080".into();
        assert!(link(&dep, &service, &[log.clone()]).is_none());
        log.message = "connection refused to not-db.example:5432".into();
        assert!(link(&dep, &service, &[log]).is_none());
    }
    #[test]
    fn grouping_preserves_ids_active_primary_and_independent_states() {
        let mut kernel = incident("kernel:oom", json!({"entry":{"timestamp_us":100000000}}));
        kernel.status = "resolved".into();
        let service = incident(
            "service:api.service",
            json!({"service":{"result":"oom-kill"}}),
        );
        let unrelated = incident(
            "service:other.service",
            json!({"service":{"result":"exit-code"}}),
        );
        let groups = group(vec![kernel, service, unrelated], &[]);
        assert_eq!(groups.len(), 2);
        let primary = groups
            .iter()
            .find(|g| g.metric == "service:api.service")
            .unwrap();
        assert_eq!(primary.related_incidents[0].metric, "kernel:oom");
        assert_eq!(primary.related_incidents[0].status, "resolved");
        assert_eq!(
            primary.related_incidents[0]
                .correlation
                .as_ref()
                .unwrap()
                .cause_id
                .as_deref(),
            Some("kernel:oom")
        );
    }
}
