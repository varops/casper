//! One evidence-backed vocabulary for the internal timeline and Slack.
use crate::investigation::{Confidence, Diagnosis};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize)]
pub struct Section {
    pub title: String,
    pub text: String,
}

#[derive(Debug, Serialize)]
pub struct Update {
    pub title: String,
    pub summary: String,
    pub variant: &'static str,
    pub sections: Vec<Section>,
}

pub fn from_event(event: &str, details: &Value) -> Option<Update> {
    let field = |key: &str| details[key].as_str().unwrap_or("unknown");
    let (title, summary, variant) = match event {
        "incident.detected" | "incident.reopened" => {
            let value = details["value_percent"].as_f64().map(|v| format!(" at {v:.1}%")).unwrap_or_default();
            let threshold = details["threshold_percent"].as_f64().map(|v| format!(" (threshold {v:.1}%)")).unwrap_or_default();
            (
                if event.ends_with("reopened") { "Incident reopened" } else { "Incident detected" },
                format!("Detected {}{value}{threshold}. {}", field("metric"), details["summary"].as_str().unwrap_or("Retained evidence requires attention.")),
                "danger",
            )
        }
        "incident.resolved" => ("Recovery verified", format!(
            "{} recovered. {}. A successful command alone is not proof of recovery.",
            field("metric"), details["criterion"].as_str().unwrap_or("Configured healthy observations verified recovery")
        ), "success"),
        "investigation.queued" => ("Investigation queued", if let Some(error) = details["error"].as_str() {
            format!("Investigation will retry after a temporary failure: {error}. Monitoring continues; no remediation will run autonomously.")
        } else { "An evidence-backed, read-only investigation is queued. No remediation will run autonomously.".into() }, "secondary"),
        "investigation.started" => ("Investigating", format!("Reading evidence to determine the cause (attempt {}). No shell or mutation tools are available.", details["attempt"]), "secondary"),
        "investigation.skipped" => ("Investigation unavailable", "The investigation queue is full. Deterministic monitoring continues.".into(), "warning"),
        "investigation.completed" => ("Analysis completed", "Analysis and recommended remedy are available. Recommendations have not been executed.".into(), "secondary"),
        "investigation.failed" => ("Investigation failed", format!("Analysis unavailable: {}. No remedy was generated or executed.", details["error"].as_str().unwrap_or("investigation did not complete")), "warning"),
        "shell.requested" => ("Approval requested", format!("{} requested command: {}. Explicit, expiring approval is required. Request {}; approve with `approve {}`.", field("requested_by"), field("command"),field("id"),field("id")), "warning"),
        "shell.approved" => ("Command approved", format!("{} approved command: {}. This approval permits one execution.", field("decided_by"), field("command")), "secondary"),
        "shell.rejected" => ("Command rejected", format!("{} rejected command: {}. It will not execute.", field("decided_by"), field("command")), "secondary"),
        "shell.started" => ("Executing approved command", format!("Executing command: {}. Recovery has not yet been verified.", field("command")), "secondary"),
        "shell.completed" => ("Approved command completed", format!("Executed command: {} (exit {}). Recovery still requires healthy observations; this is not a claim that the incident is fixed.", field("command"), details["exit_code"]), "secondary"),
        "shell.failed" | "shell.timeout" => ("Approved command failed", format!("Command: {}. {} No automatic retry; recovery is not established.", field("command"), if event == "shell.timeout" { "Execution timed out and was killed." } else { "Execution failed." }), "danger"),
        "shell.expired" => ("Approval expired", format!("Approval for command {} expired. It cannot execute.", field("command")), "warning"),
        _ => return None,
    };
    let mut update = Update {
        title: title.into(),
        summary,
        variant,
        sections: Vec::new(),
    };
    if event == "investigation.completed" {
        if let Ok(diagnosis) = serde_json::from_value::<Diagnosis>(details["diagnosis"].clone()) {
            update.sections = diagnosis_sections(&diagnosis);
        } else {
            update.summary =
                "Analysis and recommended remedy are unavailable in retained evidence.".into();
        }
    }
    Some(update)
}

pub fn diagnosis_sections(diagnosis: &Diagnosis) -> Vec<Section> {
    let bullets = |items: &[String]| {
        items
            .iter()
            .map(|s| format!("• {s}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let facts = diagnosis
        .facts
        .iter()
        .map(|f| format!("• {} [{}]", f.statement, f.evidence.join(", ")))
        .collect::<Vec<_>>()
        .join("\n");
    let causes = diagnosis
        .hypotheses
        .iter()
        .map(|h| {
            let confidence = match h.confidence {
                Confidence::Low => "low",
                Confidence::Medium => "medium",
                Confidence::High => "high",
            };
            format!("• {} ({confidence} confidence)", h.statement)
        })
        .collect::<Vec<_>>()
        .join("\n");
    [
        ("Analysis", diagnosis.summary.clone()),
        ("Observed facts", facts),
        ("Possible causes", causes),
        ("Uncertainty", bullets(&diagnosis.uncertainty)),
        (
            "Recommended remedy (not executed)",
            if diagnosis.recommendations.is_empty() {
                "No specific remedy recommended.".into()
            } else {
                bullets(&diagnosis.recommendations)
            },
        ),
    ]
    .into_iter()
    .filter(|(_, text)| !text.is_empty())
    .map(|(title, text)| Section {
        title: title.into(),
        text,
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn execution_never_claims_recovery_and_failure_never_fabricates_a_remedy() {
        let update = from_event(
            "shell.completed",
            &json!({"command":"uptime","exit_code":0}),
        )
        .unwrap();
        assert!(update.summary.contains("Executed command: uptime"));
        assert!(update.summary.contains("not a claim"));
        let update = from_event(
            "investigation.failed",
            &json!({"error":"provider unavailable"}),
        )
        .unwrap();
        assert!(
            update
                .summary
                .contains("No remedy was generated or executed")
        );
        assert!(update.sections.is_empty());
        assert!(from_event("inventory.changed", &json!({})).is_none());
    }
}
