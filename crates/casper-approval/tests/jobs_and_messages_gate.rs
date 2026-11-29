//! `cronjob` and `send_message` approvals.
//!
//! - `cronjob`: listing runs freely; creating, changing, running, pausing,
//!   resuming and removing a job ask, and the prompt shows what the job
//!   does, when, and where its result goes.
//! - `send_message`: listing targets and posting into the conversation's own
//!   chat run freely; any other chat asks, and "allow for this session"
//!   covers that chat only.

use casper_approval::{Gate, Prompt, SessionAllows, gate};
use serde_json::json;

fn ask(tool: &str, args: serde_json::Value) -> Prompt {
    match gate(tool, &args, true) {
        Gate::Ask(prompt) => prompt,
        Gate::Allow => panic!("{args} was allowed without asking"),
        Gate::Deny(r) => panic!("{args} was denied: {}", r.0),
    }
}

#[test]
fn listing_jobs_is_free_and_everything_else_asks() {
    assert!(matches!(
        gate("cronjob", &json!({"action": "list"}), true),
        Gate::Allow
    ));
    for action in ["update", "pause", "resume", "remove", "run"] {
        let p = ask("cronjob", json!({"action": action, "job_id": "j1a2b3c"}));
        assert!(p.detail.contains("job_id: j1a2b3c"), "{}", p.detail);
        assert!(!p.dangerous);
    }
    let create = ask(
        "cronjob",
        json!({
            "action": "create",
            "name": "Morning news",
            "schedule": "every day at 7am",
            "deliver": "telegram:5",
            "repeat": 3,
            "prompt": "Summarise the news about Rust.",
        }),
    );
    assert_eq!(create.tool, "cronjob");
    assert!(create.phrase.contains("unattended"), "{}", create.phrase);
    for part in [
        "action: create",
        "name: Morning news",
        "schedule: every day at 7am",
        "deliver: telegram:5",
        "repeat: 3",
        "prompt:\nSummarise the news about Rust.",
    ] {
        assert!(create.detail.contains(part), "{part}: {}", create.detail);
    }
    // The phrase never carries model text.
    assert!(!create.phrase.contains("Morning"));
    assert_eq!(
        SessionAllows::scope(&create).as_deref(),
        Some("cronjob for the rest of the session")
    );
}

#[test]
fn a_job_with_scripts_and_settings_shows_them_all() {
    let create = ask(
        "cronjob",
        json!({
            "action": "create",
            "schedule": "every 30m",
            "script": "df -h / | tail -1",
            "check": "test -f /srv/flag",
            "model": "openrouter:qwen/qwen3",
            "workdir": "reports",
            "skills": ["ops"],
            "context_from": "j1a2b3c",
            "wrap": false,
        }),
    );
    for part in [
        "script (a shell command run unattended):\ndf -h / | tail -1",
        "check (a shell command run unattended):\ntest -f /srv/flag",
        "model: openrouter:qwen/qwen3",
        "workdir: reports",
        "skills: [\"ops\"]",
        "context_from: j1a2b3c",
        "wrap: false",
    ] {
        assert!(create.detail.contains(part), "{part}: {}", create.detail);
    }
    assert!(
        !create.phrase.contains("df"),
        "the phrase carries no model text"
    );
}

#[test]
fn messages_to_this_chat_are_free_and_other_chats_ask() {
    for target in ["here", "origin", "", " HERE "] {
        assert!(
            matches!(
                gate(
                    "send_message",
                    &json!({"target": target, "message": "hi"}),
                    true
                ),
                Gate::Allow
            ),
            "{target}"
        );
    }
    assert!(matches!(
        gate("send_message", &json!({"action": "list"}), true),
        Gate::Allow
    ));
    let p = ask(
        "send_message",
        json!({"target": "Telegram:5", "message": "The build is green.", "file": "report.pdf"}),
    );
    assert_eq!(p.tool, "send_message");
    assert_eq!(p.phrase, "send a message to another chat");
    assert!(p.detail.starts_with("to: telegram:5\n"), "{}", p.detail);
    assert!(p.detail.contains("file: report.pdf"), "{}", p.detail);
    assert!(p.detail.ends_with("The build is green."), "{}", p.detail);
}

#[test]
fn a_session_grant_covers_one_chat_whatever_the_text() {
    let allows = SessionAllows::default();
    let first = ask(
        "send_message",
        json!({"target": "telegram:5", "message": "one"}),
    );
    assert_eq!(
        SessionAllows::scope(&first).as_deref(),
        Some("messages to this chat for the rest of the session")
    );
    assert!(allows.remember(&first));
    let same_chat = ask(
        "send_message",
        json!({"target": "telegram:5", "message": "something else entirely"}),
    );
    assert!(allows.covers(&same_chat));
    let other_chat = ask(
        "send_message",
        json!({"target": "telegram:6", "message": "one"}),
    );
    assert!(!allows.covers(&other_chat));
    let other_platform = ask(
        "send_message",
        json!({"target": "discord:5", "message": "one"}),
    );
    assert!(!allows.covers(&other_platform));
    // A grant for a message does not cover scheduling jobs.
    let job = ask(
        "cronjob",
        json!({"action": "create", "prompt": "x", "schedule": "in 1h"}),
    );
    assert!(!allows.covers(&job));
}
