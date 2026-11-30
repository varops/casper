//! The `cronjob` tool as the model uses it.

use casper_core::{Tool, ToolContext};
use casper_cron::{CronTool, Limits, ManualClock, Origin, Target, Targets};
use casper_state::Store;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Telegram chat 5 is allowed; nothing else is.
struct OnlyFive;

impl Targets for OnlyFive {
    fn resolve(&self, spec: &str) -> Result<Target, String> {
        match spec {
            "telegram:5" | "telegram" => Ok(Target::parse("telegram:5").unwrap()),
            other => Err(format!("{other} is not a chat Casper may post to")),
        }
    }
}

/// Targets that read the same store, as the real ones (known chats) do.
struct StoreTargets(Arc<Mutex<Store>>);

impl Targets for StoreTargets {
    fn resolve(&self, spec: &str) -> Result<Target, String> {
        let target = Target::parse(spec).ok_or("not a chat")?;
        let store = self.0.lock().map_err(|_| "poisoned".to_string())?;
        match store.known_chat(&target.platform, &target.room) {
            Ok(Some(_)) => Ok(target),
            _ => Err(format!("{spec} is not a chat Casper may post to")),
        }
    }
}

#[test]
fn naming_a_chat_reads_the_store_without_holding_it() {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    store
        .lock()
        .unwrap()
        .note_chat("telegram", "5", "5")
        .unwrap();
    let tool = CronTool::new(
        store.clone(),
        Origin::Local("terminal".into()),
        "UTC".parse().unwrap(),
        Limits::default(),
        Arc::new(StoreTargets(store.clone())),
        Arc::new(ManualClock::new(utc("2026-11-23T10:00:00Z"))),
        None,
        "s",
    );
    // On a thread of its own: a deadlock fails the test instead of hanging it.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let out = rt.block_on(tool.run(
            json!({"action": "create", "schedule": "every 1h", "prompt": "x",
                   "deliver": "telegram:5"}),
            &ToolContext::new("/tmp"),
        ));
        let _ = tx.send(out.map(|o| (o.is_error, o.content)));
    });
    let (is_error, content) = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the tool deadlocked on the store")
        .unwrap();
    assert!(!is_error, "{content}");
    assert!(content.contains("\"deliver\":\"telegram:5\""), "{content}");
}

fn utc(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

struct Setup {
    store: Arc<Mutex<Store>>,
    wake: Arc<tokio::sync::Notify>,
}

fn tool(origin: Origin, with_scheduler: bool) -> (Setup, CronTool) {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let wake = Arc::new(tokio::sync::Notify::new());
    let tool = CronTool::new(
        store.clone(),
        origin,
        "Europe/Berlin".parse().unwrap(),
        Limits::default(),
        Arc::new(OnlyFive),
        Arc::new(ManualClock::new(utc("2026-11-23T10:00:00Z"))),
        with_scheduler.then(|| wake.clone()),
        "telegram-abc",
    );
    (Setup { store, wake }, tool)
}

async fn call(tool: &CronTool, args: Value) -> (bool, Value) {
    call_at(tool, args, 0).await
}

async fn call_at(tool: &CronTool, args: Value, depth: u8) -> (bool, Value) {
    let mut ctx = ToolContext::new("/tmp");
    ctx.depth = depth;
    let out = tool.run(args, &ctx).await.unwrap();
    (!out.is_error, serde_json::from_str(&out.content).unwrap())
}

fn in_chat() -> Origin {
    Origin::Chat(Target::parse("telegram:5").unwrap())
}

#[tokio::test]
async fn jobs_made_in_a_chat_report_there_unless_told_otherwise() {
    let (s, tool) = tool(in_chat(), true);
    let spec = tool.spec();
    assert_eq!(spec.name, "cronjob");
    assert!(spec.needs_approval);
    assert!(spec.description.contains("Europe/Berlin"));
    assert!(spec.description.contains("[SILENT]"));

    let (ok, out) = call(
        &tool,
        json!({"action": "create", "schedule": "every day at 9am", "prompt": "Morning summary"}),
    )
    .await;
    assert!(ok, "{out}");
    let job = &out["created"];
    assert_eq!(job["deliver"], "telegram:5");
    assert_eq!(job["created_in"], "telegram:5");
    assert_eq!(job["next_run"], "2026-11-24 09:00 CET");
    assert_eq!(job["schedule"], "every day at 9am (Europe/Berlin)");
    assert!(out["note"].as_str().unwrap().contains("unattended"));
    // The scheduler in this process was woken.
    tokio::time::timeout(Duration::from_millis(100), s.wake.notified())
        .await
        .expect("woken");
    let stored = s
        .store
        .lock()
        .unwrap()
        .job(job["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(stored.created_session.as_deref(), Some("telegram-abc"));

    let (ok, out) = call(
        &tool,
        json!({"action": "create", "schedule": "in 2 hours", "prompt": "x", "deliver": "none"}),
    )
    .await;
    assert!(ok, "{out}");
    assert_eq!(out["created"]["deliver"], "stored only (no chat)");

    let (ok, out) = call(
        &tool,
        json!({"action": "create", "schedule": "in 2 hours", "prompt": "x", "deliver": "telegram:6"}),
    )
    .await;
    assert!(!ok);
    assert!(
        out["error"].as_str().unwrap().contains("not a chat"),
        "{out}"
    );

    let (_, out) = call(&tool, json!({"action": "list"})).await;
    assert_eq!(out["count"], 2);
    assert_eq!(out["timezone"], "Europe/Berlin");
    assert!(
        out["scheduler"]
            .as_str()
            .unwrap()
            .starts_with("not running")
    );
    s.store
        .lock()
        .unwrap()
        .scheduler_heartbeat(Utc::now().timestamp())
        .unwrap();
    let (_, out) = call(&tool, json!({"action": "list"})).await;
    // The tool's clock is fixed in the past; a fresh heartbeat counts.
    assert!(out["scheduler"].is_string());
}

#[tokio::test]
async fn terminal_jobs_are_stored_and_every_action_works_by_id_or_name() {
    let (_s, tool) = tool(Origin::Local("terminal".into()), false);
    let (ok, out) = call(
        &tool,
        json!({"action": "create", "name": "Backups", "schedule": "every 6h",
               "prompt": "Check the backups", "repeat": 4, "catch_up": false}),
    )
    .await;
    assert!(ok, "{out}");
    assert_eq!(out["created"]["deliver"], "stored only (no chat)");
    assert_eq!(out["created"]["repeat"], 4);
    assert_eq!(out["created"]["catch_up"], false);
    let id = out["created"]["id"].as_str().unwrap().to_string();

    let (_, out) = call(&tool, json!({"action": "pause", "job_id": "backups"})).await;
    assert_eq!(out["paused"]["state"], "paused");
    let (ok, out) = call(&tool, json!({"action": "run", "job_id": id})).await;
    assert!(!ok && out["error"].as_str().unwrap().contains("paused"));
    let (_, out) = call(&tool, json!({"action": "resume", "job_id": id})).await;
    assert_eq!(out["resumed"]["state"], "scheduled");
    let (ok, out) = call(&tool, json!({"action": "run", "job_id": id})).await;
    assert!(ok);
    assert!(
        out["note"].as_str().unwrap().contains("no scheduler"),
        "{out}"
    );
    let (_, out) = call(
        &tool,
        json!({"action": "update", "job_id": id, "repeat": null, "deliver": "telegram",
               "schedule": "weekdays at 7:00"}),
    )
    .await;
    assert_eq!(out["updated"]["repeat"], Value::Null);
    assert_eq!(out["updated"]["deliver"], "telegram:5");
    assert_eq!(
        out["updated"]["schedule"],
        "weekdays at 7:00 (Europe/Berlin)"
    );
    let (_, out) = call(&tool, json!({"action": "remove", "job_id": id})).await;
    assert_eq!(out["removed"]["name"], "Backups");

    for (args, hint) in [
        // The shortest gap is a minute by default (cron_min_interval).
        (
            json!({"action": "create", "schedule": "every 30s", "prompt": "x"}),
            "cron_min_interval",
        ),
        (
            json!({"action": "create", "schedule": "every 1h"}),
            "needs a prompt",
        ),
        (json!({"action": "pause"}), "needs job_id"),
        (json!({"action": "remove", "job_id": "nope"}), "no job"),
        (json!({"action": "dance"}), "unknown action"),
    ] {
        let (ok, out) = call(&tool, args.clone()).await;
        assert!(!ok, "{args}");
        assert!(
            out["error"].as_str().unwrap().contains(hint),
            "{args}: {out}"
        );
    }
    // Helpers do not manage jobs.
    let (ok, out) = call_at(&tool, json!({"action": "list"}), 1).await;
    assert!(!ok && out["error"].as_str().unwrap().contains("helpers"));
}
