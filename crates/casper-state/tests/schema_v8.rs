//! Schema version 8: per-job settings and health, the chat messages a
//! job's result went out as, and kanban watches — the migration from a
//! version 7 database, and what is built on it.

use casper_state::{JobSettings, NewCard, NewJob, RunFinish, Store};

fn db(tag: &str) -> casper_testkit::TempPath {
    casper_testkit::TempPath::new(&format!("state-v8-{tag}"), "casper.db")
}

fn columns(path: &std::path::Path, table: &str) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

const V8_JOB_COLUMNS: [&str; 16] = [
    "skills",
    "model",
    "reasoning",
    "workdir",
    "timezone",
    "grace_secs",
    "toolsets",
    "script",
    "check_script",
    "context_from",
    "wrap",
    "fail_streak",
    "alerted",
    "retry_at",
    "retry_attempt",
    "cancel_requested",
];

fn job(id: &str) -> NewJob {
    NewJob {
        id: id.into(),
        name: format!("Job {id}"),
        prompt: "p".into(),
        schedule: "every 1h".into(),
        origin: None,
        deliver: Some("telegram:5".into()),
        next_run: Some(1_000),
        max_runs: None,
        catch_up: true,
        enabled: true,
        created_session: None,
    }
}

/// Turn a fresh database into what Casper 7 left: no version 8 columns or
/// tables, version 7 recorded, a job and a run written the version 7 way.
fn as_version_7(path: &std::path::Path) {
    drop(Store::open(path).unwrap());
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut sql = String::from(
        "DROP TABLE job_messages; DROP TABLE kanban_watches; UPDATE schema_version SET version = 7;",
    );
    for column in V8_JOB_COLUMNS {
        sql.push_str(&format!("ALTER TABLE jobs DROP COLUMN {column};"));
    }
    for column in ["delivered", "trigger"] {
        sql.push_str(&format!("ALTER TABLE job_runs DROP COLUMN {column};"));
    }
    sql.push_str(
        "INSERT INTO jobs (id, name, prompt, schedule, deliver, next_run, created_at, updated_at)
           VALUES ('j7', 'Morning walrus', 'p', 'every 1h', 'telegram:5', 100, '2026-01-01', '2026-01-01');
         INSERT INTO job_runs (job_id, started_at, status, output, delivery)
           VALUES ('j7', 50, 'ok', 'all quiet', 'sent');",
    );
    conn.execute_batch(&sql).unwrap();
    assert!(!columns(path, "jobs").contains(&"script".to_string()));
}

#[test]
fn a_version_7_database_is_migrated_and_keeps_its_jobs() {
    let path = db("migrate");
    as_version_7(&path);
    let store = Store::open(&path).unwrap();
    const { assert!(casper_state::SCHEMA_VERSION >= 8) };
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    let jobs = columns(&path, "jobs");
    for column in V8_JOB_COLUMNS {
        assert!(jobs.contains(&column.to_string()), "jobs.{column}");
    }
    let runs = columns(&path, "job_runs");
    assert!(runs.contains(&"delivered".to_string()) && runs.contains(&"trigger".to_string()));
    // The old job reads back with default settings and health.
    let old = store.job("j7").unwrap().unwrap();
    assert_eq!(old.name, "Morning walrus");
    assert!(old.settings.is_default());
    assert_eq!(
        (old.fail_streak, old.alerted, old.retry_at),
        (0, false, None)
    );
    let run = &store.job_runs(Some("j7"), 5).unwrap()[0];
    assert_eq!(run.output, "all quiet");
    assert!(run.delivered.is_empty() && run.trigger.is_none());
    // Opening again changes nothing.
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
}

#[test]
fn a_database_missing_a_version_8_table_is_repaired() {
    let path = db("repair");
    drop(Store::open(&path).unwrap());
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("DROP TABLE kanban_watches;").unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert!(store.kanban_watches(None).unwrap().is_empty());
}

#[test]
fn settings_health_retries_and_messages_round_trip() {
    let store = Store::in_memory().unwrap();
    let settings = JobSettings {
        skills: vec!["ops".into(), "news".into()],
        model: Some("openrouter:qwen/qwen3".into()),
        reasoning: Some("low".into()),
        workdir: Some("/w/reports".into()),
        timezone: Some("Asia/Tokyo".into()),
        grace_secs: Some(600),
        toolsets: Some("web,files".into()),
        script: Some("df -h".into()),
        check: Some("test -f flag".into()),
        context_from: Some("self".into()),
        wrap: Some(false),
    };
    store.insert_job_with(&job("j1"), &settings).unwrap();
    let mut stored = store.job("j1").unwrap().unwrap();
    assert_eq!(stored.settings, settings);
    stored.settings.wrap = None;
    stored.settings.skills.clear();
    store.update_job(&stored).unwrap();
    let back = store.job("j1").unwrap().unwrap();
    assert_eq!(back.settings.wrap, None);
    assert!(back.settings.skills.is_empty());

    // Health and planned re-runs.
    store.set_job_health("j1", 3, true).unwrap();
    store.set_job_retry("j1", Some(2_000), 1).unwrap();
    let j = store.job("j1").unwrap().unwrap();
    assert_eq!(
        (j.fail_streak, j.alerted, j.retry_at, j.retry_attempt),
        (3, true, Some(2_000), 1)
    );
    assert!(store.due_retries(1_999).unwrap().is_empty());
    assert_eq!(store.next_due().unwrap(), Some(1_000));
    let run = store
        .claim_job_retry("j1", 2_000, 2_000, "cron-j1-retry")
        .unwrap()
        .unwrap();
    assert!(
        store
            .claim_job_retry("j1", 2_000, 2_000, "again")
            .unwrap()
            .is_none()
    );
    let j = store.job("j1").unwrap().unwrap();
    assert_eq!((j.retry_at, j.retry_attempt), (None, 1));
    assert!(j.running_since.is_some());
    // Cancel while it runs.
    assert!(store.request_job_cancel("j1").unwrap());
    assert!(store.job_cancel_requested("j1").unwrap());
    store
        .finish_job_run(
            run,
            "j1",
            2_100,
            &RunFinish {
                status: "ok".into(),
                output: "fine".into(),
                refused: 0,
                delivery: "pending".into(),
                attachments: None,
            },
        )
        .unwrap();
    assert!(
        !store.job_cancel_requested("j1").unwrap(),
        "cleared at the end"
    );
    assert!(!store.request_job_cancel("j1").unwrap(), "not running");
    assert_eq!(
        store.job_run(run).unwrap().unwrap().trigger.as_deref(),
        Some("retry")
    );
    assert_eq!(store.last_ok_run("j1").unwrap().unwrap().id, run);

    // Several targets: the ones reached are remembered.
    store.mark_run_delivered(run, "telegram:5").unwrap();
    store.mark_run_delivered(run, "telegram:5").unwrap();
    store.mark_run_delivered(run, "!discord:7").unwrap();
    assert_eq!(
        store.job_run(run).unwrap().unwrap().delivered,
        ["telegram:5", "!discord:7"]
    );
    // The messages a result went out as lead back to it.
    store
        .record_job_messages(run, "telegram", "5", &["41".into(), "42".into()], 2_100)
        .unwrap();
    let found = store.job_message("telegram", "5", "42").unwrap().unwrap();
    assert_eq!(found.run.id, run);
    assert_eq!(found.job_name.as_deref(), Some("Job j1"));
    assert!(store.job_message("telegram", "6", "42").unwrap().is_none());
    // A month later they are forgotten.
    store
        .record_job_messages(run, "telegram", "5", &[], 2_100 + 31 * 86_400)
        .unwrap();
    assert!(store.job_message("telegram", "5", "42").unwrap().is_none());

    // Pause them all; a cursor value.
    store.insert_job(&job("j2")).unwrap();
    assert_eq!(store.pause_all_jobs().unwrap(), 2);
    store
        .set_state_value("kanban_watch:telegram", "17")
        .unwrap();
    assert_eq!(
        store
            .state_value("kanban_watch:telegram")
            .unwrap()
            .as_deref(),
        Some("17")
    );
}

#[test]
fn kanban_watches_and_the_events_they_hear() {
    let store = Store::in_memory().unwrap();
    let card = store
        .create_kanban_card(&NewCard {
            title: "Ship it".into(),
            created_by: "user".into(),
            ..Default::default()
        })
        .unwrap();
    let start = store.last_kanban_event_id().unwrap();
    let every = store
        .add_kanban_watch("telegram", "5", None, None, false, Some("anna"))
        .unwrap();
    assert_eq!(every.scope(), "every board");
    let one = store
        .add_kanban_watch("telegram", "5", None, Some(card.id), true, None)
        .unwrap();
    assert_eq!(one.scope(), format!("card #{}", card.id));
    // Watching it again only changes wake.
    let again = store
        .add_kanban_watch("telegram", "5", None, Some(card.id), false, None)
        .unwrap();
    assert_eq!(again.id, one.id);
    assert!(!again.wake);
    assert!(
        store
            .add_kanban_watch("telegram", "5", Some("nope"), None, false, None)
            .is_err()
    );
    store
        .add_kanban_watch("matrix", "!r", Some("main"), None, false, None)
        .unwrap();
    assert_eq!(store.kanban_watches(Some("telegram")).unwrap().len(), 2);

    store.move_kanban_card(card.id, "doing", "agent").unwrap();
    store.move_kanban_card(card.id, "blocked", "agent").unwrap();
    store.move_kanban_card(card.id, "done", "agent").unwrap();
    store
        .add_kanban_comment(
            card.id,
            "agent",
            "event",
            "run failed: the provider was down",
        )
        .unwrap();
    store
        .add_kanban_comment(card.id, "user", "comment", "nice")
        .unwrap();
    let events = store.kanban_events_after(start, 100).unwrap();
    let outcomes: Vec<Option<&str>> = events.iter().map(|e| e.outcome()).collect();
    assert_eq!(
        outcomes,
        [None, Some("blocked"), Some("completed"), Some("failed")]
    );
    assert!(events.iter().all(|e| every.covers(e) && one.covers(e)));
    assert_eq!(events[2].done_column, "done");
    // Only the events after the cursor.
    let after = store.kanban_events_after(events[1].id, 100).unwrap();
    assert_eq!(after.len(), 2);

    assert_eq!(
        store
            .remove_kanban_watch("telegram", "5", None, Some(card.id), false)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .remove_kanban_watch("telegram", "5", None, None, true)
            .unwrap(),
        1
    );
    assert!(store.kanban_watches(Some("telegram")).unwrap().is_empty());
}
