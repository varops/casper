//! Schema version 6: scheduled jobs, their runs, known chats and the
//! kanban board — the migration from a version 5 database, and the stores.

use casper_core::Message;
use casper_state::{CardFilter, NewCard, NewJob, RunFinish, SearchScope, Store};

fn db(tag: &str) -> casper_testkit::TempPath {
    casper_testkit::TempPath::new(&format!("state-v6-{tag}"), "casper.db")
}

/// A database exactly as Casper 5 left it: the tables, the search index and
/// its triggers, the task lists, and some data in each.
const V5_DATABASE: &str = r#"
PRAGMA journal_mode = WAL;
CREATE TABLE schema_version (version INTEGER NOT NULL);
CREATE TABLE sessions (
    id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    model TEXT NOT NULL, workspace TEXT NOT NULL, title TEXT
);
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL,
    tool_calls TEXT NOT NULL DEFAULT '[]', tool_call_id TEXT, created_at TEXT NOT NULL,
    provider_items TEXT, images TEXT
);
CREATE UNIQUE INDEX messages_seq ON messages(session_id, seq);
CREATE TABLE room_settings (
    platform TEXT NOT NULL, room TEXT NOT NULL, session TEXT, model TEXT,
    updated_at TEXT NOT NULL, PRIMARY KEY (platform, room)
);
CREATE TABLE usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    prompt_tokens INTEGER NOT NULL, completion_tokens INTEGER NOT NULL,
    cached_tokens INTEGER NOT NULL, cost_usd REAL NOT NULL, created_at TEXT NOT NULL
);
CREATE VIRTUAL TABLE messages_fts USING fts5(
    content, tokenize = 'porter unicode61 remove_diacritics 2'
);
CREATE TRIGGER messages_fts_insert AFTER INSERT ON messages
WHEN (length(new.content) > 0 AND NOT (new.role = 'tool' AND instr(new.content, '<redacted:') > 0))
BEGIN
    INSERT INTO messages_fts(rowid, content) VALUES (new.id, new.content);
END;
CREATE TRIGGER messages_fts_delete AFTER DELETE ON messages
BEGIN
    DELETE FROM messages_fts WHERE rowid = old.id;
END;
CREATE TRIGGER messages_fts_update AFTER UPDATE OF content, role ON messages
BEGIN
    DELETE FROM messages_fts WHERE rowid = old.id;
    INSERT INTO messages_fts(rowid, content) SELECT new.id, new.content
    WHERE (length(new.content) > 0 AND NOT (new.role = 'tool' AND instr(new.content, '<redacted:') > 0));
END;
CREATE TABLE todos (
    session_id TEXT PRIMARY KEY, items TEXT NOT NULL DEFAULT '[]',
    revision INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL
);
INSERT INTO schema_version (version) VALUES (5);
INSERT INTO sessions VALUES ('five', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', 'm', '/w', NULL);
INSERT INTO messages (session_id, seq, role, content, created_at) VALUES
    ('five', 1, 'user', 'where did we put the walrus notes', '2026-01-01T00:00:00+00:00'),
    ('five', 2, 'assistant', 'The walrus notes are in docs', '2026-01-01T00:00:01+00:00');
INSERT INTO todos VALUES ('five', '[{"id":"1","content":"feed walrus","status":"pending"}]', 3, '2026-01-01T00:00:00+00:00');
INSERT INTO room_settings VALUES ('telegram', '5', NULL, 'other-model', '2026-01-01T00:00:00+00:00');
"#;

fn tables(path: &std::path::Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn a_version_5_database_migrates_to_6_keeping_everything() {
    let path = db("from5");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(V5_DATABASE).unwrap();
    }
    assert!(!tables(&path).contains(&"jobs".to_string()));

    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    const { assert!(casper_state::SCHEMA_VERSION >= 7) };
    let names = tables(&path);
    for table in [
        "jobs",
        "job_runs",
        "chats",
        "scheduler_state",
        "kanban_boards",
        "kanban_cards",
        "kanban_comments",
        "kanban_links",
    ] {
        assert!(
            names.contains(&table.to_string()),
            "{table} missing: {names:?}"
        );
    }
    // Version 5 data is intact and still searchable.
    let messages = store.messages("five").unwrap();
    assert_eq!(messages.len(), 2);
    let hits = store
        .search(
            "walrus",
            &SearchScope {
                limit: 5,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(hits.len(), 1, "one session: {hits:?}");
    let (todos, revision) = store.todos("five").unwrap();
    assert_eq!(revision, 3);
    assert_eq!(todos[0]["content"], "feed walrus");
    assert_eq!(
        store.room_settings("telegram", "5").unwrap(),
        (None, Some("other-model".to_string()))
    );
    // New writes go to the index as before.
    store
        .append("five", &Message::user("walrus again"))
        .unwrap();
    let hits = store
        .search(
            "walrus",
            &SearchScope {
                session: Some("five"),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(hits.len(), 3);
    // And the new tables work.
    store.note_chat("telegram", "5", "5").unwrap();
    assert_eq!(store.known_chats(None).unwrap().len(), 1);
    drop(store);

    // Opening again is a no-op.
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert_eq!(store.known_chats(Some("telegram")).unwrap()[0].room, "5");
}

#[test]
fn a_version_6_database_left_by_an_older_build_gets_its_tables_back() {
    // An older build recorded version 5 over a migrated file, or a table was
    // dropped by hand: the next open restores what is missing.
    let path = db("repair");
    drop(Store::open(&path).unwrap());
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("DROP TABLE kanban_links; UPDATE schema_version SET version = 5;")
            .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert!(tables(&path).contains(&"kanban_links".to_string()));
}

fn job(id: &str, name: &str, next_run: Option<i64>) -> NewJob {
    NewJob {
        id: id.into(),
        name: name.into(),
        prompt: "say hello".into(),
        schedule: "every 30m".into(),
        origin: Some("telegram:5".into()),
        deliver: Some("telegram:5".into()),
        next_run,
        max_runs: None,
        catch_up: true,
        enabled: true,
        created_session: Some("s1".into()),
    }
}

#[test]
fn a_claimed_occurrence_runs_once_whatever_happens_after() {
    let store = Store::in_memory().unwrap();
    store.insert_job(&job("j1", "Hello", Some(1000))).unwrap();
    store.insert_job(&job("j2", "Later", Some(5000))).unwrap();
    assert_eq!(store.job_count().unwrap(), 2);
    assert_eq!(store.next_due().unwrap(), Some(1000));

    let due = store.due_jobs(1200).unwrap();
    assert_eq!(
        due.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(),
        ["j1"]
    );

    let run = store
        .claim_job_run("j1", 1000, Some(2800), 1200, "cron-j1-a")
        .unwrap()
        .expect("claimed");
    // A second scheduler holding the same snapshot loses the race.
    assert_eq!(
        store
            .claim_job_run("j1", 1000, Some(2800), 1201, "cron-j1-b")
            .unwrap(),
        None
    );
    // Running: not due again, even past its next time.
    assert!(store.due_jobs(9999).unwrap().iter().all(|j| j.id != "j1"));
    let j1 = store.job("j1").unwrap().unwrap();
    assert_eq!(j1.state(), "running");
    assert_eq!(j1.next_run, Some(2800));

    store
        .finish_job_run(
            run,
            "j1",
            1300,
            &RunFinish {
                status: "ok".into(),
                output: "hello".into(),
                refused: 1,
                delivery: "pending".into(),
                attachments: None,
            },
        )
        .unwrap();
    let j1 = store.job("j1").unwrap().unwrap();
    assert_eq!(
        (j1.run_count, j1.last_status.as_deref(), j1.state()),
        (1, Some("ok"), "scheduled")
    );
    let runs = store.job_runs(Some("j1"), 10).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].session_id.as_deref(), Some("cron-j1-a"));
    assert_eq!(runs[0].deliver_to.as_deref(), Some("telegram:5"));
    assert_eq!(runs[0].refused, 1);

    let pending = store.pending_deliveries(0).unwrap();
    assert_eq!(pending.len(), 1);
    store.set_run_delivery(run, "sent").unwrap();
    assert!(store.pending_deliveries(0).unwrap().is_empty());
}

#[test]
fn a_run_left_running_by_a_dead_process_is_interrupted_not_repeated() {
    let store = Store::in_memory().unwrap();
    store.insert_job(&job("j1", "Hello", Some(1000))).unwrap();
    store
        .claim_job_run("j1", 1000, Some(2800), 1000, "cron-j1")
        .unwrap()
        .unwrap();
    // The process dies here. The next start:
    let stale = store
        .interrupt_stale_runs(2000, "Casper stopped while this job ran")
        .unwrap();
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].status, "interrupted");
    assert_eq!(stale[0].delivery, "pending", "the chat is told");
    let j1 = store.job("j1").unwrap().unwrap();
    assert_eq!(j1.running_since, None);
    assert_eq!(j1.next_run, Some(2800), "the occurrence is not run again");
    assert!(store.due_jobs(2000).unwrap().is_empty());
}

#[test]
fn missed_occurrences_are_one_row_and_jobs_resolve_by_id_or_name() {
    let store = Store::in_memory().unwrap();
    store
        .insert_job(&job("j1", "Morning news", Some(1000)))
        .unwrap();
    store
        .insert_job(&job("j2", "morning NEWS", Some(1000)))
        .unwrap();
    store.insert_job(&job("j3", "Other", Some(1000))).unwrap();
    assert!(
        store
            .skip_missed("j3", 1000, Some(90000), 50000, "missed 3 times")
            .unwrap()
    );
    let runs = store.job_runs(Some("j3"), 10).unwrap();
    assert_eq!((runs.len(), runs[0].status.as_str()), (1, "missed"));
    assert_eq!(store.job("j3").unwrap().unwrap().next_run, Some(90000));

    assert_eq!(store.find_jobs("j1").unwrap().len(), 1);
    assert_eq!(
        store.find_jobs("MORNING news").unwrap().len(),
        2,
        "ambiguous"
    );
    assert_eq!(store.find_jobs("other").unwrap()[0].id, "j3");
    assert!(store.find_jobs("nothing").unwrap().is_empty());

    let mut j3 = store.job("j3").unwrap().unwrap();
    j3.enabled = false;
    store.update_job(&j3).unwrap();
    assert_eq!(store.job("j3").unwrap().unwrap().state(), "paused");
    assert!(
        store
            .due_jobs(i64::MAX)
            .unwrap()
            .iter()
            .all(|j| j.id != "j3")
    );

    assert!(store.delete_job("j3").unwrap());
    assert!(!store.delete_job("j3").unwrap());
    assert!(store.job_runs(Some("j3"), 10).unwrap().is_empty());

    store.scheduler_heartbeat(4242).unwrap();
    assert_eq!(store.last_scheduler_heartbeat().unwrap(), Some(4242));
}

#[test]
fn run_history_is_pruned_per_job() {
    let store = Store::in_memory().unwrap();
    store.insert_job(&job("j1", "Busy", Some(0))).unwrap();
    let mut next = 0;
    for i in 0..(casper_state::jobs::RUNS_KEPT_PER_JOB + 5) {
        let run = store
            .claim_job_run("j1", next, Some(next + 60), next, &format!("s{i}"))
            .unwrap()
            .unwrap();
        store
            .finish_job_run(
                run,
                "j1",
                next + 1,
                &RunFinish {
                    status: "ok".into(),
                    output: String::new(),
                    refused: 0,
                    delivery: "none".into(),
                    attachments: None,
                },
            )
            .unwrap();
        next += 60;
    }
    let runs = store.job_runs(Some("j1"), 1000).unwrap();
    assert_eq!(runs.len() as i64, casper_state::jobs::RUNS_KEPT_PER_JOB);
    assert_eq!(runs[0].session_id.as_deref(), Some("s54"), "newest first");
}

#[test]
fn kanban_cards_move_through_columns_with_their_history() {
    let store = Store::in_memory().unwrap();
    let board = store.kanban_board_or_default(None).unwrap();
    assert_eq!(board.slug, "main");
    assert_eq!(board.done_column(), "done");
    assert_eq!(board.ready_column(), "ready");

    let card = store
        .create_kanban_card(&NewCard {
            title: "Write the release notes".into(),
            description: "For 0.1".into(),
            assignee: Some("agent".into()),
            priority: 5,
            created_by: "user".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(card.status, "todo");
    let card = store.move_kanban_card(card.id, "ready", "user").unwrap();
    assert_eq!(card.status, "ready");
    store
        .add_kanban_comment(card.id, "agent", "comment", "Started a draft")
        .unwrap();
    let comments = store.kanban_comments(card.id, 10).unwrap();
    assert_eq!(comments.len(), 2);
    assert_eq!(
        (comments[0].kind.as_str(), comments[0].body.as_str()),
        ("event", "moved todo → ready")
    );
    assert!(store.move_kanban_card(card.id, "nowhere", "user").is_err());

    let card = store
        .edit_kanban_card(
            card.id,
            None,
            None,
            Some(Some("user".into())),
            Some(9),
            "agent",
        )
        .unwrap();
    assert_eq!((card.assignee.as_deref(), card.priority), (Some("user"), 9));
    assert!(
        store
            .kanban_comments(card.id, 10)
            .unwrap()
            .iter()
            .any(|c| c.body == "assigned to user")
    );
    assert!(
        store.create_kanban_card(&NewCard::default()).is_err(),
        "needs a title"
    );
}

#[test]
fn dependencies_hold_cards_back_and_cannot_loop() {
    let store = Store::in_memory().unwrap();
    let new = |title: &str, priority: i64| NewCard {
        title: title.into(),
        status: Some("ready".into()),
        assignee: Some("agent".into()),
        priority,
        created_by: "user".into(),
        ..Default::default()
    };
    let schema = store
        .create_kanban_card(&new("Design the schema", 1))
        .unwrap();
    let api = store.create_kanban_card(&new("Build the API", 10)).unwrap();
    store
        .link_kanban_card(api.id, "depends_on", &schema.id.to_string(), "user")
        .unwrap();
    // The API card has the higher priority but waits for the schema.
    let next = store.next_kanban_card(None, "agent").unwrap().unwrap();
    assert_eq!(next.id, schema.id);
    assert_eq!(store.kanban_blockers(api.id).unwrap().len(), 1);
    let err = store
        .link_kanban_card(schema.id, "depends_on", &api.id.to_string(), "user")
        .unwrap_err();
    assert!(err.to_string().contains("loop"), "{err}");
    assert!(
        store
            .link_kanban_card(api.id, "url", "ftp://x", "user")
            .is_err()
    );
    assert!(
        store
            .link_kanban_card(api.id, "job", "j-none", "user")
            .is_err()
    );

    store.move_kanban_card(schema.id, "done", "agent").unwrap();
    let next = store.next_kanban_card(None, "agent").unwrap().unwrap();
    assert_eq!(next.id, api.id);
    assert!(store.next_kanban_card(None, "user").unwrap().is_none());

    // Lists go by column, then priority.
    let cards = store.kanban_cards(&CardFilter::default()).unwrap();
    assert_eq!(
        cards.iter().map(|c| c.id).collect::<Vec<_>>(),
        [api.id, schema.id]
    );
    store.archive_kanban_card(schema.id, true, "user").unwrap();
    assert_eq!(store.kanban_cards(&CardFilter::default()).unwrap().len(), 1);
    assert!(store.delete_kanban_card(api.id).unwrap());
}

#[test]
fn boards_have_their_own_columns() {
    let store = Store::in_memory().unwrap();
    let board = store
        .create_kanban_board(
            "home",
            "Home",
            "chores",
            &["later".into(), "now".into(), "Done".into()],
        )
        .unwrap();
    assert_eq!(board.columns, ["later", "now", "done"]);
    assert_eq!(board.ready_column(), "later", "no ready column: the first");
    assert!(store.create_kanban_board("home", "", "", &[]).is_err());
    assert!(store.create_kanban_board("Bad Name", "", "", &[]).is_err());
    assert!(
        store
            .create_kanban_board("one", "", "", &["only".into()])
            .is_err()
    );
    let card = store
        .create_kanban_card(&NewCard {
            board: "home".into(),
            title: "Fix the tap".into(),
            created_by: "user".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        (card.board.as_str(), card.status.as_str()),
        ("home", "later")
    );
    assert!(store.delete_kanban_board("home").unwrap());
    assert!(store.kanban_card(card.id).unwrap().is_none());
}
