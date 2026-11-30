//! Schema version 7: session housekeeping (archive, pin, branch parent),
//! the model on usage rows, and the indexes for listing — the migration from
//! a version 6 database, and the session management built on it.

use casper_core::{Message, ToolCall, Usage};
use casper_state::{NewCard, NewJob, Resolved, SearchScope, SessionQuery, Store};

fn db(tag: &str) -> casper_testkit::TempPath {
    casper_testkit::TempPath::new(&format!("state-v7-{tag}"), "casper.db")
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

fn indexes(path: &std::path::Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Turn a fresh database into exactly what Casper 6 left: no version 7
/// columns or indexes, version 6 recorded, and data written the way a
/// version 6 binary writes it.
fn as_version_6(path: &std::path::Path) {
    drop(Store::open(path).unwrap());
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "DROP INDEX sessions_updated;
         DROP INDEX usage_created;
         DROP INDEX usage_session;
         ALTER TABLE sessions DROP COLUMN archived_at;
         ALTER TABLE sessions DROP COLUMN pinned;
         ALTER TABLE sessions DROP COLUMN parent_id;
         ALTER TABLE usage DROP COLUMN model;
         UPDATE schema_version SET version = 6;
         INSERT INTO sessions (id, created_at, updated_at, model, workspace, title) VALUES
           ('six', '2026-01-01T00:00:00+00:00', '2026-01-02T00:00:00+00:00', 'old-model', '/w', 'Walrus notes');
         INSERT INTO messages (session_id, seq, role, content, created_at) VALUES
           ('six', 1, 'user', 'where did we put the walrus notes', '2026-01-01T00:00:00+00:00'),
           ('six', 2, 'assistant', 'The walrus notes are in docs', '2026-01-01T00:00:01+00:00');
         INSERT INTO usage (session_id, prompt_tokens, completion_tokens, cached_tokens, cost_usd, created_at)
           VALUES ('six', 100, 20, 0, 0.5, '2026-01-01T00:00:01+00:00');
         INSERT INTO jobs (id, name, prompt, schedule, created_session, created_at, updated_at)
           VALUES ('j6', 'Morning walrus', 'p', 'every 1h', 'six', '2026-01-01', '2026-01-01');",
    )
    .unwrap();
}

#[test]
fn a_version_6_database_migrates_to_7_keeping_everything() {
    let path = db("from6");
    as_version_6(&path);
    assert!(!columns(&path, "sessions").contains(&"archived_at".to_string()));
    assert!(!columns(&path, "usage").contains(&"model".to_string()));

    let store = Store::open(&path).unwrap();
    const { assert!(casper_state::SCHEMA_VERSION >= 7) };
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    let sessions = columns(&path, "sessions");
    for column in ["archived_at", "pinned", "parent_id"] {
        assert!(sessions.contains(&column.to_string()), "{sessions:?}");
    }
    assert!(columns(&path, "usage").contains(&"model".to_string()));
    let names = indexes(&path);
    for index in ["sessions_updated", "usage_created", "usage_session"] {
        assert!(names.contains(&index.to_string()), "{names:?}");
    }

    // Version 6 data is intact, with the new columns at their defaults.
    let six = store.session_info("six").unwrap().unwrap();
    assert_eq!(six.title.as_deref(), Some("Walrus notes"));
    assert_eq!(
        (six.archived_at, six.pinned, six.parent),
        (None, false, None)
    );
    assert_eq!(six.messages, 2);
    assert_eq!(store.messages("six").unwrap().len(), 2);
    let hits = store
        .search(
            "walrus",
            &SearchScope {
                limit: 5,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(hits.len(), 1);
    // The job created there keeps it from being deleted silently.
    assert_eq!(
        store.session_references("six").unwrap(),
        ["scheduled job \"Morning walrus\" was created here"]
    );
    // Usage written before version 7 is attributed to the session's model.
    let insights = store.insights("2025-01-01T00:00:00+00:00").unwrap();
    assert_eq!(insights.by_model.len(), 1);
    assert_eq!(insights.by_model[0].model, "old-model");
    assert_eq!(insights.by_model[0].prompt_tokens, 100);
    drop(store);

    // A version 6 binary keeps writing the way it did.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "INSERT INTO sessions (id, created_at, updated_at, model, workspace)
               VALUES ('later', '2026-02-01T00:00:00+00:00', '2026-02-01T00:00:00+00:00', 'm', '/w');
             INSERT INTO usage (session_id, prompt_tokens, completion_tokens, cached_tokens, cost_usd, created_at)
               VALUES ('later', 1, 1, 0, -1, '2026-02-01T00:00:00+00:00');",
        )
        .unwrap();
    }

    // Opening again is a no-op.
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert!(!store.session_info("later").unwrap().unwrap().pinned);
}

#[test]
fn a_version_7_database_missing_an_index_gets_it_back() {
    let path = db("repair");
    drop(Store::open(&path).unwrap());
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("DROP INDEX usage_created; UPDATE schema_version SET version = 6;")
            .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert!(indexes(&path).contains(&"usage_created".to_string()));
}

fn exchange(store: &Store, session: &str, question: &str, answer: &str) {
    store.append(session, &Message::user(question)).unwrap();
    store
        .append(session, &Message::assistant(answer, vec![]))
        .unwrap();
}

#[test]
fn titles_are_set_by_hand_or_once_by_the_generator() {
    let store = Store::in_memory().unwrap();
    store.create_session_with_id("s-1", "m", "/w").unwrap();
    assert!(store.set_title_if_unset("s-1", "Generated").unwrap());
    assert!(
        !store.set_title_if_unset("s-1", "Again").unwrap(),
        "a title is never replaced by a generated one"
    );
    assert!(store.set_session_title("s-1", Some("  Mine  ")).unwrap());
    assert_eq!(store.session_title("s-1").unwrap().as_deref(), Some("Mine"));
    assert!(!store.set_title_if_unset("s-1", "Generated").unwrap());
    assert!(store.set_session_title("s-1", None).unwrap());
    assert_eq!(store.session_title("s-1").unwrap(), None);
    assert!(!store.set_session_title("nope", Some("x")).unwrap());
    assert!(!store.set_title_if_unset("s-1", "  ").unwrap());
}

#[test]
fn sessions_are_found_by_id_prefix_title_and_words() {
    let store = Store::in_memory().unwrap();
    for (id, title, words) in [
        (
            "s-20261101-100000",
            Some("Deploy the walrus API"),
            "ship it",
        ),
        (
            "s-20261102-100000",
            Some("Postgres pool exhaustion"),
            "too many clients",
        ),
        ("telegram-0badcafe", None, "remind me about the dentist"),
        (
            "telegram-0badcafe-20261103",
            Some("Deploy notes"),
            "staging first",
        ),
    ] {
        store.create_session_with_id(id, "m", "/w").unwrap();
        exchange(&store, id, words, "ok");
        if let Some(title) = title {
            store.set_session_title(id, Some(title)).unwrap();
        }
    }
    store.create_session_with_id("s-empty", "m", "/w").unwrap();
    let all = SessionQuery::default();

    let one = |name: &str| match store.resolve_session(name, &all).unwrap() {
        Resolved::One(s) => s.id,
        other => panic!("{name}: {other:?}"),
    };
    assert_eq!(one("s-20261101-100000"), "s-20261101-100000");
    assert_eq!(one("postgres POOL exhaustion"), "s-20261102-100000");
    assert_eq!(one("s-20261102"), "s-20261102-100000", "unique id prefix");
    assert_eq!(one("walrus"), "s-20261101-100000", "title words");
    assert!(matches!(
        store.resolve_session("deploy", &all).unwrap(),
        Resolved::Many(found) if found.len() == 2
    ));
    assert_eq!(
        store.resolve_session("nothing", &all).unwrap(),
        Resolved::None
    );
    // A chat sees only its own sessions.
    let room = SessionQuery {
        id_prefix: Some("telegram-0badcafe"),
        ..Default::default()
    };
    assert!(matches!(
        store.resolve_session("deploy", &room).unwrap(),
        Resolved::One(s) if s.id == "telegram-0badcafe-20261103"
    ));
    assert_eq!(
        store.resolve_session("s-20261101-100000", &room).unwrap(),
        Resolved::None
    );

    // Lists: newest first, empty sessions only when asked.
    let listed = store.find_sessions(&all).unwrap();
    assert_eq!(listed.len(), 4);
    assert!(listed.iter().all(|s| s.id != "s-empty"));
    let with_empty = store
        .find_sessions(&SessionQuery {
            include_empty: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(with_empty.len(), 5);
    let search = |q: &str| -> Vec<String> {
        store
            .find_sessions(&SessionQuery {
                search: Some(q),
                ..Default::default()
            })
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect()
    };
    assert_eq!(search("dentist"), ["telegram-0badcafe"], "message words");
    assert_eq!(search("pool"), ["s-20261102-100000"], "title words");
    assert_eq!(
        search("100%_"),
        Vec::<String>::new(),
        "wildcards are literal"
    );
    let terminal = store
        .find_sessions(&SessionQuery {
            origin: Some("terminal"),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(terminal.len(), 2);
    assert_eq!(casper_state::origin("cron-j1-20260101-000000"), "cron");
    assert_eq!(casper_state::origin("whatever"), "other");

    // The label is the title, else the first message.
    let untitled = store.session_info("telegram-0badcafe").unwrap().unwrap();
    assert_eq!(untitled.label(12), "remind me a…");
    assert_eq!(
        store.session_info("s-empty").unwrap().unwrap().label(20),
        "(empty)"
    );
}

#[test]
fn archived_sessions_leave_the_lists_until_used_again() {
    let store = Store::in_memory().unwrap();
    store.create_session_with_id("s-a", "m", "/w").unwrap();
    exchange(&store, "s-a", "hello", "hi");
    assert!(store.set_session_archived("s-a", true).unwrap());
    let active = SessionQuery {
        archived: Some(false),
        ..Default::default()
    };
    assert!(store.find_sessions(&active).unwrap().is_empty());
    assert!(store.recent_sessions(10, None).unwrap().is_empty());
    let archived = store
        .find_sessions(&SessionQuery {
            archived: Some(true),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(archived.len(), 1);
    assert!(archived[0].archived_at.is_some());
    // Resuming and writing brings it back.
    store.append("s-a", &Message::user("again")).unwrap();
    assert_eq!(store.find_sessions(&active).unwrap().len(), 1);
    assert!(store.set_session_archived("s-a", true).unwrap());
    assert!(store.set_session_archived("s-a", false).unwrap());
    assert_eq!(store.find_sessions(&active).unwrap().len(), 1);
    assert!(!store.set_session_archived("nope", true).unwrap());
}

#[test]
fn pins_jobs_and_cards_are_references_and_delete_takes_everything() {
    let store = Store::in_memory().unwrap();
    for id in ["s-pinned", "s-job", "s-run", "s-card", "s-free"] {
        store.create_session_with_id(id, "m", "/w").unwrap();
        exchange(&store, id, &format!("walrus {id}"), "ok");
    }
    store.set_session_pinned("s-pinned", true).unwrap();
    store
        .insert_job(&NewJob {
            id: "j1".into(),
            name: "Daily".into(),
            prompt: "p".into(),
            schedule: "every 1h".into(),
            origin: None,
            deliver: None,
            next_run: Some(1000),
            max_runs: None,
            catch_up: true,
            enabled: true,
            created_session: Some("s-job".into()),
        })
        .unwrap();
    store
        .claim_job_run("j1", 1000, Some(4600), 1000, "s-run")
        .unwrap()
        .unwrap();
    let card = store
        .create_kanban_card(&NewCard {
            title: "Card".into(),
            created_by: "user".into(),
            ..Default::default()
        })
        .unwrap();
    store
        .link_kanban_card(card.id, "session", "s-card", "user")
        .unwrap();

    assert_eq!(store.session_references("s-pinned").unwrap(), ["pinned"]);
    assert_eq!(store.session_references("s-job").unwrap().len(), 1);
    assert!(store.session_references("s-run").unwrap()[0].contains("a run of"));
    assert!(store.session_references("s-card").unwrap()[0].contains(&format!("#{}", card.id)));
    assert!(store.session_references("s-free").unwrap().is_empty());

    let idle = store
        .sessions_idle_since("2999-01-01T00:00:00+00:00")
        .unwrap();
    assert_eq!(idle.len(), 5);
    let free: Vec<&str> = idle
        .iter()
        .filter(|(_, refs)| refs.is_empty())
        .map(|(s, _)| s.id.as_str())
        .collect();
    assert_eq!(free, ["s-free"]);
    assert!(
        store
            .sessions_idle_since("2000-01-01T00:00:00+00:00")
            .unwrap()
            .is_empty()
    );

    store
        .record_model_usage("s-free", Some("m"), Usage::default(), Some(0.1))
        .unwrap();
    store
        .save_todos("s-free", &serde_json::json!([{"id": "1"}]), 1)
        .unwrap();
    assert!(store.delete_session("s-free").unwrap());
    assert!(store.session_info("s-free").unwrap().is_none());
    assert!(store.messages("s-free").unwrap().is_empty());
    assert_eq!(store.usage_totals("s-free").unwrap().0, 0);
    assert_eq!(store.todos("s-free").unwrap().1, 0);
    let hits = store
        .search(
            "walrus",
            &SearchScope {
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(hits.iter().all(|h| h.session_id != "s-free"), "unindexed");
    assert!(!store.delete_session("s-free").unwrap());
}

#[test]
fn a_branch_copies_the_conversation_and_goes_its_own_way() {
    let store = Store::in_memory().unwrap();
    store
        .create_session_with_id("s-main", "model-x", "/w")
        .unwrap();
    exchange(&store, "s-main", "plan the trip", "here is a plan");
    store
        .append(
            "s-main",
            &Message::assistant(
                "",
                vec![ToolCall {
                    id: "c1".into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": "a"}),
                }],
            ),
        )
        .unwrap();
    store
        .append("s-main", &Message::tool_result("c1", "<redacted:sk>"))
        .unwrap();
    store
        .save_todos("s-main", &serde_json::json!([{"id": "1"}]), 4)
        .unwrap();
    store
        .record_usage("s-main", Usage::default(), Some(1.0))
        .unwrap();

    assert_eq!(
        store
            .branch_session("s-main", "s-fork", Some("Trip, by train"))
            .unwrap(),
        Some(4)
    );
    let fork = store.session_info("s-fork").unwrap().unwrap();
    assert_eq!(fork.parent.as_deref(), Some("s-main"));
    assert_eq!(fork.title.as_deref(), Some("Trip, by train"));
    assert_eq!(
        (fork.model.as_str(), fork.workspace.as_str()),
        ("model-x", "/w")
    );
    assert_eq!(
        store.messages("s-fork").unwrap(),
        store.messages("s-main").unwrap()
    );
    assert_eq!(store.todos("s-fork").unwrap().1, 4);
    assert_eq!(store.usage_totals("s-fork").unwrap().3, 0.0, "usage stays");

    // Each goes on alone.
    store.append("s-fork", &Message::user("by train")).unwrap();
    assert_eq!(store.message_count("s-main").unwrap(), 4);
    assert_eq!(store.message_count("s-fork").unwrap(), 5);
    assert_eq!(store.branch_session("nope", "s-x", None).unwrap(), None);
    assert!(
        store.branch_session("s-main", "s-fork", None).is_err(),
        "id taken"
    );
}

#[test]
fn rewind_removes_whole_exchanges_from_the_end() {
    let store = Store::in_memory().unwrap();
    store.create_session_with_id("s-r", "m", "/w").unwrap();
    for n in 1..=4 {
        exchange(&store, "s-r", &format!("q{n}"), &format!("a{n}"));
    }
    assert_eq!(store.rewind("s-r", 2).unwrap(), ["q3", "q4"]);
    let left = store.messages("s-r").unwrap();
    assert_eq!(left.len(), 4);
    assert_eq!(left.last().unwrap().content, "a2");
    assert_eq!(store.rewind("s-r", 0).unwrap(), Vec::<String>::new());
    // More than there are: everything goes.
    assert_eq!(store.rewind("s-r", 9).unwrap(), ["q1", "q2"]);
    assert!(store.messages("s-r").unwrap().is_empty());
    assert!(store.rewind("s-r", 1).unwrap().is_empty());
    // The next append continues without a seq clash.
    store.append("s-r", &Message::user("fresh")).unwrap();
    assert_eq!(
        store.undo_last_turn("s-r").unwrap().as_deref(),
        Some("fresh")
    );
}

#[test]
fn stats_optimize_and_insights_read_the_whole_store() {
    let path = db("stats");
    let store = Store::open(&path).unwrap();
    store
        .create_session_with_id("s-1", "model-a", "/w")
        .unwrap();
    store
        .create_session_with_id("telegram-1", "model-a", "/w")
        .unwrap();
    store
        .create_session_with_id("s-empty", "model-a", "/w")
        .unwrap();
    exchange(&store, "s-1", "hello", "hi");
    store
        .append(
            "telegram-1",
            &Message::assistant(
                "",
                vec![
                    ToolCall {
                        id: "c1".into(),
                        name: "bash".into(),
                        arguments: serde_json::json!({"command": "ls"}),
                    },
                    ToolCall {
                        id: "c2".into(),
                        name: "bash".into(),
                        arguments: serde_json::json!({"command": "rm -rf x"}),
                    },
                ],
            ),
        )
        .unwrap();
    store
        .append(
            "telegram-1",
            &Message::tool_result("c1", "denied by policy: never"),
        )
        .unwrap();
    store
        .append(
            "telegram-1",
            &Message::tool_result("c2", "denied: not approved in terminal"),
        )
        .unwrap();
    let usage = Usage {
        prompt_tokens: 1000,
        completion_tokens: 100,
        cached_tokens: 10,
        cache_write_tokens: 0,
    };
    store
        .record_model_usage("s-1", Some("model-b"), usage, Some(0.25))
        .unwrap();
    store
        .record_model_usage("telegram-1", None, usage, None)
        .unwrap();
    store.set_session_pinned("s-1", true).unwrap();
    store.set_session_title("s-1", Some("Hello")).unwrap();

    let stats = store.store_stats().unwrap();
    assert_eq!(
        (stats.sessions, stats.empty, stats.pinned, stats.titled),
        (3, 1, 1, 1)
    );
    assert_eq!((stats.messages, stats.tool_messages), (5, 2));
    assert_eq!(stats.prompt_tokens, 2000);
    assert!((stats.recorded_cost - 0.25).abs() < 1e-9);
    assert_eq!(stats.by_origin[0], ("terminal".to_string(), 2));

    store.optimize().unwrap();
    assert_eq!(store.messages("s-1").unwrap().len(), 2);

    let insights = store.insights("2000-01-01T00:00:00+00:00").unwrap();
    assert_eq!((insights.sessions, insights.new_sessions), (2, 2));
    assert_eq!(
        (
            insights.user_messages,
            insights.assistant_messages,
            insights.tool_messages
        ),
        (1, 2, 2)
    );
    assert_eq!(insights.tools, [("bash".to_string(), 2)]);
    assert_eq!(
        (insights.refused_by_approver, insights.refused_by_policy),
        (1, 1)
    );
    let models: Vec<(&str, u64)> = insights
        .by_model
        .iter()
        .map(|m| (m.model.as_str(), m.unpriced_turns))
        .collect();
    assert!(models.contains(&("model-b", 0)), "{models:?}");
    assert!(
        models.contains(&("model-a", 1)),
        "the session's model: {models:?}"
    );
    assert_eq!(insights.days.len(), 1);
    assert_eq!(insights.days[0].1, 1);
    assert_eq!(insights.days[0].2, 2);
    let later = store.insights("2999-01-01T00:00:00+00:00").unwrap();
    assert_eq!((later.sessions, later.by_model.len()), (0, 0));

    let transcript = store.transcript("telegram-1").unwrap();
    assert_eq!(transcript.len(), 3);
    assert_eq!(transcript[0].0, 1);
    assert!(transcript[0].1.starts_with("20"));
}

#[test]
fn the_latest_session_is_this_workspaces_most_recent_terminal_one() {
    let store = Store::in_memory().unwrap();
    store.create_session_with_id("s-old", "m", "/here").unwrap();
    exchange(&store, "s-old", "one", "1");
    std::thread::sleep(std::time::Duration::from_millis(5));
    store
        .create_session_with_id("s-there", "m", "/there")
        .unwrap();
    exchange(&store, "s-there", "two", "2");
    std::thread::sleep(std::time::Duration::from_millis(5));
    store
        .create_session_with_id("telegram-x", "m", "/here")
        .unwrap();
    exchange(&store, "telegram-x", "three", "3");
    store
        .create_session_with_id("s-new-empty", "m", "/here")
        .unwrap();
    let latest = store
        .latest_session(&SessionQuery {
            workspace: Some("/here"),
            origin: Some("terminal"),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(latest.id, "s-old");
    assert!(
        store
            .latest_session(&SessionQuery {
                workspace: Some("/nowhere"),
                ..Default::default()
            })
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_chat_scope_never_reaches_a_chat_whose_id_merely_starts_the_same() {
    let store = Store::in_memory().unwrap();
    for id in ["telegram-12ab", "telegram-12ab-20261101", "telegram-12abcd"] {
        store.create_session_with_id(id, "m", "/w").unwrap();
        exchange(&store, id, "hello", "hi");
    }
    let room = SessionQuery {
        id_prefix: Some("telegram-12ab"),
        ..Default::default()
    };
    let mut ids: Vec<String> = store
        .find_sessions(&room)
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    ids.sort();
    assert_eq!(ids, ["telegram-12ab", "telegram-12ab-20261101"]);
    assert_eq!(
        store.resolve_session("telegram-12abcd", &room).unwrap(),
        Resolved::None
    );
}
