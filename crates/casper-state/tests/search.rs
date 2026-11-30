use casper_core::{Message, Tool, ToolCall, ToolContext};
use casper_state::{SearchScope, SessionSearchTool, Store};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn db() -> casper_testkit::TempPath {
    casper_testkit::TempPath::new("search", "s.db")
}

fn scope<'a>(limit: usize) -> SearchScope<'a> {
    SearchScope {
        limit,
        ..Default::default()
    }
}

/// A finished exchange: question, tool call and result, answer.
fn exchange(store: &Store, session: &str, question: &str, tool_output: &str, answer: &str) {
    store.append(session, &Message::user(question)).unwrap();
    store
        .append(
            session,
            &Message::assistant(
                "",
                vec![ToolCall {
                    id: format!("c-{question}"),
                    name: "bash".into(),
                    arguments: json!({"command": "ls"}),
                }],
            ),
        )
        .unwrap();
    store
        .append(
            session,
            &Message::tool_result(format!("c-{question}"), tool_output),
        )
        .unwrap();
    store
        .append(session, &Message::assistant(answer, Vec::new()))
        .unwrap();
}

#[test]
fn search_finds_messages_and_marks_the_match() {
    let store = Store::in_memory().unwrap();
    let a = store.create_session("m", "/w").unwrap();
    let b = store.create_session("m", "/w").unwrap();
    exchange(
        &store,
        &a,
        "how do we deploy the staging cluster?",
        "deploy.sh staging.yaml",
        "Run deploy.sh with the staging profile.",
    );
    exchange(&store, &b, "what is for lunch", "menu.txt", "Soup.");

    let hits = store.search("deploy", &scope(5)).unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    let hit = &hits[0];
    assert_eq!(hit.session_id, a);
    assert!(hit.role == "user" || hit.role == "assistant", "{hit:?}");
    assert!(hit.snippet.contains(">>>deploy<<<"), "{}", hit.snippet);
    assert!(!hit.created_at.is_empty() && !hit.session_started.is_empty());

    // Stemming: "deploying" finds "deploy".
    assert_eq!(store.search("deploying", &scope(5)).unwrap().len(), 1);
    assert!(store.search("kubernetes", &scope(5)).unwrap().is_empty());
}

#[test]
fn search_across_sessions_returns_each_session_once() {
    let store = Store::in_memory().unwrap();
    let a = store.create_session("m", "/w").unwrap();
    let b = store.create_session("m", "/w").unwrap();
    for i in 0..5 {
        exchange(
            &store,
            &a,
            &format!("postgres question {i}"),
            "ok",
            "postgres answer",
        );
    }
    exchange(&store, &b, "postgres backup", "ok", "use pg_dump");

    let hits = store.search("postgres", &scope(10)).unwrap();
    let sessions: Vec<&str> = hits.iter().map(|h| h.session_id.as_str()).collect();
    assert_eq!(hits.len(), 2, "{sessions:?}");
    assert!(sessions.contains(&a.as_str()) && sessions.contains(&b.as_str()));

    // Within one session: every match, up to the limit.
    let inside = store
        .search(
            "postgres",
            &SearchScope {
                session: Some(&a),
                limit: 4,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(inside.len(), 4);
    assert!(inside.iter().all(|h| h.session_id == a));
}

#[test]
fn tool_output_is_searched_only_when_asked() {
    let store = Store::in_memory().unwrap();
    let s = store.create_session("m", "/w").unwrap();
    exchange(&store, &s, "list files", "zanzibar.txt", "One file.");

    assert!(store.search("zanzibar", &scope(5)).unwrap().is_empty());
    let hits = store
        .search(
            "zanzibar",
            &SearchScope {
                roles: vec!["tool".into()],
                limit: 5,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].role, "tool");
}

#[test]
fn the_current_turn_is_never_returned() {
    let store = Store::in_memory().unwrap();
    let s = store.create_session("m", "/w").unwrap();
    exchange(
        &store,
        &s,
        "first talk about bananas",
        "ok",
        "bananas are yellow",
    );
    // The turn in progress: the question that triggers the search.
    store
        .append(&s, &Message::user("search for bananas please"))
        .unwrap();

    let hits = store
        .search(
            "bananas",
            &SearchScope {
                session: Some(&s),
                current: Some(&s),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!hits.is_empty());
    for hit in &hits {
        assert!(
            !hit.snippet.contains("please"),
            "latest turn leaked: {hit:?}"
        );
    }
    // From another session's point of view, the whole session is history.
    let all = store
        .search(
            "please",
            &SearchScope {
                current: Some("other"),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(all.len(), 1);
}

#[test]
fn scroll_returns_a_window_with_counts() {
    let store = Store::in_memory().unwrap();
    let s = store.create_session("m", "/w").unwrap();
    for i in 0..20 {
        store
            .append(&s, &Message::user(format!("message number {i}")))
            .unwrap();
    }
    let hit = store
        .search(
            "\"number 10\"",
            &SearchScope {
                session: Some(&s),
                limit: 1,
                ..Default::default()
            },
        )
        .unwrap()
        .remove(0);

    let (window, before, after) = store
        .messages_around(&s, Some(hit.message_id), 3, None)
        .unwrap()
        .unwrap();
    let texts: Vec<&str> = window.iter().map(|m| m.content.as_str()).collect();
    assert_eq!(
        texts,
        (7..=13)
            .map(|i| format!("message number {i}"))
            .collect::<Vec<_>>()
    );
    assert_eq!((before, after), (7, 6));

    // Forward from the last message of the window.
    let last = window.last().unwrap().id;
    let (next, _, after) = store
        .messages_around(&s, Some(last), 3, None)
        .unwrap()
        .unwrap();
    assert_eq!(next.last().unwrap().content, "message number 16");
    assert_eq!(after, 3);

    // From the start, without an anchor.
    let (head, before, _) = store.messages_around(&s, None, 2, None).unwrap().unwrap();
    assert_eq!(head.len(), 5);
    assert_eq!(head[0].content, "message number 0");
    assert_eq!(before, 0);

    // An anchor from another session is refused.
    let other = store.create_session("m", "/w").unwrap();
    assert!(
        store
            .messages_around(&other, Some(hit.message_id), 3, None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn redacted_tool_outputs_are_never_returned() {
    let store = Store::in_memory().unwrap();
    let s = store.create_session("m", "/w").unwrap();
    // As the loop stores it: the key already masked.
    let leaked = casper_core::redact("printenv: OPENAI=sk-live-abcdefghijklmnop1234 quokka");
    assert!(leaked.contains("<redacted:"), "{leaked}");
    exchange(
        &store,
        &s,
        "show the env",
        &leaked,
        "Printed the quokka env.",
    );
    exchange(&store, &s, "list", "quokka.txt", "One quokka file.");

    let tool_scope = SearchScope {
        roles: vec!["tool".into(), "user".into(), "assistant".into()],
        limit: 10,
        session: Some(&s),
        ..Default::default()
    };
    let hits = store.search("quokka", &tool_scope).unwrap();
    assert!(!hits.is_empty());
    for hit in &hits {
        assert!(
            !hit.snippet.contains("printenv"),
            "redacted output: {hit:?}"
        );
        assert!(!hit.snippet.contains("redacted"), "{hit:?}");
    }
    let tool_hits: Vec<_> = hits.iter().filter(|h| h.role == "tool").collect();
    assert_eq!(tool_hits.len(), 1, "only the clean tool output: {hits:?}");

    // Scrolling over it marks it withheld.
    let (window, _, _) = store.messages_around(&s, None, 10, None).unwrap().unwrap();
    let withheld: Vec<_> = window.iter().filter(|m| m.withheld).collect();
    assert_eq!(withheld.len(), 1);
    assert!(withheld[0].content.contains("printenv"));
}

#[tokio::test]
async fn the_tool_withholds_redacted_output_and_masks_secrets() {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let (s, current) = {
        let st = store.lock().unwrap();
        let s = st.create_session("m", "/w").unwrap();
        let leaked = casper_core::redact("key: sk-live-abcdefghijklmnop1234 wombat");
        exchange(&st, &s, "show me the wombat config", &leaked, "Done.");
        // A user pasted a key: stored as typed, masked whenever shown.
        st.append(
            &s,
            &Message::user("my wombat token is ghp_abcdefghijklmnopqrstuv"),
        )
        .unwrap();
        st.append(&s, &Message::assistant("Noted.", Vec::new()))
            .unwrap();
        let current = st.create_session("m", "/w").unwrap();
        st.append(&current, &Message::user("find wombat")).unwrap();
        (s, current)
    };
    let tool = SessionSearchTool::new(store.clone(), current.clone());
    let ctx = ToolContext::new("/tmp");

    let out = tool
        .run(
            json!({"query": "wombat", "role_filter": "user,assistant,tool", "session_id": s}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!out.is_error, "{}", out.content);
    assert!(
        !out.content.contains("ghp_abcdefghijklmnopqrstuv"),
        "{}",
        out.content
    );
    assert!(!out.content.contains("sk-live"), "{}", out.content);
    let body: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(body["mode"], "search");
    let first = &body["results"][0];
    for key in ["session_id", "date", "role", "snippet", "message_id"] {
        assert!(!first[key].is_null(), "missing {key}: {first}");
    }
    assert!(first["snippet"].as_str().unwrap().contains(">>>wombat<<<"));

    // Scroll over the whole session: the redacted tool output is withheld.
    let anchor = first["message_id"].as_i64().unwrap();
    let out = tool
        .run(
            json!({"session_id": s, "around_message_id": anchor, "window": 10}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!out.content.contains("sk-live"), "{}", out.content);
    assert!(
        !out.content.contains("ghp_abcdefghijklmnopqrstuv"),
        "{}",
        out.content
    );
    assert!(out.content.contains("withheld"), "{}", out.content);

    // Browsing lists the other session, not the current one.
    let out = tool.run(json!({}), &ctx).await.unwrap();
    let body: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(body["mode"], "browse");
    assert_eq!(body["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(body["sessions"][0]["session_id"], s.as_str());

    // The current turn is invisible to the tool.
    let out = tool
        .run(json!({"query": "find", "session_id": current}), &ctx)
        .await
        .unwrap();
    let body: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(body["count"], 0, "{body}");
}

#[test]
fn queries_that_do_not_parse_fall_back_to_words() {
    let store = Store::in_memory().unwrap();
    let s = store.create_session("m", "/w").unwrap();
    exchange(
        &store,
        &s,
        "the casper-agent build broke",
        "ok",
        "fixed the build",
    );
    exchange(&store, &s, "kubernetes ingress", "ok", "configured");

    for query in ["casper-agent", "\"unbalanced casper", "build:", "(casper"] {
        let hits = store.search(query, &scope(5)).unwrap();
        assert_eq!(hits.len(), 1, "{query}: {hits:?}");
    }
    // Plain words that never occur together: any of them.
    let hits = store
        .search(
            "casper ingress",
            &SearchScope {
                session: Some(&s),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(hits.len() >= 2, "{hits:?}");
    // Nothing searchable at all is an error, not a panic.
    assert!(store.search("\"", &scope(5)).is_err());
}

#[test]
fn undo_and_repair_keep_the_index_in_step() {
    let store = Store::in_memory().unwrap();
    let s = store.create_session("m", "/w").unwrap();
    exchange(&store, &s, "talk about giraffes", "ok", "giraffes are tall");
    store.undo_last_turn(&s).unwrap();
    assert!(store.search("giraffes", &scope(5)).unwrap().is_empty());

    // An interrupted call is repaired by renumbering: still found once.
    store
        .append(&s, &Message::user("ask about llamas"))
        .unwrap();
    store
        .append(
            &s,
            &Message::assistant(
                "",
                vec![ToolCall {
                    id: "x".into(),
                    name: "bash".into(),
                    arguments: json!({}),
                }],
            ),
        )
        .unwrap();
    store
        .append(&s, &Message::assistant("llamas spit", Vec::new()))
        .unwrap();
    store.repair_interrupted_calls(&s).unwrap();
    let hits = store
        .search(
            "llamas",
            &SearchScope {
                session: Some(&s),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(hits.len(), 2, "{hits:?}");
}

/// The schema Casper used before full-text search (version 2).
const V2_SCHEMA: &str = r#"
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
    tool_calls TEXT NOT NULL DEFAULT '[]', tool_call_id TEXT, created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX messages_seq ON messages(session_id, seq);
INSERT INTO schema_version (version) VALUES (2);
INSERT INTO sessions VALUES ('old', '2025-01-01T00:00:00+00:00', '2025-01-01T00:00:00+00:00', 'm', '/w', NULL);
INSERT INTO messages (session_id, seq, role, content, created_at) VALUES
    ('old', 1, 'user', 'where is the narwhal config', '2025-01-01T00:00:00+00:00'),
    ('old', 2, 'tool', 'token sk-<redacted:abcdef> narwhal', '2025-01-01T00:00:01+00:00'),
    ('old', 3, 'assistant', 'The narwhal config is in etc', '2025-01-01T00:00:02+00:00');
"#;

fn index_rows(path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT COUNT(*) FROM messages_fts", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn migration_backfills_an_old_database_once() {
    let path = db();
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(V2_SCHEMA).unwrap();
    }

    let all = SearchScope {
        roles: vec!["user".into(), "assistant".into(), "tool".into()],
        limit: 10,
        session: Some("old"),
        ..Default::default()
    };
    {
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            casper_state::SCHEMA_VERSION
        );
        let hits = store.search("narwhal", &all).unwrap();
        assert_eq!(
            hits.len(),
            2,
            "user and assistant; never the redacted output: {hits:?}"
        );
        assert!(hits.iter().all(|h| h.role != "tool"));
    }
    assert_eq!(index_rows(&path), 2);

    // Opening again changes nothing: no duplicates, same version.
    {
        let store = Store::open(&path).unwrap();
        assert_eq!(store.search("narwhal", &all).unwrap().len(), 2);
        store
            .append("old", &Message::user("one more narwhal"))
            .unwrap();
    }
    assert_eq!(index_rows(&path), 3);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.search("narwhal", &all).unwrap().len(), 3);
}

#[test]
fn migration_survives_older_versions_writing_in_between() {
    let path = db();
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(V2_SCHEMA).unwrap();
    }
    drop(Store::open(&path).unwrap());

    // An older Casper opens the migrated file: it knows nothing of the index,
    // writes and deletes rows with plain SQL, and (being older) may even
    // record its own version number.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO messages (session_id, seq, role, content, created_at)
             VALUES ('old', 4, 'user', 'narwhal tusks from the old build', '2025-01-02T00:00:00+00:00')",
            [],
        )
        .unwrap();
        conn.execute("DELETE FROM messages WHERE seq = 3", [])
            .unwrap();
        conn.execute("UPDATE schema_version SET version = 2", [])
            .unwrap();
    }

    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    let hits = store
        .search(
            "narwhal",
            &SearchScope {
                session: Some("old"),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    let texts: Vec<&str> = hits.iter().map(|h| h.snippet.as_str()).collect();
    assert_eq!(hits.len(), 2, "{texts:?}");
    assert!(texts.iter().any(|t| t.contains("tusks")), "{texts:?}");
    assert!(
        !texts.iter().any(|t| t.contains("etc")),
        "deleted row: {texts:?}"
    );
    drop(store);
    assert_eq!(index_rows(&path), 2);

    // A lost index (dropped by hand) is rebuilt even at the current version.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TRIGGER messages_fts_insert; DROP TRIGGER messages_fts_delete;
             DROP TRIGGER messages_fts_update; DROP TABLE messages_fts;",
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store
            .search(
                "narwhal",
                &SearchScope {
                    session: Some("old"),
                    limit: 10,
                    ..Default::default()
                }
            )
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_newer_schema_version_is_left_alone() {
    let path = db();
    {
        let store = Store::open(&path).unwrap();
        store.create_session_with_id("s", "m", "/w").unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("UPDATE schema_version SET version = 99", [])
            .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 99);
}
