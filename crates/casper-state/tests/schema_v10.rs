//! Schema version 10: goals/loops/heartbeats (`standing`, what keeps
//! coming back on its own and survives a restart) — the migration from a
//! version 9 database, and how the rows live with their session.

use casper_core::Message;
use casper_state::Store;

fn db(tag: &str) -> casper_testkit::TempPath {
    casper_testkit::TempPath::new(&format!("state-v10-{tag}"), "casper.db")
}

/// Turn a fresh database into what Casper with schema 9 left: no standing
/// table, version 9 recorded, a session with a message and a setting.
fn as_version_9(path: &std::path::Path) -> String {
    let store = Store::open(path).unwrap();
    let session = store.create_session("m", "/w").unwrap();
    store.append(&session, &Message::user("hello")).unwrap();
    store
        .set_session_setting(&session, "personality", Some("concise"))
        .unwrap();
    drop(store);
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch("DROP TABLE standing; UPDATE schema_version SET version = 9;")
        .unwrap();
    session
}

#[test]
fn a_version_9_database_is_migrated_and_keeps_its_sessions_and_settings() {
    let path = db("migrate");
    let session = as_version_9(&path);
    let store = Store::open(&path).unwrap();
    const { assert!(casper_state::SCHEMA_VERSION >= 10) };
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert_eq!(store.messages(&session).unwrap().len(), 1);
    assert_eq!(
        store
            .session_setting(&session, "personality")
            .unwrap()
            .as_deref(),
        Some("concise")
    );
    assert_eq!(store.standing("session", &session, "loop").unwrap(), None);
    store
        .set_standing("session", &session, "loop", Some(r#"{"prompt":"x"}"#))
        .unwrap();
    drop(store);
    // Opening again changes nothing and keeps the row.
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert_eq!(
        store
            .standing("session", &session, "loop")
            .unwrap()
            .as_deref(),
        Some(r#"{"prompt":"x"}"#)
    );
}

#[test]
fn standing_work_is_set_replaced_listed_and_deleted_with_its_session() {
    let store = Store::in_memory().unwrap();
    let a = store.create_session("m", "/w").unwrap();
    store.append(&a, &Message::user("hi")).unwrap();
    store
        .set_standing("session", &a, "goal", Some("1"))
        .unwrap();
    store
        .set_standing("session", &a, "goal", Some("2"))
        .unwrap();
    store
        .set_standing("session", &a, "loop", Some("3"))
        .unwrap();
    store
        .set_standing("room", "telegram\n42\nu1", "loop", Some("4"))
        .unwrap();
    assert_eq!(
        store.standing_in("session").unwrap(),
        vec![
            (a.clone(), "goal".to_string(), "2".to_string()),
            (a.clone(), "loop".to_string(), "3".to_string()),
        ]
    );
    assert_eq!(store.standing_in("room").unwrap().len(), 1);
    // A branch does not repeat its parent's loop.
    store.branch_session(&a, "s-branch", None).unwrap().unwrap();
    assert_eq!(store.standing("session", "s-branch", "loop").unwrap(), None);
    store.set_standing("session", &a, "goal", None).unwrap();
    assert_eq!(store.standing("session", &a, "goal").unwrap(), None);
    assert!(store.delete_session(&a).unwrap());
    assert!(store.standing_in("session").unwrap().is_empty());
    // Rooms are not sessions: they stay.
    assert_eq!(store.standing_in("room").unwrap().len(), 1);
}
