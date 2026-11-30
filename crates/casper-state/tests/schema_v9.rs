//! Schema version 9: per-session settings (`session_settings`, where a
//! session's personality is kept) — the migration from a version 8
//! database, and how the settings live with their session.

use casper_core::Message;
use casper_state::Store;

fn db(tag: &str) -> casper_testkit::TempPath {
    casper_testkit::TempPath::new(&format!("state-v9-{tag}"), "casper.db")
}

/// Turn a fresh database into what Casper with schema 8 left: no settings
/// table, version 8 recorded, a session with a message.
fn as_version_8(path: &std::path::Path) -> String {
    let store = Store::open(path).unwrap();
    let session = store.create_session("m", "/w").unwrap();
    store.append(&session, &Message::user("hello")).unwrap();
    drop(store);
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch("DROP TABLE session_settings; UPDATE schema_version SET version = 8;")
        .unwrap();
    session
}

#[test]
fn a_version_8_database_is_migrated_and_keeps_its_sessions() {
    let path = db("migrate");
    let session = as_version_8(&path);
    let store = Store::open(&path).unwrap();
    const { assert!(casper_state::SCHEMA_VERSION >= 9) };
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert_eq!(store.messages(&session).unwrap().len(), 1);
    assert_eq!(
        store.session_setting(&session, "personality").unwrap(),
        None
    );
    store
        .set_session_setting(&session, "personality", Some("concise"))
        .unwrap();
    drop(store);
    // Opening again changes nothing and keeps the setting.
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        casper_state::SCHEMA_VERSION
    );
    assert_eq!(
        store
            .session_setting(&session, "personality")
            .unwrap()
            .as_deref(),
        Some("concise")
    );
}

#[test]
fn settings_are_set_cleared_branched_and_deleted_with_the_session() {
    let store = Store::in_memory().unwrap();
    let a = store.create_session("m", "/w").unwrap();
    let b = store.create_session("m", "/w").unwrap();
    store.append(&a, &Message::user("hi")).unwrap();
    store
        .set_session_setting(&a, "personality", Some("teacher"))
        .unwrap();
    store
        .set_session_setting(&a, "personality", Some("pirate"))
        .unwrap();
    assert_eq!(
        store.session_setting(&a, "personality").unwrap().as_deref(),
        Some("pirate")
    );
    assert_eq!(store.session_setting(&b, "personality").unwrap(), None);
    // A branch keeps it.
    store.branch_session(&a, "s-branch", None).unwrap().unwrap();
    assert_eq!(
        store
            .session_setting("s-branch", "personality")
            .unwrap()
            .as_deref(),
        Some("pirate")
    );
    store.set_session_setting(&a, "personality", None).unwrap();
    assert_eq!(store.session_setting(&a, "personality").unwrap(), None);
    store
        .set_session_setting("s-branch", "other", Some("x"))
        .unwrap();
    assert!(store.delete_session("s-branch").unwrap());
    assert_eq!(store.session_setting("s-branch", "other").unwrap(), None);
}
