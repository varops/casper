//! API response ids (`previous_response_id`) kept with their session: they
//! survive reopening the database, are not copied into branches, go with
//! a deleted session, and only the newest are kept.

use casper_core::Message;
use casper_state::Store;

#[test]
fn response_ids_survive_a_restart_and_go_with_their_session() {
    let path = casper_testkit::TempPath::new("state-api-responses", "casper.db");
    let session = {
        let store = Store::open(&path).unwrap();
        let session = store.create_session("m", "/w").unwrap();
        store.append(&session, &Message::user("hello")).unwrap();
        store.remember_api_response("resp_1", &session).unwrap();
        session
    };
    // Reopened (a restarted server): still known.
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.api_response_session("resp_1").unwrap().as_deref(),
        Some(session.as_str())
    );
    assert_eq!(store.api_response_session("resp_2").unwrap(), None);
    // A branch copies the session's settings, but the id still names the
    // original session.
    store.branch_session(&session, "s-branch", None).unwrap();
    assert_eq!(
        store.api_response_session("resp_1").unwrap().as_deref(),
        Some(session.as_str())
    );
    // Deleting the session forgets its responses; the branch's copy names
    // a session that is gone and is not taken either.
    assert!(store.delete_session(&session).unwrap());
    assert_eq!(store.api_response_session("resp_1").unwrap(), None);
}

#[test]
fn only_the_newest_response_ids_are_kept() {
    let store = Store::in_memory().unwrap();
    let session = store.create_session("m", "/w").unwrap();
    let (keep, extra) = (20, 3);
    for i in 0..(keep + extra) {
        store
            .remember_api_response_keeping(&format!("resp_{i}"), &session, keep)
            .unwrap();
    }
    for i in 0..extra {
        assert_eq!(
            store.api_response_session(&format!("resp_{i}")).unwrap(),
            None
        );
    }
    let last = keep + extra - 1;
    assert!(
        store
            .api_response_session(&format!("resp_{last}"))
            .unwrap()
            .is_some()
    );
    // The session's own settings are untouched.
    store
        .set_session_setting(&session, "personality", Some("concise"))
        .unwrap();
    store.remember_api_response("resp_new", &session).unwrap();
    const { assert!(casper_state::sessions::API_RESPONSES_KEPT >= 1000) };
    assert_eq!(
        store
            .session_setting(&session, "personality")
            .unwrap()
            .as_deref(),
        Some("concise")
    );
}
