//! Sessions interrupted while a tool call was pending are repaired at load.

use casper_core::{INTERRUPTED_TOOL_RESULT, Message, Role, ToolCall};
use casper_state::Store;

fn db(tag: &str) -> casper_testkit::TempPath {
    casper_testkit::TempPath::new(&format!("repair-{tag}"), "casper.db")
}

fn call(id: &str, name: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments: serde_json::json!({"path": "test.txt", "content": "ok"}),
    }
}

/// (seq, role, tool_call_id) for every row, in seq order.
fn rows(path: &std::path::Path, session: &str) -> Vec<(i64, String, Option<String>)> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT seq, role, tool_call_id FROM messages WHERE session_id = ?1 ORDER BY seq")
        .unwrap();
    stmt.query_map([session], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The shape found in the poisoned Matrix session: an assistant `write_file`
/// call, then user messages, and no tool result.
#[test]
fn a_dangling_call_gets_one_synthetic_result_before_the_next_user_message() {
    let path = db("dangling");
    let store = Store::open(&path).unwrap();
    let session = store.create_session("m", "/ws").unwrap();
    store
        .append(&session, &Message::user("read hello.txt"))
        .unwrap();
    store
        .append(
            &session,
            &Message::assistant("", vec![call("call_read", "read_file")]),
        )
        .unwrap();
    store
        .append(&session, &Message::tool_result("call_read", "hello"))
        .unwrap();
    store
        .append(&session, &Message::assistant("it says hello", vec![]))
        .unwrap();
    store
        .append(&session, &Message::user("create test.txt with ok"))
        .unwrap();
    store
        .append(
            &session,
            &Message::assistant(
                "",
                vec![call("call_dBMDIUEVU2eOcFCWon9IB900", "write_file")],
            ),
        )
        .unwrap();
    for text in [
        "✅️",
        "done?",
        "create a file called test.txt with the text ok",
    ] {
        store.append(&session, &Message::user(text)).unwrap();
    }

    let loaded = store.history_for_turn(&session).unwrap();
    assert_eq!(
        loaded.repaired,
        vec!["call_dBMDIUEVU2eOcFCWon9IB900".to_string()]
    );
    let m = &loaded.messages;
    assert_eq!(m.len(), 10, "no message was dropped or duplicated");
    assert_eq!(m[5].tool_calls[0].id, "call_dBMDIUEVU2eOcFCWon9IB900");
    assert_eq!(
        m[6].role,
        Role::Tool,
        "synthetic result must follow the call"
    );
    assert_eq!(
        m[6].tool_call_id.as_deref(),
        Some("call_dBMDIUEVU2eOcFCWon9IB900")
    );
    assert_eq!(m[6].content, INTERRUPTED_TOOL_RESULT);
    assert_eq!(m[7], Message::user("✅️"));
    assert_eq!(m[8], Message::user("done?"));
    assert_eq!(
        m[9].content,
        "create a file called test.txt with the text ok"
    );
    assert!(casper_core::missing_tool_results(m).is_empty());

    // seq is contiguous and unique after the renumbering.
    let seqs: Vec<i64> = rows(&path, &session).iter().map(|r| r.0).collect();
    assert_eq!(seqs, (1..=10).collect::<Vec<_>>());

    // Second load: nothing to repair, nothing duplicated.
    let again = store.history_for_turn(&session).unwrap();
    assert!(again.repaired.is_empty());
    assert_eq!(again.messages, loaded.messages);

    // The repair is persisted: a fresh process sees it and does not repeat it.
    drop(store);
    let reopened = Store::open(&path).unwrap();
    let after_reopen = reopened.history_for_turn(&session).unwrap();
    assert!(after_reopen.repaired.is_empty());
    assert_eq!(after_reopen.messages, loaded.messages);

    // New turns append after the repaired history.
    let seq = reopened.append(&session, &Message::user("next")).unwrap();
    assert_eq!(seq, 11);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn only_the_missing_result_of_two_parallel_calls_is_synthesised() {
    let path = db("parallel");
    let store = Store::open(&path).unwrap();
    let session = store.create_session("m", "/ws").unwrap();
    store
        .append(
            &session,
            &Message::assistant("", vec![call("a", "read_file"), call("b", "write_file")]),
        )
        .unwrap();
    store
        .append(&session, &Message::tool_result("a", "contents"))
        .unwrap();
    store
        .append(&session, &Message::user("still there?"))
        .unwrap();

    let loaded = store.history_for_turn(&session).unwrap();
    assert_eq!(loaded.repaired, vec!["b".to_string()]);
    let shape: Vec<(String, Option<String>)> = rows(&path, &session)
        .into_iter()
        .map(|(_, role, id)| (role, id))
        .collect();
    assert_eq!(
        shape,
        vec![
            ("assistant".into(), None),
            ("tool".into(), Some("a".into())),
            ("tool".into(), Some("b".into())),
            ("user".into(), None),
        ]
    );
    assert_eq!(loaded.messages[1].content, "contents", "real result kept");
    assert_eq!(loaded.messages[2].content, INTERRUPTED_TOOL_RESULT);
    assert!(
        store
            .history_for_turn(&session)
            .unwrap()
            .repaired
            .is_empty()
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn several_gaps_and_non_contiguous_seqs_are_renumbered_in_order() {
    let path = db("gaps");
    let store = Store::open(&path).unwrap();
    let session = store.create_session("m", "/ws").unwrap();
    // Two interrupted calls in one session, separated by user turns.
    store
        .append(&session, &Message::assistant("", vec![call("x", "bash")]))
        .unwrap();
    store.append(&session, &Message::user("one")).unwrap();
    store
        .append(&session, &Message::assistant("", vec![call("y", "bash")]))
        .unwrap();
    store.append(&session, &Message::user("two")).unwrap();
    store.append(&session, &Message::user("three")).unwrap();
    // Leave holes in seq, as a manual edit or an older version might have.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE messages SET seq = seq * 10 WHERE session_id = ?1",
            [&session],
        )
        .unwrap();
    }

    let loaded = store.history_for_turn(&session).unwrap();
    assert_eq!(loaded.repaired, vec!["x".to_string(), "y".to_string()]);
    let shape: Vec<(String, Option<String>)> = rows(&path, &session)
        .into_iter()
        .map(|(_, role, id)| (role, id))
        .collect();
    assert_eq!(
        shape,
        vec![
            ("assistant".into(), None),
            ("tool".into(), Some("x".into())),
            ("user".into(), None),
            ("assistant".into(), None),
            ("tool".into(), Some("y".into())),
            ("user".into(), None),
            ("user".into(), None),
        ]
    );
    let texts: Vec<&str> = loaded
        .messages
        .iter()
        .filter(|m| m.role == Role::User)
        .map(|m| m.content.as_str())
        .collect();
    assert_eq!(texts, vec!["one", "two", "three"], "user order changed");
    let seqs: Vec<i64> = rows(&path, &session).iter().map(|r| r.0).collect();
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "seq not increasing: {seqs:?}"
    );
    assert!(
        store
            .history_for_turn(&session)
            .unwrap()
            .repaired
            .is_empty()
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_healthy_session_is_not_touched() {
    let path = db("healthy");
    let store = Store::open(&path).unwrap();
    let session = store.create_session("m", "/ws").unwrap();
    store.append(&session, &Message::user("read")).unwrap();
    store
        .append(
            &session,
            &Message::assistant("", vec![call("r", "read_file")]),
        )
        .unwrap();
    store
        .append(&session, &Message::tool_result("r", "hi"))
        .unwrap();
    store
        .append(&session, &Message::assistant("it says hi", vec![]))
        .unwrap();
    let before = rows(&path, &session);
    let loaded = store.history_for_turn(&session).unwrap();
    assert!(loaded.repaired.is_empty());
    assert_eq!(rows(&path, &session), before);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
