//! `/undo` and `/retry` remove the last user turn from the stored transcript.

use casper_core::{Message, Role, ToolCall};
use casper_state::Store;

#[test]
fn undo_removes_the_last_user_turn_and_everything_after_it() {
    let store = Store::in_memory().unwrap();
    let session = store.create_session("m", "/ws").unwrap();
    store.append(&session, &Message::user("first")).unwrap();
    store
        .append(&session, &Message::assistant("one", vec![]))
        .unwrap();
    store.append(&session, &Message::user("second")).unwrap();
    store
        .append(
            &session,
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
        .append(&session, &Message::tool_result("c1", "contents"))
        .unwrap();
    store
        .append(&session, &Message::assistant("two", vec![]))
        .unwrap();

    assert_eq!(
        store.undo_last_turn(&session).unwrap().as_deref(),
        Some("second")
    );
    let left = store.messages(&session).unwrap();
    assert_eq!(left.len(), 2);
    assert_eq!(left[1].role, Role::Assistant);
    assert_eq!(left[1].content, "one");

    // The next append continues after what is left, without a seq clash.
    assert_eq!(store.append(&session, &Message::user("again")).unwrap(), 3);

    assert_eq!(
        store.undo_last_turn(&session).unwrap().as_deref(),
        Some("again")
    );
    assert_eq!(
        store.undo_last_turn(&session).unwrap().as_deref(),
        Some("first")
    );
    assert_eq!(store.undo_last_turn(&session).unwrap(), None);
    assert!(store.messages(&session).unwrap().is_empty());
}

#[test]
fn undo_touches_only_its_own_session() {
    let store = Store::in_memory().unwrap();
    let a = store.create_session("m", "/ws").unwrap();
    let b = store.create_session_with_id("other", "m", "/ws").unwrap();
    store.append(&a, &Message::user("a1")).unwrap();
    store.append(&b, &Message::user("b1")).unwrap();
    store.undo_last_turn(&a).unwrap();
    assert!(store.messages(&a).unwrap().is_empty());
    assert_eq!(store.messages(&b).unwrap().len(), 1);
}

#[test]
fn room_settings_hold_the_current_session_and_model() {
    let store = Store::in_memory().unwrap();
    assert_eq!(store.room_settings("matrix", "!r").unwrap(), (None, None));
    store
        .set_room_session("matrix", "!r", "matrix-abc-2")
        .unwrap();
    store.set_room_model("matrix", "!r", "glm-5.3").unwrap();
    assert_eq!(
        store.room_settings("matrix", "!r").unwrap(),
        (Some("matrix-abc-2".into()), Some("glm-5.3".into()))
    );
    store
        .set_room_session("matrix", "!r", "matrix-abc-3")
        .unwrap();
    assert_eq!(
        store.room_settings("matrix", "!r").unwrap().1.as_deref(),
        Some("glm-5.3"),
        "model kept"
    );
    assert_eq!(
        store.room_settings("matrix", "!other").unwrap(),
        (None, None)
    );
}

#[test]
fn earlier_prompts_are_listed_and_a_fork_can_start_just_before_one() {
    let store = Store::in_memory().unwrap();
    store.create_session_with_id("s-a", "m", "/ws").unwrap();
    store
        .append("s-a", &Message::user("plan the trip"))
        .unwrap();
    // A reply that called a tool before it answered.
    store
        .append(
            "s-a",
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
        .append("s-a", &Message::tool_result("c1", "contents"))
        .unwrap();
    store
        .append("s-a", &Message::assistant("here is a plan", vec![]))
        .unwrap();
    store
        .append("s-a", &Message::user("book the train"))
        .unwrap();
    store
        .append("s-a", &Message::assistant("booked", vec![]))
        .unwrap();
    store.append("s-a", &Message::user("and a hotel")).unwrap();

    let prompts = store.prompt_index("s-a").unwrap();
    let texts: Vec<&str> = prompts.iter().map(|p| p.text.as_str()).collect();
    assert_eq!(texts, ["plan the trip", "book the train", "and a hotel"]);
    assert_eq!(prompts[0].reply.as_deref(), Some("here is a plan"));
    assert_eq!(prompts[1].reply.as_deref(), Some("booked"));
    assert_eq!(prompts[2].reply, None, "not answered yet");
    assert!(!prompts[0].at.is_empty());

    // A fork just before "book the train": the first exchange only.
    let copied = store
        .branch_session_before("s-a", "s-b", Some("by bus"), prompts[1].seq)
        .unwrap();
    assert_eq!(copied, Some(4));
    let fork = store.messages("s-b").unwrap();
    assert_eq!(fork.last().unwrap().content, "here is a plan");
    assert_eq!(fork.iter().filter(|m| m.role == Role::User).count(), 1);
    let info = store.session_info("s-b").unwrap().unwrap();
    assert_eq!(info.parent.as_deref(), Some("s-a"));
    assert_eq!(info.title.as_deref(), Some("by bus"));
    // The original is untouched.
    assert_eq!(store.message_count("s-a").unwrap(), 7);
    assert_eq!(
        store.branch_session_before("nope", "s-c", None, 1).unwrap(),
        None
    );
}
