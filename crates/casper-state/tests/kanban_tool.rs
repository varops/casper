//! The `kanban` tool as the model uses it.

use casper_core::{Tool, ToolContext};
use casper_state::{KanbanTool, Store};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn setup() -> (Arc<Mutex<Store>>, KanbanTool) {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    store
        .lock()
        .unwrap()
        .create_session_with_id("s-main", "m", "/w")
        .unwrap();
    let tool = KanbanTool::new(store.clone(), "s-main").with_origin(Some("telegram:5".into()));
    (store, tool)
}

async fn call(tool: &KanbanTool, args: Value, depth: u8) -> (bool, Value) {
    let mut ctx = ToolContext::new("/tmp");
    ctx.depth = depth;
    let out = tool.run(args, &ctx).await.unwrap();
    (
        !out.is_error,
        serde_json::from_str(&out.content).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn the_model_creates_starts_and_finishes_cards() {
    let (store, tool) = setup();
    let spec = tool.spec();
    assert_eq!(spec.name, "kanban");
    assert!(!spec.needs_approval, "local data, like the task list");

    let (ok, out) = call(
        &tool,
        json!({"action": "create", "title": "Draft the plan", "priority": 2}),
        0,
    )
    .await;
    assert!(ok, "{out}");
    let id = out["created"]["id"].as_i64().unwrap();
    let card = store.lock().unwrap().kanban_card(id).unwrap().unwrap();
    assert_eq!(card.created_by, "agent");
    assert_eq!(card.origin.as_deref(), Some("telegram:5"));

    // A helper's writes are recorded as the helper's, whatever it claims.
    let (ok, out) = call(
        &tool,
        json!({"action": "comment", "card_id": id, "text": "I looked at it"}),
        1,
    )
    .await;
    assert!(ok, "{out}");

    let (ok, out) = call(&tool, json!({"action": "start", "card_id": id}), 0).await;
    assert!(ok, "{out}");
    assert_eq!(out["status"], "doing");
    assert_eq!(out["assignee"], "agent");
    assert!(
        out["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["kind"] == "session" && l["target"] == "s-main"),
        "{out}"
    );
    assert!(
        out["comments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["author"] == "helper" && c["text"] == "I looked at it"),
        "{out}"
    );

    let (ok, out) = call(&tool, json!({"action": "block", "card_id": id}), 0).await;
    assert!(
        !ok && out["error"]
            .as_str()
            .unwrap()
            .contains("what the card is waiting for")
    );

    let (ok, out) = call(
        &tool,
        json!({"action": "finish", "card_id": id, "text": "Plan written to plan.md", "review": true}),
        0,
    )
    .await;
    assert!(ok, "{out}");
    assert_eq!(out["for review"]["status"], "review");
    let (_, out) = call(
        &tool,
        json!({"action": "finish", "card_id": id, "text": "approved"}),
        0,
    )
    .await;
    assert_eq!(out["finished"]["status"], "done");
}

#[tokio::test]
async fn next_respects_dependencies_and_bad_calls_explain_themselves() {
    let (_store, tool) = setup();
    let create = |title: &str| json!({"action": "create", "title": title, "status": "ready", "assignee": "agent"});
    let (_, a) = call(&tool, create("Schema"), 0).await;
    let (_, b) = call(&tool, create("API"), 0).await;
    let (a, b) = (
        a["created"]["id"].as_i64().unwrap(),
        b["created"]["id"].as_i64().unwrap(),
    );
    let (ok, out) = call(
        &tool,
        json!({"action": "link", "card_id": b, "kind": "depends_on", "target": a.to_string()}),
        0,
    )
    .await;
    assert!(ok, "{out}");
    let (ok, out) = call(&tool, json!({"action": "start", "card_id": b}), 0).await;
    assert!(
        !ok && out["error"].as_str().unwrap().contains("waits for"),
        "{out}"
    );
    let (_, out) = call(&tool, json!({"action": "next"}), 0).await;
    assert_eq!(out["next"]["id"], a);
    let (_, out) = call(&tool, json!({"action": "list", "status": "ready"}), 0).await;
    assert_eq!(out["count"], 2);
    let waiting = out["cards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == b)
        .unwrap()
        .clone();
    assert_eq!(waiting["waiting_for"], json!([a]));

    for (args, hint) in [
        (json!({"action": "fly"}), "unknown action"),
        (json!({"action": "show"}), "card_id"),
        (json!({"action": "show", "card_id": 999}), "no card #999"),
        (json!({"action": "move", "card_id": a}), "status"),
        (
            json!({"action": "update", "card_id": a, "assignee": "boss"}),
            "not one of user",
        ),
        (
            json!({"action": "create_board", "board": "Bad Name"}),
            "lowercase",
        ),
    ] {
        let (ok, out) = call(&tool, args.clone(), 0).await;
        assert!(!ok, "{args}");
        assert!(
            out["error"].as_str().unwrap().contains(hint),
            "{args}: {out}"
        );
    }
    let (ok, out) = call(&tool, json!({"action": "boards"}), 0).await;
    assert!(ok);
    assert_eq!(out["boards"][0]["cards"]["ready"], 2);
}
