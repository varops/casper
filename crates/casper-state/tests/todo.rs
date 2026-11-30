use casper_core::{Tool, ToolContext};
use casper_state::{Store, TodoTool};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn db() -> casper_testkit::TempPath {
    casper_testkit::TempPath::new("todo", "t.db")
}

fn ctx() -> ToolContext {
    ToolContext::new("/tmp")
}

async fn call(tool: &TodoTool, args: Value) -> Value {
    let out = tool.run(args, &ctx()).await.unwrap();
    let body: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(out.is_error, body.get("error").is_some(), "{body}");
    body
}

fn plan() -> Value {
    json!({"todos": [
        {"id": "1", "content": "read the failing test", "status": "completed"},
        {"id": "2", "content": "fix the parser", "status": "in_progress"},
        {"id": "3", "content": "run the suite", "status": "pending"},
    ]})
}

#[tokio::test]
async fn the_list_survives_a_restart() {
    let path = db();
    {
        let store = Arc::new(Mutex::new(Store::open(&path).unwrap()));
        store
            .lock()
            .unwrap()
            .create_session_with_id("s1", "m", "/w")
            .unwrap();
        let tool = TodoTool::new(store, "s1");
        let body = call(&tool, plan()).await;
        assert_eq!(body["revision"], 1);
        assert_eq!(body["summary"]["total"], 3);
    }

    // A new process: new store, new tool, same session.
    let store = Arc::new(Mutex::new(Store::open(&path).unwrap()));
    let tool = TodoTool::new(store.clone(), "s1");
    let body = call(&tool, json!({})).await;
    assert_eq!(body["revision"], 1);
    let todos = body["todos"].as_array().unwrap();
    assert_eq!(todos.len(), 3);
    assert_eq!(todos[1]["content"], "fix the parser");
    assert_eq!(todos[1]["status"], "in_progress");
    assert_eq!(
        body["summary"],
        json!({"total": 3, "pending": 1, "in_progress": 1, "completed": 1, "cancelled": 0})
    );

    // Another session has its own (empty) list.
    let other = TodoTool::new(store, "s2");
    let body = call(&other, json!({})).await;
    assert_eq!(body["todos"], json!([]));
    assert_eq!(body["revision"], 0);
}

#[tokio::test]
async fn merge_updates_by_id_adds_new_items_and_clear_empties() {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let tool = TodoTool::new(store, "s");
    call(&tool, plan()).await;

    // Update a status only (done is completed), add an item.
    let body = call(
        &tool,
        json!({"merge": true, "todos": [
            {"id": "2", "status": "done"},
            {"id": "3", "status": "in_progress"},
            {"id": "4", "content": "write the changelog"},
        ]}),
    )
    .await;
    let todos = body["todos"].as_array().unwrap();
    assert_eq!(todos.len(), 4);
    assert_eq!(todos[1]["status"], "completed");
    assert_eq!(todos[1]["content"], "fix the parser", "content kept");
    assert_eq!(todos[3]["status"], "pending");
    assert_eq!(body["revision"], 2);

    // The same write again changes nothing and keeps the revision.
    let again = call(
        &tool,
        json!({"merge": true, "todos": [{"id": "2", "status": "completed"}]}),
    )
    .await;
    assert_eq!(again["revision"], 2);

    // Cancel, then replace the whole list with an empty one: cleared.
    let body = call(
        &tool,
        json!({"merge": true, "todos": [{"id": "4", "status": "cancelled"}]}),
    )
    .await;
    assert_eq!(body["summary"]["cancelled"], 1);
    let body = call(&tool, json!({"todos": []})).await;
    assert_eq!(body["todos"], json!([]));
    assert_eq!(body["summary"]["total"], 0);
}

#[tokio::test]
async fn invalid_writes_leave_the_list_untouched() {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let tool = TodoTool::new(store, "s");
    call(&tool, plan()).await;

    let body = call(&tool, json!({"todos": [{"id": "9", "content": ""}]})).await;
    assert!(
        body["error"].as_str().unwrap().contains("content"),
        "{body}"
    );
    let body = call(
        &tool,
        json!({"merge": true, "todos": [{"id": "1", "status": "someday"}]}),
    )
    .await;
    assert!(body["error"].as_str().unwrap().contains("status"), "{body}");

    let body = call(&tool, json!({})).await;
    assert_eq!(body["summary"]["total"], 3);
    assert_eq!(body["revision"], 1);
}

#[tokio::test]
async fn subtasks_duplicates_and_order() {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let tool = TodoTool::new(store, "s");
    let body = call(
        &tool,
        json!({"todos": [
            {"id": "a", "content": "first draft", "status": "pending"},
            {"id": "b", "content": "later step", "status": "pending"},
            {"id": "a", "content": "first, revised", "status": "pending"},
        ]}),
    )
    .await;
    let todos = body["todos"].as_array().unwrap();
    assert_eq!(todos.len(), 2, "last duplicate wins: {body}");
    assert_eq!(todos[1]["content"], "first, revised");

    // A flat list lifts the in_progress item ahead of earlier pending ones.
    let body = call(
        &tool,
        json!({"todos": [
            {"id": "1", "content": "one", "status": "pending"},
            {"id": "2", "content": "two", "status": "in_progress"},
        ]}),
    )
    .await;
    assert_eq!(body["todos"][0]["id"], "2");

    // Parents: dangling and cyclic references are dropped.
    let body = call(
        &tool,
        json!({"todos": [
            {"id": "p", "content": "phase", "status": "pending"},
            {"id": "c", "content": "child", "status": "pending", "parent": "p"},
            {"id": "x", "content": "orphan", "status": "pending", "parent": "missing"},
            {"id": "y", "content": "loop one", "status": "pending", "parent": "z"},
            {"id": "z", "content": "loop two", "status": "pending", "parent": "y"},
        ]}),
    )
    .await;
    let todos = body["todos"].as_array().unwrap();
    assert_eq!(todos[1]["parent"], "p");
    assert!(todos[2].get("parent").is_none());
    assert!(
        todos[3].get("parent").is_none() || todos[4].get("parent").is_none(),
        "cycle broken: {body}"
    );
}

#[tokio::test]
async fn helpers_cannot_touch_the_conversation_list() {
    let store = Arc::new(Mutex::new(Store::in_memory().unwrap()));
    let tool = TodoTool::new(store, "s");
    call(&tool, plan()).await;
    let out = tool
        .run(json!({"todos": []}), &ctx().child())
        .await
        .unwrap();
    assert!(out.is_error);
    assert!(out.content.contains("main conversation"), "{}", out.content);
    let body = call(&tool, json!({})).await;
    assert_eq!(body["summary"]["total"], 3);
}
