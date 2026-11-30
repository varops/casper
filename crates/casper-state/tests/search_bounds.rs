//! `session_search` within time bounds and without sessions already seen.

use casper_core::{Message, Tool, ToolContext};
use casper_state::{SearchFilter, SearchScope, SessionSearchTool, Store, time_bound};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn store_with_two_sessions() -> (Store, String, String) {
    let store = Store::in_memory().unwrap();
    let a = store.create_session("m", "/w").unwrap();
    let b = store.create_session("m", "/w").unwrap();
    for (s, text) in [
        (&a, "the pelican deploy plan"),
        (&b, "pelican deploy again"),
    ] {
        store.append(s, &Message::user(text)).unwrap();
        store
            .append(s, &Message::assistant("noted", Vec::new()))
            .unwrap();
    }
    (store, a, b)
}

#[test]
fn time_bounds_parse_dates_times_and_durations() {
    let now = chrono::DateTime::parse_from_rfc3339("2026-11-23T12:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    assert_eq!(
        time_bound("2026-11-01", now).unwrap(),
        "2026-11-01T00:00:00+00:00"
    );
    assert_eq!(
        time_bound("2026-11-01T10:30", now).unwrap(),
        "2026-11-01T10:30:00+00:00"
    );
    assert_eq!(
        time_bound("2026-11-01T10:30:00+02:00", now).unwrap(),
        "2026-11-01T08:30:00+00:00"
    );
    assert_eq!(time_bound("7d", now).unwrap(), "2026-11-16T12:00:00+00:00");
    assert_eq!(time_bound("24h", now).unwrap(), "2026-11-22T12:00:00+00:00");
    assert_eq!(time_bound("2w", now).unwrap(), "2026-11-09T12:00:00+00:00");
    assert_eq!(time_bound("30m", now).unwrap(), "2026-11-23T11:30:00+00:00");
    assert!(time_bound("last tuesday", now).is_err());
}

#[test]
fn the_store_filters_by_time_and_session() {
    let (store, a, b) = store_with_two_sessions();
    let scope = SearchScope {
        limit: 10,
        ..Default::default()
    };
    let all = store.search("pelican", &scope).unwrap();
    assert_eq!(all.len(), 2);
    let now = chrono::Utc::now();
    let recent = SearchFilter {
        after: Some(time_bound("1d", now).unwrap()),
        ..Default::default()
    };
    assert_eq!(
        store
            .search_filtered("pelican", &scope, &recent)
            .unwrap()
            .len(),
        2
    );
    let old = SearchFilter {
        before: Some(time_bound("1d", now).unwrap()),
        ..Default::default()
    };
    assert!(
        store
            .search_filtered("pelican", &scope, &old)
            .unwrap()
            .is_empty()
    );
    let future = SearchFilter {
        after: Some("2999-01-01T00:00:00+00:00".into()),
        ..Default::default()
    };
    assert!(
        store
            .search_filtered("pelican", &scope, &future)
            .unwrap()
            .is_empty()
    );
    let without_a = SearchFilter {
        exclude: vec![a.clone()],
        ..Default::default()
    };
    let hits = store
        .search_filtered("pelican", &scope, &without_a)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].session_id, b);
}

#[tokio::test]
async fn the_tool_takes_after_before_and_exclude_sessions() {
    let (store, a, b) = store_with_two_sessions();
    let current = store.create_session("m", "/w").unwrap();
    let tool = SessionSearchTool::new(Arc::new(Mutex::new(store)), current);
    let ctx = ToolContext::new("/tmp");
    let run = |args: Value| {
        let tool = &tool;
        let ctx = &ctx;
        async move {
            let out = tool.run(args, ctx).await.unwrap();
            serde_json::from_str::<Value>(&out.content).unwrap()
        }
    };
    let v = run(json!({"query": "pelican", "exclude_sessions": [a]})).await;
    assert_eq!(v["count"], 1, "{v}");
    assert_eq!(v["results"][0]["session_id"], json!(b));
    let v = run(json!({"query": "pelican", "after": "7d"})).await;
    assert_eq!(v["count"], 2, "{v}");
    let v = run(json!({"query": "pelican", "before": "2000-01-01"})).await;
    assert_eq!(v["count"], 0, "{v}");
    let v = run(json!({"query": "pelican", "after": "soon"})).await;
    assert!(v["error"].as_str().unwrap().contains("after"), "{v}");
}
