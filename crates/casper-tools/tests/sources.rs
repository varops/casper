use casper_core::Tool;
use casper_tools::sources::{Source, SourceConfig, SourceQueryTool, Sources};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn serve_once(response: &'static [u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(response).await;
            let _ = socket.flush().await;
        }
    });
    format!("http://{addr}")
}

fn sources_with(base_url: &str, allow: &[&str]) -> Arc<Sources> {
    let mut config = SourceConfig::default();
    config.sources.insert(
        "billing".into(),
        Source {
            base_url: base_url.into(),
            allow: allow.iter().map(|s| s.to_string()).collect(),
        },
    );
    Arc::new(Sources::new(config))
}

#[tokio::test]
async fn returns_the_record() {
    let url = serve_once(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n\
          {\"owner\":\"platform\",\"changed_at\":\"2026-01-02\"}",
    )
    .await;
    let sources = sources_with(&url, &["/schema/"]);
    let body = sources
        .query("billing", "/schema/billing/owner")
        .await
        .unwrap();
    assert!(body.contains("platform"));
}

#[tokio::test]
async fn missing_record_is_distinct_from_unavailable() {
    let url = serve_once(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
    let sources = sources_with(&url, &["/schema/"]);
    let err = sources
        .query("billing", "/schema/billing/nope")
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("no record"), "{text}");
    assert!(!text.contains("unavailable"), "{text}");
}

#[tokio::test]
async fn dead_source_is_unavailable() {
    // Bind and drop the listener so the port is closed.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let sources = sources_with(&format!("http://127.0.0.1:{port}"), &["/schema/"]);
    let err = sources
        .query("billing", "/schema/billing/owner")
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("unavailable"), "{text}");
    assert!(!text.contains("no record"), "{text}");
}

#[tokio::test]
async fn server_error_is_unavailable() {
    let url = serve_once(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").await;
    let sources = sources_with(&url, &["/schema/"]);
    let err = sources
        .query("billing", "/schema/billing/owner")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("unavailable"), "{err}");
}

#[tokio::test]
async fn allowlist_and_unknown_source_are_refused() {
    let sources = sources_with("http://127.0.0.1:9", &["/schema/"]);
    let err = sources.query("billing", "/secrets").await.unwrap_err();
    assert!(err.to_string().contains("allowlist"), "{err}");

    let err = sources.query("nope", "/schema/x").await.unwrap_err();
    assert!(err.to_string().contains("not configured"), "{err}");
}

#[tokio::test]
async fn traversal_is_refused_before_any_request() {
    let sources = sources_with("http://127.0.0.1:9", &[]);
    let err = sources
        .query("billing", "/schema/../etc/passwd")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("must not contain"), "{err}");
}

#[tokio::test]
async fn tool_reports_errors_as_tool_output() {
    let url = serve_once(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
    let tool = SourceQueryTool::new(sources_with(&url, &["/schema/"]));
    let ctx = casper_core::ToolContext::new(std::env::current_dir().unwrap());
    let out = tool
        .run(
            serde_json::json!({"source":"billing","path":"/schema/x"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(out.is_error);
    assert!(out.content.contains("no record"));
}
