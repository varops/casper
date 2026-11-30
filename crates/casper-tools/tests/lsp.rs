//! Diagnostics after edits, against a fake language server: a small bash
//! script speaking LSP over stdio (Content-Length frames) that reports an
//! error on every line containing BAD and a warning on every TODO.
// The fake server needs bash 4 (`read -N`); macOS ships bash 3.2.
#![cfg(target_os = "linux")]

use casper_core::{Tool, ToolContext};
use casper_tools::lsp::{Diagnosed, LspManager, LspSettings};
use casper_tools::{EditFile, WriteFile};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const FAKE_LSP: &str = r#"#!/bin/bash
export LC_ALL=C
log="$(dirname "$0")/lsp-calls.log"
send() { printf 'Content-Length: %d\r\n\r\n%s' "${#1}" "$1"; }
while true; do
  len=""
  while IFS= read -r line; do
    line="${line%$'\r'}"
    [ -z "$line" ] && break
    case "$line" in Content-Length:*) len="${line#Content-Length: }";; esac
  done
  [ -z "$len" ] && exit 0
  IFS= read -r -N "$len" body || exit 0
  method=""; id=""; uri=""; version="null"
  [[ $body =~ \"method\":\"([^\"]+)\" ]] && method="${BASH_REMATCH[1]}"
  [[ $body =~ \"id\":([0-9]+) ]] && id="${BASH_REMATCH[1]}"
  [[ $body =~ \"uri\":\"([^\"]+)\" ]] && uri="${BASH_REMATCH[1]}"
  [[ $body =~ \"version\":([0-9]+) ]] && version="${BASH_REMATCH[1]}"
  echo "$method $uri $version" >> "$log"
  case "$method" in
    initialize) send "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"capabilities\":{\"textDocumentSync\":1},\"serverInfo\":{\"name\":\"fake-lsp\",\"version\":\"0.1\"}}}";;
    textDocument/didOpen|textDocument/didChange)
      diags=""
      if [[ $body == *BAD* ]]; then
        diags="{\"range\":{\"start\":{\"line\":0,\"character\":3},\"end\":{\"line\":0,\"character\":6}},\"severity\":1,\"code\":\"E1\",\"message\":\"BAD is not allowed\",\"source\":\"fake\"}"
      fi
      if [[ $body == *TODO* ]]; then
        w="{\"range\":{\"start\":{\"line\":1,\"character\":0},\"end\":{\"line\":1,\"character\":4}},\"severity\":2,\"message\":\"a TODO is left\"}"
        diags="${diags:+$diags,}$w"
      fi
      send "{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{\"uri\":\"$uri\",\"version\":$version,\"diagnostics\":[$diags]}}";;
    shutdown) send "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":null}";;
    exit) exit 0;;
  esac
done
"#;

fn setup(tag: &str) -> (casper_testkit::TempDir, PathBuf, PathBuf) {
    let root = casper_testkit::TempDir::new(&format!("lsp-{tag}"));
    let ws = root.join("ws");
    let bin = root.join("bin");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    casper_testkit::write_executable(&bin.join("fake-lsp"), FAKE_LSP);
    let ws = ws.canonicalize().unwrap();
    (root, ws, bin)
}

fn settings(bin: &Path, rust: Option<Vec<String>>) -> Arc<LspSettings> {
    let mut s = LspSettings {
        wait: Duration::from_secs(5),
        log: Some(bin.join("failures.log")),
        ..Default::default()
    };
    s.servers.insert("rust".into(), rust);
    Arc::new(s)
}

fn calls(bin: &Path) -> String {
    std::fs::read_to_string(bin.join("lsp-calls.log")).unwrap_or_default()
}

#[tokio::test]
async fn errors_and_warnings_follow_the_write_and_the_server_is_reused() {
    let (_root, ws, bin) = setup("diag");
    let server = vec![bin.join("fake-lsp").display().to_string()];
    let s = settings(&bin, Some(server));
    let write = Diagnosed::new(WriteFile, s.clone());
    let ctx = ToolContext::new(&ws);
    let out = write
        .run(
            json!({"path": "main.rs", "content": "fn BAD() {}\n// TODO\n"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(out.content.starts_with("wrote"), "{}", out.content);
    assert!(
        out.content
            .contains("Diagnostics from fake-lsp for main.rs (1 error(s), 1 warning(s))"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("error 1:4 BAD is not allowed [E1]"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("warning 2:1 a TODO is left"),
        "{}",
        out.content
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("main.rs")).unwrap(),
        "fn BAD() {}\n// TODO\n"
    );

    // The fix: same server, the document changes, nothing to report.
    let edit = Diagnosed::new(EditFile, s.clone());
    let out = edit
        .run(
            json!({"path": "main.rs", "old": "BAD", "new": "good"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(
        !out.content.contains("BAD is not allowed"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("(0 error(s), 1 warning(s))"),
        "{}",
        out.content
    );
    let log = calls(&bin);
    assert_eq!(log.matches("initialize ").count(), 1, "{log}");
    assert!(
        log.contains("textDocument/didOpen") && log.contains("textDocument/didChange"),
        "{log}"
    );

    // Files without a server are left alone.
    let out = write
        .run(json!({"path": "notes.txt", "content": "BAD\n"}), &ctx)
        .await
        .unwrap();
    assert!(!out.content.contains("Diagnostics"), "{}", out.content);
}

#[tokio::test]
async fn a_missing_or_broken_server_never_gets_in_the_way() {
    let (_root, ws, bin) = setup("broken");
    let s = settings(&bin, Some(vec!["/nonexistent/language-server".into()]));
    let write = Diagnosed::new(WriteFile, s);
    let ctx = ToolContext::new(&ws);
    let out = write
        .run(json!({"path": "main.rs", "content": "BAD\n"}), &ctx)
        .await
        .unwrap();
    assert!(!out.is_error);
    assert!(out.content.starts_with("wrote") && !out.content.contains("Diagnostics"));
    assert!(ws.join("main.rs").exists());
    let failures = std::fs::read_to_string(bin.join("failures.log")).unwrap();
    assert!(failures.contains("not installed"), "{failures}");

    // A server that never answers: the write returns within the wait.
    casper_testkit::write_executable(&bin.join("mute"), "#!/bin/sh\nsleep 60\n");
    let mut quick = LspSettings {
        wait: Duration::from_millis(500),
        ..Default::default()
    };
    quick.servers.insert(
        "rust".into(),
        Some(vec![bin.join("mute").display().to_string()]),
    );
    let write = Diagnosed::new(WriteFile, Arc::new(quick));
    let started = std::time::Instant::now();
    let out = write
        .run(json!({"path": "other.rs", "content": "x\n"}), &ctx)
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(out.content.starts_with("wrote"));
}

#[tokio::test]
async fn idle_servers_are_shut_down_politely() {
    let (_root, ws, bin) = setup("idle");
    let manager = LspManager::default();
    let s = settings(&bin, Some(vec![bin.join("fake-lsp").display().to_string()]));
    std::fs::write(ws.join("a.rs"), "BAD\n").unwrap();
    let text = manager.diagnose(&ws, &ws.join("a.rs"), &s).await.unwrap();
    assert!(text.contains("BAD is not allowed"));
    assert_eq!(manager.running().len(), 1);
    assert_eq!(manager.reap(Duration::from_secs(3600)).await, 0);
    assert_eq!(manager.reap(Duration::ZERO).await, 1);
    assert!(manager.running().is_empty());
    let log = calls(&bin);
    assert!(log.contains("shutdown") && log.contains("exit"), "{log}");
}

#[tokio::test]
async fn probe_reports_the_server() {
    let (_root, ws, bin) = setup("probe");
    let name = casper_tools::lsp::probe(vec![bin.join("fake-lsp").display().to_string()], &ws)
        .await
        .unwrap();
    assert_eq!(name, "fake-lsp");
    assert!(
        casper_tools::lsp::probe(vec!["/nonexistent/x".into()], &ws)
            .await
            .is_err()
    );
}
