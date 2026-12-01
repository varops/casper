//! The local MCP server through the real CLI: JSON-RPC handshake, tool
//! listing, read-only tool calls, notifications, and protocol errors.
use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_casper"))
        .arg("--config")
        .arg(dir.join("config.yaml"))
        .arg("--state")
        .arg(dir.join("state"))
        .arg("--json")
        .args(args)
        .output()
        .unwrap()
}

struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Mcp {
    fn spawn(dir: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_casper"))
            .arg("--config")
            .arg(dir.join("config.yaml"))
            .arg("--state")
            .arg(dir.join("state"))
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send(&mut self, message: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(message.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn receive(&mut self) -> Value {
        let mut line = String::new();
        assert!(
            self.stdout.read_line(&mut line).unwrap() > 0,
            "server closed stdout"
        );
        serde_json::from_str(&line).unwrap()
    }

    fn rpc(&mut self, message: &str) -> Value {
        self.send(message);
        self.receive()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn handshake_tools_and_protocol_errors() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("config.yaml"), "").unwrap();
    // mcp is read-only: create state first with a command that opens it.
    assert!(
        run(dir.path(), &["webhooks", "--retry-failed"])
            .status
            .success()
    );
    let mut mcp = Mcp::spawn(dir.path());

    let response = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#,
    );
    assert_eq!(response["id"], 1);
    assert_eq!(response["result"]["serverInfo"]["name"], "casper");
    assert!(response["result"]["capabilities"]["tools"].is_object());

    let response = mcp.rpc(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let tools = response["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    assert!(
        tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true)
    );

    // Notifications produce no output; the next reply must be the ping's.
    mcp.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    mcp.send(r#"{"jsonrpc":"2.0","method":"bogus/notification"}"#);
    let response = mcp.rpc(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#);
    assert_eq!(response["id"], 3);
    assert_eq!(response["result"], serde_json::json!({}));

    // Empty state still answers every tool without error.
    let response = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"casper_status","arguments":{}}}"#,
    );
    let result = &response["result"];
    assert_eq!(result["isError"], false);
    let text = result["content"][0]["text"].as_str().unwrap();
    let status: Value = serde_json::from_str(text).unwrap();
    assert_eq!(status["active_incidents"], 0);

    let response = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"casper_shell","arguments":{}}}"#,
    );
    assert_eq!(response["result"]["isError"], true);

    // Unknown method, parse error, and oversized message are JSON-RPC errors.
    let response = mcp.rpc(r#"{"jsonrpc":"2.0","id":6,"method":"resources/read"}"#);
    assert_eq!(response["error"]["code"], -32601);
    let response = mcp.rpc("this is not json");
    assert_eq!(response["error"]["code"], -32700);
    let oversized = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"ping","padding":"{}"}}"#,
        "x".repeat(70000)
    );
    let response = mcp.rpc(&oversized);
    assert_eq!(response["error"]["message"], "message too large");

    // The server stays usable after errors and exits when stdin closes.
    let response = mcp.rpc(r#"{"jsonrpc":"2.0","id":8,"method":"ping"}"#);
    assert_eq!(response["id"], 8);
    drop(mcp.stdin.take());
    assert!(mcp.child.wait().unwrap().success());
}

#[cfg(target_os = "linux")]
#[test]
fn tools_serve_live_incident_evidence() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("config.yaml"),
        "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 0\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\n",
    )
    .unwrap();
    assert!(
        run(dir.path(), &["start", "--iterations", "3"])
            .status
            .success()
    );
    let mut mcp = Mcp::spawn(dir.path());
    let response = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"casper_incidents","arguments":{}}}"#,
    );
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    let incidents: Value = serde_json::from_str(text).unwrap();
    assert_eq!(incidents.as_array().unwrap().len(), 1);
    assert_eq!(incidents[0]["metric"], "memory");
    let id = incidents[0]["id"].as_str().unwrap();
    let message = serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"casper_incidents","arguments":{"id":id}}})
    .to_string();
    let response = mcp.rpc(&message);
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(text).unwrap()[0]["id"], id);
    let response = mcp.rpc(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"casper_history","arguments":{"limit":5}}}"#,
    );
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    let history: Value = serde_json::from_str(text).unwrap();
    assert!(
        history
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["event"] == "incident.detected")
    );
}
