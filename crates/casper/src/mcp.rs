//! Local MCP (Model Context Protocol) server over stdio. Read-only tools
//! over retained state, for MCP clients launched on the same host with the
//! invoking identity's permissions. No network listener, no mutation.
//!
//! Protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout, one message per
//! line. Implements initialize, ping, tools/list, and tools/call.
use crate::store::Store;
use anyhow::Result;
use serde_json::{Value, json};
use std::io::{BufRead, Write};

const PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_LINE: usize = 65536;

fn text_result(value: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_default()}],
        "isError": false,
    })
}

fn error_result(message: &str) -> Value {
    json!({
        "content": [{"type": "text", "text": message}],
        "isError": true,
    })
}

fn tools() -> Value {
    let read_only = json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false});
    json!([
        {
            "name": "casper_status",
            "description": "Current health: freshness of the latest sample, active incident count, and latest vitals with coverage warnings.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": read_only,
        },
        {
            "name": "casper_inventory",
            "description": "Latest host discovery: OS, CPU, memory, processes, services, containers, and network as last retained.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
            "annotations": read_only,
        },
        {
            "name": "casper_incidents",
            "description": "Incidents with lifecycle status and evidence. Optionally one exact incident ID.",
            "inputSchema": {
                "type": "object",
                "properties": {"id": {"type": "string", "description": "Exact incident ID (inc_...)"}},
                "additionalProperties": false,
            },
            "annotations": read_only,
        },
        {
            "name": "casper_history",
            "description": "Recent significant operational transitions (newest first).",
            "inputSchema": {
                "type": "object",
                "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 50}},
                "additionalProperties": false,
            },
            "annotations": read_only,
        },
        {
            "name": "casper_logs",
            "description": "Retained, best-effort redacted journal and application-file evidence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 50},
                    "errors_only": {"type": "boolean", "default": false},
                },
                "additionalProperties": false,
            },
            "annotations": read_only,
        },
        {
            "name": "casper_investigations",
            "description": "Persisted AI investigation jobs and their structured diagnoses. Optionally one exact investigation ID.",
            "inputSchema": {
                "type": "object",
                "properties": {"id": {"type": "string", "description": "Exact investigation ID (inv_...)"}},
                "additionalProperties": false,
            },
            "annotations": read_only,
        },
    ])
}

fn call(store: &Store, name: &str, arguments: &Value) -> Value {
    if !arguments.is_object() {
        return error_result("arguments must be an object");
    }
    let limit = |default: usize| -> Result<usize, String> {
        match arguments.get("limit") {
            None => Ok(default),
            Some(value) => {
                let Some(limit) = value.as_u64() else {
                    return Err("limit must be a positive integer".into());
                };
                if !(1..=1000).contains(&limit) {
                    return Err("limit must be between 1 and 1000".into());
                }
                Ok(limit as usize)
            }
        }
    };
    let id = || arguments.get("id").and_then(Value::as_str);
    let result = match name {
        "casper_status" => store.latest().map(|sample| {
            let incidents = store.grouped_incidents().unwrap_or_default();
            json!({
                "sample": sample,
                "active_incidents": incidents.iter().filter(|i| i.status != "resolved").count(),
                "incidents_open": incidents.into_iter().filter(|i| i.status != "resolved").collect::<Vec<_>>(),
            })
        }),
        "casper_inventory" => store.inventory().map(|i| json!(i)),
        "casper_incidents" => {
            if let Some(id) = id() {
                store.incidents(Some(id)).map(|i| json!(i))
            } else {
                store.grouped_incidents().map(|i| json!(i))
            }
        }
        "casper_history" => match limit(50) {
            Ok(limit) => store.activity(limit).map(|a| json!(a)),
            Err(message) => return error_result(&message),
        },
        "casper_logs" => match limit(50) {
            Ok(limit) => {
                let errors_only = arguments
                    .get("errors_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                store.logs(limit, errors_only).map(|l| json!(l))
            }
            Err(message) => return error_result(&message),
        },
        "casper_investigations" => match id() {
            Some(id) => store.investigations(Some(id), 1).map(|i| json!(i)),
            None => store.investigations(None, 50).map(|i| json!(i)),
        },
        _ => return error_result("unknown tool"),
    };
    match result {
        Ok(value) => text_result(value),
        Err(error) => error_result(&format!("read failed: {error:#}")),
    }
}

fn reply(id: &Value, result: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

fn reply_error(id: &Value, code: i64, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

/// One message in, an optional reply out (notifications get none).
pub fn handle(store: &Store, message: &Value) -> Option<String> {
    let id = message.get("id");
    let method = message.get("method").and_then(Value::as_str);
    let Some(method) = method else {
        return Some(reply_error(
            id.unwrap_or(&Value::Null),
            -32600,
            "invalid request: missing method",
        ));
    };
    // JSON-RPC notifications never receive a response, even on errors.
    let id = id?;
    let result = match method {
        "initialize" => reply(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "casper", "version": env!("CARGO_PKG_VERSION")},
            }),
        ),
        "ping" => reply(id, json!({})),
        "tools/list" => reply(id, json!({"tools": tools()})),
        "tools/call" => {
            let params = message.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
            reply(id, call(store, name, &arguments))
        }
        "resources/list" => reply(id, json!({"resources": []})),
        "prompts/list" => reply(id, json!({"prompts": []})),
        _ => reply_error(id, -32601, "method not found"),
    };
    Some(result)
}

/// Serve MCP over stdio until the client closes stdin.
pub fn serve(state: &std::path::Path) -> Result<()> {
    let store = Store::read_only(state)?;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.len() > MAX_LINE {
            writeln!(
                out,
                "{}",
                reply_error(&Value::Null, -32600, "message too large")
            )?;
            out.flush()?;
            continue;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(line) {
            Ok(message) => message,
            Err(_) => {
                writeln!(out, "{}", reply_error(&Value::Null, -32700, "parse error"))?;
                out.flush()?;
                continue;
            }
        };
        if let Some(response) = handle(&store, &message) {
            writeln!(out, "{response}")?;
            out.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn setup() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut store = Store::open(&path).unwrap();
        let config = Config::parse(
            "monitoring:\n  interval: 1s\n  thresholds:\n    cpu: 100\n    memory: 0\n    disk: 100\n    inodes: 100\nservices:\n  enabled: false\njournal:\n  enabled: false\n",
        )
        .unwrap();
        let sample = crate::collect::Sample {
            timestamp: chrono::Utc::now().timestamp(),
            metrics: [("memory".to_string(), 50.0)].into_iter().collect(),
            capacity: crate::collect::Capacity::default(),
            warnings: Vec::new(),
            services: None,
            boot_id: None,
            network: None,
            containers: None,
            dependencies: None,
        };
        store.record(&sample, &config).unwrap();
        let mut second = sample.clone();
        second.timestamp += 1;
        store.record(&second, &config).unwrap();
        drop(store);
        (dir, Store::open(&path).unwrap())
    }

    fn call_tool(store: &Store, name: &str, arguments: Value) -> Value {
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}});
        let response = handle(store, &message).unwrap();
        let response: Value = serde_json::from_str(&response).unwrap();
        response["result"].clone()
    }

    #[test]
    fn handshake_and_tool_listing() {
        let (_dir, store) = setup();
        let response = handle(&store, &json!({"jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}))
            .unwrap();
        let response: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(response["result"]["serverInfo"]["name"], "casper");
        let response = handle(
            &store,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .unwrap();
        let tools: Value = serde_json::from_str(&response).unwrap();
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 6);
        assert!(names.contains(&"casper_incidents"));
        // Notifications get no response, even unknown ones.
        assert!(
            handle(
                &store,
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            )
            .is_none()
        );
        assert!(handle(&store, &json!({"jsonrpc":"2.0","method":"bogus/method"})).is_none());
        // Unknown request methods get -32601.
        let response = handle(
            &store,
            &json!({"jsonrpc":"2.0","id":9,"method":"bogus/method"}),
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&response).unwrap()["error"]["code"],
            -32601
        );
    }

    #[test]
    fn tools_read_retained_state_and_validate_arguments() {
        let (_dir, store) = setup();
        let result = call_tool(&store, "casper_status", json!({}));
        assert_eq!(result["isError"], false);
        let text = result["content"][0]["text"].as_str().unwrap();
        let value: Value = serde_json::from_str(text).unwrap();
        assert_eq!(value["active_incidents"], 1);
        let result = call_tool(&store, "casper_incidents", json!({}));
        let text = result["content"][0]["text"].as_str().unwrap();
        let incidents: Value = serde_json::from_str(text).unwrap();
        assert_eq!(incidents[0]["metric"], "memory");
        let id = incidents[0]["id"].as_str().unwrap().to_string();
        let result = call_tool(&store, "casper_incidents", json!({"id": id}));
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(text).unwrap()[0]["id"],
            incidents[0]["id"]
        );
        let result = call_tool(&store, "casper_history", json!({"limit": 0}));
        assert_eq!(result["isError"], true);
        let result = call_tool(&store, "casper_history", json!({"limit": "plenty"}));
        assert_eq!(result["isError"], true);
        let result = call_tool(&store, "nope", json!({}));
        assert_eq!(result["isError"], true);
        let result = call_tool(&store, "casper_incidents", json!("not-an-object"));
        assert_eq!(result["isError"], true);
    }
}
