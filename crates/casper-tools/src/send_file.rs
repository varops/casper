//! `send_file`: give the user a file in the chat — a chart the agent drew, a
//! report it wrote, a picture it made. Registered only where there is a chat
//! to send into (the gateways); the file goes out with the reply, a picture
//! as a picture, audio as audio, anything else as an attachment.
//!
//! The bytes leave the machine without the redaction text gets, so the tool
//! is stricter than `read_file`: only files inside the workspace, nothing
//! named like a key or credentials file, and no text file that carries what
//! looks like a key or token.

use casper_core::mime::{Family, describe};
use casper_core::{Attachment, Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde_json::json;

/// The largest file sent (the platforms take less for some kinds; the
/// gateway then says it could not be sent).
pub const MAX_SEND_BYTES: u64 = 50 * 1024 * 1024;

pub struct SendFile;

/// Names that hold keys, passwords or tokens, whatever is inside.
fn secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let ext = std::path::Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".env")
        || lower.starts_with("credentials")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_dsa")
        || lower.starts_with("id_ecdsa")
        || lower.starts_with("id_ed25519")
        || matches!(lower.as_str(), ".netrc" | ".pgpass" | ".npmrc" | ".pypirc")
        || matches!(
            ext,
            "pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "kdbx" | "gpg" | "asc"
        )
}

#[async_trait::async_trait]
impl Tool for SendFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "send_file".into(),
            description: "Send a file from the workspace to the user in this chat, with your \
                          reply: an image is shown as a picture, audio as an audio message, \
                          anything else as an attachment. Up to 50 MB. Write the file first \
                          (e.g. a chart or a report), then send it. Files that hold keys or \
                          tokens are refused."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "workspace-relative path of the file to send"
                    }
                },
                "required": ["path"]
            }),
            needs_approval: false,
        }
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let requested = crate::string_arg("send_file", &args, "path")?;
        // The workspace, whatever the reach: copy a file in to send it.
        let path = crate::resolve_in_workspace(&ctx.workspace, &requested)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if secret_name(&name) {
            return Ok(ToolOutput::error(format!(
                "{name} looks like a key or credentials file; it is not sent"
            )));
        }
        // What the read guard keeps from the file tools never leaves either,
        // even inside the workspace: Casper's own data (host mode), credential
        // folders (`~/.ssh` …), `.env` files, `protected_paths`.
        if let casper_core::Reach::Host { protected, .. } = &ctx.reach {
            let real = path.canonicalize().unwrap_or_else(|_| path.clone());
            let inside = |dir: &std::path::PathBuf| {
                path.starts_with(dir) || dir.canonicalize().is_ok_and(|dir| real.starts_with(dir))
            };
            if protected.iter().any(inside) {
                return Ok(ToolOutput::error(format!(
                    "{requested} is in Casper's own data folder; it is not sent"
                )));
            }
        }
        if let Some(why) = ctx.paths.read_block(&path) {
            return Ok(ToolOutput::error(format!("{why}; it is not sent")));
        }
        let meta = tokio::fs::metadata(&path)
            .await
            .map_err(|e| ToolError::Failed(format!("{requested}: {e}")))?;
        if !meta.is_file() {
            return Ok(ToolOutput::error(format!("{requested} is not a file")));
        }
        if meta.len() > MAX_SEND_BYTES {
            return Ok(ToolOutput::error(format!(
                "{requested} is {} MB; at most {} MB can be sent",
                meta.len() / (1024 * 1024),
                MAX_SEND_BYTES / (1024 * 1024)
            )));
        }
        if meta.len() == 0 {
            return Ok(ToolOutput::error(format!("{requested} is empty")));
        }
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| ToolError::Failed(format!("{requested}: {e}")))?;
        let (mime, family) = describe(&bytes);
        if family == Family::Text {
            let text = String::from_utf8_lossy(&bytes);
            if casper_core::redact(&text) != text {
                return Ok(ToolOutput::error(format!(
                    "{requested} contains what looks like a key or token; it is not sent"
                )));
            }
        }
        let shown = match family {
            Family::Image => "picture",
            Family::Audio => "audio",
            _ => "file",
        };
        Ok(ToolOutput::ok(format!(
            "{name} ({mime}, {} KB) will be sent as a {shown} with your reply.",
            bytes.len().div_ceil(1024)
        ))
        .with_attachment(Attachment {
            path,
            mime: mime.to_string(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(tag: &str) -> casper_testkit::TempDir {
        casper_testkit::TempDir::new(&format!("send-file-{tag}"))
    }

    async fn send(ws: &std::path::Path, path: &str) -> ToolOutput {
        SendFile
            .run(json!({"path": path}), &ToolContext::new(ws))
            .await
            .unwrap_or_else(|e| ToolOutput::error(e.to_string()))
    }

    #[tokio::test]
    async fn workspace_files_become_attachments_typed_by_their_bytes() {
        let ws = workspace("ok");
        std::fs::write(ws.join("chart.dat"), b"\x89PNG\r\n\x1a\nrest").unwrap();
        let out = send(&ws, "chart.dat").await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(out.attachments.len(), 1);
        assert_eq!(out.attachments[0].mime, "image/png");
        assert!(out.content.contains("picture"), "{}", out.content);

        std::fs::write(ws.join("notes.md"), "# Plan\n\nShip on Friday.\n").unwrap();
        let out = send(&ws, "notes.md").await;
        assert_eq!(out.attachments[0].mime, "text/plain");
    }

    #[tokio::test]
    async fn the_read_guard_and_caspers_home_hold_inside_the_workspace() {
        let ws = workspace("guarded");
        // A home folder that is the workspace: its credential folders and
        // Casper's own data stay in, ordinary files go.
        std::fs::create_dir_all(ws.join(".ssh")).unwrap();
        std::fs::write(ws.join(".ssh/authorized_keys"), "ssh-ed25519 AAAA me\n").unwrap();
        std::fs::create_dir_all(ws.join(".casper")).unwrap();
        std::fs::write(ws.join(".casper/state.txt"), "notes\n").unwrap();
        std::fs::write(ws.join(".envrc"), "export A=1\n").unwrap();
        std::fs::write(ws.join("report.md"), "# Report\n").unwrap();
        let ctx = ToolContext::new(&ws)
            .with_reach(casper_core::Reach::Host {
                protected: vec![ws.join(".casper")],
                readable: Vec::new(),
            })
            .with_paths(casper_approval::PathGuard::for_home(&ws));
        for path in [".ssh/authorized_keys", ".casper/state.txt", ".envrc"] {
            let out = SendFile
                .run(json!({ "path": path }), &ctx)
                .await
                .unwrap_or_else(|e| ToolOutput::error(e.to_string()));
            assert!(out.is_error, "{path} was accepted: {}", out.content);
            assert!(out.attachments.is_empty());
        }
        let out = SendFile
            .run(json!({ "path": "report.md" }), &ctx)
            .await
            .unwrap();
        assert!(!out.is_error, "{}", out.content);
    }

    #[tokio::test]
    async fn secrets_and_paths_outside_the_workspace_are_refused() {
        let ws = workspace("refused");
        std::fs::write(ws.join(".env"), "A=1\n").unwrap();
        std::fs::write(ws.join("server.pem"), "x").unwrap();
        std::fs::write(
            ws.join("config.txt"),
            format!("token = sk-{}\\n", "synthetic-fixture-".repeat(3)),
        )
        .unwrap();
        std::fs::write(ws.join("empty.txt"), "").unwrap();
        for path in [
            ".env",
            "server.pem",
            "config.txt",
            "empty.txt",
            "../outside.txt",
            "/etc/hostname",
        ] {
            let out = send(&ws, path).await;
            assert!(out.is_error, "{path} was accepted: {}", out.content);
            assert!(out.attachments.is_empty());
        }
    }
}
