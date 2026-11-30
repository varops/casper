use crate::checkpoint::CheckpointStore;
use crate::{schema, spec, string_arg};
use async_trait::async_trait;
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde_json::json;

pub struct CheckpointTool {
    store: CheckpointStore,
}

impl CheckpointTool {
    pub fn new(store: CheckpointStore) -> Self {
        Self { store }
    }
}

#[async_trait]
impl Tool for CheckpointTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "checkpoint",
            "Snapshot or restore workspace files. Restore verifies hashes first and refuses a corrupt checkpoint whole. \
             Automatic checkpoints (auto-…) hold the files changed in one turn, as they were before it; \
             restoring one puts them back (and saves the current state first). For automatic checkpoints, \
             `files` restores only those files, and `ids` restores several in the order given (newest first).",
            schema(
                json!({
                    "action": {"type": "string", "enum": ["list", "create", "restore"]},
                    "id": {"type": "string", "description": "checkpoint name"},
                    "files": {"type": "array", "items": {"type": "string"}, "description": "automatic checkpoints: only these files (paths as listed, or relative to the workspace)"},
                    "ids": {"type": "array", "items": {"type": "string"}, "description": "automatic checkpoints: restore each of these, in this order (newest first)"}
                }),
                &["action"],
            ),
            true,
        )
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let action = string_arg("checkpoint", &args, "action")?;
        match action.as_str() {
            "list" => {
                let infos = self.store.recent(usize::MAX)?;
                let ids = self.store.list()?;
                Ok(ToolOutput::ok(if ids.is_empty() {
                    "(none)".to_string()
                } else if infos.len() == ids.len() {
                    let workspace = ctx
                        .workspace
                        .canonicalize()
                        .unwrap_or_else(|_| ctx.workspace.clone());
                    infos
                        .iter()
                        .map(|i| i.line(&workspace))
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    ids.join("\n")
                }))
            }
            // Several automatic checkpoints, newest first: every turn since
            // the oldest of them taken back, as one approved call.
            "restore" if args.get("ids").is_some_and(|v| v.is_array()) => {
                let ids: Vec<String> = args["ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                if ids.is_empty() {
                    return Err(ToolError::InvalidArgs {
                        tool: "checkpoint".into(),
                        message: "`ids` is empty".into(),
                    });
                }
                if let Some(manual) = ids.iter().find(|id| !self.store.is_auto(id)) {
                    return Err(ToolError::InvalidArgs {
                        tool: "checkpoint".into(),
                        message: format!("'{manual}' is not an automatic checkpoint"),
                    });
                }
                let mut done = Vec::new();
                for id in &ids {
                    let report = self.store.restore_auto(id, &|p: &std::path::Path| {
                        crate::resolve_for(ctx, &p.display().to_string())
                    })?;
                    done.push(report.describe(id));
                }
                Ok(ToolOutput::ok(done.join("\n")))
            }
            "restore" if self.store.is_auto(args["id"].as_str().unwrap_or_default()) => {
                let id = string_arg("checkpoint", &args, "id")?;
                let only: Vec<String> = args
                    .get("files")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                let report = self.store.restore_auto_only(
                    &id,
                    &|p: &std::path::Path| crate::resolve_for(ctx, &p.display().to_string()),
                    &only,
                )?;
                Ok(ToolOutput::ok(report.describe(&id)))
            }
            "create" => {
                let id = string_arg("checkpoint", &args, "id")?;
                let n = self.store.create(&id, &ctx.workspace)?;
                Ok(ToolOutput::ok(format!(
                    "checkpoint '{id}' created ({n} files)"
                )))
            }
            "restore" => {
                let id = string_arg("checkpoint", &args, "id")?;
                let n = self.store.restore(&id, &ctx.workspace)?;
                Ok(ToolOutput::ok(format!("restored {n} files from '{id}'")))
            }
            other => Err(ToolError::InvalidArgs {
                tool: "checkpoint".into(),
                message: format!("unknown action '{other}'"),
            }),
        }
    }
}
