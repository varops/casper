use crate::{content, has_git_component, resolve_for, schema, spec, string_arg, u64_arg};
use async_trait::async_trait;
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde_json::json;

const DEFAULT_LIMIT: u64 = 2000;
const MAX_BYTES: usize = 256 * 1024;
/// Lines of the diff `edit_file` returns.
const DIFF_MAX_LINES: usize = 40;

fn truncate(text: String) -> String {
    if text.len() <= MAX_BYTES {
        return text;
    }
    let cut = MAX_BYTES;
    let mut end = cut;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n… [truncated at {} bytes of {}; narrow the request]",
        &text[..end],
        cut,
        text.len()
    )
}

pub struct ReadFile;

#[async_trait]
impl Tool for ReadFile {
    fn spec(&self) -> ToolSpec {
        spec(
            "read_file",
            "Read a UTF-8 file. Relative paths are in the workspace. Returns at most 2000 lines. \
             An image file (PNG, JPEG, WebP, GIF) is shown to you as an image when the model can see images. \
             PDF, Word (docx), PowerPoint (pptx), Excel (xlsx) and OpenDocument files are read as their text.",
            schema(
                json!({
                    "path": {"type": "string", "description": "workspace-relative or absolute path inside the workspace"},
                    "offset": {"type": "integer", "description": "1-based first line"},
                    "limit": {"type": "integer", "description": "max lines (default 2000)"}
                }),
                &["path"],
            ),
            false,
        )
    }

    /// Only reads: runs alongside other reads of the same reply.
    fn parallel_safe(&self, _args: &serde_json::Value) -> bool {
        true
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let path = string_arg("read_file", &args, "path")?;
        let resolved = match crate::resolve_for_read(ctx, &path) {
            Ok(resolved) => resolved,
            Err(ToolError::Failed(why)) if why.starts_with("parent directory does not exist") => {
                return Err(ToolError::Failed(format!(
                    "{why}{}",
                    crate::suggest::nearby(ctx, &path)
                )));
            }
            Err(e) => return Err(e),
        };
        crate::check_readable(ctx, &resolved)?;
        let offset = u64_arg(&args, "offset").unwrap_or(1).max(1);
        let limit = u64_arg(&args, "limit").unwrap_or(DEFAULT_LIMIT).max(1);

        let target = resolved.clone();
        let bytes = crate::files::Fs::of(ctx)
            .blocking(move |fs| fs.read(&target, crate::files::READ_MAX_BYTES))
            .await
            .map_err(|e| {
                let hint = if e.kind() == std::io::ErrorKind::NotFound {
                    crate::suggest::nearby(ctx, &path)
                } else {
                    String::new()
                };
                ToolError::Failed(format!("read {}: {e}{hint}", resolved.display()))
            })?;

        let shown = resolved.display().to_string();
        if bytes.contains(&0) {
            return Ok(ToolOutput::error(format!(
                "{shown} is binary ({} bytes); not shown",
                bytes.len()
            )));
        }
        let note = String::new();
        let text = String::from_utf8_lossy(&bytes).to_string();
        let total = text.lines().count() as u64;
        let body: Vec<&str> = text
            .lines()
            .skip((offset - 1) as usize)
            .take(limit as usize)
            .collect();

        let mut out = note;
        for (i, line) in body.iter().enumerate() {
            out.push_str(&format!("{:>6}\t{}\n", offset + i as u64, line));
        }
        if out.is_empty() && total > 0 {
            out.push_str(&format!("(no lines in range; file has {total})\n"));
        }
        Ok(content(truncate(out)))
    }
}

pub struct WriteFile;

#[async_trait]
impl Tool for WriteFile {
    fn spec(&self) -> ToolSpec {
        spec(
            "write_file",
            "Create or overwrite a file. Relative paths are in the workspace. Missing parent \
             folders are created (within reach). JSON, YAML, TOML and Lua files are checked \
             after the write and a syntax problem is reported.",
            schema(
                json!({
                    "path": {"type": "string"},
                    "content": {"type": "string"}
                }),
                &["path", "content"],
            ),
            true,
        )
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let path = string_arg("write_file", &args, "path")?;
        let body = string_arg("write_file", &args, "content")?;
        if body.contains("<redacted:") {
            return Err(ToolError::Failed(
                "content contains a redaction marker; refusing to write a masked secret".into(),
            ));
        }
        let crate::WriteTarget {
            path: resolved,
            new_dirs,
        } = crate::resolve_for_write(ctx, &path)?;

        let target = resolved.clone();
        let data = body.clone().into_bytes();
        let made = new_dirs.len();
        crate::files::Fs::of(ctx)
            .blocking(move |fs| {
                for dir in &new_dirs {
                    match fs.create_dir(dir) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(format!("create folder {}: {e}", dir.display())),
                    }
                }
                if let Some(parent) = target.parent()
                    && !matches!(fs.kind(parent), Ok(Some(crate::files::Kind::Dir)))
                {
                    return Err(format!(
                        "parent directory does not exist: {}",
                        parent.display()
                    ));
                }
                fs.write(&target, &data)
                    .map_err(|e| format!("write {}: {e}", target.display()))
            })
            .await
            .map_err(ToolError::Failed)?;
        let mut out = format!("wrote {} bytes to {}", body.len(), resolved.display());
        if made > 0 {
            out.push_str(&format!(
                " (created {made} folder{})",
                if made == 1 { "" } else { "s" }
            ));
        }
        if let Some(warning) = crate::syntax::check(&resolved, &body) {
            out.push('\n');
            out.push_str(&warning);
        }
        Ok(content(out))
    }
}

pub struct EditFile;

#[async_trait]
impl Tool for EditFile {
    fn spec(&self) -> ToolSpec {
        spec(
            "edit_file",
            "Replace exactly one occurrence of `old` with `new`. Fails if `old` is absent or \
             ambiguous. Returns a short diff of the change.",
            schema(
                json!({
                    "path": {"type": "string"},
                    "old": {"type": "string"},
                    "new": {"type": "string"}
                }),
                &["path", "old", "new"],
            ),
            true,
        )
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let path = string_arg("edit_file", &args, "path")?;
        let old = string_arg("edit_file", &args, "old")?;
        let new = string_arg("edit_file", &args, "new")?;
        if new.contains("<redacted:") {
            return Err(ToolError::Failed(
                "replacement contains a redaction marker; refusing to write a masked secret".into(),
            ));
        }
        if old.is_empty() {
            return Err(ToolError::InvalidArgs {
                tool: "edit_file".into(),
                message: "`old` must not be empty".into(),
            });
        }
        let resolved = resolve_for(ctx, &path)?;
        if has_git_component(&resolved) {
            return Err(ToolError::Failed(
                "refusing to edit inside .git: git configuration is executed by the host".into(),
            ));
        }
        crate::check_writable(ctx, &resolved)?;
        let fs = crate::files::Fs::of(ctx);
        let target = resolved.clone();
        let bytes = fs
            .blocking(move |fs| fs.read(&target, crate::files::READ_MAX_BYTES))
            .await
            .map_err(|e| ToolError::Failed(format!("read {}: {e}", resolved.display())))?;
        let text = String::from_utf8(bytes).map_err(|_| {
            ToolError::Failed(format!(
                "read {}: stream did not contain valid UTF-8",
                resolved.display()
            ))
        })?;

        let hits = text.matches(&old).count();
        if hits == 0 {
            return Err(ToolError::Failed(format!(
                "`old` not found in {}",
                resolved.display()
            )));
        }
        if hits > 1 {
            return Err(ToolError::Failed(format!(
                "`old` is ambiguous ({hits} matches) in {}; include more context",
                resolved.display()
            )));
        }

        let updated = text.replacen(&old, &new, 1);
        let target = resolved.clone();
        let written = updated.clone();
        fs.blocking(move |fs| fs.write(&target, written.as_bytes()))
            .await
            .map_err(|e| ToolError::Failed(format!("write {}: {e}", resolved.display())))?;
        let mut out = format!("edited {}", resolved.display());
        let diff = crate::syntax::unified_diff(&path, &text, &updated, DIFF_MAX_LINES);
        if !diff.is_empty() {
            out.push('\n');
            out.push_str(&diff);
        }
        if let Some(warning) = crate::syntax::check(&resolved, &updated) {
            out.push('\n');
            out.push_str(&warning);
        }
        Ok(content(out))
    }
}
