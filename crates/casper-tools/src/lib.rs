//! Workspace-scoped tools plus the OS confinement backend.

#![forbid(unsafe_code)]

pub mod auto_checkpoint;
pub mod big_output;
pub mod checkpoint;
pub mod docker;
pub mod env_pass;
pub mod file_search;
pub mod file_state;
pub mod files;
pub mod fs_tools;
pub mod fuzzy;
pub mod host;
pub mod jail;
pub mod lsp;
pub mod patch;
pub mod process;
pub mod send_file;
pub mod shell;
pub mod sources;
pub mod ssh;
pub mod sudo;
pub mod suggest;
pub mod syntax;
pub mod tool_impls;

pub use auto_checkpoint::{AutoCheckpoints, ChangesFiles, Checkpointed};
pub use checkpoint::CheckpointStore;
pub use file_search::SearchFiles;
pub use fs_tools::{EditFile, ReadFile, WriteFile};
pub use jail::Jail;
pub use patch::Patch;
pub use send_file::SendFile;
pub use shell::Bash;
pub use sources::{SourceQueryTool, Sources};
pub use tool_impls::CheckpointTool;

use casper_core::{ToolError, ToolOutput, ToolSpec};
use serde_json::json;

/// True if any component of the path is a `.git` entry. Host-side tools must
/// never write one: git config and hooks are commands the host executes later,
/// outside any confinement.
pub fn has_git_component(path: &std::path::Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::Normal(name) if name == ".git"))
}

/// Resolve a user-supplied path against the workspace root, rejecting escapes.
///
/// The check is lexical *and* realpath-based: a symlink inside the workspace
/// pointing outside must not become an escape hatch.
pub fn resolve_in_workspace(
    root: &std::path::Path,
    requested: &str,
) -> Result<std::path::PathBuf, ToolError> {
    let root = root
        .canonicalize()
        .map_err(|e| ToolError::Failed(format!("workspace root unavailable: {e}")))?;

    let candidate = if std::path::Path::new(requested).is_absolute() {
        std::path::PathBuf::from(requested)
    } else {
        root.join(requested)
    };

    // Lexical normalisation first, so `..` cannot climb out before realpath.
    let mut lexical = std::path::PathBuf::new();
    for component in candidate.components() {
        use std::path::Component::*;
        match component {
            ParentDir => {
                if !lexical.pop() {
                    return Err(ToolError::Failed("path escapes the workspace".to_string()));
                }
            }
            CurDir => {}
            other => lexical.push(other),
        }
    }

    if lexical == root {
        return Ok(root);
    }

    let outside = || ToolError::Failed(format!("path '{requested}' is outside the workspace"));

    if !lexical.starts_with(&root) {
        return Err(outside());
    }

    // Resolve the parent, which must already exist. The final component may be
    // new, so it is appended after the check rather than canonicalized: this is
    // what closes the dangling-symlink and symlinked-directory escapes.
    let parent = lexical.parent().ok_or_else(outside)?;
    let name = lexical.file_name().ok_or_else(outside)?;
    let parent_real = parent.canonicalize().map_err(|_| {
        ToolError::Failed(format!(
            "parent directory does not exist: {}",
            parent.display()
        ))
    })?;
    if !parent_real.starts_with(&root) {
        return Err(outside());
    }

    let target = parent_real.join(name);
    match target.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => {
            // A dangling link has no canonical target, and following it would
            // create a file wherever it points. Refuse rather than guess.
            let real = target.canonicalize().map_err(|_| {
                ToolError::Failed(format!(
                    "path '{requested}' is a dangling symlink; refusing to follow it"
                ))
            })?;
            if !real.starts_with(&root) {
                return Err(outside());
            }
            Ok(real)
        }
        Ok(_) => {
            let real = target.canonicalize().map_err(|e| {
                ToolError::Failed(format!("cannot resolve {}: {e}", target.display()))
            })?;
            if !real.starts_with(&root) {
                return Err(outside());
            }
            Ok(real)
        }
        Err(_) => Ok(target),
    }
}

/// Resolve a path for a file tool according to the call's reach: inside the
/// workspace only (`Reach::Workspace`), or anywhere except the protected
/// paths (`Reach::Host`). Relative paths are always taken from the workspace.
pub fn resolve_for(
    ctx: &casper_core::ToolContext,
    requested: &str,
) -> Result<std::path::PathBuf, ToolError> {
    match &ctx.reach {
        casper_core::Reach::Workspace => resolve_in_workspace(&ctx.workspace, requested),
        casper_core::Reach::Host { protected, .. } => {
            resolve_on_host(&ctx.workspace, requested, protected)
        }
        casper_core::Reach::Remote(remote) => {
            files::resolve_remote(&remote.0.root(), requested).map_err(ToolError::Failed)
        }
    }
}

/// Like [`resolve_for`], for reading: in host mode the `readable` folders
/// inside Casper's home (the skill folders) are allowed too. Checked on the
/// real path, so a symlink or `..` cannot lead from them to anything else.
pub fn resolve_for_read(
    ctx: &casper_core::ToolContext,
    requested: &str,
) -> Result<std::path::PathBuf, ToolError> {
    match &ctx.reach {
        casper_core::Reach::Workspace => resolve_in_workspace(&ctx.workspace, requested),
        casper_core::Reach::Remote(remote) => {
            files::resolve_remote(&remote.0.root(), requested).map_err(ToolError::Failed)
        }
        casper_core::Reach::Host {
            protected,
            readable,
        } => {
            let candidate = if std::path::Path::new(requested).is_absolute() {
                std::path::PathBuf::from(requested)
            } else {
                ctx.workspace.join(requested)
            };
            if let Ok(real) = candidate.canonicalize()
                && readable
                    .iter()
                    .filter_map(|r| r.canonicalize().ok())
                    .any(|r| real.starts_with(&r))
            {
                return Ok(real);
            }
            resolve_on_host(&ctx.workspace, requested, protected)
        }
    }
}

/// Host reach: any path the user could open, except `protected` (checked on
/// the real path, so a symlink cannot lead into it).
pub fn resolve_on_host(
    workspace: &std::path::Path,
    requested: &str,
    protected: &[std::path::PathBuf],
) -> Result<std::path::PathBuf, ToolError> {
    let candidate = if std::path::Path::new(requested).is_absolute() {
        std::path::PathBuf::from(requested)
    } else {
        workspace.join(requested)
    };
    // Real path of the target, or of its parent when the file is new.
    let real = match candidate.canonicalize() {
        Ok(real) => real,
        Err(_) => {
            let parent = candidate
                .parent()
                .ok_or_else(|| ToolError::Failed(format!("no parent directory for {requested}")))?;
            let name = candidate
                .file_name()
                .ok_or_else(|| ToolError::Failed(format!("not a file path: {requested}")))?;
            parent
                .canonicalize()
                .map_err(|_| {
                    ToolError::Failed(format!(
                        "parent directory does not exist: {}",
                        parent.display()
                    ))
                })?
                .join(name)
        }
    };
    for p in protected {
        let p = p.canonicalize().unwrap_or_else(|_| p.clone());
        if real.starts_with(&p) {
            return Err(ToolError::Failed(format!(
                "{} is Casper's own data (keys, audit log); it is out of reach for tools \
                 (settings: `casper config show` or `casper config get <key>`)",
                p.display()
            )));
        }
    }
    Ok(real)
}

/// Signal a whole process group directly: minimal hosts and images often
/// have no `kill` program (it ships in procps), only the shell builtin.
pub fn signal_group(pid: u32, signal: rustix::process::Signal) {
    if let Some(pid) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, signal);
    }
}

/// Start a program, trying again for a moment when the kernel says its file
/// is busy (`ETXTBSY`): a program just written or being replaced, or one
/// whose file another process forked while it was still open for writing.
pub fn spawn_retrying<T>(mut start: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    const TEXT_FILE_BUSY: i32 = 26;
    let mut tries = 0;
    loop {
        match start() {
            Err(e) if e.raw_os_error() == Some(TEXT_FILE_BUSY) && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            other => return other,
        }
    }
}

/// Refuse a write a file tool must never make: inside `.git`, or to a
/// credential location (`~/.ssh`, `~/.aws` …, `protected_paths`).
pub fn check_writable(
    ctx: &casper_core::ToolContext,
    path: &std::path::Path,
) -> Result<(), ToolError> {
    if has_git_component(path) {
        return Err(ToolError::Failed(
            "refusing to write inside .git: git configuration is executed by the host".into(),
        ));
    }
    if let Some(why) = ctx.paths.write_block(path) {
        return Err(ToolError::Failed(why));
    }
    Ok(())
}

/// Refuse a read the file tools must never make: credential files, project
/// `.env` files, `protected_paths`.
pub fn check_readable(
    ctx: &casper_core::ToolContext,
    path: &std::path::Path,
) -> Result<(), ToolError> {
    match ctx.paths.read_block(path) {
        Some(why) => Err(ToolError::Failed(why)),
        None => Ok(()),
    }
}

/// Where a write lands, and the folders that must be created first
/// (outermost first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget {
    pub path: std::path::PathBuf,
    pub new_dirs: Vec<std::path::PathBuf>,
}

/// Resolve a path to write, allowing folders that do not exist yet: the
/// nearest existing folder must be within reach (checked on its real path),
/// and the folders below it are new, so no link can lead elsewhere. Writes
/// inside `.git` and to credential locations are refused.
pub fn resolve_for_write(
    ctx: &casper_core::ToolContext,
    requested: &str,
) -> Result<WriteTarget, ToolError> {
    let missing_parent = |e: &ToolError| matches!(e, ToolError::Failed(m) if m.starts_with("parent directory does not exist"));
    let path = match resolve_for(ctx, requested) {
        Ok(path) => path,
        Err(e) if !missing_parent(&e) => return Err(e),
        Err(_) => return resolve_new_dirs(ctx, requested),
    };
    check_writable(ctx, &path)?;
    // Over SSH paths resolve lexically: the folders may still be missing.
    let mut new_dirs = Vec::new();
    if let casper_core::Reach::Remote(remote) = &ctx.reach {
        let fs = files::Fs::Remote(remote.0.clone());
        let mut dir = path.parent().map(std::path::Path::to_path_buf);
        while let Some(d) = dir {
            match fs.kind(&d) {
                Ok(Some(files::Kind::Dir)) => break,
                Ok(None) => {
                    new_dirs.push(d.clone());
                    dir = d.parent().map(std::path::Path::to_path_buf);
                }
                _ => break,
            }
        }
        new_dirs.reverse();
    }
    Ok(WriteTarget { path, new_dirs })
}

/// The slow path of [`resolve_for_write`] on this machine.
fn resolve_new_dirs(
    ctx: &casper_core::ToolContext,
    requested: &str,
) -> Result<WriteTarget, ToolError> {
    use std::path::{Component, Path, PathBuf};
    let candidate = if Path::new(requested).is_absolute() {
        PathBuf::from(requested)
    } else {
        ctx.workspace.join(requested)
    };
    let mut lexical = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::ParentDir => {
                if !lexical.pop() {
                    return Err(ToolError::Failed("path escapes the workspace".into()));
                }
            }
            Component::CurDir => {}
            other => lexical.push(other),
        }
    }
    let name = lexical
        .file_name()
        .ok_or_else(|| ToolError::Failed(format!("not a file path: {requested}")))?
        .to_os_string();
    let parent = lexical
        .parent()
        .ok_or_else(|| ToolError::Failed(format!("no parent directory for {requested}")))?;
    // Walk up to the nearest thing that exists (a dangling link counts).
    let mut existing = parent.to_path_buf();
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    while existing.symlink_metadata().is_err() {
        match (existing.file_name(), existing.parent()) {
            (Some(n), Some(p)) => {
                missing.push(n.to_os_string());
                existing = p.to_path_buf();
            }
            _ => {
                return Err(ToolError::Failed(format!(
                    "no existing folder above {requested}"
                )));
            }
        }
    }
    let real = existing.canonicalize().map_err(|_| {
        ToolError::Failed(format!(
            "{} is a dangling link; refusing to create folders through it",
            existing.display()
        ))
    })?;
    if !real.is_dir() {
        return Err(ToolError::Failed(format!(
            "{} is not a folder",
            existing.display()
        )));
    }
    match &ctx.reach {
        casper_core::Reach::Workspace => {
            let root = ctx
                .workspace
                .canonicalize()
                .map_err(|e| ToolError::Failed(format!("workspace root unavailable: {e}")))?;
            if !real.starts_with(&root) {
                return Err(ToolError::Failed(format!(
                    "path '{requested}' is outside the workspace"
                )));
            }
        }
        casper_core::Reach::Host { protected, .. } => {
            for p in protected {
                let p = p.canonicalize().unwrap_or_else(|_| p.clone());
                if real.starts_with(&p) {
                    return Err(ToolError::Failed(format!(
                        "{} is Casper's own data (keys, audit log); it is out of reach for tools \
                 (settings: `casper config show` or `casper config get <key>`)",
                        p.display()
                    )));
                }
            }
        }
        casper_core::Reach::Remote(_) => {
            return Err(ToolError::Failed(format!(
                "parent directory does not exist: {}",
                parent.display()
            )));
        }
    }
    let mut new_dirs = Vec::new();
    let mut dir = real;
    for part in missing.iter().rev() {
        dir.push(part);
        new_dirs.push(dir.clone());
    }
    let path = dir.join(name);
    check_writable(ctx, &path)?;
    Ok(WriteTarget { path, new_dirs })
}

pub fn string_arg(tool: &str, args: &serde_json::Value, key: &str) -> Result<String, ToolError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| ToolError::InvalidArgs {
            tool: tool.to_string(),
            message: format!("missing string field '{key}'"),
        })
}

pub fn u64_arg(args: &serde_json::Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64())
}

pub fn spec(
    name: &str,
    description: &str,
    parameters: serde_json::Value,
    needs_approval: bool,
) -> ToolSpec {
    ToolSpec {
        name: name.to_string(),
        description: description.to_string(),
        parameters,
        needs_approval,
    }
}

pub fn content(value: impl Into<String>) -> ToolOutput {
    let text: String = value.into();
    ToolOutput::ok(text)
}

pub fn schema(properties: serde_json::Value, required: &[&str]) -> serde_json::Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}
