//! Workspace checkpoints.
//!
//! A checkpoint is a directory under `$CASPER_HOME/checkpoints/<id>/` holding a
//! manifest and a copy of the workspace's files. Restore writes files back and
//! verifies every hash first: a corrupt checkpoint is refused whole, never
//! partially applied.
//!
//! Deliberately not a git worktree: checkpoints must work in a workspace that
//! is not a repository.
//!
//! Automatic checkpoints (`auto-…`) live in the same store. Before the first
//! change a tool makes to a file in a turn, the file's current content is
//! added to that turn's checkpoint (or the fact that it did not exist yet).
//! Restoring one puts every file back as it was before the turn, and first
//! snapshots their current state into a new automatic checkpoint, so a
//! rollback can itself be rolled back. Binary files and files over the cap
//! are recorded as skipped, never copied; old automatic checkpoints are
//! pruned.

#![forbid(unsafe_code)]

use casper_core::ToolError;
use std::path::{Path, PathBuf};

pub const MAX_BYTES: u64 = 64 * 1024 * 1024;

const SKIP_DIRS: [&str; 5] = [".git", "target", "node_modules", ".casper", ".pi"];

#[derive(Debug, Clone)]
struct FileEntry {
    path: String,
    size: u64,
    hash: u64,
}

pub struct CheckpointStore {
    root: PathBuf,
}

impl CheckpointStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Checkpoint ids are directory names, so they must not be paths.
    pub(crate) fn valid_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 64
            && id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    }

    pub fn dir(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    pub fn create(&self, id: &str, workspace: &Path) -> Result<usize, ToolError> {
        if !Self::valid_id(id) {
            return Err(ToolError::Failed(format!(
                "invalid checkpoint id '{id}': use lowercase letters, digits and '-'"
            )));
        }
        let dest = self.dir(id);
        if dest.exists() {
            return Err(ToolError::Failed(format!(
                "checkpoint '{id}' already exists"
            )));
        }
        let files_dir = dest.join("files");
        std::fs::create_dir_all(&files_dir).map_err(fail)?;

        let mut entries = Vec::new();
        let mut total = 0u64;
        // Never Casper's own data (the folder that holds the checkpoints),
        // whatever it is called: with the workspace above it (started from
        // the home directory) a restore would overwrite keys and settings.
        let skip: Vec<PathBuf> = [Some(self.root.as_path()), self.root.parent()]
            .into_iter()
            .flatten()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.to_path_buf()))
            .collect();
        collect(workspace, workspace, &skip, &mut entries, &mut total)?;

        for entry in &entries {
            let src = workspace.join(&entry.path);
            let dst = files_dir.join(&entry.path);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).map_err(fail)?;
            }
            std::fs::copy(&src, &dst).map_err(fail)?;
        }

        let manifest = serde_json::json!({
            "id": id,
            "created_at": chrono::Utc::now().to_rfc3339(),
            "workspace": workspace.display().to_string(),
            "files": entries.iter().map(|e| serde_json::json!({
                "path": e.path, "size": e.size, "hash": e.hash
            })).collect::<Vec<_>>(),
        });
        std::fs::write(
            dest.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest)
                .map_err(|e| ToolError::Failed(format!("serialize manifest: {e}")))?,
        )
        .map_err(fail)?;
        Ok(entries.len())
    }

    pub fn restore(&self, id: &str, workspace: &Path) -> Result<usize, ToolError> {
        if !Self::valid_id(id) {
            return Err(ToolError::Failed(format!("invalid checkpoint id '{id}'")));
        }
        if self.is_auto(id) {
            // Without the caller's reach rules, only workspace paths.
            let root = workspace.to_path_buf();
            let report = self.restore_auto(id, &|p: &Path| {
                crate::resolve_in_workspace(&root, &p.display().to_string())
            })?;
            return Ok(report.restored + report.removed);
        }
        let workspace_root = workspace
            .canonicalize()
            .map_err(|e| ToolError::Failed(format!("workspace: {e}")))?;
        let dest = self.dir(id);
        let manifest_raw = std::fs::read(dest.join("manifest.json"))
            .map_err(|e| ToolError::Failed(format!("checkpoint '{id}' has no manifest: {e}")))?;
        let manifest: serde_json::Value = serde_json::from_slice(&manifest_raw)
            .map_err(|e| ToolError::Failed(format!("manifest is not JSON: {e}")))?;
        let files = manifest
            .get("files")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ToolError::Failed("manifest has no files array".into()))?;

        // Verify everything before touching the workspace.
        let mut plan = Vec::new();
        for file in files {
            let path = file
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ToolError::Failed("manifest entry without path".into()))?;

            // A manifest is data, not authority. Reject anything that is not a
            // plain relative path before it is joined to the workspace.
            let candidate = std::path::Path::new(path);
            let safe = !candidate.is_absolute()
                && candidate
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)));
            if !safe || path.contains('\0') {
                return Err(ToolError::Failed(format!(
                    "manifest path '{path}' is not a plain relative path"
                )));
            }
            let want = file.get("hash").and_then(|v| v.as_u64()).unwrap_or(0);
            let files_root = dest
                .join("files")
                .canonicalize()
                .map_err(|e| ToolError::Failed(format!("checkpoint files: {e}")))?;
            let src = dest
                .join("files")
                .join(path)
                .canonicalize()
                .map_err(|e| ToolError::Failed(format!("checkpoint file {path}: {e}")))?;
            if !src.starts_with(&files_root) {
                return Err(ToolError::Failed(format!(
                    "manifest path '{path}' escapes the checkpoint"
                )));
            }
            let bytes = std::fs::read(&src)
                .map_err(|e| ToolError::Failed(format!("checkpoint file {path}: {e}")))?;
            if fnv1a(&bytes) != want {
                return Err(ToolError::Failed(format!(
                    "checkpoint file '{path}' failed hash verification; refusing partial restore"
                )));
            }
            plan.push((path.to_string(), src));
        }

        // Plan every destination before touching the filesystem, so a symlink
        // at the final component is refused before anything is created.
        let mut dests = Vec::with_capacity(plan.len());
        for (path, _) in &plan {
            dests.push(safe_destination(&workspace_root, path)?);
        }

        for ((_, src), dst) in plan.iter().zip(dests.iter()) {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).map_err(fail)?;
            }
            std::fs::copy(src, dst).map_err(fail)?;
        }
        Ok(plan.len())
    }

    pub fn list(&self) -> Result<Vec<String>, ToolError> {
        let mut out = Vec::new();
        let entries = match std::fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(fail(e)),
        };
        for entry in entries.flatten() {
            if entry.path().join("manifest.json").exists() {
                out.push(entry.file_name().to_string_lossy().to_string());
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Join a manifest path onto the workspace, refusing symlinks at any
/// existing component.
fn safe_destination(root: &Path, relative: &str) -> Result<PathBuf, ToolError> {
    if relative
        .split(std::path::MAIN_SEPARATOR)
        .any(|p| p == ".git")
    {
        return Err(ToolError::Failed(format!(
            "refusing to restore into .git ({relative})"
        )));
    }
    let mut current = root.to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            std::path::Component::Normal(part) => {
                current.push(part);
                if current
                    .symlink_metadata()
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return Err(ToolError::Failed(format!(
                        "restore destination '{}' is a symlink",
                        current.display()
                    )));
                }
            }
            _ => {
                return Err(ToolError::Failed(format!(
                    "manifest path '{relative}' is not a plain relative path"
                )));
            }
        }
    }
    Ok(current)
}

fn collect(
    root: &Path,
    dir: &Path,
    skip: &[PathBuf],
    out: &mut Vec<FileEntry>,
    total: &mut u64,
) -> Result<(), ToolError> {
    let entries = std::fs::read_dir(dir).map_err(fail)?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = entry.metadata().map_err(fail)?;
        if meta.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            let real = path.canonicalize().unwrap_or_else(|_| path.clone());
            if skip.contains(&real) {
                continue;
            }
            collect(root, &path, skip, out, total)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        *total += meta.len();
        if *total > MAX_BYTES {
            return Err(ToolError::Failed(format!(
                "workspace exceeds the {} MiB checkpoint cap",
                MAX_BYTES / 1024 / 1024
            )));
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| ToolError::Failed("path outside workspace".into()))?
            .to_string_lossy()
            .to_string();
        let bytes = std::fs::read(&path).map_err(fail)?;
        out.push(FileEntry {
            path: rel,
            size: meta.len(),
            hash: fnv1a(&bytes),
        });
    }
    Ok(())
}

pub(crate) fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub(crate) fn fail(e: std::io::Error) -> ToolError {
    ToolError::Failed(e.to_string())
}
