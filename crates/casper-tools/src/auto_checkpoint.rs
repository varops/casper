//! Automatic checkpoints: a file's state saved before the first change a
//! tool makes to it in a turn, in the turn's `auto-…` checkpoint of the
//! ordinary [`CheckpointStore`].
//!
//! An automatic checkpoint names files by absolute path (in host mode a tool
//! may change files outside the workspace). Restoring one resolves every path
//! again under the caller's reach rules, refuses `.git`, and verifies every
//! copy before anything is written; the state just before the restore is
//! saved as another automatic checkpoint, so a rollback can be rolled back.

use crate::checkpoint::{CheckpointStore, fail, fnv1a};
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use std::path::{Path, PathBuf};

/// Automatic checkpoint ids start with this.
pub const AUTO_PREFIX: &str = "auto-";
/// Files larger than this are recorded as skipped, not copied.
pub const AUTO_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Automatic checkpoints kept by default; older ones are pruned.
pub const AUTO_KEEP: usize = 50;

/// One checkpoint as listed for a human.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointInfo {
    pub id: String,
    /// RFC 3339.
    pub created_at: String,
    pub auto: bool,
    /// Files it holds (automatic: the files changed in that turn).
    pub files: Vec<String>,
    /// Files an automatic checkpoint could not keep, with why.
    pub skipped: Vec<(String, String)>,
}

impl CheckpointInfo {
    /// `3 min ago`, `2 h ago`, `5 d ago`.
    pub fn age(&self) -> String {
        let Ok(at) = chrono::DateTime::parse_from_rfc3339(&self.created_at) else {
            return "?".into();
        };
        let secs = (chrono::Utc::now() - at.with_timezone(&chrono::Utc))
            .num_seconds()
            .max(0);
        match secs {
            0..60 => format!("{secs} s ago"),
            60..3600 => format!("{} min ago", secs / 60),
            3600..86400 => format!("{} h ago", secs / 3600),
            _ => format!("{} d ago", secs / 86400),
        }
    }

    /// One line: age, id, and the files (relative to `workspace` when
    /// inside it, shortened past four).
    pub fn line(&self, workspace: &Path) -> String {
        let names: Vec<String> = self
            .files
            .iter()
            .map(|f| {
                Path::new(f)
                    .strip_prefix(workspace)
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|_| f.clone())
            })
            .collect();
        let shown = match names.len() {
            0 => "(no files)".to_string(),
            1..=4 => names.join(", "),
            n => format!("{}, … ({n} files)", names[..3].join(", ")),
        };
        let kind = if self.auto { "" } else { " [manual]" };
        format!("{}  {}{kind}  {shown}", self.age(), self.id)
    }
}

/// What an automatic restore did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub restored: usize,
    /// Files created during the turn, removed again.
    pub removed: usize,
    /// Files the checkpoint could not keep (binary, too large).
    pub skipped: Vec<String>,
    /// The checkpoint holding the state from just before this restore.
    pub undo: Option<String>,
}

impl RestoreReport {
    pub fn describe(&self, id: &str) -> String {
        let mut out = format!(
            "restored {} file(s) from {id}{}",
            self.restored,
            if self.removed > 0 {
                format!(", removed {} file(s) created after it", self.removed)
            } else {
                String::new()
            }
        );
        if !self.skipped.is_empty() {
            out.push_str(&format!(
                "; not restored (binary or too large, never copied): {}",
                self.skipped.join(", ")
            ));
        }
        if let Some(undo) = &self.undo {
            out.push_str(&format!("; the state before this restore is in {undo}"));
        }
        out
    }
}

/// Whether `name` (absolute, relative to `workspace`, or a trailing part of
/// the path at a `/`) names the checkpoint's `path`.
fn names_path(name: &str, path: &str, workspace: &Path) -> bool {
    let name = name.trim().trim_start_matches("./");
    if name.is_empty() {
        return false;
    }
    if name == path || workspace.join(name) == Path::new(path) {
        return true;
    }
    path.ends_with(&format!("/{name}"))
}

/// One file an automatic checkpoint holds: its path, and its text before
/// that turn (`None`: it did not exist).
pub type SavedFile = (String, Option<Vec<u8>>);

/// A unique id for a new automatic checkpoint.
pub fn auto_id(tag: &str) -> String {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!(
        "{AUTO_PREFIX}{}-p{}-{tag}{n}",
        chrono::Utc::now().format("%Y%m%d-%H%M%S"),
        std::process::id()
    )
}

fn failed(message: impl Into<String>) -> ToolError {
    ToolError::Failed(message.into())
}

impl CheckpointStore {
    fn manifest(&self, id: &str) -> Result<serde_json::Value, ToolError> {
        let raw = std::fs::read(self.dir(id).join("manifest.json"))
            .map_err(|_| failed(format!("no checkpoint '{id}'")))?;
        serde_json::from_slice(&raw)
            .map_err(|e| failed(format!("checkpoint '{id}': manifest is not JSON: {e}")))
    }

    fn write_manifest(&self, id: &str, manifest: &serde_json::Value) -> Result<(), ToolError> {
        let dir = self.dir(id);
        let tmp = dir.join("manifest.json.tmp");
        let bytes = serde_json::to_vec_pretty(manifest)
            .map_err(|e| failed(format!("serialize manifest: {e}")))?;
        std::fs::write(&tmp, bytes).map_err(fail)?;
        std::fs::rename(&tmp, dir.join("manifest.json")).map_err(fail)
    }

    /// Whether `id` is an automatic checkpoint.
    pub fn is_auto(&self, id: &str) -> bool {
        id.starts_with(AUTO_PREFIX)
            && Self::valid_id(id)
            && self
                .manifest(id)
                .ok()
                .is_some_and(|m| m.get("kind").and_then(|k| k.as_str()) == Some("auto"))
    }

    /// Add `path`'s current state to automatic checkpoint `id` (created on
    /// first use): its bytes, or that it does not exist, or why it was
    /// skipped. A path already in the checkpoint keeps its first record.
    pub fn snapshot_file(
        &self,
        id: &str,
        workspace: &Path,
        path: &Path,
        max_bytes: u64,
    ) -> Result<(), ToolError> {
        if !Self::valid_id(id) || !id.starts_with(AUTO_PREFIX) {
            return Err(failed(format!("invalid automatic checkpoint id '{id}'")));
        }
        let blobs = self.dir(id).join("files");
        std::fs::create_dir_all(&blobs).map_err(fail)?;
        let mut manifest = match self.manifest(id) {
            Ok(m) => m,
            Err(_) => serde_json::json!({
                "id": id,
                "kind": "auto",
                "created_at": chrono::Utc::now().to_rfc3339(),
                "workspace": workspace.display().to_string(),
                "files": [],
            }),
        };
        let shown = path.display().to_string();
        let files = manifest
            .get_mut("files")
            .and_then(|f| f.as_array_mut())
            .ok_or_else(|| failed("manifest has no files array"))?;
        if files
            .iter()
            .any(|f| f.get("path").and_then(|p| p.as_str()) == Some(shown.as_str()))
        {
            return Ok(());
        }
        let entry = match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                serde_json::json!({"path": shown, "state": "absent"})
            }
            Err(e) => return Err(fail(e)),
            Ok(meta) if !meta.is_file() => serde_json::json!({
                "path": shown, "state": "skipped", "reason": "not a regular file"
            }),
            Ok(meta) if meta.len() > max_bytes => serde_json::json!({
                "path": shown, "state": "skipped",
                "reason": format!("larger than {} KiB", max_bytes / 1024)
            }),
            Ok(_) => {
                let bytes = std::fs::read(path).map_err(fail)?;
                if crate::file_search::looks_binary(&bytes) {
                    serde_json::json!({"path": shown, "state": "skipped", "reason": "binary"})
                } else {
                    let blob = files.len().to_string();
                    std::fs::write(blobs.join(&blob), &bytes).map_err(fail)?;
                    serde_json::json!({
                        "path": shown, "state": "file", "blob": blob,
                        "size": bytes.len(), "hash": fnv1a(&bytes)
                    })
                }
            }
        };
        files.push(entry);
        self.write_manifest(id, &manifest)
    }

    /// Checkpoints, newest first, with what each holds.
    pub fn recent(&self, limit: usize) -> Result<Vec<CheckpointInfo>, ToolError> {
        let mut infos: Vec<CheckpointInfo> = self
            .list()?
            .into_iter()
            .filter_map(|id| self.info(&id).ok())
            .collect();
        infos.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        infos.truncate(limit);
        Ok(infos)
    }

    pub fn info(&self, id: &str) -> Result<CheckpointInfo, ToolError> {
        if !Self::valid_id(id) {
            return Err(failed(format!("invalid checkpoint id '{id}'")));
        }
        let m = self.manifest(id)?;
        let text = |v: &serde_json::Value, k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let auto = text(&m, "kind") == "auto";
        let mut files = Vec::new();
        let mut skipped = Vec::new();
        for f in m
            .get("files")
            .and_then(|f| f.as_array())
            .into_iter()
            .flatten()
        {
            let path = text(f, "path");
            if text(f, "state") == "skipped" {
                skipped.push((path.clone(), text(f, "reason")));
            }
            files.push(path);
        }
        Ok(CheckpointInfo {
            id: id.to_string(),
            created_at: text(&m, "created_at"),
            auto,
            files,
            skipped,
        })
    }

    /// Put every file of automatic checkpoint `id` back as it was. `check`
    /// resolves each path under the caller's reach rules; every path and
    /// every copy is verified before anything is written, and the current
    /// state of those files is saved first as a new automatic checkpoint
    /// (named in the report).
    pub fn restore_auto(
        &self,
        id: &str,
        check: &dyn Fn(&Path) -> Result<PathBuf, ToolError>,
    ) -> Result<RestoreReport, ToolError> {
        self.restore_auto_only(id, check, &[])
    }

    /// [`CheckpointStore::restore_auto`] for some of its files only: `only`
    /// names them as the checkpoint does (absolute), relative to its
    /// workspace, or by a trailing part of the path (`src/main.rs`); empty:
    /// all. A name the checkpoint does not hold is an error, and nothing is
    /// restored.
    pub fn restore_auto_only(
        &self,
        id: &str,
        check: &dyn Fn(&Path) -> Result<PathBuf, ToolError>,
        only: &[String],
    ) -> Result<RestoreReport, ToolError> {
        if !Self::valid_id(id) {
            return Err(failed(format!("invalid checkpoint id '{id}'")));
        }
        let manifest = self.manifest(id)?;
        if manifest.get("kind").and_then(|k| k.as_str()) != Some("auto") {
            return Err(failed(format!("'{id}' is not an automatic checkpoint")));
        }
        let workspace = manifest
            .get("workspace")
            .and_then(|w| w.as_str())
            .map(PathBuf::from)
            .unwrap_or_default();
        let files = manifest
            .get("files")
            .and_then(|v| v.as_array())
            .ok_or_else(|| failed("manifest has no files array"))?;
        enum Step {
            Write(PathBuf, Vec<u8>),
            Remove(PathBuf),
        }
        let blobs = self.dir(id).join("files");
        let mut steps = Vec::new();
        let mut report = RestoreReport::default();
        // Every name asked for must be in the checkpoint.
        for name in only {
            let held = files.iter().any(|f| {
                f.get("path")
                    .and_then(|p| p.as_str())
                    .is_some_and(|p| names_path(name, p, &workspace))
            });
            if !held {
                return Err(failed(format!(
                    "{id} holds no file '{name}'; nothing was restored"
                )));
            }
        }
        for f in files {
            let path = f
                .get("path")
                .and_then(|p| p.as_str())
                .ok_or_else(|| failed("manifest entry without path"))?;
            if !only.is_empty() && !only.iter().any(|name| names_path(name, path, &workspace)) {
                continue;
            }
            // A manifest is data, not authority: absolute paths only, and
            // each one is judged again by `check`.
            if path.contains('\0') || !Path::new(path).is_absolute() {
                return Err(failed(format!(
                    "manifest path '{path}' is not an absolute path"
                )));
            }
            let state = f.get("state").and_then(|s| s.as_str()).unwrap_or("");
            if state == "skipped" {
                report.skipped.push(path.to_string());
                continue;
            }
            let dest = check(Path::new(path))
                .map_err(|e| failed(format!("cannot restore {path}: {e}; nothing was restored")))?;
            if crate::has_git_component(&dest) {
                return Err(failed(format!(
                    "refusing to restore into .git ({path}); nothing was restored"
                )));
            }
            match state {
                "file" => {
                    let blob = f.get("blob").and_then(|b| b.as_str()).unwrap_or("");
                    if blob.is_empty() || !blob.chars().all(|c| c.is_ascii_digit()) {
                        return Err(failed(format!(
                            "manifest entry for {path} has a bad copy name"
                        )));
                    }
                    let bytes = std::fs::read(blobs.join(blob))
                        .map_err(|e| failed(format!("checkpoint copy of {path}: {e}")))?;
                    let want = f.get("hash").and_then(|h| h.as_u64()).unwrap_or(0);
                    if fnv1a(&bytes) != want {
                        return Err(failed(format!(
                            "checkpoint copy of {path} failed hash verification; \
                             refusing partial restore"
                        )));
                    }
                    steps.push(Step::Write(dest, bytes));
                }
                "absent" => steps.push(Step::Remove(dest)),
                other => {
                    return Err(failed(format!(
                        "manifest entry for {path} has an unknown state '{other}'"
                    )));
                }
            }
        }

        // Keep what is there now, so this restore can be undone.
        if !steps.is_empty() {
            let undo = auto_id("r");
            for step in &steps {
                let (Step::Write(path, _) | Step::Remove(path)) = step;
                self.snapshot_file(&undo, &workspace, path, AUTO_MAX_FILE_BYTES)?;
            }
            report.undo = Some(undo);
        }

        for step in steps {
            match step {
                Step::Write(path, bytes) => {
                    std::fs::write(&path, &bytes)
                        .map_err(|e| failed(format!("restore {}: {e}", path.display())))?;
                    report.restored += 1;
                }
                Step::Remove(path) => {
                    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                        std::fs::remove_file(&path)
                            .map_err(|e| failed(format!("remove {}: {e}", path.display())))?;
                        report.removed += 1;
                    }
                }
            }
        }
        Ok(report)
    }

    /// What automatic checkpoint `id` holds, file by file: the path, and
    /// its saved text (`Some`), or `None` when the file did not exist
    /// before that turn. Files it could not keep are left out. Every copy is
    /// verified against its hash.
    pub fn saved_files(&self, id: &str) -> Result<Vec<SavedFile>, ToolError> {
        if !Self::valid_id(id) {
            return Err(failed(format!("invalid checkpoint id '{id}'")));
        }
        let manifest = self.manifest(id)?;
        let blobs = self.dir(id).join("files");
        let mut out = Vec::new();
        for f in manifest
            .get("files")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let path = f.get("path").and_then(|p| p.as_str()).unwrap_or_default();
            match f.get("state").and_then(|s| s.as_str()).unwrap_or("") {
                "file" => {
                    let blob = f.get("blob").and_then(|b| b.as_str()).unwrap_or("");
                    if blob.is_empty() || !blob.chars().all(|c| c.is_ascii_digit()) {
                        return Err(failed(format!(
                            "manifest entry for {path} has a bad copy name"
                        )));
                    }
                    let bytes = std::fs::read(blobs.join(blob))
                        .map_err(|e| failed(format!("checkpoint copy of {path}: {e}")))?;
                    let want = f.get("hash").and_then(|h| h.as_u64()).unwrap_or(0);
                    if fnv1a(&bytes) != want {
                        return Err(failed(format!(
                            "checkpoint copy of {path} failed hash verification"
                        )));
                    }
                    out.push((path.to_string(), Some(bytes)));
                }
                "absent" => out.push((path.to_string(), None)),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Remove the oldest automatic checkpoints beyond `keep`. Returns how
    /// many were removed.
    pub fn prune_auto(&self, keep: usize) -> Result<usize, ToolError> {
        let mut auto: Vec<CheckpointInfo> = self
            .list()?
            .into_iter()
            .filter(|id| id.starts_with(AUTO_PREFIX))
            .filter_map(|id| self.info(&id).ok())
            .filter(|i| i.auto)
            .collect();
        if auto.len() <= keep {
            return Ok(0);
        }
        auto.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        let excess = auto.len() - keep;
        let mut removed = 0;
        for info in auto.into_iter().take(excess) {
            if std::fs::remove_dir_all(self.dir(&info.id)).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Snapshots files before tools change them, once per file per turn, into
/// the turn's automatic checkpoint. Shared by `write_file`, `edit_file` and
/// `patch` through [`Checkpointed`].
pub struct AutoCheckpoints {
    store: CheckpointStore,
    workspace: PathBuf,
    max_file_bytes: u64,
    keep: usize,
    /// Recent turns: (turn, checkpoint id, files already saved).
    turns: std::sync::Mutex<std::collections::VecDeque<(u64, String, Vec<PathBuf>)>>,
}

impl AutoCheckpoints {
    pub fn new(store: CheckpointStore, workspace: impl Into<PathBuf>) -> Self {
        Self {
            store,
            workspace: workspace.into(),
            max_file_bytes: AUTO_MAX_FILE_BYTES,
            keep: AUTO_KEEP,
            turns: Default::default(),
        }
    }

    pub fn with_max_file_bytes(mut self, max: u64) -> Self {
        self.max_file_bytes = max;
        self
    }

    pub fn with_keep(mut self, keep: usize) -> Self {
        self.keep = keep.max(1);
        self
    }

    /// Save the current state of the `paths` not yet saved in this turn. A
    /// problem comes back as a note for the tool's output; the change goes
    /// ahead (a failed snapshot must not block the work).
    pub fn before_change(&self, turn: u64, paths: &[PathBuf]) -> Option<String> {
        if paths.is_empty() {
            return None;
        }
        let Ok(mut turns) = self.turns.lock() else {
            return Some("(no automatic checkpoint: internal lock poisoned)".into());
        };
        // Turn 0 (a call outside any turn) gets a checkpoint of its own.
        let slot = match turns.iter().position(|(t, _, _)| *t == turn && turn != 0) {
            Some(i) => i,
            None => {
                turns.push_back((turn, auto_id("t"), Vec::new()));
                while turns.len() > 32 {
                    turns.pop_front();
                }
                turns.len() - 1
            }
        };
        let (_, id, saved) = &mut turns[slot];
        let id = id.clone();
        let fresh = saved.is_empty();
        let mut problems = Vec::new();
        for path in paths {
            if saved.contains(path) {
                continue;
            }
            match self
                .store
                .snapshot_file(&id, &self.workspace, path, self.max_file_bytes)
            {
                Ok(()) => saved.push(path.clone()),
                Err(e) => problems.push(format!("{}: {e}", path.display())),
            }
        }
        drop(turns);
        if fresh {
            // Pruning is housekeeping: a failure leaves old checkpoints for
            // the next turn to remove.
            let _ = self.store.prune_auto(self.keep);
        }
        (!problems.is_empty()).then(|| {
            format!(
                "(no automatic checkpoint for {}; /rollback cannot undo this change)",
                problems.join("; ")
            )
        })
    }
}

/// A tool that changes files and can say which, before it runs.
pub trait ChangesFiles: Tool {
    /// The files a call would change, resolved by the tool's own rules.
    fn targets(&self, args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf>;
}

/// `T`, snapshotting the files a call will change into the turn's automatic
/// checkpoint first. It runs only once the call was approved (the gate comes
/// before the toolbox), so a refused call snapshots nothing.
pub struct Checkpointed<T> {
    inner: T,
    auto: std::sync::Arc<AutoCheckpoints>,
}

impl<T> Checkpointed<T> {
    pub fn new(inner: T, auto: std::sync::Arc<AutoCheckpoints>) -> Self {
        Self { inner, auto }
    }
}

#[async_trait::async_trait]
impl<T: ChangesFiles> Tool for Checkpointed<T> {
    fn spec(&self) -> ToolSpec {
        self.inner.spec()
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        // Checkpoints hold copies of local files; a remote host's files
        // (the SSH backend) are not snapshotted here.
        if matches!(ctx.reach, casper_core::Reach::Remote(_)) {
            return self.inner.run(args, ctx).await;
        }
        let targets = self.inner.targets(&args, ctx);
        let auto = self.auto.clone();
        let turn = ctx.turn;
        let problem = tokio::task::spawn_blocking(move || auto.before_change(turn, &targets))
            .await
            .unwrap_or_else(|e| Some(format!("(no automatic checkpoint: {e})")));
        let mut out = self.inner.run(args, ctx).await?;
        if let Some(problem) = problem {
            out.content.push('\n');
            out.content.push_str(&problem);
        }
        Ok(out)
    }
}

impl<T: ChangesFiles> ChangesFiles for Checkpointed<T> {
    fn targets(&self, args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
        self.inner.targets(args, ctx)
    }
}

impl ChangesFiles for crate::fs_tools::WriteFile {
    fn targets(&self, args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
        path_target(args, ctx)
    }
}

impl ChangesFiles for crate::fs_tools::EditFile {
    fn targets(&self, args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
        path_target(args, ctx)
    }
}

impl ChangesFiles for crate::patch::Patch {
    fn targets(&self, args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
        crate::patch::targets(args, ctx)
    }
}

/// The `path` argument, resolved like the file tools resolve it.
fn path_target(args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
    args.get("path")
        .and_then(|p| p.as_str())
        .and_then(|p| crate::resolve_for(ctx, p).ok())
        .filter(|p| !crate::has_git_component(p))
        .into_iter()
        .collect()
}
