//! The stale-file guard: a write is refused when the file changed on disk
//! since the model last read or wrote it.
//!
//! Per conversation, Casper remembers what each file looked like when the
//! model last saw it (`read_file`) or last wrote it (`write_file`,
//! `edit_file`, `patch`): size, modification time and a checksum of the
//! content. Before a write, every file the call changes is compared with
//! that memory; if one changed in between (an editor, a formatter, another
//! process, a shell command), the call is refused and nothing is written.
//! The model reads the file again and redoes its edit on what is really
//! there. New files, and files the model never read, are written as asked.
//!
//! Remote files (the SSH backend) are compared the same way, through the
//! backend.

#![forbid(unsafe_code)]

use crate::auto_checkpoint::ChangesFiles;
use crate::files::{Fingerprint, Fs};
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Files remembered per conversation (the oldest are forgotten first).
const KEEP_FILES: usize = 4096;
/// Conversations remembered per process.
const KEEP_CONVERSATIONS: usize = 128;

/// What one conversation last saw of each file.
#[derive(Default)]
pub struct FileState {
    seen: Mutex<(HashMap<PathBuf, Fingerprint>, VecDeque<PathBuf>)>,
}

impl FileState {
    /// Remember `path` as it is now (or forget it when it is gone).
    pub fn note(&self, fs: &Fs, path: &Path) {
        match fs.fingerprint(path) {
            Ok(Some(print)) => self.record(path, print),
            _ => self.forget(path),
        }
    }

    pub fn record(&self, path: &Path, print: Fingerprint) {
        let Ok(mut guard) = self.seen.lock() else {
            return;
        };
        let (map, order) = &mut *guard;
        if map.insert(path.to_path_buf(), print).is_none() {
            order.push_back(path.to_path_buf());
            while order.len() > KEEP_FILES {
                if let Some(old) = order.pop_front() {
                    map.remove(&old);
                }
            }
        }
    }

    pub fn forget(&self, path: &Path) {
        if let Ok(mut guard) = self.seen.lock() {
            let (map, order) = &mut *guard;
            if map.remove(path).is_some() {
                order.retain(|p| p != path);
            }
        }
    }

    /// What was remembered of `path`, if anything.
    pub fn last_seen(&self, path: &Path) -> Option<Fingerprint> {
        self.seen.lock().ok()?.0.get(path).cloned()
    }

    /// `Err` with the refusal when a file the model saw changed since.
    pub fn check(&self, fs: &Fs, path: &Path) -> Result<(), String> {
        let Some(before) = self.last_seen(path) else {
            return Ok(());
        };
        match fs.fingerprint(path) {
            // Deleted since: writing it again recreates what the model meant.
            Ok(None) => Ok(()),
            Ok(Some(now)) if now == before => Ok(()),
            // Same content, only touched: nothing the model would have missed.
            Ok(Some(now)) if now.sum == before.sum && now.len == before.len => {
                self.record(path, now);
                Ok(())
            }
            Ok(Some(_)) => Err(format!(
                "{}: the file changed since you read it; read it again",
                path.display()
            )),
            Err(_) => Ok(()),
        }
    }
}

/// The file state of conversation `id`, shared by every agent built for it
/// (a chat gateway builds one per message).
type Conversations = Mutex<VecDeque<(String, Arc<FileState>)>>;

pub fn for_conversation(id: &str) -> Arc<FileState> {
    static ALL: std::sync::OnceLock<Conversations> = std::sync::OnceLock::new();
    let all = ALL.get_or_init(Default::default);
    let Ok(mut list) = all.lock() else {
        return Arc::default();
    };
    if let Some(pos) = list.iter().position(|(k, _)| k == id) {
        let entry = list.remove(pos).expect("position is valid");
        let state = entry.1.clone();
        list.push_back(entry);
        return state;
    }
    let state: Arc<FileState> = Arc::default();
    list.push_back((id.to_string(), state.clone()));
    while list.len() > KEEP_CONVERSATIONS {
        list.pop_front();
    }
    state
}

/// `read_file`, remembering what each successful read saw.
pub struct Tracked<T> {
    inner: T,
    state: Arc<FileState>,
}

impl<T> Tracked<T> {
    pub fn new(inner: T, state: Arc<FileState>) -> Self {
        Self { inner, state }
    }
}

#[async_trait::async_trait]
impl<T: Tool> Tool for Tracked<T> {
    fn spec(&self) -> ToolSpec {
        self.inner.spec()
    }

    fn parallel_safe(&self, args: &serde_json::Value) -> bool {
        self.inner.parallel_safe(args)
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let out = self.inner.run(args.clone(), ctx).await?;
        if !out.is_error
            && let Some(path) = args
                .get("path")
                .and_then(|p| p.as_str())
                .and_then(|p| crate::resolve_for_read(ctx, p).ok())
        {
            let state = self.state.clone();
            Fs::of(ctx).blocking(move |fs| state.note(&fs, &path)).await;
        }
        Ok(out)
    }
}

/// A tool that changes files, refusing when one of them changed since the
/// model last saw it, and remembering each file as the call left it.
pub struct Guarded<T> {
    inner: T,
    state: Arc<FileState>,
}

impl<T> Guarded<T> {
    pub fn new(inner: T, state: Arc<FileState>) -> Self {
        Self { inner, state }
    }
}

#[async_trait::async_trait]
impl<T: ChangesFiles> Tool for Guarded<T> {
    fn spec(&self) -> ToolSpec {
        self.inner.spec()
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let targets = self.inner.targets(&args, ctx);
        let fs = Fs::of(ctx);
        let (state, check) = (self.state.clone(), targets.clone());
        let stale: Vec<String> = fs
            .blocking(move |fs| {
                check
                    .iter()
                    .filter_map(|p| state.check(&fs, p).err())
                    .collect()
            })
            .await;
        if !stale.is_empty() {
            return Ok(ToolOutput::error(format!(
                "{}\nNothing was written.",
                stale.join("\n")
            )));
        }
        let out = self.inner.run(args, ctx).await?;
        let state = self.state.clone();
        fs.blocking(move |fs| {
            for path in &targets {
                state.note(&fs, path);
            }
        })
        .await;
        Ok(out)
    }
}

impl<T: ChangesFiles> ChangesFiles for Guarded<T> {
    fn targets(&self, args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
        self.inner.targets(args, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_file_is_refused_and_a_touched_one_is_not() {
        let dir = casper_testkit::TempDir::new("file-state");
        let f = dir.join("a.txt");
        std::fs::write(&f, "one").unwrap();
        let state = FileState::default();
        let fs = Fs::Local;
        assert!(state.check(&fs, &f).is_ok(), "never seen: fine");
        state.note(&fs, &f);
        assert!(state.check(&fs, &f).is_ok());
        std::fs::write(&f, "one").unwrap();
        assert!(state.check(&fs, &f).is_ok(), "same content, new mtime");
        std::fs::write(&f, "two!").unwrap();
        let why = state.check(&fs, &f).unwrap_err();
        assert!(
            why.contains("changed since you read it; read it again"),
            "{why}"
        );
        std::fs::remove_file(&f).unwrap();
        assert!(state.check(&fs, &f).is_ok(), "deleted since: fine");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conversations_are_kept_apart_and_shared_by_id() {
        let a = for_conversation("conv-a-test");
        let b = for_conversation("conv-b-test");
        assert!(!Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(&a, &for_conversation("conv-a-test")));
    }

    #[test]
    fn memory_is_bounded() {
        let state = FileState::default();
        let print = Fingerprint {
            len: 1,
            mtime: 1,
            sum: "x".into(),
        };
        for i in 0..KEEP_FILES + 10 {
            state.record(Path::new(&format!("/f{i}")), print.clone());
        }
        assert!(state.last_seen(Path::new("/f0")).is_none());
        assert!(
            state
                .last_seen(Path::new(&format!("/f{}", KEEP_FILES + 9)))
                .is_some()
        );
    }
}
