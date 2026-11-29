//! Helpers for Casper's tests. Every crate takes this as a dev-dependency
//! only, so nothing here is ever linked into Casper's binaries.
//!
//! - [`TempDir`]: a folder of one test's own, gone when the test ends.
//! - [`write_executable`]: a fake program a test writes and then runs,
//!   without the "text file busy" race of writing it in a process whose
//!   other threads start programs.
//! - [`http::FakeServer`]: a fake HTTP service on 127.0.0.1 that records
//!   each request and answers it with a closure.

#![forbid(unsafe_code)]

pub mod http;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Set to `1` to keep test folders for a look after the run.
pub const KEEP_ENV: &str = "CASPER_KEEP_TEST_DIRS";

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A number no other call in this process returns, and unlikely in another
/// process started in the same instant: the process id, a counter and the
/// clock's nanoseconds.
fn unique() -> String {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{}-{n}-{nanos:x}", std::process::id())
}

/// A folder for one test: `casper-<prefix>-<pid>-<n>-<nanos>` in the system
/// temp folder (`TMPDIR` when set), created empty, unique per call (two
/// tests, or two calls in one test, never share it). It is removed with
/// everything in it when dropped, unless `CASPER_KEEP_TEST_DIRS=1`.
///
/// It dereferences to its [`Path`], so `dir.join("x")` and `&dir` where a
/// `&Path` is wanted work as with a `PathBuf`; keep the value alive for as
/// long as the folder is used.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
    keep: bool,
}

impl TempDir {
    /// A new, empty folder named after `prefix` (e.g. `"ssh-down"`).
    pub fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("casper-{prefix}-{}", unique()));
        if let Err(e) = std::fs::create_dir_all(&path) {
            panic!("cannot create test folder {}: {e}", path.display());
        }
        Self { path, keep: false }
    }

    /// [`TempDir::new`], known by its canonical path (no symlinks in it),
    /// for tests that compare with paths the code under test resolved.
    pub fn canonical(prefix: &str) -> Self {
        let mut dir = Self::new(prefix);
        match dir.path.canonicalize() {
            Ok(real) => dir.path = real,
            Err(e) => panic!("cannot resolve test folder {}: {e}", dir.path.display()),
        }
        dir
    }

    /// The folder.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keep the folder after this value is dropped, and return its path.
    pub fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<std::ffi::OsStr> for TempDir {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.path.as_os_str()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.keep || std::env::var(KEEP_ENV).is_ok_and(|v| v == "1") {
            eprintln!("test folder kept: {}", self.path.display());
            return;
        }
        for attempt in 0..10 {
            if std::fs::remove_dir_all(&self.path).is_ok() || !self.path.exists() {
                return;
            }
            if attempt == 0 {
                // A test may leave folders without write permission (or
                // files read-only): open them up.
                open_up(&self.path);
            } else {
                // A program the test started (a browser, a server) may still
                // be writing in it for a moment.
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}

/// A path named `name` in a [`TempDir`] of its own, for a test that wants a
/// file (a database, a log) rather than a folder. The file is not created;
/// the folder, and whatever ends up in it, goes when this is dropped.
#[derive(Debug)]
pub struct TempPath {
    dir: TempDir,
    path: PathBuf,
}

impl TempPath {
    /// `name` inside a new [`TempDir`] named after `prefix`.
    pub fn new(prefix: &str, name: &str) -> Self {
        let dir = TempDir::new(prefix);
        let path = dir.join(name);
        Self { dir, path }
    }

    /// The path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The folder it is in.
    pub fn dir(&self) -> &TempDir {
        &self.dir
    }
}

impl std::ops::Deref for TempPath {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TempPath {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<std::ffi::OsStr> for TempPath {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.path.as_os_str()
    }
}

/// Give the owner full access to everything under `path` (symlinks are not
/// followed).
fn open_up(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mode = if meta.is_dir() { 0o700 } else { 0o600 };
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    if meta.is_dir()
        && let Ok(entries) = std::fs::read_dir(path)
    {
        for entry in entries.flatten() {
            open_up(&entry.path());
        }
    }
}

/// Write an executable (mode 0755) at `path` that the test is about to run.
///
/// A file this process opens for writing can be inherited, still open, by a
/// child another thread is starting at that moment; running the file then
/// fails with `ETXTBSY` ("text file busy") until that child has started its
/// own program. So this process never opens `path` for writing: the bytes go
/// to a staging file (which is never run), a separate `cp` process writes a
/// fresh file next to `path`, and that file is renamed into place (a rename
/// also replaces a program that is running).
pub fn write_executable(path: &Path, contents: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "program".into());
    let id = unique();
    let staging = dir.join(format!(".{name}.{id}.staging"));
    let fresh = dir.join(format!(".{name}.{id}.new"));
    if let Err(e) = std::fs::write(&staging, contents.as_ref()) {
        panic!("cannot write {}: {e}", staging.display());
    }
    let copied = std::process::Command::new("cp")
        .arg(&staging)
        .arg(&fresh)
        .stdin(std::process::Stdio::null())
        .status();
    let _ = std::fs::remove_file(&staging);
    match copied {
        Ok(status) if status.success() => {}
        other => panic!("cp {} failed: {other:?}", fresh.display()),
    }
    if let Err(e) = std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o755)) {
        panic!("cannot chmod {}: {e}", fresh.display());
    }
    if let Err(e) = std::fs::rename(&fresh, path) {
        let _ = std::fs::remove_file(&fresh);
        panic!("cannot put {} in place: {e}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_folder_is_new_and_gone_after_drop() {
        let a = TempDir::new("kit");
        let b = TempDir::new("kit");
        assert_ne!(a.path(), b.path());
        assert!(a.is_dir() && b.is_dir());
        assert!(
            a.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("casper-kit-")
        );
        assert!(a.starts_with(std::env::temp_dir()));
        std::fs::create_dir_all(a.join("x/y")).unwrap();
        std::fs::write(a.join("x/y/f"), "1").unwrap();
        let path = a.to_path_buf();
        drop(a);
        assert!(!path.exists());
    }

    #[test]
    fn read_only_contents_are_removed_too() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("kit-ro");
        let sub = dir.join("locked");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("f"), "1").unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o500)).unwrap();
        let path = dir.to_path_buf();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn a_temp_path_is_a_new_name_in_a_folder_of_its_own() {
        let a = TempPath::new("kit-path", "casper.db");
        let b = TempPath::new("kit-path", "casper.db");
        assert_ne!(a.path(), b.path());
        assert!(!a.exists() && a.parent() == Some(a.dir().path()));
        std::fs::write(&a, "x").unwrap();
        let folder = a.dir().to_path_buf();
        drop(a);
        assert!(!folder.exists());
    }

    #[test]
    fn a_kept_folder_stays() {
        let dir = TempDir::new("kit-keep");
        let path = dir.keep();
        assert!(path.is_dir());
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn crates_take_it_only_as_a_dev_dependency() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut users = 0;
        for entry in std::fs::read_dir(crates).unwrap() {
            let manifest = entry.unwrap().path().join("Cargo.toml");
            let Ok(text) = std::fs::read_to_string(&manifest) else {
                continue;
            };
            let mut section = "";
            for line in text.lines().map(str::trim) {
                if line.starts_with('[') {
                    section = line;
                } else if line.starts_with("casper-testkit") {
                    assert_eq!(
                        section,
                        "[dev-dependencies]",
                        "{}: the binaries must never link the test kit",
                        manifest.display()
                    );
                    users += 1;
                }
            }
        }
        assert!(users > 0);
    }

    #[test]
    fn an_executable_runs_right_after_it_is_written() {
        let dir = TempDir::new("kit-exe");
        let program = dir.join("hello");
        for round in 0..3 {
            write_executable(&program, format!("#!/bin/sh\necho round {round}\n"));
            let out = std::process::Command::new(&program).output().unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                format!("round {round}\n")
            );
        }
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from("hello")],
            "no leftovers"
        );
    }
}
