//! Where the file tools read and write: this machine, or another one
//! through a [`RemoteFs`] (the SSH backend).
//!
//! `read_file`, `write_file`, `edit_file`, `patch`, the stale-file guard and
//! saved large outputs all go through [`Fs`], so each acts on the same
//! files the shell sees, with the same size caps wherever they are.

#![forbid(unsafe_code)]

use casper_core::{Reach, RemoteFs, RemoteKind, ToolContext};
use std::io;
use std::path::Path;
use std::sync::Arc;

/// The largest file `read_file` loads (images and documents included).
pub const READ_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// What is at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File { len: u64 },
    Dir,
    Other,
}

/// What a file looked like at one moment: enough to tell that it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub len: u64,
    /// Modification time (nanoseconds locally, seconds remotely).
    pub mtime: i128,
    /// A checksum of the content.
    pub sum: String,
}

/// This machine or a remote one.
#[derive(Clone)]
pub enum Fs {
    Local,
    Remote(Arc<dyn RemoteFs>),
}

impl Fs {
    /// The filesystem a call reaches.
    pub fn of(ctx: &ToolContext) -> Self {
        match &ctx.reach {
            Reach::Remote(remote) => Fs::Remote(remote.0.clone()),
            _ => Fs::Local,
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Fs::Remote(_))
    }

    /// What is at `path` (links followed); `None` when nothing is.
    pub fn kind(&self, path: &Path) -> io::Result<Option<Kind>> {
        match self {
            Fs::Local => match std::fs::metadata(path) {
                Ok(m) if m.is_file() => Ok(Some(Kind::File { len: m.len() })),
                Ok(m) if m.is_dir() => Ok(Some(Kind::Dir)),
                Ok(_) => Ok(Some(Kind::Other)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            Fs::Remote(r) => Ok(r.stat(path, false)?.map(|s| match s.kind {
                RemoteKind::File => Kind::File { len: s.len },
                RemoteKind::Dir => Kind::Dir,
                RemoteKind::Other => Kind::Other,
            })),
        }
    }

    /// What is at `path` without following a final link (locally a link is
    /// `Other`); remote paths are looked at through links.
    pub fn kind_nofollow(&self, path: &Path) -> Option<Kind> {
        match self {
            Fs::Local => path.symlink_metadata().ok().map(|m| {
                if m.is_file() {
                    Kind::File { len: m.len() }
                } else if m.is_dir() {
                    Kind::Dir
                } else {
                    Kind::Other
                }
            }),
            Fs::Remote(_) => self.kind(path).ok().flatten(),
        }
    }

    /// Whether anything is at `path`, a dangling link included (locally).
    pub fn exists_nofollow(&self, path: &Path) -> bool {
        match self {
            Fs::Local => path.symlink_metadata().is_ok(),
            Fs::Remote(_) => self.kind(path).ok().flatten().is_some(),
        }
    }

    /// The whole file, refused when larger than `max` bytes.
    pub fn read(&self, path: &Path, max: u64) -> io::Result<Vec<u8>> {
        match self {
            Fs::Local => {
                let meta = std::fs::metadata(path)?;
                if meta.is_file() && meta.len() > max {
                    return Err(too_large(path, meta.len(), max));
                }
                std::fs::read(path)
            }
            Fs::Remote(r) => r.read(path, max),
        }
    }

    pub fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        match self {
            Fs::Local => std::fs::write(path, data),
            Fs::Remote(r) => r.write(path, data),
        }
    }

    pub fn remove(&self, path: &Path) -> io::Result<()> {
        match self {
            Fs::Local => std::fs::remove_file(path),
            Fs::Remote(r) => r.remove(path),
        }
    }

    /// Create one folder (its parent must exist).
    pub fn create_dir(&self, path: &Path) -> io::Result<()> {
        match self {
            Fs::Local => std::fs::create_dir(path),
            Fs::Remote(r) => {
                let (_, stderr, code) = r.run(
                    "mkdir -- \"$1\"",
                    &[path.display().to_string()],
                    std::time::Duration::from_secs(30),
                )?;
                if code == 0 {
                    Ok(())
                } else {
                    Err(io::Error::other(
                        String::from_utf8_lossy(&stderr).trim().to_string(),
                    ))
                }
            }
        }
    }

    /// The file as it is now; `None` when it does not exist or is not a
    /// regular file.
    pub fn fingerprint(&self, path: &Path) -> io::Result<Option<Fingerprint>> {
        match self {
            Fs::Local => {
                let meta = match std::fs::metadata(path) {
                    Ok(m) if m.is_file() => m,
                    Ok(_) => return Ok(None),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e),
                };
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i128)
                    .unwrap_or(0);
                let bytes = std::fs::read(path)?;
                Ok(Some(Fingerprint {
                    len: meta.len(),
                    mtime,
                    sum: format!("{:016x}", fnv1a(&bytes)),
                }))
            }
            Fs::Remote(r) => Ok(r.stat(path, true)?.and_then(|s| {
                (s.kind == RemoteKind::File).then(|| Fingerprint {
                    len: s.len,
                    mtime: s.mtime as i128,
                    sum: s.checksum.unwrap_or_default(),
                })
            })),
        }
    }

    /// Run `f` with this filesystem where blocking is fine: at once for
    /// local files (fast), on the blocking pool for a remote one (each call
    /// is a network round trip).
    pub async fn blocking<T, F>(&self, f: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(Fs) -> T + Send + 'static,
    {
        match self {
            Fs::Local => f(Fs::Local),
            Fs::Remote(_) => {
                let fs = self.clone();
                match tokio::task::spawn_blocking(move || f(fs)).await {
                    Ok(value) => value,
                    Err(e) => std::panic::resume_unwind(e.into_panic()),
                }
            }
        }
    }
}

pub fn too_large(path: &Path, len: u64, max: u64) -> io::Error {
    io::Error::other(format!(
        "{} is {len} bytes; file tools handle files up to {} MiB",
        path.display(),
        max / 1024 / 1024
    ))
}

/// FNV-1a: a fast change detector, not a cryptographic hash.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// A remote path from what the model asked for: absolute paths as given,
/// relative ones from the remote workspace, `..` resolved lexically and
/// never above `/`.
pub fn resolve_remote(root: &Path, requested: &str) -> Result<std::path::PathBuf, String> {
    let requested = requested.trim();
    if requested.is_empty() {
        return Err("empty path".into());
    }
    let candidate = if Path::new(requested).is_absolute() {
        std::path::PathBuf::from(requested)
    } else {
        root.join(requested)
    };
    let mut out = std::path::PathBuf::from("/");
    for component in candidate.components() {
        use std::path::Component::*;
        match component {
            ParentDir => {
                if !out.pop() {
                    return Err(format!("path '{requested}' climbs above /"));
                }
            }
            CurDir | RootDir | Prefix(_) => {}
            Normal(name) => out.push(name),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_paths_resolve_lexically_from_the_remote_workspace() {
        let root = Path::new("/srv/app");
        assert_eq!(
            resolve_remote(root, "src/main.rs").unwrap(),
            Path::new("/srv/app/src/main.rs")
        );
        assert_eq!(
            resolve_remote(root, "../other/./x").unwrap(),
            Path::new("/srv/other/x")
        );
        assert_eq!(
            resolve_remote(root, "/etc/hosts").unwrap(),
            Path::new("/etc/hosts")
        );
        assert!(
            resolve_remote(root, "/../../x").is_err(),
            "climbing above / is refused"
        );
        assert!(resolve_remote(root, "  ").is_err());
    }

    #[test]
    fn local_fingerprints_change_with_content() {
        let dir = casper_testkit::TempDir::new("files");
        let f = dir.join("a.txt");
        std::fs::write(&f, "one").unwrap();
        let fs = Fs::Local;
        let a = fs.fingerprint(&f).unwrap().unwrap();
        assert_eq!(a, fs.fingerprint(&f).unwrap().unwrap());
        std::fs::write(&f, "two").unwrap();
        assert_ne!(a.sum, fs.fingerprint(&f).unwrap().unwrap().sum);
        assert_eq!(fs.fingerprint(&dir.join("none")).unwrap(), None);
        assert_eq!(fs.kind(&dir).unwrap(), Some(Kind::Dir));
        let big = fs.read(&f, 1).unwrap_err();
        assert!(big.to_string().contains("bytes"), "{big}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
