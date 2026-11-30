//! The gateway session that consecutive runs of the tool share.
//!
//! The gateway only has room for about 20 web sessions, and shows protected pages to nobody else until
//! old ones expire, 10 to 15 minutes after they were last used. Any request without a session cookie
//! starts a session, even for a page that needs no login. A tool that starts over on every run locks
//! its own user out after a few minutes of scripting. So the session cookie is kept in a private file.
//!
//! The gateway also keeps per-session page state (see [`crate::settings`]), so two programs must not
//! use one session at the same time. The file is locked while it is in use, and long-running programs
//! should use a session of their own.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A locked session file.
#[derive(Debug)]
pub struct SessionStore {
    path: PathBuf,
    file: File,
}

/// The contents of a session file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Saved {
    /// The value of the session cookie.
    pub cookie: Option<String>,
}

impl SessionStore {
    /// The file that the session called `name` on the gateway at `host` is stored in.
    ///
    /// `None` if this user has no private directory for it.
    #[must_use]
    pub fn default_path(host: &str, name: &str) -> Option<PathBuf> {
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let base = match var("XDG_RUNTIME_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => match var("XDG_CACHE_HOME") {
                Some(dir) => PathBuf::from(dir),
                None => PathBuf::from(var("HOME")?).join(".cache"),
            },
        };
        let host: String = host
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Some(
            base.join("att-bgw320-config")
                .join(format!("{host}.{name}")),
        )
    }

    /// Opens and locks a session file. Calls `waiting` once if another program holds the lock.
    ///
    /// # Errors
    ///
    /// When the file cannot be created or locked.
    pub fn open(path: &Path, waiting: impl FnOnce()) -> Result<Self> {
        let failed = |source| Error::SessionFile {
            path: path.display().to_string(),
            source,
        };
        if let Some(dir) = path.parent() {
            create_private_dir(dir).map_err(failed)?;
        }
        let file = open_private(path).map_err(failed)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                waiting();
                file.lock().map_err(failed)?;
            }
            Err(TryLockError::Error(source)) => return Err(failed(source)),
        }
        Ok(Self {
            path: path.to_owned(),
            file,
        })
    }

    /// The fingerprint of an access code that the gateway rejected. All sessions with a gateway share it,
    /// whose files only differ in their extension.
    pub(crate) fn rejected(&self) -> Option<String> {
        fs::read_to_string(self.path.with_extension("rejected"))
            .ok()
            .filter(|text| !text.is_empty())
    }

    /// Stores or removes the fingerprint of a rejected access code.
    pub(crate) fn set_rejected(&self, fingerprint: Option<&str>) -> Result<()> {
        let path = self.path.with_extension("rejected");
        let result = match fingerprint {
            Some(fingerprint) => open_private(&path).and_then(|mut file| {
                file.set_len(0)?;
                file.write_all(fingerprint.as_bytes())
            }),
            None => match fs::remove_file(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                result => result,
            },
        };
        result.map_err(|source| Error::SessionFile {
            path: path.display().to_string(),
            source,
        })
    }

    /// Reads the file. A file that does not make sense counts as empty.
    pub(crate) fn load(&mut self) -> Saved {
        let mut text = String::new();
        let read = self
            .file
            .seek(SeekFrom::Start(0))
            .and_then(|_| self.file.read_to_string(&mut text));
        match read {
            Ok(_) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => Saved::default(),
        }
    }

    /// Replaces the contents of the file.
    pub(crate) fn save(&mut self, saved: &Saved) -> Result<()> {
        let text = serde_json::to_string(saved).expect("the contents are plain strings");
        self.file
            .seek(SeekFrom::Start(0))
            .and_then(|_| self.file.set_len(0))
            .and_then(|()| self.file.write_all(text.as_bytes()))
            .and_then(|()| self.file.flush())
            .map_err(|source| Error::SessionFile {
                path: self.path.display().to_string(),
                source,
            })
    }
}

fn open_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contents_survive_and_shrink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("gateway.cli");
        let long = Saved {
            cookie: Some("x".repeat(100)),
        };
        let mut store = SessionStore::open(&path, || panic!("not locked")).unwrap();
        assert_eq!(store.load(), Saved::default());
        store.save(&long).unwrap();
        assert_eq!(store.load(), long);
        let short = Saved::default();
        store.save(&short).unwrap();
        drop(store);
        let mut store = SessionStore::open(&path, || panic!("not locked")).unwrap();
        assert_eq!(store.load(), short);
    }

    #[test]
    fn unreadable_contents_count_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.cli");
        fs::write(&path, "not json").unwrap();
        let mut store = SessionStore::open(&path, || ()).unwrap();
        assert_eq!(store.load(), Saved::default());
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("gateway.cli");
        drop(SessionStore::open(&path, || ()).unwrap());
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[test]
    fn rejections_are_shared_by_all_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let open = |name| SessionStore::open(&dir.path().join(name), || ()).unwrap();
        let (cli, monitor) = (open("192.0.2.1.cli"), open("192.0.2.1.monitor"));
        let other = open("192.0.2.2.cli");
        assert_eq!(monitor.rejected(), None);
        cli.set_rejected(Some("abc")).unwrap();
        assert_eq!(monitor.rejected().as_deref(), Some("abc"));
        assert_eq!(other.rejected(), None);
        monitor.set_rejected(Some("d")).unwrap();
        assert_eq!(cli.rejected().as_deref(), Some("d"));
        monitor.set_rejected(None).unwrap();
        monitor.set_rejected(None).unwrap();
        assert_eq!(cli.rejected(), None);
    }

    #[test]
    fn a_second_program_waits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.cli");
        let first = SessionStore::open(&path, || ()).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let second = std::thread::spawn({
            let path = path.clone();
            move || SessionStore::open(&path, || sender.send(()).unwrap()).map(drop)
        });
        receiver.recv().unwrap();
        drop(first);
        second.join().unwrap().unwrap();
    }

    #[test]
    fn hosts_cannot_escape_the_directory() {
        let path = SessionStore::default_path("../../etc/x:80", "cli").unwrap();
        assert!(path.ends_with(".._.._etc_x_80.cli"), "{path:?}");
    }
}
