// SPDX-License-Identifier: GPL-3.0-only
//! Shared by the tests of sessions and their storage.

#![allow(dead_code)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cipher_core::{
    CopyKind, Digest, FileStorage, ReplaceError, Safe, Session, Signature, Status, Storage, Uuid,
};

use crate::support::*;

/// A directory of its own for one test, removed afterward.
pub struct Directory(pub PathBuf);

impl Directory {
    pub fn new(name: &str) -> Self {
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "session-{name}-{}-{}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        set_mode(&self.0, 0o700);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
}

type Hook = Box<dyn FnMut() + Send>;

/// What goes wrong with the next operations.
#[derive(Default)]
pub struct Faults {
    /// Run before the last check of a replace, once.
    pub before_check: Option<Hook>,
    /// Run before the last check of every replace.
    pub every_check: Option<Hook>,
    /// Fail replaces after half of the contents went somewhere else.
    pub fail_replace: bool,
    /// Put something else in the file after a successful replace.
    pub garble_after_replace: bool,
    /// Replace, then say it may not be durable.
    pub unconfirmed: bool,
    pub fail_copies: bool,
    /// Write only half of a copy and say that all is well.
    pub garble_copies: bool,
    /// Report the same signature whatever the file holds, as a file system
    /// with coarse times might.
    pub frozen_signature: bool,
    pub replaces: usize,
    pub reads: usize,
}

/// A file storage that can be made to fail.
#[derive(Clone)]
pub struct Faulty {
    pub file: FileStorage,
    pub faults: Arc<Mutex<Faults>>,
}

impl Faulty {
    pub fn new(path: &Path) -> Self {
        Self {
            file: FileStorage::new(path),
            faults: Arc::default(),
        }
    }
}

fn broken() -> io::Error {
    io::Error::new(io::ErrorKind::StorageFull, "injected")
}

impl Storage for Faulty {
    fn read(&self) -> io::Result<Vec<u8>> {
        self.faults.lock().unwrap().reads += 1;
        self.file.read()
    }

    fn signature(&self) -> io::Result<Signature> {
        if self.faults.lock().unwrap().frozen_signature {
            return Ok(Signature::new(*b"same"));
        }
        self.file.signature()
    }

    fn replace(&self, contents: &[u8], expected: Option<&Digest>) -> Result<(), ReplaceError> {
        let (hook, every, fail, garble, unconfirmed) = {
            let mut faults = self.faults.lock().unwrap();
            faults.replaces += 1;
            (
                faults.before_check.take(),
                faults.every_check.take(),
                faults.fail_replace,
                faults.garble_after_replace,
                faults.unconfirmed,
            )
        };
        if fail {
            let half = &contents[..contents.len() / 2];
            std::fs::write(self.file.path().with_extension("partial"), half).unwrap();
            return Err(ReplaceError::Io(broken()));
        }
        if let Some(mut hook) = hook {
            hook();
        }
        if let Some(mut every) = every {
            every();
            self.faults.lock().unwrap().every_check = Some(every);
        }
        self.file.replace(contents, expected)?;
        if garble {
            std::fs::write(self.file.path(), &contents[..100]).unwrap();
        }
        if unconfirmed {
            return Err(ReplaceError::Unconfirmed(broken()));
        }
        Ok(())
    }

    fn write_copy(
        &self,
        kind: CopyKind,
        contents: &[u8],
        replacing: Option<&str>,
    ) -> io::Result<String> {
        if self.faults.lock().unwrap().fail_copies {
            return Err(broken());
        }
        let garble = self.faults.lock().unwrap().garble_copies;
        let length = contents.len() / if garble { 2 } else { 1 };
        self.file.write_copy(kind, &contents[..length], replacing)
    }

    fn copies(&self, kind: CopyKind) -> io::Result<Vec<String>> {
        self.file.copies(kind)
    }

    fn read_copy(&self, name: &str) -> io::Result<Vec<u8>> {
        self.file.read_copy(name)
    }

    fn remove_copy(&self, name: &str) -> io::Result<()> {
        self.file.remove_copy(name)
    }
}

pub type TestSession = Session<Faulty>;

/// Write a safe with these entries to a new file.
pub fn create(path: &Path, titles: &[&str]) {
    let mut safe = new_safe();
    let root = root(&safe);
    for title in titles {
        safe.add_entry(root, title, "user", "first").unwrap();
    }
    write_safe(path, &mut safe);
}

pub fn write_safe(path: &Path, safe: &mut Safe) {
    let bytes = safe.serialize(cipher_core::KdfSeed::Keep).unwrap();
    std::fs::write(path, bytes).unwrap();
}

pub fn session(path: &Path) -> TestSession {
    Session::open(Faulty::new(path), credentials()).unwrap().0
}

pub fn on_disk(path: &Path) -> Safe {
    open(&std::fs::read(path).unwrap())
}

pub fn add(session: &mut TestSession, title: &str) -> Uuid {
    session
        .edit(|safe| {
            let root = root(safe);
            safe.add_entry(root, title, "user", "first").unwrap()
        })
        .unwrap()
}

/// Change a password the way the application does.
pub fn set_password(session: &mut TestSession, title: &str, password: &str) {
    session
        .edit(|safe| {
            let id = entry(safe, title);
            safe.save_history(id).unwrap();
            safe.set_password(id, password).unwrap();
        })
        .unwrap();
}

pub fn session_titles(session: &TestSession) -> Vec<String> {
    titles(session.safe().unwrap())
}

pub fn save_ok(session: &mut TestSession) {
    let report = session.save();
    assert_eq!(report.status, Status::Written, "{report:?}");
    assert!(!session.is_dirty());
}

pub fn recoveries(session: &TestSession) -> Vec<String> {
    session.storage().copies(CopyKind::Recovery).unwrap()
}

pub fn replaced(session: &TestSession) -> Vec<String> {
    session.storage().copies(CopyKind::Replaced).unwrap()
}
