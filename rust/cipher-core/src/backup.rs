// SPDX-License-Identifier: GPL-3.0-only
//! One backup of a safe's file as it was before the first save after it was
//! unlocked. [`FileStorage`] takes it while armed, as the exact bytes on disk
//! just before it replaces them. See `docs/sync.md`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use crate::storage::{self, digest, Digest, FileStorage};

/// What stands between the safe's name and the time in a backup's name.
const MARK: &str = " (backup ";

/// A backup of a safe that is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub path: PathBuf,
    /// When it was taken.
    pub written: SystemTime,
}

#[derive(Debug)]
struct Armed {
    directory: PathBuf,
    /// The time, for the name. The application knows the local one.
    stamp: fn() -> String,
    /// What was kept for a save that then failed, so that trying again every
    /// few seconds does not write it again.
    kept: Option<(PathBuf, Digest)>,
}

#[derive(Debug, Default)]
struct State {
    armed: Option<Armed>,
    /// Why the backup of a save that went ahead was not taken.
    failure: Option<io::Error>,
}

/// Shared between the clones of a [`FileStorage`].
#[derive(Clone, Debug, Default)]
pub(crate) struct Backups(Arc<Mutex<State>>);

impl Backups {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the backup, if one is due, of the file that is about to be
    /// replaced. The earlier one stays until [`replaced`](Self::replaced).
    /// `None` if none is due or there is nothing to keep.
    pub(crate) fn before(
        &self,
        target: &Path,
        expected: Option<&Digest>,
    ) -> Option<io::Result<PathBuf>> {
        let mut state = self.state();
        let armed = state.armed.as_mut()?;
        let expected = expected?;
        if let Some((path, digest)) = &armed.kept {
            if digest == expected && path.is_file() {
                return Some(Ok(path.clone()));
            }
        }
        let bytes = match storage::read_file(target) {
            Ok(bytes) => bytes,
            // There is nothing to keep, and the replacing will say so.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => return Some(Err(error)),
        };
        if digest(&bytes) != *expected {
            // Another version than the expected one is not going to be replaced.
            return Some(Err(io::Error::other("the file changed meanwhile")));
        }
        let taken = keep(armed, target, &bytes, expected);
        if let Ok(path) = &taken {
            armed.kept = Some((path.clone(), *expected));
        }
        Some(taken)
    }

    /// The file was replaced, for the first time since the backup was asked
    /// for: there is no other, and the earlier ones can go if this one is there.
    pub(crate) fn replaced(&self, target: &Path, taken: Option<io::Result<PathBuf>>) {
        let mut state = self.state();
        if state.armed.take().is_none() {
            return;
        }
        match taken {
            Some(Ok(path)) => remove_others(target, &path),
            Some(Err(error)) => state.failure = Some(error),
            None => {}
        }
    }
}

fn stem(target: &Path) -> String {
    storage::short_stem(target)
}

/// The directory of one safe's backups: its name, to be found by, and a part of
/// the hash of its path, to tell two of one name apart. One for every way to
/// spell the path, also while the file is missing.
fn own_directory(directory: &Path, target: &Path) -> PathBuf {
    let real = match (target.parent(), target.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = match parent.as_os_str().is_empty() {
                true => Path::new("."),
                false => parent,
            };
            fs::canonicalize(parent)
                .map(|parent| parent.join(name))
                .ok()
        }
        _ => None,
    };
    let real = real.as_deref().unwrap_or(target);
    let hash = digest(&storage::path_bytes(real.as_os_str()));
    directory.join(format!("{}-{}", stem(target), storage::hex(&hash[..4])))
}

fn private_directory(directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)
}

fn is_backup_name(name: &str, stem: &str) -> bool {
    name.strip_prefix(stem)
        .and_then(|rest| rest.strip_prefix(MARK))
        .is_some_and(|rest| rest.contains(')'))
}

/// The backups in the directory of one safe, the newest first.
fn backups_in(own: &Path, stem: &str) -> io::Result<Vec<Backup>> {
    let entries = match fs::read_dir(own) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| is_backup_name(name, stem))
        {
            found.push(Backup {
                path: entry.path(),
                written: entry.metadata()?.modified()?,
            });
        }
    }
    found.sort_by_key(|backup| std::cmp::Reverse(backup.written));
    Ok(found)
}

/// Write `bytes`, which are what is at `target`, unless the newest backup is
/// just that.
fn keep(armed: &Armed, target: &Path, bytes: &[u8], known: &Digest) -> io::Result<PathBuf> {
    let own = own_directory(&armed.directory, target);
    let stem = stem(target);
    if let Some(newest) = backups_in(&own, &stem)?.into_iter().next() {
        if storage::read_file(&newest.path).is_ok_and(|old| digest(&old) == *known) {
            return Ok(newest.path);
        }
    }
    private_directory(&own)?;
    storage::sync_directory(&armed.directory)?;
    let extension = target
        .extension()
        .map(|extension| format!(".{}", extension.to_string_lossy()))
        .filter(|extension| extension.len() <= 17)
        .unwrap_or_default();
    let path = own.join(format!("{stem}{MARK}{}){extension}", (armed.stamp)()));
    storage::write_copy_to(&path, bytes)?;
    Ok(path)
}

/// Removes the backups that `path` takes the place of, along with what a
/// process that was killed while writing one left behind.
fn remove_others(target: &Path, path: &Path) {
    let Some(entries) = path.parent().and_then(|own| fs::read_dir(own).ok()) else {
        return;
    };
    let stem = stem(target);
    for entry in entries.flatten() {
        let other = entry.file_name();
        let Some(name) = other.to_str() else {
            continue;
        };
        let old = is_backup_name(name, &stem) && Some(&*other) != path.file_name();
        if old || (name.starts_with(".cipher-") && name.ends_with(".tmp")) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

impl FileStorage {
    /// Have the next replacing of the file keep what it replaces, in a
    /// directory of the application's own under `directory`, in place of the
    /// backup taken before. `stamp` gives the time for the backup's name.
    ///
    /// Meant to be called when a safe has been unlocked, so that the backup is
    /// the file as it was before anything was saved.
    pub fn arm_backup(&self, directory: impl Into<PathBuf>, stamp: fn() -> String) {
        let mut state = self.backups.state();
        state.armed = Some(Armed {
            directory: directory.into(),
            stamp,
            kept: None,
        });
        state.failure = None;
    }

    /// No backup is due: what is in the file, which does not open as this safe,
    /// is not to push out the one that is there.
    pub fn disarm_backup(&self) {
        self.backups.state().armed = None;
    }

    /// Why a save went ahead without its backup. Given once.
    pub fn take_backup_failure(&self) -> Option<io::Error> {
        self.backups.state().failure.take()
    }

    /// The newest backup of this file under `directory`.
    pub fn latest_backup(&self, directory: &Path) -> io::Result<Option<Backup>> {
        let target = self.target()?;
        let own = own_directory(directory, &target);
        Ok(backups_in(&own, &stem(&target))?.into_iter().next())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::storage::{ReplaceError, Storage as _};

    fn stamp() -> String {
        "2026-01-02 03-04-05".into()
    }

    fn later() -> String {
        "2026-01-03 03-04-05".into()
    }

    fn scratch(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("cipher-backup-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn save(storage: &FileStorage, contents: &[u8]) {
        let now = storage.read().unwrap();
        storage.replace(contents, Some(&digest(&now))).unwrap();
    }

    fn kept(storage: &FileStorage, backups: &Path) -> Option<Vec<u8>> {
        let backup = storage.latest_backup(backups).unwrap()?;
        Some(fs::read(backup.path).unwrap())
    }

    #[test]
    fn one_backup_of_what_was_there_before_the_first_save() {
        let root = scratch("first");
        let (path, backups) = (root.join("safe.kdbx"), root.join("backups"));
        fs::write(&path, b"one").unwrap();
        let storage = FileStorage::new(&path);
        save(&storage, b"two");
        assert_eq!(kept(&storage, &backups), None, "not armed");

        storage.arm_backup(&backups, stamp);
        assert_eq!(kept(&storage, &backups), None, "nothing saved yet");
        // Clones are the same storage.
        save(&storage.clone(), b"three");
        save(&storage, b"four");
        let backup = storage.latest_backup(&backups).unwrap().unwrap();
        assert_eq!(fs::read(&backup.path).unwrap(), b"two");
        assert_eq!(
            backup.path.file_name().unwrap(),
            "safe (backup 2026-01-02 03-04-05).kdbx"
        );
        let own = backup.path.parent().unwrap();
        assert_eq!(
            (mode(&backups), mode(own), mode(&backup.path)),
            (0o700, 0o700, 0o600)
        );

        // The next unlock replaces it, and only it.
        fs::write(own.join("note"), b"not ours").unwrap();
        storage.arm_backup(&backups, later);
        save(&storage, b"five");
        assert_eq!(kept(&storage, &backups).unwrap(), b"four");
        storage.arm_backup(&backups, stamp);
        storage.disarm_backup();
        save(&storage, b"six");
        assert_eq!(kept(&storage, &backups).unwrap(), b"four");
        assert_eq!(fs::read_dir(own).unwrap().count(), 2);
        assert!(storage.take_backup_failure().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn two_safes_of_one_name_and_a_link() {
        let root = scratch("names");
        let backups = root.join("backups");
        for directory in ["a", "b"] {
            fs::create_dir(root.join(directory)).unwrap();
            fs::write(root.join(directory).join("safe.kdbx"), directory).unwrap();
            let storage = FileStorage::new(root.join(directory).join("safe.kdbx"));
            storage.arm_backup(&backups, stamp);
            save(&storage, b"new");
        }
        std::os::unix::fs::symlink(root.join("a/safe.kdbx"), root.join("link.kdbx")).unwrap();
        for (path, was) in [
            ("a/safe.kdbx", "a"),
            ("b/safe.kdbx", "b"),
            ("link.kdbx", "a"),
        ] {
            let storage = FileStorage::new(root.join(path));
            assert_eq!(kept(&storage, &backups).unwrap(), was.as_bytes(), "{path}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_save_that_does_not_happen_leaves_it_due() {
        let root = scratch("due");
        let (path, backups) = (root.join("safe.kdbx"), root.join("backups"));
        fs::write(&path, b"one").unwrap();
        let storage = FileStorage::new(&path);
        storage.arm_backup(&backups, stamp);
        // Another program wrote it: nothing is replaced, nothing kept.
        let stale = digest(b"zero");
        assert!(matches!(
            storage.replace(b"two", Some(&stale)),
            Err(ReplaceError::Changed)
        ));
        assert_eq!(kept(&storage, &backups), None);
        save(&storage, b"two");
        assert_eq!(kept(&storage, &backups).unwrap(), b"one");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_backup_that_cannot_be_taken_does_not_stop_the_save() {
        let root = scratch("unwritable");
        let (path, backups) = (root.join("safe.kdbx"), root.join("backups"));
        fs::write(&path, b"one").unwrap();
        fs::write(&backups, b"a file where the directory goes").unwrap();
        let storage = FileStorage::new(&path);
        storage.arm_backup(&backups, stamp);
        save(&storage, b"two");
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert!(storage.take_backup_failure().is_some());
        assert!(storage.take_backup_failure().is_none(), "told once");
        // Not later either: what is there by then is not what was asked for.
        fs::remove_file(&backups).unwrap();
        save(&storage, b"three");
        assert_eq!(kept(&storage, &backups), None);
        assert!(storage.take_backup_failure().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    fn names(own: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(own)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_earlier_one_stays_until_the_file_was_replaced() {
        let root = scratch("until");
        let (folder, backups) = (root.join("folder"), root.join("backups"));
        fs::create_dir(&folder).unwrap();
        let path = folder.join("safe.kdbx");
        fs::write(&path, b"one").unwrap();
        let storage = FileStorage::new(&path);
        storage.arm_backup(&backups, stamp);
        save(&storage, b"two");
        let own = own_directory(&backups, &path);

        fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
        let fails = |storage: &FileStorage| {
            let result = storage.replace(b"three", Some(&digest(b"two")));
            assert!(matches!(result, Err(ReplaceError::Io(_))), "{result:?}");
        };
        storage.arm_backup(&backups, later);
        fails(&storage);
        let both = [
            "safe (backup 2026-01-02 03-04-05).kdbx",
            "safe (backup 2026-01-03 03-04-05).kdbx",
        ];
        assert_eq!(names(&own), both);
        // Neither the next attempt nor the next unlock writes it again.
        let written = || fs::metadata(own.join(both[1])).unwrap().modified().unwrap();
        let first = written();
        fails(&storage);
        storage.arm_backup(&backups, || "2026-01-04 03-04-05".into());
        fails(&storage);
        assert_eq!(
            (names(&own), written()),
            (both.map(String::from).to_vec(), first)
        );
        // Unless someone removed it.
        fs::remove_file(own.join(both[1])).unwrap();
        fails(&storage);
        assert_eq!(names(&own).len(), 2);

        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        // Left by processes that were killed, before and after the renaming.
        fs::write(own.join(".cipher-0-1.part.tmp"), b"tw").unwrap();
        save(&storage, b"three");
        assert_eq!(names(&own), ["safe (backup 2026-01-04 03-04-05).kdbx"]);
        assert_eq!(kept(&storage, &backups).unwrap(), b"two");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn what_was_kept_for_a_failed_save_is_not_what_a_later_one_replaces() {
        let root = scratch("failed");
        let (folder, backups) = (root.join("folder"), root.join("backups"));
        fs::create_dir(&folder).unwrap();
        let path = folder.join("safe.kdbx");
        fs::write(&path, b"one").unwrap();
        let storage = FileStorage::new(&path);
        storage.arm_backup(&backups, stamp);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(storage.replace(b"two", Some(&digest(b"one"))).is_err());
        assert_eq!(kept(&storage, &backups).unwrap(), b"one");
        // Another device changes the file before the next attempt.
        fs::write(&path, b"theirs").unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        save(&storage, b"merged");
        assert_eq!(kept(&storage, &backups).unwrap(), b"theirs");
        fs::remove_dir_all(root).unwrap();
    }

    /// Another program writes the file at the last moment. That version is set
    /// aside by the replacing; the backup is still the one that was expected.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_displaced_version_is_not_the_backup() {
        let root = scratch("displaced");
        let (path, backups) = (root.join("safe.kdbx"), root.join("backups"));
        fs::write(&path, b"one").unwrap();
        let storage = FileStorage::new(&path);
        storage.arm_backup(&backups, stamp);
        let theirs = path.clone();
        storage::LAST_MOMENT.set(Some(Box::new(move || {
            fs::write(theirs, b"theirs").unwrap();
        })));
        let result = storage.replace(b"two", Some(&digest(b"one")));
        assert!(
            matches!(result, Err(ReplaceError::Displaced(_))),
            "{result:?}"
        );
        save(&storage, b"three");
        assert_eq!(kept(&storage, &backups).unwrap(), b"one");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_file_that_was_not_there_leaves_the_backup() {
        let root = scratch("missing");
        let (path, backups) = (root.join("safe.kdbx"), root.join("backups"));
        fs::write(&path, b"one").unwrap();
        let storage = FileStorage::new(&path);
        storage.arm_backup(&backups, stamp);
        save(&storage, b"two");
        storage.arm_backup(&backups, later);
        fs::remove_file(&path).unwrap();
        storage.replace(b"three", None).unwrap();
        // This is not how the file was before anything was saved.
        save(&storage, b"four");
        assert_eq!(kept(&storage, &backups).unwrap(), b"one");
        assert!(storage.take_backup_failure().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_directory_however_the_path_is_spelled() {
        let root = scratch("spelled");
        let backups = root.join("backups");
        fs::create_dir_all(root.join("a/b")).unwrap();
        std::os::unix::fs::symlink(root.join("a"), root.join("through")).unwrap();
        fs::write(root.join("a/safe.kdbx"), b"one").unwrap();
        let storage = FileStorage::new(root.join("through/safe.kdbx"));
        storage.arm_backup(&backups, stamp);
        save(&storage, b"two");
        fs::remove_file(root.join("a/safe.kdbx")).unwrap();
        for spelling in ["a/safe.kdbx", "a/b/../safe.kdbx", "through/./safe.kdbx"] {
            let storage = FileStorage::new(root.join(spelling));
            assert_eq!(kept(&storage, &backups).unwrap(), b"one", "{spelling}");
        }
        assert_eq!(fs::read_dir(&backups).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn names_that_are_long_or_odd() {
        use std::os::unix::ffi::OsStrExt;
        let root = scratch("odd");
        let backups = root.join("backups");
        let long = format!("{}.kdbx", "\u{e4}".repeat(124));
        let names: [&[u8]; 7] = [
            long.as_bytes(),
            b"no extension",
            b"...kdbx",
            b".kdbx",
            b"new\nline (backup x) *?.kdbx",
            b"not \xff utf-8.kdbx",
            b"a.extension longer than any",
        ];
        for name in names {
            let path = root.join(std::ffi::OsStr::from_bytes(name));
            fs::write(&path, name).unwrap();
            let storage = FileStorage::new(&path);
            for stamp in [stamp, later] {
                storage.arm_backup(&backups, stamp);
                let was = storage.read().unwrap();
                save(&storage, stamp().as_bytes());
                assert!(storage.take_backup_failure().is_none(), "{path:?}");
                assert_eq!(kept(&storage, &backups).unwrap(), was, "{path:?}");
            }
            let own = own_directory(&backups, &path);
            assert_eq!(own.parent(), Some(&*backups));
            assert_eq!(fs::read_dir(own).unwrap().count(), 1, "{path:?}");
        }
        fs::remove_dir_all(root).unwrap();
    }
}
