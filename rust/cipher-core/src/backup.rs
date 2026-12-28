// SPDX-License-Identifier: GPL-3.0-only
//! Two backups of a safe's file, of the exact bytes on disk just before
//! [`FileStorage`] replaces them: the most recent one, taken before the first
//! save after an unlock or of a new day, and a daily one, which is the last of
//! those from an earlier day. See `docs/sync.md`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use crate::storage::{self, digest, Digest, FileStorage};

/// What stands between the safe's name and the time in the name of the most
/// recent backup.
const MARK: &str = " (backup ";

/// What follows the safe's name in the daily one's. It is one name, so that
/// there is never more than one daily backup.
const DAILY: &str = " (daily backup)";

/// Which of the two backups of a safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupKind {
    /// From before the latest save that took one.
    Recent,
    /// The last one taken on an earlier day than the recent one.
    Daily,
}

/// A backup of a safe that is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub path: PathBuf,
    /// When it was taken.
    pub written: SystemTime,
    pub kind: BackupKind,
}

#[derive(Debug)]
struct Armed {
    directory: PathBuf,
    /// The local time, for the name, starting with the date as `YYYY-MM-DD`.
    /// The application knows the local one.
    stamp: fn() -> String,
    /// The day for which nothing more is due.
    done: Option<String>,
    /// The next replacing takes none.
    skip: bool,
    /// What was kept for a save that then failed, so that trying again every
    /// few seconds does not write it again.
    kept: Option<(PathBuf, Digest)>,
}

impl Armed {
    fn today(&self) -> String {
        day(&(self.stamp)()).to_owned()
    }
}

/// The date of a time stamp. A clock that is set back, another time zone or the
/// end of summer time changes what is stamped next, never what was.
fn day(stamp: &str) -> &str {
    stamp.get(..10).unwrap_or(stamp)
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
    /// replaced. The earlier ones stay until [`replaced`](Self::replaced).
    /// `None` if none is due or there is nothing to keep.
    pub(crate) fn before(
        &self,
        target: &Path,
        expected: Option<&Digest>,
    ) -> Option<io::Result<PathBuf>> {
        let mut state = self.state();
        let armed = state.armed.as_mut()?;
        let expected = expected?;
        let today = armed.today();
        // Only a later day makes another one due: with a clock that was set
        // back, what this unlock kept is not to be pushed out.
        if armed.skip || armed.done.as_ref().is_some_and(|done| today <= *done) {
            return None;
        }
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

    /// The file was replaced: today's backup is settled, and what it takes the
    /// place of can go if it is there.
    pub(crate) fn replaced(&self, target: &Path, taken: Option<io::Result<PathBuf>>) {
        let mut state = self.state();
        let Some(armed) = state.armed.as_mut() else {
            return;
        };
        let today = armed.today();
        armed.skip = false;
        armed.kept = None;
        if armed.done.as_ref().is_none_or(|done| *done < today) {
            armed.done = Some(today.clone());
        }
        match taken {
            Some(Ok(path)) => settle(target, &path, &today),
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

/// The safe's extension, with its dot.
fn extension(target: &Path) -> String {
    target
        .extension()
        .map(|extension| format!(".{}", extension.to_string_lossy()))
        .filter(|extension| extension.len() <= 17)
        .unwrap_or_default()
}

fn daily_name(target: &Path) -> String {
    format!("{}{DAILY}{}", stem(target), extension(target))
}

/// The day in the name of a recent backup, if it is the name of one.
fn backup_day<'a>(name: &'a str, stem: &str) -> Option<&'a str> {
    let rest = name.strip_prefix(stem)?.strip_prefix(MARK)?;
    rest.contains(')').then(|| day(rest))
}

struct Found {
    backup: Backup,
    day: String,
}

/// The recent backups in the directory of one safe, the newest first. There is
/// more than one only while a save is under way or after one did not happen.
fn recent_in(own: &Path, stem: &str) -> io::Result<Vec<Found>> {
    let entries = match fs::read_dir(own) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(day) = name.to_str().and_then(|name| backup_day(name, stem)) else {
            continue;
        };
        found.push(Found {
            day: day.to_owned(),
            backup: Backup {
                path: entry.path(),
                written: entry.metadata()?.modified()?,
                kind: BackupKind::Recent,
            },
        });
    }
    found.sort_by_key(|found| std::cmp::Reverse(found.backup.written));
    Ok(found)
}

/// Write `bytes`, which are what is at `target`, unless there is a backup of
/// just that. It need not be the newest by its time: the clock may have been set
/// back since another one was taken, and a save that keeps failing would then
/// leave one more after every unlock.
fn keep(armed: &Armed, target: &Path, bytes: &[u8], known: &Digest) -> io::Result<PathBuf> {
    let own = own_directory(&armed.directory, target);
    let stem = stem(target);
    let recent = recent_in(&own, &stem)?;
    if let Some(same) = recent
        .into_iter()
        .find(|found| holds(&found.backup.path, known))
    {
        return Ok(same.backup.path);
    }
    private_directory(&own)?;
    storage::sync_directory(&armed.directory)?;
    let (time, extension) = ((armed.stamp)(), extension(target));
    let mut path = own.join(format!("{stem}{MARK}{time}){extension}"));
    // One of the same second is not to go before the file was replaced.
    let mut number = 2;
    while path.exists() {
        path = own.join(format!("{stem}{MARK}{time} {number}){extension}"));
        number += 1;
    }
    storage::write_copy_to(&path, bytes)?;
    Ok(path)
}

fn holds(path: &Path, known: &Digest) -> bool {
    storage::read_file(path).is_ok_and(|bytes| digest(&bytes) == *known)
}

/// `path` is the recent backup from now on. Of the ones before it, the newest
/// of an earlier day becomes the daily one, in the place of the daily one there
/// is; the others go, along with what a process that was killed while writing
/// one left behind.
fn settle(target: &Path, path: &Path, today: &str) {
    let Some(own) = path.parent() else {
        return;
    };
    let stem = stem(target);
    let Ok(new) = storage::read_file(path).map(|bytes| digest(&bytes)) else {
        return;
    };
    let daily = own.join(daily_name(target));
    let mut others = recent_in(own, &stem).unwrap_or_default();
    others.retain(|other| other.backup.path != path);
    // One that holds the same is not worth the daily one there is.
    let differs = |other: &&Found| !holds(&other.backup.path, &new);
    let newest =
        |a: &&Found, b: &&Found| (&a.day, a.backup.written).cmp(&(&b.day, b.backup.written));
    let earlier = others
        .iter()
        .filter(|other| other.day.as_str() < today)
        .filter(differs)
        .max_by(newest)
        // A clock that was set back leaves one from a day still to come. It
        // replaces nothing, but is kept while there is no daily one.
        .or_else(|| {
            others
                .iter()
                .filter(|other| other.day.as_str() > today && !daily.exists())
                .filter(differs)
                .max_by(newest)
        })
        .map(|found| found.backup.path.clone());
    let mut left = None;
    if let Some(earlier) = earlier {
        let renamed = fs::rename(&earlier, &daily).and_then(|()| storage::sync_directory(own));
        if renamed.is_err() {
            // It stays, to be tried again.
            left = Some(earlier);
        }
    }
    for other in others {
        if left.as_ref() != Some(&other.backup.path) {
            let _ = fs::remove_file(&other.backup.path);
        }
    }
    let Ok(entries) = fs::read_dir(own) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|name| name.starts_with(".cipher-") && name.ends_with(".tmp"))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

impl FileStorage {
    /// Have the replacing of the file keep what it replaces, in a directory of
    /// the application's own under `directory`: the next one, and the first of
    /// each later day. `stamp` gives the local time, starting `YYYY-MM-DD`.
    ///
    /// Meant to be called when a safe has been unlocked, so that the backup is
    /// the file as it was before anything was saved.
    pub fn arm_backup(&self, directory: impl Into<PathBuf>, stamp: fn() -> String) {
        let mut state = self.backups.state();
        state.armed = Some(Armed {
            directory: directory.into(),
            stamp,
            done: None,
            skip: false,
            kept: None,
        });
        state.failure = None;
    }

    /// No backup is due from the next replacing: what is in the file, which
    /// does not open as this safe, is not to push out one that is there.
    pub fn disarm_backup(&self) {
        if let Some(armed) = self.backups.state().armed.as_mut() {
            armed.skip = true;
        }
    }

    /// Take back [`disarm_backup`](Self::disarm_backup) if nothing was replaced
    /// since: a later save of a good file is to keep it.
    pub fn rearm_backup(&self) {
        if let Some(armed) = self.backups.state().armed.as_mut() {
            armed.skip = false;
        }
    }

    /// Why a save went ahead without its backup. Given once.
    pub fn take_backup_failure(&self) -> Option<io::Error> {
        self.backups.state().failure.take()
    }

    /// The backups of this file under `directory`: the recent one and then the
    /// daily one, each if it is there.
    pub fn backups(&self, directory: &Path) -> io::Result<Vec<Backup>> {
        let target = self.target()?;
        let own = own_directory(directory, &target);
        let mut backups: Vec<Backup> = recent_in(&own, &stem(&target))?
            .into_iter()
            .take(1)
            .map(|found| found.backup)
            .collect();
        let daily = own.join(daily_name(&target));
        match fs::metadata(&daily) {
            Ok(found) => backups.push(Backup {
                written: found.modified()?,
                path: daily,
                kind: BackupKind::Daily,
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(backups)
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

    fn of_kind(storage: &FileStorage, backups: &Path, kind: BackupKind) -> Option<Backup> {
        let all = storage.backups(backups).unwrap();
        all.into_iter().find(|backup| backup.kind == kind)
    }

    fn kept(storage: &FileStorage, backups: &Path) -> Option<Vec<u8>> {
        let backup = of_kind(storage, backups, BackupKind::Recent)?;
        Some(fs::read(backup.path).unwrap())
    }

    fn daily(storage: &FileStorage, backups: &Path) -> Option<Vec<u8>> {
        let backup = of_kind(storage, backups, BackupKind::Daily)?;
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
        let backup = of_kind(&storage, &backups, BackupKind::Recent).unwrap();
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
        assert_eq!(daily(&storage, &backups).unwrap(), b"two");
        storage.arm_backup(&backups, later);
        storage.disarm_backup();
        save(&storage, b"six");
        save(&storage, b"seven");
        assert_eq!(kept(&storage, &backups).unwrap(), b"four");
        assert_eq!(
            names(own),
            [
                "note",
                "safe (backup 2026-01-03 03-04-05).kdbx",
                "safe (daily backup).kdbx"
            ]
        );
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
        assert_eq!(
            names(&own),
            [
                "safe (backup 2026-01-04 03-04-05).kdbx",
                "safe (daily backup).kdbx"
            ]
        );
        assert_eq!(kept(&storage, &backups).unwrap(), b"two");
        assert_eq!(daily(&storage, &backups).unwrap(), b"one");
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
            assert_eq!(fs::read_dir(own).unwrap().count(), 2, "{path:?}");
            assert_eq!(daily(&FileStorage::new(&path), &backups).unwrap(), name);
        }
        fs::remove_dir_all(root).unwrap();
    }

    thread_local! {
        static CLOCK: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }

    fn clock() -> String {
        CLOCK.with_borrow(Clone::clone)
    }

    fn at(time: &str) {
        CLOCK.set(time.to_owned());
    }

    fn pair(storage: &FileStorage, backups: &Path) -> (Vec<u8>, Vec<u8>) {
        (
            kept(storage, backups).unwrap_or_default(),
            daily(storage, backups).unwrap_or_default(),
        )
    }

    fn both(recent: &str, daily: &str) -> (Vec<u8>, Vec<u8>) {
        (recent.into(), daily.into())
    }

    fn days(name: &str) -> (PathBuf, PathBuf, PathBuf, FileStorage) {
        let root = scratch(name);
        let (path, backups) = (root.join("safe.kdbx"), root.join("backups"));
        fs::write(&path, b"v0").unwrap();
        let storage = FileStorage::new(&path);
        (root, path, backups, storage)
    }

    /// Unlock at `time` and save `contents`.
    fn session(storage: &FileStorage, backups: &Path, time: &str, contents: &str) {
        at(time);
        storage.arm_backup(backups, clock);
        save(storage, contents.as_bytes());
    }

    #[test]
    fn the_last_of_an_earlier_day_becomes_the_daily_one() {
        let (root, path, backups, storage) = days("daily");
        session(&storage, &backups, "2026-03-01 09-00-00", "v1");
        assert_eq!(pair(&storage, &backups), both("v0", ""));
        // The same day: only the recent one moves.
        session(&storage, &backups, "2026-03-01 18-00-00", "v2");
        assert_eq!(pair(&storage, &backups), both("v1", ""));
        session(&storage, &backups, "2026-03-05 09-00-00", "v3");
        assert_eq!(pair(&storage, &backups), both("v2", "v1"));
        session(&storage, &backups, "2026-03-05 10-00-00", "v4");
        assert_eq!(pair(&storage, &backups), both("v3", "v1"));
        session(&storage, &backups, "2026-03-06 09-00-00", "v5");
        assert_eq!(pair(&storage, &backups), both("v4", "v3"));
        let own = own_directory(&backups, &path);
        assert_eq!(names(&own).len(), 2);
        assert_eq!(mode(&own.join("safe (daily backup).kdbx")), 0o600);
        let written: Vec<_> = storage.backups(&backups).unwrap();
        assert!(written[0].written >= written[1].written);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_new_day_takes_one_without_another_unlock() {
        let (root, _, backups, storage) = days("overnight");
        session(&storage, &backups, "2026-03-01 23-59-00", "v1");
        save(&storage, b"v2");
        assert_eq!(pair(&storage, &backups), both("v0", ""));
        at("2026-03-02 00-01-00");
        save(&storage, b"v3");
        save(&storage, b"v4");
        assert_eq!(pair(&storage, &backups), both("v2", "v0"));
        // Back over midnight, by another time zone or a corrected clock:
        // nothing is due, and nothing goes.
        at("2026-03-01 23-30-00");
        save(&storage, b"v5");
        assert_eq!(pair(&storage, &backups), both("v2", "v0"));
        at("2026-03-02 09-00-00");
        save(&storage, b"v6");
        assert_eq!(pair(&storage, &backups), both("v2", "v0"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_clock_that_is_set_back_destroys_neither() {
        let (root, path, backups, storage) = days("back");
        session(&storage, &backups, "2030-01-01 09-00-00", "v1");
        // No daily one yet: the one from the future is kept as that.
        session(&storage, &backups, "2026-03-01 09-00-00", "v2");
        assert_eq!(pair(&storage, &backups), both("v1", "v0"));
        session(&storage, &backups, "2026-03-02 09-00-00", "v3");
        assert_eq!(pair(&storage, &backups), both("v2", "v1"));
        // Set back a day: the daily one stays where it is.
        session(&storage, &backups, "2026-03-01 10-00-00", "v4");
        assert_eq!(pair(&storage, &backups), both("v3", "v1"));
        assert_eq!(names(&own_directory(&backups, &path)).len(), 2);
        // A daily one from the future is replaced like any other.
        session(&storage, &backups, "2030-01-01 09-00-00", "v5");
        session(&storage, &backups, "2030-01-02 09-00-00", "v6");
        assert_eq!(pair(&storage, &backups), both("v5", "v4"));
        session(&storage, &backups, "2026-03-03 09-00-00", "v7");
        session(&storage, &backups, "2026-03-04 09-00-00", "v8");
        assert_eq!(pair(&storage, &backups), both("v7", "v6"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_save_that_fails_over_several_days_keeps_both_and_writes_once() {
        let (root, path, backups, _) = days("stuck");
        let folder = root.join("folder");
        fs::create_dir(&folder).unwrap();
        let moved = folder.join("safe.kdbx");
        fs::rename(path, &moved).unwrap();
        let storage = FileStorage::new(&moved);
        session(&storage, &backups, "2026-03-01 09-00-00", "v1");
        session(&storage, &backups, "2026-03-02 09-00-00", "v2");
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
        for day in 3..9 {
            at(&format!("2026-03-0{day} 09-00-00"));
            assert!(storage.replace(b"v3", Some(&digest(b"v2"))).is_err());
        }
        let own = own_directory(&backups, &moved);
        // The one of the failing save, the one before, and the daily one.
        assert_eq!(names(&own).len(), 3);
        assert_eq!(pair(&storage, &backups), both("v2", "v0"));
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        save(&storage, b"v3");
        assert_eq!(pair(&storage, &backups), both("v2", "v1"));
        assert_eq!(names(&own).len(), 2);
        fs::remove_dir_all(root).unwrap();
    }

    /// A clock that was set back makes the backup of the save that keeps failing
    /// older than the one before it.
    #[test]
    fn a_failing_save_does_not_pile_up_backups_whatever_the_clock_says() {
        let (root, path, backups, storage) = days("pile");
        session(&storage, &backups, "2030-03-01 09-00-00", "v1");
        let own = own_directory(&backups, &path);
        let ahead = std::time::SystemTime::now() + std::time::Duration::from_secs(1 << 26);
        let future = own.join("safe (backup 2030-03-01 09-00-00).kdbx");
        fs::File::options()
            .write(true)
            .open(future)
            .and_then(|file| file.set_modified(ahead))
            .unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        for hour in 10..20 {
            at(&format!("2026-03-01 {hour}-00-00"));
            storage.arm_backup(&backups, clock);
            assert!(storage.replace(b"v2", Some(&digest(b"v1"))).is_err());
        }
        assert_eq!(names(&own).len(), 2, "{:?}", names(&own));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        save(&storage, b"v2");
        assert_eq!(pair(&storage, &backups), both("v1", "v0"));
        fs::remove_dir_all(root).unwrap();
    }

    /// Two unlocks and saves in one second, the second of which fails: the
    /// backup of the first is not to go for it.
    #[test]
    fn a_backup_of_the_same_second_stays_until_the_file_was_replaced() {
        let (root, path, backups, storage) = days("second");
        session(&storage, &backups, "2026-03-01 09-00-00", "v1");
        let own = own_directory(&backups, &path);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        storage.arm_backup(&backups, clock);
        assert!(storage.replace(b"v2", Some(&digest(b"v1"))).is_err());
        let kept: Vec<_> = names(&own)
            .iter()
            .map(|name| fs::read(own.join(name)).unwrap())
            .collect();
        assert_eq!(kept, [b"v1", b"v0"]);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        save(&storage, b"v2");
        assert_eq!(pair(&storage, &backups), both("v1", ""));
        assert_eq!(names(&own).len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_overwrite_that_did_not_happen_does_not_cost_a_backup() {
        let (root, _, backups, storage) = days("rearmed");
        at("2026-03-01 09-00-00");
        storage.arm_backup(&backups, clock);
        storage.disarm_backup();
        storage.rearm_backup();
        save(&storage, b"v1");
        assert_eq!(pair(&storage, &backups), both("v0", ""));
        fs::remove_dir_all(root).unwrap();
    }

    /// The single backup that earlier builds left, also two of them, as a
    /// killed process could.
    #[test]
    fn what_earlier_builds_left_is_taken_up() {
        let (root, path, backups, storage) = days("earlier");
        let own = own_directory(&backups, &path);
        fs::create_dir_all(&own).unwrap();
        let old = own.join("safe (backup 2026-02-01 09-00-00).kdbx");
        fs::write(&old, b"older").unwrap();
        fs::write(own.join("safe (backup 2026-02-02 09-00-00).kdbx"), b"old").unwrap();
        let listed = storage.backups(&backups).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].kind, BackupKind::Recent);
        session(&storage, &backups, "2026-03-01 09-00-00", "v1");
        assert_eq!(pair(&storage, &backups), both("v0", "old"));
        assert_eq!(names(&own).len(), 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_same_bytes_do_not_push_out_the_daily_one() {
        let (root, path, backups, storage) = days("same");
        session(&storage, &backups, "2026-03-01 09-00-00", "v1");
        session(&storage, &backups, "2026-03-02 09-00-00", "v2");
        // Put back by hand to what the recent one holds.
        fs::write(&path, b"v1").unwrap();
        session(&storage, &backups, "2026-03-03 09-00-00", "v3");
        assert_eq!(pair(&storage, &backups), both("v1", "v0"));
        fs::remove_dir_all(root).unwrap();
    }

    /// Something is in the way of the daily backup's name.
    #[test]
    fn an_earlier_one_that_cannot_be_renamed_stays() {
        let directory = scratch("in-the-way");
        let target = directory.join("safe.kdbx");
        let backups = directory.join("backups");
        fs::write(&target, b"first").unwrap();
        let storage = FileStorage::new(&target);
        storage.arm_backup(&backups, stamp);
        save(&storage, b"second");
        let own = own_directory(&backups, &target);
        let daily = own.join(daily_name(&target));
        fs::create_dir_all(daily.join("full")).unwrap();
        storage.arm_backup(&backups, later);
        save(&storage, b"third");
        let mut kept: Vec<Vec<u8>> = recent_in(&own, "safe")
            .unwrap()
            .iter()
            .map(|found| fs::read(&found.backup.path).unwrap())
            .collect();
        kept.sort();
        assert_eq!(kept, [b"first".to_vec(), b"second".to_vec()]);
    }
}
