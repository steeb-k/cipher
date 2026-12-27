// SPDX-License-Identifier: GPL-3.0-only
//! Where a safe's file is kept. A [`Session`](crate::Session) reads and writes
//! only through [`Storage`], so that the application can put a virtual file
//! system or a document provider under it. See `docs/sync.md`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sha2::{Digest as _, Sha256};

use crate::backup::Backups;

/// What tells one version of a file from another without reading it: a size
/// and times, an entity tag, a document version. Equal signatures are taken to
/// mean an unchanged file only when polling; before writing, the contents are
/// compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl Signature {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }
}

/// What a copy kept beside the safe is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyKind {
    /// Changes that could not be written to the safe's file. They are merged
    /// in at the next unlock.
    Recovery,
    /// Something that was given up on the user's request. It is only kept;
    /// nothing reads it back by itself.
    Replaced,
}

impl CopyKind {
    fn word(self) -> &'static str {
        match self {
            CopyKind::Recovery => "recovery",
            CopyKind::Replaced => "replaced",
        }
    }
}

/// The SHA-256 of a file, which stands for one version of it.
pub type Digest = [u8; 32];

pub(crate) fn digest(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}

/// Why the file was not, or may not have been, replaced.
#[derive(Debug, thiserror::Error)]
pub enum ReplaceError {
    /// The file was not the expected one just before replacing it. It is
    /// untouched.
    #[error("the file changed while it was being written")]
    Changed,
    /// The new contents are in place, but what they replaced turned out not to
    /// be the expected version: another program had written the file in the last
    /// moment. That version is kept as the [`CopyKind::Recovery`] copy of this
    /// name and has to be merged in.
    #[error("the file was changed by another program at the same moment")]
    Displaced(String),
    /// The file is untouched.
    #[error("the file could not be written")]
    Io(#[source] io::Error),
    /// The new contents are in place, but may not survive a power cut.
    #[error("the file was written, but it could not be made durable")]
    Unconfirmed(#[source] io::Error),
}

/// Access to one safe's file and to copies kept for it.
pub trait Storage {
    /// The whole file. A missing file is [`io::ErrorKind::NotFound`].
    fn read(&self) -> io::Result<Vec<u8>>;

    /// A cheap description of the file's version, with the same errors.
    fn signature(&self) -> io::Result<Signature>;

    /// Replace the file as a whole, or create it: at no time may it hold part
    /// of `contents`. `expected` is the version that may be replaced, or `None`
    /// if there must be no file. This has to be checked as late as possible, and
    /// if it is not so the file must be left alone. An implementation that can
    /// tell what it replaced checks that too; see [`ReplaceError::Displaced`].
    fn replace(&self, contents: &[u8], expected: Option<&Digest>) -> Result<(), ReplaceError>;

    /// Write a copy beside the file (or wherever the implementation keeps
    /// them), as a whole, and return what it is called. With `replacing`, the
    /// name an earlier call returned, that copy is overwritten; without, no
    /// existing file is.
    fn write_copy(
        &self,
        kind: CopyKind,
        contents: &[u8],
        replacing: Option<&str>,
    ) -> io::Result<String>;

    /// The copies of this kind there are for this file, including what a
    /// process that was killed while writing left behind.
    fn copies(&self, kind: CopyKind) -> io::Result<Vec<String>>;

    fn read_copy(&self, name: &str) -> io::Result<Vec<u8>>;

    fn remove_copy(&self, name: &str) -> io::Result<()>;
}

impl<T: Storage + ?Sized> Storage for Arc<T> {
    fn read(&self) -> io::Result<Vec<u8>> {
        (**self).read()
    }

    fn signature(&self) -> io::Result<Signature> {
        (**self).signature()
    }

    fn replace(&self, contents: &[u8], expected: Option<&Digest>) -> Result<(), ReplaceError> {
        (**self).replace(contents, expected)
    }

    fn write_copy(
        &self,
        kind: CopyKind,
        contents: &[u8],
        replacing: Option<&str>,
    ) -> io::Result<String> {
        (**self).write_copy(kind, contents, replacing)
    }

    fn copies(&self, kind: CopyKind) -> io::Result<Vec<String>> {
        (**self).copies(kind)
    }

    fn read_copy(&self, name: &str) -> io::Result<Vec<u8>> {
        (**self).read_copy(name)
    }

    fn remove_copy(&self, name: &str) -> io::Result<()> {
        (**self).remove_copy(name)
    }
}

/// A file in the file system, through `std::fs`.
///
/// A symbolic link is followed: the file it points to is replaced and the link
/// stays. Copies are kept beside that file, or in a directory of the
/// application's own; see [`with_copies_in`](Self::with_copies_in).
#[derive(Clone, Debug)]
pub struct FileStorage {
    path: PathBuf,
    copies: Option<PathBuf>,
    /// See `backup.rs`.
    pub(crate) backups: Backups,
}

/// As many links as Linux follows.
const MOST_LINKS: usize = 40;

/// Room is left for what is added to a copy's name.
const LONGEST_STEM: usize = 180;

/// A finished temporary file this old belongs to a process that is gone: it
/// normally exists for some milliseconds.
const ABANDONED: Duration = Duration::from_secs(60);

/// The same for one that may still be being written, over a slow network.
const GIVEN_UP: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn random_hex() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("no random numbers"))?;
    Ok(hex(&bytes))
}

#[cfg(unix)]
pub(crate) fn path_bytes(path: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_bytes().to_vec()
}

#[cfg(not(unix))]
pub(crate) fn path_bytes(path: &std::ffi::OsStr) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

/// Tells the temporary files of the safes in one directory apart.
fn tag(target: &Path) -> String {
    hex(&digest(&path_bytes(target.file_name().unwrap_or_default()))[..4])
}

/// Whether a file opened by itself through the document portal, as a Flatpak
/// application without access to the home directory does. Other files can be
/// made beside it, but the portal hides them under other names and has forgotten
/// them after the next login.
fn is_portal_document(target: &Path) -> bool {
    let parts: Vec<_> = target
        .components()
        .filter_map(|part| match part {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect();
    matches!(
        parts[..],
        ["run", "user", _, "doc", _, _] | ["run", "flatpak", "doc", _, _]
    )
}

fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// The file's name without its extension, short enough to add to.
pub(crate) fn short_stem(target: &Path) -> String {
    let mut stem = target
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut end = stem.len().min(LONGEST_STEM);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    stem.truncate(end);
    stem
}

/// Only regular files are read: opening a pipe would wait for a writer.
pub(crate) fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    fs::read(path)
}

#[cfg(unix)]
pub(crate) fn sync_directory(directory: &Path) -> io::Result<()> {
    match File::open(directory)?.sync_all() {
        // Some file systems have no such operation.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

#[cfg(not(unix))]
pub(crate) fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

/// A temporary file that is removed unless it was renamed.
struct Temporary {
    path: PathBuf,
    keep: bool,
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Exchanging two files, and renaming one only if the new name is free, in one
/// step each. `false` if the file system cannot.
#[cfg(target_os = "linux")]
mod steps {
    use std::io;
    use std::path::Path;

    use rustix::fs::{renameat_with, statfs, RenameFlags, CWD};
    use rustix::io::Errno;

    const FUSE: u32 = 0x6573_5546;

    fn rename(from: &Path, to: &Path, how: RenameFlags) -> io::Result<bool> {
        // The document portal takes an exchange for a plain rename: it says
        // that it worked and forgets the old file.
        #[cfg(test)]
        if super::ONLY_RENAME.get() {
            return Ok(false);
        }
        let directory = super::directory_of(to);
        if statfs(directory).is_ok_and(|found| found.f_type as u32 == FUSE) {
            return Ok(false);
        }
        match renameat_with(CWD, from, CWD, to, how) {
            Ok(()) => Ok(true),
            Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn exchange(new: &Path, target: &Path) -> io::Result<bool> {
        rename(new, target, RenameFlags::EXCHANGE)
    }

    pub(super) fn create(new: &Path, target: &Path) -> io::Result<bool> {
        rename(new, target, RenameFlags::NOREPLACE)
    }
}

#[cfg(not(target_os = "linux"))]
mod steps {
    use std::io;
    use std::path::Path;

    pub(super) fn exchange(_new: &Path, _target: &Path) -> io::Result<bool> {
        Ok(false)
    }

    pub(super) fn create(_new: &Path, _target: &Path) -> io::Result<bool> {
        Ok(false)
    }
}

/// Write `contents` to a new file, readable by its owner only unless
/// `like` says otherwise, and make them durable.
fn write_temporary(
    path: PathBuf,
    contents: &[u8],
    like: Option<&fs::Metadata>,
) -> io::Result<Temporary> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let temporary = Temporary { path, keep: false };
    file.write_all(contents)?;
    if let Some(like) = like {
        #[cfg(unix)]
        {
            // A file shared with a group stays shared with it, if this user
            // is in the group. Before the mode, which this can change.
            use std::os::unix::fs::MetadataExt;
            if file.metadata()?.gid() != like.gid() {
                let _ = std::os::unix::fs::fchown(&file, None, Some(like.gid()));
            }
        }
        file.set_permissions(like.permissions())?;
    }
    file.sync_all()?;
    Ok(temporary)
}

/// Write a copy as a whole.
pub(crate) fn write_copy_to(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = directory_of(path);
    let name = format!(".cipher-{}-{}.part.tmp", tag(path), random_hex()?);
    let mut temporary = write_temporary(directory.join(name), contents, None)?;
    fs::rename(&temporary.path, path)?;
    temporary.keep = true;
    sync_directory(directory)
}

#[cfg(test)]
thread_local! {
    /// Run between the last check and the replacing.
    pub(crate) static LAST_MOMENT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };

    /// Act like a file system that cannot exchange files.
    static ONLY_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl FileStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            copies: None,
            backups: Backups::default(),
        }
    }

    /// Keep copies in `directory`, which belongs to the application, instead of
    /// beside the file. Each safe gets a directory of its own in it, named by
    /// the hash of the safe's path. Copies beside the file are still found.
    ///
    /// Needed in a sandbox that gives access to the one file only, where there
    /// is no other place that lasts, and better wherever the safe's directory
    /// might not be writable.
    pub fn with_copies_in(path: impl Into<PathBuf>, directory: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let own = hex(&digest(&path_bytes(path.as_os_str()))[..8]);
        Self {
            copies: Some(directory.into().join(own)),
            path,
            backups: Backups::default(),
        }
    }

    /// When the copy was written, to tell the user which one it is.
    pub fn copy_modified(&self, name: &str) -> io::Result<std::time::SystemTime> {
        fs::metadata(self.copy_path(name)?)?.modified()
    }

    /// The path as given.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file that is read and written: the path with its links followed,
    /// whether or not there is a file at the end.
    pub(crate) fn target(&self) -> io::Result<PathBuf> {
        let mut path = self.path.clone();
        for _ in 0..MOST_LINKS {
            match fs::symlink_metadata(&path) {
                Ok(found) if found.file_type().is_symlink() => {
                    let link = fs::read_link(&path)?;
                    path = directory_of(&path).join(link);
                }
                Ok(_) => return Ok(path),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(path),
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("too many symbolic links"))
    }

    /// The directory of the copies, and what their names start and end with.
    fn copy_names(&self, kind: CopyKind) -> io::Result<(PathBuf, String, String)> {
        let target = self.target()?;
        let part = |part: Option<&std::ffi::OsStr>| {
            part.map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let stem = short_stem(&target);
        let extension = match part(target.extension()) {
            extension if extension.is_empty() || extension.len() > 16 => String::new(),
            extension => format!(".{extension}"),
        };
        Ok((
            directory_of(&target).to_owned(),
            format!("{stem} ({} ", kind.word()),
            format!("){extension}"),
        ))
    }

    fn is_copy_name(name: &str, start: &str, end: &str) -> bool {
        name.strip_prefix(start)
            .and_then(|rest| rest.strip_suffix(end))
            .is_some_and(|id| is_hex(id, 16))
    }

    /// Where the copy of this name is, if it is the name of a copy.
    fn copy_path(&self, name: &str) -> io::Result<PathBuf> {
        for kind in [CopyKind::Recovery, CopyKind::Replaced] {
            let (directory, start, end) = self.copy_names(kind)?;
            if Self::is_copy_name(name, &start, &end) {
                let own = self.copies.as_ref().map(|own| own.join(name));
                return Ok(match own {
                    Some(own) if fs::symlink_metadata(&own).is_ok() => own,
                    _ => directory.join(name),
                });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a copy of this file",
        ))
    }

    /// Turn what killed processes left beside the file into recovery copies. A
    /// finished temporary file holds either what was about to be written or,
    /// after the exchange, the version it replaced, which may be another
    /// program's and unread. An unfinished one holds nothing of use.
    fn collect_abandoned(&self, finished: Duration, unfinished: Duration) -> io::Result<()> {
        let target = self.target()?;
        let directory = directory_of(&target);
        let start = format!(".cipher-{}-", tag(&target));
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(rest) = name.to_str().and_then(|name| name.strip_prefix(&start)) else {
                continue;
            };
            let Ok(found) = entry.metadata() else {
                continue;
            };
            if rest.strip_suffix(".tmp").is_some_and(|id| is_hex(id, 16)) {
                if is_older(&found, finished) {
                    let _ = self.keep_displaced(&entry.path());
                }
            } else if rest
                .strip_suffix(".part.tmp")
                .is_some_and(|id| is_hex(id, 16))
                && is_older(&found, unfinished)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }

    /// Make a temporary file a recovery copy. It is renamed and not copied: a
    /// program that is still writing into it then finishes the copy.
    fn keep_displaced(&self, temporary: &Path) -> io::Result<String> {
        let (directory, start, end) = self.copy_names(CopyKind::Recovery)?;
        let name = format!("{start}{}{end}", random_hex()?);
        fs::rename(temporary, directory.join(&name))?;
        Ok(name)
    }

    /// [`Storage::replace`] without the backup.
    fn replace_file(&self, contents: &[u8], expected: Option<&Digest>) -> Result<(), ReplaceError> {
        let io = ReplaceError::Io;
        let target = self.target().map_err(io)?;
        let old = match fs::metadata(&target) {
            Ok(found) if !found.is_file() => {
                return Err(io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a regular file",
                )));
            }
            // A rename would get around it.
            Ok(found) if found.permissions().readonly() => {
                return Err(io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the file is read-only",
                )));
            }
            Ok(found) => Some(found),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(io(error)),
        };
        let directory = directory_of(&target);
        let start = format!(".cipher-{}-{}", tag(&target), random_hex().map_err(io)?);
        let mut temporary = write_temporary(
            directory.join(format!("{start}.part.tmp")),
            contents,
            old.as_ref(),
        )
        .map_err(io)?;
        // From here on the file is whole, and soon may be the only one with
        // another program's changes, which its name has to show if this
        // process is killed. See `collect_abandoned`.
        let finished = directory.join(format!("{start}.tmp"));
        fs::rename(&temporary.path, &finished).map_err(io)?;
        temporary.path = finished;

        let seen = self.signature().ok();
        if !Self::holds(&target, expected).map_err(io)? {
            return Err(ReplaceError::Changed);
        }
        #[cfg(test)]
        if let Some(hook) = LAST_MOMENT.take() {
            hook();
        }

        if expected.is_none() {
            match steps::create(&temporary.path, &target) {
                Ok(true) => {}
                Ok(false) => fs::rename(&temporary.path, &target).map_err(io)?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(ReplaceError::Changed);
                }
                Err(error) => return Err(io(error)),
            }
            temporary.keep = true;
            return sync_directory(directory).map_err(ReplaceError::Unconfirmed);
        }

        match steps::exchange(&temporary.path, &target) {
            Ok(true) => {}
            Ok(false) => {
                // Nothing will tell what this replaces. Reading took a while, so
                // look once more, the quick way.
                if self.signature().ok() != seen {
                    return Err(ReplaceError::Changed);
                }
                fs::rename(&temporary.path, &target).map_err(io)?;
                temporary.keep = true;
                return sync_directory(directory).map_err(ReplaceError::Unconfirmed);
            }
            // The file was removed in the last moment.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(ReplaceError::Changed);
            }
            Err(error) => return Err(io(error)),
        }
        // The temporary file is now the one that was replaced. It may only go if
        // it is the one that was looked at.
        temporary.keep = true;
        if Self::holds(&temporary.path, expected).unwrap_or(false) {
            temporary.keep = false;
            drop(temporary);
            return sync_directory(directory).map_err(ReplaceError::Unconfirmed);
        }
        let name = self
            .keep_displaced(&temporary.path)
            .map_err(ReplaceError::Unconfirmed)?;
        let _ = sync_directory(directory);
        Err(ReplaceError::Displaced(name))
    }

    fn holds(target: &Path, expected: Option<&Digest>) -> io::Result<bool> {
        match read_file(target) {
            Ok(now) => Ok(Some(&digest(&now)) == expected),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(expected.is_none()),
            Err(error) => Err(error),
        }
    }
}

/// Whether nothing has happened to a file for this long. Goes by the change
/// time, which a rename sets and nobody can set back.
fn is_older(found: &fs::Metadata, age: Duration) -> bool {
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        u64::try_from(found.ctime())
            .ok()
            .map(|seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
    };
    #[cfg(not(unix))]
    let changed = found.modified().ok();
    changed
        .and_then(|changed| SystemTime::now().duration_since(changed).ok())
        .is_some_and(|since| since > age)
}

impl Storage for FileStorage {
    fn read(&self) -> io::Result<Vec<u8>> {
        read_file(&self.target()?)
    }

    fn signature(&self) -> io::Result<Signature> {
        let found = fs::metadata(self.target()?)?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&found.len().to_le_bytes());
        #[cfg(unix)]
        {
            // The inode changes when a file is replaced, and the change time
            // cannot be set back, so that a program that restores the
            // modification time is noticed too.
            use std::os::unix::fs::MetadataExt;
            for part in [found.dev(), found.ino()] {
                bytes.extend_from_slice(&part.to_le_bytes());
            }
            for part in [
                found.mtime(),
                found.mtime_nsec(),
                found.ctime(),
                found.ctime_nsec(),
            ] {
                bytes.extend_from_slice(&part.to_le_bytes());
            }
        }
        #[cfg(not(unix))]
        if let Ok(Ok(since)) = found
            .modified()
            .map(|time| time.duration_since(std::time::UNIX_EPOCH))
        {
            bytes.extend_from_slice(&since.as_nanos().to_le_bytes());
        }
        Ok(Signature(bytes))
    }

    fn replace(&self, contents: &[u8], expected: Option<&Digest>) -> Result<(), ReplaceError> {
        let target = self.target().map_err(ReplaceError::Io)?;
        let backup = self.backups.before(&target, expected);
        let result = self.replace_file(contents, expected);
        if matches!(
            result,
            Ok(()) | Err(ReplaceError::Displaced(_) | ReplaceError::Unconfirmed(_))
        ) {
            self.backups.replaced(&target, backup);
        }
        result
    }

    fn write_copy(
        &self,
        kind: CopyKind,
        contents: &[u8],
        replacing: Option<&str>,
    ) -> io::Result<String> {
        let (beside, start, end) = self.copy_names(kind)?;
        let directory = match &self.copies {
            Some(own) => {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(own)?;
                own.clone()
            }
            None if is_portal_document(&self.target()?) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "a copy beside this file would not last",
                ));
            }
            None => beside,
        };
        let name = match replacing {
            Some(name) if Self::is_copy_name(name, &start, &end) => name.to_owned(),
            _ => format!("{start}{}{end}", random_hex()?),
        };
        write_copy_to(&directory.join(&name), contents)?;
        Ok(name)
    }

    fn copies(&self, kind: CopyKind) -> io::Result<Vec<String>> {
        if kind == CopyKind::Recovery {
            let _ = self.collect_abandoned(ABANDONED, GIVEN_UP);
        }
        let (beside, start, end) = self.copy_names(kind)?;
        let mut names = Vec::new();
        let mut list = |directory: &Path| -> io::Result<()> {
            for entry in fs::read_dir(directory)? {
                if let Some(name) = entry?.file_name().to_str() {
                    if Self::is_copy_name(name, &start, &end) {
                        names.push(name.to_owned());
                    }
                }
            }
            Ok(())
        };
        let found = list(&beside);
        match &self.copies {
            Some(own) => match list(own) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            },
            None => found?,
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn read_copy(&self, name: &str) -> io::Result<Vec<u8>> {
        read_file(&self.copy_path(name)?)
    }

    fn remove_copy(&self, name: &str) -> io::Result<()> {
        fs::remove_file(self.copy_path(name)?)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{Credentials, Kdf, KdfSeed, NewSafeOptions, Safe, Session, Status};

    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "cipher-storage-{name}-{}-{}",
                std::process::id(),
                random_hex().unwrap()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn in_the_last_moment(hook: impl FnOnce() + 'static) {
        LAST_MOMENT.set(Some(Box::new(hook)));
    }

    fn password() -> Credentials {
        Credentials::password("p")
    }

    fn add(safe: &mut Safe, title: &str) {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, title, "u", "p").unwrap();
    }

    fn titles(path: &Path, credentials: Credentials) -> Vec<String> {
        let safe = Safe::open(&fs::read(path).unwrap(), credentials).unwrap();
        let mut titles: Vec<String> = safe
            .entries()
            .map(|e| e.title().unwrap().to_string())
            .collect();
        titles.sort();
        titles
    }

    fn start(place: &Place) -> (PathBuf, Session<FileStorage>) {
        let path = place.0.join("safe.kdbx");
        let safe = Safe::create(NewSafeOptions {
            kdf: Kdf::Aes { rounds: 10 },
            ..NewSafeOptions::default()
        })
        .unwrap()
        .unlock_with(password())
        .unwrap();
        let session = Session::create(FileStorage::new(&path), safe, false).unwrap();
        (path, session)
    }

    /// Another device's file, put in place the way sync clients do.
    fn theirs(path: &Path, change: impl FnOnce(&mut Safe)) -> Vec<u8> {
        let mut safe = Safe::open(&fs::read(path).unwrap(), password()).unwrap();
        change(&mut safe);
        safe.serialize(KdfSeed::Keep).unwrap()
    }

    fn put(path: &Path, bytes: &[u8]) {
        let new = path.with_extension("download");
        fs::write(&new, bytes).unwrap();
        fs::rename(new, path).unwrap();
    }

    #[test]
    fn what_is_replaced_unseen_is_kept() {
        let place = Place::new("kept");
        let path = place.0.join("file");
        fs::write(&path, b"old").unwrap();
        let storage = FileStorage::new(&path);
        let other = path.clone();
        in_the_last_moment(move || put(&other, b"theirs"));
        let error = storage.replace(b"ours", Some(&digest(b"old")));
        let Err(ReplaceError::Displaced(name)) = error else {
            panic!("{error:?}");
        };
        assert_eq!(fs::read(&path).unwrap(), b"ours");
        assert_eq!(storage.read_copy(&name).unwrap(), b"theirs");
        assert_eq!(storage.copies(CopyKind::Recovery).unwrap(), [name]);
    }

    #[test]
    fn a_file_made_in_the_last_moment_is_not_replaced() {
        let place = Place::new("made");
        let path = place.0.join("file");
        let storage = FileStorage::new(&path);
        let other = path.clone();
        in_the_last_moment(move || fs::write(other, b"theirs").unwrap());
        assert!(matches!(
            storage.replace(b"ours", None),
            Err(ReplaceError::Changed)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"theirs");

        // Nor is one put back that was removed.
        let other = path.clone();
        in_the_last_moment(move || fs::remove_file(other).unwrap());
        assert!(matches!(
            storage.replace(b"ours", Some(&digest(b"theirs"))),
            Err(ReplaceError::Changed)
        ));
        assert!(place.names().is_empty());
    }

    /// The other writer does not need to be there anymore to put it back.
    #[test]
    fn a_change_in_the_last_moment_is_merged() {
        let place = Place::new("merged");
        let (path, mut session) = start(&place);
        session.edit(|safe| add(safe, "mine")).unwrap();
        let bytes = theirs(&path, |safe| add(safe, "theirs"));
        let other = path.clone();
        in_the_last_moment(move || put(&other, &bytes));
        let report = session.save();
        assert_eq!(report.status, Status::Written);
        assert_eq!(report.external.unwrap().added.len(), 1);
        assert_eq!(titles(&path, password()), ["mine", "theirs"]);
        assert_eq!(place.names(), ["safe.kdbx"]);
    }

    /// Without an exchange there is a second look, by the signature.
    #[test]
    fn a_file_system_that_only_renames_is_looked_at_twice() {
        ONLY_RENAME.set(true);
        let place = Place::new("rename");
        let (path, mut session) = start(&place);
        session.edit(|safe| add(safe, "mine")).unwrap();
        let bytes = theirs(&path, |safe| add(safe, "theirs"));
        let other = path.clone();
        in_the_last_moment(move || put(&other, &bytes));
        assert_eq!(session.save().status, Status::Written);
        assert_eq!(titles(&path, password()), ["mine", "theirs"]);
        assert_eq!(place.names(), ["safe.kdbx"]);
    }

    #[test]
    fn a_new_password_in_the_last_moment_is_put_back() {
        let place = Place::new("putback");
        let (path, mut session) = start(&place);
        session.edit(|safe| add(safe, "mine")).unwrap();
        let new = || Credentials::password("new");
        let bytes = theirs(&path, |safe| {
            add(safe, "theirs");
            safe.set_credentials(new()).unwrap();
        });
        let (other, copy) = (path.clone(), bytes.clone());
        in_the_last_moment(move || put(&other, &copy));
        assert!(matches!(session.save().status, Status::Failed(_)));
        assert!(session.is_dirty());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        session.reopen_with(new()).unwrap();
        assert_eq!(session.save().status, Status::Written);
        assert_eq!(titles(&path, new()), ["mine", "theirs"]);
        assert_eq!(place.names(), ["safe.kdbx"]);
    }

    /// A program that writes into the file is caught half way, and finishes in
    /// what is by then the recovery copy.
    #[test]
    fn a_half_written_file_in_the_last_moment_is_merged_when_it_is_whole() {
        use std::io::Write as _;
        let place = Place::new("half");
        let (path, mut session) = start(&place);
        session.edit(|safe| add(safe, "mine")).unwrap();
        let bytes = theirs(&path, |safe| add(safe, "theirs"));
        let (send, receive) = std::sync::mpsc::channel();
        let (other, first) = (path.clone(), bytes[..500].to_vec());
        in_the_last_moment(move || {
            let mut file = fs::File::create(other).unwrap();
            file.write_all(&first).unwrap();
            send.send(file).unwrap();
        });
        assert_eq!(session.save().status, Status::Written);
        assert_eq!(titles(&path, password()), ["mine"]);
        assert_eq!(place.names().len(), 2);
        receive.recv().unwrap().write_all(&bytes[500..]).unwrap();
        assert!(session.poll().external.is_some());
        assert_eq!(session.save().status, Status::Written);
        assert_eq!(titles(&path, password()), ["mine", "theirs"]);
        assert_eq!(place.names(), ["safe.kdbx"]);
    }

    /// The new credentials are in the file even if what came in with them
    /// cannot be saved, so the session must not go back to the old ones.
    #[test]
    fn credentials_that_were_written_stay() {
        let place = Place::new("landed");
        let (path, mut session) = start(&place);
        let bytes = theirs(&path, |safe| add(safe, "theirs"));
        let (other, directory) = (path.clone(), place.0.clone());
        in_the_last_moment(move || {
            put(&other, &bytes);
            // The second write fails: no more files can be made.
            in_the_last_moment_of_the_next(directory);
        });
        fn in_the_last_moment_of_the_next(directory: PathBuf) {
            LAST_MOMENT.set(Some(Box::new(move || {
                fs::remove_file(directory.join("safe.kdbx")).unwrap();
            })));
        }
        let new = || Credentials::password("new");
        let error = session.change_credentials(new(), None).unwrap_err();
        assert!(
            matches!(error, crate::ChangeError::ChangedButUnsaved(_)),
            "{error:?}"
        );
        assert!(session.is_dirty());
        assert_eq!(session.overwrite().status, Status::Written);
        assert_eq!(titles(&path, new()), ["theirs"]);
    }

    /// Killed between the exchange and reading what was replaced.
    #[test]
    fn an_abandoned_version_becomes_a_recovery_copy() {
        let place = Place::new("abandoned");
        let (path, session) = start(&place);
        drop(session);
        let bytes = theirs(&path, |safe| add(safe, "theirs"));
        let start = format!(".cipher-{}-0123456789abcdef", tag(&path));
        let finished = place.0.join(format!("{start}.tmp"));
        fs::write(&finished, bytes).unwrap();
        let unfinished = place.0.join(format!("{start}.part.tmp"));
        fs::write(&unfinished, b"half").unwrap();
        // Of another safe.
        let foreign = ".cipher-00000000-0123456789abcdef.tmp";
        fs::write(place.0.join(foreign), b"x").unwrap();
        let storage = FileStorage::new(&path);
        assert!(storage.copies(CopyKind::Recovery).unwrap().is_empty());
        assert!(finished.exists() && unfinished.exists());
        std::thread::sleep(Duration::from_millis(10));
        storage
            .collect_abandoned(Duration::ZERO, Duration::ZERO)
            .unwrap();
        assert!(!finished.exists() && !unfinished.exists());
        let (mut session, unlocked) = Session::open(storage, password()).unwrap();
        assert_eq!(unlocked.recovered.len(), 1);
        assert_eq!(session.save().status, Status::Written);
        assert_eq!(titles(&path, password()), ["theirs"]);
        assert_eq!(place.names(), [foreign, "safe.kdbx"]);
    }

    #[test]
    fn a_document_of_the_portal_is_known() {
        for (path, single) in [
            ("/run/user/1000/doc/3f2a/safe.kdbx", true),
            ("/run/flatpak/doc/3f2a/safe.kdbx", true),
            ("/run/user/1000/doc/3f2a/folder/safe.kdbx", false),
            ("/home/user/doc/3f2a/safe.kdbx", false),
        ] {
            assert_eq!(is_portal_document(Path::new(path)), single, "{path}");
        }
    }
}
