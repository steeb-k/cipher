// SPDX-License-Identifier: GPL-3.0-only
//! One unlocked safe and the file it is kept in, which other devices also
//! change. See `docs/sync.md`.
//!
//! Plain blocking code with no threads of its own: a user interface calls it
//! from a worker thread and mirrors [`Session::is_locked`],
//! [`Session::is_dirty`] and [`Session::problem`] afterward.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::mem::discriminant;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use crate::kdbx::{Kdf, OuterCipher};
use crate::merge::{adopt_merged, merge, MergeResult};
use crate::storage::{digest, CopyKind, Digest, ReplaceError, Signature, Storage};
use crate::time::Time;
use crate::xml::{Element, Node};
use crate::{Credentials, Error, KdfSeed, Safe, Uuid};

/// How often a save starts over when the file keeps changing under it.
const ATTEMPTS: usize = 5;

/// Two writes within this time may give a file the same times. FAT counts in
/// steps of two seconds, and nothing in use is coarser.
const SETTLED: Duration = Duration::from_secs(2);

/// What [`ProblemKind::Unmergeable`] says of a file that is not this safe's.
pub const ANOTHER_SAFE: &str = "it is another safe";

/// Why a safe could not be opened.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    #[error("wrong password or key")]
    WrongCredentials,
    #[error("the key file cannot be used: {0}")]
    BadKeyFile(String),
    #[error("the file is damaged or is not a safe: {0}")]
    Damaged(String),
    #[error("the safe cannot be read by this program: {0}")]
    Unsupported(String),
    #[error("there is no such file")]
    NotFound,
    #[error("the file cannot be read: {1}")]
    Io(io::ErrorKind, String),
    #[error("the session is already unlocked")]
    AlreadyUnlocked,
}

impl From<Error> for OpenError {
    fn from(error: Error) -> Self {
        let text = error.to_string();
        match error {
            Error::WrongKey => OpenError::WrongCredentials,
            Error::BadKeyFile(_) => OpenError::BadKeyFile(text),
            Error::UnsupportedVersion(..) | Error::Unsupported(_) | Error::TooLarge(_) => {
                OpenError::Unsupported(text)
            }
            _ => OpenError::Damaged(text),
        }
    }
}

impl From<io::Error> for OpenError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => OpenError::NotFound,
            kind => OpenError::Io(kind, error.to_string()),
        }
    }
}

/// What is wrong.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProblemKind {
    /// The changed file cannot be opened, so it was left as it is.
    #[error("the file was changed elsewhere and cannot be opened: {0}")]
    Unreadable(OpenError),
    #[error("the changed file cannot be merged with the copy in memory: {0}")]
    Unmergeable(String),
    /// The KDF seed of the file changed, and with it the challenge for the
    /// hardware key: ask it for [`Session::file_kdf_seed`] and call
    /// [`Session::reopen_with`].
    #[error("the file's key derivation seed changed; the hardware key has to be asked again")]
    SeedChanged,
    #[error("the safe's file is gone")]
    Missing,
    #[error("the file cannot be read: {1}")]
    ReadFailed(io::ErrorKind, String),
    #[error("the file cannot be written: {1}")]
    WriteFailed(io::ErrorKind, String),
    /// The file may or may not hold what was written.
    #[error("what was written could not be confirmed: {0}")]
    Unverified(String),
    /// The safe in memory cannot be turned into a file that reads back.
    #[error("the safe cannot be written: {0}")]
    Unsaveable(String),
    #[error("the file kept changing while it was being saved")]
    KeepsChanging,
}

/// Something that went wrong with the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub kind: ProblemKind,
    /// The name of the recovery copy that holds what is in memory, if there is
    /// one.
    pub recovery: Option<String>,
    /// Why no recovery copy could be written although one was wanted.
    pub recovery_error: Option<String>,
}

/// What a changed file brought, by UUID of entries and groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExternalChanges {
    pub added: Vec<Uuid>,
    /// Different in content or moved.
    pub changed: Vec<Uuid>,
    pub removed: Vec<Uuid>,
    /// Name, description or default user name of the safe.
    pub details_changed: bool,
    /// What the copy in memory held that the file did not.
    pub contributed: MergeResult,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Everything in memory is in the file.
    Written,
    /// Nothing was written. [`Session::is_dirty`] says whether something
    /// still has to be.
    Unchanged,
    /// Also kept in [`Session::problem`].
    Failed(Problem),
    /// The session is locked; nothing was done.
    Locked,
}

/// The result of one operation on the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub status: Status,
    /// Set if the safe in memory was replaced by one made from a changed file,
    /// after which whatever was held from it has to be looked up again.
    pub external: Option<ExternalChanges>,
}

impl Report {
    fn locked() -> Self {
        Self {
            status: Status::Locked,
            external: None,
        }
    }
}

/// What unlocking did besides reading the file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unlocked {
    /// Recovery copies merged in that the file lacked something of. They are
    /// removed once a save has succeeded.
    pub recovered: Vec<String>,
    /// Recovery copies that do not open with these credentials. They were left
    /// where they are, for [`Session::merge_copy`].
    pub unmerged: Vec<String>,
    /// Recovery copies that other credentials would not help with: they are
    /// damaged, cannot be read or merged, or are of another safe that was at
    /// this path. They were left where they are.
    pub unusable: Vec<String>,
}

/// How [`Session::save_before_exit`] left things.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitOutcome {
    /// There was nothing to write.
    Clean,
    /// Written to the safe's file.
    Saved,
    /// Not in the safe's file, but in this recovery copy.
    SetAside(String),
    /// Only in memory.
    NotSaved(Problem),
}

/// Why credentials could not be changed. They are then as they were, unless
/// the problem is [`ProblemKind::Unverified`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChangeError {
    #[error("the session is locked")]
    Locked,
    #[error("these credentials cannot be used: {0}")]
    Refused(String),
    #[error("the hardware response was not computed for the file's current seed")]
    SeedChanged,
    #[error("{}", .0.kind)]
    Failed(Problem),
    /// The file was written with the new credentials, and they are the ones to
    /// use from now on, but something that came in from another program at that
    /// moment is not saved yet.
    #[error("the credentials were changed, but then {}", .0.kind)]
    ChangedButUnsaved(Problem),
}

/// Why a new safe was not written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CreateError {
    #[error("there is already a file of that name")]
    Exists,
    #[error("{0}")]
    Failed(ProblemKind),
}

fn same_key(a: &Credentials, b: &Credentials) -> bool {
    matches!((a.composite(), b.composite()), (Ok(a), Ok(b)) if *a == *b)
}

/// A version of the file that was read or written.
#[derive(Clone)]
struct Seen {
    signature: Option<Signature>,
    digest: Digest,
    at: Instant,
    /// The contents were compared again when the signature was old enough that
    /// a later change has to show in it.
    settled: bool,
}

impl Seen {
    /// The signature has to have been taken before the contents were read.
    fn now(signature: Option<Signature>, digest: Digest) -> Self {
        Self {
            signature,
            digest,
            at: Instant::now(),
            settled: false,
        }
    }

    /// Whether the signature says well enough that the file is still this.
    fn is_still(&self, signature: &Option<Signature>) -> bool {
        signature.is_some()
            && self.signature == *signature
            && (self.settled || self.at.elapsed() < SETTLED)
    }

    /// The contents were found to be the same again.
    fn confirm(&mut self, signature: Option<Signature>) {
        if self.signature == signature {
            self.settled |= self.at.elapsed() >= SETTLED;
        } else {
            *self = Self::now(signature, self.digest);
        }
    }
}

/// A version of the file that could not be taken in, so that it is not
/// decrypted again every time the file is looked at.
#[derive(Clone)]
struct Rejected {
    seen: Seen,
    kind: ProblemKind,
}

struct Open {
    safe: Safe,
    /// What the file is encrypted with. They differ from those of `safe` while
    /// a change of credentials is not yet written.
    file_credentials: Credentials,
    /// The settings of the file, to tell which were changed here.
    file_settings: Settings,
    /// Nothing was in the safe when it was opened, so that what two devices
    /// have added since may have nothing in common.
    began_blank: bool,
    /// The file as it was last read or written; `None` when it is to be
    /// created.
    baseline: Option<Seen>,
    rejected: Option<Rejected>,
    dirty: bool,
    /// Whether this session has written the file, so that memory can be the
    /// only place for what was saved here if the file is then replaced.
    wrote: bool,
    /// Whether the file was last written with the credentials of `safe`.
    landed: bool,
    /// Whether the last write gave up what is in the file.
    gave_up: bool,
    /// This session's recovery copy and the digest of its contents.
    recovery: Option<(String, Digest)>,
    /// Whether the recovery copy holds what is in memory now.
    recovery_current: bool,
    /// Recovery copies merged into memory and not yet written to the file, as
    /// they were when they were read.
    merged_copies: Vec<(String, Digest)>,
    /// Recovery copies of versions a save displaced that did not open, because
    /// their writer was not done with them, and what the file was encrypted with
    /// until then.
    unread: Vec<(String, Credentials)>,
    /// How often `safe` was replaced.
    reloads: u64,
    exit: Option<ExitOutcome>,
}

impl Open {
    fn memory_changed(&mut self) {
        self.recovery_current = false;
        self.exit = None;
    }
}

/// One safe, unlocked or locked, and its file.
pub struct Session<S: Storage> {
    storage: S,
    open: Option<Open>,
    locked: bool,
    problem: Option<Problem>,
    seed: KdfSeed,
    /// Counts what [`Open::reloads`] does not: the safes of earlier unlocks.
    revision: u64,
}

/// Every entry and group by UUID: where it is and what it says itself.
fn items(safe_root: &Element) -> BTreeMap<String, (String, Element)> {
    fn walk(group: &Element, parent: &str, out: &mut BTreeMap<String, (String, Element)>) {
        for child in group.elements() {
            if child.name != "Group" && child.name != "Entry" {
                continue;
            }
            let id = child.text_of("UUID");
            let own = if child.name == "Group" {
                let mut own = child.clone();
                own.children.retain(|node| {
                    !matches!(node, Node::Element(e) if e.name == "Group" || e.name == "Entry")
                        && !matches!(node, Node::Text(_))
                });
                own
            } else {
                child.clone()
            };
            out.insert(id.clone(), (parent.to_owned(), own));
            if child.name == "Group" {
                walk(child, &id, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    if let Some(root) = safe_root.child("Root") {
        walk(root, "", &mut out);
    }
    out
}

fn differences(before: &Safe, after: &Safe, contributed: MergeResult) -> ExternalChanges {
    let old = items(&before.document().root);
    let new = items(&after.document().root);
    let id = |text: &String| Uuid::decode(text);
    ExternalChanges {
        added: new
            .keys()
            .filter(|key| !old.contains_key(*key))
            .filter_map(id)
            .collect(),
        changed: new
            .iter()
            .filter(|(key, value)| old.get(*key).is_some_and(|old| old != *value))
            .filter_map(|(key, _)| id(key))
            .collect(),
        removed: old
            .keys()
            .filter(|key| !new.contains_key(*key))
            .filter_map(id)
            .collect(),
        details_changed: before.database_name() != after.database_name()
            || before.description() != after.description()
            || before.default_username() != after.default_username(),
        contributed,
    }
}

fn settings_changed(safe: &Safe) -> Option<Time> {
    let meta = safe.document().root.child("Meta")?;
    Time::parse(&meta.text_of("SettingsChanged"))
}

/// The settings of the container, and the history limits.
#[derive(Clone, Copy, PartialEq)]
struct Settings {
    cipher: Option<OuterCipher>,
    compressed: Option<bool>,
    kdf: Option<Kdf>,
    limits: (Option<u64>, Option<u64>),
}

impl Settings {
    fn of(safe: &Safe) -> Self {
        Self {
            cipher: safe.cipher().ok(),
            compressed: safe.compressed().ok(),
            kdf: safe.kdf().ok(),
            limits: (safe.history_max_items(), safe.history_max_size()),
        }
    }
}

/// Give `target` those settings of `source` that were changed here since
/// `base`, the file they came from, and all of them if `source` says that its
/// settings were changed later. Returns whether anything was different.
fn carry_settings(
    target: &mut Safe,
    source: &Safe,
    base: Option<&Settings>,
) -> Result<bool, Error> {
    let later = settings_changed(source) > settings_changed(target);
    let (ours, theirs) = (Settings::of(source), Settings::of(target));
    let mut carried = false;
    macro_rules! wanted {
        ($field:ident) => {
            ours.$field != theirs.$field && (later || base.is_some_and(|b| b.$field != ours.$field))
        };
    }
    if wanted!(cipher) {
        target.set_cipher(source.cipher()?);
        carried = true;
    }
    if wanted!(compressed) {
        target.set_compressed(source.compressed()?);
        carried = true;
    }
    if wanted!(kdf) {
        target.set_kdf(source.kdf()?)?;
        carried = true;
    }
    if wanted!(limits) {
        target.set_history_limits(ours.limits.0, ours.limits.1);
        carried = true;
    }
    Ok(carried)
}

/// Bring both to one format, so that they can be merged. Only a side that is
/// KDBX 3.1 while the other is already 4 is converted.
fn same_format(a: &mut Safe, b: &mut Safe) -> Result<bool, Error> {
    let (old, new) = match (a.version().major, b.version().major) {
        (3, 4) => (a, b),
        (4, 3) => (b, a),
        _ => return Ok(false),
    };
    old.upgrade_to_kdbx4(new.kdf()?)?;
    Ok(true)
}

/// Open a file for merging. One with protected values that are noise is
/// damaged, since merging it would save the noise.
fn open_checked(bytes: &[u8], credentials: &Credentials) -> Result<Safe, OpenError> {
    let safe = Safe::open(bytes, credentials.clone())?;
    if safe.unreadable_strings() != 0 {
        return Err(OpenError::Damaged(
            "protected values are not text".to_owned(),
        ));
    }
    Ok(safe)
}

/// Run `change` with the credentials out of its reach. A panic is handed back,
/// so that the safe is as usable afterward as it was.
fn while_sealed<T>(safe: &mut Safe, change: impl FnOnce(&mut Safe) -> T) -> std::thread::Result<T> {
    safe.sealed = true;
    let result = catch_unwind(AssertUnwindSafe(|| change(safe)));
    safe.sealed = false;
    result
}

impl Open {
    fn new(safe: Safe, credentials: Credentials, baseline: Option<Seen>) -> Self {
        Self {
            file_settings: Settings::of(&safe),
            began_blank: is_blank(&safe),
            safe,
            file_credentials: credentials,
            baseline,
            rejected: None,
            dirty: false,
            wrote: false,
            landed: false,
            gave_up: false,
            recovery: None,
            recovery_current: false,
            merged_copies: Vec::new(),
            unread: Vec::new(),
            reloads: 0,
            exit: None,
        }
    }

    /// The same state again, to go back to.
    fn snapshot(&self) -> Self {
        Self {
            safe: self.safe.duplicate(),
            file_credentials: self.file_credentials.clone(),
            file_settings: self.file_settings,
            began_blank: self.began_blank,
            baseline: self.baseline.clone(),
            rejected: self.rejected.clone(),
            dirty: self.dirty,
            wrote: self.wrote,
            landed: self.landed,
            gave_up: self.gave_up,
            recovery: self.recovery.clone(),
            recovery_current: self.recovery_current,
            merged_copies: self.merged_copies.clone(),
            unread: self.unread.clone(),
            reloads: self.reloads,
            exit: self.exit.clone(),
        }
    }

    /// Replace the safe in memory by the file's, with what only memory has
    /// merged into it. With `theirs`, the file is opened with those and keeps
    /// them. On an error nothing has changed.
    fn take_in(
        &mut self,
        bytes: &[u8],
        theirs: Option<&Credentials>,
    ) -> Result<ExternalChanges, ProblemKind> {
        let ours = self.safe.credentials.clone();
        let (mut file, file_credentials) = match theirs {
            Some(theirs) => (
                open_checked(bytes, theirs).map_err(ProblemKind::Unreadable)?,
                theirs.clone(),
            ),
            None => match open_checked(bytes, &self.file_credentials) {
                Ok(file) => (file, self.file_credentials.clone()),
                Err(error) => match open_checked(bytes, &ours) {
                    Ok(file) => (file, ours.clone()),
                    // A program that draws a new seed for every save, such as
                    // KeePassXC. The password may well be the same.
                    Err(_)
                        if error == OpenError::WrongCredentials
                            && self.file_credentials.uses_challenge_response()
                            && crate::kdf_seed(bytes).ok() != self.safe.kdf_seed().ok() =>
                    {
                        return Err(ProblemKind::SeedChanged);
                    }
                    Err(_) => return Err(ProblemKind::Unreadable(error)),
                },
            },
        };
        let unmergeable = |error: Error| ProblemKind::Unmergeable(error.to_string());
        // Somebody put another safe in this one's place. Merging would mix them,
        // and with `theirs` this one would get the other's password. The root
        // group tells, unless it is the one that the Python application gives
        // every safe; then something else has to be in both. A file with a new
        // password and nothing in it is no better, unless nothing is here either.
        let stranger = !has_common_past(&self.safe, &file)
            || (theirs.is_some() && is_blank(&file) && !is_blank(&self.safe));
        let another = (file.root_uuid().is_some() && file.root_uuid() != self.safe.root_uuid())
            || (stranger && !self.began_blank && has_stock_root(&file));
        if another {
            return Err(ProblemKind::Unmergeable(ANOTHER_SAFE.to_owned()));
        }
        let file_settings = Settings::of(&file);
        let mut memory = self.safe.duplicate();
        let noise = memory.unreadable_strings() != 0;
        if noise && self.dirty {
            return Err(ProblemKind::Unsaveable(
                "protected values are not text".to_owned(),
            ));
        }
        let mut carried = same_format(&mut file, &mut memory).map_err(unmergeable)?;
        carried |=
            carry_settings(&mut file, &memory, Some(&self.file_settings)).map_err(unmergeable)?;
        // A change of credentials made here and not yet written.
        if theirs.is_none() && !same_key(&ours, &file_credentials) {
            if ours.uses_challenge_response() && file.kdf_seed().ok() != memory.kdf_seed().ok() {
                return Err(ProblemKind::SeedChanged);
            }
            file.set_credentials(ours).map_err(unmergeable)?;
            carried = true;
        }
        let (safe, contributed) = if noise {
            (file, MergeResult::default())
        } else {
            let adopted = adopt_merged(file, &memory);
            if let Some(error) = adopted.error {
                return Err(ProblemKind::Unmergeable(error.to_string()));
            }
            (adopted.safe, adopted.contributed)
        };
        let changes = differences(&self.safe, &safe, contributed);
        self.safe = safe;
        self.file_credentials = file_credentials;
        self.file_settings = file_settings;
        self.rejected = None;
        self.dirty |= carried || contributed.target_changed();
        self.reloads += 1;
        self.memory_changed();
        Ok(changes)
    }

    /// The safe in memory as a file that has been read back.
    fn verified_bytes(safe: &mut Safe, seed: KdfSeed) -> Result<Vec<u8>, ProblemKind> {
        if safe.unreadable_strings() != 0 {
            return Err(ProblemKind::Unsaveable(
                "protected values are not text".to_owned(),
            ));
        }
        let seed = if safe.credentials.uses_challenge_response() {
            KdfSeed::Keep
        } else {
            seed
        };
        let unsaveable = |error: Error| ProblemKind::Unsaveable(error.to_string());
        let bytes = safe.serialize(seed).map_err(unsaveable)?;
        safe.verify_written(&bytes, &safe.credentials)
            .map_err(unsaveable)?;
        Ok(bytes)
    }

    /// Make sure there is a recovery copy of what is in memory.
    fn set_aside(&mut self, storage: &impl Storage) -> Result<String, String> {
        // Another session may have merged it in and removed it, or written its
        // own changes to it. Those are not in memory here, so such a copy is
        // left alone and another one made.
        let known = self.recovery.as_ref().and_then(|(name, written)| {
            let there = storage.read_copy(name).ok()?;
            (digest(&there) == *written).then(|| name.clone())
        });
        if let (true, Some(name)) = (self.recovery_current, &known) {
            return Ok(name.clone());
        }
        let bytes =
            Self::verified_bytes(&mut self.safe, KdfSeed::Keep).map_err(|kind| kind.to_string())?;
        let name = storage
            .write_copy(CopyKind::Recovery, &bytes, known.as_deref())
            .map_err(|error| error.to_string())?;
        if !storage.read_copy(&name).is_ok_and(|back| back == bytes) {
            return Err("the recovery copy does not read back".to_owned());
        }
        self.recovery = Some((name.clone(), digest(&bytes)));
        self.recovery_current = true;
        Ok(name)
    }

    /// Describe a problem, keeping a recovery copy if memory may be the only
    /// place something is.
    fn problem(&mut self, storage: &impl Storage, kind: ProblemKind) -> Problem {
        let wanted = match &kind {
            ProblemKind::Unsaveable(_) => false,
            ProblemKind::Missing
            | ProblemKind::ReadFailed(..)
            | ProblemKind::Unverified(_)
            | ProblemKind::Unreadable(OpenError::Damaged(_)) => true,
            _ => self.dirty || self.wrote,
        };
        let mut problem = Problem {
            kind,
            recovery: None,
            recovery_error: None,
        };
        if wanted {
            match self.set_aside(storage) {
                Ok(name) => problem.recovery = Some(name),
                Err(error) => problem.recovery_error = Some(error),
            }
        }
        problem
    }

    /// Look at the file and take in what changed. `by_signature` trusts an
    /// unchanged signature. With `overwrite`, what cannot be taken in is kept
    /// as a copy and given up.
    fn catch_up(
        &mut self,
        storage: &impl Storage,
        by_signature: bool,
        overwrite: bool,
    ) -> Result<Option<ExternalChanges>, ProblemKind> {
        let failed = |error: io::Error| match error.kind() {
            io::ErrorKind::NotFound => ProblemKind::Missing,
            kind => ProblemKind::ReadFailed(kind, error.to_string()),
        };
        let mut changes = self.take_in_unread(storage);
        // Before reading, so that a change in between is seen next time.
        let signature = storage.signature().ok();
        if by_signature {
            if let Some(baseline) = &self.baseline {
                if baseline.is_still(&signature) {
                    return Ok(changes);
                }
            }
            if let Some(rejected) = &self.rejected {
                if rejected.seen.is_still(&signature) {
                    return Err(rejected.kind.clone());
                }
            }
        }
        let bytes = match storage.read() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if overwrite {
                    self.give_up_file(None);
                    return Ok(changes);
                }
                return Err(ProblemKind::Missing);
            }
            Err(error) => return Err(failed(error)),
        };
        let found = digest(&bytes);
        if let Some(baseline) = self.baseline.as_mut().filter(|b| b.digest == found) {
            baseline.confirm(signature);
            self.rejected = None;
            if !self.dirty && self.recovery.is_some() {
                // The file is good again and holds everything.
                self.remove_copies(storage);
            }
            return Ok(changes);
        }
        let taken = match &mut self.rejected {
            Some(rejected) if rejected.seen.digest == found => {
                rejected.seen.confirm(signature.clone());
                Err(rejected.kind.clone())
            }
            _ => self.take_in(&bytes, None),
        };
        match taken {
            Ok(theirs) => {
                self.baseline = Some(Seen::now(signature, found));
                if !self.dirty {
                    // The file holds everything, recovery copies included.
                    self.remove_copies(storage);
                }
                note(&mut changes, theirs);
                Ok(changes)
            }
            Err(_) if overwrite => {
                storage
                    .write_copy(CopyKind::Replaced, &bytes, None)
                    .and_then(|name| storage.read_copy(&name))
                    .and_then(|back| match back == bytes {
                        true => Ok(()),
                        false => Err(io::Error::other("the copy does not read back")),
                    })
                    .map_err(|error| ProblemKind::WriteFailed(error.kind(), error.to_string()))?;
                self.give_up_file(Some(Seen::now(signature, found)));
                Ok(changes)
            }
            Err(kind) => {
                if !matches!(&self.rejected, Some(rejected) if rejected.seen.digest == found) {
                    self.rejected = Some(Rejected {
                        seen: Seen::now(signature, found),
                        kind: kind.clone(),
                    });
                }
                Err(kind)
            }
        }
    }

    /// The file may be replaced although it was not taken in. What is in memory
    /// is then not in the file, edited or not.
    fn give_up_file(&mut self, seen: Option<Seen>) {
        self.baseline = seen;
        self.rejected = None;
        self.gave_up = true;
        self.dirty = true;
        self.exit = None;
    }

    /// Bring the file up to date with memory. If that fails, what was given up
    /// for it is not given up.
    fn write(
        &mut self,
        storage: &impl Storage,
        seed: KdfSeed,
        overwrite: bool,
        external: &mut Option<ExternalChanges>,
    ) -> Result<bool, ProblemKind> {
        let known = self.baseline.clone();
        self.gave_up = false;
        self.landed = false;
        let result = self.try_to_write(storage, seed, overwrite, external);
        if result.is_err() && self.gave_up {
            self.baseline = known;
            self.rejected = None;
        }
        result
    }

    fn try_to_write(
        &mut self,
        storage: &impl Storage,
        seed: KdfSeed,
        overwrite: bool,
        external: &mut Option<ExternalChanges>,
    ) -> Result<bool, ProblemKind> {
        let mut unverified: Option<String> = None;
        for _ in 0..ATTEMPTS {
            // Not what was only just written here and did not read back.
            let overwrite = overwrite && unverified.is_none();
            match self.catch_up(storage, false, overwrite) {
                Ok(Some(changes)) => note(external, changes),
                Ok(None) => {}
                Err(kind) => {
                    return Err(match (unverified, kind) {
                        (
                            Some(reason),
                            ProblemKind::Unreadable(_)
                            | ProblemKind::Missing
                            | ProblemKind::ReadFailed(..),
                        ) => ProblemKind::Unverified(reason),
                        (_, kind) => kind,
                    });
                }
            }
            if !self.dirty && !overwrite {
                return Ok(self.landed);
            }
            let bytes = Self::verified_bytes(&mut self.safe, seed)?;
            let written = digest(&bytes);
            let expected = self.baseline.as_ref().map(|b| b.digest);
            let displaced = match storage.replace(&bytes, expected.as_ref()) {
                Ok(()) => None,
                Err(ReplaceError::Displaced(name)) => Some(name),
                Err(ReplaceError::Changed) => continue,
                Err(ReplaceError::Io(error)) => {
                    return Err(ProblemKind::WriteFailed(error.kind(), error.to_string()));
                }
                Err(ReplaceError::Unconfirmed(error)) => {
                    self.dirty = true;
                    self.landed = true;
                    return Err(ProblemKind::Unverified(error.to_string()));
                }
            };
            self.landed = true;
            let signature = storage.signature().ok();
            let reason = match storage.read() {
                Ok(back) if back == bytes => None,
                Ok(_) => Some("the file does not hold what was written".to_owned()),
                Err(error) => Some(error.to_string()),
            };
            if let Some(reason) = reason {
                // Either the storage is at fault, or another program wrote the
                // file right after, which is no fault at all. Look again.
                self.dirty = true;
                let theirs = self.file_credentials.clone();
                self.unread.extend(displaced.map(|name| (name, theirs)));
                unverified = Some(reason);
                continue;
            }
            let before = self.baseline.replace(Seen::now(signature, written));
            let theirs =
                std::mem::replace(&mut self.file_credentials, self.safe.credentials.clone());
            self.file_settings = Settings::of(&self.safe);
            self.rejected = None;
            self.dirty = false;
            self.wrote = true;
            if let Some(name) = displaced {
                match self.take_in_displaced(storage, &name, &theirs) {
                    Ok(None) => {}
                    Ok(Some(changes)) => {
                        note(external, changes);
                        continue;
                    }
                    Err(ProblemKind::Unreadable(OpenError::Damaged(_)))
                    | Err(ProblemKind::ReadFailed(..)) => self.unread.push((name, theirs)),
                    // Such as a safe with a new password. It would have been
                    // left alone a moment earlier, so it is put back.
                    Err(kind) => {
                        self.dirty = true;
                        let back = storage.read_copy(&name).is_ok_and(|theirs| {
                            storage.replace(&theirs, Some(&written)).is_ok()
                                && storage.read().is_ok_and(|now| now == theirs)
                        });
                        if back {
                            let _ = storage.remove_copy(&name);
                            self.baseline = before;
                            self.landed = false;
                        }
                        return Err(kind);
                    }
                }
            }
            self.remove_copies(storage);
            return Ok(true);
        }
        Err(ProblemKind::KeepsChanging)
    }

    /// Merge in a version of the file that was replaced unseen. `None` if there
    /// was nothing new in it, and it is then removed.
    fn take_in_displaced(
        &mut self,
        storage: &impl Storage,
        name: &str,
        credentials: &Credentials,
    ) -> Result<Option<ExternalChanges>, ProblemKind> {
        let bytes = storage
            .read_copy(name)
            .map_err(|error| ProblemKind::ReadFailed(error.kind(), error.to_string()))?;
        let theirs = open_checked(&bytes, credentials)
            .or_else(|error| open_checked(&bytes, &self.safe.credentials).map_err(|_| error))
            .map_err(ProblemKind::Unreadable)?;
        let before = self.safe.duplicate();
        let (_, changed) = self.merge_in(theirs)?;
        if !changed && !self.dirty {
            let _ = storage.remove_copy(name);
            return Ok(None);
        }
        self.merged_copies.push((name.to_owned(), digest(&bytes)));
        if !changed {
            // Memory has it, but not yet the file.
            return Ok(None);
        }
        Ok(Some(differences(
            &before,
            &self.safe,
            MergeResult::default(),
        )))
    }

    /// Try the displaced versions again whose writer was not done.
    fn take_in_unread(&mut self, storage: &impl Storage) -> Option<ExternalChanges> {
        let mut changes = None;
        for (name, credentials) in std::mem::take(&mut self.unread) {
            match self.take_in_displaced(storage, &name, &credentials) {
                Ok(Some(more)) => note(&mut changes, more),
                Ok(None) => {}
                Err(ProblemKind::ReadFailed(io::ErrorKind::NotFound, _)) => {}
                Err(_) => self.unread.push((name, credentials)),
            }
        }
        changes
    }

    /// Remove the recovery copies whose contents are now elsewhere.
    fn remove_copies(&mut self, storage: &impl Storage) {
        self.recovery_current = false;
        for (name, known) in self
            .recovery
            .take()
            .into_iter()
            .chain(self.merged_copies.drain(..))
        {
            // Another session may have put more into its copy since it was read
            // here. One that stays is merged again, which does no harm.
            if storage
                .read_copy(&name)
                .is_ok_and(|now| digest(&now) == known)
            {
                let _ = storage.remove_copy(&name);
            }
        }
    }

    /// Merge another copy of the safe into memory. Returns also whether memory
    /// is any different.
    fn merge_in(&mut self, mut other: Safe) -> Result<(MergeResult, bool), ProblemKind> {
        let unmergeable = |error: Error| ProblemKind::Unmergeable(error.to_string());
        let mut memory = self.safe.duplicate();
        let mut changed = same_format(&mut memory, &mut other).map_err(unmergeable)?;
        changed |= carry_settings(&mut memory, &other, None).map_err(unmergeable)?;
        let result = merge(&mut memory, &other)
            .map_err(|error| ProblemKind::Unmergeable(error.to_string()))?;
        changed |= result.target_changed();
        if changed {
            self.safe = memory;
            self.dirty = true;
            self.reloads += 1;
            self.memory_changed();
        }
        Ok((result, changed))
    }

    /// A safe of its own that has a copy's name, because it was at this path
    /// before, is none of this one's.
    fn is_same_safe(&self, other: &Safe) -> bool {
        other.root_uuid() == self.safe.root_uuid()
    }

    fn merge_recovery_copies(&mut self, storage: &impl Storage) -> Unlocked {
        let mut outcome = Unlocked::default();
        let Ok(names) = storage.copies(CopyKind::Recovery) else {
            return outcome;
        };
        for name in names {
            if self.merged_copies.iter().any(|(merged, _)| *merged == name) {
                continue;
            }
            let Ok(bytes) = storage.read_copy(&name) else {
                outcome.unusable.push(name);
                continue;
            };
            let other = match open_checked(&bytes, &self.safe.credentials) {
                Ok(other) if self.is_same_safe(&other) => other,
                Err(OpenError::WrongCredentials) => {
                    outcome.unmerged.push(name);
                    continue;
                }
                _ => {
                    outcome.unusable.push(name);
                    continue;
                }
            };
            let found = digest(&bytes);
            match self.merge_in(other) {
                Ok((_, true)) => {
                    self.merged_copies.push((name.clone(), found));
                    outcome.recovered.push(name);
                }
                // Nothing in it that is not in memory already, and so in the
                // file, unless that is still to be written.
                Ok((_, false)) if !self.dirty => {
                    let _ = storage.remove_copy(&name);
                }
                Ok((_, false)) => self.merged_copies.push((name, found)),
                Err(_) => outcome.unusable.push(name),
            }
        }
        outcome
    }
}

fn note(all: &mut Option<ExternalChanges>, more: ExternalChanges) {
    match all {
        Some(all) => all.absorb(more),
        None => *all = Some(more),
    }
}

impl ExternalChanges {
    fn absorb(&mut self, later: ExternalChanges) {
        for id in later.added {
            if !self.added.contains(&id) {
                self.added.push(id);
            }
        }
        for id in later.changed {
            if !self.changed.contains(&id) && !self.added.contains(&id) {
                self.changed.push(id);
            }
        }
        for id in later.removed {
            self.added.retain(|other| *other != id);
            self.changed.retain(|other| *other != id);
            if !self.removed.contains(&id) {
                self.removed.push(id);
            }
        }
        self.details_changed |= later.details_changed;
        let changed = self.contributed.changed || later.contributed.changed;
        self.contributed = later.contributed;
        self.contributed.changed = changed;
    }
}

/// The root groups of the stock databases that the Python application and its
/// predecessors have copied for every new safe (issue #20).
const STOCK_ROOTS: [&str; 3] = [
    "14J2CaBO8I7R8zfVcxq3cw==",
    "hTBSto7YXsm9GPKkTU67Fg==",
    "ofHIb71T+4H22hiI6Hd3oA==",
];

fn has_stock_root(safe: &Safe) -> bool {
    safe.root_uuid()
        .is_some_and(|root| STOCK_ROOTS.contains(&root.encode().as_str()))
}

/// The entries and groups that are or were in the safe, without the root group.
fn known_ids(safe: &Safe) -> HashSet<Uuid> {
    safe.groups()
        .skip(1)
        .filter_map(|group| group.uuid())
        .chain(safe.entries().filter_map(|entry| entry.uuid()))
        .chain(safe.deleted_ids())
        .collect()
}

/// Nothing is or was in it.
fn is_blank(safe: &Safe) -> bool {
    known_ids(safe).is_empty()
}

/// Whether some entry or group, now or once, was in both, or one of the two has
/// never held any. The root groups are not looked at.
fn has_common_past(one: &Safe, other: &Safe) -> bool {
    let (one, other) = (known_ids(one), known_ids(other));
    one.is_empty() || other.is_empty() || !one.is_disjoint(&other)
}

impl<S: Storage> Session<S> {
    /// A locked session.
    pub fn new(storage: S) -> Self {
        Self {
            storage,
            open: None,
            locked: true,
            problem: None,
            seed: KdfSeed::Keep,
            revision: 0,
        }
    }

    /// Write a new safe and give back its session, unlocked. With `over`, a file
    /// that is there already is replaced, and kept as a copy, for when the user
    /// chose its name and said so; otherwise it is an error.
    pub fn create(storage: S, mut safe: Safe, over: bool) -> Result<Self, CreateError> {
        let bytes = Open::verified_bytes(&mut safe, KdfSeed::Keep).map_err(CreateError::Failed)?;
        let failed = |error: io::Error| {
            CreateError::Failed(ProblemKind::WriteFailed(error.kind(), error.to_string()))
        };
        let old = match storage.read() {
            Ok(_) if !over => return Err(CreateError::Exists),
            Ok(old) => {
                // An empty file is what some file choosers leave.
                if !old.is_empty() {
                    storage
                        .write_copy(CopyKind::Replaced, &old, None)
                        .map_err(failed)?;
                }
                Some(digest(&old))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(failed(error)),
        };
        match storage.replace(&bytes, old.as_ref()) {
            Ok(()) => {}
            Err(ReplaceError::Changed) => return Err(CreateError::Exists),
            Err(ReplaceError::Io(error)) => return Err(failed(error)),
            Err(error) => {
                return Err(CreateError::Failed(ProblemKind::Unverified(
                    error.to_string(),
                )));
            }
        }
        let signature = storage.signature().ok();
        if !storage.read().is_ok_and(|back| back == bytes) {
            return Err(CreateError::Failed(ProblemKind::Unverified(
                "the file does not hold what was written".to_owned(),
            )));
        }
        let credentials = safe.credentials.clone();
        let seen = Seen::now(signature, digest(&bytes));
        let mut session = Self::new(storage);
        let mut open = Open::new(safe, credentials, Some(seen));
        open.wrote = true;
        session.open = Some(open);
        session.locked = false;
        Ok(session)
    }

    /// A session that is unlocked.
    pub fn open(storage: S, credentials: Credentials) -> Result<(Self, Unlocked), OpenError> {
        let mut session = Self::new(storage);
        let unlocked = session.unlock(credentials)?;
        Ok((session, unlocked))
    }

    /// Read the file, or take up again what [`lock`](Self::lock) had to keep
    /// in memory, and merge in recovery copies.
    pub fn unlock(&mut self, credentials: Credentials) -> Result<Unlocked, OpenError> {
        if !self.locked {
            return Err(OpenError::AlreadyUnlocked);
        }
        if let Some(open) = &self.open {
            if !same_key(&credentials, &open.safe.credentials)
                && !same_key(&credentials, &open.file_credentials)
            {
                return Err(OpenError::WrongCredentials);
            }
        } else {
            let signature = self.storage.signature().ok();
            let bytes = self.storage.read()?;
            let safe = Safe::open(&bytes, credentials.clone())?;
            let seen = Seen::now(signature, digest(&bytes));
            self.open = Some(Open::new(safe, credentials, Some(seen)));
            self.problem = None;
        }
        self.locked = false;
        let Some(open) = &mut self.open else {
            return Ok(Unlocked::default());
        };
        open.exit = None;
        Ok(open.merge_recovery_copies(&self.storage))
    }

    /// The recovery copies there are, which can be asked for while locked.
    pub fn recovery_copies(&self) -> io::Result<Vec<String>> {
        self.storage.copies(CopyKind::Recovery)
    }

    /// Unlock with a recovery copy in place of the safe's file, for when that
    /// is gone or damaged. The session is dirty: [`save`](Self::save) merges
    /// with a file that is good by then, and one that is still gone or damaged
    /// takes [`overwrite`](Self::overwrite), since it may be on its way.
    pub fn unlock_from_copy(
        &mut self,
        name: &str,
        credentials: Credentials,
    ) -> Result<Unlocked, OpenError> {
        if !self.locked || self.open.is_some() {
            return Err(OpenError::AlreadyUnlocked);
        }
        let bytes = self.storage.read_copy(name)?;
        let safe = open_checked(&bytes, &credentials)?;
        let mut open = Open::new(safe, credentials, None);
        open.dirty = true;
        open.merged_copies.push((name.to_owned(), digest(&bytes)));
        let mut unlocked = open.merge_recovery_copies(&self.storage);
        // While nothing is added, this is the copy of what is in memory; and
        // what is added goes into it instead of into one more.
        open.recovery = Some((name.to_owned(), digest(&bytes)));
        open.recovery_current = unlocked.recovered.is_empty();
        unlocked.recovered.insert(0, name.to_owned());
        self.open = Some(open);
        self.problem = None;
        self.locked = false;
        Ok(unlocked)
    }

    /// A number that changes whenever the safe in memory was replaced by
    /// another, by whatever call. What was held from it before has to be
    /// looked up again.
    pub fn revision(&self) -> u64 {
        self.revision + self.open.as_ref().map_or(0, |open| open.reloads)
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Whether something is in memory that is not known to be in the safe's
    /// file. Can be true of a locked session, if it could be written nowhere.
    pub fn is_dirty(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.dirty)
    }

    /// The last thing that went wrong. It stays until
    /// [`clear_problem`](Self::clear_problem), another problem, or one of the
    /// operations that resolve it.
    pub fn problem(&self) -> Option<&Problem> {
        self.problem.as_ref()
    }

    pub fn clear_problem(&mut self) {
        self.problem = None;
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// The safe, unless locked.
    pub fn safe(&self) -> Option<&Safe> {
        self.open
            .as_ref()
            .filter(|_| !self.locked)
            .map(|open| &open.safe)
    }

    /// Whether saves keep the KDF seed (the default, as in the Python
    /// application) or draw a new one. With a hardware response in the key it
    /// is always kept.
    pub fn set_seed_policy(&mut self, seed: KdfSeed) {
        self.seed = seed;
    }

    /// The KDF seed a hardware key has to be asked about: that of the safe in
    /// memory if there is one, which there also is in a locked session that
    /// had to keep it, and otherwise the file's.
    pub fn kdf_seed(&self) -> Result<Vec<u8>, OpenError> {
        match &self.open {
            Some(open) => Ok(open.safe.kdf_seed()?),
            None => Ok(crate::kdf_seed(&self.storage.read()?)?),
        }
    }

    /// The KDF seed of the file as it is now, for
    /// [`reopen_with`](Self::reopen_with).
    pub fn file_kdf_seed(&self) -> Result<Vec<u8>, OpenError> {
        Ok(crate::kdf_seed(&self.storage.read()?)?)
    }

    fn unlocked(&mut self) -> Option<&mut Open> {
        self.open.as_mut().filter(|_| !self.locked)
    }

    /// Change the safe. It is dirty afterward if the change made a difference.
    /// `None` if locked.
    ///
    /// Credentials are changed with
    /// [`change_credentials`](Self::change_credentials) only. In here
    /// `Safe::set_credentials` is an error, since nothing would check that a
    /// hardware response fits the seed of the file it is then written with.
    pub fn edit<T>(&mut self, change: impl FnOnce(&mut Safe) -> T) -> Option<T> {
        let open = self.unlocked()?;
        // The settings are not all in the document, and the time in it that says
        // when they changed counts seconds.
        let state = |safe: &Safe| (safe.version(), Settings::of(safe));
        let before = (open.safe.document().clone(), state(&open.safe));
        let result = while_sealed(&mut open.safe, change);
        if *open.safe.document() != before.0 || state(&open.safe) != before.1 {
            open.dirty = true;
            open.rejected = None;
            open.memory_changed();
        }
        // What was changed before a panic counts as changed.
        Some(result.unwrap_or_else(|panic| resume_unwind(panic)))
    }

    /// Change the safe without that being a reason to write it: an entry opened
    /// for the user to fill in, taking it out again, or the time something was
    /// looked at. The next save writes it along with everything else. `None`
    /// if locked.
    pub fn edit_quietly<T>(&mut self, change: impl FnOnce(&mut Safe) -> T) -> Option<T> {
        let open = self.unlocked()?;
        let result = while_sealed(&mut open.safe, change);
        Some(result.unwrap_or_else(|panic| resume_unwind(panic)))
    }

    /// Change the safe and write it, or leave no trace of the change, for
    /// someone who is told at once whether it was saved and does not expect it
    /// to be saved later after all. `change` returns whether there is
    /// something to save; if not, whatever it did is undone.
    ///
    /// What was changed before is saved first, and if that fails nothing else
    /// is done. The report says how it went. After a failure memory is as it
    /// was, the change is in no recovery copy, and there is no
    /// [`problem`](Self::problem) to solve. The one exception is
    /// [`ProblemKind::Unverified`] and whatever else goes wrong once the file
    /// was replaced: the change may be in the file then, so it stays.
    pub fn edit_and_save(&mut self, change: impl FnOnce(&mut Safe) -> bool) -> Report {
        let first = self.save();
        if matches!(first.status, Status::Failed(_) | Status::Locked) {
            return first;
        }
        let Some(before) = self.unlocked().map(|open| open.snapshot()) else {
            return Report::locked();
        };
        let mut external = first.external;
        if self.edit(change) != Some(true) {
            if self.is_dirty() {
                self.go_back(before);
            }
            return Report {
                status: Status::Unchanged,
                external,
            };
        }
        let mut report = self.save();
        let landed = self.open.as_ref().is_some_and(|open| open.landed);
        if let (Status::Failed(problem), false) = (&mut report.status, landed) {
            // What was taken in from the file is given up too, and taken in
            // again the next time it is looked at.
            self.go_back(before);
            self.problem = None;
            problem.recovery = None;
            problem.recovery_error = None;
        } else if let Some(changes) = report.external.take() {
            note(&mut external, changes);
        }
        report.external = external;
        report
    }

    fn go_back(&mut self, mut before: Open) {
        let Some(open) = &mut self.open else {
            return;
        };
        // The safe in memory is another object, whatever is in it.
        before.reloads = open.reloads + 1;
        let given_up = std::mem::replace(open, before);
        if let Some((name, written)) = given_up.recovery {
            let ours = open.recovery.as_ref().map(|(name, _)| name) != Some(&name);
            if ours
                && self
                    .storage
                    .read_copy(&name)
                    .is_ok_and(|bytes| digest(&bytes) == written)
            {
                let _ = self.storage.remove_copy(&name);
            }
        }
    }

    fn report(
        &mut self,
        result: Result<bool, ProblemKind>,
        external: Option<ExternalChanges>,
    ) -> Report {
        let status = match result {
            // Whatever was wrong is not anymore.
            Ok(true) => {
                self.problem = None;
                Status::Written
            }
            Ok(false) => Status::Unchanged,
            Err(kind) => match &mut self.open {
                Some(open) => {
                    let problem = open.problem(&self.storage, kind);
                    self.problem = Some(problem.clone());
                    Status::Failed(problem)
                }
                None => Status::Locked,
            },
        };
        Report { status, external }
    }

    fn look(&mut self, by_signature: bool) -> Report {
        let Some(open) = self.open.as_mut().filter(|_| !self.locked) else {
            return Report::locked();
        };
        let known = open.rejected.as_ref().map(|r| r.seen.digest);
        match open.catch_up(&self.storage, by_signature, false) {
            Ok(external) => {
                // The file is there and was taken in. A failed write stays a
                // problem until one succeeds.
                if self.problem.as_ref().is_some_and(|problem| {
                    matches!(
                        problem.kind,
                        ProblemKind::Unreadable(_)
                            | ProblemKind::Unmergeable(_)
                            | ProblemKind::SeedChanged
                            | ProblemKind::Missing
                            | ProblemKind::ReadFailed(..)
                    )
                }) {
                    self.problem = None;
                }
                self.report(Ok(false), external)
            }
            // Said once; a problem the user cleared does not come back every
            // few seconds. The recovery copy is still kept up to date.
            Err(kind)
                if known.is_some() && known == open.rejected.as_ref().map(|r| r.seen.digest) =>
            {
                if open.dirty {
                    open.problem(&self.storage, kind);
                }
                self.report(Ok(false), None)
            }
            // Without changes of our own, a file that is gone or cannot be
            // read for a moment is for the next save to complain about.
            Err(ProblemKind::Missing | ProblemKind::ReadFailed(..)) if !open.dirty => {
                self.report(Ok(false), None)
            }
            Err(kind) => self.report(Err(kind), None),
        }
    }

    /// See whether the file changed, going by its signature, and take in what
    /// did. Writes nothing to the file: save if [`is_dirty`](Self::is_dirty).
    pub fn poll(&mut self) -> Report {
        self.look(true)
    }

    /// As [`poll`](Self::poll), but by the file's contents, for when a change
    /// is likely, such as on returning to the window.
    pub fn refresh(&mut self) -> Report {
        self.look(false)
    }

    fn run_write(&mut self, overwrite: bool) -> Report {
        let seed = self.seed;
        let Some(open) = self.open.as_mut().filter(|_| !self.locked) else {
            return Report::locked();
        };
        let mut external = None;
        let result = open.write(&self.storage, seed, overwrite, &mut external);
        if result == Ok(false) {
            // The file was read, and everything is in it.
            self.problem = None;
        }
        self.report(result, external)
    }

    /// Write the changes made here, merged with those made to the file.
    pub fn save(&mut self) -> Report {
        self.run_write(false)
    }

    /// Write the safe even if the file is gone, cannot be opened or cannot be
    /// merged; a file that is given up is kept as a copy. A file that can be
    /// merged still is. Only on the user's request.
    pub fn overwrite(&mut self) -> Report {
        self.run_write(true)
    }

    /// Give up what was changed here in favor of the file ("load their
    /// version"). What is given up is kept as a copy first; if that fails,
    /// nothing is given up.
    pub fn discard_local_changes(&mut self) -> Report {
        let Some(open) = self.open.as_mut().filter(|_| !self.locked) else {
            return Report::locked();
        };
        let storage = &self.storage;
        let result = (|| {
            let signature = storage.signature().ok();
            let bytes = storage.read().map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => ProblemKind::Missing,
                kind => ProblemKind::ReadFailed(kind, error.to_string()),
            })?;
            let (file, credentials) = match open_checked(&bytes, &open.file_credentials) {
                Ok(file) => (file, open.file_credentials.clone()),
                Err(error) => match open_checked(&bytes, &open.safe.credentials) {
                    Ok(file) => (file, open.safe.credentials.clone()),
                    Err(_) => return Err(ProblemKind::Unreadable(error)),
                },
            };
            let changed = open
                .baseline
                .as_ref()
                .is_none_or(|b| b.digest != digest(&bytes));
            // With the file changed, memory may be the only place for what was
            // saved here last.
            if open.dirty || changed {
                let ours = Open::verified_bytes(&mut open.safe, KdfSeed::Keep)?;
                storage
                    .write_copy(CopyKind::Replaced, &ours, None)
                    .and_then(|name| storage.read_copy(&name))
                    .and_then(|back| match back == ours {
                        true => Ok(()),
                        false => Err(io::Error::other("the copy does not read back")),
                    })
                    .map_err(|error| ProblemKind::WriteFailed(error.kind(), error.to_string()))?;
            }
            let changes = differences(&open.safe, &file, MergeResult::default());
            open.safe = file;
            open.file_credentials = credentials;
            open.file_settings = Settings::of(&open.safe);
            open.baseline = Some(Seen::now(signature, digest(&bytes)));
            open.rejected = None;
            open.dirty = false;
            open.reloads += 1;
            open.memory_changed();
            // What they held is in the copy just made, and they must not
            // bring it back.
            open.remove_copies(storage);
            Ok(changes)
        })();
        match result {
            Ok(changes) => {
                self.problem = None;
                self.report(Ok(false), Some(changes))
            }
            Err(kind) => self.report(Err(kind), None),
        }
    }

    /// The file was given other credentials elsewhere: open it with them,
    /// merge in what is in memory, and use them from now on. Save afterward if
    /// [`is_dirty`](Self::is_dirty).
    pub fn reopen_with(&mut self, credentials: Credentials) -> Result<Report, OpenError> {
        let Some(open) = self.open.as_mut().filter(|_| !self.locked) else {
            return Ok(Report::locked());
        };
        let signature = self.storage.signature().ok();
        let bytes = self.storage.read()?;
        match open.take_in(&bytes, Some(&credentials)) {
            Ok(changes) => {
                open.baseline = Some(Seen::now(signature, digest(&bytes)));
                if !open.dirty {
                    // The file holds everything, recovery copies included.
                    open.remove_copies(&self.storage);
                }
                self.problem = None;
                Ok(self.report(Ok(false), Some(changes)))
            }
            Err(ProblemKind::Unreadable(error)) => Err(error),
            Err(kind) => Ok(self.report(Err(kind), None)),
        }
    }

    /// Merge another copy of the safe into this one, such as one a sync client
    /// set aside. Save afterward if [`is_dirty`](Self::is_dirty). `None` if
    /// locked.
    pub fn merge_from(
        &mut self,
        contents: &[u8],
        credentials: &Credentials,
    ) -> Option<Result<MergeResult, ProblemKind>> {
        let open = self.unlocked()?;
        Some(
            open_checked(contents, credentials)
                .map_err(ProblemKind::Unreadable)
                .and_then(|other| Ok(open.merge_in(other)?.0)),
        )
    }

    /// Whether `contents` is a copy of this safe and not another one. `None` if
    /// locked. The root group alone does not tell: the Python application gives
    /// all the safes it makes the same one. So two that both hold something and
    /// have nothing in common, not even the record of a deletion, are taken for
    /// two safes.
    pub fn is_copy_of_this(
        &mut self,
        contents: &[u8],
        credentials: &Credentials,
    ) -> Option<Result<bool, ProblemKind>> {
        let open = self.unlocked()?;
        Some(
            open_checked(contents, credentials)
                .map(|other| open.is_same_safe(&other) && has_common_past(&open.safe, &other))
                .map_err(ProblemKind::Unreadable),
        )
    }

    /// Merge one of the copies in [`Unlocked::unmerged`], with the credentials
    /// it was written with. It is removed after the next save. Refused if it is
    /// a copy of another safe. `None` if locked.
    pub fn merge_copy(
        &mut self,
        name: &str,
        credentials: &Credentials,
    ) -> Option<Result<MergeResult, ProblemKind>> {
        self.unlocked()?;
        let bytes = match self.storage.read_copy(name) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Some(Err(ProblemKind::ReadFailed(
                    error.kind(),
                    error.to_string(),
                )));
            }
        };
        let open = self.unlocked()?;
        let result = open_checked(&bytes, credentials)
            .map_err(ProblemKind::Unreadable)
            .and_then(|other| {
                if open.is_same_safe(&other) {
                    Ok(open.merge_in(other)?.0)
                } else {
                    Err(ProblemKind::Unmergeable(ANOTHER_SAFE.to_owned()))
                }
            });
        if result.is_ok() {
            open.merged_copies.push((name.to_owned(), digest(&bytes)));
            // Removed by the next save, which there has to be.
            open.dirty = true;
            open.memory_changed();
        }
        Some(result)
    }

    /// The safe as a verified file, for "save a copy". `None` if locked.
    pub fn export(&mut self) -> Option<Result<Vec<u8>, ProblemKind>> {
        let open = self.unlocked()?;
        Some(Open::verified_bytes(&mut open.safe, KdfSeed::Keep))
    }

    /// Give the safe other credentials and write it. Pending changes are saved
    /// first. A new KDF seed is drawn, except with a hardware response; then
    /// `challenge` has to be the seed the response was computed for, which is
    /// [`kdf_seed`](Self::kdf_seed).
    pub fn change_credentials(
        &mut self,
        credentials: Credentials,
        challenge: Option<&[u8]>,
    ) -> Result<Report, ChangeError> {
        credentials
            .check_for_locking()
            .map_err(|error| ChangeError::Refused(error.to_string()))?;
        let first = self.save();
        match first.status {
            Status::Locked => return Err(ChangeError::Locked),
            Status::Failed(problem) => return Err(ChangeError::Failed(problem)),
            Status::Written | Status::Unchanged => {}
        }
        let seed = self.seed;
        let Some(open) = self.open.as_mut().filter(|_| !self.locked) else {
            return Err(ChangeError::Locked);
        };
        if credentials.uses_challenge_response()
            && open.safe.kdf_seed().ok().as_deref() != challenge
        {
            return Err(ChangeError::SeedChanged);
        }
        let before = (
            open.safe.duplicate(),
            open.baseline.clone(),
            open.file_settings,
            open.file_credentials.clone(),
            open.merged_copies.clone(),
        );
        open.safe
            .set_credentials(credentials)
            .map_err(|error| ChangeError::Refused(error.to_string()))?;
        open.dirty = true;
        open.memory_changed();
        let mut external = None;
        match open.write(&self.storage, seed, false, &mut external) {
            Ok(_) => {
                let mut all = first.external;
                match (&mut all, external) {
                    (Some(all), Some(later)) => all.absorb(later),
                    (None, later) => all = later,
                    (Some(_), None) => {}
                }
                Ok(Report {
                    status: Status::Written,
                    external: all,
                })
            }
            Err(kind @ ProblemKind::Unverified(_)) => {
                // The file may have the new ones. Both are tried from now on.
                let problem = open.problem(&self.storage, kind);
                self.problem = Some(problem.clone());
                Err(ChangeError::Failed(problem))
            }
            // Written once, and then a version that was displaced by it was
            // merged in and could not be written too.
            Err(kind) if open.landed => {
                let problem = open.problem(&self.storage, kind);
                self.problem = Some(problem.clone());
                Err(ChangeError::ChangedButUnsaved(problem))
            }
            Err(kind) => {
                // Back to how it was, including what was known of the file, so
                // that changes taken in on the way are taken in again. Putting
                // the old credentials on the merged safe instead could pair a
                // hardware response with a seed it was not computed for.
                (
                    open.safe,
                    open.baseline,
                    open.file_settings,
                    open.file_credentials,
                    open.merged_copies,
                ) = before;
                open.reloads += 1;
                open.dirty = false;
                open.rejected = None;
                open.memory_changed();
                let problem = Problem {
                    kind,
                    recovery: None,
                    recovery_error: None,
                };
                self.problem = Some(problem.clone());
                Err(ChangeError::Failed(problem))
            }
        }
    }

    /// Write what is not written, because the process is ending or the safe is
    /// being locked: to the file, merged with what changed there, or else to a
    /// recovery copy.
    ///
    /// Returns each outcome once: `None` if locked, or if nothing happened
    /// since the last call. Each call looks at the file and writes what is not in
    /// it, and returns something only if it ended differently.
    pub fn save_before_exit(&mut self) -> Option<ExitOutcome> {
        let previous = match &self.open {
            Some(open) if !self.locked => open.exit.clone(),
            _ => return None,
        };
        let report = self.save();
        let open = self.open.as_mut()?;
        let outcome = match report.status {
            Status::Written => ExitOutcome::Saved,
            Status::Unchanged => ExitOutcome::Clean,
            Status::Locked => return None,
            Status::Failed(problem) => match &problem.recovery {
                // The file is gone or damaged and no copy could be made: what
                // is in memory must not be forgotten.
                None if problem.recovery_error.is_some() => {
                    open.dirty = true;
                    ExitOutcome::NotSaved(problem)
                }
                Some(name) => ExitOutcome::SetAside(name.clone()),
                None if open.dirty => ExitOutcome::NotSaved(problem),
                None => ExitOutcome::Clean,
            },
        };
        open.exit = Some(outcome.clone());
        let again = previous.is_some_and(|previous| {
            // Something was written just now, whatever was written before.
            outcome != ExitOutcome::Saved
                && (discriminant(&previous) == discriminant(&outcome)
                    || (previous == ExitOutcome::Saved && outcome == ExitOutcome::Clean))
        });
        (!again).then_some(outcome)
    }

    /// [`save_before_exit`](Self::save_before_exit), then forget the safe. If
    /// changes could be written nowhere, they stay in memory, out of reach
    /// until the session is unlocked with the same credentials.
    pub fn lock(&mut self) -> Option<ExitOutcome> {
        if self.locked {
            return None;
        }
        let outcome = self.save_before_exit();
        // Looks for the recovery copy again, which may have been removed.
        let storage = &self.storage;
        let safe_to_forget = self
            .open
            .as_mut()
            .is_some_and(|open| !open.dirty || open.set_aside(storage).is_ok());
        if safe_to_forget {
            self.revision = self.revision() + 1;
            self.open = None;
        }
        self.locked = true;
        outcome
    }
}
