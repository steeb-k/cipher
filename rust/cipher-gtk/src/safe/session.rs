// SPDX-License-Identifier: GPL-3.0-only
//! [`SafeSession`]: the main loop's side of one safe. Every call sends a job to
//! the thread that owns the `Session` and returns a future for its result. The
//! job is sent by the call itself, so dropping the future loses only the
//! answer, and calls take effect in the order in which they are made.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::{mpsc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use cipher_core::{
    Audit, AuditOptions, Backup, BreachCheck, ChangeError, CreateError, ExitOutcome,
    ExternalChanges, FileStorage, Kdf, NewSafeOptions, OpenError, OuterCipher, Problem,
    ProblemKind, Report, Safe, Session, Status, Storage as _, Uuid, Version as KdbxVersion,
};
use futures_channel::{mpsc as async_mpsc, oneshot};
use futures_util::StreamExt;
use gettextrs::gettext;
use gtk::gio::prelude::*;
use gtk::glib;
use gtk::glib::subclass::prelude::*;
use zeroize::Zeroizing;

use super::snapshot::{versions, Changes, EntryDetail, Snapshot, Version};
use super::worker::{self, Job, Message, Pending, Reply, Worker};
use crate::config_manager;
use crate::provider::key::{Key, TokenKey};
use crate::provider::otp::TokenError;

/// Wrong fingers that are allowed after each lock.
pub const FINGERPRINT_TRIES: u32 = 3;

/// What becomes of one part of the key when it is changed.
#[derive(Clone, Default)]
pub enum KeyChange<T> {
    #[default]
    Keep,
    Remove,
    Set(T),
}

impl<T> KeyChange<T> {
    pub fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }

    fn apply(self, part: &mut Option<T>) {
        match self {
            Self::Keep => {}
            Self::Remove => *part = None,
            Self::Set(new) => *part = Some(new),
        }
    }

    /// Whether the key would have this part afterward.
    pub fn leaves(&self, has: bool) -> bool {
        match self {
            Self::Keep => has,
            Self::Remove => false,
            Self::Set(_) => true,
        }
    }
}

/// What a change of credentials does to each part.
#[derive(Clone, Default)]
pub struct KeyChanges {
    pub password: KeyChange<Zeroizing<String>>,
    pub file: KeyChange<Zeroizing<Vec<u8>>>,
    pub card: KeyChange<Zeroizing<Vec<u8>>>,
    pub token: KeyChange<Arc<TokenKey>>,
}

/// Why a safe did not open.
#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("{0}")]
    Open(#[from] OpenError),
    #[error("{0}")]
    Token(#[from] TokenError),
}

/// Why a new safe was not made.
#[derive(Debug, thiserror::Error)]
pub enum NewSafeError {
    #[error("{0}")]
    Create(#[from] CreateError),
    #[error("{0}")]
    Token(#[from] TokenError),
}

/// Why the credentials were not changed.
#[derive(Debug, thiserror::Error)]
pub enum CredentialsError {
    #[error("{0}")]
    Change(#[from] ChangeError),
    #[error("{0}")]
    Token(#[from] TokenError),
}

/// A copy set aside of a safe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyInfo {
    pub name: String,
    pub written: Option<SystemTime>,
}

/// What [`SafeSession::unlock`] did besides opening the safe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnlockInfo {
    /// Changes set aside earlier were taken in.
    pub recovered: bool,
    /// Recovery copies that do not open with this key.
    pub unmerged: Vec<CopyInfo>,
    /// How many recovery copies no password would help with.
    pub unusable: usize,
}

/// What merging a file of the user's choosing did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Merged {
    /// The file was a copy of this safe and not another one.
    pub is_copy: bool,
    /// Whether the safe is any different.
    pub changed: bool,
    /// How many entries were added, changed, moved or removed.
    pub entries: usize,
}

/// What tells whether an entry was touched by a merge.
fn entry_states(safe: &Safe) -> HashMap<Uuid, (Option<Uuid>, String)> {
    safe.entries()
        .filter_map(|entry| {
            let id = entry.uuid()?;
            let times = format!("{:?} {:?}", entry.modified(), entry.location_changed());
            Some((id, (safe.parent_of(id), times)))
        })
        .collect()
}

/// How [`SafeSession::synchronize`] went.
#[derive(Clone, Debug)]
pub struct SyncOutcome {
    pub status: Status,
    pub external: Option<ExternalChanges>,
    /// There was something unsaved before the file was looked at.
    pub was_dirty: bool,
    pub dirty: bool,
}

/// What the safe's settings dialog says about the safe.
#[derive(Clone, Debug)]
pub struct SafeDetails {
    pub version: KdbxVersion,
    pub cipher: Option<OuterCipher>,
    pub kdf: Option<Kdf>,
    pub size: Option<u64>,
    /// Seconds since 1970, of the file's last status change.
    pub changed: Option<i64>,
    /// Which parts besides the password are needed to unlock it.
    pub has_file: bool,
    pub has_card: bool,
    pub has_token: bool,
    pub has_password: bool,
}

/// The way to a safe's thread. The session object owns it, so that the thread
/// ends with the session.
pub(crate) struct Link {
    jobs: mpsc::Sender<Job>,
}

/// A safe as other threads reach it: a place in the queue of its thread.
#[derive(Clone)]
pub struct SafeHandle(std::sync::Weak<Link>);

impl SafeHandle {
    /// Run `job` on the safe's thread and wait for it. `None` if the safe is
    /// gone. Never to be called from the main loop.
    pub(crate) fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Worker) -> T + Send + 'static,
    ) -> Option<T> {
        let (answer, result) = mpsc::channel();
        let link = self.0.upgrade()?;
        link.jobs
            .send(Job {
                pending: Pending::External,
                run: Box::new(move |worker: &mut Worker| {
                    let _ = answer.send(job(worker));
                    Box::new(|| {}) as Reply
                }),
            })
            .ok()?;
        drop(link);
        result.recv().ok()
    }

    pub fn is_alive(&self) -> bool {
        self.0.strong_count() > 0
    }

    /// Whether both lead to the same session.
    pub fn is(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

/// [`Problem`] as a property value.
#[derive(Clone, Debug, PartialEq, glib::Boxed)]
#[boxed_type(name = "CipherProblem", nullable)]
pub struct BoxedProblem(pub Problem);

/// Where recovery copies go. Through the document portal of Flatpak they cannot
/// be kept beside the file.
fn storage(path: &Path) -> FileStorage {
    if Path::new("/.flatpak-info").exists() {
        let directory = data_dir().join("copies");
        FileStorage::with_copies_in(path, directory)
    } else {
        FileStorage::new(path)
    }
}

/// The application's own directory for data, as in Python.
pub fn data_dir() -> PathBuf {
    glib::user_data_dir().join(crate::config::GETTEXT_PACKAGE)
}

/// The application's own directory for what may be thrown away.
pub fn cache_dir() -> PathBuf {
    glib::user_cache_dir().join(crate::config::GETTEXT_PACKAGE)
}

/// Where the backups taken before the first save go. See `FileStorage`.
pub fn backup_dir() -> PathBuf {
    data_dir().join("backups")
}

/// The local time, as the name of a backup has it.
fn backup_stamp() -> String {
    glib::DateTime::now_local()
        .and_then(|time| time.format("%Y-%m-%d %H-%M-%S"))
        .map(String::from)
        .unwrap_or_default()
}

/// The name that stands for that file among the copies that need another
/// password. Copies of the core's own have longer names.
const LEGACY_COPY: &str = "legacy";

/// What came of looking for that file.
enum Legacy {
    None,
    Merged,
    /// It opens with another password only.
    Locked(CopyInfo),
}

/// Put a file of the Python application's that was taken in out of the way.
/// Nothing of that application's is removed.
fn set_aside(path: &Path) {
    let aside = path.with_extension(format!("merged-{}.kdbx", now()));
    if let Err(err) = std::fs::rename(path, &aside) {
        log::warn!("Could not rename {}: {err}", path.display());
    }
}

/// Where the Python application set aside what it could not save at exit.
pub fn legacy_recovery_path(path: &Path) -> PathBuf {
    let digest = glib::compute_checksum_for_data(
        glib::ChecksumType::Sha256,
        path.as_os_str().as_encoded_bytes(),
    )
    .map(|digest| digest[..16].to_owned())
    .unwrap_or_default();
    data_dir().join("recovered").join(format!("{digest}.kdbx"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

mod imp {
    use std::cell::{Cell, OnceCell, RefCell};
    use std::marker::PhantomData;
    use std::rc::Rc;

    use glib::subclass::Signal;

    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::SafeSession)]
    pub struct SafeSession {
        #[property(name = "locked", get = Self::locked)]
        locked: PhantomData<bool>,
        #[property(name = "dirty", get = Self::dirty)]
        dirty: PhantomData<bool>,
        #[property(name = "busy", get = Self::busy)]
        busy: PhantomData<bool>,
        #[property(name = "problem", get = Self::boxed_problem)]
        problem: PhantomData<Option<BoxedProblem>>,

        pub path: OnceCell<PathBuf>,
        pub(super) link: OnceCell<Arc<Link>>,
        pub state_locked: Cell<bool>,
        pub state_dirty: Cell<bool>,
        pub state_problem: RefCell<Option<Problem>>,
        pub snapshot: RefCell<Rc<Snapshot>>,
        pub pending_jobs: Cell<u32>,
        pub pending_edits: Cell<u32>,
        pub pending_locks: Cell<u32>,
        /// The user chose to lose the changes.
        pub discarded: Arc<AtomicBool>,
        pub quick_ready: Cell<bool>,
        /// The one attempt with the last characters of the password was made.
        pub quick_spent: Cell<bool>,
        /// Wrong fingers since the safe was locked.
        pub wrong_fingers: Cell<u32>,
    }

    impl SafeSession {
        pub fn locked(&self) -> bool {
            self.state_locked.get() || self.pending_locks.get() > 0
        }

        pub fn dirty(&self) -> bool {
            !self.discarded.load(Ordering::SeqCst)
                && (self.state_dirty.get() || self.pending_edits.get() > 0)
        }

        pub fn busy(&self) -> bool {
            self.pending_jobs.get() > 0
        }

        fn boxed_problem(&self) -> Option<BoxedProblem> {
            self.state_problem.borrow().clone().map(BoxedProblem)
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for SafeSession {
        const NAME: &'static str = "CipherSafeSession";
        type Type = super::SafeSession;
    }

    #[glib::derived_properties]
    impl ObjectImpl for SafeSession {
        fn signals() -> &'static [Signal] {
            static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| {
                vec![
                    Signal::builder("changed")
                        .param_types([glib::BoxedAnyObject::static_type()])
                        .build(),
                    Signal::builder("panicked").build(),
                    Signal::builder("backup-failed").build(),
                ]
            })
        }
    }
}

glib::wrapper! {
    pub struct SafeSession(ObjectSubclass<imp::SafeSession>);
}

impl SafeSession {
    /// A locked session on the file at `path`. Nothing is read.
    pub fn new(path: &Path) -> Self {
        let session: Self = glib::Object::new();
        let imp = session.imp();
        imp.state_locked.set(true);
        imp.path
            .set(path.to_owned())
            .expect("a new object has no path");

        let (out, mut messages) = async_mpsc::unbounded();
        let discarded = imp.discarded.clone();
        let jobs = worker::spawn(Worker::new(path, storage(path), discarded), out);
        assert!(
            imp.link.set(Arc::new(Link { jobs })).is_ok(),
            "a new object has no worker"
        );

        session.connect_backup_failed(crate::application::warn_of_missing_backup);

        // The tray icon says whether something is unlocked.
        session.connect_notify_local(Some("locked"), |_, _| crate::tray::refresh());

        let weak = session.downgrade();
        glib::MainContext::ref_thread_default().spawn_local(async move {
            while let Some(message) = messages.next().await {
                match message {
                    Message::State(state) => {
                        if let Some(session) = weak.upgrade() {
                            session.apply(*state);
                        }
                    }
                    Message::Reply(reply) => reply(),
                }
            }
            if let Some(session) = weak.upgrade() {
                session.thread_is_gone();
            }
        });
        session
    }

    /// For the threads that serve the browser.
    pub fn handle(&self) -> SafeHandle {
        SafeHandle(
            self.imp()
                .link
                .get()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        )
    }

    pub fn path(&self) -> PathBuf {
        self.imp().path.get().cloned().unwrap_or_default()
    }

    pub fn is_locked(&self) -> bool {
        self.imp().locked()
    }

    pub fn is_dirty(&self) -> bool {
        self.imp().dirty()
    }

    pub fn is_busy(&self) -> bool {
        self.imp().busy()
    }

    pub fn current_problem(&self) -> Option<Problem> {
        self.imp().state_problem.borrow().clone()
    }

    /// The safe as last reported. Empty while locked.
    pub fn snapshot(&self) -> std::rc::Rc<Snapshot> {
        self.imp().snapshot.borrow().clone()
    }

    /// Emitted after the snapshot was replaced by one that differs.
    pub fn connect_changed(
        &self,
        callback: impl Fn(&Self, &Changes) + 'static,
    ) -> glib::SignalHandlerId {
        self.connect_local("changed", false, move |values| {
            let session = values[0].get::<Self>().ok()?;
            let changes = values[1].get::<glib::BoxedAnyObject>().ok()?;
            callback(&session, &changes.borrow::<Changes>());
            None
        })
    }

    /// Emitted when something went wrong that should not be able to, so that
    /// the last thing asked for may not have been done.
    pub fn connect_panicked(&self, callback: impl Fn(&Self) + 'static) -> glib::SignalHandlerId {
        self.connect_local("panicked", false, move |values| {
            callback(&values[0].get::<Self>().ok()?);
            None
        })
    }

    /// Emitted when a save went ahead without the backup that was due.
    pub fn connect_backup_failed(&self, callback: impl Fn(&Self) + 'static) {
        self.connect_local("backup-failed", false, move |values| {
            callback(&values[0].get::<Self>().ok()?);
            None
        });
    }

    /// Nothing can be saved anymore, and nothing may look as if it were.
    fn thread_is_gone(&self) {
        log::error!("The safe's thread is gone");
        let kind = ProblemKind::Unsaveable("the safe's thread is gone".into());
        self.imp().state_problem.replace(Some(Problem {
            kind,
            recovery: None,
            recovery_error: None,
        }));
        self.notify_problem();
        self.emit_by_name::<()>("panicked", &[]);
    }

    /// Whether something was typed that no snapshot or answer so far includes.
    pub fn has_pending_edits(&self) -> bool {
        self.imp().pending_edits.get() > 0
    }

    /// Resolves once everything asked for until now is done.
    pub fn idle(&self) -> impl Future<Output = ()> {
        let done = self.send(Pending::Other, |_| ());
        async move {
            done.await;
        }
    }

    /// The user gave up what is not saved: nothing writes it anymore.
    pub fn discard_on_exit(&self) {
        // Seen at once by the thread, including by what is already queued.
        self.imp().discarded.store(true, Ordering::SeqCst);
        self.notify_dirty();
    }

    fn apply(&self, state: worker::State) {
        let imp = self.imp();
        let before = (
            self.is_locked(),
            self.is_dirty(),
            self.is_busy(),
            self.current_problem(),
        );
        imp.pending_jobs
            .set(imp.pending_jobs.get().saturating_sub(state.jobs));
        imp.pending_edits
            .set(imp.pending_edits.get().saturating_sub(state.edits));
        imp.pending_locks
            .set(imp.pending_locks.get().saturating_sub(state.locks));
        imp.state_locked.set(state.locked);
        imp.state_dirty.set(state.dirty);
        imp.state_problem.replace(state.problem);
        imp.quick_ready.set(state.quick_ready);
        if state.backup_failed {
            self.emit_by_name::<()>("backup-failed", &[]);
        }

        let changes = state
            .snapshot
            .filter(|_| !self.is_locked())
            .map(|snapshot| {
                let mut changes = snapshot.changes_since(&self.snapshot());
                changes.external = state.external;
                changes.replaced = state.replaced;
                imp.snapshot.replace(std::rc::Rc::new(snapshot));
                changes
            });

        self.notify_from(before);
        if let Some(changes) = changes {
            if !changes.is_empty() || changes.external {
                self.emit_by_name::<()>("changed", &[&glib::BoxedAnyObject::new(changes)]);
            }
        }
        if state.panicked {
            self.emit_by_name::<()>("panicked", &[]);
        }
    }

    fn notify_from(&self, before: (bool, bool, bool, Option<Problem>)) {
        if self.is_locked() != before.0 {
            self.notify_locked();
        }
        if self.is_dirty() != before.1 {
            self.notify_dirty();
        }
        if self.is_busy() != before.2 {
            self.notify_busy();
        }
        if self.current_problem() != before.3 {
            self.notify_problem();
        }
    }

    fn send<T: Send + 'static>(
        &self,
        pending: Pending,
        job: impl FnOnce(&mut Worker) -> T + Send + 'static,
    ) -> impl Future<Output = Option<T>> + 'static {
        let imp = self.imp();
        let before = (
            self.is_locked(),
            self.is_dirty(),
            self.is_busy(),
            self.current_problem(),
        );
        imp.pending_jobs.set(imp.pending_jobs.get() + 1);
        match pending {
            Pending::Edit => imp.pending_edits.set(imp.pending_edits.get() + 1),
            Pending::Lock => imp.pending_locks.set(imp.pending_locks.get() + 1),
            Pending::Other | Pending::External => {}
        }
        let (answer, result) = oneshot::channel();
        let job = Job {
            pending,
            run: Box::new(move |worker: &mut Worker| {
                let value = job(worker);
                Box::new(move || {
                    let _ = answer.send(value);
                }) as Reply
            }),
        };
        if let Some(link) = imp.link.get() {
            if link.jobs.send(job).is_err() {
                log::error!("The safe's thread is gone");
            }
        }
        self.notify_from(before);
        async move { result.await.ok() }
    }

    /// Open the safe, or take up again what locking had to keep in memory.
    pub fn unlock(
        &self,
        key: Key,
        backup: Option<PathBuf>,
    ) -> impl Future<Output = Option<Result<UnlockInfo, UnlockError>>> {
        self.send(Pending::Other, move |worker| worker.unlock(key, backup))
    }

    /// Whether the locked safe can be unlocked again without its whole key:
    /// the key was kept, and has a password.
    pub fn quick_ready(&self) -> bool {
        self.imp().quick_ready.get()
    }

    pub fn quick_spent(&self) -> bool {
        self.imp().quick_spent.get()
    }

    /// There is one attempt after each lock, whatever becomes of it.
    pub fn spend_quick(&self) {
        self.imp().quick_spent.set(true);
    }

    /// The kept key goes once neither way of using it is left: switched off, or
    /// its attempts used up.
    pub fn forget_if_useless(&self) {
        let quick = config_manager::get_quick_unlock() && !self.quick_spent();
        let finger = config_manager::get_fingerprint_quick_unlock()
            && self.wrong_fingers() < FINGERPRINT_TRIES;
        if !quick && !finger {
            self.forget_remembered();
        }
    }

    /// Wrong fingers since the safe was locked, however often its page was
    /// shown.
    pub fn wrong_fingers(&self) -> u32 {
        self.imp().wrong_fingers.get()
    }

    pub fn count_wrong_finger(&self) {
        self.imp().wrong_fingers.set(self.wrong_fingers() + 1);
    }

    /// Unlock with the kept key if `typed` is the last four characters of its
    /// password. `Some(None)` if it is not, or no key is kept.
    pub fn quick_unlock(
        &self,
        typed: Zeroizing<String>,
        backup: Option<PathBuf>,
    ) -> impl Future<Output = Option<Option<Result<UnlockInfo, UnlockError>>>> {
        self.send(Pending::Other, move |worker| {
            let key = worker.remembered.as_ref()?;
            let password = key.password_text();
            let start = password.char_indices().rev().nth(3).map_or(0, |(at, _)| at);
            if password.is_empty() || typed.as_str() != &password[start..] {
                return None;
            }
            let key = key.clone();
            Some(worker.unlock(key, backup))
        })
    }

    /// Unlock with the kept key, after a matching finger. `Some(None)` if no
    /// key is kept.
    pub fn unlock_remembered(
        &self,
        backup: Option<PathBuf>,
    ) -> impl Future<Output = Option<Option<Result<UnlockInfo, UnlockError>>>> {
        self.send(Pending::Other, move |worker| {
            let key = worker.remembered.clone()?;
            Some(worker.unlock(key, backup))
        })
    }

    /// Drop the kept key.
    pub fn forget_remembered(&self) {
        self.imp().quick_ready.set(false);
        drop(self.send(Pending::Other, |worker| worker.remembered = None));
    }

    /// The recovery copies of the safe, the newest first. Can be asked for
    /// while locked.
    pub fn recovery_copies(&self) -> impl Future<Output = Option<Vec<CopyInfo>>> {
        self.send(Pending::Other, |worker| {
            let names = worker.session.recovery_copies().unwrap_or_else(|err| {
                log::warn!("Could not look for recovery copies: {err}");
                Vec::new()
            });
            worker.copy_infos(names)
        })
    }

    /// Open the newest of `copies` that opens, in place of a file that is gone
    /// or damaged.
    pub fn unlock_from_copy(
        &self,
        copies: Vec<CopyInfo>,
        key: Key,
    ) -> impl Future<Output = Option<Result<(CopyInfo, UnlockInfo), UnlockError>>> {
        self.send(Pending::Other, move |worker| {
            worker.unlock_from_copy(copies, key)
        })
    }

    /// Merge a recovery copy that was written under another password.
    pub fn merge_copy(
        &self,
        name: String,
        password: Zeroizing<String>,
    ) -> impl Future<Output = Option<Result<(), ProblemKind>>> {
        // Counted as an edit, so that quitting waits for it.
        let done = self.send(Pending::Edit, move |worker| {
            worker.merge_copy(&name, password)
        });
        async move { done.await.flatten() }
    }

    /// Write a new safe at the path, replacing what is there, and open it.
    pub fn create(&self, key: Key) -> impl Future<Output = Option<Result<(), NewSafeError>>> {
        self.send(Pending::Other, move |worker| {
            let failed = |error: cipher_core::Error| {
                CreateError::Failed(ProblemKind::Unsaveable(error.to_string()))
            };
            let new = Safe::create(NewSafeOptions::default()).map_err(failed)?;
            // Asked twice: a safe locked to an answer that the key does not
            // give again could never be opened.
            let credentials = key.verified_credentials(new.kdf_seed())?;
            let safe = new.unlock_with(credentials).map_err(failed)?;
            let session = Session::create(storage(&worker.path), safe, true)?;
            worker.replace_session(session);
            worker.key = Some(key);
            Ok(())
        })
    }

    /// Change the safe. `None` if it is locked.
    pub fn edit<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut Safe) -> T + Send + 'static,
    ) -> impl Future<Output = Option<T>> {
        let done = self.send(Pending::Edit, move |worker| {
            let result = worker.session.edit(change);
            worker.changed = true;
            result
        });
        async move { done.await.flatten() }
    }

    /// Add an entry for the user to fill in, which is not saved and goes away
    /// again if [`discard_draft`](Self::discard_draft) finds it untouched.
    pub fn add_draft(&self, group: Uuid) -> impl Future<Output = Option<Uuid>> {
        let done = self.send(Pending::Other, move |worker| worker.add_draft(group));
        async move { done.await.flatten() }
    }

    pub fn discard_draft(&self) -> impl Future<Output = Option<Uuid>> {
        let done = self.send(Pending::Other, Worker::discard_draft);
        async move { done.await.flatten() }
    }

    /// Note that an entry or group was looked at, which alone is not a reason
    /// to save.
    pub fn touch(&self, id: Uuid) {
        drop(self.send(Pending::Other, move |worker| {
            // One that is only looked at has still nothing entered into it.
            if !worker.is_draft(id) {
                worker
                    .session
                    .edit_quietly(|safe| safe.touch(id, false).is_ok());
            }
        }));
    }

    /// Read from the safe. `None` if it is locked.
    pub fn read<T: Send + 'static>(
        &self,
        read: impl FnOnce(&Safe) -> T + Send + 'static,
    ) -> impl Future<Output = Option<T>> {
        let done = self.send(Pending::Other, move |worker| {
            worker.session.safe().map(read)
        });
        async move { done.await.flatten() }
    }

    pub fn detail(&self, id: Uuid) -> impl Future<Output = Option<EntryDetail>> {
        let done = self.read(move |safe| EntryDetail::take(safe, id));
        async move { done.await.flatten() }
    }

    pub fn password(&self, id: Uuid) -> impl Future<Output = Option<Zeroizing<String>>> {
        let done = self.read(move |safe| safe.entry(id)?.password());
        async move { done.await.flatten() }
    }

    /// The one-time password of this moment.
    pub fn otp_code(&self, id: Uuid) -> impl Future<Output = Option<Zeroizing<String>>> {
        let done = self.read(move |safe| safe.otp_code(id, now()).map(|(code, _)| code));
        async move { done.await.flatten() }
    }

    pub fn versions(&self, id: Uuid) -> impl Future<Output = Option<Vec<Version>>> {
        self.read(move |safe| versions(safe, id))
    }

    /// The content of an attachment.
    pub fn attachment(
        &self,
        id: Uuid,
        index: usize,
    ) -> impl Future<Output = Option<Zeroizing<Vec<u8>>>> {
        let done = self.read(move |safe| safe.entry(id)?.attachment_data(index).ok().flatten());
        async move { done.await.flatten() }
    }

    /// Bring the file and the copy in memory in line: take in what changed in
    /// the file, and with `save` write what changed here. `by_contents` reads
    /// the file even if it looks the same. `manual` is for a save that the user
    /// asked for, which puts back a file that was deleted.
    pub fn synchronize(
        &self,
        by_contents: bool,
        save: bool,
        manual: bool,
    ) -> impl Future<Output = Option<SyncOutcome>> {
        self.send(Pending::Other, move |worker| {
            worker.without_draft(|worker| worker.synchronize(by_contents, save, manual))
        })
    }

    /// Stop accepting what a paired browser shows, and write that.
    pub fn revoke_browser_pairing(&self, name: String) -> impl Future<Output = Option<Status>> {
        self.send(Pending::Other, move |worker| {
            let report = worker.without_draft(|worker| {
                worker
                    .session
                    .edit_and_save(|safe| safe.revoke_browser_pairing(&name))
            });
            worker.note(&report);
            worker.changed = true;
            report.status
        })
    }

    /// Give a paired browser a label of the user's own, and write that.
    pub fn rename_browser_pairing(
        &self,
        name: String,
        label: String,
    ) -> impl Future<Output = Option<Status>> {
        self.send(Pending::Other, move |worker| {
            let report = worker.without_draft(|worker| {
                worker
                    .session
                    .edit_and_save(|safe| safe.rename_browser_pairing(&name, &label))
            });
            worker.note(&report);
            worker.changed = true;
            report.status
        })
    }

    /// Write over whatever the file holds now.
    pub fn overwrite(&self) -> impl Future<Output = Option<Status>> {
        self.send(Pending::Other, |worker| {
            worker.without_draft(|worker| {
                let report = worker.session.save();
                worker.note(&report);
                match report.status {
                    Status::Written | Status::Locked => report.status,
                    status => worker.overwrite_after(&status),
                }
            })
        })
    }

    /// Write a safe that was opened from a recovery copy to the file. A file
    /// that is good by now is merged with, and one that cannot be opened with
    /// this key, or is another safe, is left alone: only a damaged one is
    /// replaced, and kept as a copy.
    pub fn save_copy_as_safe(&self) -> impl Future<Output = Option<Status>> {
        self.send(Pending::Other, |worker| {
            worker.without_draft(|worker| {
                let report = worker.session.save();
                worker.note(&report);
                let damaged = matches!(
                    &report.status,
                    Status::Failed(Problem {
                        kind: ProblemKind::Missing | ProblemKind::Unreadable(OpenError::Damaged(_)),
                        ..
                    })
                );
                if !damaged {
                    return report.status;
                }
                worker.overwrite_after(&report.status)
            })
        })
    }

    /// Give up the changes made here for what the file holds. The error says
    /// why the file cannot be taken.
    pub fn load_theirs(&self) -> impl Future<Output = Option<Status>> {
        self.send(Pending::Other, |worker| {
            let report = worker.without_draft(|worker| {
                worker.take_up_new_seed();
                worker.session.discard_local_changes()
            });
            worker.note(&report);
            // Also what only this side had changed is different now.
            worker.replaced = None;
            report.status
        })
    }

    /// Merge another copy of the safe in. Another safe altogether is left alone,
    /// with `Ok(None)`, unless `other_safe` says it is wanted. `key` opens a file
    /// that the safe's own key does not.
    pub fn merge_file(
        &self,
        path: PathBuf,
        other_safe: bool,
        key: Option<Key>,
    ) -> impl Future<Output = Option<Result<Option<Merged>, ProblemKind>>> {
        // Counted as an edit, so that quitting waits for it.
        let done = self.send(Pending::Edit, move |worker| {
            if worker.session.is_locked() {
                return None;
            }
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Some(Err(ProblemKind::ReadFailed(err.kind(), err.to_string())));
                }
            };
            let credentials = match &key {
                None => worker.credentials_for(&bytes),
                Some(key) => worker.credentials_of(key, &bytes),
            };
            let Some(credentials) = credentials else {
                let err = gettext("The YubiKey did not answer");
                return Some(Err(ProblemKind::Unsaveable(err)));
            };
            let is_copy = match worker.session.is_copy_of_this(&bytes, &credentials)? {
                Ok(is_copy) => is_copy,
                Err(problem) => return Some(Err(problem)),
            };
            if !is_copy && !other_safe {
                return Some(Ok(None));
            }
            let (result, entries) = worker.without_draft(|worker| {
                let before = worker.session.safe().map(entry_states).unwrap_or_default();
                let result = worker.session.merge_from(&bytes, &credentials);
                let after = worker.session.safe().map(entry_states).unwrap_or_default();
                let changed = after
                    .iter()
                    .filter(|(id, state)| before.get(id) != Some(state))
                    .count();
                let gone = before.keys().filter(|id| !after.contains_key(id)).count();
                (result, changed + gone)
            });
            worker.changed = true;
            worker.external = true;
            worker.replaced = None;
            result.map(|result| {
                result.map(|result| {
                    Some(Merged {
                        is_copy,
                        changed: result.changed,
                        entries,
                    })
                })
            })
        });
        async move { done.await.flatten() }
    }

    /// The safe's file was given another password or key elsewhere: open it
    /// with `key`, merge both, and use `key` from now on.
    pub fn reopen_with_key(
        &self,
        key: Key,
    ) -> impl Future<Output = Option<Result<(), ProblemKind>>> {
        let done = self.send(Pending::Edit, move |worker| {
            if worker.session.is_locked() {
                return None;
            }
            let seed = match key.token {
                None => Vec::new(),
                Some(_) => match worker.session.file_kdf_seed() {
                    Ok(seed) => seed,
                    Err(err) => return Some(Err(ProblemKind::Unreadable(err))),
                },
            };
            let mut key = key;
            let mut result = None;
            for attempt in 0..2 {
                // With an empty field, a key file can also be all there is.
                if attempt == 1 {
                    if !(key.has_parts() && key.password_text().is_empty()) {
                        break;
                    }
                    key.password = None;
                }
                let credentials = match key.credentials(&seed) {
                    Ok(credentials) => credentials,
                    Err(err) => {
                        return Some(Err(ProblemKind::Unsaveable(crate::causes::token(&err))));
                    }
                };
                result =
                    Some(worker.without_draft(|worker| worker.session.reopen_with(credentials)));
                if !matches!(result, Some(Err(OpenError::WrongCredentials))) {
                    break;
                }
            }
            Some(match result? {
                Err(err) => Err(ProblemKind::Unreadable(err)),
                Ok(report) => {
                    worker.note(&report);
                    worker.changed = true;
                    worker.external = true;
                    worker.replaced = None;
                    match report.status {
                        Status::Failed(problem) => Err(problem.kind),
                        _ => {
                            worker.key = Some(key);
                            worker.remembered = None;
                            Ok(())
                        }
                    }
                }
            })
        });
        async move { done.await.flatten() }
    }

    /// Write the safe as it is in memory to a file of the user's choosing.
    pub fn export_to(
        &self,
        destination: PathBuf,
    ) -> impl Future<Output = Option<Result<(), String>>> {
        self.send(Pending::Other, move |worker| {
            let bytes = match worker.without_draft(|worker| worker.session.export()) {
                Some(Ok(bytes)) => bytes,
                Some(Err(err)) => return Err(err.to_string()),
                None => return Err("the safe is locked".into()),
            };
            gtk::gio::File::for_path(&destination)
                .replace_contents(
                    &bytes,
                    None,
                    false,
                    gtk::gio::FileCreateFlags::REPLACE_DESTINATION
                        | gtk::gio::FileCreateFlags::PRIVATE,
                    gtk::gio::Cancellable::NONE,
                )
                .map(|_| ())
                .map_err(|err| err.to_string())
        })
    }

    /// The backups taken of the safe's file: the recent one and then the daily
    /// one, each if it is there. Can be asked for while locked.
    pub fn backups(&self) -> impl Future<Output = Option<Vec<Backup>>> {
        self.send(Pending::Other, |worker| {
            worker
                .session
                .storage()
                .backups(&backup_dir())
                .unwrap_or_else(|err| {
                    log::warn!("Could not look for a backup: {err}");
                    Vec::new()
                })
        })
    }

    /// Whether this is the password the safe has.
    pub fn check_password(
        &self,
        password: Zeroizing<String>,
    ) -> impl Future<Output = Option<bool>> {
        self.send(Pending::Other, move |worker| {
            !worker.session.is_locked()
                && worker
                    .key
                    .as_ref()
                    .is_some_and(|key| key.password_text() == password.as_str())
        })
    }

    /// Change the parts of the key that are to be changed, and only those: the
    /// others stay as they were when the safe was unlocked.
    pub fn change_credentials(
        &self,
        changes: KeyChanges,
    ) -> impl Future<Output = Option<Result<(), CredentialsError>>> {
        // Counted as an edit, so that quitting waits for it.
        self.send(Pending::Edit, move |worker| {
            worker.change_credentials(changes)
        })
    }

    /// Of what is not deleted: a password that only the recycle bin still has is
    /// not one in use, and does not make another a reused one.
    pub fn audit(&self) -> impl Future<Output = Option<Audit>> {
        self.read(|safe| safe.audit(AuditOptions::default()))
    }

    pub fn details(&self) -> impl Future<Output = Option<SafeDetails>> {
        let done = self.send(Pending::Other, |worker| {
            let metadata = std::fs::metadata(&worker.path).ok();
            let safe = worker.session.safe()?;
            Some(SafeDetails {
                version: safe.version(),
                cipher: safe.cipher().ok(),
                kdf: safe.kdf().ok(),
                size: metadata.as_ref().map(std::fs::Metadata::len),
                changed: metadata.as_ref().map(std::os::unix::fs::MetadataExt::ctime),
                has_file: worker.key.as_ref().is_some_and(|key| key.file.is_some()),
                has_card: worker.key.as_ref().is_some_and(|key| key.card.is_some()),
                has_token: worker.key.as_ref().is_some_and(|key| key.token.is_some()),
                has_password: worker
                    .key
                    .as_ref()
                    .is_some_and(|key| !key.password_text().is_empty()),
            })
        });
        async move { done.await.flatten() }
    }

    /// The passwords to look up in the breach service, as they are now, without
    /// those of deleted entries.
    pub fn breach_check(&self) -> impl Future<Output = Option<BreachCheck>> {
        self.read(|safe| safe.breach_check(AuditOptions::default()))
    }

    /// Save, to the file or else to a recovery copy, and forget the safe.
    pub fn lock(&self) -> impl Future<Output = Option<ExitOutcome>> {
        // Nothing of it stays on the main loop.
        self.imp().snapshot.replace(Default::default());
        self.imp().quick_spent.set(false);
        self.imp().wrong_fingers.set(0);
        let remember =
            config_manager::get_quick_unlock() || config_manager::get_fingerprint_quick_unlock();
        let done = self.send(Pending::Lock, move |worker| {
            worker.discard_draft();
            if let Some(key) = &worker.key {
                // Without a password there is nothing to type a part of.
                let remember = remember && !worker.discarded() && !key.password_text().is_empty();
                worker.remembered = remember.then(|| key.clone());
            }
            if worker.discarded() {
                let storage = worker.session.storage().clone();
                worker.replace_session(Session::new(storage));
                worker.key = None;
                return None;
            }
            let outcome = worker.session.lock();
            worker.changed = true;
            // Kept only while the changes are nowhere but in memory.
            if !worker.session.is_dirty() {
                worker.key = None;
            }
            outcome
        });
        async move { done.await.flatten() }
    }

    /// Write what is not written, because the application is ending.
    pub fn save_before_exit(&self) -> impl Future<Output = Option<ExitOutcome>> {
        let discarded = self.imp().discarded.load(Ordering::SeqCst);
        let done = self.send(Pending::Other, move |worker| {
            if discarded {
                return None;
            }
            worker.end()
        });
        async move { done.await.flatten() }
    }

    /// The same, waiting for it: for when there is no main loop left.
    pub fn save_before_exit_blocking(&self) -> Option<ExitOutcome> {
        if self.imp().discarded.load(Ordering::SeqCst) {
            return None;
        }
        let jobs = &self.imp().link.get()?.jobs;
        let (answer, result) = mpsc::channel();
        let job = Job {
            pending: Pending::Other,
            run: Box::new(move |worker: &mut Worker| {
                let _ = answer.send(worker.end());
                Box::new(|| {}) as Reply
            }),
        };
        jobs.send(job).ok()?;
        result.recv().ok().flatten()
    }
}

/// `UnlockDatabase.store_backup`.
fn back_up(path: &Path, directory: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let time = glib::DateTime::now_local()
        .and_then(|time| time.format("%F_%T"))
        .map(String::from)
        .unwrap_or_default();
    std::fs::copy(path, directory.join(format!("{stem}_backup_{time}.kdbx"))).map(|_| ())
}

impl Worker {
    fn copy_infos(&self, names: Vec<String>) -> Vec<CopyInfo> {
        let mut copies: Vec<CopyInfo> = names
            .into_iter()
            .map(|name| CopyInfo {
                written: self.session.storage().copy_modified(&name).ok(),
                name,
            })
            .collect();
        copies.sort_by_key(|copy| std::cmp::Reverse(copy.written));
        copies
    }

    /// The same for a copy that may be the Python application's.
    fn seed_of(&self, key: &Key, name: &str) -> Result<Vec<u8>, OpenError> {
        if name != LEGACY_COPY {
            return self.seed_of_copy(key, name);
        }
        if key.token.is_none() {
            return Ok(Vec::new());
        }
        let bytes = std::fs::read(legacy_recovery_path(&self.path))?;
        Ok(cipher_core::kdf_seed(&bytes)?)
    }

    /// What `key` gives for the safe in `contents`, or `None` if its YubiKey
    /// does not answer.
    fn credentials_of(&self, key: &Key, contents: &[u8]) -> Option<cipher_core::Credentials> {
        let seed = match key.token {
            None => Vec::new(),
            Some(_) => cipher_core::kdf_seed(contents).ok()?,
        };
        let mut key = key.clone();
        let credentials = key.credentials(&seed).ok()?;
        // With an empty field, a key file can also be all there is.
        if key.has_parts()
            && key.password_text().is_empty()
            && matches!(
                Safe::open(contents, credentials.clone()),
                Err(cipher_core::Error::WrongKey)
            )
        {
            key.password = None;
            return key.credentials(&seed).ok();
        }
        Some(credentials)
    }

    /// The KDF seed to ask a YubiKey about, if the key has one.
    fn seed_of_copy(&self, key: &Key, name: &str) -> Result<Vec<u8>, OpenError> {
        if key.token.is_none() {
            return Ok(Vec::new());
        }
        let bytes = self.session.storage().read_copy(name)?;
        Ok(cipher_core::kdf_seed(&bytes)?)
    }

    fn unlock(&mut self, key: Key, backup: Option<PathBuf>) -> Result<UnlockInfo, UnlockError> {
        if self.path.extension().is_some_and(|ext| ext == "kdb") {
            return Err(OpenError::Unsupported("the kdb format".into()).into());
        }
        let mut key = key;
        let seed = if key.token.is_some() {
            self.session.kdf_seed()?
        } else {
            Vec::new()
        };
        let mut unlocked = self.session.unlock(key.credentials(&seed)?);
        // With an empty field, a key file can also be all there is.
        if matches!(unlocked, Err(OpenError::WrongCredentials))
            && key.has_parts()
            && key.password_text().is_empty()
        {
            key.password = None;
            unlocked = self.session.unlock(key.credentials(&seed)?);
        }
        let unlocked = unlocked?;
        self.key = Some(key);
        self.remembered = None;
        self.changed = true;
        // Before anything can be written.
        self.session
            .storage()
            .arm_backup(backup_dir(), backup_stamp);

        if let Some(backup) = backup {
            if let Err(err) = back_up(&self.path, &backup) {
                log::warn!("Could not save database backup: {err}");
            }
        }
        let mut recovered = !unlocked.recovered.is_empty();
        let unmerged = self.take_up_copies(unlocked.unmerged, &seed, &mut recovered);
        let mut unmerged = self.copy_infos(unmerged);
        match self.merge_legacy_recovery() {
            Legacy::None => {}
            Legacy::Merged => recovered = true,
            Legacy::Locked(copy) => unmerged.push(copy),
        }
        Ok(UnlockInfo {
            recovered,
            unmerged,
            unusable: unlocked.unusable.len(),
        })
    }

    /// With a YubiKey, a copy with another seed needs another answer before it
    /// is known not to open. Returns those that do not.
    fn take_up_copies(
        &mut self,
        names: Vec<String>,
        seed: &[u8],
        recovered: &mut bool,
    ) -> Vec<String> {
        let Some(key) = self.key.clone().filter(|key| key.token.is_some()) else {
            return names;
        };
        names
            .into_iter()
            .filter(|name| {
                let merged = self
                    .seed_of_copy(&key, name)
                    .ok()
                    .filter(|other| other != seed)
                    .and_then(|other| key.credentials(&other).ok())
                    .and_then(|credentials| self.session.merge_copy(name, &credentials))
                    .is_some_and(|result| result.is_ok());
                *recovered |= merged;
                !merged
            })
            .collect()
    }

    fn unlock_from_copy(
        &mut self,
        copies: Vec<CopyInfo>,
        key: Key,
    ) -> Result<(CopyInfo, UnlockInfo), UnlockError> {
        let mut first_error = None;
        for copy in copies {
            let seed = match self.seed_of_copy(&key, &copy.name) {
                Ok(seed) => seed,
                Err(err) => {
                    first_error.get_or_insert(UnlockError::Open(err));
                    continue;
                }
            };
            let mut key = key.clone();
            let mut unlocked = self
                .session
                .unlock_from_copy(&copy.name, key.credentials(&seed)?);
            if matches!(unlocked, Err(OpenError::WrongCredentials))
                && key.has_parts()
                && key.password_text().is_empty()
            {
                key.password = None;
                unlocked = self
                    .session
                    .unlock_from_copy(&copy.name, key.credentials(&seed)?);
            }
            match unlocked {
                Ok(unlocked) => {
                    self.key = Some(key);
                    self.remembered = None;
                    self.changed = true;
                    // For a file that is good again by the time of a save. What
                    // does not open is never backed up: see `overwrite_after`.
                    self.session
                        .storage()
                        .arm_backup(backup_dir(), backup_stamp);
                    let mut recovered = true;
                    let unmerged = self.take_up_copies(unlocked.unmerged, &seed, &mut recovered);
                    let info = UnlockInfo {
                        recovered,
                        unmerged: self.copy_infos(unmerged),
                        unusable: unlocked.unusable.len(),
                    };
                    return Ok((copy, info));
                }
                Err(err) => {
                    // A wrong password says more than a damaged copy.
                    if err == OpenError::WrongCredentials || first_error.is_none() {
                        first_error = Some(err.into());
                    }
                }
            }
        }
        Err(first_error.unwrap_or(UnlockError::Open(OpenError::NotFound)))
    }

    fn merge_copy(
        &mut self,
        name: &str,
        password: Zeroizing<String>,
    ) -> Option<Result<(), ProblemKind>> {
        let key = self.key.clone()?;
        let with_parts = Key {
            password: Some(password.clone()),
            ..key
        };
        // The copy may be from before the safe was given its other parts.
        let password_only = Key::password(&password);
        let mut result = None;
        for key in [with_parts, password_only] {
            let credentials = match self
                .seed_of(&key, name)
                .map_err(ProblemKind::Unreadable)
                .and_then(|seed| {
                    key.credentials(&seed)
                        .map_err(|err| ProblemKind::Unsaveable(err.to_string()))
                }) {
                Ok(credentials) => credentials,
                Err(err) => return Some(Err(err)),
            };
            result = if name == LEGACY_COPY {
                let path = legacy_recovery_path(&self.path);
                Some(match std::fs::read(&path) {
                    Ok(bytes) => {
                        self.without_draft(|worker| worker.merge_legacy(&path, &bytes, credentials))
                    }
                    Err(err) => Err(ProblemKind::ReadFailed(err.kind(), err.to_string())),
                })
            } else {
                let merged =
                    self.without_draft(|worker| worker.session.merge_copy(name, &credentials));
                merged.map(|merged| merged.map(drop))
            };
            if !matches!(
                result,
                Some(Err(ProblemKind::Unreadable(OpenError::WrongCredentials)))
            ) {
                break;
            }
        }
        self.changed = true;
        self.external = true;
        self.replaced = None;
        result
    }

    fn change_credentials(&mut self, changes: KeyChanges) -> Result<(), CredentialsError> {
        let Some(mut key) = self.key.clone() else {
            return Err(ChangeError::Locked.into());
        };
        match changes.password {
            KeyChange::Keep => {}
            // Not `None`, which the Python application cannot open.
            KeyChange::Remove => key.password = Some(Zeroizing::default()),
            KeyChange::Set(password) => key.password = Some(password),
        }
        let new_token = matches!(changes.token, KeyChange::Set(_));
        changes.file.apply(&mut key.file);
        changes.card.apply(&mut key.card);
        changes.token.apply(&mut key.token);
        // A safe that anyone can open is not worth the name.
        if key.password_text().is_empty() && !key.has_parts() {
            return Err(
                ChangeError::Refused("there would be neither a password nor a key".into()).into(),
            );
        }
        // With a YubiKey the seed stays, and the answer has to be to it.
        let seed = if key.token.is_some() {
            self.session.kdf_seed().map_err(|_| ChangeError::Locked)?
        } else {
            Vec::new()
        };
        let credentials = if new_token {
            key.verified_credentials(&seed)?
        } else {
            key.kept_credentials(&seed)?
        };
        let challenge = key.token.is_some().then_some(seed.as_slice());
        let result =
            self.without_draft(|worker| worker.session.change_credentials(credentials, challenge));
        self.changed = true;
        // With an unconfirmed write the session keeps the new ones.
        let in_use = match &result {
            Ok(_) | Err(ChangeError::ChangedButUnsaved(_)) => true,
            Err(ChangeError::Failed(problem)) => {
                matches!(problem.kind, ProblemKind::Unverified(_))
            }
            Err(_) => false,
        };
        if in_use {
            self.key = Some(key);
        }
        match result {
            Ok(report) => {
                self.note(&report);
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Write over the file after a save ended with `status`. A file that cannot
    /// be used is set aside by that, and is not to take the place of the backup
    /// of a good one.
    fn overwrite_after(&mut self, status: &Status) -> Status {
        if let Status::Failed(problem) = status {
            if matches!(
                problem.kind,
                ProblemKind::Unreadable(_) | ProblemKind::Unmergeable(_) | ProblemKind::SeedChanged
            ) {
                self.session.storage().disarm_backup();
            }
        }
        let report = self.session.overwrite();
        self.session.storage().rearm_backup();
        self.note(&report);
        report.status
    }

    fn end(&mut self) -> Option<ExitOutcome> {
        if self.discarded() {
            return None;
        }
        if self.session.is_locked() {
            if self.session.is_dirty() {
                log::error!(
                    "Changes to {} are only in memory and are lost",
                    self.path.display()
                );
            }
            return None;
        }
        self.discard_draft();
        let outcome = self.session.save_before_exit();
        match &outcome {
            Some(ExitOutcome::Saved) => log::info!("Saved the safe before exiting"),
            Some(ExitOutcome::SetAside(name)) => {
                log::warn!("Unsaved changes were set aside in {name}");
            }
            Some(ExitOutcome::NotSaved(problem)) => {
                log::error!("Could not save the safe or set it aside: {}", problem.kind);
            }
            _ => {}
        }
        outcome
    }

    fn synchronize(&mut self, by_contents: bool, save: bool, manual: bool) -> SyncOutcome {
        let was_dirty = self.session.is_dirty();
        let mut report: Report = if by_contents {
            self.session.refresh()
        } else {
            self.session.poll()
        };
        self.note(&report);
        if manual {
            if let Some(reopened) = self.take_up_new_seed() {
                report = Report {
                    status: Status::Unchanged,
                    external: Some(reopened),
                };
            }
        }
        if save && !self.discarded() && self.session.is_dirty() {
            let external = report.external.take();
            report = self.session.save();
            self.note(&report);
            let missing = matches!(
                &report.status,
                Status::Failed(problem) if problem.kind == ProblemKind::Missing
            );
            if manual && missing {
                report = self.session.overwrite();
                self.note(&report);
            }
            report.external = report.external.or(external);
        }
        SyncOutcome {
            status: report.status,
            external: report.external,
            was_dirty,
            dirty: self.session.is_dirty(),
        }
    }

    /// The safe was given another KDF seed elsewhere, so that the YubiKey's
    /// answer to the old one does not open it anymore. Ask for the new one and
    /// merge. Only on the user's request, since the key may want to be touched.
    fn take_up_new_seed(&mut self) -> Option<ExternalChanges> {
        let changed = |problem: &Problem| problem.kind == ProblemKind::SeedChanged;
        let key = self.key.clone().filter(|key| key.token.is_some())?;
        // Said once by a look at the file, and then kept as the problem.
        if !self.session.problem().is_some_and(changed) {
            return None;
        }
        let seed = self.session.file_kdf_seed().ok()?;
        let credentials = match key.credentials(&seed) {
            Ok(credentials) => credentials,
            Err(err) => {
                log::warn!("Could not ask the YubiKey: {err}");
                return None;
            }
        };
        match self.session.reopen_with(credentials) {
            Ok(report) => {
                self.note(&report);
                report.external
            }
            Err(err) => {
                log::warn!("The safe with a new seed does not open: {err}");
                None
            }
        }
    }

    /// Takes in what the Python application could not save last time.
    fn merge_legacy_recovery(&mut self) -> Legacy {
        let path = legacy_recovery_path(&self.path);
        let Ok(bytes) = std::fs::read(&path) else {
            return Legacy::None;
        };
        let Some(credentials) = self.credentials_for(&bytes) else {
            return Legacy::None;
        };
        match self.merge_legacy(&path, &bytes, credentials) {
            Ok(()) => Legacy::Merged,
            Err(ProblemKind::Unreadable(OpenError::WrongCredentials)) => Legacy::Locked(CopyInfo {
                name: LEGACY_COPY.to_owned(),
                written: std::fs::metadata(&path)
                    .and_then(|found| found.modified())
                    .ok(),
            }),
            // Left where it is.
            Err(err) => {
                log::warn!("{} is not merged: {err}", path.display());
                Legacy::None
            }
        }
    }

    /// Merge the Python application's recovery file, `bytes`, and put it aside
    /// once a save holds what was in it.
    fn merge_legacy(
        &mut self,
        path: &Path,
        bytes: &[u8],
        credentials: cipher_core::Credentials,
    ) -> Result<(), ProblemKind> {
        let other = Safe::open(bytes, credentials.clone())
            .map_err(|err| ProblemKind::Unreadable(err.into()))?;
        // It goes by the path, where another safe may have been then.
        let root = self.session.safe().and_then(Safe::root_uuid);
        if other.root_uuid() != root {
            return Err(ProblemKind::Unmergeable(
                cipher_core::ANOTHER_SAFE.to_owned(),
            ));
        }
        drop(other);
        match self.session.merge_from(bytes, &credentials) {
            Some(Ok(_)) => {}
            Some(Err(problem)) => return Err(problem),
            None => return Err(ProblemKind::Unmergeable("the safe is locked".to_owned())),
        }
        let report = self.session.save();
        self.note(&report);
        // Otherwise it stays, to be tried again at the next unlock.
        if !matches!(report.status, Status::Failed(_) | Status::Locked) {
            set_aside(path);
        }
        Ok(())
    }
}
