// SPDX-License-Identifier: GPL-3.0-only
//! [`SafeSession`]: the main loop's side of one safe. Every call sends a job to
//! the thread that owns the `Session` and returns a future for its result. The
//! job is sent by the call itself, so dropping the future loses only the
//! answer, and calls take effect in the order in which they are made.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::{mpsc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use cipher_core::{
    Audit, AuditOptions, ChangeError, CreateError, Credentials, ExitOutcome, ExternalChanges,
    FileStorage, Kdf, KeySource, MergeResult, NewSafe, NewSafeOptions, OpenError, OuterCipher,
    Problem, ProblemKind, Report, Safe, Session, Status, Uuid, Version as KdbxVersion,
};
use futures_channel::{mpsc as async_mpsc, oneshot};
use futures_util::StreamExt;
use gtk::gio::prelude::*;
use gtk::glib;
use gtk::glib::subclass::prelude::*;
use zeroize::Zeroizing;

use super::snapshot::{versions, Changes, EntryDetail, Snapshot, Version};
use super::worker::{self, Job, Message, Pending, Reply, Worker};

/// A password and, if key providers are in use, the bytes they give.
#[derive(Clone)]
pub struct Key {
    /// `None` is not the same as an empty one: other programs make safes that
    /// have a key file and no password at all.
    pub password: Option<Zeroizing<String>>,
    pub composition: Option<Zeroizing<Vec<u8>>>,
}

impl Key {
    pub fn password(password: &str) -> Self {
        Self {
            password: Some(Zeroizing::new(password.to_owned())),
            composition: None,
        }
    }

    fn has_composition(&self) -> bool {
        self.composition
            .as_ref()
            .is_some_and(|bytes| !bytes.is_empty())
    }

    fn password_text(&self) -> &str {
        self.password
            .as_ref()
            .map_or("", |password| password.as_str())
    }

    /// As the Python application gives them to pykeepass: the password field's
    /// text, empty or not, and the key only if there are bytes in it.
    pub(crate) fn credentials(&self) -> Credentials {
        let credentials = Credentials::new(self.password.as_ref().map(|text| text.to_string()));
        match &self.composition {
            Some(bytes) if !bytes.is_empty() => {
                credentials.with_key(bytes.to_vec(), KeySource::Fixed)
            }
            _ => credentials,
        }
    }
}

/// What becomes of one part of the key when it is changed.
#[derive(Clone)]
pub enum KeyChange<T> {
    Keep,
    Remove,
    Set(T),
}

impl<T> KeyChange<T> {
    pub fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}

/// What [`SafeSession::unlock`] did besides opening the safe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnlockInfo {
    /// Changes set aside earlier were taken in.
    pub recovered: bool,
    /// Recovery copies that do not open with this key.
    pub unmerged: usize,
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
    /// Something besides the password is needed to unlock it.
    pub has_key: bool,
    pub has_password: bool,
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
        pub(super) jobs: OnceCell<mpsc::Sender<Job>>,
        pub state_locked: Cell<bool>,
        pub state_dirty: Cell<bool>,
        pub state_problem: RefCell<Option<Problem>>,
        pub snapshot: RefCell<Rc<Snapshot>>,
        pub pending_jobs: Cell<u32>,
        pub pending_edits: Cell<u32>,
        pub pending_locks: Cell<u32>,
        /// The user chose to lose the changes.
        pub discarded: Arc<AtomicBool>,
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
        imp.jobs.set(jobs).expect("a new object has no worker");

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
    pub fn connect_changed(&self, callback: impl Fn(&Self, &Changes) + 'static) {
        self.connect_local("changed", false, move |values| {
            let session = values[0].get::<Self>().ok()?;
            let changes = values[1].get::<glib::BoxedAnyObject>().ok()?;
            callback(&session, &changes.borrow::<Changes>());
            None
        });
    }

    /// Emitted when something went wrong that should not be able to, so that
    /// the last thing asked for may not have been done.
    pub fn connect_panicked(&self, callback: impl Fn(&Self) + 'static) -> glib::SignalHandlerId {
        self.connect_local("panicked", false, move |values| {
            callback(&values[0].get::<Self>().ok()?);
            None
        })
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
            Pending::Other => {}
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
        if let Some(jobs) = imp.jobs.get() {
            if jobs.send(job).is_err() {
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
    ) -> impl Future<Output = Option<Result<UnlockInfo, OpenError>>> {
        self.send(Pending::Other, move |worker| {
            if worker.path.extension().is_some_and(|ext| ext == "kdb") {
                return Err(OpenError::Unsupported("the kdb format".into()));
            }
            let mut key = key;
            let mut unlocked = worker.session.unlock(key.credentials());
            // With an empty field, a key file can also be all there is.
            if matches!(unlocked, Err(OpenError::WrongCredentials))
                && key.has_composition()
                && key.password_text().is_empty()
            {
                key.password = None;
                unlocked = worker.session.unlock(key.credentials());
            }
            let unlocked = unlocked?;
            worker.key = Some(key);
            worker.changed = true;

            if let Some(backup) = backup {
                if let Err(err) = back_up(&worker.path, &backup) {
                    log::warn!("Could not save database backup: {err}");
                }
            }
            let mut info = UnlockInfo {
                recovered: !unlocked.recovered.is_empty(),
                unmerged: unlocked.unmerged.len(),
            };
            info.recovered |= worker.merge_legacy_recovery();
            Ok(info)
        })
    }

    /// Write a new safe at the path, replacing what is there, and open it.
    pub fn create(&self, key: Key) -> impl Future<Output = Option<Result<(), CreateError>>> {
        self.send(Pending::Other, move |worker| {
            let failed = |error: cipher_core::Error| {
                CreateError::Failed(ProblemKind::Unsaveable(error.to_string()))
            };
            let credentials = key.credentials();
            let safe = Safe::create(NewSafeOptions::default())
                .and_then(|new: NewSafe| new.unlock_with(credentials.clone()))
                .map_err(failed)?;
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

    /// Write over whatever the file holds now.
    pub fn overwrite(&self) -> impl Future<Output = Option<Status>> {
        self.send(Pending::Other, |worker| {
            let report = worker.without_draft(|worker| worker.session.overwrite());
            worker.note(&report);
            report.status
        })
    }

    /// Give up the changes made here for what the file holds. The error says
    /// why the file cannot be taken.
    pub fn load_theirs(&self) -> impl Future<Output = Option<Status>> {
        self.send(Pending::Other, |worker| {
            let report = worker.without_draft(|worker| worker.session.discard_local_changes());
            worker.note(&report);
            // Also what only this side had changed is different now.
            worker.replaced = None;
            report.status
        })
    }

    /// Merge another copy of the safe in.
    pub fn merge_file(
        &self,
        path: PathBuf,
    ) -> impl Future<Output = Option<Result<MergeResult, ProblemKind>>> {
        // Counted as an edit, so that quitting waits for it.
        let done = self.send(Pending::Edit, move |worker| {
            let credentials = worker.credentials()?;
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Some(Err(ProblemKind::ReadFailed(err.kind(), err.to_string())));
                }
            };
            let result =
                worker.without_draft(|worker| worker.session.merge_from(&bytes, &credentials));
            worker.changed = true;
            worker.external = true;
            worker.replaced = None;
            result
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
        password: KeyChange<Zeroizing<String>>,
        composition: KeyChange<Zeroizing<Vec<u8>>>,
    ) -> impl Future<Output = Option<Result<(), ChangeError>>> {
        // Counted as an edit, so that quitting waits for it.
        self.send(Pending::Edit, move |worker| {
            let Some(mut key) = worker.key.clone() else {
                return Err(ChangeError::Locked);
            };
            match password {
                KeyChange::Keep => {}
                // Not `None`, which the Python application cannot open.
                KeyChange::Remove => key.password = Some(Zeroizing::default()),
                KeyChange::Set(password) => key.password = Some(password),
            }
            match composition {
                KeyChange::Keep => {}
                KeyChange::Remove => key.composition = None,
                KeyChange::Set(bytes) => key.composition = Some(bytes),
            }
            // A safe that anyone can open is not worth the name.
            if key.password_text().is_empty() && !key.has_composition() {
                return Err(ChangeError::Refused(
                    "there would be neither a password nor a key".into(),
                ));
            }
            let credentials = key.credentials();
            let result =
                worker.without_draft(|worker| worker.session.change_credentials(credentials, None));
            worker.changed = true;
            // With an unconfirmed write the session keeps the new ones.
            let in_use = match &result {
                Ok(_) | Err(ChangeError::ChangedButUnsaved(_)) => true,
                Err(ChangeError::Failed(problem)) => {
                    matches!(problem.kind, ProblemKind::Unverified(_))
                }
                Err(_) => false,
            };
            if in_use {
                worker.key = Some(key);
            }
            match result {
                Ok(report) => {
                    worker.note(&report);
                    Ok(())
                }
                Err(err) => Err(err),
            }
        })
    }

    pub fn audit(&self) -> impl Future<Output = Option<Audit>> {
        self.read(|safe| {
            safe.audit(AuditOptions {
                include_recycled: true,
            })
        })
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
                has_key: worker.key.as_ref().is_some_and(Key::has_composition),
                has_password: worker
                    .key
                    .as_ref()
                    .is_some_and(|key| !key.password_text().is_empty()),
            })
        });
        async move { done.await.flatten() }
    }

    /// Save, to the file or else to a recovery copy, and forget the safe.
    pub fn lock(&self) -> impl Future<Output = Option<ExitOutcome>> {
        // Nothing of it stays on the main loop.
        self.imp().snapshot.replace(Default::default());
        let done = self.send(Pending::Lock, |worker| {
            worker.discard_draft();
            if worker.discarded() {
                let storage = worker.session.storage().clone();
                worker.replace_session(Session::new(storage));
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
        let jobs = self.imp().jobs.get()?;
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

    /// Takes in what the Python application could not save last time.
    fn merge_legacy_recovery(&mut self) -> bool {
        let path = legacy_recovery_path(&self.path);
        let (Ok(bytes), Some(credentials)) = (std::fs::read(&path), self.credentials()) else {
            return false;
        };
        match self.session.merge_from(&bytes, &credentials) {
            Some(Ok(_)) => {}
            // Left where it is, to be tried again at the next unlock.
            _ => return false,
        }
        let report = self.session.save();
        self.note(&report);
        if !matches!(report.status, Status::Failed(_) | Status::Locked) {
            if let Err(err) = std::fs::remove_file(&path) {
                log::warn!("Could not remove {}: {err}", path.display());
            }
        }
        true
    }
}
