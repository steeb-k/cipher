// SPDX-License-Identifier: GPL-3.0-only
//! The thread that owns a `Session`. It runs one job after another; whatever
//! was queued in the meantime is run before the state is reported, so that a
//! burst of edits makes one snapshot. A job that panics is reported and the
//! thread goes on, because it holds the only copy of what is not saved.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;

use cipher_core::xml::Element;
use cipher_core::{Credentials, FileStorage, Problem, ProblemKind, Report, Session, Status, Uuid};
use futures_channel::mpsc::UnboundedSender;

use super::snapshot::Snapshot;
use crate::provider::key::Key;

/// Runs on the main loop after the state it belongs to has been taken up.
pub(crate) type Reply = Box<dyn FnOnce() + Send>;

/// Kinds of call that change what the properties say before the worker does.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Pending {
    Other,
    Edit,
    Lock,
    /// Sent from another thread, which the main loop did not count.
    External,
}

pub(crate) struct Job {
    pub pending: Pending,
    pub run: Box<dyn FnOnce(&mut Worker) -> Reply + Send>,
}

pub(crate) enum Message {
    State(Box<State>),
    Reply(Reply),
}

pub(crate) struct State {
    pub locked: bool,
    pub dirty: bool,
    pub problem: Option<Problem>,
    /// The safe as it is now, if it may differ from the last one sent.
    pub snapshot: Option<Snapshot>,
    /// Something in the snapshot came from the file.
    pub external: bool,
    pub replaced: Option<Vec<Uuid>>,
    /// How many jobs, edits and locks this covers.
    pub jobs: u32,
    pub edits: u32,
    pub locks: u32,
    /// A key with a password was kept for unlocking again.
    pub quick_ready: bool,
    /// A job panicked, so that what it was for may not have been done.
    pub panicked: bool,
    /// A save went ahead although the backup due before it could not be taken.
    pub backup_failed: bool,
}

/// An entry opened for the user to fill in, not yet touched.
struct Draft {
    id: Uuid,
    group: Uuid,
    element: Element,
}

pub(crate) struct Worker {
    pub session: Session<FileStorage>,
    pub path: PathBuf,
    /// What the safe was opened with: to ask for the password again before
    /// changing it, and to keep the part of the key that is not changed.
    pub key: Option<Key>,
    /// The key of the locked safe, kept for quick and fingerprint unlock while
    /// one of them is switched on. Only ever in memory, and never more than
    /// Python keeps, which holds it whether they are or not.
    pub remembered: Option<Key>,
    /// The user gave up what is not saved.
    discarded: Arc<AtomicBool>,
    draft: Option<Draft>,
    /// The snapshot has to be made again.
    pub changed: bool,
    pub external: bool,
    /// What the file changed, or `None` if that can be anything.
    pub replaced: Option<Vec<Uuid>>,
    edits: u32,
    locks: u32,
    panicked: bool,
    /// Set by a panic while something is unsaved, until a save succeeds.
    broken: Option<Problem>,
    last_revision: u64,
    last_locked: bool,
}

impl Worker {
    pub fn new(path: &Path, storage: FileStorage, discarded: Arc<AtomicBool>) -> Self {
        Self {
            session: Session::new(storage),
            path: path.to_owned(),
            key: None,
            remembered: None,
            discarded,
            draft: None,
            changed: false,
            external: false,
            replaced: Some(Vec::new()),
            edits: 0,
            locks: 0,
            panicked: false,
            broken: None,
            last_revision: 0,
            last_locked: true,
        }
    }

    /// The credentials the safe has, for the copy of it that is `contents`. A
    /// YubiKey is asked if the copy has another KDF seed than was asked about.
    pub fn credentials_for(&self, contents: &[u8]) -> Option<Credentials> {
        let key = self.key.as_ref()?;
        let seed = if key.token.is_some() {
            cipher_core::kdf_seed(contents).ok()?
        } else {
            Vec::new()
        };
        match key.credentials(&seed) {
            Ok(credentials) => Some(credentials),
            Err(err) => {
                log::warn!("Could not ask the YubiKey: {err}");
                None
            }
        }
    }

    pub fn discarded(&self) -> bool {
        self.discarded.load(Ordering::SeqCst)
    }

    pub fn replace_session(&mut self, session: Session<FileStorage>) {
        self.session = session;
        self.draft = None;
        self.changed = true;
    }

    /// Takes note of what an operation on the file did.
    pub fn note(&mut self, report: &Report) {
        if report.status == Status::Written {
            self.broken = None;
        }
        if let Some(external) = &report.external {
            self.external = true;
            self.changed = true;
            if let Some(replaced) = &mut self.replaced {
                replaced.extend(&external.changed);
            }
        }
    }

    /// Adds the new entry without making the safe dirty.
    pub fn add_draft(&mut self, group: Uuid) -> Option<Uuid> {
        let id = self
            .session
            .edit_quietly(|safe| safe.add_provisional_entry(group).ok())??;
        let element = self.session.safe()?.entry(id)?.element().clone();
        self.draft = Some(Draft { id, group, element });
        self.changed = true;
        Some(id)
    }

    /// A draft that something was entered into is an entry like any other.
    pub fn check_draft(&mut self) {
        let Some(draft) = &self.draft else {
            return;
        };
        let Some(safe) = self.session.safe() else {
            return;
        };
        if safe
            .entry(draft.id)
            .is_none_or(|entry| *entry.element() != draft.element)
        {
            self.draft = None;
        }
    }

    fn take_draft(&mut self) -> Option<Draft> {
        self.check_draft();
        let draft = self.draft.take()?;
        self.session
            .edit_quietly(|safe| safe.discard(draft.id).is_ok());
        self.changed = true;
        Some(draft)
    }

    /// Takes the draft out again if nothing was entered. Returns its UUID.
    pub fn discard_draft(&mut self) -> Option<Uuid> {
        self.take_draft().map(|draft| draft.id)
    }

    /// Runs what writes the safe, or merges into it, without the draft, which
    /// is nobody's entry yet. It is there again afterward.
    pub fn without_draft<T>(&mut self, run: impl FnOnce(&mut Self) -> T) -> T {
        let draft = self.take_draft();
        let result = run(self);
        if let Some(draft) = draft {
            let restored = self.session.edit_quietly(|safe| {
                let group = match safe.group(draft.group) {
                    Some(_) => draft.group,
                    None => safe.root_uuid()?,
                };
                safe.restore_provisional_entry(group, draft.element.clone())
                    .ok()
            });
            if restored.flatten().is_some() {
                self.draft = Some(draft);
            }
        }
        result
    }

    pub fn is_draft(&self, id: Uuid) -> bool {
        self.draft.as_ref().is_some_and(|draft| draft.id == id)
    }

    fn run(&mut self, job: Job) -> Reply {
        let Job { pending, run } = job;
        let reply = catch_unwind(AssertUnwindSafe(|| {
            let reply = run(self);
            self.check_draft();
            reply
        }));
        match pending {
            Pending::Edit => self.edits += 1,
            Pending::Lock => self.locks += 1,
            Pending::Other | Pending::External => {}
        }
        reply.unwrap_or_else(|_| {
            self.failed();
            // The answer was dropped with the job, which tells whoever waits.
            Box::new(|| {})
        })
    }

    fn failed(&mut self) {
        log::error!("Something went wrong in the safe's thread");
        self.panicked = true;
        self.changed = true;
        self.broken = Some(Problem {
            kind: ProblemKind::Unsaveable("something went wrong in the program".into()),
            recovery: None,
            recovery_error: None,
        });
    }

    /// The state after `jobs` jobs, without a snapshot if one cannot be made.
    fn report(&mut self, jobs: u32) -> State {
        catch_unwind(AssertUnwindSafe(|| self.state(jobs))).unwrap_or_else(|_| {
            self.failed();
            self.changed = false;
            self.state(jobs)
        })
    }

    fn state(&mut self, jobs: u32) -> State {
        let locked = self.session.is_locked();
        let revision = self.session.revision();
        let changed = std::mem::take(&mut self.changed)
            || revision != self.last_revision
            || locked != self.last_locked;
        self.last_revision = revision;
        self.last_locked = locked;
        let snapshot = changed.then(|| self.session.safe().map(Snapshot::take).unwrap_or_default());
        let dirty = self.session.is_dirty();
        if !dirty {
            self.broken = None;
        }
        let backup_failed = self.session.storage().take_backup_failure();
        if let Some(err) = &backup_failed {
            log::warn!("Could not back up the safe before saving: {err}");
        }
        State {
            locked,
            backup_failed: backup_failed.is_some(),
            dirty,
            problem: self
                .session
                .problem()
                .cloned()
                .or_else(|| self.broken.clone()),
            snapshot,
            external: std::mem::take(&mut self.external),
            replaced: self.replaced.replace(Vec::new()),
            jobs,
            quick_ready: self
                .remembered
                .as_ref()
                .is_some_and(|key| !key.password_text().is_empty()),
            edits: std::mem::take(&mut self.edits),
            locks: std::mem::take(&mut self.locks),
            panicked: std::mem::take(&mut self.panicked),
        }
    }
}

pub(crate) fn spawn(mut worker: Worker, out: UnboundedSender<Message>) -> mpsc::Sender<Job> {
    let (sender, jobs) = mpsc::channel::<Job>();
    thread::Builder::new()
        .name("safe".into())
        .spawn(move || {
            while let Ok(first) = jobs.recv() {
                let counted = |job: &Job| u32::from(job.pending != Pending::External);
                let mut count = counted(&first);
                let mut replies = vec![worker.run(first)];
                // Bounded, so that a steady stream of jobs still reports.
                while replies.len() < 64 {
                    let Ok(job) = jobs.try_recv() else {
                        break;
                    };
                    count += counted(&job);
                    replies.push(worker.run(job));
                }
                // Nobody listens once the application is ending; the jobs that
                // are still queued are run all the same.
                let _ = out.unbounded_send(Message::State(Box::new(worker.report(count))));
                for reply in replies {
                    let _ = out.unbounded_send(Message::Reply(reply));
                }
            }
        })
        .expect("cannot start a thread");
    sender
}
