// SPDX-License-Identifier: GPL-3.0-only
//! What the protocol handler asks of the application
//! (`gsecrets/browser/backend.py`), answered on the thread of the safe that is
//! asked about. So a request sees one state of that safe from start to end, and
//! nothing is borrowed while the user is asked.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use cipher_core::browser::{
    BrowserHost, Connection, Handled, PairingRequest, PendingPairing, SaveError,
};
use cipher_core::{GeneratorSettings, Safe, Status, Uuid};

use super::server::Answer;
use crate::safe::{SafeHandle, Worker};

/// The parts of the application that live on the main loop. Called from the
/// connection threads; nothing here may wait for a safe's thread.
pub trait Frontend: Send + Sync {
    /// The open safes, in the order in which they are to be asked: the one in
    /// the window used last comes first.
    fn safes(&self) -> Vec<SafeHandle>;
    fn request_unlock(&self);
    /// Lock `safe`, and return once that is under way.
    fn lock(&self, safe: &SafeHandle);
    fn icon_color(&self) -> String;
    fn generator_settings(&self) -> GeneratorSettings;
    /// Put the question to the user, over the window of `safe`. `number` names
    /// it for [`withdraw_pairing`](Self::withdraw_pairing).
    fn ask_pairing(&self, number: u64, safe: &SafeHandle, request: PairingRequest, answer: Answer);
    /// The browser that asked is gone.
    fn withdraw_pairing(&self, number: u64);
}

pub(super) fn question_number() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

struct Host<'a> {
    /// `None` while no safe is unlocked.
    worker: Option<&'a mut Worker>,
    frontend: &'a dyn Frontend,
    lock: &'a AtomicBool,
    /// The entries saved by this request whose icons the browser asked for.
    favicons: &'a Mutex<Vec<(Uuid, String)>>,
}

impl BrowserHost for Host<'_> {
    fn with_safe(&mut self, read: &mut dyn FnMut(&Safe)) -> bool {
        let Some(safe) = self.worker.as_ref().and_then(|w| w.session.safe()) else {
            return false;
        };
        read(safe);
        true
    }

    fn change_safe(&mut self, change: &mut dyn FnMut(&mut Safe) -> bool) -> Result<(), SaveError> {
        let Some(worker) = self.worker.as_mut() else {
            return Err(SaveError::Locked);
        };
        // The user chose to give up this safe's unsaved changes.
        if worker.discarded() {
            return Err(SaveError::NotSaved);
        }
        let report = worker.without_draft(|worker| worker.session.edit_and_save(|s| change(s)));
        worker.note(&report);
        worker.changed = true;
        if report.status == Status::Written {
            // Views are to look again.
            worker.external = true;
            worker.replaced = None;
        }
        match report.status {
            Status::Written | Status::Unchanged => Ok(()),
            Status::Locked => Err(SaveError::Locked),
            Status::Failed(problem) => {
                log::error!("Saving after a browser request failed: {}", problem.kind);
                Err(SaveError::NotSaved)
            }
        }
    }

    async fn approve_pairing(&mut self, _request: &PairingRequest) -> Option<String> {
        // The server uses `start` and `finish`, which do not come here.
        None
    }

    fn fetch_favicon(&mut self, entry: Uuid, url: &str) {
        self.favicons
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((entry, url.to_owned()));
    }

    fn request_unlock(&mut self) {
        self.frontend.request_unlock();
    }

    fn lock(&mut self) {
        // Done by the connection's thread once this one is free again.
        self.lock.store(true, Ordering::SeqCst);
    }

    fn icon_color(&mut self) -> String {
        self.frontend.icon_color()
    }

    fn generator_settings(&mut self) -> GeneratorSettings {
        self.frontend.generator_settings()
    }
}

/// Run `job` with a host for the first of `safes` that is unlocked, on that
/// safe's thread, or with a host without one. Also returns the safe.
fn on_safe<T: Send + 'static>(
    frontend: &Arc<dyn Frontend>,
    safes: Vec<SafeHandle>,
    job: impl FnOnce(&mut Host<'_>) -> T + Send + 'static,
) -> Option<(T, Option<SafeHandle>)> {
    let lock = Arc::new(AtomicBool::new(false));
    let favicons = Arc::new(Mutex::new(Vec::new()));
    // Handed on from one safe to the next until one takes it.
    let job = Arc::new(Mutex::new(Some(job)));
    for safe in safes {
        let (job, frontend_there, lock_there) = (job.clone(), frontend.clone(), lock.clone());
        let favicons_there = favicons.clone();
        let result = safe
            .run(move |worker| {
                if worker.session.is_locked() {
                    return None;
                }
                let job = job.lock().unwrap_or_else(PoisonError::into_inner).take()?;
                Some(job(&mut Host {
                    worker: Some(worker),
                    frontend: frontend_there.as_ref(),
                    lock: &lock_there,
                    favicons: &favicons_there,
                }))
            })
            .flatten();
        if let Some(result) = result {
            if lock.load(Ordering::SeqCst) {
                frontend.lock(&safe);
            }
            let wanted =
                std::mem::take(&mut *favicons.lock().unwrap_or_else(PoisonError::into_inner));
            for (entry, url) in wanted {
                download_favicon(safe.clone(), entry, url);
            }
            return Some((result, Some(safe)));
        }
    }
    // Gone with a job that panicked: the connection is closed.
    let job = job.lock().unwrap_or_else(PoisonError::into_inner).take()?;
    let result = job(&mut Host {
        worker: None,
        frontend: frontend.as_ref(),
        lock: &lock,
        favicons: &favicons,
    });
    Some((result, None))
}

/// Fetch the icon of an entry that the browser saved, and save again. Not
/// waited for by the reply.
fn download_favicon(safe: SafeHandle, entry: Uuid, url: String) {
    let spawned = std::thread::Builder::new()
        .name("favicon".into())
        .spawn(move || {
            let Some(icon) = crate::favicons::fetch_blocking(&url, &Arc::default()) else {
                return;
            };
            // Not to a safe that was locked while the icon was fetched.
            safe.run(move |worker| {
                if worker.session.is_locked() || worker.discarded() {
                    return;
                }
                let name = cipher_core::icon_name(&url);
                let report = worker.without_draft(|worker| {
                    worker.session.edit_and_save(|safe| {
                        // Never in place of one the user chose.
                        let wanted = safe
                            .entry(entry)
                            .is_some_and(|entry| entry.custom_icon().is_none());
                        wanted && safe.set_custom_icon(entry, &icon, name.as_deref()).is_ok()
                    })
                });
                worker.note(&report);
                worker.changed = true;
                if report.status == Status::Written {
                    worker.external = true;
                    worker.replaced = None;
                }
            });
        });
    if let Err(err) = spawned {
        log::warn!("Could not fetch an icon: {err}");
    }
}

/// The first half of a request, and the safe that it was about.
pub(super) fn start(
    connection: &Arc<Mutex<Connection>>,
    frontend: &Arc<dyn Frontend>,
    message: Vec<u8>,
) -> Option<(Handled, Option<SafeHandle>)> {
    let connection = connection.clone();
    on_safe(frontend, frontend.safes(), move |host| {
        connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .start(host, &message)
    })
}

/// The second half of a pairing with `safe`, whichever is served by now.
pub(super) fn finish(
    connection: &Arc<Mutex<Connection>>,
    frontend: &Arc<dyn Frontend>,
    safe: SafeHandle,
    pairing: PendingPairing,
    name: Option<String>,
) -> Option<Vec<u8>> {
    let connection = connection.clone();
    on_safe(frontend, vec![safe], move |host| {
        connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish(host, pairing, name)
    })
    .and_then(|(reply, _)| reply)
}
