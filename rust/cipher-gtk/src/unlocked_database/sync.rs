// SPDX-License-Identifier: GPL-3.0-only
//! Saving, taking in outside changes, and saying when either does not work.

use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::{ProblemKind, Status};
use gettextrs::{gettext, ngettext};
use gtk::{gio, glib};

use super::UnlockedDatabase;
use crate::config_manager;
use crate::provider::rows::ProviderRows;
use crate::safe::{same_file, Key, Merged, SafeSession, SyncOutcome};
use crate::widgets::window::Window;

/// Save this long after the last change, but no later than [`SAVE_DELAY_MAX`]
/// after the first one.
const SAVE_DELAY: Duration = Duration::from_secs(2);
const SAVE_DELAY_MAX: Duration = Duration::from_secs(10);
/// How often the file is looked at for outside changes. Watching it is not
/// enough: not every file system says when a file changes.
const WATCH_INTERVAL: u32 = 5;

type Done = Box<dyn FnOnce(bool)>;

/// What was asked for while a synchronization was running.
struct Pending {
    manual: bool,
    save: bool,
    done: Vec<Done>,
}

#[derive(Default)]
pub struct State {
    put_back: Cell<bool>,
    autosave: RefCell<Option<glib::SourceId>>,
    /// The first change that the timer is waiting with.
    since: Cell<Option<Instant>>,
    watch: RefCell<Option<glib::SourceId>>,
    syncing: Cell<bool>,
    pending: RefCell<Option<Pending>>,
    /// Changes were saved without anybody asking, and nothing was said.
    saved_quietly: Cell<bool>,
    /// The problem that has been reported.
    announced: RefCell<Option<ProblemKind>>,
    /// The key providers in the question for another password.
    asked: RefCell<Option<ProviderRows>>,
}

/// Whether the trouble is with what the file holds, rather than with writing.
fn is_conflict(kind: &ProblemKind) -> bool {
    matches!(
        kind,
        ProblemKind::Unreadable(_) | ProblemKind::Unmergeable(_) | ProblemKind::SeedChanged
    )
}

/// Whether another password may be what helps with a changed file. After
/// [`ProblemKind::SeedChanged`] the YubiKey is asked first, by a save and by
/// "Try Again"; if that does not do it, the password may have changed as well.
fn may_need_password(kind: Option<&ProblemKind>) -> bool {
    needs_password(kind) || matches!(kind, Some(ProblemKind::SeedChanged))
}

/// Whether the file has another password or key.
fn needs_password(kind: Option<&ProblemKind>) -> bool {
    matches!(
        kind,
        Some(ProblemKind::Unreadable(
            cipher_core::OpenError::WrongCredentials
        ))
    )
}

/// What a merge from a file did, for the user.
fn merge_message(merged: Merged) -> String {
    if !merged.is_copy {
        gettext("File merged into the safe")
    } else if !merged.changed {
        gettext("That file is a copy of this safe, with nothing new in it")
    } else if merged.entries == 0 {
        gettext("Merged a copy of this safe: only groups, older versions or settings changed")
    } else {
        let count = u32::try_from(merged.entries).unwrap_or(u32::MAX);
        ngettext(
            "Merged a copy of this safe: {n} entry changed",
            "Merged a copy of this safe: {n} entries changed",
            count,
        )
        .replace("{n}", &count.to_string())
    }
}

/// The password, and what else it takes to open a file that the safe's key
/// does not. What was entered stays while it is asked again.
struct KeyForm {
    content: gtk::Box,
    password: adw::PasswordEntryRow,
    rows: ProviderRows,
}

impl KeyForm {
    fn new(file: &std::path::Path) -> Self {
        let (list, password) = crate::provider::rows::password_list(&gettext("Password"));
        let rows = ProviderRows::for_unlocking(Some(file));
        let group = adw::PreferencesGroup::new();
        rows.add_to(&group);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
        content.append(&list);
        content.append(&group);
        Self {
            content,
            password,
            rows,
        }
    }

    fn refused(&self, page: &UnlockedDatabase) {
        self.password.add_css_class("error");
        page.toast(&gettext("That password or key does not open it"));
    }

    /// `None` when the user gives up.
    async fn ask(&self, page: &UnlockedDatabase, heading: &str, body: &str) -> Option<Key> {
        loop {
            let window = page.window()?;
            let dialog = adw::AlertDialog::new(Some(heading), Some(body));
            dialog.set_widget_name(KEY_DIALOG);
            dialog.set_extra_child(Some(&self.content));
            dialog.add_response("cancel", &gettext("_Cancel"));
            dialog.add_response("merge", &gettext("_Merge"));
            dialog.set_response_appearance("merge", adw::ResponseAppearance::Suggested);
            dialog.set_default_response(Some("merge"));
            dialog.set_close_response("cancel");
            dialog.set_focus(Some(&self.password));
            page.imp().sync.asked.replace(Some(self.rows.clone()));
            let answer = dialog.clone().choose_future(Some(&window)).await;
            page.imp().sync.asked.take();
            // It goes into the next dialog, if there is one.
            dialog.set_extra_child(gtk::Widget::NONE);
            if answer != "merge" {
                return None;
            }
            self.password.remove_css_class("error");
            let password = zeroize::Zeroizing::new(self.password.text().to_string());
            match self.rows.key(password).await {
                Ok(key) => {
                    // The row that would say so is not on screen anymore.
                    if key.token.is_some() {
                        page.toast(&gettext("Touch YubiKey"));
                    }
                    return Some(key);
                }
                Err(err) => page.toast(&err.message()),
            }
        }
    }
}

/// What the banner says while changes are held that cannot be saved.
pub(super) fn banner_text(kind: &ProblemKind) -> String {
    if is_conflict(kind) {
        gettext("Changes made here are not saved. The safe was changed elsewhere and the two could not be merged.")
    } else {
        gettext("Changes made here are not saved. The safe's file could not be written.")
    }
}

impl UnlockedDatabase {
    pub(super) fn setup_sync(&self, window: &Window) {
        let weak = self.downgrade();
        let handler = window.connect_is_active_notify(move |window| {
            if let Some(page) = weak.upgrade() {
                if window.is_active() {
                    page.synchronize(false, None, None);
                }
            }
        });
        self.imp()
            .handlers
            .borrow_mut()
            .push((window.clone().upcast(), handler));

        let session = self.session();
        let weak = self.downgrade();
        let handler = session.connect_notify_local(Some("dirty"), move |_, _| {
            if let Some(page) = weak.upgrade() {
                page.on_dirty_changed();
            }
        });
        self.imp()
            .handlers
            .borrow_mut()
            .push((session.clone().upcast(), handler));

        let weak = self.downgrade();
        let handler = session.connect_notify_local(Some("problem"), move |_, _| {
            if let Some(page) = weak.upgrade() {
                page.on_problem_changed();
            }
        });
        self.imp()
            .handlers
            .borrow_mut()
            .push((session.upcast(), handler));

        let weak = self.downgrade();
        let id = glib::timeout_add_seconds_local(WATCH_INTERVAL, move || {
            let Some(page) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            page.synchronize(false, None, None);
            glib::ControlFlow::Continue
        });
        self.imp().sync.watch.replace(Some(id));

        self.on_dirty_changed();
        self.on_problem_changed();
    }

    pub(super) fn stop_sync(&self) {
        let sync = &self.imp().sync;
        for timer in [&sync.autosave, &sync.watch] {
            if let Some(id) = timer.take() {
                id.remove();
            }
        }
    }

    fn on_dirty_changed(&self) {
        if !self.is_live() {
            return;
        }
        if let Some(window) = self.window() {
            if let Some(action) = window
                .lookup_action("db.save_dirty")
                .and_downcast::<gio::SimpleAction>()
            {
                action.set_enabled(self.session().is_dirty());
            }
        }
        self.schedule_save();
        self.update_banner();
    }

    /// Saves a little after the last change, if set to do so.
    pub(super) fn schedule_save(&self) {
        let sync = &self.imp().sync;
        if let Some(id) = sync.autosave.take() {
            id.remove();
        }
        let session = self.session();
        if !self.is_live() || !session.is_dirty() {
            sync.since.set(None);
            return;
        }
        if !config_manager::get_save_automatically() {
            return;
        }
        // With a problem the watch timer is what tries again.
        if session.current_problem().is_some() {
            return;
        }
        let since = sync.since.get().unwrap_or_else(Instant::now);
        sync.since.set(Some(since));
        let delay = SAVE_DELAY.min(SAVE_DELAY_MAX.saturating_sub(since.elapsed()));
        let weak = self.downgrade();
        let id = glib::timeout_add_local_once(delay, move || {
            if let Some(page) = weak.upgrade() {
                page.imp().sync.autosave.take();
                page.imp().sync.since.set(None);
                page.synchronize(false, None, None);
            }
        });
        sync.autosave.replace(Some(id));
    }

    /// Takes in outside changes and, with `save` or else as configured, writes
    /// what changed here. `on_done` is told whether everything is saved.
    pub fn synchronize(&self, manual: bool, save: Option<bool>, on_done: Option<Done>) {
        let session = self.session();
        if !self.is_live() || session.is_locked() {
            if let Some(done) = on_done {
                done(!session.is_dirty());
            }
            return;
        }
        let save = save.unwrap_or_else(|| manual || config_manager::get_save_automatically());
        let sync = &self.imp().sync;
        if sync.syncing.get() {
            let mut pending = sync.pending.borrow_mut();
            let pending = pending.get_or_insert_with(|| Pending {
                manual: false,
                save: false,
                done: Vec::new(),
            });
            pending.manual |= manual;
            pending.save |= save;
            pending.done.extend(on_done);
            return;
        }
        sync.syncing.set(true);
        self.run_synchronize(manual, save, on_done.into_iter().collect());
    }

    /// The next save also writes a file that is gone.
    pub(super) fn put_back_with_next_save(&self) {
        self.imp().sync.put_back.set(true);
    }

    fn run_synchronize(&self, manual: bool, save: bool, done: Vec<Done>) {
        let session = self.session();
        let put_back = self.imp().sync.put_back.take() && save;
        let outcome = session.synchronize(manual, save, manual || put_back);
        let weak = self.downgrade();
        self.spawn(async move {
            let outcome = outcome.await;
            let page = weak.upgrade().filter(UnlockedDatabase::is_live);
            if let (Some(page), Some(outcome)) = (&page, outcome) {
                page.report(&outcome, manual);
            }
            for done in done {
                done(!session.is_dirty());
            }
            if let Some(page) = page {
                page.finish_synchronize(&session);
            }
        });
    }

    fn finish_synchronize(&self, session: &SafeSession) {
        let sync = &self.imp().sync;
        if let Some(pending) = sync.pending.take() {
            if !session.is_locked() {
                self.run_synchronize(pending.manual, pending.save, pending.done);
                return;
            }
            for done in pending.done {
                done(!session.is_dirty());
            }
        }
        sync.syncing.set(false);
    }

    fn report(&self, outcome: &SyncOutcome, manual: bool) {
        match &outcome.status {
            Status::Failed(_) => {
                if manual {
                    self.show_unsaved_dialog(false);
                }
            }
            Status::Locked => {}
            Status::Written | Status::Unchanged => {
                let written = outcome.status == Status::Written;
                let quietly = &self.imp().sync.saved_quietly;
                // Whoever asks for a save wants to know that the changes are in
                // the file, also if they were just saved without asking.
                let saved = written || outcome.was_dirty || quietly.get();
                quietly.set(if manual {
                    false
                } else {
                    quietly.get() || written
                });
                if let Some(external) = &outcome.external {
                    let merged = outcome.was_dirty || external.contributed.changed;
                    let message = if merged {
                        gettext("Merged with changes made elsewhere")
                    } else {
                        gettext("Safe updated with changes made elsewhere")
                    };
                    if self.window().is_some_and(|window| window.is_visible()) {
                        self.toast(&message);
                    }
                } else if outcome.dirty {
                    // Neither would be true.
                } else if manual && saved {
                    self.toast(&gettext("Safe saved"));
                } else if manual {
                    self.toast(&gettext("No changes made"));
                }
            }
        }
    }

    pub(super) fn save_action(&self) {
        self.synchronize(true, None, None);
    }

    fn update_banner(&self) {
        let session = self.session();
        let banner = &self.imp()._problem_banner;
        match session.current_problem() {
            Some(problem) if session.is_dirty() => {
                banner.set_title(&banner_text(&problem.kind));
                banner.set_button_label(Some(&if is_conflict(&problem.kind) {
                    gettext("_Resolve…")
                } else {
                    gettext("Save a _Copy…")
                }));
                banner.set_revealed(true);
            }
            _ => banner.set_revealed(false),
        }
    }

    fn on_problem_changed(&self) {
        if !self.is_live() {
            return;
        }
        let session = self.session();
        let kind = session.current_problem().map(|problem| problem.kind);
        let announced = self.imp().sync.announced.replace(kind.clone());
        self.update_banner();
        let Some(kind) = kind else {
            return;
        };
        if announced.as_ref() == Some(&kind) {
            return;
        }
        log::warn!("Problem with the safe's file: {kind}");
        if !session.is_dirty() {
            self.say_not_loaded();
        } else if !is_conflict(&kind) {
            self.toast(&gettext("Could not save Safe"));
        }
    }

    pub(super) fn on_problem_banner_button(&self) {
        if !self.is_live() {
            return;
        }
        match self.session().current_problem() {
            Some(problem) if is_conflict(&problem.kind) => self.show_unsaved_dialog(false),
            _ => self.save_copy(),
        }
    }

    /// `UnsavedChangesDialog`: what to do about changes that cannot be saved.
    pub(super) fn show_unsaved_dialog(&self, quitting: bool) {
        let Some(window) = self.window() else {
            return;
        };
        if window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() == UNSAVED_DIALOG)
        {
            return;
        }
        let session = self.session();
        let locked = session.is_locked();
        let conflict = !locked
            && session
                .current_problem()
                .is_some_and(|problem| is_conflict(&problem.kind));

        let (heading, body) = if locked {
            (
                gettext("Could Not Save Safe"),
                // A state the Python application does not show.
                gettext("The safe is locked and holds changes that could not be saved. Unlock it to save them or a copy of them."),
            )
        } else if conflict {
            (
                gettext("Safe Changed Elsewhere"),
                gettext("The safe was changed from somewhere else, and those changes could not be merged with the ones made here.\n\nSaving a copy keeps both: the changes made here go into a new file and the safe is left as it is."),
            )
        } else {
            (
                gettext("Could Not Save Safe"),
                gettext("The safe\u{2019}s file could not be written. It may have been moved, renamed or deleted.\n\nThe changes made here exist only in this window. Save a copy to keep them."),
            )
        };
        let dialog = adw::AlertDialog::new(Some(&heading), Some(&body));
        dialog.set_widget_name(UNSAVED_DIALOG);
        dialog.set_prefer_wide_layout(false);
        if quitting {
            dialog.add_response("discard", &gettext("_Quit Without Saving"));
            dialog.set_response_appearance("discard", adw::ResponseAppearance::Destructive);
        }
        // The other password is all that stands between the two.
        if conflict && may_need_password(session.current_problem().map(|p| p.kind).as_ref()) {
            dialog.add_response("password", &gettext("_Enter Its Password…"));
        }
        if conflict {
            dialog.add_response("overwrite", &gettext("_Overwrite Theirs"));
            dialog.set_response_appearance("overwrite", adw::ResponseAppearance::Destructive);
            dialog.add_response("load", &gettext("_Discard Mine and Load Theirs"));
            dialog.set_response_appearance("load", adw::ResponseAppearance::Destructive);
        }
        let cancel = if quitting {
            gettext("Don\u{2019}t Quit")
        } else {
            gettext("_Cancel")
        };
        dialog.add_response("cancel", &cancel);
        if !locked {
            dialog.add_response("copy", &gettext("Save a _Copy…"));
            dialog.set_response_appearance("copy", adw::ResponseAppearance::Suggested);
        }
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");

        // Kept alive by the dialog: a locked view is no longer in the window.
        let page = self.clone();
        dialog.connect_response(None, move |_, response| match response {
            "discard" => {
                // Not before the dialog is gone: closing a window that has one
                // open closes the dialog and nothing else.
                if let Some(window) = page.window() {
                    glib::idle_add_local_once(move || window.force_close());
                }
            }
            "overwrite" => page.overwrite_theirs(),
            "load" => page.load_theirs(),
            "password" => page.ask_their_password(),
            "copy" => page.save_copy(),
            _ => {}
        });
        dialog.present(Some(&window));
    }

    /// A change made elsewhere could not be read, and nothing here is unsaved.
    fn say_not_loaded(&self) {
        let weak = self.downgrade();
        self.toast_with_button(
            &gettext("Could not load changes made to the safe elsewhere"),
            &gettext("_Try Again"),
            move || {
                if let Some(page) = weak.upgrade() {
                    page.load_again();
                }
            },
        );
    }

    fn load_again(&self) {
        if !self.is_live() || self.session().is_locked() {
            return;
        }
        let session = self.session();
        // Asked for by the user, so a YubiKey may want to be touched.
        let outcome = session.synchronize(true, false, true);
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(outcome), Some(page)) = (outcome.await, weak.upgrade()) else {
                return;
            };
            let kind = session.current_problem().map(|problem| problem.kind);
            match kind {
                None => page.report(&outcome, false),
                // Trying again would not help with this one.
                kind if may_need_password(kind.as_ref()) => page.ask_their_password(),
                Some(_) => page.say_not_loaded(),
            }
        });
    }

    fn toast_with_button(&self, message: &str, label: &str, clicked: impl Fn() + 'static) {
        if let Some(window) = self.window() {
            window.notify_with_button(message, label, move |_| clicked());
        }
    }

    /// The key providers in the question for another password, while it is
    /// open.
    pub fn key_question_rows(&self) -> Option<ProviderRows> {
        self.imp().sync.asked.borrow().clone()
    }

    /// The safe was given another password or key elsewhere.
    fn ask_their_password(&self) {
        if !self.is_live() {
            return;
        }
        // Two could be asked for by a message and by the banner.
        let asking = self
            .window()
            .and_then(|window| window.visible_dialog())
            .is_some_and(|dialog| dialog.widget_name() == KEY_DIALOG);
        if asking {
            return;
        }
        let path = self.session().path();
        let form = KeyForm::new(&path);
        let weak = self.downgrade();
        self.spawn(async move {
            loop {
                let Some(page) = weak.upgrade() else {
                    return;
                };
                let body = gettext(
                    "The safe was given another password or key elsewhere. Enter it to merge both sets of changes. It is then the safe\u{2019}s password here too.",
                );
                let heading = gettext("Password of the Changed Safe");
                let Some(key) = form.ask(&page, &heading, &body).await else {
                    return;
                };
                let session = page.session();
                match session.reopen_with_key(key).await {
                    Some(Ok(())) => {
                        crate::unlock_database::remember(
                            &session.path(),
                            Some(form.rows.clone()),
                            true,
                        );
                        page.toast(&gettext("Merged with changes made elsewhere"));
                        // It was a save that found the other password.
                        page.synchronize(false, Some(true), None);
                        return;
                    }
                    Some(Err(kind)) if needs_password(Some(&kind)) => form.refused(&page),
                    Some(Err(kind)) => {
                        page.toast(
                            &gettext("Could not merge the file: {cause}")
                                .replace("{cause}", &crate::causes::problem(&kind)),
                        );
                        return;
                    }
                    None => return,
                }
            }
        });
    }

    /// A file to merge that the safe's key does not open.
    fn ask_password_of_file(&self, source: std::path::PathBuf, other_safe: bool) {
        let form = KeyForm::new(&source);
        let name = source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let weak = self.downgrade();
        self.spawn(async move {
            loop {
                let Some(page) = weak.upgrade() else {
                    return;
                };
                let body = gettext(
                    "{name} does not open with this safe\u{2019}s password. Enter what it takes to open it, to merge it.",
                )
                .replace("{name}", &name);
                let heading = gettext("Password of the Other File");
                let Some(key) = form.ask(&page, &heading, &body).await else {
                    return;
                };
                let merged = page
                    .session()
                    .merge_file(source.clone(), other_safe, Some(key.clone()))
                    .await;
                match merged {
                    Some(Err(kind)) if needs_password(Some(&kind)) => form.refused(&page),
                    Some(result) => {
                        page.after_merge(source, result, Some(key));
                        return;
                    }
                    None => return,
                }
            }
        });
    }

    fn overwrite_theirs(&self) {
        let written = self.session().overwrite();
        let weak = self.downgrade();
        self.spawn(async move {
            if let (Some(Status::Written), Some(page)) = (written.await, weak.upgrade()) {
                page.toast(&gettext("Safe saved"));
            }
        });
    }

    fn load_theirs(&self) {
        let loaded = self.session().load_theirs();
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(status), Some(page)) = (loaded.await, weak.upgrade()) else {
                return;
            };
            match status {
                Status::Written | Status::Unchanged => {
                    page.toast(&gettext("Loaded their version"));
                }
                _ => {
                    page.toast(&gettext("Their version could not be opened"));
                    // Back to the choices there are.
                    page.show_unsaved_dialog(false);
                }
            }
        });
    }

    /// A toast that leads back to the choosing of a file.
    fn say_choose_another(&self, message: &str, choose: fn(&Self)) {
        let weak = self.downgrade();
        self.toast_with_button(message, &gettext("_Choose Another"), move || {
            if let Some(page) = weak.upgrade() {
                choose(&page);
            }
        });
    }

    /// Writes what is in memory to a file of the user's choosing.
    pub(crate) fn save_copy(&self) {
        let Some(window) = self.window() else {
            return;
        };
        let path = self.session().path();
        let stem = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let chooser = gtk::FileDialog::builder()
            .title(gettext("Save a Copy"))
            .initial_name(format!("{stem} (copy).kdbx"))
            .build();
        let page = self.clone();
        chooser.save(
            Some(&window),
            gio::Cancellable::NONE,
            move |result| match result.map(|file| file.path()) {
                Ok(Some(destination)) => page.save_copy_to(destination),
                Ok(None) => page.say_choose_another(
                    &gettext("File does not have a valid path"),
                    UnlockedDatabase::save_copy,
                ),
                Err(err) => {
                    if !err.matches(gtk::DialogError::Dismissed) {
                        log::error!("Could not save a copy: {err}");
                    }
                }
            },
        );
    }

    pub fn save_copy_to(&self, destination: std::path::PathBuf) {
        if !self.is_live() {
            return;
        }
        if same_file(&destination, &self.session().path()) {
            self.say_choose_another(&gettext("That is the safe that is open"), Self::save_copy);
            return;
        }
        let written = self.session().export_to(destination);
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(result), Some(page)) = (written.await, weak.upgrade()) else {
                return;
            };
            match result {
                Ok(()) => page.toast(&gettext("Copy saved")),
                Err(err) => {
                    log::error!("Could not save the copy: {err}");
                    let weak = page.downgrade();
                    page.toast_with_button(
                        &gettext("Could not save the copy: {cause}").replace("{cause}", &err),
                        &gettext("Save a _Copy…"),
                        move || {
                            if let Some(page) = weak.upgrade() {
                                page.save_copy();
                            }
                        },
                    );
                }
            }
        });
    }

    pub(super) fn merge_from_file(&self) {
        let Some(window) = self.window() else {
            return;
        };
        let chooser = crate::widgets::window::open_dialog();
        chooser.set_title(&gettext("Merge from File"));
        chooser.set_accept_label(Some(&gettext("_Merge")));
        let page = self.clone();
        chooser.open(
            Some(&window),
            gio::Cancellable::NONE,
            move |result| match result.map(|file| file.path()) {
                Ok(Some(source)) => page.merge_file(source),
                Ok(None) => page.say_choose_another(
                    &gettext("File does not have a valid path"),
                    UnlockedDatabase::merge_from_file,
                ),
                Err(err) => {
                    if !err.matches(gtk::DialogError::Dismissed) {
                        log::error!("Could not open the file to merge: {err}");
                    }
                }
            },
        );
    }

    pub fn merge_file(&self, source: std::path::PathBuf) {
        self.merge_file_from(source, false, None);
    }

    fn merge_file_from(&self, source: std::path::PathBuf, other_safe: bool, key: Option<Key>) {
        if !self.is_live() {
            return;
        }
        if same_file(&source, &self.session().path()) {
            self.say_choose_another(
                &gettext("That is the safe that is open"),
                Self::merge_from_file,
            );
            return;
        }
        let merged = self
            .session()
            .merge_file(source.clone(), other_safe, key.clone());
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(result), Some(page)) = (merged.await, weak.upgrade()) else {
                return;
            };
            match result {
                Err(kind) if needs_password(Some(&kind)) => {
                    page.ask_password_of_file(source, other_safe);
                }
                result => page.after_merge(source, result, key),
            }
        });
    }

    fn after_merge(
        &self,
        source: std::path::PathBuf,
        result: Result<Option<Merged>, ProblemKind>,
        // What opened the file, if the safe's own key did not.
        key: Option<Key>,
    ) {
        match result {
            Ok(None) => self.ask_to_merge_another_safe(source, key),
            Ok(Some(merged)) => {
                self.toast(&merge_message(merged));
                self.synchronize(false, None, None);
            }
            Err(kind) => {
                log::error!("Could not merge the file: {kind}");
                self.say_choose_another(
                    &gettext("Could not merge the file: {cause}")
                        .replace("{cause}", &crate::causes::problem(&kind)),
                    Self::merge_from_file,
                );
            }
        }
    }

    /// Python merges another safe in without a word.
    fn ask_to_merge_another_safe(&self, source: std::path::PathBuf, key: Option<Key>) {
        let Some(window) = self.window() else {
            return;
        };
        let name = source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Merge a Different Safe?")),
            Some(
                &gettext(
                    "{name} is not a copy of this safe. Merging adds everything in it to this safe.",
                )
                .replace("{name}", &name),
            ),
        );
        dialog.set_widget_name(OTHER_SAFE_DIALOG);
        dialog.add_response("cancel", &gettext("_Cancel"));
        dialog.add_response("merge", &gettext("_Merge"));
        dialog.set_response_appearance("merge", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        let weak = self.downgrade();
        dialog.connect_response(Some("merge"), move |_, _| {
            if let Some(page) = weak.upgrade() {
                page.merge_file_from(source.clone(), true, key.clone());
            }
        });
        dialog.present(Some(&window));
    }
}

pub const OTHER_SAFE_DIALOG: &str = "merge-another-safe";
pub const KEY_DIALOG: &str = "other-file-key";
const UNSAVED_DIALOG: &str = "unsaved-changes";
