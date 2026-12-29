// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/unlock_database.py`.

use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::OpenError;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::config_manager;
use crate::provider::file_provider::KeyfileRow;
use crate::provider::otp::TokenError;
use crate::provider::rows::ProviderRows;
use crate::recent_manager::RecentManager;
use crate::safe::{CopyInfo, Key, SafeSession, UnlockError, UnlockInfo, FINGERPRINT_TRIES};
use crate::unlocked_database::UnlockedDatabase;
use crate::widgets::window::View;

use crate::widgets::window::Window;

mod imp {
    use std::cell::{Cell, RefCell};

    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/unlock_database.ui")]
    pub struct UnlockDatabase {
        #[template_child]
        pub password_entry: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub key_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub provider_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub status_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub headerbar: TemplateChild<crate::widgets::locked_headerbar::LockedHeaderBar>,
        #[template_child]
        pub unlock_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub _progress: TemplateChild<crate::widgets::osd_progress_bar::OsdProgressBar>,
        #[template_child]
        pub fingerprint_img: TemplateChild<gtk::Image>,

        pub window: glib::WeakRef<Window>,
        pub file: RefCell<Option<gio::File>>,
        pub missing_file_banner: Cell<bool>,
        pub active_handler: RefCell<Option<glib::SignalHandlerId>>,
        pub rows: RefCell<Option<ProviderRows>>,
        /// The user chose to open a recovery copy and has not given the right
        /// password for it yet.
        pub copies: RefCell<Vec<CopyInfo>>,
        pub fprint_matched: Cell<bool>,
        /// The reader was asked for again after a wrong finger.
        pub fprint_again: Cell<bool>,
        pub fprint_toast: RefCell<Option<adw::Toast>>,
        /// The banner says that quick unlock is active.
        pub quick_banner: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for UnlockDatabase {
        const NAME: &'static str = "UnlockDatabase";
        type Type = super::UnlockDatabase;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl UnlockDatabase {
        #[template_callback]
        fn _on_entry_activated(_emitter: &adw::PasswordEntryRow, page: &super::UnlockDatabase) {
            crate::record_call(page, "_on_entry_activated");
            page.imp().unlock_button.activate();
        }

        #[template_callback]
        fn _on_unlock_button_clicked(_emitter: &gtk::Button, page: &super::UnlockDatabase) {
            crate::record_call(page, "_on_unlock_button_clicked");
            page.unlock();
        }
    }

    impl ObjectImpl for UnlockDatabase {
        fn constructed(&self) {
            self.parent_constructed();
            // The template cannot name the application icon.
            self.status_page.set_icon_name(Some(crate::config::APP_ID));
            crate::clipboard::guard_field(&*self.password_entry);
        }
    }

    impl WidgetImpl for UnlockDatabase {
        fn map(&self) {
            self.parent_map();
            let obj = self.obj();
            if self.active_handler.borrow().is_none() {
                if let Some(window) = self.window.upgrade() {
                    let weak = obj.downgrade();
                    let handler = window.connect_is_active_notify(move |_| {
                        if let Some(page) = weak.upgrade() {
                            page.update_missing_file_banner();
                            crate::fingerprint::kick();
                        }
                    });
                    self.active_handler.replace(Some(handler));
                }
            }
            obj.update_missing_file_banner();
            self.fprint_matched.set(false);
            obj.offer_quick_ways();
        }

        fn unmap(&self) {
            self.parent_unmap();
            self._progress.end_pulse();
            if let (Some(window), Some(handler)) =
                (self.window.upgrade(), self.active_handler.take())
            {
                window.disconnect(handler);
            }
            // What was said about the tries does not hold the next time.
            self.fingerprint_img.remove_css_class("error");
            if let Some(toast) = self.fprint_toast.take() {
                toast.dismiss();
            }
            self.fingerprint_img.set_visible(false);
            crate::fingerprint::kick();
        }
    }

    impl BinImpl for UnlockDatabase {}
}

glib::wrapper! {
    pub struct UnlockDatabase(ObjectSubclass<imp::UnlockDatabase>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl UnlockDatabase {
    pub fn new(window: &Window, file: &gio::File) -> Self {
        let page: Self = glib::Object::new();
        let imp = page.imp();
        imp.window.set(Some(window));
        imp.file.replace(Some(file.clone()));
        let name = file.basename().unwrap_or_default();
        imp.headerbar.imp().title.set_title(&name.to_string_lossy());
        window.set_default_widget(Some(&*imp.unlock_button));
        let rows = ProviderRows::for_unlocking(file.path().as_deref());
        rows.add_to(&imp.provider_group);
        imp.rows.replace(Some(rows));
        page
    }

    pub fn grab_entry_focus(&self) {
        self.imp().password_entry.grab_focus();
    }

    pub fn file(&self) -> Option<gio::File> {
        self.imp().file.borrow().clone()
    }

    /// The file name in the header bar.
    pub fn title(&self) -> glib::GString {
        self.imp().headerbar.imp().title.title()
    }

    /// The banner's text while it is shown.
    pub fn banner_text(&self) -> Option<glib::GString> {
        let banner = &self.imp().banner;
        banner.is_revealed().then(|| banner.title())
    }

    pub fn show_banner(&self, label: &str) {
        self.imp().banner.set_title(label);
        self.imp().banner.set_revealed(true);
    }

    pub fn close_banner(&self) {
        self.imp().banner.set_revealed(false);
    }

    /// Says so while the safe's file cannot be found, which would otherwise
    /// look like a password that stopped working.
    fn update_missing_file_banner(&self) {
        let Some(file) = self.file() else {
            return;
        };
        let missing = !file.query_exists(gio::Cancellable::NONE);
        if missing {
            self.show_banner(&gettext(
                "This safe\u{2019}s file cannot be found. It may not have synced yet.",
            ));
            self.imp().missing_file_banner.set(true);
        } else if self.imp().missing_file_banner.get() {
            self.close_banner();
            self.imp().missing_file_banner.set(false);
        }
    }
}

impl UnlockDatabase {
    /// The key file row of this page.
    pub fn keyfile(&self) -> Option<KeyfileRow> {
        self.rows().map(|rows| rows.keyfile)
    }

    pub fn rows(&self) -> Option<ProviderRows> {
        self.imp().rows.borrow().clone()
    }

    /// The session of the safe that was locked in this window, which goes on.
    fn kept_session(&self) -> Option<SafeSession> {
        let window = self.imp().window.upgrade()?;
        let path = self.file()?.path()?;
        window
            .unlocked_safe()
            .filter(|safe| safe.is_locked() && safe.path() == path)
            .and_then(|safe| safe.session())
    }

    /// Whether the last characters of the password are enough now.
    pub fn quick_unlock_offered(&self) -> bool {
        config_manager::get_quick_unlock()
            && self
                .kept_session()
                .is_some_and(|session| session.quick_ready() && !session.quick_spent())
    }

    /// Offer quick unlock and arm the reader, once what locking does is done.
    pub(crate) fn offer_quick_ways(&self) {
        let session = self.kept_session();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            if let Some(session) = session {
                session.idle().await;
            }
            if let Some(page) = weak.upgrade() {
                page.update_quick_unlock();
                crate::fingerprint::kick();
            }
        });
    }

    fn update_quick_unlock(&self) {
        let imp = self.imp();
        if self.quick_unlock_offered() {
            // A banner that says something else is about something worse.
            if !imp.banner.is_revealed() {
                self.show_banner(&gettext("Quick Unlock active"));
                imp.quick_banner.set(true);
                imp.provider_group.set_visible(false);
            }
        } else {
            if imp.quick_banner.replace(false) {
                self.close_banner();
            }
            imp.provider_group.set_visible(true);
        }
    }

    /// Whether the reader may be claimed for this page at this instant: only
    /// while the user is looking at it, as nothing else on the machine can use
    /// the reader meanwhile.
    pub(crate) fn fingerprint_wanted(&self) -> bool {
        let imp = self.imp();
        let Some(window) = imp.window.upgrade() else {
            return false;
        };
        config_manager::get_fingerprint_quick_unlock()
            && self.is_mapped()
            && window.is_active()
            && !window
                .application()
                .is_some_and(|app| app.is_screensaver_active())
            && !crate::sleep::is_screen_locked()
            && !crate::sleep::is_suspending()
            && imp.unlock_button.is_sensitive()
            && !imp.fprint_matched.get()
            && self.kept_session().is_some_and(|session| {
                session.quick_ready() && session.wrong_fingers() < FINGERPRINT_TRIES
            })
    }

    pub(crate) fn show_fingerprint_reader(&self, shown: bool) {
        self.imp().fingerprint_img.set_visible(shown);
    }

    /// The image keeps a class for a moment.
    fn flash(&self, class: &'static str) {
        let image = self.imp().fingerprint_img.clone();
        image.add_css_class(class);
        glib::timeout_add_local_once(std::time::Duration::from_millis(850), move || {
            image.remove_css_class(class);
        });
    }

    pub(crate) fn on_fingerprint_retry(&self) {
        self.flash("retry");
    }

    fn fingerprint_toast(&self, message: &str) {
        let imp = self.imp();
        let Some(window) = imp.window.upgrade() else {
            return;
        };
        imp.fingerprint_img.add_css_class("error");
        let toast = window.show_notification(message);
        imp.fprint_toast.replace(Some(toast));
    }

    pub(crate) fn on_fingerprint_no_match(&self) {
        let imp = self.imp();
        let Some(session) = self.kept_session() else {
            return;
        };
        session.count_wrong_finger();
        if session.wrong_fingers() >= FINGERPRINT_TRIES {
            session.forget_if_useless();
            self.fingerprint_toast(&gettext(
                "Maximum tries reached. Please unlock using the password.",
            ));
        } else {
            imp.fprint_again.set(true);
            self.flash("warning");
        }
    }

    /// The reader could not be claimed.
    pub(crate) fn on_fingerprint_unavailable(&self) {
        self.show_fingerprint_reader(false);
        // Only said where the reader was in use a moment ago.
        if self.imp().fprint_again.replace(false) && self.fingerprint_wanted() {
            self.show_fingerprint_reader(true);
            self.fingerprint_toast(&gettext("Please unlock using the password."));
        }
    }

    pub(crate) fn on_fingerprint_match(&self) {
        let imp = self.imp();
        imp.fprint_matched.set(true);
        imp.fprint_again.set(false);
        imp.fingerprint_img.add_css_class("success");
        let locks = crate::sleep::locks();
        let weak = self.downgrade();
        glib::timeout_add_local_once(std::time::Duration::from_millis(250), move || {
            let Some(page) = weak.upgrade() else {
                return;
            };
            page.imp().fingerprint_img.remove_css_class("success");
            // Not if the user has left, or the machine or its screen was
            // locked, in the meantime.
            if page.is_mapped()
                && crate::sleep::locks() == locks
                && !crate::sleep::is_screen_locked()
                && !crate::sleep::is_suspending()
            {
                page.unlock_with(Way::Finger);
            } else {
                page.imp().fprint_matched.set(false);
                crate::fingerprint::kick();
            }
        });
    }

    fn set_busy(&self, busy: bool) {
        let imp = self.imp();
        if busy {
            imp._progress.start_pulse();
            // A focused entry that becomes insensitive makes GTK complain.
            if let Some(window) = imp.window.upgrade() {
                gtk::prelude::GtkWindowExt::set_focus(&window, gtk::Widget::NONE);
            }
        } else {
            imp._progress.end_pulse();
        }
        for widget in [
            imp.key_group.upcast_ref::<gtk::Widget>(),
            imp.provider_group.upcast_ref(),
            imp.unlock_button.upcast_ref(),
            imp.headerbar.upcast_ref(),
        ] {
            widget.set_sensitive(!busy);
        }
    }

    pub fn unlock(&self) {
        self.unlock_with(Way::Entered);
    }

    fn unlock_with(&self, way: Way) {
        let imp = self.imp();
        let (Some(window), Some(path)) = (imp.window.upgrade(), self.file().and_then(|f| f.path()))
        else {
            return;
        };
        if !imp.unlock_button.is_sensitive() {
            return;
        }
        // A safe that was locked here goes on with the same session, which may
        // hold changes that could not be saved.
        let kept = self.kept_session();
        if kept.is_none() && self.leave_for_open_safe(&window, &path) {
            return;
        }
        // Every click uses up the one quick attempt.
        let quick = way == Way::Entered && self.quick_unlock_offered();
        let session = kept.unwrap_or_else(|| SafeSession::new(&path));
        if quick {
            session.spend_quick();
        }
        let locks = crate::sleep::locks();

        let password = zeroize::Zeroizing::new(imp.password_entry.text().to_string());
        let Some(rows) = self.rows() else {
            return;
        };
        let backup = config_manager::get_development_backup_mode()
            .then(|| crate::safe::cache_dir().join("backup"));
        self.set_busy(true);
        let weak = self.downgrade();
        let weak_window = window.downgrade();
        glib::spawn_future_local(async move {
            let kept = match way {
                Way::Finger => session.unlock_remembered(backup.clone()).await,
                Way::Entered if quick => {
                    session.quick_unlock(password.clone(), backup.clone()).await
                }
                Way::Entered => Some(None),
            };
            let Some(kept) = kept else {
                return;
            };
            if let Some(result) = kept {
                let (Some(page), Some(window)) = (weak.upgrade(), weak_window.upgrade()) else {
                    return;
                };
                if window.unlock_page().as_ref() != Some(&page) {
                    session.lock().await;
                    return;
                }
                page.set_busy(false);
                if result.is_ok() && page.go_where_it_is_open(&window, &session, &path) {
                    return;
                }
                match result {
                    Ok(_) if crate::sleep::locks() != locks => page.stay_locked(&session),
                    Ok(info) => page.on_unlocked(&window, &session, &path, &info, false),
                    Err(err) => {
                        // The kept key no longer opens the file.
                        session.forget_remembered();
                        page.update_quick_unlock();
                        page.on_unlock_failed(&window, &err);
                        page.offer_quick_ways();
                    }
                }
                return;
            }
            if way == Way::Finger {
                // The key was dropped meanwhile.
                if let Some(page) = weak.upgrade() {
                    page.set_busy(false);
                    page.offer_quick_ways();
                }
                return;
            }
            // A remembered key file may still be on its way, and the smart
            // card is asked here.
            let key = match rows.key(password).await {
                Ok(key) => key,
                Err(err) => {
                    log::warn!("Could not put the key together: {err}");
                    if quick {
                        session.forget_if_useless();
                    }
                    if let Some(page) = weak.upgrade() {
                        page.set_busy(false);
                        page.update_quick_unlock();
                        if let Some(window) = weak_window.upgrade() {
                            window.send_notification(&err.message());
                        }
                    }
                    return;
                }
            };
            let copies = weak
                .upgrade()
                .map(|page| page.imp().copies.borrow().clone())
                .unwrap_or_default();
            let opened = if copies.is_empty() {
                session
                    .unlock(key.clone(), backup)
                    .await
                    .map(|result| result.map(|info| (None, info)))
            } else {
                session
                    .unlock_from_copy(copies.clone(), key.clone())
                    .await
                    .map(|result| result.map(|(copy, info)| (Some(copy), info)))
            };
            let (Some(window), Some(result)) = (weak_window.upgrade(), opened) else {
                return;
            };
            let page = weak.upgrade();
            // Another file may have been chosen while this one was opening.
            if window.unlock_page() != page {
                if result.is_ok() {
                    session.lock().await;
                }
                return;
            }
            let Some(page) = page else {
                return;
            };
            page.set_busy(false);
            if result.is_ok() && page.go_where_it_is_open(&window, &session, &path) {
                return;
            }
            match result {
                Ok(_) if crate::sleep::locks() != locks => page.stay_locked(&session),
                Ok((copy, info)) => {
                    page.imp().copies.borrow_mut().clear();
                    page.close_banner();
                    page.on_unlocked(&window, &session, &path, &info, true);
                    if let Some(copy) = copy {
                        offer_to_save_back(&window, &session, &path, &copy);
                    }
                }
                Err(err) if copies.is_empty() => {
                    let missing = matches!(err, UnlockError::Open(OpenError::NotFound));
                    let damaged = matches!(err, UnlockError::Open(OpenError::Damaged(_)));
                    if quick {
                        session.forget_if_useless();
                        page.update_quick_unlock();
                    }
                    if rows.token_missing()
                        && matches!(err, UnlockError::Open(OpenError::WrongCredentials))
                    {
                        page.on_token_missing(&window);
                    } else {
                        page.on_unlock_failed(&window, &err);
                    }
                    if missing || damaged {
                        page.offer_recovery(&session, key, missing).await;
                    }
                }
                Err(err) => {
                    page.on_copy_failed(&window, &copies, &err);
                    // Of no use with any password: the backup may be.
                    if !matches!(err, UnlockError::Open(OpenError::WrongCredentials)) {
                        page.offer_backup(&session, !path.exists()).await;
                    }
                }
            }
        });
    }

    /// The safe was opened in another window meanwhile: go there, as this page
    /// has nothing left to do.
    fn leave_for_open_safe(&self, window: &Window, path: &Path) -> bool {
        let elsewhere = window
            .application()
            .and_then(|app| crate::application::window_with_safe(&app, path, Some(window)));
        let Some(other) = elsewhere else {
            return false;
        };
        self.imp().password_entry.set_text("");
        window.set_view(View::Welcome);
        other.show_safe();
        true
    }

    /// The same once it is open here too, both having been asked for at one
    /// time. Two sessions would take turns writing the file.
    fn go_where_it_is_open(&self, window: &Window, session: &SafeSession, path: &Path) -> bool {
        let kept = self.kept_session().as_ref() == Some(session);
        if kept || !self.leave_for_open_safe(window, path) {
            return false;
        }
        drop(session.lock());
        true
    }

    /// The machine went to sleep, or its screen was locked, while the safe was
    /// being opened.
    fn stay_locked(&self, session: &SafeSession) {
        drop(session.lock());
        // Whoever comes next is not to find it filled in.
        self.imp().password_entry.set_text("");
        self.offer_quick_ways();
    }

    fn on_token_missing(&self, window: &Window) {
        let imp = self.imp();
        let weak = self.downgrade();
        window.notify_with_button(
            &gettext(
                "The YubiKey used for this safe is not connected. Connect it, then unlock again.",
            ),
            &gettext("_Retry"),
            // With what was typed, which is still there.
            move |window| {
                if let Some(page) = weak.upgrade() {
                    if window.unlock_page().as_ref() == Some(&page) {
                        page.unlock();
                    }
                }
            },
        );
        imp.password_entry.grab_focus();
    }

    /// The safe's file cannot be used; say what was set aside and offer it.
    async fn offer_recovery(&self, session: &SafeSession, key: Key, missing: bool) {
        let copies = session.recovery_copies().await.unwrap_or_default();
        let Some(newest) = copies.first() else {
            self.offer_backup(session, missing).await;
            return;
        };
        let trouble = if missing {
            gettext("The safe\u{2019}s file cannot be found.")
        } else {
            gettext("The safe\u{2019}s file is damaged.")
        };
        let offer = gettext(
            "Cipher set aside a copy of it on {date}, when changes could not be saved. You can open that copy and then save it back as the safe.\n\nIf the file may still be on its way from another device, cancel and try again later.",
        )
        .replace("{date}", &written_on(newest));
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Open a Recovery Copy?")),
            Some(&format!("{trouble} {offer}")),
        );
        dialog.set_widget_name(RECOVERY_DIALOG);
        dialog.add_response("cancel", &gettext("_Cancel"));
        dialog.add_response("open", &gettext("_Open Copy"));
        dialog.set_response_appearance("open", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        if dialog.choose_future(Some(self)).await != "open" {
            return;
        }
        self.imp().copies.replace(copies);
        // With what was just entered; another password is asked for if it is
        // not the copy's.
        self.imp()
            .password_entry
            .set_text(key.password.as_ref().map_or("", |text| text.as_str()));
        self.unlock();
    }

    /// With nothing set aside, there may still be a backup taken before the
    /// last saves. Only a copy of one is handed out.
    async fn offer_backup(&self, session: &SafeSession, missing: bool) {
        let backups = session.backups().await.unwrap_or_default();
        let Some(newest) = backups.first() else {
            return;
        };
        let older = backups.get(1);
        let trouble = if missing {
            gettext("The safe\u{2019}s file cannot be found.")
        } else {
            gettext("The safe\u{2019}s file is damaged.")
        };
        let offer = gettext(
            "Cipher kept a backup of it from {date}. You can save a copy of the backup under a new name and open that, with the password the safe had then.\n\nIf the file may still be on its way from another device, cancel and try again later.",
        )
        .replace("{date}", &crate::backup::date(newest.written));
        let mut body = format!("{trouble} {offer}");
        if let Some(older) = older {
            let also = gettext(
                "There is also an older backup from {date}, which opens with the password the safe had at that time.",
            )
            .replace("{date}", &crate::backup::date(older.written));
            body = format!("{body}\n\n{also}");
        }
        let dialog =
            adw::AlertDialog::new(Some(&gettext("Save a Copy of the Backup?")), Some(&body));
        dialog.set_widget_name(BACKUP_DIALOG);
        dialog.add_response("cancel", &gettext("_Cancel"));
        if older.is_some() {
            dialog.add_response("older", &gettext("Save the _Older One…"));
        }
        dialog.add_response("copy", &gettext("Save a _Copy…"));
        dialog.set_response_appearance("copy", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        let chosen = match dialog.choose_future(Some(self)).await.as_str() {
            "copy" => Some(newest),
            "older" => older,
            _ => None,
        };
        let (Some(chosen), Some(window)) = (chosen, self.imp().window.upgrade()) else {
            return;
        };
        let weak = window.downgrade();
        crate::backup::choose_and_save(&window, session, chosen.kind, move |message| {
            if let Some(window) = weak.upgrade() {
                window.send_notification(message);
            }
        });
    }

    fn on_copy_failed(&self, window: &Window, copies: &[CopyInfo], err: &UnlockError) {
        log::warn!("Could not open a recovery copy: {err}");
        let imp = self.imp();
        let wrong = matches!(err, UnlockError::Open(OpenError::WrongCredentials));
        if wrong {
            if let Some(newest) = copies.first() {
                self.show_banner(
                    &gettext(
                        "The recovery copy of {date} needs the password it was written with. Enter it and unlock.",
                    )
                    .replace("{date}", &written_on(newest)),
                );
            }
            imp.password_entry.add_css_class("error");
            imp.password_entry.set_text("");
        } else {
            imp.copies.borrow_mut().clear();
            let cause = match err {
                UnlockError::Open(err) => crate::causes::open(err),
                UnlockError::Token(err) => crate::causes::token(err),
            };
            window.send_notification(
                &gettext("No recovery copy could be opened: {cause}").replace("{cause}", &cause),
            );
        }
        imp.password_entry.grab_focus();
    }

    fn on_unlock_failed(&self, window: &Window, err: &UnlockError) {
        log::warn!("Could not unlock the safe: {err}");
        let imp = self.imp();
        let err = match err {
            UnlockError::Open(err) => err,
            UnlockError::Token(TokenError::NotConnected) => {
                self.on_token_missing(window);
                return;
            }
            UnlockError::Token(err) => {
                window.send_notification(&crate::causes::token(err));
                imp.password_entry.grab_focus();
                return;
            }
        };
        let message = match err {
            OpenError::NotFound => gettext("The safe\u{2019}s file is not available"),
            OpenError::BadKeyFile(_) => gettext("Could not load keyfile"),
            // Python says the same as for a wrong password, which sends people
            // looking for the wrong thing.
            OpenError::Damaged(_) => gettext("This safe\u{2019}s file is damaged"),
            OpenError::Unsupported(_) => gettext("This file is not a safe that Cipher can open"),
            _ => gettext("Failed to unlock Safe"),
        };
        // Nothing that is typed here helps with these.
        if matches!(
            err,
            OpenError::NotFound | OpenError::Damaged(_) | OpenError::Unsupported(_)
        ) {
            window.notify_with_button(&message, &gettext("_Open Another"), |window| {
                if let Err(err) =
                    WidgetExt::activate_action(window, "win.open_database", Some(&"".to_variant()))
                {
                    log::error!("{err}");
                }
            });
        } else {
            window.send_notification(&message);
        }
        if *err == OpenError::WrongCredentials {
            imp.password_entry.add_css_class("error");
            imp.password_entry.set_text("");
        }
        imp.password_entry.grab_focus();
    }

    /// `rows_used` says that the key came from the rows of this page, so that
    /// they are what is to be remembered about it.
    fn on_unlocked(
        &self,
        window: &Window,
        session: &SafeSession,
        path: &Path,
        info: &UnlockInfo,
        rows_used: bool,
    ) {
        let imp = self.imp();
        imp.password_entry.remove_css_class("error");
        imp.password_entry.set_text("");
        remember(path, self.rows(), rows_used);

        let group = window
            .unlocked_database()
            .filter(|old| old.session() == *session)
            .and_then(|old| old.remembered_group());
        if let Some(old) = window.unlocked_safe() {
            old.dispose();
        }
        let database = UnlockedDatabase::new(window, session, group);
        window.imp().unlocked_db_bin.set_child(Some(&database));
        window.set_unlocked_safe(Some(Rc::new(database.clone())));
        window.set_view(View::UnlockedDatabase);
        if let Some(action) = window
            .lookup_action("new_database")
            .and_downcast::<gio::SimpleAction>()
        {
            action.set_enabled(false);
        }
        if info.recovered {
            window.send_notification(&gettext(
                "Recovered changes that could not be saved last time",
            ));
        }
        if info.unusable > 0 {
            log::warn!(
                "{} recovery copies are damaged or of another safe and were left in place",
                info.unusable
            );
        }
        if !info.unmerged.is_empty() {
            log::warn!(
                "{} recovery copies do not open with this key and were left in place",
                info.unmerged.len()
            );
            // The Python application knows nothing of these.
            window.send_notification(&gettext(
                "Changes that were set aside earlier need another password and were not taken up",
            ));
            let (window, session) = (window.clone(), session.clone());
            let copies = info.unmerged.clone();
            glib::spawn_future_local(async move {
                offer_unmerged(&window, &session, copies).await;
            });
        }
    }
}

/// How the user asked for the safe to be unlocked.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    Entered,
    Finger,
}

pub const RECOVERY_DIALOG: &str = "recovery-copy";
pub const BACKUP_DIALOG: &str = "safe-backup-offer";
pub const SAVE_BACK_DIALOG: &str = "save-recovery-copy";
pub const UNMERGED_DIALOG: &str = "unmerged-copy";

fn written_on(copy: &CopyInfo) -> String {
    copy.written
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|time| glib::DateTime::from_unix_local(time.as_secs() as i64).ok())
        .and_then(|time| time.format("%e %b %Y %R").ok())
        .map_or_else(
            || gettext("an unknown date"),
            |time| time.trim_start().to_owned(),
        )
}

/// After a recovery copy was opened in place of the file.
fn offer_to_save_back(window: &Window, session: &SafeSession, path: &Path, copy: &CopyInfo) {
    let mut body = gettext(
        "This safe was opened from the recovery copy of {date}. Saving writes it back to the safe\u{2019}s file.",
    )
    .replace("{date}", &written_on(copy));
    if path.exists() {
        body.push(' ');
        body.push_str(&gettext("The damaged file is kept beside the copies."));
    }
    let dialog = adw::AlertDialog::new(Some(&gettext("Save the Copy as the Safe?")), Some(&body));
    dialog.set_widget_name(SAVE_BACK_DIALOG);
    dialog.add_response("later", &gettext("_Not Now"));
    dialog.add_response("save", &gettext("_Save as Safe"));
    dialog.set_response_appearance("save", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("save"));
    dialog.set_close_response("later");
    let session = session.clone();
    let weak = window.downgrade();
    dialog.connect_response(Some("save"), move |_, _| {
        let saved = session.save_copy_as_safe();
        let weak = weak.clone();
        glib::spawn_future_local(async move {
            let saved = saved.await;
            let Some(window) = weak.upgrade() else {
                return;
            };
            window.send_notification(&match saved {
                Some(cipher_core::Status::Written | cipher_core::Status::Unchanged) => {
                    gettext("Safe saved")
                }
                _ => gettext("Could not save Safe"),
            });
        });
    });
    dialog.present(Some(window));
}

/// Asks for the password of each copy that the safe's key does not open.
async fn offer_unmerged(window: &Window, session: &SafeSession, copies: Vec<CopyInfo>) {
    let mut copies = copies.into_iter();
    let mut next = copies.next();
    while let Some(copy) = next.clone() {
        if session.is_locked() {
            return;
        }
        let (list, entry) = crate::provider::rows::password_list(&gettext("Password"));
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Merge Changes Set Aside Earlier?")),
            Some(
                &gettext(
                    "A copy written on {date} does not open with this safe\u{2019}s password. Enter the password it was written with to merge it into the safe.",
                )
                .replace("{date}", &written_on(&copy)),
            ),
        );
        dialog.set_widget_name(UNMERGED_DIALOG);
        dialog.set_extra_child(Some(&list));
        dialog.add_response("later", &gettext("_Later"));
        dialog.add_response("merge", &gettext("_Merge"));
        dialog.set_response_appearance("merge", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("merge"));
        dialog.set_close_response("later");
        // Or it is on a button, which a space in the password presses.
        dialog.set_focus(Some(&entry));
        if dialog.choose_future(Some(window)).await != "merge" {
            return;
        }
        let password = zeroize::Zeroizing::new(entry.text().to_string());
        entry.set_text("");
        match session.merge_copy(copy.name.clone(), password).await {
            Some(Ok(())) => {
                window.send_notification(&gettext("Merged the copy into the safe"));
                next = copies.next();
            }
            Some(Err(cipher_core::ProblemKind::Unreadable(OpenError::WrongCredentials))) => {
                window.send_notification(&gettext("The copy does not open with that password"));
            }
            other => {
                let message = match other {
                    Some(Err(kind)) => gettext("Could not merge the file: {cause}")
                        .replace("{cause}", &crate::causes::problem(&kind)),
                    _ => gettext("Could not merge the file"),
                };
                window.send_notification(&message);
                next = copies.next();
            }
        }
    }
}

/// `add_to_history`: the recent list, the safe to reopen and, if wanted, the
/// key providers it was opened with.
pub(crate) fn remember(path: &Path, rows: Option<ProviderRows>, rows_used: bool) {
    let file = gio::File::for_path(path);
    let uri = file.uri();
    RecentManager::new().add_item(&file);
    config_manager::set_last_opened_database(&uri);
    if !rows_used && config_manager::get_remember_composite_key() {
        return;
    }

    let mut providers = config_manager::get_last_used_key_provider();
    let config = rows
        .filter(|_| config_manager::get_remember_composite_key())
        .map(|rows| rows.configuration(true))
        .filter(|config| !config.is_empty());
    match config {
        Some(config) => {
            let config = serde_json::Value::Object(config);
            providers.insert(uri.to_string(), config.to_string().into());
        }
        None => {
            providers.remove(uri.as_str());
        }
    }
    config_manager::set_last_used_key_provider(&providers);
}
