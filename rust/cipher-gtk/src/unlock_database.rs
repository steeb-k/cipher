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
use crate::provider::rows::ProviderRows;
use crate::recent_manager::RecentManager;
use crate::safe::{CopyInfo, Key, SafeSession, UnlockError, UnlockInfo};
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
            // TODO quick unlock and fingerprint: `UnlockDatabase.on_enter`,
            // `on_leave` and `_map_fingerprint_reader`.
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
                        }
                    });
                    self.active_handler.replace(Some(handler));
                }
            }
            obj.update_missing_file_banner();
        }

        fn unmap(&self) {
            self.parent_unmap();
            self._progress.end_pulse();
            if let (Some(window), Some(handler)) =
                (self.window.upgrade(), self.active_handler.take())
            {
                window.disconnect(handler);
            }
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
        let imp = self.imp();
        let (Some(window), Some(path)) = (imp.window.upgrade(), self.file().and_then(|f| f.path()))
        else {
            return;
        };
        if !imp.unlock_button.is_sensitive() {
            return;
        }
        let open_elsewhere = window.application().is_some_and(|app| {
            crate::application::windows(&app)
                .iter()
                .filter(|other| **other != window)
                .filter_map(crate::widgets::window::Window::unlocked_safe)
                .any(|safe| crate::safe::same_file(&safe.path(), &path))
        });
        if open_elsewhere {
            window.send_notification(
                &gettext("Safe {path} is already open").replace("{path}", &path.to_string_lossy()),
            );
            return;
        }

        // A safe that was locked here goes on with the same session, which may
        // hold changes that could not be saved.
        let previous = window.unlocked_safe();
        let kept = previous
            .as_ref()
            .filter(|safe| safe.is_locked() && safe.path() == path)
            .and_then(|safe| safe.session());
        let session = kept.unwrap_or_else(|| SafeSession::new(&path));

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
            // A remembered key file may still be on its way, and the smart
            // card is asked here.
            let key = match rows.key(password).await {
                Ok(key) => key,
                Err(err) => {
                    log::warn!("Could not put the key together: {err}");
                    if let Some(page) = weak.upgrade() {
                        page.set_busy(false);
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
            match result {
                Ok((copy, info)) => {
                    page.imp().copies.borrow_mut().clear();
                    page.close_banner();
                    page.on_unlocked(&window, &session, &path, &info);
                    if let Some(copy) = copy {
                        offer_to_save_back(&window, &session, &path, &copy);
                    }
                }
                Err(err) if copies.is_empty() => {
                    let missing = matches!(err, UnlockError::Open(OpenError::NotFound));
                    let damaged = matches!(err, UnlockError::Open(OpenError::Damaged(_)));
                    page.on_unlock_failed(&window, &err);
                    if missing || damaged {
                        page.offer_recovery(&session, key, missing).await;
                    }
                }
                Err(err) => page.on_copy_failed(&window, &copies, &err),
            }
        });
    }

    /// The safe's file cannot be used; say what was set aside and offer it.
    async fn offer_recovery(&self, session: &SafeSession, key: Key, missing: bool) {
        let copies = session.recovery_copies().await.unwrap_or_default();
        let Some(newest) = copies.first() else {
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
            window.send_notification(&gettext("The recovery copy could not be opened"));
        }
        imp.password_entry.grab_focus();
    }

    fn on_unlock_failed(&self, window: &Window, err: &UnlockError) {
        log::warn!("Could not unlock the safe: {err}");
        let imp = self.imp();
        let err = match err {
            UnlockError::Open(err) => err,
            UnlockError::Token(_) => {
                window.send_notification(&gettext("Failed to generate composite key"));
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
        window.send_notification(&message);
        if *err == OpenError::WrongCredentials {
            imp.password_entry.add_css_class("error");
            imp.password_entry.set_text("");
        }
        imp.password_entry.grab_focus();
    }

    fn on_unlocked(&self, window: &Window, session: &SafeSession, path: &Path, info: &UnlockInfo) {
        let imp = self.imp();
        imp.password_entry.remove_css_class("error");
        imp.password_entry.set_text("");
        remember(path, self.rows());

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

pub const RECOVERY_DIALOG: &str = "recovery-copy";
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
            _ => {
                window.send_notification(&gettext("Could not merge the file"));
                next = copies.next();
            }
        }
    }
}

/// `add_to_history`: the recent list, the safe to reopen and, if wanted, the
/// key providers it was opened with.
fn remember(path: &Path, rows: Option<ProviderRows>) {
    let file = gio::File::for_path(path);
    let uri = file.uri();
    RecentManager::new().add_item(&file);
    config_manager::set_last_opened_database(&uri);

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
