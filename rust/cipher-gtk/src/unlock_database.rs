// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/unlock_database.py`.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::OpenError;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::config_manager;
use crate::provider::file_provider::KeyfileRow;
use crate::recent_manager::RecentManager;
use crate::safe::{Key, SafeSession, UnlockInfo};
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
        pub keyfile: RefCell<Option<KeyfileRow>>,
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
        // TODO smart card and YubiKey rows.
        let keyfile = KeyfileRow::for_unlocking(file.path().as_deref());
        imp.provider_group.add(keyfile.widget());
        imp.keyfile.replace(Some(keyfile));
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
        self.imp().keyfile.borrow().clone()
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
        let keyfile = self.keyfile();
        let backup = config_manager::get_development_backup_mode()
            .then(|| crate::safe::cache_dir().join("backup"));
        self.set_busy(true);
        let weak = self.downgrade();
        let weak_window = window.downgrade();
        glib::spawn_future_local(async move {
            // The remembered key file may still be on its way.
            if let Some(keyfile) = &keyfile {
                keyfile.settled().await;
            }
            let key = Key {
                password: Some(password),
                composition: keyfile.and_then(|keyfile| keyfile.key()),
            };
            let result = session.unlock(key, backup).await;
            let (Some(window), Some(result)) = (weak_window.upgrade(), result) else {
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
                Ok(info) => page.on_unlocked(&window, &session, &path, &info),
                Err(err) => page.on_unlock_failed(&window, &err),
            }
        });
    }

    fn on_unlock_failed(&self, window: &Window, err: &OpenError) {
        log::warn!("Could not unlock the safe: {err}");
        let imp = self.imp();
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
        remember(path, self.keyfile().and_then(|keyfile| keyfile.path()));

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
        if info.unmerged > 0 {
            log::warn!(
                "{} recovery copies do not open with this key and were left in place",
                info.unmerged
            );
            // The Python application knows nothing of these.
            window.send_notification(&gettext(
                "Changes that were set aside earlier need another password and were not taken up",
            ));
        }
    }
}

/// `add_to_history`: the recent list, the safe to reopen and, if wanted, the
/// key file it was opened with.
fn remember(path: &Path, keyfile: Option<PathBuf>) {
    let file = gio::File::for_path(path);
    let uri = file.uri();
    RecentManager::new().add_item(&file);
    config_manager::set_last_opened_database(&uri);

    let mut providers = config_manager::get_last_used_key_provider();
    let keyfile = keyfile.filter(|_| config_manager::get_remember_composite_key());
    match keyfile {
        Some(keyfile) => {
            let config = serde_json::json!({"FileProvider": {"url": keyfile.to_string_lossy()}});
            providers.insert(uri.to_string(), config.to_string().into());
        }
        None => {
            providers.remove(uri.as_str());
        }
    }
    config_manager::set_last_used_key_provider(&providers);
}
