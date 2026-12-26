// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/unlock_database.py`, up to the point where a safe is needed.

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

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
            if let Some(window) = page.imp().window.upgrade() {
                crate::safe::unlock(&window, page);
            }
        }
    }

    impl ObjectImpl for UnlockDatabase {
        fn constructed(&self) {
            self.parent_constructed();
            // The template cannot name the application icon.
            self.status_page.set_icon_name(Some(crate::config::APP_ID));
            // TODO core: the key providers add these rows, and only the
            // available ones.
            for row in crate::provider::unlock_rows() {
                self.provider_group.add(&row);
            }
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
        crate::safe::open_safe(window, file, &page);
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
        // TODO core: not once the database has been opened.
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
