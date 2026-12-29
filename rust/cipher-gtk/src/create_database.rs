// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/create_database.py`. Nothing is written until a password is
//! chosen.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::CreateError;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::password_generator_popover::PasswordGeneratorPopover;
use crate::provider::file_provider::KeyfileRow;
use crate::provider::rows::ProviderRows;
use crate::safe::{NewSafeError, SafeSession};
use crate::widgets::window::Window;

mod imp {
    use std::cell::RefCell;

    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/create_database.ui")]
    pub struct CreateDatabase {
        #[template_child]
        pub stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub password_row: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub password_confirm_row: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub provider_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub create_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub open_safe_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub back_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub match_hint: TemplateChild<gtk::Label>,
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,

        /// The new safe's file.
        pub path: RefCell<PathBuf>,
        pub rows: std::cell::OnceCell<ProviderRows>,
        pub generator: PasswordGeneratorPopover,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for CreateDatabase {
        const NAME: &'static str = "CreateDatabase";
        type Type = super::CreateDatabase;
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
    impl CreateDatabase {
        #[template_callback]
        fn _on_create_button_clicked(_emitter: &gtk::Button, page: &super::CreateDatabase) {
            crate::record_call(page, "_on_create_button_clicked");
            page.create();
        }

        #[template_callback]
        fn on_finish_button_clicked(_emitter: &gtk::Button, page: &super::CreateDatabase) {
            crate::record_call(page, "on_finish_button_clicked");
            if let Some(window) = page.window() {
                window.start_database_opening_routine(&page.path());
            }
        }
    }

    impl ObjectImpl for CreateDatabase {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            crate::clipboard::guard_field(&*self.password_row);
            crate::clipboard::guard_field(&*self.password_confirm_row);
            let generator = gtk::MenuButton::builder()
                .icon_name("dice3-symbolic")
                .popover(&self.generator)
                .tooltip_text(gettext("Generate New Password"))
                .valign(gtk::Align::Center)
                .build();
            generator.add_css_class("flat");
            let weak = obj.downgrade();
            self.generator.connect_generated(move |password| {
                if let Some(page) = weak.upgrade() {
                    page.imp().password_row.set_text(password);
                    page.imp().password_confirm_row.set_text(password);
                }
            });
            self.password_row.add_suffix(&generator);
            for row in [&self.password_row, &self.password_confirm_row] {
                let weak = obj.downgrade();
                row.connect_changed(move |_| {
                    if let Some(page) = weak.upgrade() {
                        page.on_password_changed();
                    }
                });
            }

            self.back_button.set_sensitive(true);
            let weak = obj.downgrade();
            self.banner.connect_button_clicked(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.choose_folder();
                }
            });
            let weak = obj.downgrade();
            self.back_button.connect_clicked(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.go_back();
                }
            });
            let rows = ProviderRows::for_creating();
            rows.add_to(&self.provider_group);
            self.rows
                .set(rows)
                .unwrap_or_else(|_| unreachable!("constructed once"));
        }
    }

    impl WidgetImpl for CreateDatabase {
        fn realize(&self) {
            self.parent_realize();
            self.password_row.grab_focus();
        }
    }

    impl BinImpl for CreateDatabase {}
}

glib::wrapper! {
    pub struct CreateDatabase(ObjectSubclass<imp::CreateDatabase>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl CreateDatabase {
    pub fn new(path: &Path) -> Self {
        let page: Self = glib::Object::new();
        page.imp().path.replace(path.to_owned());
        page
    }

    pub fn path(&self) -> PathBuf {
        self.imp().path.borrow().clone()
    }

    fn window(&self) -> Option<Window> {
        self.root().and_downcast()
    }

    pub fn go_back(&self) {
        if let Some(window) = self.window() {
            window.invoke_initial_screen();
        }
    }

    fn on_password_changed(&self) {
        let imp = self.imp();
        let password = imp.password_row.text();
        let is_match = password == imp.password_confirm_row.text();
        if is_match {
            imp.password_confirm_row.remove_css_class("error");
            imp.match_hint.set_label("");
        } else {
            imp.password_confirm_row.add_css_class("error");
            imp.match_hint.set_label(&gettext("Passwords do not match"));
        }
        imp.create_button
            .set_sensitive(is_match && !password.is_empty());
    }

    /// Another place for the safe, with what was entered left as it is.
    fn choose_folder(&self) {
        let Some(window) = self.window() else {
            return;
        };
        let name = self
            .path()
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let chooser = gtk::FileDialog::builder()
            .title(gettext("Create Safe"))
            .initial_name(name)
            .build();
        let weak = self.downgrade();
        chooser.save(Some(&window), gio::Cancellable::NONE, move |result| {
            let Some(page) = weak.upgrade() else {
                return;
            };
            match result.map(|file| file.path()) {
                Ok(Some(path)) => page.create_at(&path),
                Ok(None) => page.show_banner(&gettext("File does not have a valid path")),
                Err(err) => {
                    if !err.matches(gtk::DialogError::Dismissed) {
                        log::error!("Could not choose a file: {err}");
                    }
                }
            }
        });
    }

    /// Makes the safe there instead.
    pub fn create_at(&self, path: &Path) {
        self.imp().path.replace(path.to_owned());
        self.create();
    }

    pub fn show_banner(&self, label: &str) {
        self.imp().banner.set_button_label(None);
        self.imp().banner.set_title(label);
        self.imp().banner.set_revealed(true);
    }

    pub fn close_banner(&self) {
        self.imp().banner.set_revealed(false);
    }
}

impl CreateDatabase {
    pub fn keyfile(&self) -> Option<KeyfileRow> {
        self.rows().map(|rows| rows.keyfile)
    }

    pub fn rows(&self) -> Option<ProviderRows> {
        self.imp().rows.get().cloned()
    }

    /// Writes the new safe with what was entered.
    fn create(&self) {
        let imp = self.imp();
        let password = imp.password_row.text();
        // The button is insensitive otherwise; this is for Enter.
        if password.is_empty() || password != imp.password_confirm_row.text() {
            return;
        }
        let password = zeroize::Zeroizing::new(password.to_string());
        self.close_banner();
        // Opened in another window since this page was shown.
        let open = self
            .window()
            .and_then(|window| window.application())
            .is_some_and(|app| crate::application::is_safe_open(&app, &self.path()));
        if open {
            self.show_banner(&gettext(
                "The Safe at this place is open in another window. Go back and choose another name.",
            ));
            return;
        }
        imp.stack.set_sensitive(false);
        let Some(rows) = self.rows() else {
            return;
        };
        let session = SafeSession::new(&self.path());
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            // A key file that is still being read must not be left out.
            let key = match rows.key(password).await {
                Ok(key) => key,
                Err(err) => {
                    log::warn!("Could not put the key together: {err}");
                    if let Some(page) = weak.upgrade() {
                        page.imp().stack.set_sensitive(true);
                        page.show_banner(&err.message());
                    }
                    return;
                }
            };
            let result = session.create(key).await;
            // The unlock page asks for the password again, as in Python.
            session.lock().await;
            let Some(page) = weak.upgrade() else {
                return;
            };
            let imp = page.imp();
            imp.stack.set_sensitive(true);
            match result {
                Some(Ok(())) => {
                    imp.password_row.set_text("");
                    imp.password_confirm_row.set_text("");
                    if let Some(rows) = page.rows() {
                        rows.clear();
                    }
                    imp.stack.set_visible_child_name("safe-successfully-create");
                    imp.open_safe_button.grab_focus();
                }
                other => {
                    let Some(Err(err)) = other else {
                        page.show_banner(&gettext("Unable to create database"));
                        return;
                    };
                    log::error!("Could not create the safe: {err}");
                    match err {
                        NewSafeError::Token(err) => {
                            page.show_banner(&crate::causes::token(&err));
                        }
                        NewSafeError::Create(err) => {
                            let cause = match err {
                                CreateError::Failed(kind) => crate::causes::problem(&kind),
                                CreateError::Exists => {
                                    gettext("there is already a file of that name")
                                }
                            };
                            page.show_banner(
                                &gettext("Unable to create database: {cause}")
                                    .replace("{cause}", &cause),
                            );
                            imp.banner
                                .set_button_label(Some(&gettext("Choose Another _Folder…")));
                        }
                    }
                }
            }
        });
    }
}
