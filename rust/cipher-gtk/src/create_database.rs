// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/create_database.py`, without setting the credentials.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::password_generator_popover::PasswordGeneratorPopover;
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
            crate::safe::set_credentials(&page.path());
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
            self.back_button.connect_clicked(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.go_back();
                }
            });
            // TODO core: the available key providers add these rows.
            for row in crate::provider::create_rows() {
                self.provider_group.add(&row);
            }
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

    pub fn show_banner(&self, label: &str) {
        self.imp().banner.set_title(label);
        self.imp().banner.set_revealed(true);
    }

    pub fn close_banner(&self) {
        self.imp().banner.set_revealed(false);
    }
}
