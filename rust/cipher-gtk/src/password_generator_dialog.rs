// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/password_generator_dialog.py`: a generator that does not belong to
//! an entry. The options are the saved preferences, changed in Preferences.

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::clipboard::copy_and_clear_later;
use crate::config_manager;
use crate::widgets::window::Window;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/password_generator_dialog.ui")]
    pub struct PasswordGeneratorDialog {
        #[template_child]
        pub _copy_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _passphrase_row: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub _password_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub _regenerate_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _toast_overlay: TemplateChild<adw::ToastOverlay>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PasswordGeneratorDialog {
        const NAME: &'static str = "PasswordGeneratorDialog";
        type Type = super::PasswordGeneratorDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl PasswordGeneratorDialog {}

    impl ObjectImpl for PasswordGeneratorDialog {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            let weak = obj.downgrade();
            self._passphrase_row.connect_active_notify(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.generate();
                }
            });
            let weak = obj.downgrade();
            self._regenerate_button.connect_clicked(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.generate();
                }
            });
            let weak = obj.downgrade();
            self._copy_button.connect_clicked(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.copy();
                }
            });
            crate::clipboard::guard_label(&self._password_label);
            obj.generate();
        }
    }
    impl WidgetImpl for PasswordGeneratorDialog {}
    impl AdwDialogImpl for PasswordGeneratorDialog {}
}

glib::wrapper! {
    pub struct PasswordGeneratorDialog(ObjectSubclass<imp::PasswordGeneratorDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl Default for PasswordGeneratorDialog {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl PasswordGeneratorDialog {
    /// Produces a new secret using the saved generator preferences.
    pub fn generate(&self) {
        let imp = self.imp();
        let password = if imp._passphrase_row.is_active() {
            crate::passphrase_generator::generate(
                &crate::word_list(),
                usize::try_from(config_manager::get_generator_words()).unwrap_or(0),
                &config_manager::get_generator_separator(),
            )
        } else {
            crate::password_generator::generate(
                usize::try_from(config_manager::get_generator_length()).unwrap_or(0),
                config_manager::get_generator_use_uppercase(),
                config_manager::get_generator_use_lowercase(),
                config_manager::get_generator_use_numbers(),
                config_manager::get_generator_use_symbols(),
            )
        };
        imp._password_label.set_label(&password);
    }

    fn copy(&self) {
        let imp = self.imp();
        let password = imp._password_label.label();
        if password.is_empty() {
            return;
        }

        // With a safe, copying counts as activity in it. The root is
        // the presenting window, except when the dialog floats in a window of
        // its own.
        let window = self.root().and_downcast::<Window>().or_else(|| {
            gtk::gio::Application::default()
                .and_downcast::<gtk::Application>()
                .and_then(|app| app.active_window())
                .and_downcast()
        });
        let message = gettext("Password copied");
        if let Some(safe) = window.and_then(|window| window.unlocked_safe()) {
            safe.send_to_clipboard(&password, &message, &imp._toast_overlay);
            return;
        }

        if let Some(window) = self.root().and_downcast::<gtk::Window>() {
            copy_and_clear_later(&window, &password, &message, &imp._toast_overlay);
        }
    }
}
