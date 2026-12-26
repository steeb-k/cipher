// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/database_settings_dialog.py`: template bindings only, no behavior.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/database_settings_dialog.ui")]
    pub struct DatabaseSettingsDialog {
        #[template_child]
        pub auth_apply_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub level_bar: TemplateChild<crate::widgets::password_level_bar::PasswordLevelBar>,
        #[template_child]
        pub encryption_algorithm_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub date_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub derivation_algorithm_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub n_entries_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub n_groups_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub n_passwords_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub name_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub description_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub default_username_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub path_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub size_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub version_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub current_password_entry: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub provider_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub unique_passwords_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub reused_passwords_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub weak_password_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub hibp_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub hibp_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub hibp_spinner: TemplateChild<adw::Spinner>,
        #[template_child]
        pub hibp_refresh_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub confirm_password_entry: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub new_password_entry: TemplateChild<adw::PasswordEntryRow>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for DatabaseSettingsDialog {
        const NAME: &'static str = "DatabaseSettingsDialog";
        type Type = super::DatabaseSettingsDialog;
        type ParentType = adw::PreferencesDialog;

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
    impl DatabaseSettingsDialog {
        #[template_callback]
        fn on_password_entry_changed(
            _emitter: &adw::PasswordEntryRow,
            page: &super::DatabaseSettingsDialog,
        ) {
            crate::handler_called(page, "on_password_entry_changed");
        }

        #[template_callback]
        fn on_password_generated(
            _emitter: &crate::password_generator_popover::PasswordGeneratorPopover,
            _password: &str,
            page: &super::DatabaseSettingsDialog,
        ) {
            crate::handler_called(page, "on_password_generated");
        }

        #[template_callback]
        fn on_auth_apply_button_clicked(
            _emitter: &gtk::Button,
            page: &super::DatabaseSettingsDialog,
        ) {
            crate::handler_called(page, "on_auth_apply_button_clicked");
        }

        #[template_callback]
        fn on_default_username_changed(
            _emitter: &adw::EntryRow,
            page: &super::DatabaseSettingsDialog,
        ) {
            crate::handler_called(page, "on_default_username_changed");
        }

        #[template_callback]
        fn on_hibp_refresh_clicked(_emitter: &gtk::Button, page: &super::DatabaseSettingsDialog) {
            crate::handler_called(page, "on_hibp_refresh_clicked");
        }
    }

    impl ObjectImpl for DatabaseSettingsDialog {
        fn constructed(&self) {
            self.parent_constructed();
            for row in crate::provider::create_rows() {
                self.provider_group.add(&row);
            }
        }
    }
    impl WidgetImpl for DatabaseSettingsDialog {}
    impl AdwDialogImpl for DatabaseSettingsDialog {}
    impl PreferencesDialogImpl for DatabaseSettingsDialog {}
}

glib::wrapper! {
    pub struct DatabaseSettingsDialog(ObjectSubclass<imp::DatabaseSettingsDialog>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}
