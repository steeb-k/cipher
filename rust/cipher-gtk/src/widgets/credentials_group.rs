// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/credentials_group.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/credentials_group.ui")]
    pub struct CredentialsGroup {
        #[template_child]
        pub _copy_password_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _generate_password_button: TemplateChild<gtk::MenuButton>,
        #[template_child]
        pub _password_entry_row: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub _username_entry_row: TemplateChild<adw::EntryRow>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for CredentialsGroup {
        const NAME: &'static str = "CredentialsGroup";
        type Type = super::CredentialsGroup;
        type ParentType = adw::PreferencesGroup;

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
    impl CredentialsGroup {
        #[template_callback]
        fn _on_username_copy_button_clicked(
            _emitter: &gtk::Button,
            page: &super::CredentialsGroup,
        ) {
            crate::handler_called(page, "_on_username_copy_button_clicked");
        }

        #[template_callback]
        fn _on_password_value_changed(
            _emitter: &adw::PasswordEntryRow,
            page: &super::CredentialsGroup,
        ) {
            crate::handler_called(page, "_on_password_value_changed");
        }

        #[template_callback]
        fn _on_apply(_emitter: &adw::PasswordEntryRow, page: &super::CredentialsGroup) {
            crate::handler_called(page, "_on_apply");
        }

        #[template_callback]
        fn on_password_generated(
            _emitter: &crate::password_generator_popover::PasswordGeneratorPopover,
            _password: &str,
            page: &super::CredentialsGroup,
        ) {
            crate::handler_called(page, "on_password_generated");
        }

        #[template_callback]
        fn _on_copy_password_button_clicked(
            _emitter: &gtk::Button,
            page: &super::CredentialsGroup,
        ) {
            crate::handler_called(page, "_on_copy_password_button_clicked");
        }
    }

    impl ObjectImpl for CredentialsGroup {}
    impl WidgetImpl for CredentialsGroup {}
    impl PreferencesGroupImpl for CredentialsGroup {}
}

glib::wrapper! {
    pub struct CredentialsGroup(ObjectSubclass<imp::CredentialsGroup>)
        @extends adw::PreferencesGroup, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
