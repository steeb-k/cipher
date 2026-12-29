// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/credentials_group.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::entry_page::EntryPage;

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
            crate::record_call(page, "_on_username_copy_button_clicked");
            if let Some((database, _)) = page.context() {
                database.send_to_clipboard(&page.username(), &gettext("Username copied"));
            }
        }

        #[template_callback]
        fn _on_password_value_changed(
            _emitter: &adw::PasswordEntryRow,
            page: &super::CredentialsGroup,
        ) {
            crate::record_call(page, "_on_password_value_changed");
            if let Some((database, _)) = page.context() {
                database.start_lock_timer();
            }
        }

        #[template_callback]
        fn _on_apply(_emitter: &adw::PasswordEntryRow, page: &super::CredentialsGroup) {
            crate::record_call(page, "_on_apply");
            if let Some(entry) = page.entry_page() {
                entry.save_in_history();
            }
        }

        #[template_callback]
        fn on_password_generated(
            _emitter: &crate::password_generator_popover::PasswordGeneratorPopover,
            password: &str,
            page: &super::CredentialsGroup,
        ) {
            crate::record_call(page, "on_password_generated");
            page.imp()._password_entry_row.set_text(password);
        }

        #[template_callback]
        fn _on_copy_password_button_clicked(
            _emitter: &gtk::Button,
            page: &super::CredentialsGroup,
        ) {
            crate::record_call(page, "_on_copy_password_button_clicked");
            page.copy_password();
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

impl CredentialsGroup {
    fn entry_page(&self) -> Option<EntryPage> {
        self.ancestor(EntryPage::static_type()).and_downcast()
    }

    fn context(
        &self,
    ) -> Option<(
        crate::unlocked_database::UnlockedDatabase,
        cipher_core::Uuid,
    )> {
        self.entry_page()?.context()
    }

    /// Shows the entry's user name and password and sends what is typed from
    /// now on.
    pub fn fill(&self, username: &str, password: &str) {
        let imp = self.imp();
        imp._username_entry_row.set_text(username);
        imp._password_entry_row.set_text(password);
        crate::clipboard::guard_field(&*imp._password_entry_row);

        let weak = self.downgrade();
        imp._username_entry_row.connect_changed(move |row| {
            if let Some((database, id)) = weak.upgrade().and_then(|group| group.context()) {
                let text = row.text().to_string();
                database.apply(move |safe| safe.set_username(id, &text));
            }
        });
        let weak = self.downgrade();
        imp._password_entry_row.connect_changed(move |row| {
            if let Some((database, id)) = weak.upgrade().and_then(|group| group.context()) {
                let text = zeroize::Zeroizing::new(row.text().to_string());
                database.apply(move |safe| safe.set_password(id, &text));
            }
        });
        // A password that can be read is set in a font that tells letters
        // apart.
        if let Some(text) = imp
            ._password_entry_row
            .delegate()
            .and_downcast::<gtk::Text>()
        {
            let row = imp._password_entry_row.downgrade();
            text.connect_visibility_notify(move |text| {
                let Some(row) = row.upgrade() else {
                    return;
                };
                if text.property::<bool>("visibility") {
                    row.add_css_class("monospace");
                } else {
                    row.remove_css_class("monospace");
                }
            });
        }
    }

    pub fn username(&self) -> glib::GString {
        self.imp()._username_entry_row.text()
    }

    pub fn password(&self) -> glib::GString {
        self.imp()._password_entry_row.text()
    }

    pub fn copy_password(&self) {
        if let Some((database, _)) = self.context() {
            database.send_to_clipboard(&self.password(), &gettext("Password copied"));
        }
    }
}
