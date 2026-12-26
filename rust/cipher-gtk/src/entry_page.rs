// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/entry_page.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/entry_page.ui")]
    pub struct EntryPage {
        #[template_child]
        pub title_entry_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub url_entry_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub credentials_group: TemplateChild<crate::widgets::credentials_group::CredentialsGroup>,
        #[template_child]
        pub otp_error_revealer: TemplateChild<crate::widgets::error_revealer::ErrorRevealer>,
        #[template_child]
        pub otp_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub otp_progress_icon: TemplateChild<crate::widgets::progress_icon::ProgressIcon>,
        #[template_child]
        pub otp_secret_entry_row: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub otp_token_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub notes_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub notes_property_value_entry: TemplateChild<gtk::TextView>,
        #[template_child]
        pub color_property_bin: TemplateChild<adw::Bin>,
        #[template_child]
        pub icon_entry_box: TemplateChild<gtk::FlowBox>,
        #[template_child]
        pub download_icon_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _tags_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub _tag_entry_box: TemplateChild<adw::WrapBox>,
        #[template_child]
        pub attachments_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub attachment_list_box: TemplateChild<crate::widgets::add_list_box::AddListBox>,
        #[template_child]
        pub attribute_list_box: TemplateChild<crate::widgets::add_list_box::AddListBox>,
        #[template_child]
        pub attributes_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub expiration_date_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub expiration_date_row:
            TemplateChild<crate::widgets::expiration_date_row::ExpirationDateRow>,
        #[template_child]
        pub _window_title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub show_all_preferences_group: TemplateChild<adw::PreferencesGroup>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for EntryPage {
        const NAME: &'static str = "EntryPage";
        type Type = super::EntryPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
            for action in [
                "entry.copy_password",
                "entry.copy_user",
                "entry.copy_otp",
                "entry.copy_url",
                "entry.add_attribute",
                "entry.add_attachment",
                "entry.download_icon",
                "entry.password_history",
                "entry.save_in_history",
            ] {
                klass.install_action(action, None, |page, name, _| {
                    crate::action_activated(page, name);
                });
            }
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl EntryPage {
        #[template_callback]
        fn on_visit_url_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::handler_called(page, "on_visit_url_button_clicked");
        }

        #[template_callback]
        fn _on_url_copy_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::handler_called(page, "_on_url_copy_button_clicked");
        }

        #[template_callback]
        fn on_otp_copy_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::handler_called(page, "on_otp_copy_button_clicked");
        }

        #[template_callback]
        fn on_notes_detach_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::handler_called(page, "on_notes_detach_button_clicked");
        }

        #[template_callback]
        fn _on_tag_add_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::handler_called(page, "_on_tag_add_clicked");
        }

        #[template_callback]
        fn on_attachment_list_box_activated(
            _emitter: &crate::widgets::add_list_box::AddListBox,
            _row: &gtk::ListBoxRow,
            page: &super::EntryPage,
        ) {
            crate::handler_called(page, "on_attachment_list_box_activated");
        }

        #[template_callback]
        fn on_show_all_properties_button_clicked(
            _emitter: &adw::ButtonRow,
            page: &super::EntryPage,
        ) {
            crate::handler_called(page, "on_show_all_properties_button_clicked");
        }
    }

    impl ObjectImpl for EntryPage {}
    impl WidgetImpl for EntryPage {}
    impl BinImpl for EntryPage {}
}

glib::wrapper! {
    pub struct EntryPage(ObjectSubclass<imp::EntryPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
