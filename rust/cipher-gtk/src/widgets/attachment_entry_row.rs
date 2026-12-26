// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/attachment_entry_row.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/attachment_entry_row.ui")]
    pub struct AttachmentEntryRow {
        #[template_child]
        pub download_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub delete_button: TemplateChild<gtk::Button>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AttachmentEntryRow {
        const NAME: &'static str = "AttachmentEntryRow";
        type Type = super::AttachmentEntryRow;
        type ParentType = adw::ActionRow;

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
    impl AttachmentEntryRow {
        #[template_callback]
        fn _on_download_button_clicked(_emitter: &gtk::Button, page: &super::AttachmentEntryRow) {
            crate::handler_called(page, "_on_download_button_clicked");
        }

        #[template_callback]
        fn _on_delete_button_clicked(_emitter: &gtk::Button, page: &super::AttachmentEntryRow) {
            crate::handler_called(page, "_on_delete_button_clicked");
        }
    }

    impl ObjectImpl for AttachmentEntryRow {}
    impl WidgetImpl for AttachmentEntryRow {}
    impl ListBoxRowImpl for AttachmentEntryRow {}
    impl PreferencesRowImpl for AttachmentEntryRow {}
    impl ActionRowImpl for AttachmentEntryRow {}
}

glib::wrapper! {
    pub struct AttachmentEntryRow(ObjectSubclass<imp::AttachmentEntryRow>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Actionable;
}
