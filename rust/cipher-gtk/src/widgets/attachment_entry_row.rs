// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/attachment_entry_row.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

use crate::entry_page::EntryPage;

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
            crate::record_call(page, "_on_download_button_clicked");
            if let Some(entry) = page.entry_page() {
                entry.choose_download(page.index().max(0) as usize);
            }
        }

        #[template_callback]
        fn _on_delete_button_clicked(_emitter: &gtk::Button, page: &super::AttachmentEntryRow) {
            crate::record_call(page, "_on_delete_button_clicked");
            if let Some(entry) = page.entry_page() {
                entry.ask_to_delete(page.index().max(0) as usize);
            }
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

impl AttachmentEntryRow {
    /// Which attachment a row stands for is told by its place in the list.
    pub fn new(name: &str) -> Self {
        let row: Self = glib::Object::new();
        row.set_title(&glib::markup_escape_text(name));
        row
    }

    fn entry_page(&self) -> Option<EntryPage> {
        self.ancestor(EntryPage::static_type()).and_downcast()
    }
}
