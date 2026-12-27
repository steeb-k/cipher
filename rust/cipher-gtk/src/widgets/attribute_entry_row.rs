// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/attribute_entry_row.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

use crate::entry_page::EntryPage;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/attribute_entry_row.ui")]
    pub struct AttributeEntryRow {
        pub key: std::cell::RefCell<String>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AttributeEntryRow {
        const NAME: &'static str = "AttributeEntryRow";
        type Type = super::AttributeEntryRow;
        type ParentType = adw::EntryRow;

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
    impl AttributeEntryRow {
        // Emitted while the row is being filled too, when it is not yet on a
        // page.
        #[template_callback]
        fn _on_changed(_emitter: &super::AttributeEntryRow, page: &super::AttributeEntryRow) {
            crate::record_call(page, "_on_changed");
            if let Some(entry) = page.entry_page() {
                entry.set_attribute(&page.imp().key.borrow(), &page.text(), false);
            }
        }

        #[template_callback]
        fn _on_copy_button_clicked(_emitter: &gtk::Button, page: &super::AttributeEntryRow) {
            crate::record_call(page, "_on_copy_button_clicked");
            if let Some(entry) = page.entry_page() {
                entry.copy_attribute(&page.text());
            }
        }

        #[template_callback]
        fn _on_remove_button_clicked(_emitter: &gtk::Button, page: &super::AttributeEntryRow) {
            crate::record_call(page, "_on_remove_button_clicked");
            if let Some(entry) = page.entry_page() {
                let key = page.imp().key.borrow().clone();
                entry.remove_attribute(&key, &page.text(), false, page.upcast_ref());
            }
        }
    }

    impl ObjectImpl for AttributeEntryRow {}
    impl WidgetImpl for AttributeEntryRow {}
    impl ListBoxRowImpl for AttributeEntryRow {}
    impl PreferencesRowImpl for AttributeEntryRow {}
    impl EntryRowImpl for AttributeEntryRow {}
}

glib::wrapper! {
    pub struct AttributeEntryRow(ObjectSubclass<imp::AttributeEntryRow>)
        @extends adw::EntryRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Actionable, gtk::Editable;
}

impl AttributeEntryRow {
    pub fn new(key: &str, value: &str) -> Self {
        let row: Self = glib::Object::new();
        row.imp().key.replace(key.to_owned());
        row.set_title(&glib::markup_escape_text(key));
        row.set_text(value);
        row
    }

    fn entry_page(&self) -> Option<EntryPage> {
        self.ancestor(EntryPage::static_type()).and_downcast()
    }
}
