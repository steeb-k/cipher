// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/attribute_entry_row.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/attribute_entry_row.ui")]
    pub struct AttributeEntryRow {}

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
        #[template_callback]
        fn _on_changed(_emitter: &super::AttributeEntryRow, page: &super::AttributeEntryRow) {
            crate::handler_called(page, "_on_changed");
        }

        #[template_callback]
        fn _on_copy_button_clicked(_emitter: &gtk::Button, page: &super::AttributeEntryRow) {
            crate::handler_called(page, "_on_copy_button_clicked");
        }

        #[template_callback]
        fn _on_remove_button_clicked(_emitter: &gtk::Button, page: &super::AttributeEntryRow) {
            crate::handler_called(page, "_on_remove_button_clicked");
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
