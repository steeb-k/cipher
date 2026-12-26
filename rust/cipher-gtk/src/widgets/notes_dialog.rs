// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/notes_dialog.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/notes_dialog.ui")]
    pub struct NotesDialog {
        #[template_child]
        pub _search_bar: TemplateChild<gtk::SearchBar>,
        #[template_child]
        pub _search_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub _toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub _value_entry: TemplateChild<sourceview5::View>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for NotesDialog {
        const NAME: &'static str = "NotesDialog";
        type Type = super::NotesDialog;
        type ParentType = adw::Dialog;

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
    impl NotesDialog {
        #[template_callback]
        fn _on_copy_button_clicked(_emitter: &gtk::Button, page: &super::NotesDialog) {
            crate::handler_called(page, "_on_copy_button_clicked");
        }

        #[template_callback]
        fn _on_search_button_toggled(_emitter: &gtk::ToggleButton, page: &super::NotesDialog) {
            crate::handler_called(page, "_on_search_button_toggled");
        }

        #[template_callback]
        fn _on_search_entry_changed(_emitter: &gtk::SearchEntry, page: &super::NotesDialog) {
            crate::handler_called(page, "_on_search_entry_changed");
        }

        #[template_callback]
        fn _on_search_stopped(_emitter: &gtk::SearchEntry, page: &super::NotesDialog) {
            crate::handler_called(page, "_on_search_stopped");
        }
    }

    impl ObjectImpl for NotesDialog {}
    impl WidgetImpl for NotesDialog {}
    impl AdwDialogImpl for NotesDialog {}
}

glib::wrapper! {
    pub struct NotesDialog(ObjectSubclass<imp::NotesDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}
