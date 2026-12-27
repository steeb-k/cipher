// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/save_dialog.py`.

use adw::subclass::prelude::*;
use gtk::glib;

use crate::widgets::window::Window;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/save_dialog.ui")]
    pub struct SaveDialog {
        pub window: glib::WeakRef<Window>,
        pub quitting: std::cell::Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for SaveDialog {
        const NAME: &'static str = "SaveDialog";
        type Type = super::SaveDialog;
        type ParentType = adw::AlertDialog;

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
    impl SaveDialog {
        #[template_callback]
        fn _on_discard(_emitter: &super::SaveDialog, _response: &str, page: &super::SaveDialog) {
            crate::record_call(page, "_on_discard");
            if let Some(window) = page.imp().window.upgrade() {
                window.force_close();
            }
        }

        #[template_callback]
        fn _on_save(_emitter: &super::SaveDialog, _response: &str, page: &super::SaveDialog) {
            crate::record_call(page, "_on_save");
            if let Some(window) = page.imp().window.upgrade() {
                window.save_and_close(page.imp().quitting.get(), true);
            }
        }
    }

    impl ObjectImpl for SaveDialog {}
    impl WidgetImpl for SaveDialog {}
    impl AdwDialogImpl for SaveDialog {}
    impl AdwAlertDialogImpl for SaveDialog {}
}

glib::wrapper! {
    pub struct SaveDialog(ObjectSubclass<imp::SaveDialog>)
        @extends adw::AlertDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl SaveDialog {
    pub fn new(window: &Window, quitting: bool) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.imp().window.set(Some(window));
        dialog.imp().quitting.set(quitting);
        dialog
    }
}
