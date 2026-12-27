// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/attachment_delete_dialog.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/attachment_delete_dialog.ui")]
    pub struct AttachmentDeleteDialog {
        pub on_delete: std::cell::RefCell<Option<Box<dyn Fn()>>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AttachmentDeleteDialog {
        const NAME: &'static str = "AttachmentDeleteDialog";
        type Type = super::AttachmentDeleteDialog;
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
    impl AttachmentDeleteDialog {
        #[template_callback]
        fn _on_delete(
            _emitter: &super::AttachmentDeleteDialog,
            _response: &str,
            page: &super::AttachmentDeleteDialog,
        ) {
            crate::record_call(page, "_on_delete");
            if let Some(delete) = page.imp().on_delete.take() {
                delete();
            }
        }
    }

    impl ObjectImpl for AttachmentDeleteDialog {}
    impl WidgetImpl for AttachmentDeleteDialog {}
    impl AdwDialogImpl for AttachmentDeleteDialog {}
    impl AdwAlertDialogImpl for AttachmentDeleteDialog {}
}

glib::wrapper! {
    pub struct AttachmentDeleteDialog(ObjectSubclass<imp::AttachmentDeleteDialog>)
        @extends adw::AlertDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl AttachmentDeleteDialog {
    pub fn new(name: &str, on_delete: impl Fn() + 'static) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.set_body(
            // TRANSLATORS The {filename} is a placeholder, must not be translated
            &gettext("The attachment \u{201c}{filename}\u{201d} will be deleted. This action cannot be undone.")
                .replace("{filename}", name),
        );
        dialog.imp().on_delete.replace(Some(Box::new(on_delete)));
        dialog
    }
}
