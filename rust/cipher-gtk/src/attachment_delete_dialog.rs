// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/attachment_delete_dialog.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/attachment_delete_dialog.ui")]
    pub struct AttachmentDeleteDialog {}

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
            crate::handler_called(page, "_on_delete");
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
