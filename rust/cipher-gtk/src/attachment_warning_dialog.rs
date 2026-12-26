// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/attachment_warning_dialog.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/attachment_warning_dialog.ui")]
    pub struct AttachmentWarningDialog {}

    #[glib::object_subclass]
    impl ObjectSubclass for AttachmentWarningDialog {
        const NAME: &'static str = "AttachmentWarningDialog";
        type Type = super::AttachmentWarningDialog;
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
    impl AttachmentWarningDialog {
        #[template_callback]
        fn _on_proceed(
            _emitter: &super::AttachmentWarningDialog,
            _response: &str,
            page: &super::AttachmentWarningDialog,
        ) {
            crate::handler_called(page, "_on_proceed");
        }
    }

    impl ObjectImpl for AttachmentWarningDialog {}
    impl WidgetImpl for AttachmentWarningDialog {}
    impl AdwDialogImpl for AttachmentWarningDialog {}
    impl AdwAlertDialogImpl for AttachmentWarningDialog {}
}

glib::wrapper! {
    pub struct AttachmentWarningDialog(ObjectSubclass<imp::AttachmentWarningDialog>)
        @extends adw::AlertDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}
