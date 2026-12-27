// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/attachment_warning_dialog.py`.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/attachment_warning_dialog.ui")]
    pub struct AttachmentWarningDialog {
        pub on_proceed: std::cell::RefCell<Option<Box<dyn Fn()>>>,
    }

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
            crate::record_call(page, "_on_proceed");
            if let Some(proceed) = page.imp().on_proceed.take() {
                proceed();
            }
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

impl AttachmentWarningDialog {
    pub fn new(on_proceed: impl Fn() + 'static) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.imp().on_proceed.replace(Some(Box::new(on_proceed)));
        dialog
    }
}
