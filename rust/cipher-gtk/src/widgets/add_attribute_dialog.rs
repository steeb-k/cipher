// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/add_attribute_dialog.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/add_attribute_dialog.ui")]
    pub struct AddAttributeDialog {
        #[template_child]
        pub _key_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub _protected_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub _value_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub _toast_overlay: TemplateChild<adw::ToastOverlay>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AddAttributeDialog {
        const NAME: &'static str = "AddAttributeDialog";
        type Type = super::AddAttributeDialog;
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
    impl AddAttributeDialog {
        #[template_callback]
        fn _on_add_button_clicked(_emitter: &gtk::Button, page: &super::AddAttributeDialog) {
            crate::handler_called(page, "_on_add_button_clicked");
        }
    }

    impl ObjectImpl for AddAttributeDialog {}
    impl WidgetImpl for AddAttributeDialog {}
    impl AdwDialogImpl for AddAttributeDialog {}
}

glib::wrapper! {
    pub struct AddAttributeDialog(ObjectSubclass<imp::AddAttributeDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}
