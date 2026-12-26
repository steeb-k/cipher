// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/properties_dialog.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/properties_dialog.ui")]
    pub struct PropertiesDialog {
        #[template_child]
        pub _accessed_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub _created_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub _modified_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub _uuid_row: TemplateChild<adw::ActionRow>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PropertiesDialog {
        const NAME: &'static str = "PropertiesDialog";
        type Type = super::PropertiesDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl PropertiesDialog {}

    impl ObjectImpl for PropertiesDialog {}
    impl WidgetImpl for PropertiesDialog {}
    impl AdwDialogImpl for PropertiesDialog {}
}

glib::wrapper! {
    pub struct PropertiesDialog(ObjectSubclass<imp::PropertiesDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}
