// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/expiration_date_row.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/expiration_date_row.ui")]
    pub struct ExpirationDateRow {
        #[template_child]
        pub action_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub calendar: TemplateChild<gtk::Calendar>,
        #[template_child]
        pub popover: TemplateChild<gtk::Popover>,
        #[template_child]
        pub remove_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub popover_edit_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub list_box: TemplateChild<gtk::ListBox>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ExpirationDateRow {
        const NAME: &'static str = "ExpirationDateRow";
        type Type = super::ExpirationDateRow;
        type ParentType = adw::Bin;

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
    impl ExpirationDateRow {
        // The popover that holds this button is declared outside the template,
        // but GtkBuilder looks its handler up in this class as well.
        #[template_callback]
        fn on_edit_button_clicked(_emitter: &gtk::Button, page: &super::ExpirationDateRow) {
            crate::handler_called(page, "on_edit_button_clicked");
        }

        #[template_callback]
        fn on_remove_button_clicked(_emitter: &gtk::Button, page: &super::ExpirationDateRow) {
            crate::handler_called(page, "on_remove_button_clicked");
        }
    }

    impl ObjectImpl for ExpirationDateRow {}
    impl WidgetImpl for ExpirationDateRow {}
    impl BinImpl for ExpirationDateRow {}
}

glib::wrapper! {
    pub struct ExpirationDateRow(ObjectSubclass<imp::ExpirationDateRow>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
