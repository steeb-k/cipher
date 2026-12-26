// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/entry_row.py`: template bindings only, no behavior.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/entry_row.ui")]
    #[properties(wrapper_type = super::EntryRow)]
    pub struct EntryRow {
        #[property(name = "title", get, set)]
        pub title: std::cell::RefCell<String>,
        #[property(name = "subtitle", get, set)]
        pub subtitle: std::cell::RefCell<String>,
        #[template_child]
        pub _prefix_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub _entry_icon: TemplateChild<gtk::Image>,
        #[template_child]
        pub _selection_checkbox: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub _entry_copy_otp_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _entry_copy_user_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _entry_copy_pass_button: TemplateChild<gtk::Button>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for EntryRow {
        const NAME: &'static str = "EntryRow";
        type Type = super::EntryRow;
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
    impl EntryRow {
        #[template_callback]
        fn _on_entry_row_button_pressed(
            _emitter: &gtk::GestureClick,
            _n_press: i32,
            _x: f64,
            _y: f64,
            page: &super::EntryRow,
        ) {
            crate::handler_called(page, "_on_entry_row_button_pressed");
        }

        #[template_callback]
        fn _on_long_press_gesture_pressed(
            _emitter: &gtk::GestureLongPress,
            _x: f64,
            _y: f64,
            page: &super::EntryRow,
        ) {
            crate::handler_called(page, "_on_long_press_gesture_pressed");
        }

        #[template_callback]
        fn on_entry_copy_otp_button_clicked(_emitter: &gtk::Button, page: &super::EntryRow) {
            crate::handler_called(page, "on_entry_copy_otp_button_clicked");
        }

        #[template_callback]
        fn on_entry_copy_user_button_clicked(_emitter: &gtk::Button, page: &super::EntryRow) {
            crate::handler_called(page, "on_entry_copy_user_button_clicked");
        }

        #[template_callback]
        fn on_entry_copy_pass_button_clicked(_emitter: &gtk::Button, page: &super::EntryRow) {
            crate::handler_called(page, "on_entry_copy_pass_button_clicked");
        }
    }

    #[glib::derived_properties]
    impl ObjectImpl for EntryRow {}
    impl WidgetImpl for EntryRow {}
    impl BinImpl for EntryRow {}
}

glib::wrapper! {
    pub struct EntryRow(ObjectSubclass<imp::EntryRow>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
