// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/group_row.py`: template bindings only, no behavior.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/group_row.ui")]
    #[properties(wrapper_type = super::GroupRow)]
    pub struct GroupRow {
        #[property(name = "title", get, set)]
        pub title: std::cell::RefCell<String>,
        #[template_child]
        pub _prefix_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub _selection_checkbox: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub _group_icon: TemplateChild<gtk::Image>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for GroupRow {
        const NAME: &'static str = "GroupRow";
        type Type = super::GroupRow;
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
    impl GroupRow {
        #[template_callback]
        fn _on_group_row_button_pressed(
            _emitter: &gtk::GestureClick,
            _n_press: i32,
            _x: f64,
            _y: f64,
            page: &super::GroupRow,
        ) {
            crate::handler_called(page, "_on_group_row_button_pressed");
        }

        #[template_callback]
        fn _on_long_press_gesture_pressed(
            _emitter: &gtk::GestureLongPress,
            _x: f64,
            _y: f64,
            page: &super::GroupRow,
        ) {
            crate::handler_called(page, "_on_long_press_gesture_pressed");
        }

        #[template_callback]
        fn on_edit_button_clicked(_emitter: &gtk::Button, page: &super::GroupRow) {
            crate::handler_called(page, "on_edit_button_clicked");
        }
    }

    #[glib::derived_properties]
    impl ObjectImpl for GroupRow {}
    impl WidgetImpl for GroupRow {}
    impl BinImpl for GroupRow {}
}

glib::wrapper! {
    pub struct GroupRow(ObjectSubclass<imp::GroupRow>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
