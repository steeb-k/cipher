// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/history_row.py`: template bindings only, no behavior.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/history_row.ui")]
    #[properties(wrapper_type = super::HistoryRow)]
    pub struct HistoryRow {
        #[property(name = "reveal", get, set = Self::set_reveal)]
        pub reveal: std::cell::Cell<bool>,
        #[template_child]
        pub visibility_button: TemplateChild<gtk::Button>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for HistoryRow {
        const NAME: &'static str = "HistoryRow";
        type Type = super::HistoryRow;
        type ParentType = adw::ActionRow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
            klass.install_property_action("historyrow.reveal", "reveal");
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl HistoryRow {
        fn set_reveal(&self, reveal: bool) {
            self.reveal.set(reveal);
            let (icon, tooltip) = if reveal {
                ("eye-not-looking-symbolic", "Hide Text")
            } else {
                ("eye-open-negative-filled-symbolic", "Show Text")
            };
            self.visibility_button.set_icon_name(icon);
            self.visibility_button.set_tooltip_text(Some(tooltip));
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl HistoryRow {
        #[template_callback]
        fn _on_copy_button_clicked(_emitter: &gtk::Button, page: &super::HistoryRow) {
            crate::handler_called(page, "_on_copy_button_clicked");
        }

        #[template_callback]
        fn _on_delete_button_clicked(_emitter: &gtk::Button, page: &super::HistoryRow) {
            crate::handler_called(page, "_on_delete_button_clicked");
        }
    }

    #[glib::derived_properties]
    impl ObjectImpl for HistoryRow {}
    impl WidgetImpl for HistoryRow {}
    impl ListBoxRowImpl for HistoryRow {}
    impl PreferencesRowImpl for HistoryRow {}
    impl ActionRowImpl for HistoryRow {}
}

glib::wrapper! {
    pub struct HistoryRow(ObjectSubclass<imp::HistoryRow>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Actionable;
}
