// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/history_window.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/history_window.ui")]
    pub struct HistoryWindow {
        #[template_child]
        pub listbox: TemplateChild<gtk::ListBox>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for HistoryWindow {
        const NAME: &'static str = "HistoryWindow";
        type Type = super::HistoryWindow;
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
    impl HistoryWindow {}

    impl ObjectImpl for HistoryWindow {}
    impl WidgetImpl for HistoryWindow {}
    impl AdwDialogImpl for HistoryWindow {}
}

glib::wrapper! {
    pub struct HistoryWindow(ObjectSubclass<imp::HistoryWindow>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}
