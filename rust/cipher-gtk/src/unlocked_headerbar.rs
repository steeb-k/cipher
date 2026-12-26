// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/unlocked_headerbar.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/unlocked_headerbar.ui")]
    pub struct UnlockedHeaderBar {
        #[template_child]
        pub _go_back_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _selection_button: TemplateChild<gtk::Button>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for UnlockedHeaderBar {
        const NAME: &'static str = "UnlockedHeaderBar";
        type Type = super::UnlockedHeaderBar;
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
    impl UnlockedHeaderBar {
        #[template_callback]
        fn _on_selection_button_clicked(_emitter: &gtk::Button, page: &super::UnlockedHeaderBar) {
            crate::handler_called(page, "_on_selection_button_clicked");
        }
    }

    impl ObjectImpl for UnlockedHeaderBar {}
    impl WidgetImpl for UnlockedHeaderBar {}
    impl BinImpl for UnlockedHeaderBar {}
}

glib::wrapper! {
    pub struct UnlockedHeaderBar(ObjectSubclass<imp::UnlockedHeaderBar>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
