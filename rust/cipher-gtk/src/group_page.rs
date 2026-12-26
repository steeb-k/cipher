// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/group_page.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/group_page.ui")]
    pub struct GroupPage {
        #[template_child]
        pub title_entry_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub notes_text_view: TemplateChild<gtk::TextView>,
        #[template_child]
        pub _window_title: TemplateChild<adw::WindowTitle>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for GroupPage {
        const NAME: &'static str = "GroupPage";
        type Type = super::GroupPage;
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
    impl GroupPage {
        #[template_callback]
        fn on_notes_detach_button_clicked(_emitter: &gtk::Button, page: &super::GroupPage) {
            crate::handler_called(page, "on_notes_detach_button_clicked");
        }
    }

    impl ObjectImpl for GroupPage {}
    impl WidgetImpl for GroupPage {}
    impl BinImpl for GroupPage {}
}

glib::wrapper! {
    pub struct GroupPage(ObjectSubclass<imp::GroupPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
