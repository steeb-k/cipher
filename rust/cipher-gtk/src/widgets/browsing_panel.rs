// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/browsing_panel.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/browsing_panel.ui")]
    pub struct BrowsingPanel {
        #[template_child]
        pub _empty_group_box: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub _empty_search_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub _list_view: TemplateChild<gtk::ListView>,
        #[template_child]
        pub _scrolled_window: TemplateChild<gtk::ScrolledWindow>,
        #[template_child]
        pub _stack: TemplateChild<gtk::Stack>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BrowsingPanel {
        const NAME: &'static str = "BrowsingPanel";
        type Type = super::BrowsingPanel;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl BrowsingPanel {}

    impl ObjectImpl for BrowsingPanel {}
    impl WidgetImpl for BrowsingPanel {}
    impl BinImpl for BrowsingPanel {}
}

glib::wrapper! {
    pub struct BrowsingPanel(ObjectSubclass<imp::BrowsingPanel>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
