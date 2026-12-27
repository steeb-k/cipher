// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/entry_page_icon.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/entry_page_icon.ui")]
    pub struct EntryPageIcon {
        #[template_child]
        pub image: TemplateChild<gtk::Image>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for EntryPageIcon {
        const NAME: &'static str = "EntryPageIcon";
        type Type = super::EntryPageIcon;
        type ParentType = gtk::FlowBoxChild;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl EntryPageIcon {}

    impl ObjectImpl for EntryPageIcon {}
    impl WidgetImpl for EntryPageIcon {}
    impl FlowBoxChildImpl for EntryPageIcon {}
}

glib::wrapper! {
    pub struct EntryPageIcon(ObjectSubclass<imp::EntryPageIcon>)
        @extends gtk::FlowBoxChild, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl EntryPageIcon {
    pub fn new(icon_name: &str, number: u32) -> Self {
        let child: Self = glib::Object::new();
        child.imp().image.set_icon_name(Some(icon_name));
        child.set_tooltip_text(Some(icon_name));
        child.set_widget_name(&number.to_string());
        child
    }
}
