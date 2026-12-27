// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/entry_page_tag.py`.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/entry_page_tag.ui")]
    pub struct EntryPageTag {
        #[template_child]
        pub _label: TemplateChild<gtk::Label>,
        #[template_child]
        pub remove_button: TemplateChild<gtk::Button>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for EntryPageTag {
        const NAME: &'static str = "EntryPageTag";
        type Type = super::EntryPageTag;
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
    impl EntryPageTag {}

    impl ObjectImpl for EntryPageTag {}
    impl WidgetImpl for EntryPageTag {}
    impl BinImpl for EntryPageTag {}
}

glib::wrapper! {
    pub struct EntryPageTag(ObjectSubclass<imp::EntryPageTag>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl EntryPageTag {
    pub fn new(name: &str) -> Self {
        let tag: Self = glib::Object::new();
        tag.imp()._label.set_label(name);
        tag
    }
}
