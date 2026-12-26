// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/widgets/error_revealer.py`: template bindings only, no behavior.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;
use std::time::Duration;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/error_revealer.ui")]
    #[properties(wrapper_type = super::ErrorRevealer)]
    pub struct ErrorRevealer {
        #[property(name = "label", get, set)]
        pub label: std::cell::RefCell<String>,
        pub source_id: std::cell::RefCell<Option<glib::SourceId>>,
        #[template_child]
        pub _revealer: TemplateChild<gtk::Revealer>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ErrorRevealer {
        const NAME: &'static str = "ErrorRevealer";
        type Type = super::ErrorRevealer;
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
    impl ErrorRevealer {}

    #[glib::derived_properties]
    impl ObjectImpl for ErrorRevealer {
        fn dispose(&self) {
            if let Some(id) = self.source_id.take() {
                id.remove();
            }
        }
    }
    impl WidgetImpl for ErrorRevealer {}
    impl BinImpl for ErrorRevealer {}
}

glib::wrapper! {
    pub struct ErrorRevealer(ObjectSubclass<imp::ErrorRevealer>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl ErrorRevealer {
    /// Shows or hides the message. A shown message hides itself again.
    pub fn reveal(&self, reveal: bool, label: Option<&str>) {
        let imp = self.imp();
        if let Some(id) = imp.source_id.take() {
            id.remove();
        }
        if reveal {
            if let Some(label) = label {
                self.set_label(label);
            }
            let page = self.downgrade();
            let id = glib::timeout_add_local_once(Duration::from_secs(3), move || {
                if let Some(page) = page.upgrade() {
                    // The source is finished, so it must not be removed again.
                    page.imp().source_id.take();
                    page.imp()._revealer.set_reveal_child(false);
                }
            });
            imp.source_id.replace(Some(id));
        }
        imp._revealer.set_reveal_child(reveal);
    }
}
