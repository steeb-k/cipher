// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/add_attribute_dialog.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::entry_page::EntryPage;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/add_attribute_dialog.ui")]
    pub struct AddAttributeDialog {
        #[template_child]
        pub _key_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub _protected_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub _value_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub _toast_overlay: TemplateChild<adw::ToastOverlay>,
        pub page: glib::WeakRef<EntryPage>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AddAttributeDialog {
        const NAME: &'static str = "AddAttributeDialog";
        type Type = super::AddAttributeDialog;
        type ParentType = adw::Dialog;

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
    impl AddAttributeDialog {
        #[template_callback]
        fn _on_add_button_clicked(_emitter: &gtk::Button, page: &super::AddAttributeDialog) {
            crate::record_call(page, "_on_add_button_clicked");
            page.add();
        }
    }

    impl ObjectImpl for AddAttributeDialog {}
    impl WidgetImpl for AddAttributeDialog {}
    impl AdwDialogImpl for AddAttributeDialog {}
}

glib::wrapper! {
    pub struct AddAttributeDialog(ObjectSubclass<imp::AddAttributeDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl AddAttributeDialog {
    pub fn new(page: &EntryPage) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.imp().page.set(Some(page));
        dialog
    }

    fn add(&self) {
        let imp = self.imp();
        let Some(page) = imp.page.upgrade() else {
            return;
        };
        let key = imp._key_entry.text();
        let refuse = |message: Option<&str>| {
            imp._key_entry.add_css_class("error");
            if let Some(message) = message {
                imp._toast_overlay
                    .add_toast(adw::Toast::new(&gettext(message)));
            }
        };
        if key.is_empty() {
            return refuse(None);
        }
        // The standard fields' names are taken as well.
        if page.has_attribute(&key) || cipher_core::RESERVED_KEYS.contains(&key.as_str()) {
            return refuse(Some("Attribute key already exists"));
        }
        let protected = imp._protected_switch.is_active();
        page.set_attribute(&key, &imp._value_entry.text(), protected);
        if let Some((database, _)) = page.context() {
            database.reload_page();
        }
        self.close();
    }
}
