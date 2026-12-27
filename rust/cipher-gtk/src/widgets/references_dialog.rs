// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/references_dialog.py`. References to the open entry.
use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::Uuid;
use gtk::{gio, glib};

use crate::unlocked_database::UnlockedDatabase;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/references_dialog.ui")]
    pub struct ReferencesDialog {
        #[template_child]
        pub _codes_popover: TemplateChild<gtk::Popover>,
        #[template_child]
        pub _property_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub _property_popover_button: TemplateChild<gtk::MenuButton>,
        #[template_child]
        pub _reference_entry: TemplateChild<gtk::Entry>,
        #[template_child]
        pub _uuid_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub _uuid_popover: TemplateChild<gtk::Popover>,

        pub database: glib::WeakRef<UnlockedDatabase>,
        pub id: std::cell::Cell<Option<Uuid>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ReferencesDialog {
        const NAME: &'static str = "ReferencesDialog";
        type Type = super::ReferencesDialog;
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
    impl ReferencesDialog {
        #[template_callback]
        fn _open_codes_popover(
            _emitter: &gtk::GestureClick,
            _n_press: i32,
            _x: f64,
            _y: f64,
            page: &super::ReferencesDialog,
        ) {
            crate::record_call(page, "_open_codes_popover");
            if page.is_mapped() {
                page.imp()._uuid_popover.popdown();
                page.imp()._codes_popover.popup();
            }
        }

        #[template_callback]
        fn _open_uuid_popover(
            _emitter: &gtk::GestureClick,
            _n_press: i32,
            _x: f64,
            _y: f64,
            page: &super::ReferencesDialog,
        ) {
            crate::record_call(page, "_open_uuid_popover");
            if page.is_mapped() {
                page.imp()._codes_popover.popdown();
                page.imp()._uuid_popover.popup();
            }
        }

        #[template_callback]
        fn _on_copy_secondary_button_clicked(
            _emitter: &gtk::Entry,
            _position: gtk::EntryIconPosition,
            page: &super::ReferencesDialog,
        ) {
            crate::record_call(page, "_on_copy_secondary_button_clicked");
            if let Some(database) = page.imp().database.upgrade() {
                database.send_to_clipboard(&page.imp()._reference_entry.text(), "");
            }
        }
    }

    impl ObjectImpl for ReferencesDialog {
        fn constructed(&self) {
            self.parent_constructed();
            // Both popovers are declared outside the template and have no
            // parent until one is assigned here.
            self._codes_popover.set_parent(&*self._property_label);
            self._uuid_popover.set_parent(&*self._uuid_label);
        }

        fn dispose(&self) {
            self._codes_popover.unparent();
            self._uuid_popover.unparent();
        }
    }
    impl WidgetImpl for ReferencesDialog {}
    impl AdwDialogImpl for ReferencesDialog {}
}

glib::wrapper! {
    pub struct ReferencesDialog(ObjectSubclass<imp::ReferencesDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl ReferencesDialog {
    pub fn new(database: &UnlockedDatabase, id: Uuid) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.imp().database.set(Some(database));
        dialog.imp().id.set(Some(id));

        let group = gio::SimpleActionGroup::new();
        for property in ['U', 'N', 'A', 'P', 'T'] {
            let action = gio::SimpleAction::new(&property.to_string(), None);
            let weak = dialog.downgrade();
            action.connect_activate(move |_, _| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.show_reference(property);
                }
            });
            group.add_action(&action);
        }
        dialog.insert_action_group("reference", Some(&group));
        dialog.show_reference('P');
        dialog
    }

    fn show_reference(&self, property: char) {
        let imp = self.imp();
        let Some(id) = imp.id.get() else {
            return;
        };
        imp._property_popover_button
            .set_label(&property.to_string());
        imp._reference_entry
            .set_text(&cipher_core::Safe::reference(id, property));
    }
}
