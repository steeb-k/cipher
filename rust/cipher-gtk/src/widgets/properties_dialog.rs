// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/properties_dialog.py`. Of what is open, or else of the
//! group being browsed.
use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::Uuid;
use gtk::glib;

use crate::unlocked_database::UnlockedDatabase;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/properties_dialog.ui")]
    pub struct PropertiesDialog {
        #[template_child]
        pub _accessed_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub _created_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub _modified_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub _uuid_row: TemplateChild<adw::ActionRow>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PropertiesDialog {
        const NAME: &'static str = "PropertiesDialog";
        type Type = super::PropertiesDialog;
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
    impl PropertiesDialog {}

    impl ObjectImpl for PropertiesDialog {}
    impl WidgetImpl for PropertiesDialog {}
    impl AdwDialogImpl for PropertiesDialog {}
}

glib::wrapper! {
    pub struct PropertiesDialog(ObjectSubclass<imp::PropertiesDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl PropertiesDialog {
    pub fn new(database: &UnlockedDatabase, id: Uuid) -> Self {
        let dialog: Self = glib::Object::new();
        dialog
            .imp()
            ._uuid_row
            .set_subtitle(&id.hex().to_uppercase());
        let times = database.session().read(move |safe| {
            let entry = safe
                .entry(id)
                .map(|entry| [entry.accessed(), entry.modified(), entry.created()]);
            entry.or_else(|| {
                safe.group(id)
                    .map(|group| [group.accessed(), group.modified(), group.created()])
            })
        });
        let weak = dialog.downgrade();
        glib::spawn_future_local(async move {
            let (Some(Some(times)), Some(dialog)) = (times.await, weak.upgrade()) else {
                return;
            };
            let imp = dialog.imp();
            let rows = [&imp._accessed_row, &imp._modified_row, &imp._created_row];
            for (row, time) in rows.into_iter().zip(times) {
                let text = time
                    .and_then(|time| glib::DateTime::from_unix_local(time.unix()).ok())
                    .and_then(|time| time.format("%e %b %Y\u{2002}%R").ok());
                row.set_subtitle(text.as_deref().unwrap_or_default().trim_start());
            }
        });
        dialog
    }
}
