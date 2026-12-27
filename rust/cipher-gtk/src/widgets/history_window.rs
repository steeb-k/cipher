// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/history_window.py`. Newest first.
use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::Uuid;
use gtk::glib;

use crate::unlocked_database::UnlockedDatabase;
use crate::widgets::history_row::HistoryRow;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/history_window.ui")]
    pub struct HistoryWindow {
        #[template_child]
        pub listbox: TemplateChild<gtk::ListBox>,

        pub database: glib::WeakRef<UnlockedDatabase>,
        pub id: std::cell::Cell<Option<Uuid>>,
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

impl HistoryWindow {
    pub fn new(database: &UnlockedDatabase, id: Uuid) -> Self {
        let window: Self = glib::Object::new();
        window.imp().database.set(Some(database));
        window.imp().id.set(Some(id));
        window.fill();
        window
    }

    fn context(&self) -> Option<(UnlockedDatabase, Uuid)> {
        let database = self.imp().database.upgrade()?;
        let id = self.imp().id.get()?;
        database.is_live().then_some((database, id))
    }

    /// Reads the versions; closes if there are none left.
    fn fill(&self) {
        let Some((database, id)) = self.context() else {
            return;
        };
        let versions = database.session().versions(id);
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (Some(versions), Some(window)) = (versions.await, weak.upgrade()) else {
                return;
            };
            let listbox = &window.imp().listbox;
            listbox.remove_all();
            if versions.is_empty() {
                window.close();
                return;
            }
            for version in versions.iter().rev() {
                listbox.append(&HistoryRow::new(version));
            }
        });
    }

    pub(crate) fn copy(&self, password: &str) {
        if let Some((database, _)) = self.context() {
            database.send_to_clipboard(password, "");
        }
    }

    pub(crate) fn delete(&self, index: usize) {
        if let Some((database, id)) = self.context() {
            database.apply(move |safe| safe.delete_history(id, index));
            self.fill();
        }
    }
}
