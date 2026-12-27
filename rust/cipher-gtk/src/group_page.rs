// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/group_page.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::Uuid;
use gtk::glib;

use crate::unlocked_database::UnlockedDatabase;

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

        pub database: glib::WeakRef<UnlockedDatabase>,
        pub id: std::cell::Cell<Option<Uuid>>,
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
            crate::record_call(page, "on_notes_detach_button_clicked");
            if let Some(database) = page.imp().database.upgrade() {
                database.start_lock_timer();
                crate::widgets::notes_dialog::NotesDialog::new(
                    &database,
                    &page.imp().notes_text_view.buffer(),
                )
                .present(Some(page));
            }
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

impl GroupPage {
    pub fn id(&self) -> Option<Uuid> {
        self.imp().id.get()
    }

    pub fn new(database: &UnlockedDatabase, id: Uuid) -> Self {
        let page: Self = glib::Object::new();
        let imp = page.imp();
        imp.database.set(Some(database));
        imp.id.set(Some(id));
        let snapshot = database.snapshot();
        let Some(item) = snapshot.get(id) else {
            return page;
        };
        let parent = item
            .parent
            .and_then(|parent| snapshot.get(parent))
            .filter(|parent| parent.parent.is_some())
            .map(|parent| parent.title.clone());
        let title = move |name: &str| match &parent {
            Some(parent) => format!("{parent}  \u{27e9} {name}"),
            None => name.to_owned(),
        };
        imp._window_title.set_title(&title(&item.title));
        imp.title_entry_row.set_text(&item.title);
        imp.notes_text_view.buffer().set_text(&item.notes);

        let weak = page.downgrade();
        imp.title_entry_row.connect_changed(move |row| {
            let Some(page) = weak.upgrade() else {
                return;
            };
            page.imp()._window_title.set_title(&title(&row.text()));
            if let Some(database) = page.imp().database.upgrade() {
                let text = row.text().to_string();
                database.apply(move |safe| safe.set_name(id, &text));
            }
        });
        let weak = page.downgrade();
        imp.notes_text_view.buffer().connect_changed(move |buffer| {
            if let Some(database) = weak
                .upgrade()
                .and_then(|page| page.imp().database.upgrade())
            {
                let text = buffer
                    .text(&buffer.start_iter(), &buffer.end_iter(), false)
                    .to_string();
                database.apply(move |safe| safe.set_notes(id, &text));
            }
        });
        page
    }
}
