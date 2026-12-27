// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/notes_dialog.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;
use sourceview5::prelude::*;

use crate::unlocked_database::UnlockedDatabase;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/notes_dialog.ui")]
    pub struct NotesDialog {
        #[template_child]
        pub _search_bar: TemplateChild<gtk::SearchBar>,
        #[template_child]
        pub _search_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub _toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub _value_entry: TemplateChild<sourceview5::View>,

        pub database: glib::WeakRef<UnlockedDatabase>,
        /// Marks what the search finds.
        pub tag: std::cell::OnceCell<gtk::TextTag>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for NotesDialog {
        const NAME: &'static str = "NotesDialog";
        type Type = super::NotesDialog;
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
    impl NotesDialog {
        #[template_callback]
        fn _on_copy_button_clicked(_emitter: &gtk::Button, page: &super::NotesDialog) {
            crate::record_call(page, "_on_copy_button_clicked");
            page.copy();
        }

        #[template_callback]
        fn _on_search_button_toggled(button: &gtk::ToggleButton, page: &super::NotesDialog) {
            crate::record_call(page, "_on_search_button_toggled");
            page.imp()._search_bar.set_search_mode(button.is_active());
        }

        #[template_callback]
        fn _on_search_entry_changed(entry: &gtk::SearchEntry, page: &super::NotesDialog) {
            crate::record_call(page, "_on_search_entry_changed");
            page.search(&entry.text());
        }

        #[template_callback]
        fn _on_search_stopped(_emitter: &gtk::SearchEntry, page: &super::NotesDialog) {
            crate::record_call(page, "_on_search_stopped");
            page.imp()._search_button.set_active(false);
        }
    }

    impl ObjectImpl for NotesDialog {}
    impl WidgetImpl for NotesDialog {}
    impl AdwDialogImpl for NotesDialog {}
}

glib::wrapper! {
    pub struct NotesDialog(ObjectSubclass<imp::NotesDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl NotesDialog {
    /// Edits the same text as `notes`, the page's buffer.
    pub fn new(database: &UnlockedDatabase, notes: &gtk::TextBuffer) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.imp().database.set(Some(database));
        let buffer = dialog.imp()._value_entry.buffer();
        notes
            .bind_property("text", &buffer, "text")
            .bidirectional()
            .sync_create()
            .build();
        if let Ok(buffer) = buffer.downcast::<sourceview5::Buffer>() {
            let scheme = if adw::StyleManager::default().is_dark() {
                "Adwaita-dark"
            } else {
                "Adwaita"
            };
            buffer.set_style_scheme(
                sourceview5::StyleSchemeManager::default()
                    .scheme(scheme)
                    .as_ref(),
            );
        }
        dialog
    }

    fn tag(&self) -> gtk::TextTag {
        self.imp()
            .tag
            .get_or_init(|| {
                let tag = gtk::TextTag::builder()
                    .background_rgba(&gtk::gdk::RGBA::new(0.95, 0.75, 0.1, 0.6))
                    .build();
                self.imp()._value_entry.buffer().tag_table().add(&tag);
                tag
            })
            .clone()
    }

    fn search(&self, keyword: &str) {
        let buffer = self.imp()._value_entry.buffer();
        let tag = self.tag();
        buffer.remove_tag(&tag, &buffer.start_iter(), &buffer.end_iter());
        if keyword.is_empty() {
            return;
        }
        let mut from = buffer.start_iter();
        while let Some((start, end)) =
            from.forward_search(keyword, gtk::TextSearchFlags::CASE_INSENSITIVE, None)
        {
            buffer.apply_tag(&tag, &start, &end);
            from = end;
        }
    }

    /// Copies the selection, or else everything.
    fn copy(&self) {
        let Some(database) = self.imp().database.upgrade() else {
            return;
        };
        let buffer = self.imp()._value_entry.buffer();
        let (message, (start, end)) = match buffer.selection_bounds() {
            Some(bounds) => (gettext("Selection copied"), bounds),
            None => (String::new(), (buffer.start_iter(), buffer.end_iter())),
        };
        crate::safe::UnlockedSafe::send_to_clipboard(
            &database,
            &buffer.text(&start, &end, false),
            &message,
            &self.imp()._toast_overlay,
        );
    }
}
