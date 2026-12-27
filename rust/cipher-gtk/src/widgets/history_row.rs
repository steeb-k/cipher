// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/history_row.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::widgets::history_window::HistoryWindow;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/history_row.ui")]
    #[properties(wrapper_type = super::HistoryRow)]
    pub struct HistoryRow {
        #[property(name = "reveal", get, set = Self::set_reveal)]
        pub reveal: std::cell::Cell<bool>,
        #[template_child]
        pub visibility_button: TemplateChild<gtk::Button>,

        pub password: std::cell::RefCell<zeroize::Zeroizing<String>>,
        /// Among the earlier versions, oldest first.
        pub index: std::cell::Cell<usize>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for HistoryRow {
        const NAME: &'static str = "HistoryRow";
        type Type = super::HistoryRow;
        type ParentType = adw::ActionRow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
            klass.install_property_action("historyrow.reveal", "reveal");
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl HistoryRow {
        fn set_reveal(&self, reveal: bool) {
            self.reveal.set(reveal);
            let (icon, tooltip) = if reveal {
                ("eye-not-looking-symbolic", "Hide Text")
            } else {
                ("eye-open-negative-filled-symbolic", "Show Text")
            };
            self.visibility_button.set_icon_name(icon);
            self.visibility_button
                .set_tooltip_text(Some(&gettext(tooltip)));
            self.obj().show_password();
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl HistoryRow {
        #[template_callback]
        fn _on_copy_button_clicked(_emitter: &gtk::Button, page: &super::HistoryRow) {
            crate::record_call(page, "_on_copy_button_clicked");
            if let Some(window) = page.history() {
                window.copy(&page.imp().password.borrow());
            }
        }

        #[template_callback]
        fn _on_delete_button_clicked(_emitter: &gtk::Button, page: &super::HistoryRow) {
            crate::record_call(page, "_on_delete_button_clicked");
            if let Some(window) = page.history() {
                window.delete(page.imp().index.get());
            }
        }
    }

    #[glib::derived_properties]
    impl ObjectImpl for HistoryRow {}
    impl WidgetImpl for HistoryRow {}
    impl ListBoxRowImpl for HistoryRow {}
    impl PreferencesRowImpl for HistoryRow {}
    impl ActionRowImpl for HistoryRow {}
}

glib::wrapper! {
    pub struct HistoryRow(ObjectSubclass<imp::HistoryRow>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Actionable;
}

impl HistoryRow {
    pub fn new(version: &crate::safe::Version) -> Self {
        let row: Self = glib::Object::new();
        let imp = row.imp();
        imp.password.replace(version.password.clone());
        imp.index.set(version.index);
        let modified = version
            .modified
            .and_then(|time| glib::DateTime::from_unix_local(time).ok())
            .and_then(|time| time.format("%e %b %Y\u{2002}%R").ok());
        row.set_subtitle(modified.as_deref().unwrap_or_default().trim_start());
        row.set_reveal(false);
        row.show_password();
        row
    }

    fn show_password(&self) {
        let password = self.imp().password.borrow();
        let title = if self.reveal() {
            glib::markup_escape_text(&password).to_string()
        } else {
            "\u{2022}".repeat(password.chars().count())
        };
        self.set_title(&title);
    }

    fn history(&self) -> Option<HistoryWindow> {
        self.ancestor(HistoryWindow::static_type()).and_downcast()
    }
}
