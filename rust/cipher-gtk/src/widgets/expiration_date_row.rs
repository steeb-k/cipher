// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/expiration_date_row.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::entry_page::EntryPage;
use crate::safe::Item;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/expiration_date_row.ui")]
    pub struct ExpirationDateRow {
        #[template_child]
        pub action_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub calendar: TemplateChild<gtk::Calendar>,
        #[template_child]
        pub popover: TemplateChild<gtk::Popover>,
        #[template_child]
        pub remove_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub popover_edit_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub list_box: TemplateChild<gtk::ListBox>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ExpirationDateRow {
        const NAME: &'static str = "ExpirationDateRow";
        type Type = super::ExpirationDateRow;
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
    impl ExpirationDateRow {
        // The popover that holds this button is declared outside the template,
        // but GtkBuilder looks its handler up in this class as well.
        #[template_callback]
        fn on_edit_button_clicked(_emitter: &gtk::Button, page: &super::ExpirationDateRow) {
            crate::record_call(page, "on_edit_button_clicked");
            page.set_date();
        }

        #[template_callback]
        fn on_remove_button_clicked(_emitter: &gtk::Button, page: &super::ExpirationDateRow) {
            crate::record_call(page, "on_remove_button_clicked");
            page.remove_date();
        }
    }

    impl ObjectImpl for ExpirationDateRow {
        fn constructed(&self) {
            self.parent_constructed();
            self.remove_button.set_sensitive(false);
        }
    }
    impl WidgetImpl for ExpirationDateRow {}
    impl BinImpl for ExpirationDateRow {}
}

glib::wrapper! {
    pub struct ExpirationDateRow(ObjectSubclass<imp::ExpirationDateRow>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// `utils.format_time` without the hours.
fn format_date(time: &glib::DateTime) -> String {
    time.to_local()
        .and_then(|time| time.format("%e %b %Y"))
        .map(|text| text.trim_start().to_owned())
        .unwrap_or_default()
}

impl ExpirationDateRow {
    fn context(
        &self,
    ) -> Option<(
        crate::unlocked_database::UnlockedDatabase,
        cipher_core::Uuid,
    )> {
        self.ancestor(EntryPage::static_type())
            .and_downcast::<EntryPage>()?
            .context()
    }

    pub fn fill(&self, item: &Item) {
        let imp = self.imp();
        imp.remove_button.set_sensitive(item.expires);
        let date = item
            .expiry
            .filter(|_| item.expires)
            .and_then(|expiry| glib::DateTime::from_unix_utc(expiry).ok());
        let Some(date) = date else {
            return;
        };
        if let Ok(local) = date.to_local() {
            imp.calendar.select_day(&local);
        }
        imp.action_row.set_title(&format_date(&date));
        if item.expired(cipher_core::Time::now().unix()) {
            imp.action_row.set_subtitle(&gettext("Entry expired"));
        }
    }

    pub fn set_date(&self) {
        let imp = self.imp();
        let Some((database, id)) = self.context() else {
            return;
        };
        let date = imp.calendar.date().to_unix();
        database.apply(move |safe| {
            safe.set_expiry_time(id, cipher_core::Time::from_unix(date))?;
            safe.set_expires(id, true)
        });
        if let Ok(time) = glib::DateTime::from_unix_utc(date) {
            imp.action_row.set_title(&format_date(&time));
        }
        let past = date < cipher_core::Time::now().unix();
        imp.action_row.set_subtitle(&if past {
            gettext("Entry expired")
        } else {
            String::new()
        });
        imp.remove_button.set_sensitive(true);
        imp.popover.popdown();
    }

    fn remove_date(&self) {
        let imp = self.imp();
        let Some((database, id)) = self.context() else {
            return;
        };
        imp.action_row
            .set_title(&gettext("Expiration Date not Set"));
        imp.action_row.set_subtitle("");
        if let Ok(now) = glib::DateTime::now_local() {
            imp.calendar.select_day(&now);
        }
        imp.remove_button.set_sensitive(false);
        database.apply(move |safe| safe.set_expires(id, false));
    }
}
