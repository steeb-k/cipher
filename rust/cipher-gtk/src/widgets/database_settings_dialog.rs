// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/database_settings_dialog.py`. The check for breached
//! passwords needs an HTTP client, which is not a dependency yet.
use std::path::Path;

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::{ChangeError, Kdf, OuterCipher, Strength, Uuid};
use gettextrs::gettext;
use gtk::glib;

use crate::provider::file_provider::KeyfileRow;
use crate::safe::KeyChange;
use crate::unlocked_database::UnlockedDatabase;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/database_settings_dialog.ui")]
    pub struct DatabaseSettingsDialog {
        #[template_child]
        pub auth_apply_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub level_bar: TemplateChild<crate::widgets::password_level_bar::PasswordLevelBar>,
        #[template_child]
        pub encryption_algorithm_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub date_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub derivation_algorithm_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub n_entries_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub n_groups_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub n_passwords_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub name_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub description_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub default_username_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub path_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub size_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub version_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub current_password_entry: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub provider_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub unique_passwords_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub reused_passwords_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub weak_password_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub hibp_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub hibp_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub hibp_spinner: TemplateChild<adw::Spinner>,
        #[template_child]
        pub hibp_refresh_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub confirm_password_entry: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub new_password_entry: TemplateChild<adw::PasswordEntryRow>,

        pub database: glib::WeakRef<UnlockedDatabase>,
        pub keyfile: std::cell::OnceCell<KeyfileRow>,
        /// Whether what is in the current password row is the password.
        pub current_matches: std::cell::Cell<bool>,
        pub applying: std::cell::Cell<bool>,
        /// Whether the safe has a password, once that is known.
        pub has_password: std::cell::Cell<Option<bool>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for DatabaseSettingsDialog {
        const NAME: &'static str = "DatabaseSettingsDialog";
        type Type = super::DatabaseSettingsDialog;
        type ParentType = adw::PreferencesDialog;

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
    impl DatabaseSettingsDialog {
        #[template_callback]
        fn on_password_entry_changed(
            emitter: &adw::PasswordEntryRow,
            page: &super::DatabaseSettingsDialog,
        ) {
            crate::record_call(page, "on_password_entry_changed");
            page.on_password_changed(emitter);
        }

        #[template_callback]
        fn on_password_generated(
            _emitter: &crate::password_generator_popover::PasswordGeneratorPopover,
            password: &str,
            page: &super::DatabaseSettingsDialog,
        ) {
            crate::record_call(page, "on_password_generated");
            page.imp().confirm_password_entry.set_text(password);
            page.imp().new_password_entry.set_text(password);
        }

        #[template_callback]
        fn on_auth_apply_button_clicked(
            _emitter: &gtk::Button,
            page: &super::DatabaseSettingsDialog,
        ) {
            crate::record_call(page, "on_auth_apply_button_clicked");
            page.apply_credentials();
        }

        #[template_callback]
        fn on_default_username_changed(row: &adw::EntryRow, page: &super::DatabaseSettingsDialog) {
            crate::record_call(page, "on_default_username_changed");
            if let Some(database) = page.database() {
                let name = row.text().to_string();
                // Filling the row is not a change.
                if database.snapshot().default_username != name {
                    database.apply(move |safe| {
                        safe.set_default_username(&name);
                        Ok(())
                    });
                }
            }
        }

        #[template_callback]
        fn on_hibp_refresh_clicked(_emitter: &gtk::Button, page: &super::DatabaseSettingsDialog) {
            crate::record_call(page, "on_hibp_refresh_clicked");
            let imp = page.imp();
            imp.hibp_stack.set_visible(false);
            let row = adw::ActionRow::builder()
                .title("Checking for breaches is not available yet")
                .build();
            imp.hibp_group.add(&row);
        }
    }

    impl ObjectImpl for DatabaseSettingsDialog {
        fn constructed(&self) {
            self.parent_constructed();
            // TODO smart card and YubiKey rows.
            let keyfile = KeyfileRow::for_creating();
            self.provider_group.add(keyfile.widget());
            self.keyfile
                .set(keyfile)
                .unwrap_or_else(|_| unreachable!("constructed once"));
            self.hibp_stack.set_visible_child_name("button");
        }
    }
    impl WidgetImpl for DatabaseSettingsDialog {}
    impl AdwDialogImpl for DatabaseSettingsDialog {}
    impl PreferencesDialogImpl for DatabaseSettingsDialog {}
}

glib::wrapper! {
    pub struct DatabaseSettingsDialog(ObjectSubclass<imp::DatabaseSettingsDialog>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// `get_host_path`: where the file is for the user, not where Flatpak shows it.
fn shown_path(path: &Path) -> String {
    let host = gtk::gio::prelude::FileExt::query_info(
        &gtk::gio::File::for_path(path),
        "xattr::document-portal.host-path",
        gtk::gio::FileQueryInfoFlags::NONE,
        gtk::gio::Cancellable::NONE,
    )
    .ok()
    .and_then(|info| info.attribute_as_string("xattr::document-portal.host-path"))
    .map(|path| std::path::PathBuf::from(path.as_str()));
    let path = host.unwrap_or_else(|| path.to_owned());
    match path.strip_prefix(glib::home_dir()) {
        Ok(relative) => format!("~/{}", relative.display()),
        Err(_) => path.display().to_string(),
    }
}

impl DatabaseSettingsDialog {
    pub fn new(database: &UnlockedDatabase) -> Self {
        let dialog: Self = glib::Object::new();
        dialog.imp().database.set(Some(database));
        dialog.fill(database);
        dialog
    }

    fn database(&self) -> Option<UnlockedDatabase> {
        self.imp()
            .database
            .upgrade()
            .filter(UnlockedDatabase::is_live)
    }

    pub fn keyfile(&self) -> Option<KeyfileRow> {
        self.imp().keyfile.get().cloned()
    }

    fn fill(&self, database: &UnlockedDatabase) {
        let imp = self.imp();
        let snapshot = database.snapshot();
        imp.name_row.set_text(&snapshot.name);
        imp.description_row.set_text(&snapshot.description);
        imp.default_username_row
            .set_text(&snapshot.default_username);

        let weak = self.downgrade();
        imp.name_row.connect_changed(move |row| {
            if let Some(database) = weak.upgrade().and_then(|dialog| dialog.database()) {
                let name = row.text().to_string();
                database.apply(move |safe| {
                    safe.set_database_name(&name);
                    Ok(())
                });
            }
        });
        let weak = self.downgrade();
        imp.description_row.connect_changed(move |row| {
            if let Some(database) = weak.upgrade().and_then(|dialog| dialog.database()) {
                let text = row.text().to_string();
                database.apply(move |safe| {
                    safe.set_description(&text);
                    Ok(())
                });
            }
        });

        imp.path_row
            .set_subtitle(&glib::markup_escape_text(&shown_path(
                &database.session().path(),
            )));
        self.fill_statistics(database);
        self.fill_details(database);
        self.fill_audit(database);
    }

    fn fill_statistics(&self, database: &UnlockedDatabase) {
        let imp = self.imp();
        let snapshot = database.snapshot();
        imp.n_entries_row
            .set_subtitle(&snapshot.entries().count().to_string());
        imp.n_groups_row
            .set_subtitle(&snapshot.groups().count().to_string());
        imp.n_passwords_row.set_subtitle(
            &snapshot
                .entries()
                .filter(|entry| entry.has_password)
                .count()
                .to_string(),
        );
    }

    fn fill_details(&self, database: &UnlockedDatabase) {
        let details = database.session().details();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (Some(details), Some(dialog)) = (details.await, weak.upgrade()) else {
                return;
            };
            let imp = dialog.imp();
            if let Some(keyfile) = dialog.keyfile() {
                keyfile.set_current(details.has_key);
            }
            imp.has_password.set(Some(details.has_password));
            // An empty row can be right, too.
            dialog.check_current();
            imp.version_row.set_subtitle(&format!(
                "{}.{}",
                details.version.major, details.version.minor
            ));
            if let Some(size) = details.size {
                imp.size_row.set_subtitle(&glib::format_size(size));
            }
            if let Some(changed) = details
                .changed
                .and_then(|time| glib::DateTime::from_unix_local(time).ok())
                .and_then(|time| time.format("%e %b %Y\u{2002}%R").ok())
            {
                imp.date_row.set_subtitle(changed.trim_start());
            }
            imp.encryption_algorithm_row
                .set_subtitle(&gettext(match details.cipher {
                    // NOTE: AES is a proper name
                    Some(OuterCipher::Aes256) => "AES 256-bit",
                    // NOTE: ChaCha20 is a proper name
                    Some(OuterCipher::ChaCha20) => "ChaCha20 256-bit",
                    // NOTE: Twofish is a proper name
                    Some(OuterCipher::Twofish) => "Twofish 256-bit",
                    #[allow(unreachable_patterns)]
                    _ => "Unknown",
                }));
            imp.derivation_algorithm_row
                .set_subtitle(&gettext(match details.kdf {
                    // NOTE: Argon2 is a proper name
                    Some(Kdf::Argon2 { id: false, .. }) => "Argon2",
                    // NOTE: Argon2id is a proper name
                    Some(Kdf::Argon2 { id: true, .. }) => "Argon2id",
                    // NOTE: AES-KDF is a proper name
                    Some(Kdf::Aes { .. }) => "AES-KDF",
                    #[allow(unreachable_patterns)]
                    _ => "Unknown",
                }));
        });
    }

    fn fill_audit(&self, database: &UnlockedDatabase) {
        let audit = database.session().audit();
        let snapshot = database.snapshot();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (Some(audit), Some(dialog)) = (audit.await, weak.upgrade()) else {
                return;
            };
            let imp = dialog.imp();
            imp.unique_passwords_row
                .set_subtitle(&audit.unique.to_string());
            imp.reused_passwords_row
                .set_subtitle(&audit.reused.len().to_string());
            for (id, strength) in &audit.weak {
                imp.weak_password_group
                    .add(&weak_row(&snapshot, *id, *strength));
            }
            if audit.weak.is_empty() {
                let row = adw::ActionRow::builder()
                    .title(gettext("No weak passwords found"))
                    .build();
                imp.weak_password_group.add(&row);
            }
        });
    }

    fn on_password_changed(&self, emitter: &adw::PasswordEntryRow) {
        let imp = self.imp();
        let Some(database) = self.database() else {
            return;
        };
        database.start_lock_timer();
        if imp.new_password_entry.text() == imp.confirm_password_entry.text() {
            imp.new_password_entry.remove_css_class("error");
            imp.confirm_password_entry.remove_css_class("error");
        } else {
            imp.new_password_entry.add_css_class("error");
            imp.confirm_password_entry.add_css_class("error");
        }
        if *emitter != *imp.current_password_entry {
            self.update_apply_button();
            return;
        }
        self.check_current();
    }

    /// Only the thread that holds the safe knows its password.
    fn check_current(&self) {
        let imp = self.imp();
        let Some(database) = self.database() else {
            return;
        };
        imp.current_matches.set(false);
        self.update_apply_button();
        let typed = zeroize::Zeroizing::new(imp.current_password_entry.text().to_string());
        let matches = database.session().check_password(typed.clone());
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (Some(matches), Some(dialog)) = (matches.await, weak.upgrade()) else {
                return;
            };
            if dialog.imp().current_password_entry.text().as_str() == typed.as_str() {
                dialog.imp().current_matches.set(matches);
                dialog.update_apply_button();
            }
        });
    }

    fn update_apply_button(&self) {
        let imp = self.imp();
        imp.auth_apply_button.set_sensitive(
            !imp.applying.get()
                && imp.has_password.get().is_some()
                && imp.current_matches.get()
                && imp.new_password_entry.text() == imp.confirm_password_entry.text(),
        );
    }

    /// Changes what was entered and nothing else. Python replaces the whole key:
    /// a key file that is not chosen again is dropped, and an empty new
    /// password replaces the old one.
    fn apply_credentials(&self) {
        let imp = self.imp();
        if !imp.auth_apply_button.is_sensitive() || !imp.current_matches.get() {
            return;
        }
        imp.applying.set(true);
        self.update_apply_button();
        let dialog = self.clone();
        glib::spawn_future_local(async move {
            dialog.change_credentials().await;
            dialog.imp().applying.set(false);
            dialog.update_apply_button();
        });
    }

    fn could_not_apply(&self) {
        self.add_toast(adw::Toast::new(&gettext("Could not apply changes")));
    }

    async fn change_credentials(&self) {
        let imp = self.imp();
        let Some(keyfile) = self.keyfile() else {
            return;
        };
        if !keyfile.settled().await {
            self.could_not_apply();
            return;
        }
        let new = zeroize::Zeroizing::new(imp.new_password_entry.text().to_string());
        if new.as_str() != imp.confirm_password_entry.text().as_str() {
            return;
        }
        let composition = keyfile.change();
        let keeps_a_key = match &composition {
            KeyChange::Set(bytes) => !bytes.is_empty(),
            KeyChange::Keep => keyfile.has_current(),
            KeyChange::Remove => false,
        };
        let has_password = imp.has_password.get() == Some(true);
        let password = if !new.is_empty() {
            KeyChange::Set(new)
        } else if has_password && keeps_a_key {
            // Left empty by oversight, or to go without a password?
            match self.ask_about_password(!composition.is_keep()).await {
                Some(change) => change,
                None => return,
            }
        } else {
            KeyChange::Keep
        };
        // Nothing to do, or nothing would be left to protect the safe.
        if password.is_keep() && (composition.is_keep() || !(has_password || keeps_a_key)) {
            imp.new_password_entry.add_css_class("error");
            imp.confirm_password_entry.add_css_class("error");
            self.could_not_apply();
            return;
        }
        // The safe may have been locked while the question was open.
        let Some(database) = self.database() else {
            return;
        };
        imp.auth_apply_button.set_child(Some(&adw::Spinner::new()));
        let result = database
            .session()
            .change_credentials(password, composition)
            .await;
        imp.auth_apply_button.set_child(gtk::Widget::NONE);
        imp.auth_apply_button.set_label(&gettext("_Apply Changes"));
        imp.auth_apply_button.set_use_underline(true);
        match result {
            Some(Ok(()) | Err(ChangeError::ChangedButUnsaved(_))) => {
                self.add_toast(adw::Toast::new(&gettext("Changes Applied")));
                imp.current_password_entry.set_text("");
                imp.new_password_entry.set_text("");
                imp.confirm_password_entry.set_text("");
                imp.has_password.set(None);
                self.fill_details(&database);
            }
            other => {
                if let Some(Err(err)) = other {
                    log::error!("Could not set credentials: {err}");
                }
                self.could_not_apply();
            }
        }
    }

    /// `None` to leave everything as it is.
    async fn ask_about_password(
        &self,
        can_keep: bool,
    ) -> Option<KeyChange<zeroize::Zeroizing<String>>> {
        let question = adw::AlertDialog::new(
            Some(&gettext("Remove the Password?")),
            Some(&gettext(
                "No new password was entered. Without a password, anyone who has the keyfile can open this safe.",
            )),
        );
        question.add_response("cancel", &gettext("_Cancel"));
        question.add_response("remove", &gettext("_Remove Password"));
        question.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
        if can_keep {
            question.add_response("keep", &gettext("_Keep Password"));
        }
        question.set_default_response(Some(if can_keep { "keep" } else { "cancel" }));
        question.set_close_response("cancel");
        match question.choose_future(Some(self)).await.as_str() {
            "remove" => Some(KeyChange::Remove),
            "keep" => Some(KeyChange::Keep),
            _ => None,
        }
    }
}

fn weak_row(snapshot: &crate::safe::Snapshot, id: Uuid, strength: Strength) -> adw::ActionRow {
    let row = adw::ActionRow::builder().use_markup(false).build();
    if let Some(item) = snapshot.get(id) {
        row.set_title(&item.title);
        row.set_subtitle(&item.username);
    }
    let score = gtk::Label::new(Some(&if strength == Strength::Insecure {
        gettext("Insecure")
    } else {
        gettext("Weak")
    }));
    row.add_suffix(&score);
    row
}
