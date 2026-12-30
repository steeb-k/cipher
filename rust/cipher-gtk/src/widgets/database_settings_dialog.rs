// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/database_settings_dialog.py`.
use std::cell::RefCell;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::{BackupKind, ProblemKind};
use cipher_core::{BreachError, ChangeError, Kdf, OuterCipher, Strength, Uuid};
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::config_manager;
use crate::net::BreachRanges;
use crate::provider::file_provider::{KeyfileRow, CONFIG_NAME as FILE_CONFIG};
use crate::provider::pkcs11_provider::CONFIG_NAME as CARD_CONFIG;
use crate::provider::rows::ProviderRows;
use crate::provider::yubikey_provider::CONFIG_NAME as TOKEN_CONFIG;
use crate::safe::{CredentialsError, KeyChange, SafeSession};
use crate::unlocked_database::UnlockedDatabase;
use crate::widgets::window::Window;

mod imp {
    use std::cell::RefCell;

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
        /// What the breach check said.
        pub breach_rows: RefCell<Vec<adw::ActionRow>>,
        /// Set when the dialog closes, to stop asking.
        pub cancel: Arc<AtomicBool>,
        #[template_child]
        pub confirm_password_entry: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub new_password_entry: TemplateChild<adw::PasswordEntryRow>,

        pub database: glib::WeakRef<UnlockedDatabase>,
        pub rows: std::cell::OnceCell<ProviderRows>,
        /// Whether what is in the current password row is the password.
        pub current_matches: std::cell::Cell<bool>,
        pub applying: std::cell::Cell<bool>,
        /// Whether the safe has a password, once that is known.
        pub has_password: std::cell::Cell<Option<bool>>,
        /// Whether the safe's key has a file, a smart card and a YubiKey part.
        pub current_parts: std::cell::Cell<(bool, bool, bool)>,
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
            page.check_breaches();
        }
    }

    impl ObjectImpl for DatabaseSettingsDialog {
        fn constructed(&self) {
            self.parent_constructed();
            let rows = ProviderRows::for_creating();
            rows.add_to(&self.provider_group);
            self.rows
                .set(rows)
                .unwrap_or_else(|_| unreachable!("constructed once"));
            crate::clipboard::guard_field(&*self.current_password_entry);
            crate::clipboard::guard_field(&*self.new_password_entry);
            crate::clipboard::guard_field(&*self.confirm_password_entry);
            self.hibp_stack.set_visible_child_name("button");
            self.hibp_refresh_button.set_widget_name("hibp-refresh");
            // Nothing is asked of the service before the button is pressed.
            // Python asks its website whether it is there when the dialog
            // opens.
            let cancel = self.cancel.clone();
            self.obj()
                .connect_closed(move |_| cancel.store(true, Ordering::SeqCst));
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

pub const BACKUP_ROW: &str = "safe-backup";
pub const DAILY_BACKUP_ROW: &str = "safe-daily-backup";

/// The dialog's row for one of the backups, and its button.
#[derive(Clone)]
struct BackupRow {
    kind: BackupKind,
    row: glib::WeakRef<adw::ActionRow>,
    button: glib::WeakRef<gtk::Button>,
}

/// Says in the dialog's rows which backups there are.
fn show_backups(session: &SafeSession, rows: &[BackupRow]) {
    let backups = session.backups();
    let rows = rows.to_vec();
    glib::spawn_future_local(async move {
        let Some(backups) = backups.await else {
            return;
        };
        for shown in rows {
            let (Some(row), Some(button)) = (shown.row.upgrade(), shown.button.upgrade()) else {
                continue;
            };
            let Some(backup) = backups.iter().find(|backup| backup.kind == shown.kind) else {
                continue;
            };
            let title = match backup.kind {
                BackupKind::Recent => gettext("Backup from {date}"),
                BackupKind::Daily => gettext("Daily Backup from {date}"),
            };
            row.set_title(&title.replace("{date}", &crate::backup::date(backup.written)));
            let folder = backup.path.parent().map(shown_path).unwrap_or_default();
            row.set_subtitle(
                &gettext("Kept in {folder}. It opens with the password the safe had then.")
                    .replace("{folder}", &folder),
            );
            row.set_subtitle_selectable(true);
            row.set_visible(true);
            button.set_visible(true);
        }
    });
}

/// `get_host_path`: where the file is for the user, not where Flatpak shows it.
fn shown_path(path: &Path) -> String {
    let path = crate::safe::portal_host_path(path).unwrap_or_else(|| path.to_owned());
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
        self.rows().map(|rows| rows.keyfile)
    }

    pub fn rows(&self) -> Option<ProviderRows> {
        self.imp().rows.get().cloned()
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
        self.fill_backup(database);
    }

    /// The backups taken before saves, and a way to get a copy of each.
    fn fill_backup(&self, database: &UnlockedDatabase) {
        // A page of their own: below the statistics nobody found them.
        let page = adw::PreferencesPage::new();
        page.set_name(Some("backup_page"));
        page.set_title(&gettext("Backups"));
        page.set_icon_name(Some("document-open-recent-symbolic"));
        let group = adw::PreferencesGroup::new();
        group.set_description(Some(&gettext(
            "Copies of the safe as it was before Cipher saved changes to it",
        )));
        let session = database.session();
        let rows: Vec<BackupRow> = [
            (BackupKind::Recent, BACKUP_ROW),
            (BackupKind::Daily, DAILY_BACKUP_ROW),
        ]
        .into_iter()
        .map(|(kind, name)| {
            let row = adw::ActionRow::new();
            row.set_widget_name(name);
            row.set_use_markup(false);
            if kind == BackupKind::Recent {
                row.set_title(&gettext("No Backup Yet"));
                row.set_subtitle(&gettext(
                    "One is made before the first save after unlocking, and of each day",
                ));
            } else {
                row.set_visible(false);
            }
            group.add(&row);
            let button = self.backup_button(&session, kind);
            row.add_suffix(&button);
            BackupRow {
                kind,
                row: row.downgrade(),
                button: button.downgrade(),
            }
        })
        .collect();
        page.add(&group);
        self.add(&page);

        show_backups(&session, &rows);
        // The first save may come while the dialog is open.
        let handler = session.connect_notify_local(Some("dirty"), move |session, _| {
            if !session.is_dirty() {
                show_backups(session, &rows);
            }
        });
        let handler = RefCell::new(Some(handler));
        self.connect_closed(move |_| {
            if let Some(handler) = handler.take() {
                session.disconnect(handler);
            }
        });
    }

    fn backup_button(&self, session: &SafeSession, kind: BackupKind) -> gtk::Button {
        let button = gtk::Button::with_label(&gettext("Save a Copy…"));
        button.set_valign(gtk::Align::Center);
        button.set_visible(false);
        let weak = self.downgrade();
        let session = session.clone();
        button.connect_clicked(move |_| {
            let Some(dialog) = weak.upgrade() else {
                return;
            };
            let Some(window) = dialog.root().and_downcast::<Window>() else {
                return;
            };
            let weak = dialog.downgrade();
            crate::backup::choose_and_save(&window, &session, kind, move |message| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.add_toast(adw::Toast::new(message));
                }
            });
        });
        button
    }

    fn fill_statistics(&self, database: &UnlockedDatabase) {
        let imp = self.imp();
        let snapshot = database.snapshot();
        // What was deleted is not among the rest, here neither. The bin itself
        // is a group like any other.
        let count = |items: &mut dyn Iterator<Item = &crate::safe::Item>| {
            let (deleted, live): (Vec<_>, Vec<_>) = items
                .map(|item| item.id)
                .partition(|id| snapshot.is_deleted(*id) && Some(*id) != snapshot.recycle_bin);
            if deleted.is_empty() {
                return live.len().to_string();
            }
            // Translators: how many there are in the safe, as in "12, and 3
            // in the recycle bin".
            gettext("{count}, and {deleted} in the recycle bin")
                .replace("{count}", &live.len().to_string())
                .replace("{deleted}", &deleted.len().to_string())
        };
        imp.n_entries_row
            .set_subtitle(&count(&mut snapshot.entries()));
        imp.n_groups_row
            .set_subtitle(&count(&mut snapshot.groups()));
        imp.n_passwords_row.set_subtitle(&count(
            &mut snapshot.entries().filter(|entry| entry.has_password),
        ));
    }

    fn fill_details(&self, database: &UnlockedDatabase) {
        let details = database.session().details();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (Some(details), Some(dialog)) = (details.await, weak.upgrade()) else {
                return;
            };
            let imp = dialog.imp();
            if let Some(rows) = dialog.rows() {
                rows.keyfile.set_current(details.has_file);
                rows.card.set_current(details.has_card);
                rows.token.set_current(details.has_token);
            }
            imp.current_parts
                .set((details.has_file, details.has_card, details.has_token));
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

    fn show_breach_row(&self, row: adw::ActionRow) {
        let imp = self.imp();
        imp.hibp_group.add(&row);
        imp.breach_rows.borrow_mut().push(row);
    }

    /// Look up every password by the first characters of its hash.
    fn check_breaches(&self) {
        let imp = self.imp();
        let Some(database) = self.database() else {
            return;
        };
        if imp.hibp_stack.visible_child_name().as_deref() == Some("spinner") {
            return;
        }
        database.start_lock_timer();
        for row in imp.breach_rows.take() {
            imp.hibp_group.remove(&row);
        }
        imp.hibp_stack.set_visible_child_name("spinner");
        let passwords = database.session().breach_check();
        let cancel = imp.cancel.clone();
        let snapshot = database.snapshot();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let Some(passwords) = passwords.await else {
                return;
            };
            let found = gio::spawn_blocking(move || {
                passwords
                    .run(&mut BreachRanges::new(cancel))
                    .map_err(|err| match err {
                        BreachError::Source(err) => crate::net::kind(&err),
                        BreachError::BadRange(err) => err.to_string(),
                    })
            })
            .await;
            let Some(dialog) = weak.upgrade() else {
                return;
            };
            let imp = dialog.imp();
            match found {
                Ok(Ok(found)) => {
                    imp.hibp_stack.set_visible_child_name("button");
                    imp.hibp_stack.set_visible(false);
                    for (id, _count) in &found {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        if let Some(item) = snapshot.get(*id) {
                            row.set_title(&item.title);
                            row.set_subtitle(&item.username);
                        }
                        dialog.show_breach_row(row);
                    }
                    if found.is_empty() {
                        let row = adw::ActionRow::builder()
                            .title(gettext("No records found"))
                            .build();
                        dialog.show_breach_row(row);
                    }
                }
                // Python's application closes when the network fails.
                Ok(Err(reason)) => {
                    log::warn!("The breach check failed: {reason}");
                    dialog.breach_check_failed();
                }
                Err(_) => dialog.breach_check_failed(),
            }
        });
    }

    fn breach_check_failed(&self) {
        self.imp().hibp_stack.set_visible_child_name("button");
        let row = adw::ActionRow::builder()
            .title(gettext("Could not check for breaches"))
            .subtitle(gettext(
                "The breach service could not be reached. Try again later.",
            ))
            .build();
        self.show_breach_row(row);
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

    /// The entries keep what was typed.
    fn could_not_apply(&self, cause: &str) -> adw::Toast {
        let message = gettext("Could not apply changes: {cause}").replace("{cause}", cause);
        let toast = adw::Toast::new(&message);
        toast.set_use_markup(false);
        self.add_toast(toast.clone());
        toast
    }

    /// The same for what the safe itself refused.
    fn could_not_set(&self, error: &CredentialsError) {
        let (cause, unwritten) = match error {
            CredentialsError::Token(err) => (crate::causes::token(err), false),
            CredentialsError::Change(ChangeError::Locked) => (gettext("the safe is locked"), false),
            CredentialsError::Change(ChangeError::SeedChanged) => {
                (gettext("the safe was changed elsewhere"), false)
            }
            CredentialsError::Change(ChangeError::Refused(cause)) => (cause.clone(), false),
            CredentialsError::Change(
                ChangeError::Failed(problem) | ChangeError::ChangedButUnsaved(problem),
            ) => (
                crate::causes::problem(&problem.kind),
                matches!(
                    problem.kind,
                    ProblemKind::WriteFailed(..)
                        | ProblemKind::Unverified(_)
                        | ProblemKind::Missing
                ),
            ),
        };
        let toast = self.could_not_apply(&cause);
        if unwritten {
            toast.set_button_label(Some(&gettext("Save a _Copy…")));
            let weak = self.downgrade();
            toast.connect_button_clicked(move |_| {
                if let Some(database) = weak.upgrade().and_then(|dialog| dialog.database()) {
                    database.save_copy();
                }
            });
        }
    }

    async fn change_credentials(&self) {
        let imp = self.imp();
        let Some(rows) = self.rows() else {
            return;
        };
        let new = zeroize::Zeroizing::new(imp.new_password_entry.text().to_string());
        if new.as_str() != imp.confirm_password_entry.text().as_str() {
            return;
        }
        let mut changes = match rows.changes().await {
            Ok(changes) => changes,
            Err(err) => {
                log::warn!("Could not put the key together: {err}");
                self.add_toast(adw::Toast::new(&err.message()));
                return;
            }
        };
        let (has_file, has_card, has_token) = imp.current_parts.get();
        let keeps_a_key = changes.file.leaves(has_file)
            || changes.card.leaves(has_card)
            || changes.token.leaves(has_token);
        let parts_change =
            !(changes.file.is_keep() && changes.card.is_keep() && changes.token.is_keep());
        let has_password = imp.has_password.get() == Some(true);
        let password = if !new.is_empty() {
            KeyChange::Set(new)
        } else if has_password && keeps_a_key {
            // Left empty by oversight, or to go without a password?
            match self.ask_about_password(parts_change).await {
                Some(change) => change,
                None => return,
            }
        } else {
            KeyChange::Keep
        };
        // Nothing to do, or nothing would be left to protect the safe.
        if password.is_keep() && (!parts_change || !(has_password || keeps_a_key)) {
            imp.new_password_entry.add_css_class("error");
            imp.confirm_password_entry.add_css_class("error");
            self.could_not_apply(&if password.is_keep() && !parts_change {
                gettext("enter a new password or change a key")
            } else {
                gettext("the safe needs a password or a key")
            });
            return;
        }
        // The safe may have been locked while the question was open.
        let Some(database) = self.database() else {
            return;
        };
        imp.auth_apply_button.set_child(Some(&adw::Spinner::new()));
        changes.password = password;
        let remembered = (
            changes.file.clone(),
            changes.card.clone(),
            changes.token.clone(),
        );
        let result = database.session().change_credentials(changes).await;
        imp.auth_apply_button.set_child(gtk::Widget::NONE);
        imp.auth_apply_button.set_label(&gettext("_Apply Changes"));
        imp.auth_apply_button.set_use_underline(true);
        match result {
            Some(Ok(()) | Err(CredentialsError::Change(ChangeError::ChangedButUnsaved(_)))) => {
                remember_changes(&database.session().path(), &rows, remembered);
                self.add_toast(adw::Toast::new(&gettext("Changes Applied")));
                imp.current_password_entry.set_text("");
                imp.new_password_entry.set_text("");
                imp.confirm_password_entry.set_text("");
                imp.has_password.set(None);
                self.fill_details(&database);
            }
            Some(Err(err)) => {
                log::error!("Could not set credentials: {err}");
                self.could_not_set(&err);
            }
            None => {
                self.could_not_apply(&gettext("the safe is locked"));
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
                "No new password was entered. Without a password, anyone who has the keyfile or hardware key can open this safe.",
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

/// The key file, smart card and YubiKey changes.
type PartChanges = (
    KeyChange<zeroize::Zeroizing<Vec<u8>>>,
    KeyChange<zeroize::Zeroizing<Vec<u8>>>,
    KeyChange<std::sync::Arc<crate::provider::key::TokenKey>>,
);

/// The saved provider configuration follows the change, so that the next
/// unlock does not offer what the safe no longer takes.
fn remember_changes(path: &Path, rows: &ProviderRows, changes: PartChanges) {
    let uri = gtk::gio::prelude::FileExt::uri(&gtk::gio::File::for_path(path)).to_string();
    let mut providers = config_manager::get_last_used_key_provider();
    let mut config: serde_json::Map<String, serde_json::Value> = providers
        .get(&uri)
        .and_then(|value| serde_json::from_str(value.as_str()?).ok())
        .unwrap_or_default();
    let chosen = rows.configuration(true);
    let (file, card, token) = changes;
    for (name, kept, removed) in [
        (
            FILE_CONFIG,
            file.is_keep(),
            matches!(file, KeyChange::Remove),
        ),
        (
            CARD_CONFIG,
            card.is_keep(),
            matches!(card, KeyChange::Remove),
        ),
        (
            TOKEN_CONFIG,
            token.is_keep(),
            matches!(token, KeyChange::Remove),
        ),
    ] {
        if kept {
            continue;
        }
        config.remove(name);
        if !removed {
            if let Some(new) = chosen.get(name) {
                config.insert(name.into(), new.clone());
            }
        }
    }
    if config.is_empty() || !config_manager::get_remember_composite_key() {
        providers.remove(&uri);
    } else {
        providers.insert(uri, serde_json::Value::Object(config).to_string().into());
    }
    config_manager::set_last_used_key_provider(&providers);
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
