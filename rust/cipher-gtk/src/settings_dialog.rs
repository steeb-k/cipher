// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/settings_dialog.py`.

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{gio, glib};
use serde_json::Map;

use crate::config_manager;
use crate::recent_manager::RecentManager;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/settings_dialog.ui")]
    pub struct SettingsDialog {
        #[template_child]
        pub _clear_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _clearcb_spin_row: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub _generator_length_spin_row: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub _generator_separator_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub _generator_words_spin_row: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub _lockdb_spin_row: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub _minimize_after_unlock_row: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub _start_minimized_row: TemplateChild<adw::SwitchRow>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for SettingsDialog {
        const NAME: &'static str = "SettingsDialog";
        type Type = super::SettingsDialog;
        type ParentType = adw::PreferencesDialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl SettingsDialog {}

    impl ObjectImpl for SettingsDialog {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().set_config_values();
            if let Some(delegate) = self
                ._generator_separator_entry
                .delegate()
                .and_downcast::<gtk::Text>()
            {
                delegate.set_max_length(1);
            }
        }
    }
    impl WidgetImpl for SettingsDialog {}
    impl AdwDialogImpl for SettingsDialog {}
    impl PreferencesDialogImpl for SettingsDialog {}
}

glib::wrapper! {
    pub struct SettingsDialog(ObjectSubclass<imp::SettingsDialog>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// The keys that switch rows of the dialog drive, as `settings.*` actions.
pub const SWITCH_KEYS: &[&str] = &[
    // General
    config_manager::SHOW_START_SCREEN,
    config_manager::BROWSER_INTEGRATION,
    config_manager::AUTOSTART,
    config_manager::RUN_IN_BACKGROUND,
    config_manager::MINIMIZE_AFTER_UNLOCK,
    config_manager::START_MINIMIZED,
    // Safe
    config_manager::SAVE_AUTOMATICALLY,
    // Password generator
    config_manager::GENERATOR_USE_UPPERCASE,
    config_manager::GENERATOR_USE_LOWERCASE,
    config_manager::GENERATOR_USE_NUMBERS,
    config_manager::GENERATOR_USE_SYMBOLS,
    // Unlock
    config_manager::LOCK_ON_SESSION_LOCK,
    config_manager::LOCK_ON_SUSPEND,
    config_manager::REMEMBER_COMPOSITE_KEY,
    config_manager::QUICK_UNLOCK,
    config_manager::FINGERPRINT_QUICK_UNLOCK,
];

/// Both need the tray, which exists only while running in the background.
const TRAY_KEYS: &[&str] = &[
    config_manager::MINIMIZE_AFTER_UNLOCK,
    config_manager::START_MINIMIZED,
];

/// The action of a tray setting, disabled unless running in the background so
/// that its row grays out. Python binds the row's `sensitive` instead, which the
/// row's action overrides until the setting changes.
fn tray_action(settings: &gio::Settings, key: &'static str) -> gio::SimpleAction {
    let action = gio::SimpleAction::new_stateful(key, None, &settings.boolean(key).to_variant());
    action.set_enabled(settings.boolean(config_manager::RUN_IN_BACKGROUND));

    let store = settings.clone();
    action.connect_activate(move |_, _| {
        if let Err(err) = store.set_boolean(key, !store.boolean(key)) {
            log::warn!("Could not write a setting: {err}");
        }
    });
    let weak = action.downgrade();
    settings.connect_changed(Some(key), move |settings, key| {
        if let Some(action) = weak.upgrade() {
            action.set_state(&settings.boolean(key).to_variant());
        }
    });
    let weak = action.downgrade();
    settings.connect_changed(
        Some(config_manager::RUN_IN_BACKGROUND),
        move |settings, key| {
            if let Some(action) = weak.upgrade() {
                action.set_enabled(settings.boolean(key));
            }
        },
    );
    settings.boolean(config_manager::RUN_IN_BACKGROUND);
    action
}

impl Default for SettingsDialog {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl SettingsDialog {
    fn set_config_values(&self) {
        let imp = self.imp();
        let group = gio::SimpleActionGroup::new();
        let settings = config_manager::new_settings();

        for key in SWITCH_KEYS {
            if TRAY_KEYS.contains(key) {
                group.add_action(&tray_action(&settings, key));
                continue;
            }
            let action = settings.create_action(key);
            group.add_action(&action);
            if *key == config_manager::REMEMBER_COMPOSITE_KEY {
                action.connect_state_notify(|action| {
                    let on = action.state().and_then(|state| state.get::<bool>());
                    if on == Some(false) {
                        config_manager::set_last_used_key_provider(&Map::new());
                    }
                });
            }
        }

        let spin_rows: [(&str, &adw::SpinRow); 4] = [
            (
                config_manager::GENERATOR_LENGTH,
                &imp._generator_length_spin_row,
            ),
            (
                config_manager::GENERATOR_WORDS,
                &imp._generator_words_spin_row,
            ),
            (config_manager::DB_LOCK_TIMEOUT, &imp._lockdb_spin_row),
            (config_manager::CLEAR_CLIPBOARD, &imp._clearcb_spin_row),
        ];
        for (key, row) in spin_rows {
            settings.bind(key, row, "value").build();
        }
        let separator: &adw::EntryRow = &imp._generator_separator_entry;
        settings
            .bind(config_manager::GENERATOR_SEPARATOR, separator, "text")
            .build();

        let recents = RecentManager::new();
        imp._clear_button.set_sensitive(!recents.is_empty());
        imp._clear_button.connect_clicked(move |button| {
            recents.purge_items();
            config_manager::set_last_opened_database("");
            button.set_sensitive(false);
        });

        self.insert_action_group("settings", Some(&group));
    }
}
