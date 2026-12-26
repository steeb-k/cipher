// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/config_manager.py`: typed access to every key of the schema.

use std::path::Path;

use adw::prelude::*;
use gtk::{gio, glib};
use serde_json::{Map, Value};

use crate::config;

pub const CLEAR_CLIPBOARD: &str = "clear-clipboard";
pub const DB_LOCK_TIMEOUT: &str = "database-lock-timeout";
pub const SHOW_START_SCREEN: &str = "first-start-screen";
pub const LAST_OPENED_DB: &str = "last-opened-database";
pub const LAST_OPENED_LIST: &str = "last-opened-list";
pub const SAVE_AUTOMATICALLY: &str = "save-automatically";
pub const WINDOW_SIZE: &str = "window-size";
pub const SORT_ORDER: &str = "sort-order";
pub const REMEMBER_COMPOSITE_KEY: &str = "remember-composite-key";
pub const LAST_USED_KEY_PROVIDER: &str = "last-used-key-provider";
pub const REMEMBER_UNLOCK_METHOD: &str = "remember-unlock-method";
pub const DEV_BACKUP_MODE: &str = "development-backup-mode";
pub const GENERATOR_USE_UPPERCASE: &str = "generator-use-uppercase";
pub const GENERATOR_USE_LOWERCASE: &str = "generator-use-lowercase";
pub const GENERATOR_USE_NUMBERS: &str = "generator-use-numbers";
pub const GENERATOR_USE_SYMBOLS: &str = "generator-use-symbols";
pub const GENERATOR_LENGTH: &str = "generator-length";
pub const GENERATOR_WORDS: &str = "generator-words";
pub const GENERATOR_SEPARATOR: &str = "generator-separator";
pub const LOCK_ON_SESSION_LOCK: &str = "lock-on-session-lock";
pub const LOCK_ON_SUSPEND: &str = "lock-on-suspend";
pub const FINGERPRINT_QUICK_UNLOCK: &str = "fingerprint-quick-unlock";
pub const BROWSER_INTEGRATION: &str = "browser-integration";
pub const AUTOSTART: &str = "autostart";
pub const RUN_IN_BACKGROUND: &str = "run-in-background";
pub const MINIMIZE_AFTER_UNLOCK: &str = "minimize-after-unlock";
pub const START_MINIMIZED: &str = "start-minimized";
pub const QUICK_UNLOCK: &str = "quick-unlock";
pub const ICON_COLOR: &str = "icon-color";

/// A new `Gio.Settings` for the application's schema: the one compiled with
/// this build while the build tree exists, else the installed one.
pub fn new_settings() -> gio::Settings {
    if Path::new(config::SCHEMA_DIR)
        .join("gschemas.compiled")
        .exists()
    {
        let schema = gio::SettingsSchemaSource::from_directory(
            config::SCHEMA_DIR,
            gio::SettingsSchemaSource::default().as_ref(),
            false,
        )
        .ok()
        .and_then(|source| source.lookup(config::APP_ID, false));
        if let Some(schema) = schema {
            return gio::Settings::new_full(&schema, None::<&gio::SettingsBackend>, None);
        }
    }
    gio::Settings::new(config::APP_ID)
}

thread_local! {
    static SETTINGS: gio::Settings = new_settings();
}

/// The shared `Gio.Settings` of this thread.
pub fn settings() -> gio::Settings {
    SETTINGS.with(Clone::clone)
}

/// Writing fails only for a key that the administrator locked down, which
/// Python ignores too.
fn write(result: Result<(), glib::BoolError>) {
    if let Err(err) = result {
        log::warn!("Could not write a setting: {err}");
    }
}

macro_rules! accessors {
    ($($key:ident: $type:ty, $get:ident, $set:ident, $read:ident => $convert:expr, $store:ident;)+) => {$(
        pub fn $get() -> $type {
            let convert: fn(_) -> $type = $convert;
            convert(settings().$read($key))
        }

        pub fn $set(value: $type) {
            write(settings().$store($key, value.into_stored()));
        }
    )+};
}

trait IntoStored<'a> {
    type Stored;
    fn into_stored(self) -> Self::Stored;
}
impl IntoStored<'_> for bool {
    type Stored = bool;
    fn into_stored(self) -> bool {
        self
    }
}
impl IntoStored<'_> for i32 {
    type Stored = i32;
    fn into_stored(self) -> i32 {
        self
    }
}
impl<'a> IntoStored<'a> for &'a str {
    type Stored = &'a str;
    fn into_stored(self) -> &'a str {
        self
    }
}

macro_rules! booleans {
    ($($key:ident, $get:ident, $set:ident;)+) => {
        accessors!($($key: bool, $get, $set, boolean => |v| v, set_boolean;)+);
    };
}

macro_rules! integers {
    ($($key:ident, $get:ident, $set:ident;)+) => {
        accessors!($($key: i32, $get, $set, int => |v| v, set_int;)+);
    };
}

macro_rules! strings {
    ($($key:ident, $get:ident, $set:ident;)+) => {$(
        pub fn $get() -> String {
            settings().string($key).into()
        }

        pub fn $set(value: &str) {
            write(settings().set_string($key, value));
        }
    )+};
}

booleans! {
    LOCK_ON_SESSION_LOCK, get_lock_on_session_lock, set_lock_on_session_lock;
    LOCK_ON_SUSPEND, get_lock_on_suspend, set_lock_on_suspend;
    GENERATOR_USE_UPPERCASE, get_generator_use_uppercase, set_generator_use_uppercase;
    GENERATOR_USE_LOWERCASE, get_generator_use_lowercase, set_generator_use_lowercase;
    GENERATOR_USE_NUMBERS, get_generator_use_numbers, set_generator_use_numbers;
    GENERATOR_USE_SYMBOLS, get_generator_use_symbols, set_generator_use_symbols;
    SHOW_START_SCREEN, get_first_start_screen, set_first_start_screen;
    SAVE_AUTOMATICALLY, get_save_automatically, set_save_automatically;
    REMEMBER_COMPOSITE_KEY, get_remember_composite_key, set_remember_composite_key;
    REMEMBER_UNLOCK_METHOD, get_remember_unlock_method, set_remember_unlock_method;
    DEV_BACKUP_MODE, get_development_backup_mode, set_development_backup_mode;
    FINGERPRINT_QUICK_UNLOCK, get_fingerprint_quick_unlock, set_fingerprint_quick_unlock;
    BROWSER_INTEGRATION, get_browser_integration, set_browser_integration;
    AUTOSTART, get_autostart, set_autostart;
    RUN_IN_BACKGROUND, get_run_in_background, set_run_in_background;
    MINIMIZE_AFTER_UNLOCK, get_minimize_after_unlock, set_minimize_after_unlock;
    START_MINIMIZED, get_start_minimized, set_start_minimized;
    QUICK_UNLOCK, get_quick_unlock, set_quick_unlock;
}

integers! {
    GENERATOR_LENGTH, get_generator_length, set_generator_length;
    GENERATOR_WORDS, get_generator_words, set_generator_words;
    CLEAR_CLIPBOARD, get_clear_clipboard, set_clear_clipboard;
    DB_LOCK_TIMEOUT, get_database_lock_timeout, set_database_lock_timeout;
}

strings! {
    GENERATOR_SEPARATOR, get_generator_separator, set_generator_separator;
    LAST_OPENED_DB, get_last_opened_database, set_last_opened_database;
    ICON_COLOR, get_icon_color, set_icon_color;
}

pub fn get_last_opened_list() -> Vec<String> {
    settings()
        .strv(LAST_OPENED_LIST)
        .iter()
        .map(ToString::to_string)
        .collect()
}

pub fn set_last_opened_list(uris: &[&str]) {
    write(settings().set_strv(LAST_OPENED_LIST, uris));
}

/// Width and height. The Python application can leave zeros behind, which would
/// open the window as small as it can be.
pub fn get_window_size() -> (i32, i32) {
    let size: Vec<i32> = settings().value(WINDOW_SIZE).get().unwrap_or_default();
    match size[..] {
        [width, height, ..] if width > 0 && height > 0 => (width, height),
        _ => (1050, 600),
    }
}

pub fn set_window_size(width: i32, height: i32) {
    write(settings().set_value(WINDOW_SIZE, &vec![width, height].to_variant()));
}

/// `SortingHat.SortOrder`, numbered as the schema's enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortOrder {
    AToZ,
    ZToA,
    OldestFirst,
    NewestFirst,
}

pub fn get_sort_order() -> SortOrder {
    match settings().enum_(SORT_ORDER) {
        0 => SortOrder::AToZ,
        1 => SortOrder::ZToA,
        3 => SortOrder::NewestFirst,
        _ => SortOrder::OldestFirst,
    }
}

pub fn set_sort_order(order: SortOrder) {
    write(settings().set_enum(SORT_ORDER, order as i32));
}

/// The history of the key providers used per safe: URI to a JSON string that
/// maps the provider's name to its configuration.
pub fn get_last_used_key_provider() -> Map<String, Value> {
    let stored = settings().string(LAST_USED_KEY_PROVIDER);
    serde_json::from_str(&stored).unwrap_or_else(|err| {
        log::error!("Could not read the key provider history: {err}");
        Map::new()
    })
}

pub fn set_last_used_key_provider(providers: &Map<String, Value>) {
    let text = Value::Object(providers.clone()).to_string();
    write(settings().set_string(LAST_USED_KEY_PROVIDER, &text));
}

/// The saved configuration of the provider `name` for the safe at `db_path`.
pub fn get_provider_config(db_path: &Path, name: &str) -> Option<Value> {
    let uri = gio::File::for_path(db_path).uri();
    let providers = get_last_used_key_provider();
    let data: Value = serde_json::from_str(providers.get(uri.as_str())?.as_str()?).ok()?;
    data.get(name).cloned()
}
