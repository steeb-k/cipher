// SPDX-License-Identifier: GPL-3.0-only
//! Cipher's application shell in Rust. See README.md.
//!
//! The modules mirror the layout of `gsecrets/`. `password_generator` and
//! `passphrase_generator` use no GTK types, to move into the core crate later.

// Template children and helpers are declared for the whole port, and some have
// no reader until the core is integrated.
#![allow(dead_code)]

pub mod application;
pub mod attachment_delete_dialog;
pub mod attachment_warning_dialog;
pub mod autostart;
pub mod backup;
pub mod browser;
pub mod causes;
pub mod clipboard;
pub mod color_widget;
pub mod config;
pub mod config_manager;
pub mod create_database;
pub mod dbus;
pub mod element;
pub mod entry_page;
pub mod entry_row;
pub mod favicons;
pub mod fingerprint;
pub mod group_page;
pub mod group_row;
pub mod i18n;
pub mod icons;
pub mod logging;
pub mod net;
pub mod passphrase_generator;
pub mod password_generator;
pub mod password_generator_dialog;
pub mod password_generator_popover;
pub mod provider;
pub mod recent_files_menu;
pub mod recent_manager;
pub mod registry;
pub mod safe;
pub mod save_dialog;
pub mod self_check;
pub mod settings_dialog;
pub mod sleep;
pub mod tray;
pub mod unlock_database;
pub mod unlocked_database;
pub mod unlocked_headerbar;
pub mod welcome_page;
pub mod widgets;

use std::process::ExitCode;

use adw::prelude::*;
use gtk::{gio, glib};

pub(crate) use config::{APP_ID, RESOURCE_BASE_PATH};

/// Registers the resource bundle and binds the translations. Call this first.
pub fn init() {
    i18n::init();
    gio::resources_register_include!("cipher.gresource").expect("cannot register resources");
}

/// `main` of `gsecrets/main.py.in`, plus `--self-check`.
pub fn run() -> ExitCode {
    // The message of a panic can quote what it tripped over.
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map(ToString::to_string).unwrap_or_default();
        eprintln!("Internal error at {place}");
    }));
    init();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--self-check") {
        return self_check::run();
    }
    application::build(gio::ApplicationFlags::empty())
        .run_with_args(&args)
        .into()
}

/// Registers every type that a template names. This must happen before
/// GtkBuilder parses the template.
pub fn ensure_types() {
    sourceview5::init();
    sourceview5::View::ensure_type();
    widgets::add_list_box::AddListBox::ensure_type();
    widgets::osd_progress_bar::OsdProgressBar::ensure_type();
    widgets::password_level_bar::PasswordLevelBar::ensure_type();
    widgets::progress_icon::ProgressIcon::ensure_type();
    for template in registry::TEMPLATES {
        (template.ensure_type)();
    }
}

/// The passphrase word list from the resources.
pub(crate) fn word_list() -> String {
    let path = format!("{RESOURCE_BASE_PATH}/crypto/eff_large_wordlist.txt");
    match gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(err) => {
            log::error!("Could not read word file: {err}");
            String::new()
        }
    }
}

/// Records that a template signal handler or a class action ran. The
/// self-check reads this back to prove that each one is really connected.
pub(crate) fn record_call(page: &impl IsA<glib::Object>, name: &str) {
    if !RECORD_CALLS.get() {
        return;
    }
    let class = page.type_().name();
    HANDLER_CALLS.with_borrow_mut(|calls| calls.push((class, name.into())));
}

/// For a handler that is not ported yet.
pub(crate) fn handler_called(page: &impl IsA<glib::Object>, name: &str) {
    record_call(page, name);
    let class = page.type_().name();
    glib::g_message!("cipher-gtk", "{class}.{name} (not implemented)");
}

/// The same for actions installed on a widget class.
pub(crate) fn action_activated(page: &impl IsA<glib::Object>, name: &str) {
    record_call(page, name);
    let class = page.type_().name();
    glib::g_message!("cipher-gtk", "{class}: action {name} (not implemented)");
}

thread_local! {
    /// Only for the self-check: the list grows with every key typed.
    pub(crate) static RECORD_CALLS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static HANDLER_CALLS: std::cell::RefCell<Vec<(&'static str, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}
