// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/autostart.py`: starting Cipher at login, with a desktop entry in
//! the XDG autostart directory, or under Flatpak, where that directory is the
//! sandbox's own, through the background portal.
//!
//! A development build registers nothing in a real session.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

use gtk::prelude::*;
use gtk::{gio, glib};

use crate::{config, config_manager};

pub const PORTAL_BUS: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const BACKGROUND: &str = "org.freedesktop.portal.Background";
const REQUEST: &str = "org.freedesktop.portal.Request";
/// The command of the entry inside the sandbox.
const SANDBOXED_COMMAND: &str = "cipher";

thread_local! {
    static FLATPAK: Cell<Option<bool>> = const { Cell::new(None) };
    /// The answer that is being waited for. Only the latest counts.
    static RESPONSE: RefCell<Option<gio::SignalSubscription>> = const { RefCell::new(None) };
    static SERIAL: Cell<u32> = const { Cell::new(0) };
}

/// For the tests of the portal.
pub fn set_flatpak(flatpak: bool) {
    FLATPAK.set(Some(flatpak));
}

fn is_flatpak() -> bool {
    FLATPAK
        .get()
        .unwrap_or_else(|| Path::new("/.flatpak-info").exists())
}

/// Whether this build may register itself: a development build only in a test
/// session, whose directories are scratch ones.
fn may_register() -> bool {
    !config::is_devel() || std::env::var_os("CIPHER_HEADLESS").is_some()
}

/// Follow the setting when it changes.
pub fn apply_setting() {
    set_enabled(config_manager::get_autostart(), true);
}

/// The same at startup, since the entry can be deleted from outside.
pub fn apply_at_startup() {
    set_enabled(config_manager::get_autostart(), false);
}

/// `asked` is for a change the user just made. A portal that cannot be reached
/// then switches the setting off again; right after a login it may only be late.
fn set_enabled(enabled: bool, asked: bool) {
    if !may_register() {
        if enabled {
            log::info!("A development build does not register itself to start at login");
        }
        return;
    }
    if is_flatpak() {
        ask_portal(enabled, asked);
    } else if let Err(err) = write_entry(enabled) {
        // Not worth failing over: the setting does not take effect.
        log::warn!("Could not update the autostart entry: {err}");
    }
}

pub fn entry_path() -> PathBuf {
    glib::user_config_dir()
        .join("autostart")
        .join(format!("{}.desktop", config::APP_ID))
}

fn write_entry(enabled: bool) -> std::io::Result<()> {
    let path = entry_path();
    if !enabled {
        return match std::fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        };
    }
    let executable = std::env::current_exe()?;
    let executable = executable
        .to_str()
        .filter(|path| !path.contains(['\n', '\r']))
        .ok_or_else(|| std::io::Error::other("the program's path cannot be written"))?;
    std::fs::create_dir_all(path.parent().expect("has a directory"))?;
    std::fs::write(&path, entry(executable))
}

/// An argument of an `Exec` line, quoted as the desktop entry specification
/// has it. Python does not quote, so a path with a space does not start.
fn exec_argument(argument: &str) -> String {
    let plain = argument
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c) || !c.is_ascii());
    let argument = argument.replace('%', "%%");
    if plain {
        return argument;
    }
    let mut quoted = String::from("\"");
    for c in argument.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    // The value is a string of the file, which has its own escapes.
    quoted.replace('\\', "\\\\")
}

fn entry(executable: &str) -> String {
    let name = config::NAME;
    format!(
        "[Desktop Entry]\nType=Application\nName={name}\nComment=Start {name} when you log in\nIcon={}\nExec={}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        config::APP_ID,
        exec_argument(executable),
    )
}

/// The portal said no, so the setting is not to say yes.
fn refused() {
    log::warn!("The background portal did not grant autostart");
    if config_manager::get_autostart() {
        config_manager::set_autostart(false);
    }
}

fn ask_portal(enabled: bool, asked: bool) {
    let connection = match gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) {
        Ok(connection) => connection,
        Err(err) => {
            log::warn!("No session bus for the background portal: {err}");
            return;
        }
    };
    SERIAL.set(SERIAL.get() + 1);
    let token = format!("cipher_{}_{}", std::process::id(), SERIAL.get());
    let Some(sender) = connection.unique_name() else {
        return;
    };
    let sender = sender.trim_start_matches(':').replace('.', "_");
    // Subscribed before asking: an answer that needs no user can come first.
    let subscription = connection.subscribe_to_signal(
        Some(PORTAL_BUS),
        Some(REQUEST),
        Some("Response"),
        Some(&format!("{PORTAL_PATH}/request/{sender}/{token}")),
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            let response = signal
                .parameters
                .try_child_value(0)
                .and_then(|response| response.get::<u32>());
            if response != Some(0) && enabled {
                refused();
            }
        },
    );
    RESPONSE.set(Some(subscription));

    let options = glib::VariantDict::new(None);
    options.insert("handle_token", token);
    options.insert("reason", "Start Cipher when you log in");
    options.insert("autostart", enabled);
    options.insert("commandline", vec![SANDBOXED_COMMAND.to_owned()]);
    let parameters = glib::Variant::tuple_from_iter(["".to_variant(), options.end()]);
    connection.call(
        Some(PORTAL_BUS),
        PORTAL_PATH,
        BACKGROUND,
        "RequestBackground",
        Some(&parameters),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
        move |result| {
            if let Err(err) = result {
                log::warn!("Could not reach the background portal: {err}");
                if enabled && asked {
                    refused();
                }
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_quoted() {
        assert_eq!(exec_argument("/usr/bin/cipher-gtk"), "/usr/bin/cipher-gtk");
        assert_eq!(exec_argument("/a b/c"), "\"/a b/c\"");
        assert_eq!(exec_argument("/a$b"), "\"/a\\\\$b\"");
        assert_eq!(exec_argument("/100%"), "\"/100%%\"");
    }
}
