// SPDX-License-Identifier: GPL-3.0-only
//! Getting at the backups of a safe: saying how old each is and saving a copy
//! of one where the user chooses. It is never put over a safe from here. The
//! backups themselves are taken by `cipher_core::FileStorage`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use cipher_core::BackupKind;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::safe::SafeSession;
use crate::widgets::window::Window;

/// When something was written, for the user.
pub fn date(written: SystemTime) -> String {
    written
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| glib::DateTime::from_unix_local(time.as_secs() as i64).ok())
        .and_then(|time| time.format("%e %b %Y %R").ok())
        .map_or_else(
            || gettext("an unknown date"),
            |time| time.trim_start().to_owned(),
        )
}

/// Copies `backup` to `destination` and returns what to tell of it. No safe
/// that is open anywhere is written over.
pub fn save_to(window: &Window, safe: &Path, backup: &Path, destination: &Path) -> String {
    let open = window
        .application()
        .is_some_and(|app| crate::application::is_safe_open(&app, destination));
    if open {
        return gettext("That safe is open. Choose another name for the copy.");
    }
    // It may be damaged, or on its way from another device.
    if crate::safe::same_file(safe, destination) {
        return gettext("That is where the safe itself goes. Choose another name for the copy.");
    }
    let written = std::fs::read(backup)
        .map_err(|err| err.to_string())
        .and_then(|bytes| {
            gio::File::for_path(destination)
                .replace_contents(
                    &bytes,
                    None,
                    false,
                    gio::FileCreateFlags::REPLACE_DESTINATION | gio::FileCreateFlags::PRIVATE,
                    gio::Cancellable::NONE,
                )
                .map(|_| ())
                .map_err(|err| err.to_string())
        });
    match written {
        Ok(()) => gettext("Copy saved"),
        Err(err) => {
            log::error!("Could not save a copy of the backup: {err}");
            gettext("Could not save the copy. Try another folder.")
        }
    }
}

/// Asks where to put a copy of a backup of `session`'s safe, and tells `done`
/// how it went.
pub fn choose_and_save(
    window: &Window,
    session: &SafeSession,
    kind: BackupKind,
    done: impl FnOnce(&str) + 'static,
) {
    let stem = session
        .path()
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = match kind {
        BackupKind::Recent => format!("{stem} (backup).kdbx"),
        BackupKind::Daily => format!("{stem} (daily backup).kdbx"),
    };
    let chooser = gtk::FileDialog::builder()
        .title(gettext("Save a Copy"))
        .initial_name(name)
        .build();
    let parent = window.clone();
    let session = session.clone();
    chooser.save(
        Some(window),
        gio::Cancellable::NONE,
        move |result| match result.map(|file| file.path()) {
            Ok(Some(destination)) => {
                glib::spawn_future_local(async move {
                    done(&save_latest_to(&parent, &session, kind, &destination).await);
                });
            }
            Ok(None) => done(&gettext("File does not have a valid path")),
            Err(err) => {
                if !err.matches(gtk::DialogError::Dismissed) {
                    log::error!("Could not save a copy of the backup: {err}");
                }
            }
        },
    );
}

/// Copies the backup of this kind there is now: a save may have replaced the
/// one that was there when it was offered.
pub async fn save_latest_to(
    window: &Window,
    session: &SafeSession,
    kind: BackupKind,
    destination: &Path,
) -> String {
    let backups = session.backups().await.unwrap_or_default();
    match backups.into_iter().find(|backup| backup.kind == kind) {
        Some(backup) => save_to(window, &session.path(), &backup.path, destination),
        None => gettext("The backup is not there anymore"),
    }
}
