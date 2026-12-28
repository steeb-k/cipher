// SPDX-License-Identifier: GPL-3.0-only
//! The seam between the application and `cipher-core`.
//!
//! [`SafeSession`] is one safe: a `cipher_core::Session` on a thread of its own
//! and what the main loop knows of it. [`UnlockedSafe`] is what the window and
//! the application ask of an unlocked safe, which `UnlockedDatabase` answers.

mod session;
mod snapshot;
mod worker;

use std::path::{Path, PathBuf};

use gtk::glib;

pub use crate::provider::key::Key;
pub use session::{
    backup_dir, cache_dir, data_dir, legacy_recovery_path, BoxedProblem, CopyInfo,
    CredentialsError, KeyChange, KeyChanges, Merged, NewSafeError, SafeDetails, SafeHandle,
    SafeSession, SyncOutcome, UnlockError, UnlockInfo, FINGERPRINT_TRIES,
};
pub use snapshot::{Attribute, Changes, EntryDetail, Item, Snapshot, Version};
pub(crate) use worker::Worker;

/// What the window and the application ask of an unlocked safe: the parts of
/// `UnlockedDatabase` and `DatabaseManager` that the shell calls. The window
/// holds one once `Window::set_unlocked_safe` is called.
pub trait UnlockedSafe {
    /// `database_manager.path`.
    fn path(&self) -> PathBuf;
    /// `database_manager.props.locked`.
    fn is_locked(&self) -> bool;
    /// `database_manager.is_dirty`.
    fn is_dirty(&self) -> bool;
    /// `database_manager.mark_clean`: the user chose to lose the changes.
    fn mark_clean(&self);
    /// Something is being read, written or changed right now.
    fn is_busy(&self) -> bool;
    /// Calls `done` when everything asked for until now is through.
    fn when_idle(&self, done: Box<dyn FnOnce()>);
    /// `UnlockedDatabase.auto_save_database`.
    fn auto_save(&self);
    /// `UnlockedDatabase.inner_dispose`.
    fn dispose(&self);
    /// `UnlockedDatabase.cleanup`, when the window is unrealized.
    fn cleanup(&self);
    /// `UnlockedDatabase.start_database_lock_timer`.
    fn start_lock_timer(&self);
    /// `UnlockedDatabase.lock_safe`.
    fn lock(&self);
    /// The rest of `Window.execute_database_action`: `name` is the action
    /// without the `win.` prefix.
    fn activate(&self, name: &str, param: Option<&glib::Variant>);
    /// `UnlockedDatabase.go_back`.
    fn go_back(&self);
    /// `UnlockedDatabase.synchronize(save=True, on_done=...)`. `asked` is for
    /// a save that the user chose, which also puts back a file that is gone.
    fn save(&self, asked: bool, on_done: Box<dyn FnOnce(bool)>);
    /// `UnlockedDatabase.problem is not None`.
    fn has_problem(&self) -> bool;
    /// `UnlockedDatabase.present_unsaved_dialog`.
    fn present_unsaved_dialog(&self, quitting: bool);
    /// `UnlockedDatabase.save_before_exit`, blocking: there is no main loop
    /// left.
    fn save_before_exit(&self);
    /// The same while the main loop runs; `on_done` is called once.
    fn save_before_exit_then(&self, on_done: Box<dyn FnOnce()>) {
        self.save_before_exit();
        on_done();
    }
    /// `UnlockedDatabase.send_to_clipboard`, which clears it again later.
    fn send_to_clipboard(&self, text: &str, message: &str, toast_overlay: &adw::ToastOverlay);
    /// The session behind it, to unlock it again.
    fn session(&self) -> Option<SafeSession> {
        None
    }
}

/// Whether both lead to one file: through links or not, and as the document
/// portal of Flatpak shows it or where it really is.
pub fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let identity = |path: &Path| {
        let metadata = std::fs::metadata(path).ok()?;
        Some((metadata.dev(), metadata.ino()))
    };
    let same = |a: &Path, b: &Path| a == b || identity(a).is_some_and(|a| Some(a) == identity(b));
    same(a, b) || same(&real_path(a), &real_path(b))
}

/// Whether the document portal is what shows this file. Its attribute stays on
/// a copy that is made with all attributes, which is another file.
fn is_in_portal(path: &Path) -> bool {
    let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let path = real(path);
    [
        glib::user_runtime_dir().join("doc"),
        PathBuf::from("/run/flatpak/doc"),
    ]
    .iter()
    .any(|portal| path.starts_with(real(portal)))
}

/// Where the file is for the user, if this is what the document portal shows
/// of it and the portal says so.
pub fn portal_host_path(path: &Path) -> Option<PathBuf> {
    use gtk::gio::prelude::FileExt;
    if !is_in_portal(path) {
        return None;
    }
    let attribute = "xattr::document-portal.host-path";
    let info = gtk::gio::File::for_path(path)
        .query_info(
            attribute,
            gtk::gio::FileQueryInfoFlags::NONE,
            gtk::gio::Cancellable::NONE,
        )
        .ok()?;
    let value = info.attribute_as_string(attribute)?;
    Some(unescape(&value))
}

/// GIO shows the bytes of an extended attribute that are not printable ASCII
/// as `\xNN`, as those of most languages' letters.
fn unescape(value: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        let escaped = (first == b'\\')
            .then(|| after.strip_prefix(b"x")?.split_at_checked(2))
            .flatten()
            .and_then(|(hex, after)| {
                let hex = std::str::from_utf8(hex).ok()?;
                Some((u8::from_str_radix(hex, 16).ok()?, after))
            });
        let (byte, after) = escaped.unwrap_or((first, after));
        bytes.push(byte);
        rest = after;
    }
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

/// One spelling of where a file is, also while it is not there.
fn real_path(path: &Path) -> PathBuf {
    let path = portal_host_path(path).unwrap_or_else(|| path.to_owned());
    if let Ok(real) = std::fs::canonicalize(&path) {
        return real;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map(|parent| parent.join(name))
            .unwrap_or(path),
        _ => path,
    }
}
