// SPDX-License-Identifier: GPL-3.0-only
//! The seam between the application and `cipher-core`.
//!
//! [`SafeSession`] is one safe: a `cipher_core::Session` on a thread of its own
//! and what the main loop knows of it. [`UnlockedSafe`] is what the window and
//! the application ask of an unlocked safe, which `UnlockedDatabase` answers.

mod session;
mod snapshot;
mod worker;

use std::path::PathBuf;

use gtk::glib;

pub use crate::provider::key::Key;
pub use session::{
    cache_dir, data_dir, legacy_recovery_path, BoxedProblem, CopyInfo, CredentialsError, KeyChange,
    KeyChanges, NewSafeError, SafeDetails, SafeHandle, SafeSession, SyncOutcome, UnlockError,
    UnlockInfo, FINGERPRINT_TRIES,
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

/// Whether both lead to one file, through links or not.
pub fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let identity = |path: &std::path::Path| {
        let metadata = std::fs::metadata(path).ok()?;
        Some((metadata.dev(), metadata.ino()))
    };
    a == b || identity(a).is_some_and(|a| Some(a) == identity(b))
}
