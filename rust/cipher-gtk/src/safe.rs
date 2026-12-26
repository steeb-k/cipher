// SPDX-License-Identifier: GPL-3.0-only
//! The seam to the core integration: everything that needs a safe passes
//! through here. The shell is complete up to these calls; nothing below opens,
//! unlocks or writes a safe yet.

use std::path::{Path, PathBuf};

use gtk::prelude::*;
use gtk::{gio, glib};

use crate::unlock_database::UnlockDatabase;
use crate::widgets::window::{View, Window};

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
    /// `database_manager.mark_clean`.
    fn mark_clean(&self);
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
    /// `UnlockedDatabase.synchronize(save=True, on_done=...)`.
    fn save(&self, on_done: Box<dyn FnOnce(bool)>);
    /// `UnlockedDatabase.problem is not None`.
    fn has_problem(&self) -> bool;
    /// `UnlockedDatabase.present_unsaved_dialog`.
    fn present_unsaved_dialog(&self, quitting: bool);
    /// `UnlockedDatabase.save_before_exit`.
    fn save_before_exit(&self);
    /// `UnlockedDatabase.send_to_clipboard`, which clears it again later.
    fn send_to_clipboard(&self, text: &str, message: &str, toast_overlay: &adw::ToastOverlay);
}

/// The unlock page for `file` is being set up.
///
/// TODO core: `UnlockDatabase.__init__` creates the `DatabaseManager` here (or
/// reuses the window's, when it has this safe already) and asks the key
/// providers for their unlock rows.
pub fn open_safe(_window: &Window, file: &gio::File, _page: &UnlockDatabase) {
    log::debug!("TODO core: open {:?}", file.path());
}

/// The unlock button.
///
/// TODO core: `UnlockDatabase._on_unlock_button_clicked`,
/// `_on_generated_composite_key`, `_open_database` and `_unlock_callback`.
pub fn unlock(_window: &Window, _page: &UnlockDatabase) {
    log::info!("TODO core: unlocking is not implemented");
}

/// The stock database has been copied to `path`.
///
/// TODO core: `Window.create_new_database` unlocks the copy with the stock
/// password first, and reports "Could not create new Safe" if that fails. Only
/// then does Python show the create page.
pub fn new_safe_copied(window: &Window, path: &Path) {
    let page = crate::create_database::CreateDatabase::new(path);
    window.set_create_page(&page);
    window.set_view(View::CreateDatabase);
}

/// The create button of the create page.
///
/// TODO core: `CreateDatabase._on_create_button_clicked`,
/// `_on_generate_composite_key` and `_on_set_credentials`.
pub fn set_credentials(_path: &Path) {
    log::info!("TODO core: setting the credentials is not implemented");
}
