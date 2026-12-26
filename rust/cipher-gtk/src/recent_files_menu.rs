// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/recent_files_menu.py`.

use adw::prelude::*;
use gettextrs::gettext;
use gtk::gio;

use crate::recent_manager::RecentManager;

/// The menu of recently opened safes, newest first, or `None` when there are
/// none.
pub fn recent_files_menu(recents: &RecentManager) -> Option<gio::Menu> {
    let items = recents.items();
    if items.is_empty() {
        return None;
    }
    let section = gio::Menu::new();
    for file in items.iter().rev() {
        let name = file.basename().unwrap_or_default();
        // Python formats a missing path as "None".
        let path = file
            .path()
            .map_or_else(|| "None".into(), |p| p.to_string_lossy().into_owned());
        section.append(
            Some(&name.to_string_lossy()),
            Some(&format!("win.open_database::{path}")),
        );
    }
    let menu = gio::Menu::new();
    menu.append_section(Some(&gettext("Recent Files")), &section);
    menu.freeze();
    Some(menu)
}
