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
        // One without a path cannot be opened. Python lists it as "None".
        let Some(path) = file.path() else {
            continue;
        };
        let name = file.basename().unwrap_or_default();
        section.append(
            Some(&name.to_string_lossy()),
            Some(&format!("win.open_database::{}", path.to_string_lossy())),
        );
    }
    if section.n_items() == 0 {
        return None;
    }
    let menu = gio::Menu::new();
    menu.append_section(Some(&gettext("Recent Files")), &section);
    menu.freeze();
    Some(menu)
}
