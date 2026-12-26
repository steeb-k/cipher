// SPDX-License-Identifier: GPL-3.0-only
//! The gettext setup of `gsecrets/main.py.in`.

use gettextrs::LocaleCategory;

use crate::config;

/// Binds the text domain. GtkBuilder translates templates through the same one.
pub fn init() {
    // Python gets this from importing GTK.
    gettextrs::setlocale(LocaleCategory::LcAll, "");
    let bound = gettextrs::bindtextdomain(config::GETTEXT_PACKAGE, config::LOCALEDIR)
        .and_then(|_| gettextrs::bind_textdomain_codeset(config::GETTEXT_PACKAGE, "UTF-8"))
        .and_then(|_| gettextrs::textdomain(config::GETTEXT_PACKAGE));
    if let Err(err) = bound {
        eprintln!(
            "Couldn't bind the gettext translation domain. Some translations won't work.\n{err}"
        );
    }
}
