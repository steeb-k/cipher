// SPDX-License-Identifier: GPL-3.0-only
//! Rows of `gsecrets/provider/file_provider.py`.

use adw::prelude::*;
use gettextrs::gettext;

fn flat_button(icon: &str, tooltip: &str) -> gtk::Button {
    let button = gtk::Button::builder()
        .icon_name(icon)
        .tooltip_text(gettext(tooltip))
        .valign(gtk::Align::Center)
        .build();
    // Not `css_classes`, which would drop the `image-button` class.
    button.add_css_class("flat");
    button
}

pub fn unlock_row() -> gtk::Widget {
    let row = adw::ActionRow::builder()
        .title(gettext("Keyfile"))
        .subtitle(gettext("Select keyfile"))
        .build();
    row.add_suffix(&flat_button("folder-open-symbolic", "Select Keyfile"));
    let clear = flat_button("edit-delete-symbolic", "Clear Keyfile");
    clear.set_visible(false);
    row.add_suffix(&clear);
    row.upcast()
}

pub fn create_row() -> gtk::Widget {
    let row = adw::ActionRow::builder()
        .title(gettext("Keyfile"))
        .subtitle(gettext("Use a file to increase security"))
        .build();
    row.add_suffix(&flat_button("document-new-symbolic", "Generate Keyfile"));
    let clear = flat_button("edit-delete-symbolic", "Clear Keyfile");
    clear.set_visible(false);
    row.add_suffix(&clear);
    row.upcast()
}
