// SPDX-License-Identifier: GPL-3.0-only
//! The KeePass icon numbers and what stands for each (`safe_element.py`), and
//! how an entry's icon is shown.

use gtk::prelude::*;
use gtk::{gdk, glib};

use crate::safe::{Item, Snapshot};

/// Symbolic icon name, and whether the icon picker offers it.
pub const ICONS: [(&str, bool); 69] = [
    ("dialog-password-symbolic", true),
    ("network-wired-symbolic", true),
    ("dialog-warning-symbolic", false),
    ("network-server-symbolic", false),
    ("document-edit-symbolic", false),
    ("media-view-subtitles-symbolic", false),
    ("application-x-addon-symbolic", false),
    ("notepad-symbolic", false),
    ("network-wired-symbolic", false),
    ("send-symbolic", true),
    ("text-x-generic-symbolic", false),
    ("camera-photo-symbolic", false),
    ("network-wireless-signal-excellent-symbolic", true),
    ("dialog-password-symbolic", false),
    ("colorimeter-colorhug-symbolic", false),
    ("scanner-symbolic", false),
    ("user-available-symbolic", true),
    ("media-optical-cd-audio-symbolic", false),
    ("video-display-symbolic", false),
    ("mail-unread-symbolic", true),
    ("settings-symbolic", false),
    ("edit-paste-symbolic", false),
    ("edit-paste-symbolic", false),
    ("display-with-window-symbolic", true),
    ("uninterruptible-power-supply-symbolic", false),
    ("mail-unread-symbolic", false),
    ("media-floppy-symbolic", false),
    ("drive-harddisk-symbolic", true),
    ("dialog-password-symbolic", false),
    ("airplane-mode-symbolic", true),
    ("terminal-symbolic", true),
    ("printer-symbolic", false),
    ("image-x-generic-symbolic", false),
    ("edit-select-all-symbolic", false),
    ("preferences-system-symbolic", true),
    ("network-workgroup-symbolic", false),
    ("dialog-password-symbolic", false),
    ("auth-fingerprint-symbolic", true),
    ("drive-harddisk-symbolic", false),
    ("document-open-recent-symbolic", false),
    ("system-search-symbolic", false),
    ("applications-games-symbolic", true),
    ("media-flash-symbolic", false),
    ("user-trash-symbolic", false),
    ("notepad-symbolic", false),
    ("edit-delete-symbolic", false),
    ("dialog-question-symbolic", false),
    ("package-x-generic-symbolic", false),
    ("folder-symbolic", true),
    ("folder-open-symbolic", false),
    ("document-open-symbolic", false),
    ("system-lock-screen-symbolic", true),
    ("rotation-locked-symbolic", false),
    ("object-select-symbolic", false),
    ("document-edit-symbolic", false),
    ("image-x-generic-symbolic", false),
    ("open-book-symbolic", true),
    ("view-list-symbolic", false),
    ("avatar-default-symbolic", true),
    ("applications-engineering-symbolic", false),
    ("go-home-symbolic", false),
    ("starred-symbolic", true),
    ("start-here-symbolic", false),
    ("dialog-password-symbolic", false),
    ("start-here-symbolic", false),
    ("open-book-symbolic", false),
    ("money-symbolic", true),
    ("application-certificate-symbolic", false),
    ("phone-apple-iphone-symbolic", true),
];

/// `SafeElement.icon_name`; an unknown number counts as the first.
pub fn icon_name(number: u32) -> &'static str {
    ICONS.get(number as usize).unwrap_or(&ICONS[0]).0
}

/// An entry's own picture, if it has one that can be read.
pub fn custom_texture(item: &Item, snapshot: &Snapshot) -> Option<gdk::Texture> {
    let data = snapshot.custom_icons.get(&item.custom_icon?)?;
    gdk::Texture::from_bytes(&glib::Bytes::from(data.as_slice())).ok()
}

/// Shows the entry's icon in `image`: its own picture, or the symbolic icon.
pub fn set_entry_icon(image: &gtk::Image, item: &Item, snapshot: &Snapshot) {
    match custom_texture(item, snapshot) {
        Some(texture) => {
            image.set_paintable(Some(&texture));
            image.set_pixel_size(24);
            image.remove_css_class("colored");
        }
        None => {
            image.set_pixel_size(-1);
            image.set_icon_name(Some(icon_name(item.icon)));
            image.add_css_class("colored");
        }
    }
}
