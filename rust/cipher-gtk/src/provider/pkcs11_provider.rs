// SPDX-License-Identifier: GPL-3.0-only
//! Smart card rows of `gsecrets/provider/pkcs11_provider.py`. No PKCS#11
//! library is loaded, so the only choice is the "no smart card" entry.

use adw::prelude::*;
use gettextrs::gettext;

fn row(subtitle: &str) -> gtk::Widget {
    let row = adw::ComboRow::builder()
        .title(gettext("Smartcard"))
        .subtitle(gettext(subtitle))
        .model(&gtk::StringList::new(&[gettext("No Smartcard").as_str()]))
        .build();

    let button = gtk::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text(gettext("Refresh Certificate List"))
        .valign(gtk::Align::Center)
        .build();
    button.add_css_class("flat");
    // The stack swaps the button for a spinner while the card is scanned.
    let stack = gtk::Stack::new();
    stack.add_named(&button, Some("button"));
    stack.add_named(&adw::Spinner::new(), Some("spinner"));
    stack.set_visible_child(&button);
    row.add_suffix(&stack);
    row.upcast()
}

pub fn unlock_row() -> gtk::Widget {
    row("Select certificate")
}

pub fn create_row() -> gtk::Widget {
    row("Use a smartcard")
}
