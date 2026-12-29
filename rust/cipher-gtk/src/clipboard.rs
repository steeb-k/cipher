// SPDX-License-Identifier: GPL-3.0-only
//! The one way a secret gets onto the clipboard. It needs no safe: the
//! password generator copies without one.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use gettextrs::gettext;
use gtk::{gdk, glib};

use crate::config_manager;

mod wayland;

pub use wayland::start;

/// What was copied last, and by whom.
#[derive(Clone)]
enum Copied {
    /// By ourselves, with this number.
    Wayland(u64),
    Gtk(gdk::Clipboard, gdk::ContentProvider),
}

thread_local! {
    static COPIED: RefCell<Option<Copied>> = const { RefCell::new(None) };
    static COPIES: Cell<u64> = const { Cell::new(0) };
}

/// `send_to_clipboard`: copies, says so in `overlay`, and empties the
/// clipboard after the configured time if it still holds this.
pub fn copy_and_clear_later(
    window: &impl IsA<gtk::Window>,
    text: &str,
    message: &str,
    overlay: &adw::ToastOverlay,
) {
    let message = if message.is_empty() {
        gettext("Copied")
    } else {
        message.to_owned()
    };
    if copy(&window.upcast_ref::<gtk::Window>().clipboard(), text) {
        overlay.add_toast(adw::Toast::new(&message));
    }
}

/// The same without a word, as the toolkit copies. Whether that worked.
fn copy(clipboard: &gdk::Clipboard, text: &str) -> bool {
    COPIES.set(COPIES.get() + 1);
    if wayland::copy(text) {
        clear_later(Copied::Wayland(COPIES.get()));
        return true;
    }
    // Not on Wayland, or without a key or a click. The hint by which clipboard
    // managers know not to keep something is only half given by GTK, see
    // `wayland`.
    let content = gdk::ContentProvider::new_union(&[
        gdk::ContentProvider::for_value(&text.to_value()),
        gdk::ContentProvider::for_bytes(
            "x-kde-passwordManagerHint",
            &glib::Bytes::from_static(b"secret"),
        ),
    ]);
    if let Err(err) = clipboard.set_content(Some(&content)) {
        log::error!("Could not copy to the clipboard: {err}");
        return false;
    }
    clear_later(Copied::Gtk(clipboard.clone(), content));
    true
}

fn clear_later(copied: Copied) {
    COPIED.set(Some(copied.clone()));
    let seconds = config_manager::get_clear_clipboard().max(0) as u32;
    // Python waits for the window to be focused again. By then the password
    // was pasted elsewhere, and stays as long as the user does. Without the
    // focus a compositor may refuse to set the clipboard, but not that what is
    // on it is withdrawn, which GTK does first.
    glib::timeout_add_seconds_local_once(seconds, move || clear(&copied));
}

/// Empty the clipboard if it still holds this.
fn clear(copied: &Copied) {
    match copied {
        Copied::Wayland(number) if *number == COPIES.get() => wayland::clear(),
        Copied::Gtk(clipboard, content) if clipboard.content().as_ref() == Some(content) => {
            let _ = clipboard.set_content(None::<&gdk::ContentProvider>);
        }
        _ => (),
    }
}

/// The application ends. GTK gives what it has on the clipboard to a clipboard
/// manager then, which on X11 keeps it.
pub fn clear_at_exit() {
    if let Some(copied) = COPIED.take() {
        clear(&copied);
    }
}

/// Have what the user copies or cuts out of a password field treated like what
/// the copy buttons copy. The toolkit does neither while the text is hidden.
/// What is only selected is not covered: that goes to the primary selection.
pub fn guard_field(field: &impl IsA<gtk::Editable>) {
    let mut inner = field.clone().upcast::<gtk::Editable>();
    while let Some(delegate) = inner.delegate() {
        inner = delegate;
    }
    let Ok(text) = inner.downcast::<gtk::Text>() else {
        return;
    };
    for (signal, cut) in [("copy-clipboard", false), ("cut-clipboard", true)] {
        text.connect_local(signal, false, move |values| {
            let text = values[0].get::<gtk::Text>().ok()?;
            if !text.property::<bool>("visibility") || (cut && !text.is_editable()) {
                return None;
            }
            let (start, end) = text.selection_bounds()?;
            text.stop_signal_emission_by_name(signal);
            if copy(&text.clipboard(), &text.chars(start, end)) && cut {
                text.delete_selection();
            }
            None
        });
    }
}

/// The same for a label that shows a password.
pub fn guard_label(label: &gtk::Label) {
    label.connect_copy_clipboard(|label| {
        let Some((start, end)) = label.selection_bounds() else {
            return;
        };
        label.stop_signal_emission_by_name("copy-clipboard");
        let selected: String = label
            .text()
            .chars()
            .skip(start as usize)
            .take((end - start) as usize)
            .collect();
        copy(&label.clipboard(), &selected);
    });
}
