// SPDX-License-Identifier: GPL-3.0-only
//! The rows of all key providers together: `gsecrets/provider/providers.py`.

use std::path::Path;

use adw::prelude::*;
use gettextrs::gettext;
use zeroize::Zeroizing;

use super::card::CardError;
use super::file_provider::{KeyfileRow, CONFIG_NAME as FILE_CONFIG};
use super::key::Key;
use super::pkcs11_provider::{SmartCardRow, CONFIG_NAME as CARD_CONFIG};
use super::yubikey_provider::{YubiKeyRow, CONFIG_NAME as TOKEN_CONFIG};
use crate::safe::{KeyChange, KeyChanges};
use crate::widgets::window::Window;

/// A password row on its own, for a question in a dialog. The row has to be
/// in a list.
pub(crate) fn password_list(title: &str) -> (gtk::ListBox, adw::PasswordEntryRow) {
    let entry = adw::PasswordEntryRow::builder()
        .activates_default(true)
        .title(title)
        .build();
    crate::clipboard::guard_field(&entry);
    let list = gtk::ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    list.add_css_class("boxed-list");
    list.append(&entry);
    (list, entry)
}

/// A toast on the dialog or the window that `widget` is in.
pub(crate) fn notify(widget: &impl IsA<gtk::Widget>, message: &str) {
    if let Some(dialog) = widget
        .ancestor(adw::PreferencesDialog::static_type())
        .and_downcast::<adw::PreferencesDialog>()
    {
        dialog.add_toast(adw::Toast::new(message));
    } else if let Some(window) = widget.root().and_downcast::<Window>() {
        window.send_notification(message);
    }
}

/// Asks for the key to be touched, or takes that back.
pub(crate) fn show_touch(widget: &impl IsA<gtk::Widget>, waiting: bool) {
    if widget
        .ancestor(adw::PreferencesDialog::static_type())
        .is_some()
    {
        if waiting {
            notify(widget, &gettext("Touch YubiKey"));
        }
    } else if let Some(window) = widget.root().and_downcast::<Window>() {
        if waiting {
            window.show_banner(&gettext("Touch YubiKey"));
        } else {
            window.close_banner();
        }
    }
}

/// Why the chosen providers did not give a key.
#[derive(Debug, thiserror::Error)]
pub enum RowError {
    #[error("the key file could not be read")]
    KeyFile,
    #[error("{0}")]
    Card(#[from] CardError),
}

impl RowError {
    /// What to tell the user.
    pub fn message(&self) -> String {
        match self {
            Self::KeyFile => gettext("Could not load keyfile"),
            Self::Card(CardError::NeedsPin) => gettext("Unlock your smartcard"),
            Self::Card(CardError::Ambiguous) => {
                gettext("More than one certificate on the smartcard has this name")
            }
            Self::Card(err) => crate::causes::card(err),
        }
    }
}

/// The rows of one page, in the order in which their parts are joined.
#[derive(Clone)]
pub struct ProviderRows {
    pub keyfile: KeyfileRow,
    pub card: SmartCardRow,
    pub token: YubiKeyRow,
}

impl ProviderRows {
    pub fn for_unlocking(safe: Option<&Path>) -> Self {
        Self {
            keyfile: KeyfileRow::for_unlocking(safe),
            card: SmartCardRow::for_unlocking(safe),
            token: YubiKeyRow::for_unlocking(safe),
        }
    }

    pub fn for_creating() -> Self {
        Self {
            keyfile: KeyfileRow::for_creating(),
            card: SmartCardRow::for_creating(),
            token: YubiKeyRow::for_creating(),
        }
    }

    pub fn add_to(&self, group: &adw::PreferencesGroup) {
        group.add(self.keyfile.widget());
        group.add(self.card.widget());
        group.add(self.token.widget());
    }

    pub fn clear(&self) {
        self.keyfile.clear();
        self.card.clear();
        self.token.clear();
    }

    /// The key that the password and what is chosen make. Waits for what is
    /// still being read, and asks the smart card.
    pub async fn key(&self, password: Zeroizing<String>) -> Result<Key, RowError> {
        // On the unlock page a remembered key file that cannot be read is
        // left out, as in Python; `keyfile` says so itself.
        let readable = self.keyfile.settled().await;
        if !readable {
            return Err(RowError::KeyFile);
        }
        let card = self.card.signature().await?;
        self.token.settled().await;
        // It may have been plugged in since the page appeared.
        if self.token.missing() {
            self.token.refresh(false);
            self.token.settled().await;
        }
        Ok(Key {
            password: Some(password),
            file: self.keyfile.key(),
            card,
            token: self.token.token(),
        })
    }

    /// The YubiKey that opened the safe last is not connected.
    pub fn token_missing(&self) -> bool {
        self.token.missing()
    }

    /// What the rows ask for in the safe settings, with the password left as
    /// it is.
    pub async fn changes(&self) -> Result<KeyChanges, RowError> {
        if !self.keyfile.settled().await {
            return Err(RowError::KeyFile);
        }
        let card = self.card.change().await?;
        self.token.settled().await;
        Ok(KeyChanges {
            password: KeyChange::Keep,
            file: self.keyfile.change(),
            card,
            token: self.token.change(),
        })
    }

    /// What to remember about the providers of `key`, as Python saves it.
    pub fn configuration(&self, key_file: bool) -> serde_json::Map<String, serde_json::Value> {
        let mut config = serde_json::Map::new();
        if let Some(path) = self.keyfile.path().filter(|_| key_file) {
            config.insert(
                FILE_CONFIG.into(),
                serde_json::json!({"url": path.to_string_lossy()}),
            );
        }
        if let Some(label) = self.card.selected_label() {
            config.insert(CARD_CONFIG.into(), serde_json::json!({"label": label}));
        }
        if let Some(info) = self.token.selected() {
            config.insert(
                TOKEN_CONFIG.into(),
                serde_json::json!({"serial": info.serial(), "slot": info.slot()}),
            );
        }
        config
    }
}
