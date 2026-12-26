// SPDX-License-Identifier: GPL-3.0-only
//! Mirrors `gsecrets/provider/`: the rows that the key providers add to the
//! unlock, create and safe settings pages. The rows are real widgets; no key
//! file is read and no hardware is queried.

pub mod base_provider;
pub mod file_provider;
pub mod pkcs11_provider;
pub mod yubikey_provider;

/// Rows for the unlock page. The YubiKey row appears only when a key is found,
/// and nothing looks for one yet.
pub fn unlock_rows() -> Vec<gtk::Widget> {
    vec![file_provider::unlock_row(), pkcs11_provider::unlock_row()]
}

/// Rows for the create and safe settings pages.
pub fn create_rows() -> Vec<gtk::Widget> {
    vec![file_provider::create_row(), pkcs11_provider::create_row()]
}
