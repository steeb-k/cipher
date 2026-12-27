// SPDX-License-Identifier: GPL-3.0-only
//! Mirrors `gsecrets/provider/`: the key providers, their rows, and the key
//! they make together.

pub mod base_provider;
pub mod card;
pub mod file_provider;
pub mod key;
pub mod otp;
pub mod pkcs11_provider;
pub mod rows;
pub mod sim;
pub mod usb;
pub mod yubikey_provider;

use std::sync::{Arc, Mutex, PoisonError};

use otp::{NoKeys, YubiKeys};

static YUBIKEYS: Mutex<Option<Arc<dyn YubiKeys>>> = Mutex::new(None);

/// Where YubiKeys are looked for: USB, except in the headless test session,
/// which never touches devices, and unless a test said otherwise.
pub fn yubikeys() -> Arc<dyn YubiKeys> {
    YUBIKEYS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(|| {
            if std::env::var_os("CIPHER_HEADLESS").is_some() {
                Arc::new(NoKeys)
            } else {
                Arc::new(usb::UsbKeys)
            }
        })
        .clone()
}

/// For tests.
pub fn set_yubikeys(keys: Arc<dyn YubiKeys>) {
    *YUBIKEYS.lock().unwrap_or_else(PoisonError::into_inner) = Some(keys);
}
