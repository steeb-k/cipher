// SPDX-License-Identifier: GPL-3.0-only
//! Mirrors `gsecrets/provider/`. Key files work; the smart card and YubiKey
//! modules only build their rows, which no page shows until they can do
//! something.

pub mod base_provider;
pub mod file_provider;
pub mod pkcs11_provider;
pub mod yubikey_provider;
