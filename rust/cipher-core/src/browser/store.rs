// SPDX-License-Identifier: GPL-3.0-only
//! The pairings with browsers, in `Meta/CustomData` under the keys the Python
//! application uses.
//!
//! A revoked pairing stays as an item with an empty value and the time it was
//! revoked. Merging cannot remove items, so taking the item out would let
//! another copy of the safe bring the pairing back.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::xml::Element;
use crate::{Safe, Time};

/// What the key of a pairing's item starts with, before its name.
pub const PAIRING_PREFIX: &str = "Cipher_Browser_";

/// Whether a character of a pairing's name comes back from the file. XML has
/// no way to write the others, and the browser is told the name only once.
pub(super) fn is_storable(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}')
}

/// A browser that may ask for logins.
#[derive(Clone, PartialEq, Eq)]
pub struct Pairing {
    pub name: String,
    /// The browser's public identification key, in base64. Public in name
    /// only: whoever shows it is taken for that browser.
    pub key: String,
}

impl fmt::Debug for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Pairing")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Safe {
    /// The pairings of this safe, by name.
    pub fn browser_pairings(&self) -> Vec<Pairing> {
        // Of two items with one key, the last is the one that counts.
        let items: std::collections::BTreeMap<String, String> =
            self.custom_data().into_iter().collect();
        items
            .into_iter()
            .filter_map(|(key, value)| {
                let name = key.strip_prefix(PAIRING_PREFIX)?.to_owned();
                (!value.is_empty()).then_some(Pairing { name, key: value })
            })
            .collect()
    }

    /// The key paired under this name.
    pub fn browser_pairing(&self, name: &str) -> Option<String> {
        self.browser_pairings()
            .into_iter()
            .find(|pairing| pairing.name == name)
            .map(|pairing| pairing.key)
    }

    /// `name`, or if another key has it, `name (2)` and so on.
    pub fn free_pairing_name(&self, name: &str, key: &str) -> String {
        let taken = |name: &str| self.browser_pairing(name).is_some_and(|other| other != key);
        let mut candidate = name.to_owned();
        let mut number = 2;
        while taken(&candidate) {
            candidate = format!("{name} ({number})");
            number += 1;
        }
        candidate
    }

    fn put_pairing_item(&mut self, name: &str, value: &str) {
        let key = format!("{PAIRING_PREFIX}{name}");
        let major = self.version().major;
        self.set_custom_data(&key, value);
        let Some(item) = self
            .document_mut()
            .root
            .child_mut("Meta")
            .and_then(|meta| meta.child_mut("CustomData"))
            .and_then(|data| {
                data.elements_mut()
                    .filter(|item| item.name == "Item" && item.text_of("Key") == key)
                    .last()
            })
        else {
            return;
        };
        // Later than what was there, whatever the clocks say.
        let now = Time::now();
        let time = match Time::parse(&item.text_of("LastModificationTime")) {
            Some(last) if last >= now => last.plus(1),
            _ => now,
        };
        let element: &mut Element = item;
        element.set_child_text("LastModificationTime", time.encode(major));
    }

    /// Pair a browser's key, under `name` or a free variant of it, which is
    /// returned. An existing pairing with another key is never replaced.
    pub fn add_browser_pairing(&mut self, name: &str, key: &str) -> String {
        let name: String = name.chars().filter(|&c| is_storable(c)).collect();
        let name = self.free_pairing_name(&name, key);
        if self.browser_pairing(&name).as_deref() != Some(key) {
            self.put_pairing_item(&name, key);
        }
        name
    }

    /// Take a browser's access away. `false` if there was no such pairing.
    pub fn revoke_browser_pairing(&mut self, name: &str) -> bool {
        if self.browser_pairing(name).is_none() {
            return false;
        }
        self.put_pairing_item(name, "");
        true
    }

    /// What identifies this safe to the extension: the SHA-256 of the root
    /// group's UUID in lowercase hexadecimal, itself in hexadecimal.
    pub fn browser_hash(&self) -> Option<String> {
        let uuid = self.root_uuid()?.hex().to_ascii_lowercase();
        Some(
            Sha256::digest(uuid.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        )
    }
}
