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

/// What the key of the item with the user's own label for a pairing starts
/// with, before the pairing's name. Not a pairing to anyone who reads by
/// [`PAIRING_PREFIX`].
const LABEL_PREFIX: &str = "Cipher_BrowserLabel_";

/// Starts the part of a generated name that only tells pairings apart:
/// `"<name>\u{2063} #1a2b3c"`. The character cannot be seen, and nobody types
/// it, so a name that a user chose is never cut short.
const TAG_MARK: char = '\u{2063}';
const TAG_DIGITS: usize = 6;
/// The longest label, in characters.
const MAX_LABEL: usize = 100;

/// A pairing's name as it is shown: without the part that only tells generated
/// names apart.
pub fn shown_pairing_name(name: &str) -> String {
    let Some((shown, rest)) = name.split_once(TAG_MARK) else {
        return name.to_owned();
    };
    let tag = rest.strip_prefix(" #").and_then(|r| r.get(..TAG_DIGITS));
    match tag {
        // What follows it is the number `free_pairing_name` adds.
        Some(tag) if tag.bytes().all(|b| b.is_ascii_hexdigit()) => {
            format!("{shown}{}", &rest[2 + TAG_DIGITS..])
        }
        _ => name.to_owned(),
    }
}

/// `text` as a label: one line, nothing that reorders what is around it, and
/// not too long. Empty if there would be nothing to see.
pub fn pairing_label(text: &str) -> String {
    let kept: String = text
        .chars()
        .filter(|&c| {
            is_storable(c)
                && !matches!(
                    c,
                    TAG_MARK
                        | '\u{61c}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    let short: String = kept.trim().chars().take(MAX_LABEL).collect();
    if short.chars().all(is_blank) {
        return String::new();
    }
    short.trim_end().to_owned()
}

/// Whether a character leaves nothing to see: spaces, joiners and fillers.
fn is_blank(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '\u{ad}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Whether a character of a pairing's name comes back from the file. XML has
/// no way to write the others, and the browser is told the name only once.
pub(super) fn is_storable(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}')
}

/// A browser that may ask for logins.
#[derive(Clone, PartialEq, Eq)]
pub struct Pairing {
    /// What the browser knows the pairing by, and part of its item's key: it
    /// never changes.
    pub name: String,
    /// What the user renamed it to; empty if not.
    pub label: String,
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

impl Pairing {
    /// What to call this pairing in front of the user.
    pub fn shown_name(&self) -> String {
        match self.label.as_str() {
            "" => shown_pairing_name(&self.name),
            label => label.to_owned(),
        }
    }
}

impl Safe {
    /// The pairings of this safe, by name.
    pub fn browser_pairings(&self) -> Vec<Pairing> {
        // Of two items with one key, the last is the one that counts.
        let items: std::collections::BTreeMap<String, String> =
            self.custom_data().into_iter().collect();
        items
            .iter()
            .filter_map(|(key, value)| {
                let name = key.strip_prefix(PAIRING_PREFIX)?.to_owned();
                let label = items
                    .get(&format!("{LABEL_PREFIX}{name}"))
                    .map(|label| pairing_label(label))
                    .unwrap_or_default();
                (!value.is_empty()).then(|| Pairing {
                    name,
                    label,
                    key: value.clone(),
                })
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

    /// Set a custom data item and stamp it, so that the merge takes the newer.
    fn put_stamped_item(&mut self, key: String, value: &str) {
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
            self.put_stamped_item(format!("{PAIRING_PREFIX}{name}"), key);
            self.clear_label(&name);
        }
        name
    }

    /// Pair a browser's key under a generated name, and return what it is
    /// stored as. `shown` gets ` (2)` and so on if a pairing is already shown
    /// that way. The stored name ends in a part made from the key (see
    /// [`shown_pairing_name`]), so that two devices that are not in touch
    /// cannot make the same one, however alike they are.
    pub fn add_generated_browser_pairing(&mut self, shown: &str, key: &str) -> String {
        let pairings = self.browser_pairings();
        if let Some(there) = pairings.iter().find(|pairing| pairing.key == key) {
            return there.name.clone();
        }
        let shown = pairing_label(shown);
        let taken = |candidate: &str| {
            pairings.iter().any(|pairing| {
                pairing.label == candidate || shown_pairing_name(&pairing.name) == candidate
            })
        };
        let mut candidate = shown.clone();
        let mut number = 2;
        while taken(&candidate) {
            candidate = format!("{shown} ({number})");
            number += 1;
        }
        let tag: String = Sha256::digest(key.as_bytes())
            .iter()
            .take(TAG_DIGITS / 2)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.add_browser_pairing(&format!("{candidate}{TAG_MARK} #{tag}"), key)
    }

    /// Give a pairing a label of the user's own; an empty one brings back the
    /// name. The browser's pairing is not touched. `false` if there was no
    /// such pairing.
    pub fn rename_browser_pairing(&mut self, name: &str, label: &str) -> bool {
        let Some(pairing) = self
            .browser_pairings()
            .into_iter()
            .find(|pairing| pairing.name == name)
        else {
            return false;
        };
        let mut label = pairing_label(label);
        if label == shown_pairing_name(name) {
            label.clear();
        }
        if label != pairing.label {
            self.put_stamped_item(format!("{LABEL_PREFIX}{name}"), &label);
        }
        true
    }

    fn clear_label(&mut self, name: &str) {
        let key = format!("{LABEL_PREFIX}{name}");
        let labeled = self
            .custom_data()
            .iter()
            .any(|(there, value)| *there == key && !value.is_empty());
        if labeled {
            self.put_stamped_item(key, "");
        }
    }

    /// Take a browser's access away. `false` if there was no such pairing.
    pub fn revoke_browser_pairing(&mut self, name: &str) -> bool {
        if self.browser_pairing(name).is_none() {
            return false;
        }
        self.put_stamped_item(format!("{PAIRING_PREFIX}{name}"), "");
        self.clear_label(name);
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
