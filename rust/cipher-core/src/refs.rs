// SPDX-License-Identifier: GPL-3.0-only
//! Field references as they are shown and handed on: resolved where that can
//! be done, and as written where it cannot. See `docs/references.md`.

use zeroize::Zeroizing;

use crate::{Safe, Uuid};

impl Safe {
    /// `value` with its field references replaced. One that refers to nothing
    /// or goes around in a circle is left as it is written.
    pub fn resolve(&self, value: &str) -> Zeroizing<String> {
        self.dereference(value)
            .unwrap_or_else(|| Zeroizing::new(value.to_owned()))
    }

    /// A string field of an entry with its references replaced; empty if the
    /// entry does not have it, `None` if there is no such entry.
    pub fn resolved_field(&self, id: Uuid, key: &str) -> Option<Zeroizing<String>> {
        let value = self.entry(id)?.field(key).unwrap_or_default();
        Some(self.resolve(&value))
    }
}
