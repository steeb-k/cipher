// SPDX-License-Identifier: GPL-3.0-only
//! The password audit: weak and reused passwords, and the breach check against
//! Have I Been Pwned's range API. This module makes no network requests; the
//! caller gives it a [`BreachSource`] that does. See `docs/audit.md`.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use sha1::{Digest, Sha1};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Safe, Uuid};

/// Where the range of a hash prefix is asked for, the prefix appended.
pub const BREACH_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

/// How strong a password is, from zxcvbn's score of 0 to 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    Insecure,
    Weak,
    Good,
}

/// zxcvbn's score, 0 to 4; 0 for an empty password.
pub fn password_score(password: &str) -> u8 {
    if password.is_empty() {
        return 0;
    }
    u8::from(zxcvbn::zxcvbn(password, &[]).score())
}

pub fn password_strength(password: &str) -> Strength {
    match password_score(password) {
        0 => Strength::Insecure,
        1 => Strength::Weak,
        _ => Strength::Good,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AuditOptions {
    /// Whether entries in the recycle bin are looked at.
    pub include_recycled: bool,
}

#[allow(clippy::derivable_impls)] // Said outright, since it differs from search.
impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            include_recycled: false,
        }
    }
}

/// What the audit page shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Audit {
    /// Entries with a weak or insecure password, in the order of the file.
    pub weak: Vec<(Uuid, Strength)>,
    /// Entries sharing a password, one list for each such password.
    pub reused: Vec<Vec<Uuid>>,
    /// How many passwords only one entry has.
    pub unique: usize,
}

/// The entries with a password, each with the password it stands for and
/// whether it only refers to another entry's.
fn passwords(safe: &Safe, options: AuditOptions) -> Vec<(Uuid, Zeroizing<String>, bool)> {
    let recycled = if options.include_recycled {
        HashSet::new()
    } else {
        safe.recycled_ids()
    };
    safe.entries()
        .filter_map(|entry| {
            let id = entry.uuid()?;
            let written = entry.password().filter(|p| !p.is_empty())?;
            if recycled.contains(&id) {
                return None;
            }
            let password = safe.resolve(&written);
            let reference = *password != *written;
            (!password.is_empty()).then_some((id, password, reference))
        })
        .collect()
}

/// The SHA-1 of a password in capital hexadecimal digits, split after the five
/// that are sent.
#[derive(Clone)]
pub struct BreachHash(Zeroizing<String>);

impl BreachHash {
    pub fn of(password: &str) -> Self {
        let mut hex = Zeroizing::new(String::with_capacity(40));
        for byte in Sha1::digest(password.as_bytes()) {
            // Writing to a String cannot fail.
            let _ = write!(*hex, "{byte:02X}");
        }
        Self(hex)
    }

    /// The part that is sent.
    pub fn prefix(&self) -> &str {
        &self.0[..5]
    }

    /// How often the password was seen, according to the range for its
    /// [`prefix`](Self::prefix). Zero if not at all.
    pub fn count_in(&self, range: &str) -> Result<u64, BadRange> {
        let suffix = &self.0[5..];
        let mut found = 0;
        for line in range.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (other, count) = line.split_once(':').ok_or(BadRange)?;
            if other.len() != 35 || !other.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BadRange);
            }
            // A count of zero is padding.
            let count: u64 = count.parse().map_err(|_| BadRange)?;
            if other.eq_ignore_ascii_case(suffix) {
                // No line takes back what another one says.
                found = count.max(found);
            }
        }
        Ok(found)
    }
}

/// The answer is not a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the breach service gave an answer that cannot be read")]
pub struct BadRange;

/// Whoever fetches ranges: `GET` [`BREACH_RANGE_URL`] with the prefix.
pub trait BreachSource {
    type Error;

    fn range(&mut self, prefix: &str) -> Result<String, Self::Error>;
}

#[derive(Debug, thiserror::Error)]
pub enum BreachError<E> {
    #[error("could not ask the breach service")]
    Source(E),
    #[error(transparent)]
    BadRange(BadRange),
}

/// Passwords to look up, taken from a safe, so that the lookup can run without
/// holding on to the safe.
pub struct BreachCheck {
    wanted: Vec<(Uuid, BreachHash)>,
}

impl BreachCheck {
    /// The entries whose password was seen in a breach, with how often.
    pub fn run<S: BreachSource>(
        &self,
        source: &mut S,
    ) -> Result<Vec<(Uuid, u64)>, BreachError<S::Error>> {
        let mut ranges: BTreeMap<&str, String> = BTreeMap::new();
        let mut found = Vec::new();
        for (id, hash) in &self.wanted {
            if !ranges.contains_key(hash.prefix()) {
                let range = source.range(hash.prefix()).map_err(BreachError::Source)?;
                ranges.insert(hash.prefix(), range);
            }
            let count = hash
                .count_in(&ranges[hash.prefix()])
                .map_err(BreachError::BadRange)?;
            if count > 0 {
                found.push((*id, count));
            }
        }
        Ok(found)
    }
}

impl Safe {
    pub fn audit(&self, options: AuditOptions) -> Audit {
        let mut audit = Audit::default();
        // By digest, so that no second copy of a password is made.
        let mut uses: BTreeMap<[u8; 32], Vec<Uuid>> = BTreeMap::new();
        let mut order = Vec::new();
        for (id, password, reference) in passwords(self, options) {
            let strength = password_strength(&password);
            if strength != Strength::Good {
                audit.weak.push((id, strength));
            }
            // A reference is one password in two places on purpose.
            if !reference {
                let ids = uses
                    .entry(Sha256::digest(password.as_bytes()).into())
                    .or_default();
                if ids.is_empty() {
                    order.push(id);
                }
                ids.push(id);
            }
        }
        audit.unique = uses.values().filter(|ids| ids.len() == 1).count();
        audit.reused = uses.into_values().filter(|ids| ids.len() > 1).collect();
        // In the order of the file, not of the passwords.
        audit
            .reused
            .sort_by_key(|ids| order.iter().position(|&id| id == ids[0]));
        audit
    }

    /// The breach check of this safe's passwords as they are now.
    pub fn breach_check(&self, options: AuditOptions) -> BreachCheck {
        BreachCheck {
            wanted: passwords(self, options)
                .into_iter()
                .map(|(id, password, _)| (id, BreachHash::of(&password)))
                .collect(),
        }
    }
}
