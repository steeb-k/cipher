// SPDX-License-Identifier: GPL-3.0-only
//! The `keepass` crate, a reader written by others, sees the same entries in
//! what is written here as in the original. It is no longer used to read safes;
//! `tests/cross_check.py` asks pykeepass and KeePassXC the same.

mod common;

use std::path::Path;

use cipher_core::{KdfSeed, Safe};
use common::safes;
use keepass::{Database, DatabaseKey};

type Entries = Vec<(Option<String>, Option<String>, Option<String>)>;

fn entries(contents: &[u8], password: Option<&str>, key_file: Option<&[u8]>) -> Option<Entries> {
    let mut key = DatabaseKey::new();
    if let Some(password) = password {
        key = key.with_password(password);
    }
    if let Some(mut bytes) = key_file {
        key = key.with_keyfile(&mut bytes).ok()?;
    }
    let database = Database::parse(contents, key).ok()?;
    let mut out: Entries = database
        .iter_all_entries()
        .map(|entry| {
            let owned = |text: Option<&str>| text.map(str::to_owned);
            (
                owned(entry.get_title()),
                owned(entry.get_username()),
                owned(entry.get_password()),
            )
        })
        .collect();
    out.sort();
    Some(out)
}

#[test]
fn the_keepass_crate_reads_what_is_written() {
    let formats = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/formats");
    let mut compared = 0;
    for (file, unlock) in safes(&formats) {
        let original = std::fs::read(&file).unwrap();
        let password = unlock.password.as_deref();
        let key_file = unlock.key_file.as_ref().map(|p| std::fs::read(p).unwrap());
        // It cannot read some of them, such as ones with dates from pykeepass.
        let Some(before) = entries(&original, password, key_file.as_deref()) else {
            continue;
        };
        let mut safe = Safe::open(&original, unlock.credentials()).unwrap();
        let written = safe.serialize(KdfSeed::Keep).unwrap();
        let after = entries(&written, password, key_file.as_deref());
        assert_eq!(after, Some(before), "{}", file.display());

        // And this crate's own view of the entries agrees with it.
        let mut ours: Entries = safe
            .entries()
            .map(|entry| {
                let owned = |text: Option<zeroize::Zeroizing<String>>| text.map(|t| t.to_string());
                (
                    owned(entry.title()),
                    owned(entry.username()),
                    owned(entry.password()),
                )
            })
            .collect();
        ours.sort();
        assert_eq!(Some(ours), after, "{}", file.display());
        compared += 1;
    }
    eprintln!("compared {compared} safes");
    assert!(compared >= 15);
}
