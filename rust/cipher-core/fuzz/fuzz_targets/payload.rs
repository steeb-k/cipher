// SPDX-License-Identifier: GPL-3.0-only
//! What is inside the encryption: the input becomes the payload of a file whose
//! hashes and HMACs are right, so the block, gzip, inner header and XML readers
//! are reached. What opens has to be saved and be the same afterwards.
//!
//! The first byte of the input says what kind of file to make. The file is put
//! together in `container` and not by cipher-core.
#![no_main]

mod container;

use cipher_core::{Credentials, KdfSeed, Limits, Safe};
use container::build;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((kind, input)) = data.split_first() else {
        return;
    };
    let limits = Limits {
        max_payload: 4 << 20,
        ..Limits::default()
    };
    let credentials = || Credentials::password("p");
    let open = |file: &[u8]| Safe::open_with_limits(file, credentials(), limits);
    let Ok(mut safe) = open(&build(*kind, input)) else {
        return;
    };
    let _ = safe.unreadable_strings();
    for entry in safe.entries() {
        let _ = (entry.title(), entry.password(), entry.attachments());
        for old in entry.history() {
            let _ = (old.username(), old.attachments());
        }
    }
    let before = safe.document().clone();
    let file = safe
        .serialize(KdfSeed::Rotate)
        .expect("opened but not saved");
    let again = open(&file).expect("saved but does not open");
    if before != *safe.document() {
        // Only the header hash may have been changed.
        let meta = safe.document().root.child("Meta").unwrap();
        assert!(meta.child("HeaderHash").is_some());
    }
    assert!(again.document() == safe.document());
    assert!(again.container().inner.len() == safe.container().inner.len());
});
