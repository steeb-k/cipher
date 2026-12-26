// SPDX-License-Identifier: GPL-3.0-only
//! The parts of `tests/safe_sync_check.py` that are about the safe rather
//! than the application around it: a file is the bytes of a save.

mod support;

use cipher_core::{adopt_merged, merge, Credentials, KdfSeed, KeySource, Safe};
use support::*;

const KEYFILE: &[u8] = b"a key file is just bytes to the manager";

fn file(safe: &mut Safe) -> Vec<u8> {
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    safe.verify_written(&file, &credentials()).unwrap();
    file
}

/// Change the file the way another device syncing it would.
fn other_device(contents: &[u8], title: &str) -> Vec<u8> {
    let mut safe = open(contents);
    let top = root(&safe);
    safe.add_entry(top, title, "user", "pw").unwrap();
    file(&mut safe)
}

#[test]
fn a_provisional_new_entry() {
    let mut safe = new_safe();
    let top = root(&safe);
    let before = safe.document().clone();
    let blank = safe.add_provisional_entry(top).unwrap();
    safe.discard(blank).unwrap();
    assert_eq!(
        safe.document(),
        &before,
        "a provisional entry is removed leaving no trace"
    );

    let typed = safe.add_provisional_entry(top).unwrap();
    safe.set_name(typed, "typed into").unwrap();
    assert!(titles(&safe).contains(&"typed into".into()));
}

#[test]
fn the_file_changed_by_another_device() {
    let mut memory = new_safe();
    let top = root(&memory);
    memory.add_entry(top, "first", "user", "pw").unwrap();
    let saved = file(&mut memory);

    // Nothing unsaved here.
    let changed = other_device(&saved, "from the phone");
    let adopted = adopt_merged(open(&changed), &memory);
    assert!(adopted.error.is_none(), "the file is taken up");
    assert!(
        !adopted.contributed.target_changed(),
        "with nothing of ours missing from it, so nothing needs saving"
    );
    let mut memory = adopted.safe;
    assert!(
        titles(&memory).contains(&"from the phone".into()),
        "the other device's entry is shown"
    );
    assert!(
        titles(&memory).contains(&"first".into()),
        "along with what was here"
    );

    // Both changed.
    let top = root(&memory);
    let disk = file(&mut memory);
    memory
        .add_entry(top, "from the desktop", "user", "pw")
        .unwrap();
    let disk = other_device(&disk, "from the phone again");
    merge(&mut memory, &open(&disk)).unwrap();
    assert!(
        titles(&memory).contains(&"from the desktop".into()),
        "merging keeps the entry made here"
    );
    assert!(
        titles(&memory).contains(&"from the phone again".into()),
        "and brings in the other device's"
    );
    let disk = file(&mut memory);
    let now = titles(&open(&disk));
    assert!(
        now.contains(&"from the desktop".into()) && now.contains(&"from the phone again".into()),
        "after which the file has both"
    );
}

#[test]
fn the_file_replaced_by_a_version_that_lacks_what_was_saved_here() {
    let mut memory = new_safe();
    let older = file(&mut memory);
    let top = root(&memory);
    memory
        .add_entry(top, "saved here before the conflict", "user", "pw")
        .unwrap();
    file(&mut memory);
    let server = other_device(&older, "the server's version");

    let adopted = adopt_merged(open(&server), &memory);
    assert!(
        adopted.contributed.target_changed(),
        "the copy in memory turns out to hold something the file lacks"
    );
    let mut merged = adopted.safe;
    for wanted in ["saved here before the conflict", "the server's version"] {
        assert!(titles(&merged).contains(&wanted.into()), "{wanted} is kept");
        assert!(
            titles(&open(&file(&mut merged))).contains(&wanted.into()),
            "and the file has both again"
        );
    }
    emit(&mut merged, "sync-conflicted-copy");
}

#[test]
fn an_entry_deleted_here_does_not_come_back_from_an_older_file() {
    let mut memory = new_safe();
    let top = root(&memory);
    let first = memory.add_entry(top, "first", "user", "pw").unwrap();
    memory
        .set_time(
            first,
            cipher_core::TimeField::Modified,
            cipher_core::Time::now().plus(-60),
        )
        .unwrap();
    let stale = file(&mut memory);
    memory.delete(first).unwrap();
    file(&mut memory);

    let adopted = adopt_merged(open(&stale), &memory);
    assert!(!titles(&adopted.safe).contains(&"first".into()));
    assert!(adopted.contributed.target_changed());
}

#[test]
fn a_safe_opened_with_a_key_file() {
    let keyed = || Credentials::password(PASSWORD).with_key(KEYFILE.to_vec(), KeySource::Fixed);
    let mut memory = new_safe();
    memory.set_credentials(keyed()).unwrap();
    let top = root(&memory);
    memory.add_entry(top, "keyed entry", "user", "pw").unwrap();
    let saved = memory.serialize(KdfSeed::Keep).unwrap();
    memory.verify_written(&saved, &keyed()).unwrap();
    assert!(memory.verify_written(&saved, &credentials()).is_err());

    let mut other = Safe::open(&saved, keyed()).unwrap();
    other
        .add_entry(top, "keyed from the phone", "user", "pw")
        .unwrap();
    let changed = other.serialize(KdfSeed::Keep).unwrap();

    let adopted = adopt_merged(Safe::open(&changed, keyed()).unwrap(), &memory);
    let mut memory = adopted.safe;
    assert!(titles(&memory).contains(&"keyed from the phone".into()));
    memory
        .add_entry(top, "keyed after reload", "user", "pw")
        .unwrap();
    let saved = memory.serialize(KdfSeed::Keep).unwrap();
    let again = Safe::open(&saved, keyed()).unwrap();
    for wanted in ["keyed entry", "keyed from the phone", "keyed after reload"] {
        assert!(titles(&again).contains(&wanted.into()), "{wanted}");
    }
}
