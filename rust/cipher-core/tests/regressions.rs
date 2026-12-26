// SPDX-License-Identifier: GPL-3.0-only
//! One test for each fault that was found in merging and editing.

mod support;

use cipher_core::{merge, Credentials, Kdf, KdfSeed, KeySource, Safe, Time, TimeField, Uuid};
use support::{new_safe, open, reopen, root, title};

fn time(day: u32) -> Time {
    Time::parse(&format!("2024-01-{day:02}T12:00:00Z")).unwrap()
}

fn stamp(safe: &mut Safe, id: Uuid, day: u32) {
    safe.set_time(id, TimeField::Modified, time(day)).unwrap();
}

/// A safe with an old entry in the group "Work", twice.
fn pair() -> (Safe, Safe, Uuid, Uuid) {
    let mut safe = new_safe();
    let top = root(&safe);
    let work = safe.add_group(top, "Work", None, "").unwrap();
    let old = safe.add_entry(work, "old", "user", "secret").unwrap();
    for id in [top, work, old] {
        stamp(&mut safe, id, 1);
        safe.set_time(id, TimeField::LocationChanged, time(1))
            .unwrap();
    }
    let meta = safe.document_mut().root.child_mut("Meta").unwrap();
    for element in meta.elements_mut() {
        if element.name.ends_with("Changed") {
            element.set_text(time(1).encode(4));
        }
    }
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    (open(&file), open(&file), work, old)
}

fn titles(safe: &Safe) -> Vec<String> {
    let mut out: Vec<_> = safe.entries().map(|e| title(&e)).collect();
    out.sort();
    out
}

/// Give the records the safe has for deletions this day.
fn deleted_on(safe: &mut Safe, day: u32) {
    let root = safe.document_mut().root.child_mut("Root").unwrap();
    let records = root.child_mut("DeletedObjects").unwrap();
    for record in records.elements_mut() {
        record
            .child_mut("DeletionTime")
            .unwrap()
            .set_text(time(day).encode(4));
    }
}

#[test]
fn an_entry_added_elsewhere_survives_the_deletion_of_its_group() {
    let (mut a, mut b, work, old) = pair();
    let added = b.add_entry(work, "unseen", "u", "p").unwrap();
    stamp(&mut b, added, 5);
    a.delete(work).unwrap();
    for (target, source) in [(&mut a, &mut b)] {
        let mut one = reopen(target);
        let mut two = reopen(source);
        merge(&mut one, source).unwrap();
        merge(&mut two, target).unwrap();
        for safe in [&mut one, &mut two] {
            assert_eq!(titles(safe), ["unseen"], "kept, and nothing else is");
            assert!(safe.group(work).is_some());
        }
        // The one deleted with the group stays so.
        for safe in [&mut one, &mut two] {
            assert!(!merge(safe, source).unwrap().target_changed());
            assert!(!merge(safe, target).unwrap().target_changed());
            assert_eq!(titles(safe), ["unseen"]);
            assert!(safe.entry(old).is_none());
        }
    }
}

#[test]
fn a_group_keeps_its_new_name_when_something_is_added_to_it_elsewhere() {
    let (mut a, mut b, work, old) = pair();
    a.set_name(work, "Office").unwrap();
    let before = b.group(work).unwrap().modified();
    // Everything that can happen to what is in a group.
    let entry = b.add_entry(work, "new", "u", "p").unwrap();
    let inner = b.add_group(work, "inner", None, "").unwrap();
    b.duplicate_entry(old, "copy").unwrap();
    b.move_to(entry, inner).unwrap();
    b.trash(entry).unwrap();
    b.delete(inner).unwrap();
    assert_eq!(b.group(work).unwrap().modified(), before);

    let mut two = reopen(&mut b);
    merge(&mut two, &a).unwrap();
    merge(&mut a, &b).unwrap();
    for safe in [&a, &two] {
        assert_eq!(safe.group(work).unwrap().name(), "Office");
    }
}

#[test]
fn moving_an_entry_out_of_a_group_deleted_elsewhere_keeps_it() {
    let (mut a, mut b, work, old) = pair();
    b.delete(work).unwrap();
    deleted_on(&mut b, 10);
    let top = root(&a);
    a.move_to(old, top).unwrap();
    a.set_time(old, TimeField::LocationChanged, time(12))
        .unwrap();
    let mut two = reopen(&mut b);
    merge(&mut two, &a).unwrap();
    merge(&mut a, &b).unwrap();
    for safe in [&a, &two] {
        assert_eq!(titles(safe), ["old"]);
        // Programs that look at the last change alone keep it too.
        assert_eq!(safe.entry(old).unwrap().modified(), Some(time(12)));
    }
}

#[test]
fn a_merge_that_only_adds_to_history_is_a_change() {
    let (mut a, mut b, _, old) = pair();
    a.set_password(old, "mine").unwrap();
    stamp(&mut a, old, 3);
    b.set_password(old, "theirs").unwrap();
    stamp(&mut b, old, 4);
    let result = merge(&mut b, &a).unwrap();
    assert_eq!(result.kept, 1);
    assert!(result.target_changed(), "or it would never be saved");
    assert!(!merge(&mut b, &a).unwrap().target_changed());
}

#[test]
fn taking_note_of_a_deletion_is_a_change() {
    let (mut a, mut b, _, old) = pair();
    b.delete(old).unwrap();
    a.delete(old).unwrap();
    deleted_on(&mut a, 2);
    assert!(merge(&mut a, &b).unwrap().target_changed());
    assert!(!merge(&mut a, &b).unwrap().target_changed());
}

#[test]
fn a_change_is_later_than_one_made_by_a_clock_that_is_ahead() {
    let (mut a, _, _, old) = pair();
    let ahead = Time::now().plus(3600);
    a.set_time(old, TimeField::Modified, ahead).unwrap();
    a.set_password(old, "new").unwrap();
    assert!(a.entry(old).unwrap().modified().unwrap() > ahead);

    let mut copy = reopen(&mut a);
    a.delete(old).unwrap();
    merge(&mut copy, &a).unwrap();
    assert!(copy.entry(old).is_none(), "nor does it undo the deletion");
}

#[test]
fn two_recycle_bins_become_one() {
    let (mut a, mut b, work, old) = pair();
    let mine = {
        let id = a.add_entry(work, "mine", "", "").unwrap();
        a.trash(id).unwrap();
        a.recycle_bin().unwrap()
    };
    b.trash(old).unwrap();
    let theirs = b.recycle_bin().unwrap();
    assert_ne!(mine, theirs);
    let set = |safe: &mut Safe, day| {
        let meta = safe.document_mut().root.child_mut("Meta").unwrap();
        meta.child_mut("RecycleBinChanged")
            .unwrap()
            .set_text(time(day).encode(4));
    };
    set(&mut a, 5);
    set(&mut b, 6);
    let mut two = reopen(&mut b);
    merge(&mut two, &a).unwrap();
    merge(&mut a, &b).unwrap();
    for safe in [&a, &two] {
        assert_eq!(safe.recycle_bin(), Some(theirs));
        for entry in safe.entries() {
            assert!(safe.is_inside(entry.uuid().unwrap(), theirs));
        }
    }
}

#[test]
fn groups_moved_into_each_other_end_up_the_same_on_both_sides() {
    let (mut a, _, work, _) = pair();
    let top = root(&a);
    let play = a.add_group(top, "Play", None, "").unwrap();
    a.set_time(play, TimeField::LocationChanged, time(1))
        .unwrap();
    let mut b = reopen(&mut a);
    a.move_to(work, play).unwrap();
    a.set_time(work, TimeField::LocationChanged, time(5))
        .unwrap();
    b.move_to(play, work).unwrap();
    b.set_time(play, TimeField::LocationChanged, time(6))
        .unwrap();
    for _ in 0..3 {
        merge(&mut a, &b).unwrap();
        merge(&mut b, &a).unwrap();
    }
    for safe in [&a, &b] {
        assert_eq!(safe.parent_of(play), Some(work), "the later move stays");
        assert_eq!(safe.parent_of(work), Some(top));
        assert_eq!(titles(safe), ["old"]);
    }
}

#[test]
fn the_name_of_the_safe_comes_from_the_later_change() {
    let (mut a, mut b, ..) = pair();
    let before = reopen(&mut a);
    b.set_database_name("Family");
    merge(&mut a, &b).unwrap();
    assert_eq!(a.database_name(), "Family");
    merge(&mut a, &before).unwrap();
    assert_eq!(a.database_name(), "Family", "an older name does not win");
}

fn reopen_31(safe: &mut Safe) -> Safe {
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    let credentials = Credentials::password("demopass");
    safe.verify_written(&file, &credentials).unwrap();
    Safe::open(&file, credentials).unwrap()
}

/// Made by Cipher 0.9.2: an attachment of the first entry was deleted, and the
/// pool has the IDs 0, 1, 2, 3, 5 and 6 with references to 4 and 5.
#[test]
fn stale_attachment_ids_of_kdbx_31_are_put_right() {
    let file = include_bytes!("data/stale_ids_31.kdbx");
    let mut safe = Safe::open(file, Credentials::password("demopass")).unwrap();
    let files = |safe: &Safe| {
        let mut out = Vec::new();
        for entry in safe.entries().filter(|e| title(e) == "B") {
            for file in entry.attachments().unwrap() {
                out.push((file.name, file.data.to_vec()));
            }
        }
        out.sort();
        out
    };
    let expected = [
        ("b.txt".to_owned(), b"file of B".to_vec()),
        ("b2.txt".to_owned(), b"second of B".to_vec()),
    ];
    assert_eq!(files(&safe), expected);
    let again = reopen_31(&mut safe);
    assert_eq!(files(&again), expected);
    let ids: Vec<_> = again
        .document()
        .root
        .child("Meta")
        .and_then(|meta| meta.child("Binaries"))
        .unwrap()
        .elements()
        .map(|binary| binary.attribute("ID").unwrap().to_owned())
        .collect();
    assert_eq!(ids, ["0", "1", "2", "3", "4", "5"]);
}

/// A pool in which the position cannot be what is meant stays as it is.
#[test]
fn attachment_ids_with_gaps_are_kept_if_they_are_referred_to() {
    let file = include_bytes!("data/stale_ids_31.kdbx");
    let mut safe = Safe::open(file, Credentials::password("demopass")).unwrap();
    let set = |element: &mut cipher_core::xml::Element, name: &str, value: String| {
        for (attribute, old) in &mut element.attributes {
            if attribute == name {
                *old = value.clone();
            }
        }
    };
    let id = safe.entries().find(|e| title(e) == "B").unwrap().uuid();
    let id = id.unwrap();
    let root = &mut safe.document_mut().root;
    let pool = root.child_mut("Meta").unwrap().child_mut("Binaries");
    let last = pool.unwrap().elements_mut().last().unwrap();
    set(last, "ID", "9".to_owned());
    fn point(element: &mut cipher_core::xml::Element, from: &str, to: &str) {
        for (name, value) in &mut element.attributes {
            if name == "Ref" && value == from {
                *value = to.to_owned();
            }
        }
        for child in element.elements_mut() {
            point(child, from, to);
        }
    }
    point(root, "5", "9");
    let again = reopen_31(&mut safe);
    let files = again.entry(id).unwrap().attachments().unwrap();
    assert!(files.iter().any(|f| &f.data[..] == b"second of B"));
}

#[test]
fn restoring_an_earlier_version_is_the_latest_change() {
    let (mut a, _, _, old) = pair();
    a.save_history(old).unwrap();
    a.set_password(old, "newer").unwrap();
    let ahead = Time::now().plus(3600);
    a.set_time(old, TimeField::Modified, ahead).unwrap();
    let mut copy = reopen(&mut a);
    a.restore_history(old, 0).unwrap();
    merge(&mut copy, &a).unwrap();
    let entry = copy.entry(old).unwrap();
    assert_eq!(support::password(&entry), "secret");
}

/// One attachment that is not base64 any more does not stop the others.
#[test]
fn a_damaged_attachment_does_not_keep_history_from_being_saved() {
    let file = include_bytes!("data/stale_ids_31.kdbx");
    let mut safe = Safe::open(file, Credentials::password("demopass")).unwrap();
    let meta = safe.document_mut().root.child_mut("Meta").unwrap();
    let pool = meta.child_mut("Binaries").unwrap();
    pool.elements_mut().next().unwrap().set_text("%%%");
    let id = safe.entries().find(|e| title(e) == "B").unwrap().uuid();
    safe.save_history(id.unwrap()).unwrap();
    assert_eq!(safe.entry(id.unwrap()).unwrap().history().count(), 1);
}

/// What cannot be done leaves the safe as it was, and still writable with the
/// old credentials. Python keeps the new credentials after a failed change.
#[test]
fn failed_changes_of_the_settings_change_nothing() {
    let (mut safe, ..) = pair();
    let before = safe.document().clone();
    let state = |safe: &Safe| {
        (
            safe.kdf().unwrap(),
            safe.kdf_seed().unwrap(),
            safe.version(),
        )
    };
    let was = state(&safe);
    let too_much = Kdf::Argon2 {
        id: true,
        memory: 1 << 45,
        iterations: 1,
        parallelism: 1,
        version: 0x13,
    };
    assert!(safe.set_kdf(too_much).is_err());
    assert!(safe.upgrade_to_kdbx4(support::cheap_kdf()).is_err());
    assert!(safe.set_credentials(Credentials::new(None)).is_err());
    let nothing = Credentials::password("new").with_key(Vec::new(), KeySource::Fixed);
    assert!(safe.set_credentials(nothing).is_err());
    assert_eq!(state(&safe), was);
    assert!(*safe.document() == before);
    reopen(&mut safe);

    let file = include_bytes!("data/kdbx31_base.kdbx");
    let mut old = Safe::open(file, Credentials::password("demopass")).unwrap();
    let before = old.document().clone();
    let was = state(&old);
    assert!(old.upgrade_to_kdbx4(too_much).is_err());
    assert!(old.set_kdf(too_much).is_err());
    assert_eq!(state(&old), was);
    assert!(*old.document() == before);
    reopen_31(&mut old);
}
