// SPDX-License-Identifier: GPL-3.0-only
//! `tests/merge_check.py` of the Python application, check for check.

mod support;

use cipher_core::{merge, KdfSeed, Safe, Time, TimeField, Uuid};
use support::*;

struct Base {
    file: Vec<u8>,
}

impl Base {
    fn new() -> Self {
        let mut safe = new_safe();
        let top = root(&safe);
        let work = safe.add_group(top, "Work", None, "").unwrap();
        safe.add_entry(top, "shared", "user", "base-password")
            .unwrap();
        safe.add_entry(top, "untouched", "user", "pw").unwrap();
        safe.add_entry(work, "doomed", "user", "pw").unwrap();
        safe.add_entry(work, "moving", "user", "pw").unwrap();
        let attached = safe.add_entry(work, "attached", "user", "pw").unwrap();
        safe.add_attachment(attached, "base.txt", b"base attachment")
            .unwrap();
        // Everything is as of an hour ago, so that changes are later.
        let ids: Vec<Uuid> = safe
            .entries()
            .filter_map(|e| e.uuid())
            .chain(safe.groups().filter_map(|g| g.uuid()))
            .collect();
        for id in ids {
            for field in [TimeField::Modified, TimeField::LocationChanged] {
                safe.set_time(id, field, Time::now().plus(-3600)).unwrap();
            }
        }
        Self {
            file: safe.serialize(KdfSeed::Keep).unwrap(),
        }
    }

    fn pair(&self) -> (Safe, Safe) {
        (open(&self.file), open(&self.file))
    }
}

#[test]
fn each_side_adds_something() {
    let (mut ours, mut theirs) = Base::new().pair();
    let top = root(&ours);
    ours.add_entry(top, "desktop-only", "user", "pw").unwrap();
    let new_group = theirs.add_group(root(&theirs), "Phone", None, "").unwrap();
    let phone = theirs
        .add_entry(new_group, "phone-only", "user", "pw")
        .unwrap();
    theirs
        .add_attachment(phone, "phone.txt", b"phone attachment")
        .unwrap();
    theirs.set_custom_icon(phone, ICON, Some("phone")).unwrap();

    let result = merge(&mut ours, &theirs).unwrap();
    let mut ours = reopen(&mut ours);
    assert!(
        titles(&ours).contains(&"desktop-only".into()),
        "an entry added here survives"
    );
    assert!(
        titles(&ours).contains(&"phone-only".into()),
        "an entry added there arrives"
    );
    assert_eq!(result.added, 2, "the new group and entry are counted");
    let arrived = entry(&ours, "phone-only");
    let parent = ours.group(ours.parent_of(arrived).unwrap()).unwrap();
    assert_eq!(parent.name(), "Phone", "it arrives inside its new group");
    assert_eq!(
        data(&ours, arrived),
        [b"phone attachment".to_vec()],
        "its attachment comes along with the right data"
    );
    let icon = ours.entry(arrived).unwrap().custom_icon().unwrap();
    assert_eq!(
        ours.icon_data(icon).as_deref(),
        Some(ICON),
        "its custom icon comes along"
    );
    assert_eq!(
        data(&ours, entry(&ours, "attached")),
        [b"base attachment".to_vec()],
        "an existing attachment still has its own data"
    );
    assert_eq!(titles(&ours).len(), 7, "nothing is duplicated");

    let again = merge(&mut ours, &theirs).unwrap();
    assert!(
        !again.target_changed(),
        "merging the same file again changes nothing"
    );
    emit(&mut ours, "merge-each-side-adds");
}

fn both_change(mine_at: i64, theirs_at: i64) -> (Safe, cipher_core::MergeResult) {
    let (mut ours, mut theirs) = Base::new().pair();
    let mine = entry(&ours, "shared");
    ours.set_password(mine, "desktop-password").unwrap();
    later(&mut ours, mine, mine_at);
    let yours = entry(&theirs, "shared");
    theirs.set_password(yours, "phone-password").unwrap();
    later(&mut theirs, yours, theirs_at);
    let result = merge(&mut ours, &theirs).unwrap();
    (reopen(&mut ours), result)
}

#[test]
fn both_sides_change_the_same_entry() {
    let (mut ours, result) = both_change(10, 20);
    let shared = entry(&ours, "shared");
    assert_eq!(
        password(&ours.entry(shared).unwrap()),
        "phone-password",
        "the later change wins"
    );
    assert!(
        history_passwords(&ours, shared).contains(&"desktop-password".into()),
        "the earlier change is kept in the entry's history"
    );
    assert_eq!(result.updated, 1, "one entry counted as updated");
    emit(&mut ours, "merge-both-change");

    let (ours, result) = both_change(20, 10);
    let shared = entry(&ours, "shared");
    assert_eq!(
        password(&ours.entry(shared).unwrap()),
        "desktop-password",
        "a later change here is kept"
    );
    assert!(
        history_passwords(&ours, shared).contains(&"phone-password".into()),
        "and the other side's version goes to history"
    );
    assert!(
        result.kept == 1 && result.updated == 0,
        "counted as kept, not updated"
    );
}

#[test]
fn histories_are_united() {
    let (mut ours, mut theirs) = Base::new().pair();
    let yours = entry(&theirs, "shared");
    theirs.save_history(yours).unwrap();
    theirs.set_password(yours, "second").unwrap();
    later(&mut theirs, yours, 5);
    theirs.save_history(yours).unwrap();
    theirs.set_password(yours, "third").unwrap();
    later(&mut theirs, yours, 10);
    merge(&mut ours, &theirs).unwrap();
    merge(&mut ours, &theirs).unwrap();
    let mut ours = reopen(&mut ours);
    let shared = entry(&ours, "shared");
    assert_eq!(
        password(&ours.entry(shared).unwrap()),
        "third",
        "a newer version with history arrives"
    );
    assert_eq!(
        history_passwords(&ours, shared),
        ["base-password", "second"],
        "with its history in order and without duplicates"
    );
    emit(&mut ours, "merge-histories");
}

#[test]
fn deletions() {
    let base = Base::new();

    let (mut ours, mut theirs) = base.pair();
    let gone = entry(&theirs, "doomed");
    theirs.delete(gone).unwrap();
    let result = merge(&mut ours, &theirs).unwrap();
    assert!(
        !titles(&ours).contains(&"doomed".into()),
        "an entry deleted there is deleted here"
    );
    assert_eq!(result.removed, 1, "and counted as removed");

    let (mut ours, theirs) = base.pair();
    let gone = entry(&ours, "doomed");
    ours.delete(gone).unwrap();
    merge(&mut ours, &theirs).unwrap();
    assert!(
        !titles(&ours).contains(&"doomed".into()),
        "an entry deleted here does not come back"
    );

    let (mut ours, mut theirs) = base.pair();
    let gone = entry(&theirs, "doomed");
    theirs.delete(gone).unwrap();
    let mine = entry(&ours, "doomed");
    ours.set_password(mine, "changed-after-the-deletion")
        .unwrap();
    later(&mut ours, mine, 3600);
    merge(&mut ours, &theirs).unwrap();
    assert!(
        titles(&ours).contains(&"doomed".into()),
        "an entry changed here after being deleted there is kept"
    );
    let ours = reopen(&mut ours);
    let records = ours
        .document()
        .root
        .child("Root")
        .and_then(|r| r.child("DeletedObjects"))
        .map(|d| {
            d.elements()
                .filter_map(|o| Uuid::decode(&o.child("UUID")?.text()?))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(
        !records.contains(&mine),
        "and its deletion record is dropped"
    );

    let (mut ours, mut theirs) = base.pair();
    let work = group(&theirs, "Work").unwrap();
    theirs.delete(work).unwrap();
    let mine = group(&ours, "Work").unwrap();
    ours.add_entry(mine, "new-at-work", "u", "p").unwrap();
    merge(&mut ours, &theirs).unwrap();
    assert!(
        group(&ours, "Work").is_some() && titles(&ours) == ["new-at-work", "shared", "untouched"],
        "a group deleted there stays while it holds something added here"
    );
    emit(&mut reopen(&mut { ours }), "merge-group-kept");

    // A record for the group alone. Here Python lets it take the entries inside
    // with it, on the ground that not every application records each of them.
    // KeePass, KeePassXC and KeePassDX all do, so entries without a record are
    // ones the deleting device never saw, and they stay.
    let (mut ours, mut theirs) = base.pair();
    let work = group(&theirs, "Work").unwrap();
    theirs.discard(work).unwrap();
    theirs.add_tombstone(work, Time::now().plus(5)).unwrap();
    merge(&mut ours, &theirs).unwrap();
    let everything = ["attached", "doomed", "moving", "shared", "untouched"];
    assert!(
        titles(&ours) == everything && group(&ours, "Work").is_some(),
        "a record for a group says nothing about entries it does not name"
    );
    emit(&mut ours, "merge-group-record-alone");

    let (mut ours, mut theirs) = base.pair();
    let work = group(&theirs, "Work").unwrap();
    theirs.delete(work).unwrap();
    merge(&mut ours, &theirs).unwrap();
    assert!(
        titles(&ours) == ["shared", "untouched"] && group(&ours, "Work").is_none(),
        "a group deleted there goes, with the entries inside it"
    );
    emit(&mut ours, "merge-group-deleted");

    let (mut ours, theirs) = base.pair();
    let work = group(&ours, "Work").unwrap();
    ours.discard(work).unwrap();
    ours.add_tombstone(work, Time::now().plus(5)).unwrap();
    merge(&mut ours, &theirs).unwrap();
    assert!(
        titles(&ours) == everything && group(&ours, "Work").is_some(),
        "in this direction neither"
    );

    let (mut ours, theirs) = base.pair();
    let work = group(&ours, "Work").unwrap();
    ours.delete(work).unwrap();
    merge(&mut ours, &theirs).unwrap();
    assert_eq!(
        titles(&ours),
        ["shared", "untouched"],
        "a group deleted here does not come back with its entries"
    );
}

#[test]
fn moves() {
    let base = Base::new();

    let (mut ours, mut theirs) = base.pair();
    let moving = entry(&theirs, "moving");
    let top = root(&theirs);
    theirs.move_to(moving, top).unwrap();
    theirs
        .set_time(moving, TimeField::LocationChanged, Time::now().plus(30))
        .unwrap();
    let result = merge(&mut ours, &theirs).unwrap();
    let moved = entry(&ours, "moving");
    assert_eq!(
        ours.parent_of(moved),
        Some(root(&ours)),
        "an entry moved there is moved here"
    );
    assert_eq!(result.moved, 1, "and counted as moved");
    emit(&mut ours, "merge-moved");

    let (mut ours, theirs) = base.pair();
    let moving = entry(&ours, "moving");
    let top = root(&ours);
    ours.move_to(moving, top).unwrap();
    ours.set_time(moving, TimeField::LocationChanged, Time::now().plus(30))
        .unwrap();
    merge(&mut ours, &theirs).unwrap();
    assert_eq!(
        ours.parent_of(entry(&ours, "moving")),
        Some(top),
        "an entry moved here stays where it was put"
    );
}

#[test]
fn group_changes() {
    let (mut ours, mut theirs) = Base::new().pair();
    let work = group(&theirs, "Work").unwrap();
    theirs.set_name(work, "Office").unwrap();
    later(&mut theirs, work, 30);
    merge(&mut ours, &theirs).unwrap();
    let renamed = group(&ours, "Office");
    assert!(renamed.is_some(), "a group renamed there is renamed here");
    assert_eq!(
        ours.group(renamed.unwrap()).unwrap().entries().count(),
        3,
        "and keeps the entries it had"
    );
    emit(&mut ours, "merge-renamed");
}

#[test]
fn nothing_is_lost_in_either_direction() {
    let (mut ours, mut theirs) = Base::new().pair();
    let top = root(&ours);
    ours.add_entry(top, "a", "u", "p").unwrap();
    theirs.add_entry(top, "b", "u", "p").unwrap();
    merge(&mut ours, &theirs).unwrap();
    merge(&mut theirs, &ours).unwrap();
    assert_eq!(
        titles(&ours),
        titles(&theirs),
        "merging both ways gives the same entries"
    );
}
