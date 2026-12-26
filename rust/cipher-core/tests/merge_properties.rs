// SPDX-License-Identifier: GPL-3.0-only
//! Properties of merging, on many pairs of copies changed at random.

mod support;

use std::collections::{BTreeMap, BTreeSet};

use cipher_core::{merge, KdfSeed, Safe, Time, TimeField, Uuid};
use support::*;

/// A small repeatable generator.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit.max(1) as u64) as usize
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> Option<T> {
        (!of.is_empty()).then(|| of[self.below(of.len())])
    }
}

/// Times are few, so that both sides often hit the same second.
fn when(random: &mut Random) -> Time {
    Time::parse("2025-01-01T00:00:00Z")
        .unwrap()
        .plus(1000 + random.below(30) as i64)
}

fn entries(safe: &Safe) -> Vec<Uuid> {
    safe.entries().filter_map(|e| e.uuid()).collect()
}

fn groups(safe: &Safe) -> Vec<Uuid> {
    safe.groups().filter_map(|g| g.uuid()).collect()
}

fn stamp(safe: &mut Safe, id: Uuid, random: &mut Random) {
    safe.set_time(id, TimeField::Modified, when(random))
        .unwrap();
}

/// One change, with a time of the test's choosing.
fn act(safe: &mut Safe, random: &mut Random, label: &str, step: usize) {
    let top = root(safe);
    let entry = random.pick(&entries(safe));
    let group = random.pick(&groups(safe)).unwrap();
    let below = random.pick(&groups(safe)[1..]);
    let name = format!("{label} {step}");
    match random.below(12) {
        0 => {
            let id = safe.add_entry(group, &name, "u", "p").unwrap();
            stamp(safe, id, random);
        }
        1 => {
            let id = safe.add_group(group, &name, None, "").unwrap();
            stamp(safe, id, random);
        }
        2..=4 => {
            if let Some(id) = entry {
                if random.below(2) == 0 {
                    safe.save_history(id).unwrap();
                }
                safe.set_password(id, &name).unwrap();
                stamp(safe, id, random);
            }
        }
        5 => {
            if let Some(id) = entry {
                safe.delete(id).unwrap();
            }
        }
        6 => {
            if let Some(id) = below {
                safe.delete(id).unwrap();
            }
        }
        7 | 8 => {
            let item = if random.below(3) == 0 { below } else { entry };
            if let Some(id) = item {
                if safe.move_to(id, group).is_ok() {
                    let at = when(random);
                    safe.set_time(id, TimeField::LocationChanged, at).unwrap();
                }
            }
        }
        9 => {
            if let Some(id) = below {
                safe.set_name(id, &name).unwrap();
                stamp(safe, id, random);
            }
        }
        10 => {
            if let Some(id) = entry {
                safe.add_attachment(id, &name, &[random.below(4) as u8; 9])
                    .unwrap();
                stamp(safe, id, random);
            }
        }
        _ => {
            if let Some(id) = entry.filter(|_| top != group) {
                let _ = safe.trash(id);
            }
        }
    }
}

fn pair(seed: u64) -> (Safe, Safe) {
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut base = new_safe();
    for step in 0..6 + random.below(12) {
        act(&mut base, &mut random, "base", step);
    }
    let old = Time::parse("2024-01-01T00:00:00Z").unwrap();
    for id in entries(&base).into_iter().chain(groups(&base)) {
        for field in [TimeField::Modified, TimeField::LocationChanged] {
            base.set_time(id, field, old).unwrap();
        }
    }
    if random.below(5) == 0 {
        base.set_history_limits(Some(random.below(3) as u64), Some(1000));
    }
    let file = base.serialize(KdfSeed::Keep).unwrap();
    let mut sides = [open(&file), open(&file)];
    for (side, label) in sides.iter_mut().zip(["left", "right"]) {
        for step in 0..random.below(12) {
            act(side, &mut random, label, step);
        }
    }
    let [a, b] = sides;
    (a, b)
}

fn copy(safe: &mut Safe) -> Safe {
    open(&safe.serialize(KdfSeed::Keep).unwrap())
}

/// Everything about a live entry that is its content.
#[derive(Clone, PartialEq, Debug)]
struct Live {
    modified: Time,
    title: String,
    password: String,
    files: Vec<(String, Vec<u8>)>,
}

fn live(safe: &Safe) -> BTreeMap<Uuid, Live> {
    safe.entries()
        .map(|e| {
            let files = e.attachments().unwrap();
            (
                e.uuid().unwrap(),
                Live {
                    modified: e.modified().unwrap(),
                    title: title(&e),
                    password: password(&e),
                    files: files
                        .into_iter()
                        .map(|a| (a.name, a.data.to_vec()))
                        .collect(),
                },
            )
        })
        .collect()
}

fn passwords_of(safe: &Safe, id: Uuid) -> BTreeSet<String> {
    let entry = safe.entry(id).unwrap();
    entry
        .history()
        .map(|e| password(&e))
        .chain([password(&entry)])
        .collect()
}

const PAIRS: u64 = 1500;

#[test]
fn merging_twice_changes_nothing() {
    for seed in 1..=PAIRS {
        let (mut a, b) = pair(seed);
        merge(&mut a, &b).unwrap();
        let once = a.document().clone();
        let files: Vec<_> = a.container().binaries().map(<[u8]>::to_vec).collect();
        let second = merge(&mut a, &b).unwrap();
        assert!(!second.target_changed(), "seed {seed}: {second:?}");
        assert!(a.document() == &once, "seed {seed}");
        assert!(a.container().binaries().eq(files.iter().map(Vec::as_slice)));
        // And a copy of itself brings nothing.
        let itself = copy(&mut a);
        let third = merge(&mut a, &itself).unwrap();
        // At most, a history that was out of order all along is put in order.
        let counted = third.added + third.updated + third.removed + third.moved + third.kept;
        assert_eq!(counted, 0, "seed {seed}: {third:?}");
        assert_eq!(live(&a), live(&itself), "seed {seed}");
        let fourth = merge(&mut a, &itself).unwrap();
        assert!(!fourth.target_changed(), "seed {seed}: {fourth:?}");
    }
}

#[test]
fn either_direction_gives_the_same_entries() {
    for seed in 1..=PAIRS {
        let (mut a, mut b) = pair(seed);
        let (mut one, mut two) = (copy(&mut a), copy(&mut b));
        merge(&mut one, &b).unwrap();
        merge(&mut two, &a).unwrap();
        let (one_live, two_live) = (live(&one), live(&two));
        assert_eq!(
            one_live.keys().collect::<Vec<_>>(),
            two_live.keys().collect::<Vec<_>>(),
            "seed {seed}: the same live entries"
        );
        let unlimited = one.history_max_items().is_none_or(|items| items >= 10);
        for (id, left) in &one_live {
            let right = &two_live[id];
            if left == right {
                continue;
            }
            // Only two changes in the same second may stay different, each
            // keeping its own and having the other's in the history.
            assert_eq!(left.modified, right.modified, "seed {seed}");
            if unlimited {
                assert!(
                    passwords_of(&one, *id).contains(&right.password),
                    "seed {seed}"
                );
                assert!(
                    passwords_of(&two, *id).contains(&left.password),
                    "seed {seed}"
                );
            }
        }
        reopen(&mut one);
        reopen(&mut two);
    }
}

/// Deleted: the entry itself, by a record at or after its last change.
fn deleted_by(record: &BTreeMap<Uuid, Time>, id: Uuid, changed: Time) -> bool {
    record.get(&id).is_some_and(|&when| when >= changed)
}

fn records(safe: &Safe) -> BTreeMap<Uuid, Time> {
    let mut out = BTreeMap::new();
    let deleted = safe
        .document()
        .root
        .child("Root")
        .and_then(|r| r.child("DeletedObjects"));
    for record in deleted.into_iter().flat_map(|d| d.elements()) {
        let id = record.child("UUID").and_then(|u| u.text()).unwrap();
        let time = record.child("DeletionTime").and_then(|t| t.text()).unwrap();
        let slot = out.entry(Uuid::decode(&id).unwrap()).or_insert(Time::EPOCH);
        *slot = Time::parse(&time).unwrap().max(*slot);
    }
    out
}

#[test]
fn no_live_entry_is_lost_without_a_newer_deletion() {
    for seed in 1..=PAIRS {
        let (mut a, b) = pair(seed);
        let before = copy(&mut a);
        merge(&mut a, &b).unwrap();
        let after = live(&a);
        for (side, other) in [(&before, &b), (&b, &before)] {
            let dead = records(other);
            for (id, entry) in live(side) {
                if after.contains_key(&id) {
                    // Its password is still there, unless a limit cut it off.
                    if a.history_max_items().is_none_or(|items| items >= 10) {
                        assert!(
                            passwords_of(&a, id).contains(&entry.password),
                            "seed {seed}: a password was dropped"
                        );
                    }
                    continue;
                }
                assert!(
                    deleted_by(&dead, id, entry.modified),
                    "seed {seed}: {} was lost",
                    entry.title
                );
            }
        }
    }
}
