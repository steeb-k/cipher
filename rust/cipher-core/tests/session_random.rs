// SPDX-License-Identifier: GPL-3.0-only
//! Several sessions on one file, editing, saving, polling, locking and failing
//! in random order: nothing that was entered is lost, and all end up with the
//! same safe.

mod session_support;
mod support;

use std::collections::{BTreeMap, BTreeSet};

use cipher_core::{Safe, Status, Uuid};
use session_support::*;
use support::*;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit.max(1) as u64) as usize
    }
}

#[derive(Default)]
struct Record {
    /// Every password each entry was ever given.
    words: BTreeMap<Uuid, BTreeSet<String>>,
    /// Entries somebody deleted for good.
    deleted: BTreeSet<Uuid>,
}

fn entries(safe: &Safe) -> Vec<Uuid> {
    safe.entries().filter_map(|e| e.uuid()).collect()
}

/// The entries with their current password and everything in their history.
fn contents(safe: &Safe) -> BTreeMap<Uuid, (String, BTreeSet<String>)> {
    safe.entries()
        .map(|e| {
            let mut all: BTreeSet<String> = e.history().map(|old| password(&old)).collect();
            all.insert(password(&e));
            (e.uuid().unwrap(), (password(&e), all))
        })
        .collect()
}

fn run(seed: u64) {
    let dir = Directory::new("random");
    let path = dir.path("safe.kdbx");
    let mut first = new_safe();
    first.set_history_limits(None, None);
    write_safe(&path, &mut first);

    let mut random = Random(seed);
    let count = 2 + random.below(2);
    let mut sessions: Vec<TestSession> = (0..count).map(|_| session(&path)).collect();
    let mut record = Record::default();
    let mut word = 0;
    let mut old_files: Vec<Vec<u8>> = Vec::new();

    for step in 0..120 {
        let who = random.below(count);
        let s = &mut sessions[who];
        if s.is_locked() {
            s.unlock(credentials()).unwrap();
        }
        let context = format!("seed {seed} step {step} session {who}");
        match random.below(16) {
            0..=2 => {
                word += 1;
                let id = add(s, &format!("e{word}"));
                record.words.entry(id).or_default().insert("first".into());
            }
            3..=5 => {
                let ids = entries(s.safe().unwrap());
                if !ids.is_empty() {
                    let id = ids[random.below(ids.len())];
                    word += 1;
                    let new = format!("p{word}");
                    s.edit(|safe| {
                        safe.save_history(id).unwrap();
                        safe.set_password(id, &new).unwrap();
                    })
                    .unwrap();
                    record.words.entry(id).or_default().insert(new);
                }
            }
            6 => {
                let ids = entries(s.safe().unwrap());
                if !ids.is_empty() {
                    let id = ids[random.below(ids.len())];
                    s.edit(|safe| safe.delete(id).unwrap()).unwrap();
                    record.deleted.insert(id);
                }
            }
            7..=9 => {
                let report = s.save();
                assert!(
                    !matches!(report.status, Status::Failed(_)),
                    "{context}: {report:?}"
                );
                assert!(!s.is_dirty(), "{context}");
                if random.below(4) == 0 {
                    old_files.push(std::fs::read(&path).unwrap());
                }
            }
            10 | 11 => {
                let report = s.poll();
                assert_eq!(report.status, Status::Unchanged, "{context}");
            }
            12 => {
                s.lock();
                assert!(!s.is_dirty(), "{context}");
            }
            // A write that fails, then the process ends.
            13 => {
                s.storage().faults.lock().unwrap().fail_replace = true;
                s.lock();
                sessions[who] = session(&path);
            }
            // Another writes between the check and the rename.
            14 => {
                let other = path.clone();
                word += 1;
                let title = format!("e{word}");
                let new = title.clone();
                s.storage().faults.lock().unwrap().before_check = Some(Box::new(move || {
                    let mut safe = on_disk(&other);
                    let root = root(&safe);
                    safe.add_entry(root, &new, "u", "first").unwrap();
                    write_safe(&other, &mut safe);
                }));
                let report = s.save();
                assert!(!matches!(report.status, Status::Failed(_)), "{context}");
                let ran = s.storage().faults.lock().unwrap().before_check.is_none();
                s.storage().faults.lock().unwrap().before_check = None;
                if ran {
                    let id = entry(&on_disk(&path), &title);
                    record.words.entry(id).or_default().insert("first".into());
                }
            }
            // A sync client puts an old version back, sometimes.
            _ => {
                // Only when everyone has what was saved in it, since what no
                // session holds anymore would be gone for good.
                if !old_files.is_empty() && random.below(3) == 0 {
                    for s in &mut sessions {
                        if s.is_locked() {
                            s.unlock(credentials()).unwrap();
                        }
                        s.refresh();
                    }
                    let old = &old_files[random.below(old_files.len())];
                    std::fs::write(&path, old).unwrap();
                }
            }
        }
    }

    // Everyone saves and looks until nothing moves anymore.
    for s in &mut sessions {
        if s.is_locked() {
            s.unlock(credentials()).unwrap();
        }
    }
    let mut rounds = 0;
    loop {
        let before = std::fs::read(&path).unwrap();
        for s in &mut sessions {
            s.refresh();
            let report = s.save();
            assert!(
                !matches!(report.status, Status::Failed(_)),
                "seed {seed}: {report:?}"
            );
        }
        if std::fs::read(&path).unwrap() == before {
            break;
        }
        rounds += 1;
        assert!(rounds < 6, "seed {seed}: never settles");
    }

    let file = on_disk(&path);
    let found = contents(&file);
    for (id, words) in &record.words {
        match found.get(id) {
            Some((_, all)) => {
                let missing: Vec<_> = words.difference(all).collect();
                assert!(
                    missing.is_empty() || record.deleted.contains(id),
                    "seed {seed}: {id:?} lost {missing:?}"
                );
            }
            None => assert!(
                record.deleted.contains(id),
                "seed {seed}: entry {id:?} with {words:?} is gone"
            ),
        }
    }
    for s in &sessions {
        assert_eq!(contents(s.safe().unwrap()), found, "seed {seed}");
        assert!(!s.is_dirty(), "seed {seed}");
    }
    if seed < 10 {
        let name = format!("session-random-{seed}");
        emit_file(&std::fs::read(&path).unwrap(), &name, PASSWORD);
    }
    // Recovery copies are either merged in and removed, or still to be merged.
    let (last, unlocked) = cipher_core::Session::open(Faulty::new(&path), credentials()).unwrap();
    assert!(unlocked.unmerged.is_empty(), "seed {seed}");
    assert!(unlocked.recovered.is_empty(), "seed {seed}: {unlocked:?}");
    assert!(recoveries(&last).is_empty(), "seed {seed}");
}

#[test]
fn sessions_on_one_file_lose_nothing_and_converge() {
    let seeds = std::env::var("CIPHER_SESSION_SEEDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(40);
    for seed in 0..seeds {
        run(seed);
    }
}
