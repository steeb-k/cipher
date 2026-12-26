// SPDX-License-Identifier: GPL-3.0-only
//! Pairs of safes that are hard to merge: attachments shared and renamed,
//! history at its limits, custom icons, several changes in one second, in KDBX
//! 3.1 and 4. Every version of an entry gets a password, and the attachments
//! and icon it had are noted under it, so that a merge that mixes them up is
//! found out.
//!
//! With `CIPHER_CASES_DIR` the pairs are written there, laid out for
//! `oracle.py --merge`, so that the Python application can merge them too.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use cipher_core::{merge, Credentials, EntryRef, Kdf, KdfSeed, Safe, Time, TimeField, Uuid};
use support::{new_safe, password};

struct Random(u64);

impl Random {
    /// SplitMix64.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % limit as u64).unwrap()
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        (!from.is_empty()).then(|| from[self.below(from.len())])
    }
}

/// What a version of an entry looks like: its files and its icon.
type Look = (BTreeSet<(String, Vec<u8>)>, Option<Vec<u8>>);

fn look(safe: &Safe, entry: &EntryRef) -> Look {
    let files = entry.attachments().unwrap();
    (
        files
            .into_iter()
            .map(|file| (file.name, file.data.to_vec()))
            .collect(),
        entry
            .custom_icon()
            .map(|id| safe.icon_data(id).expect("the icon is there")),
    )
}

fn versions(safe: &Safe) -> Vec<(Uuid, String, Look)> {
    let mut out = Vec::new();
    for entry in safe.entries() {
        let id = entry.uuid().unwrap();
        for version in entry.history().chain([entry]) {
            out.push((id, password(&version), look(safe, &version)));
        }
    }
    out
}

fn key(old: bool) -> &'static str {
    if old {
        "demopass"
    } else {
        support::PASSWORD
    }
}

fn copy(safe: &mut Safe, old: bool) -> Safe {
    let credentials = Credentials::password(key(old));
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    safe.verify_written(&file, &credentials).unwrap();
    Safe::open(&file, credentials).unwrap()
}

fn at(second: usize) -> Time {
    Time::parse("2025-03-01T00:00:00Z")
        .unwrap()
        .plus(i64::try_from(second).unwrap())
}

struct Maker {
    random: Random,
    count: usize,
    looks: BTreeMap<(Uuid, String), Look>,
}

impl Maker {
    /// A change of one entry, with a password of its own.
    fn edit(&mut self, safe: &mut Safe, id: Uuid, second: usize, who: &str) {
        // One in eight without keeping the version before.
        if self.random.below(8) != 0 {
            safe.save_history(id).unwrap();
        }
        for _ in 0..=self.random.below(2) {
            let files = safe.entry(id).unwrap().attachment_names().len();
            match self.random.below(6) {
                // Few contents and few names, so the same turn up again.
                0..=2 => {
                    let data = [b'0' + u8::try_from(self.random.below(4)).unwrap(); 40];
                    let name = ["a.txt", "b.txt", "c.txt"][self.random.below(3)];
                    if !safe
                        .entry(id)
                        .unwrap()
                        .attachment_names()
                        .iter()
                        .any(|old| old == name)
                    {
                        safe.add_attachment(id, name, &data).unwrap();
                    }
                }
                3 if files > 0 => {
                    let index = self.random.below(files);
                    safe.remove_attachment(id, index).unwrap();
                }
                4 => {
                    let mark = u8::try_from(self.random.below(3)).unwrap();
                    let mut data = support::ICON.to_vec();
                    data.push(mark);
                    safe.set_custom_icon(id, &data, None).unwrap();
                }
                _ => {
                    safe.clear_custom_icon(id).unwrap();
                    // Icons nobody uses go, as the application does it.
                    safe.remove_unreferenced_icons();
                }
            }
        }
        self.count += 1;
        let word = format!("{who}{}", self.count);
        safe.set_password(id, &word).unwrap();
        safe.set_time(id, TimeField::Modified, at(second)).unwrap();
        let entry = safe.entry(id).unwrap();
        self.looks.insert((id, word), look(safe, &entry));
    }

    fn act(&mut self, safe: &mut Safe, second: usize, who: &str) {
        let bin = safe.recycle_bin();
        let entries: Vec<_> = safe.entries().filter_map(|e| e.uuid()).collect();
        let groups: Vec<_> = safe
            .groups()
            .filter_map(|g| g.uuid())
            .filter(|&id| Some(id) != bin)
            .collect();
        let group = self.random.pick(&groups).unwrap();
        let entry = self.random.pick(&entries);
        match (self.random.below(20), entry) {
            (0..=2, _) | (_, None) => {
                self.count += 1;
                let title = format!("{who} {}", self.count);
                let word = format!("{who}{}", self.count);
                let id = safe.add_entry(group, &title, "user", &word).unwrap();
                safe.set_time(id, TimeField::Modified, at(second)).unwrap();
                safe.set_time(id, TimeField::LocationChanged, at(second))
                    .unwrap();
                self.looks.insert((id, word), (BTreeSet::new(), None));
            }
            (3..=13, Some(id)) => self.edit(safe, id, second, who),
            (14, Some(id)) => {
                if safe.move_to(id, group).unwrap() {
                    safe.set_time(id, TimeField::LocationChanged, at(second))
                        .unwrap();
                }
            }
            (15 | 16, Some(id)) => {
                safe.trash(id).unwrap();
                if safe.entry(id).is_some() {
                    safe.set_time(id, TimeField::LocationChanged, at(second))
                        .unwrap();
                }
            }
            (17, Some(id)) => {
                safe.delete(id).unwrap();
            }
            (18, _) => {
                // Empty the recycle bin.
                for id in &entries {
                    if bin.is_some_and(|bin| safe.is_inside(*id, bin)) {
                        safe.delete(*id).unwrap();
                    }
                }
            }
            (_, Some(id)) => {
                // Forget an earlier version.
                if safe.entry(id).unwrap().history().count() > 0 {
                    safe.delete_history(id, 0).unwrap();
                    safe.set_time(id, TimeField::Modified, at(second)).unwrap();
                }
            }
        }
        // Deletions of now take the time of the simulated clock.
        let root = safe.document_mut().root.child_mut("Root").unwrap();
        for record in root
            .child_mut("DeletedObjects")
            .into_iter()
            .flat_map(|records| records.elements_mut())
        {
            let time = record.child_mut("DeletionTime").unwrap();
            let text = time.text().unwrap();
            if Time::parse(&text).unwrap() > at(100_000) {
                let format = if text.contains('T') && text.ends_with('Z') {
                    3
                } else {
                    4
                };
                time.set_text(at(second).encode(format));
            }
        }
    }
}

struct Case {
    base: Safe,
    ours: Safe,
    theirs: Safe,
    looks: BTreeMap<(Uuid, String), Look>,
    old: bool,
}

fn case(seed: u64) -> Case {
    let mut maker = Maker {
        random: Random(seed),
        count: 0,
        looks: BTreeMap::new(),
    };
    let old = maker.random.below(3) == 0;
    let mut base = if old {
        let file = include_bytes!("data/kdbx31_base.kdbx");
        let mut safe = Safe::open(file, Credentials::password(key(old))).unwrap();
        safe.set_kdf(Kdf::Aes { rounds: 1 }).unwrap();
        safe
    } else {
        new_safe()
    };
    for (id, word, look) in versions(&base) {
        maker.looks.insert((id, word), look);
    }
    let present: Vec<_> = base.entries().filter_map(|e| e.uuid()).collect();
    for id in present {
        for field in [TimeField::Modified, TimeField::LocationChanged] {
            base.set_time(id, field, at(0)).unwrap();
        }
    }
    let top = base.root_uuid().unwrap();
    for name in ["one", "two"] {
        base.add_group(top, name, None, "").unwrap();
    }
    if maker.random.below(2) == 0 {
        let items = [0, 1, 2, 3, 10][maker.random.below(5)];
        let mut size = [60, 150, 400, 6 << 20][maker.random.below(4)];
        // Python does not trim by size, so there is nothing to compare then.
        if std::env::var_os("CIPHER_CASES_DIR").is_some() {
            size = 6 << 20;
        }
        base.set_history_limits(Some(items), Some(size));
    }
    let mut second = 0;
    for _ in 0..8 + maker.random.below(12) {
        second += maker.random.below(3);
        maker.act(&mut base, second, "o");
    }
    let mut ours = copy(&mut base, old);
    let mut theirs = copy(&mut base, old);
    for (safe, who) in [(&mut ours, "a"), (&mut theirs, "b")] {
        let mut second = second + 1;
        for _ in 0..maker.random.below(14) {
            // Often in the same second.
            second += maker.random.below(3);
            maker.act(safe, second, who);
        }
    }
    Case {
        base,
        ours,
        theirs,
        looks: maker.looks,
        old,
    }
}

fn runs() -> u64 {
    std::env::var("CIPHER_CASES")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(500)
}

#[test]
fn versions_keep_their_files_and_icons() {
    let out = std::env::var_os("CIPHER_CASES_DIR").map(PathBuf::from);
    for seed in 0..runs() {
        let mut case = case(seed);
        if let Some(out) = &out {
            let directory = out.join(format!("merge/{seed:05}"));
            std::fs::create_dir_all(&directory).unwrap();
            for (safe, name) in [(&mut case.ours, "ours"), (&mut case.theirs, "theirs")] {
                let file = safe.serialize(KdfSeed::Keep).unwrap();
                std::fs::write(directory.join(format!("{name}.kdbx")), file).unwrap();
            }
            std::fs::write(directory.join("password"), key(case.old)).unwrap();
        }
        let (items, size) = (
            case.ours.history_max_items(),
            case.ours.history_max_size().unwrap_or(u64::MAX),
        );
        let mut one = copy(&mut case.ours, case.old);
        let mut two = copy(&mut case.theirs, case.old);
        merge(&mut one, &case.theirs).unwrap();
        merge(&mut two, &case.ours).unwrap();
        let words = |safe: &Safe| -> BTreeSet<(Uuid, String)> {
            versions(safe)
                .into_iter()
                .map(|(id, word, _)| (id, word))
                .collect()
        };
        for merged in [&mut one, &mut two] {
            let merged = &mut copy(merged, case.old);
            for (id, word, look) in versions(merged) {
                assert_eq!(case.looks[&(id, word.clone())], look, "seed {seed}: {word}");
            }
            for entry in merged.entries() {
                let count = entry.history().count() as u64;
                assert!(items.is_none_or(|most| count <= most), "seed {seed}");
            }
            if size > 1000 {
                // Every version either had is there, unless there are too many.
                let there = words(merged);
                for (id, word) in words(&case.ours).union(&words(&case.theirs)) {
                    let Some(entry) = merged.entry(*id) else {
                        continue;
                    };
                    let full = items.is_some_and(|most| entry.history().count() as u64 >= most);
                    assert!(
                        full || there.contains(&(*id, word.clone())),
                        "seed {seed}: {word} is gone"
                    );
                }
            }
            // What went in brings nothing new, and neither does a safe older
            // than both.
            for source in [&case.ours, &case.theirs, &case.base] {
                let before = versions(merged);
                merge(merged, source).unwrap();
                let ids = |of: &[(Uuid, String, Look)]| -> BTreeSet<Uuid> {
                    of.iter().map(|(id, ..)| *id).collect()
                };
                assert_eq!(ids(&before), ids(&versions(merged)), "seed {seed}");
                assert!(!merge(merged, source).unwrap().target_changed());
            }
        }
        let live =
            |safe: &Safe| -> BTreeSet<Uuid> { safe.entries().filter_map(|e| e.uuid()).collect() };
        assert_eq!(live(&one), live(&two), "seed {seed}");
        for entry in one.entries() {
            let other = two.entry(entry.uuid().unwrap()).unwrap();
            // Of two changes in one second each side has its own.
            assert_eq!(entry.modified(), other.modified(), "seed {seed}");
        }
    }
}

#[test]
fn safes_of_different_formats_are_not_merged() {
    let file = include_bytes!("data/kdbx31_base.kdbx");
    let mut old = Safe::open(file, Credentials::password("demopass")).unwrap();
    let mut new = new_safe();
    let (a, b) = (old.document().clone(), new.document().clone());
    assert!(merge(&mut old, &new).is_err());
    assert!(merge(&mut new, &old).is_err());
    assert!(*old.document() == a && *new.document() == b);
}
