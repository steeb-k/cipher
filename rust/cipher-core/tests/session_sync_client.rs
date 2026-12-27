// SPDX-License-Identifier: GPL-3.0-only
//! A session on a file that a sync client also writes, with a phone at the
//! other end. The client is a stand-in that does what Nextcloud's does: a new
//! version is put in the file's place, and if the file was changed here too, it
//! is first renamed to a "conflicted copy". The phone overwrites whatever the
//! server holds, as KeePassDX does through the Nextcloud app.
//!
//! What has to hold: the application writes only what the file lacks, and
//! nothing that was deleted on the phone comes back because the safe was open.

mod session_support;
mod support;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};

use cipher_core::xml::{Element, Node};
use cipher_core::{
    Credentials, ExitOutcome, KdfSeed, Safe, Session, Status, Time, TimeField, Uuid,
};
use session_support::*;
use support::*;

/// Replaces the file the way a sync client does.
fn download(path: &Path, contents: &[u8]) {
    let part = path.with_file_name(".safe.kdbx.~part");
    std::fs::write(&part, contents).unwrap();
    std::fs::rename(part, path).unwrap();
}

//
// Files that KeePassDX 4.6.3 wrote
//

/// `0-cipher` was written by Cipher and each of the others by KeePassDX, from
/// the one before: two entries thrown into the recycle bin one by one, the same
/// two deleted from there, and the password of a third one changed.
const WRITTEN: [&str; 6] = [
    "0-cipher",
    "1-recycled-one",
    "2-recycled-both",
    "3-deleted-one",
    "4-deleted-both",
    "5-edited",
];

fn fixture(number: usize) -> Vec<u8> {
    let name = format!("tests/data/keepassdx/{}.kdbx", WRITTEN[number]);
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap()
}

fn lab() -> Credentials {
    Credentials::password("lab-master-pass-1")
}

/// The titles of the two entries, in brackets if in the recycle bin.
fn the_two(safe: &Safe) -> Vec<String> {
    let bin = safe.recycle_bin();
    let mut found: Vec<String> = safe
        .entries()
        .filter(|entry| title(entry).starts_with('1'))
        .map(|entry| {
            let recycled = bin.is_some_and(|bin| safe.is_inside(entry.uuid().unwrap(), bin));
            match recycled {
                true => format!("[{}]", title(&entry)),
                false => title(&entry),
            }
        })
        .collect();
    found.sort();
    found
}

const SHOWN: [&[&str]; 6] = [
    &["1a-n1", "1b-n1"],
    &["1b-n1", "[1a-n1]"],
    &["[1a-n1]", "[1b-n1]"],
    &["[1b-n1]"],
    &[],
    &[],
];

/// Every save of KeePassDX used to look like a change of every entry, was
/// answered by writing the file, and that met the phone's next save.
#[test]
fn what_keepassdx_writes_is_taken_in_without_writing() {
    // One after the other, and with some of them never seen.
    for order in [
        &[0, 1, 2, 3, 4, 5][..],
        &[0, 2, 4],
        &[0, 4],
        &[0, 5],
        &[1, 3],
    ] {
        let dir = Directory::new("keepassdx");
        let path = dir.path("safe.kdbx");
        std::fs::write(&path, fixture(order[0])).unwrap();
        let (mut s, _) = Session::open(Faulty::new(&path), lab()).unwrap();
        assert_eq!(the_two(s.safe().unwrap()), SHOWN[order[0]]);
        for &number in &order[1..] {
            let theirs = fixture(number);
            download(&path, &theirs);
            let changes = s.poll().external.expect("a changed file");
            let context = format!("{order:?} at {number}: {:?}", changes.contributed);
            assert!(!changes.contributed.target_changed(), "{context}");
            assert!(!s.is_dirty(), "{context}");
            assert_eq!(s.save().status, Status::Unchanged, "{context}");
            let exit = s.save_before_exit();
            assert_ne!(exit, Some(ExitOutcome::Saved), "{context}");
            assert!(std::fs::read(&path).unwrap() == theirs, "{context}");
            assert_eq!(the_two(s.safe().unwrap()), SHOWN[number], "{context}");
        }
        assert_eq!(s.storage().faults.lock().unwrap().replaces, 0);
    }
}

/// The first deletion arrives while something typed here is not saved yet, so
/// that the file has to be written, and the second one meets that.
#[test]
fn deletions_survive_a_conflict() {
    for (first, second) in [(1, 2), (3, 4), (2, 4), (0, 4), (1, 4)] {
        let dir = Directory::new("conflict");
        let path = dir.path("safe.kdbx");
        std::fs::write(&path, fixture(0)).unwrap();
        let (mut s, _) = Session::open(Faulty::new(&path), lab()).unwrap();
        s.edit(|safe| safe.add_entry(root(safe), "typed here", "", "x").unwrap())
            .unwrap();
        download(&path, &fixture(first));
        save_ok(&mut s);
        // The client finds both changed.
        let ours = dir.path("safe (conflicted copy 2026-12-27 101510).kdbx");
        std::fs::rename(&path, &ours).unwrap();
        assert_eq!(s.poll().external, None, "nothing is there for a moment");
        assert!(!s.is_dirty() && s.problem().is_none());
        download(&path, &fixture(second));
        s.poll();
        assert!(s.is_dirty(), "the file lacks what was typed");
        save_ok(&mut s);
        let check = |safe: &Safe| {
            assert_eq!(the_two(safe), SHOWN[second], "{first} {second}");
            assert!(titles(safe).contains(&"typed here".to_owned()));
        };
        check(&Safe::open(&std::fs::read(&path).unwrap(), lab()).unwrap());
        // Nor does the copy bring them back.
        let copy = std::fs::read(&ours).unwrap();
        let merged = s.merge_from(&copy, &lab()).unwrap().unwrap();
        check(s.safe().unwrap());
        assert!(!merged.target_changed(), "{first} {second}: {merged:?}");
        assert!(!s.is_dirty());
    }
}

//
// Random runs
//

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % limit.max(1) as u64) as usize
    }
}

fn add_empty(element: &mut Element, name: &str) {
    if element.child(name).is_none() {
        element.children.push(Node::Element(Element::new(name)));
    }
}

/// Writes entries the way KeePassDX does.
fn as_keepassdx(element: &mut Element) {
    if element.name == "Entry" {
        for name in ["ForegroundColor", "BackgroundColor", "OverrideURL"] {
            add_empty(element, name);
        }
        if let Some(auto_type) = element.child_mut("AutoType") {
            auto_type
                .children
                .retain(|n| !matches!(n, Node::Element(e) if e.name == "DefaultSequence"));
        }
        if let Some(times) = element.child_mut("Times") {
            times.children.sort_by_key(|node| match node {
                Node::Element(e) => e.name != "LastModificationTime",
                _ => true,
            });
        }
        let late = |node: &Node| matches!(node, Node::Element(e) if e.name == "Times");
        element.children.sort_by_key(late);
        add_empty(element, "History");
    }
    for child in element.elements_mut() {
        as_keepassdx(child);
    }
}

/// What a user does to a safe, at a time of the test's own, since the times in
/// a safe count seconds.
#[derive(Clone, Copy, Debug)]
enum Act {
    Add,
    Edit,
    Recycle,
    Delete,
}

/// Stands for the contents of a file.
fn name_of(file: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    file.hash(&mut hasher);
    hasher.finish()
}

struct World {
    path: PathBuf,
    random: Random,
    clock: i64,
    server: Vec<u8>,
    /// What the client last sent or received.
    synced: Vec<u8>,
    phone: Safe,
    /// The file the phone's copy is from.
    phone_from: Vec<u8>,
    /// What each file was made from, itself included.
    known_to: HashMap<u64, HashSet<u64>>,
    passwords: BTreeMap<Uuid, BTreeSet<String>>,
    /// When each was last deleted, and last changed.
    deleted: BTreeMap<Uuid, i64>,
    changed: BTreeMap<Uuid, i64>,
    recycled: BTreeSet<Uuid>,
    conflicts: Vec<PathBuf>,
    made: usize,
}

impl World {
    /// Returns the entry and its new password.
    fn act(&mut self, safe: &mut Safe, act: Act, keepassdx: bool) -> bool {
        self.clock += 1;
        let now = Time::parse("2025-03-01T00:00:00Z")
            .unwrap()
            .plus(self.clock);
        self.made += 1;
        let word = format!("w{}", self.made);
        let bin = safe.recycle_bin();
        let live: Vec<Uuid> = safe
            .entries()
            .filter_map(|e| e.uuid())
            .filter(|id| !bin.is_some_and(|bin| safe.is_inside(*id, bin)))
            .collect();
        let stamp = |safe: &mut Safe, id: Uuid, field| safe.set_time(id, field, now).unwrap();
        if matches!(act, Act::Add) {
            let id = safe.add_entry(root(safe), &word, "u", &word).unwrap();
            for field in [TimeField::Modified, TimeField::LocationChanged] {
                stamp(safe, id, field);
            }
            self.passwords.entry(id).or_default().insert(word);
            self.changed.insert(id, self.clock);
            return true;
        }
        if live.is_empty() {
            return false;
        }
        let id = live[self.random.below(live.len())];
        if matches!(act, Act::Edit) || matches!(act, Act::Recycle) && keepassdx {
            self.changed.insert(id, self.clock);
        }
        match act {
            Act::Edit => {
                safe.save_history(id).unwrap();
                safe.set_password(id, &word).unwrap();
                stamp(safe, id, TimeField::Modified);
                self.passwords.entry(id).or_default().insert(word);
            }
            Act::Recycle => {
                let had_bin = bin.is_some();
                safe.trash(id).unwrap();
                stamp(safe, id, TimeField::LocationChanged);
                if keepassdx {
                    stamp(safe, id, TimeField::Modified);
                }
                if !had_bin {
                    let bin = safe.recycle_bin().unwrap();
                    stamp(safe, bin, TimeField::Modified);
                    stamp(safe, bin, TimeField::LocationChanged);
                    let meta = safe.document_mut().root.child_mut("Meta").unwrap();
                    let time = meta.child_mut("RecycleBinChanged").unwrap();
                    time.set_text(now.encode(4));
                }
                self.recycled.insert(id);
            }
            Act::Delete => {
                safe.delete(id).unwrap();
                let root = safe.document_mut().root.child_mut("Root").unwrap();
                let record = root.child_mut("DeletedObjects").unwrap();
                let record = record.elements_mut().last().unwrap();
                let time = record.child_mut("DeletionTime").unwrap();
                time.set_text(now.encode(4));
                self.deleted.insert(id, self.clock);
            }
            Act::Add => {}
        }
        true
    }

    fn made_from(&mut self, file: &[u8], sources: &[&[u8]]) {
        let mut known = HashSet::from([name_of(file)]);
        for source in sources {
            known.extend(&self.known_to[&name_of(source)]);
        }
        self.known_to.insert(name_of(file), known);
    }

    fn client(&mut self) {
        let local = std::fs::read(&self.path).unwrap();
        match (local != self.synced, self.server != self.synced) {
            (_, true) if local == self.server => {}
            (true, true) => {
                let number = self.conflicts.len();
                let name = format!("safe (conflicted copy 2026-12-27 {number:06}).kdbx");
                let copy = self.path.with_file_name(name);
                std::fs::rename(&self.path, &copy).unwrap();
                self.conflicts.push(copy);
                download(&self.path, &self.server);
            }
            (false, true) => download(&self.path, &self.server),
            (true, false) => self.server = local,
            (false, false) => {}
        }
        self.synced = self.server.clone();
    }

    fn phone(&mut self, act: Act) {
        // Often it still has the safe open from before.
        if self.random.below(3) != 0 {
            self.phone_from = self.server.clone();
            self.phone = open(&self.server);
        }
        let mut safe = open(&self.phone.serialize(KdfSeed::Keep).unwrap());
        if self.act(&mut safe, act, true) {
            as_keepassdx(&mut safe.document_mut().root);
            let file = safe.serialize(KdfSeed::Keep).unwrap();
            let from = self.phone_from.clone();
            self.made_from(&file, &[&from]);
            self.server = file.clone();
            self.phone_from = file;
            self.phone = safe;
        }
    }

    /// What the application does every few seconds.
    fn app(&mut self, s: &mut TestSession, memory: &mut Vec<u8>, context: &str) {
        let file = std::fs::read(&self.path).unwrap();
        let clean = !s.is_dirty();
        let changed = s.poll().external.is_some();
        if clean && self.known_to[&name_of(&file)].contains(&name_of(memory)) {
            assert!(!s.is_dirty(), "{context}: a file made from ours is written");
        }
        if s.is_dirty() {
            save_ok(s);
            let written = std::fs::read(&self.path).unwrap();
            let before = memory.clone();
            self.made_from(&written, &[&file, &before]);
            *memory = written;
        } else if changed {
            // Nothing in memory was missing from it.
            let more = self.known_to[&name_of(memory)].clone();
            self.known_to.get_mut(&name_of(&file)).unwrap().extend(more);
            *memory = file;
        }
    }
}

fn passwords(safe: &Safe) -> BTreeMap<Uuid, BTreeSet<String>> {
    safe.entries()
        .map(|entry| {
            let all = entry.history().map(|old| password(&old));
            let id = entry.uuid().unwrap();
            (id, all.chain([password(&entry)]).collect())
        })
        .collect()
}

fn run(seed: u64) -> (usize, usize) {
    let dir = Directory::new("syncclient");
    let path = dir.path("safe.kdbx");
    let mut first = new_safe();
    first.set_history_limits(None, None);
    write_safe(&path, &mut first);
    let file = std::fs::read(&path).unwrap();
    let mut world = World {
        path: path.clone(),
        random: Random(seed),
        clock: 0,
        server: file.clone(),
        synced: file.clone(),
        phone: open(&file),
        phone_from: file.clone(),
        known_to: HashMap::new(),
        passwords: BTreeMap::new(),
        deleted: BTreeMap::new(),
        changed: BTreeMap::new(),
        recycled: BTreeSet::new(),
        conflicts: Vec::new(),
        made: 0,
    };
    world.made_from(&file, &[]);
    let mut s = session(&path);
    // The file whose contents the session last knew to be in memory.
    let mut memory = file;
    for step in 0..60 {
        let context = format!("seed {seed} step {step}");
        let act = [Act::Add, Act::Edit, Act::Recycle, Act::Delete][world.random.below(4)];
        match world.random.below(10) {
            0 | 1 => {
                s.edit(|safe| world.act(safe, act, false)).unwrap();
            }
            2..=4 => world.phone(act),
            5..=7 => world.client(),
            _ => world.app(&mut s, &mut memory, &context),
        }
    }
    for round in 0.. {
        assert!(round < 6, "seed {seed}: never settles");
        let before = std::fs::read(&path).unwrap();
        world.app(&mut s, &mut memory, &format!("seed {seed} at the end"));
        world.client();
        if world.server == before && std::fs::read(&path).unwrap() == before {
            break;
        }
    }

    let check = |safe: &Safe, what: &str| {
        let found = passwords(safe);
        for (id, words) in &world.passwords {
            let context = format!("seed {seed}, {what}: {id:?}");
            match found.get(id) {
                // Kept if someone who had not heard of it changed it later.
                Some(_) if world.deleted.contains_key(id) => {
                    assert!(world.changed[id] > world.deleted[id], "{context} came back")
                }
                Some(all) => {
                    assert!(words.is_subset(all), "{context} lost some of {words:?}");
                    let bin = safe.recycle_bin();
                    let recycled = bin.is_some_and(|bin| safe.is_inside(*id, bin));
                    assert_eq!(recycled, world.recycled.contains(id), "{context}");
                }
                None => assert!(world.deleted.contains_key(id), "{context} is gone"),
            }
        }
    };
    check(&on_disk(&path), "file");
    check(s.safe().unwrap(), "memory");
    // Whatever the client set aside is in there already.
    for copy in &world.conflicts {
        let copy = std::fs::read(copy).unwrap();
        s.merge_from(&copy, &credentials()).unwrap().unwrap();
        check(s.safe().unwrap(), "with the conflicted copy");
    }
    let writes = s.storage().faults.lock().unwrap().replaces;
    (writes, world.conflicts.len())
}

#[test]
fn a_phone_and_a_sync_client_undo_nothing() {
    let seeds = std::env::var("CIPHER_SESSION_SEEDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(150);
    let (mut writes, mut conflicts) = (0, 0);
    for seed in 0..seeds {
        let (more_writes, more_conflicts) = run(seed);
        writes += more_writes;
        conflicts += more_conflicts;
    }
    eprintln!("{seeds} runs, {writes} writes, {conflicts} conflicts");
    assert!(conflicts > 0, "the runs try nothing");
}
