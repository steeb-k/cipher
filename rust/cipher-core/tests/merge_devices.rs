// SPDX-License-Identifier: GPL-3.0-only
//! Several devices that edit one safe and merge with each other, against a
//! record of what each user did: nothing is lost that nobody deleted, nothing
//! deleted comes back, and all devices end up with the same safe.
//!
//! Everything is done with the operations the application has, and their times
//! are then set to those of a simulated clock, which may be off on a device.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use cipher_core::xml::Element;
use cipher_core::{merge, KdfSeed, Safe, Time, Uuid};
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

    fn pick<T: Copy>(&mut self, of: &[T]) -> Option<T> {
        (!of.is_empty()).then(|| of[self.below(of.len())])
    }
}

/// Simulated times are in 2025; what the operations write themselves is later.
fn cutoff() -> Time {
    Time::parse("2026-01-01T00:00:00Z").unwrap()
}

fn at(seconds: i64) -> Time {
    Time::parse("2025-03-01T00:00:00Z").unwrap().plus(seconds)
}

fn time_in(element: &Element, name: &str) -> Option<Time> {
    Time::parse(&element.child("Times")?.child(name)?.text()?)
}

/// The last change and the last move of every entry and group.
type Times = BTreeMap<String, (Time, Time)>;

fn times(element: &Element, out: &mut Times) {
    for child in element.elements() {
        if child.name == "Group" || child.name == "Entry" {
            let id = child.child("UUID").and_then(|u| u.text()).unwrap();
            let time = |name| time_in(child, name).unwrap();
            out.insert(
                id.to_string(),
                (time("LastModificationTime"), time("LocationChanged")),
            );
        }
        if child.name != "Entry" {
            times(child, out);
        }
    }
}

/// Give every time an operation just wrote the time of the simulated clock, or
/// a later one where the operations would have done so.
fn restamp(element: &mut Element, time: Time, before: &Times) {
    let fresh = |e: &Element| {
        e.text()
            .and_then(|text| Time::parse(&text))
            .is_some_and(|t| t > cutoff())
    };
    let id = element.child("UUID").and_then(|u| u.text());
    let old = id.and_then(|id| before.get(id.as_str()).copied());
    let later = |last: Option<Time>| match last {
        Some(last) if last > time => last.plus(1),
        _ => time,
    };
    for node in &mut element.children {
        let cipher_core::xml::Node::Element(child) = node else {
            continue;
        };
        if child.name == "DeletionTime" && fresh(child) {
            let (changed, moved) = old.unwrap_or((time, time));
            child.set_text(time.max(changed).max(moved).encode(4));
        } else if child.name == "Times" {
            for node in &mut child.children {
                let cipher_core::xml::Node::Element(field) = node else {
                    continue;
                };
                if fresh(field) {
                    let time = match field.name.as_str() {
                        "LastModificationTime" => later(old.map(|(changed, _)| changed)),
                        "LocationChanged" => later(old.map(|(_, moved)| moved)),
                        _ => time,
                    };
                    field.set_text(time.encode(4));
                }
            }
        } else if child.name.ends_with("Changed") && fresh(child) {
            child.set_text(time.encode(4));
        } else {
            restamp(child, time, before);
        }
    }
}

/// What was done to one entry, by anyone.
#[derive(Default, Debug)]
struct Life {
    /// Passwords, and when each was set.
    passwords: BTreeMap<String, i64>,
    /// When it was moved, other than into the recycle bin.
    moved: Vec<i64>,
    /// The same, but forgotten once the entry is in the recycle bin: who moved
    /// it before that has no say in whether it can be deleted.
    kept: Vec<i64>,
    /// When it was deleted, itself or with a group it was in.
    deleted: Vec<i64>,
}

struct Device {
    safe: Safe,
    skew: i64,
    name: char,
}

struct World {
    random: Random,
    clock: i64,
    /// Whether two changes can fall into one second.
    ties: bool,
    lives: BTreeMap<Uuid, Life>,
    log: Vec<String>,
    made: usize,
}

fn entries(safe: &Safe) -> Vec<Uuid> {
    safe.entries().filter_map(|e| e.uuid()).collect()
}

fn groups(safe: &Safe) -> Vec<Uuid> {
    safe.groups().filter_map(|g| g.uuid()).collect()
}

fn within(safe: &Safe, group: Uuid) -> Vec<Uuid> {
    entries(safe)
        .into_iter()
        .filter(|&id| safe.is_inside(id, group))
        .collect()
}

impl World {
    fn act(&mut self, device: &mut Device) {
        self.clock += 1 + self.random.below(5) as i64;
        if self.ties && self.random.below(3) == 0 {
            self.clock -= self.clock % 4;
        }
        let time = self.clock + device.skew;
        let safe = &mut device.safe;
        let mut before = Times::new();
        times(&safe.document().root, &mut before);
        let (mut set, mut moved, mut deleted) = (None, None, Vec::new());
        let entry = self.random.pick(&entries(safe));
        let group = self.random.pick(&groups(safe)).unwrap();
        let below = self.random.pick(&groups(safe)[1..]);
        self.made += 1;
        let word = format!("{}{}", device.name, self.made);
        let mut say = |what: String| self.log.push(format!("{time} {} {what}", device.name));
        let short = |id: Uuid| id.to_string()[..4].to_owned();
        match self.random.below(20) {
            0..=3 => {
                let id = safe.add_entry(group, &word, "u", &word).unwrap();
                set = Some(id);
                say(format!("adds {} to {}", short(id), short(group)));
            }
            4 => {
                let id = safe.add_group(group, &word, None, "").unwrap();
                say(format!("adds group {} to {}", short(id), short(group)));
            }
            5..=9 => {
                let Some(id) = entry else { return };
                safe.save_history(id).unwrap();
                safe.set_password(id, &word).unwrap();
                set = Some(id);
                say(format!("edits {}: {word}", short(id)));
            }
            10 => {
                let Some(id) = below else { return };
                safe.set_name(id, &word).unwrap();
                say(format!("renames group {} to {word}", short(id)));
            }
            11..=13 => {
                let Some(id) = entry else { return };
                if safe.move_to(id, group).unwrap() {
                    let bin = safe.recycle_bin();
                    if !bin.is_some_and(|bin| safe.is_inside(id, bin)) {
                        moved = Some(id);
                    }
                    say(format!("moves {} to {}", short(id), short(group)));
                }
            }
            14 => {
                let Some(id) = below else { return };
                if safe.move_to(id, group).is_ok() {
                    say(format!("moves group {} to {}", short(id), short(group)));
                }
            }
            15 | 16 => {
                let Some(id) = (if self.random.below(4) == 0 {
                    below
                } else {
                    entry
                }) else {
                    return;
                };
                let inside = within(safe, id);
                if safe.trash(id).is_ok() {
                    if safe.parent_of(id).is_none() {
                        deleted = inside;
                    }
                    say(format!("trashes {}", short(id)));
                }
            }
            17 => {
                let Some(id) = entry else { return };
                safe.delete(id).unwrap();
                deleted.push(id);
                say(format!("deletes {}", short(id)));
            }
            _ => {
                let Some(id) = below else { return };
                deleted = within(safe, id);
                safe.delete(id).unwrap();
                say(format!("deletes group {}", short(id)));
            }
        }
        restamp(&mut safe.document_mut().root, at(time), &before);
        let seconds = |time: Time| time.unix() - at(0).unix();
        if let Some(id) = set {
            let changed = safe.entry(id).unwrap().modified().unwrap();
            let life = self.lives.entry(id).or_default();
            life.passwords.insert(word, seconds(changed));
        }
        if let Some(id) = moved {
            let when = safe.entry(id).unwrap().location_changed().unwrap();
            let life = self.lives.get_mut(&id).unwrap();
            life.moved.push(seconds(when));
            life.kept.push(seconds(when));
        }
        for id in deleted {
            let (changed, moved) = before[&id.encode()];
            let when = at(time).max(changed).max(moved);
            self.lives.get_mut(&id).unwrap().deleted.push(seconds(when));
        }
        self.forget_thrown_away(&device.safe);
    }

    fn forget_thrown_away(&mut self, safe: &Safe) {
        for id in safe.recycle_bin().map_or(vec![], |bin| within(safe, bin)) {
            self.lives.get_mut(&id).unwrap().kept.clear();
        }
    }

    fn sync(&mut self, one: &mut Device, two: &mut Device) -> bool {
        self.log.push(format!("{} <-> {}", one.name, two.name));
        write_pair(&mut one.safe, &mut two.safe);
        let a = merge(&mut one.safe, &two.safe).unwrap();
        let b = merge(&mut two.safe, &one.safe).unwrap();
        self.forget_thrown_away(&one.safe);
        self.forget_thrown_away(&two.safe);
        a.target_changed() || b.target_changed()
    }
}

/// With `CIPHER_CASES_DIR`, leave the first thousand pairs that are merged there
/// for `oracle.py --merge`.
fn write_pair(ours: &mut Safe, theirs: &mut Safe) {
    static WRITTEN: AtomicUsize = AtomicUsize::new(0);
    let Some(out) = std::env::var_os("CIPHER_CASES_DIR") else {
        return;
    };
    let number = WRITTEN.fetch_add(1, Ordering::Relaxed);
    if number >= 1000 {
        return;
    }
    let directory = PathBuf::from(out).join(format!("merge/device-{number:04}"));
    std::fs::create_dir_all(&directory).unwrap();
    for (safe, name) in [(ours, "ours.kdbx"), (theirs, "theirs.kdbx")] {
        let file = safe.serialize(KdfSeed::Keep).unwrap();
        std::fs::write(directory.join(name), file).unwrap();
    }
    std::fs::write(directory.join("password"), support::PASSWORD).unwrap();
}

fn copy(safe: &mut Safe) -> Safe {
    open(&safe.serialize(KdfSeed::Keep).unwrap())
}

/// What a user can see of a safe, wherever it stands in the file.
fn state(safe: &Safe) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for group in safe.groups() {
        let id = group.uuid().unwrap();
        out.insert(
            format!("group {id}"),
            format!("{} in {:?}", group.name(), safe.parent_of(id)),
        );
    }
    for entry in safe.entries() {
        let id = entry.uuid().unwrap();
        let old: BTreeSet<String> = entry.history().map(|e| password(&e)).collect();
        out.insert(
            format!("entry {id}"),
            format!(
                "{} {} in {:?} after {old:?}",
                title(&entry),
                password(&entry),
                safe.parent_of(id)
            ),
        );
    }
    out
}

fn difference(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> String {
    a.keys()
        .chain(b.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|key| a.get(*key) != b.get(*key))
        .map(|key| format!("{key}: {:?} / {:?}\n", a.get(key), b.get(key)))
        .collect()
}

#[derive(Default, Debug)]
struct Findings {
    lost: Vec<String>,
    returned: Vec<String>,
    apart: Vec<String>,
    restless: Vec<String>,
}

/// One history of three devices. `skew` is by how many seconds clocks may be
/// off.
fn run(seed: u64, ties: bool, skew: usize, findings: &mut Findings) {
    let mut world = World {
        random: Random(seed),
        clock: 0,
        ties,
        lives: BTreeMap::new(),
        log: Vec::new(),
        made: 0,
    };
    let mut first = Device {
        safe: new_safe(),
        skew: 0,
        name: 'o',
    };
    first.safe.set_history_limits(None, None);
    let top = root(&first.safe);
    for name in ["g", "h"] {
        let id = first.safe.add_group(top, name, None, "").unwrap();
        first
            .safe
            .add_group(id, &format!("{name}{name}"), None, "")
            .unwrap();
    }
    restamp(&mut first.safe.document_mut().root, at(0), &Times::new());
    for _ in 0..8 {
        world.act(&mut first);
    }
    let mut devices: Vec<Device> = ['a', 'b', 'c']
        .into_iter()
        .map(|name| Device {
            safe: copy(&mut first.safe),
            skew: if skew == 0 {
                0
            } else {
                world.random.below(2 * skew + 1) as i64 - skew as i64
            },
            name,
        })
        .collect();
    for _ in 0..3 {
        for _ in 0..4 + world.random.below(6) {
            let who = world.random.below(3);
            world.act(&mut devices[who]);
        }
        let one = world.random.below(3);
        let [x, y] = devices.get_disjoint_mut([one, (one + 1) % 3]).unwrap();
        world.sync(x, y);
    }
    let mut quiet = false;
    for _ in 0..8 {
        let mut changed = false;
        for (one, two) in [(0, 1), (1, 2), (2, 0)] {
            let [x, y] = devices.get_disjoint_mut([one, two]).unwrap();
            changed |= world.sync(x, y);
        }
        if !changed {
            quiet = true;
            break;
        }
    }

    let story = world.log.join("\n");
    let states: Vec<_> = devices.iter().map(|d| state(&d.safe)).collect();
    if !quiet {
        findings.restless.push(format!("seed {seed}\n{story}"));
    }
    for (one, two) in [(0, 1), (1, 2)] {
        if states[one] != states[two] {
            let difference = difference(&states[one], &states[two]);
            findings
                .apart
                .push(format!("seed {seed}: {difference}\n{story}"));
            break;
        }
    }
    let safe = &devices[0].safe;
    for (id, life) in &world.lives {
        let last = |moves: &[i64]| {
            let changes = life.passwords.values().chain(moves);
            changes.copied().max().unwrap()
        };
        let deleted = life.deleted.iter().copied().max();
        match safe.entry(*id) {
            None if deleted.is_none_or(|deleted| deleted < last(&life.kept)) => {
                findings.lost.push(format!(
                    "seed {seed}: {id} is gone: {life:?}\n{}\n{story}",
                    deleted.map_or("nobody deleted it", |_| "deleted before its last change"),
                ));
            }
            None => {}
            Some(entry) => {
                if deleted.is_some_and(|deleted| deleted > last(&life.moved)) {
                    findings
                        .returned
                        .push(format!("seed {seed}: {id} is back: {life:?}\n{story}"));
                }
                let there: BTreeSet<String> = entry
                    .history()
                    .map(|e| password(&e))
                    .chain([password(&entry)])
                    .collect();
                // What was deleted with the entry can stay away when somebody
                // else's change brings the entry back.
                for (word, set) in &life.passwords {
                    if !there.contains(word) && deleted.is_none_or(|deleted| deleted < *set) {
                        findings
                            .lost
                            .push(format!("seed {seed}: {word} of {id}: {life:?}\n{story}"));
                    }
                }
            }
        }
    }
}

fn runs() -> u64 {
    std::env::var("CIPHER_DEVICE_RUNS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(400)
}

fn report(name: &str, findings: &Findings) {
    eprintln!(
        "{name}: {} runs, {} lost, {} came back, {} not the same, {} without rest",
        runs(),
        findings.lost.len(),
        findings.returned.len(),
        findings.apart.len(),
        findings.restless.len()
    );
    if std::env::var_os("CIPHER_DEVICE_STORIES").is_some() {
        for list in [
            &findings.lost,
            &findings.returned,
            &findings.apart,
            &findings.restless,
        ] {
            if let Some(shortest) = list.iter().min_by_key(|story| story.len()) {
                eprintln!("{shortest}\n");
            }
        }
    }
}

#[test]
fn three_devices_agree_and_lose_nothing() {
    let mut findings = Findings::default();
    for seed in 0..runs() {
        run(seed, false, 0, &mut findings);
    }
    report("exact clocks", &findings);
    assert!(findings.lost.is_empty(), "{}", findings.lost[0]);
    assert!(findings.returned.is_empty(), "{}", findings.returned[0]);
    assert!(findings.apart.is_empty(), "{}", findings.apart[0]);
    assert!(findings.restless.is_empty(), "{}", findings.restless[0]);
}

#[test]
fn clocks_that_are_off_and_changes_in_one_second() {
    let mut findings = Findings::default();
    for seed in 0..runs() {
        run(1_000_000 + seed, true, 40, &mut findings);
    }
    report("skewed clocks", &findings);
}
