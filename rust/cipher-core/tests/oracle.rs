// SPDX-License-Identifier: GPL-3.0-only
//! Against the Python application: the same merges and the same edits have to
//! give the same trees. The reference results are made by `oracle.py`; a small
//! set is in `tests/data/oracle`, and a large one is read from
//! `$CIPHER_TESTLAB/model-oracle` if it is there.

mod support;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cipher_core::xml::{Element, Node};
use cipher_core::{merge, Color, Credentials, Safe, Time, Uuid};
use serde_json::Value;
use support::{digests, positional_digests};

struct Normal {
    digests: HashMap<String, String>,
    /// Edit comparisons: UUIDs that were there at the start, and when.
    known: Option<HashSet<String>>,
    times: Vec<i64>,
    renamed: HashMap<String, String>,
    /// Edit comparisons: where an empty `String` stands is left out. pykeepass
    /// moves an empty attribute set to empty again only once the safe has been
    /// reloaded.
    empty_last: bool,
    /// Entries whose history is compared in the order of its times.
    in_time_order: HashSet<String>,
    /// Edit comparisons: groups in which something was added, moved or
    /// deleted. Python counts that as a change of the group, and here it is
    /// not one.
    around: HashSet<String>,
}

impl Normal {
    fn of(safe: &Safe) -> String {
        Self::sorting(safe, HashSet::new())
    }

    fn edited(
        safe: &Safe,
        known: HashSet<String>,
        times: Vec<i64>,
        around: HashSet<String>,
    ) -> String {
        Self {
            digests: digests(safe),
            known: Some(known),
            times,
            renamed: HashMap::new(),
            empty_last: true,
            in_time_order: HashSet::new(),
            around,
        }
        .text(safe)
    }

    /// As pykeepass reads a KDBX 3.1 pool: by position, whatever the IDs say.
    /// After deleting an attachment its IDs are stale (other clients, which go
    /// by ID, then show the wrong files).
    fn of_pykeepass(
        safe: &Safe,
        known: Option<HashSet<String>>,
        times: Vec<i64>,
        around: HashSet<String>,
    ) -> String {
        let mut digests = digests(safe);
        if safe.version().major == 3 {
            let ids: Vec<String> = safe
                .document()
                .root
                .child("Meta")
                .and_then(|meta| meta.child("Binaries"))
                .into_iter()
                .flat_map(|binaries| binaries.children_named("Binary"))
                .filter_map(|binary| binary.attribute("ID").map(str::to_owned))
                .collect();
            // Of two with one ID the map holds the later one, so each is
            // looked at by itself.
            let by_position: Vec<String> = positional_digests(safe);
            assert_eq!(ids.len(), by_position.len());
            digests = by_position
                .into_iter()
                .enumerate()
                .map(|(at, digest)| (at.to_string(), digest))
                .collect();
        }
        let mut normal = Self {
            digests,
            around,
            in_time_order: HashSet::new(),
            empty_last: true,
            known,
            times,
            renamed: HashMap::new(),
        };
        let mut out = String::new();
        normal.write(&mut out, &safe.document().root, "", 0);
        out
    }

    fn sorting(safe: &Safe, in_time_order: HashSet<String>) -> String {
        Self {
            digests: digests(safe),
            known: None,
            times: Vec::new(),
            renamed: HashMap::new(),
            empty_last: false,
            in_time_order,
            around: HashSet::new(),
        }
        .text(safe)
    }

    fn text(mut self, safe: &Safe) -> String {
        let mut out = String::new();
        self.write(&mut out, &safe.document().root, "", 0);
        out
    }

    fn uuid(&mut self, text: &str) -> String {
        match &self.known {
            Some(known) if !known.contains(text) && Uuid::decode(text).is_some() => {
                let next = self.renamed.len();
                self.renamed
                    .entry(text.to_owned())
                    .or_insert_with(|| format!("made-{next}"))
                    .clone()
            }
            _ => text.to_owned(),
        }
    }

    fn write(&mut self, out: &mut String, element: &Element, parent: &str, depth: usize) {
        let name = element.name.as_str();
        if (parent == "Meta" && matches!(name, "Binaries" | "HeaderHash" | "CustomData"))
            || (name == "History" && element.elements().next().is_none())
        {
            return;
        }
        // Python does not carry this over with the recycle bin.
        if parent == "Meta" && name == "RecycleBinChanged" {
            return;
        }
        // Edit comparisons: Python does not write these.
        if self.known.is_some()
            && parent == "Meta"
            && matches!(
                name,
                "DatabaseNameChanged" | "DatabaseDescriptionChanged" | "DefaultUserNameChanged"
            )
        {
            return;
        }
        out.push_str(&" ".repeat(depth));
        out.push_str(name);
        for (key, value) in &element.attributes {
            let value = if key == "Ref" {
                self.digests
                    .get(value)
                    .cloned()
                    .unwrap_or_else(|| value.clone())
            } else {
                value.clone()
            };
            out.push_str(&format!(" {key}={value:?}"));
        }
        if element.elements().next().is_none() {
            let mut text = element.text().map(|t| t.to_string()).unwrap_or_default();
            if matches!(name, "UUID" | "CustomIconUUID" | "RecycleBinUUID") {
                text = self.uuid(&text);
            }
            if let Some(time) = Time::parse(&text) {
                let recent = self
                    .times
                    .iter()
                    .any(|at| (time.unix() - at).abs() < 2 * 86_400);
                if recent {
                    text = "NOW".into();
                } else if text.contains('T') {
                    // In KDBX 3.1 Python writes +00:00 where Z is written here.
                    text = time.encode(3);
                }
            }
            out.push_str(&format!(" = {text:?}\n"));
            return;
        }
        out.push('\n');
        let mut children: Vec<&Element> = element.elements().collect();
        if self.empty_last && name == "Entry" {
            let empty = |e: &Element| {
                e.name == "String"
                    && e.child("Value")
                        .and_then(|v| v.text())
                        .is_none_or(|t| t.is_empty())
            };
            let key = |e: &Element| e.child("Key").and_then(|k| k.text()).map(|t| t.to_string());
            let mut moved: Vec<&Element> = children.iter().copied().filter(|e| empty(e)).collect();
            moved.sort_by_key(|e| key(e));
            children.retain(|e| !empty(e));
            children.extend(moved);
        }
        if name == "Entry" && parent != "History" {
            let id = element.child("UUID").and_then(|u| u.text());
            if id.is_some_and(|id| self.in_time_order.contains(id.as_str())) {
                let mut element = element.clone();
                for node in &mut element.children {
                    let Node::Element(history) = node else {
                        continue;
                    };
                    if history.name != "History" {
                        continue;
                    }
                    history.children.retain(|n| matches!(n, Node::Element(_)));
                    history.children.sort_by_key(|n| match n {
                        Node::Element(e) => modified(e),
                        _ => None,
                    });
                }
                for child in element.elements() {
                    self.write(out, child, name, depth + 1);
                }
                return;
            }
        }
        if name == "DeletedObjects" {
            // Their order means nothing. Sorted by the UUID as renamed.
            let mut records: Vec<(String, &Element)> = children
                .iter()
                .map(|record| {
                    let id = record.child("UUID").and_then(|u| u.text());
                    (self.uuid(&id.unwrap_or_default()), *record)
                })
                .collect();
            records.sort_by(|a, b| a.0.cmp(&b.0));
            children = records.into_iter().map(|(_, record)| record).collect();
        }
        for node in &element.children {
            if let Node::Text(text) = node {
                assert!(text.trim().is_empty(), "text beside elements in {name}");
            }
        }
        let around = name == "Group"
            && element
                .child("UUID")
                .and_then(|id| id.text())
                .is_some_and(|id| self.around.contains(id.as_str()));
        for child in children {
            if around && child.name == "Times" {
                let mut times = child.clone();
                times.children.retain(|node| {
                    !matches!(node, Node::Element(e)
                        if matches!(e.name.as_str(), "LastModificationTime" | "LastAccessTime"))
                });
                self.write(out, &times, name, depth + 1);
                continue;
            }
            self.write(out, child, name, depth + 1);
        }
    }
}

/// The groups and entries of a safe one by one.
struct Parts {
    /// The parent and the content of each, without what is inside a group.
    groups: BTreeMap<Uuid, (Option<Uuid>, String)>,
    entries: BTreeMap<Uuid, (Option<Uuid>, String)>,
    deleted: BTreeMap<Uuid, Time>,
    meta: String,
}

impl Parts {
    fn of(safe: &Safe, in_time_order: &HashSet<String>) -> Self {
        let text = |element: &Element, parent: &str| {
            let mut normal = Normal {
                digests: digests(safe),
                known: None,
                times: Vec::new(),
                renamed: HashMap::new(),
                empty_last: false,
                in_time_order: in_time_order.clone(),
                around: HashSet::new(),
            };
            let mut out = String::new();
            normal.write(&mut out, element, parent, 0);
            out
        };
        let root = &safe.document().root;
        let groups = safe.groups().map(|group| {
            let id = group.uuid().unwrap();
            let mut element = group.element().clone();
            element.children.retain(
                |node| !matches!(node, Node::Element(e) if e.name == "Group" || e.name == "Entry"),
            );
            (id, (safe.parent_of(id), text(&element, "Group")))
        });
        let entries = safe.entries().map(|entry| {
            let id = entry.uuid().unwrap();
            (id, (safe.parent_of(id), text(entry.element(), "Group")))
        });
        let mut deleted = BTreeMap::new();
        let records = root.child("Root").and_then(|r| r.child("DeletedObjects"));
        for record in records.into_iter().flat_map(|d| d.elements()) {
            let field = |name| record.child(name).and_then(|e| e.text()).unwrap();
            let when = Time::parse(&field("DeletionTime")).unwrap();
            let slot = deleted
                .entry(Uuid::decode(&field("UUID")).unwrap())
                .or_insert(when);
            *slot = when.max(*slot);
        }
        Self {
            groups: groups.collect(),
            entries: entries.collect(),
            deleted,
            meta: text(root.child("Meta").unwrap(), ""),
        }
    }
}

/// Whether a merge differs from Python's only in what `docs/merge.md` says it
/// should, judged from the two safes that were merged:
///
/// - an entry is there that Python dropped because of a record for a group it
///   was in, with no record of its own, or although it was changed or moved after
///   the time of its record;
/// - a group is there because such an entry, or something else that is there in
///   Python too, is in it, or because it has no record of its own either.
///
/// Everything else has to be the same.
fn is_intended(ours: &Safe, theirs: &Safe, rust: &Parts, python: &Parts) -> Result<(), String> {
    let nothing = HashSet::new();
    let sides = [
        (ours, Parts::of(theirs, &nothing)),
        (theirs, Parts::of(ours, &nothing)),
    ];
    let mut extra = 0;
    for id in rust
        .entries
        .keys()
        .filter(|id| !python.entries.contains_key(id))
    {
        extra += 1;
        let holders: Vec<_> = sides
            .iter()
            .filter(|(s, _)| s.entry(*id).is_some())
            .collect();
        let [(holder, other)] = holders.as_slice() else {
            return Err(format!("{id} is on both sides, and Python lost it"));
        };
        let entry = holder.entry(*id).unwrap();
        let fine = match other.deleted.get(id) {
            Some(when) => entry.modified().max(entry.location_changed()).unwrap() > *when,
            None => other
                .deleted
                .keys()
                .any(|group| holder.is_inside(*id, *group)),
        };
        if !fine {
            return Err(format!("no reason for {id} to be there"));
        }
    }
    let occupied = |id: &Uuid| {
        let inside = |(parent, _): &(Option<Uuid>, String)| parent.as_ref() == Some(id);
        rust.entries.values().any(inside) || rust.groups.values().any(inside)
    };
    let more: Vec<_> = rust
        .groups
        .keys()
        .filter(|id| !python.groups.contains_key(id))
        .collect();
    for id in &more {
        extra += 1;
        if !occupied(id)
            && sides
                .iter()
                .any(|(_, other)| other.deleted.contains_key(id))
        {
            return Err(format!("no reason for group {id} to be there"));
        }
    }
    if extra == 0 {
        return Err("nothing more is there".into());
    }
    for (what, here, there) in [
        ("entry", &rust.entries, &python.entries),
        ("group", &rust.groups, &python.groups),
    ] {
        for (id, (parent, text)) in there {
            let Some((our_parent, our_text)) = here.get(id) else {
                return Err(format!("{what} {id} is missing"));
            };
            if text != our_text {
                return Err(format!("{what} {id}: {}", difference(our_text, text)));
            }
            // Python puts into the root group what would be in a group that it
            // dropped.
            if parent != our_parent && !our_parent.is_some_and(|p| more.contains(&&p)) {
                return Err(format!("{what} {id} is elsewhere"));
            }
        }
    }
    let mut deleted = python.deleted.clone();
    deleted.retain(|id, _| !rust.entries.contains_key(id) && !rust.groups.contains_key(id));
    if deleted != rust.deleted {
        return Err("the deletion records differ".into());
    }
    if rust.meta != python.meta {
        return Err(difference(&rust.meta, &python.meta));
    }
    Ok(())
}

fn modified(entry: &Element) -> Option<Time> {
    let time = entry
        .child("Times")?
        .child("LastModificationTime")?
        .text()?;
    Time::parse(&time)
}

/// The first lines that differ, for the report.
fn difference(ours: &str, theirs: &str) -> String {
    let (a, b): (Vec<_>, Vec<_>) = (ours.lines().collect(), theirs.lines().collect());
    let at = a
        .iter()
        .zip(&b)
        .position(|(a, b)| a != b)
        .unwrap_or(a.len().min(b.len()));
    let from = at.saturating_sub(8);
    format!(
        "line {at} of {}/{}\nrust:\n{}\npython:\n{}",
        a.len(),
        b.len(),
        a[from..(at + 6).min(a.len())].join("\n"),
        b[from..(at + 6).min(b.len())].join("\n"),
    )
}

fn sets(kind: &str) -> Vec<PathBuf> {
    let mut roots = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/oracle")];
    let lab = std::env::var_os("CIPHER_TESTLAB").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("cipher-testlab"),
        PathBuf::from,
    );
    let large = lab.join("model-oracle");
    if large.join(kind).is_dir() {
        roots.push(large);
    } else {
        eprintln!("SKIPPED the large set: {} is not here", large.display());
    }
    let mut out = Vec::new();
    for root in roots {
        let Ok(found) = std::fs::read_dir(root.join(kind)) else {
            continue;
        };
        let mut found: Vec<_> = found.map(|e| e.unwrap().path()).collect();
        found.sort();
        out.extend(found);
    }
    assert!(!out.is_empty(), "no {kind} fixtures");
    out
}

fn read(directory: &Path, name: &str, password: &str) -> Safe {
    let file = std::fs::read(directory.join(name)).unwrap();
    Safe::open(&file, Credentials::password(password)).unwrap()
}

fn json(directory: &Path, name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(directory.join(name)).unwrap()).unwrap()
}

fn custom_data(safe: &Safe) -> BTreeMap<String, String> {
    safe.custom_data().into_iter().collect()
}

/// Whether two results of a merge differ only in which of several versions from
/// the same second was trimmed from a history that is full. Python takes the
/// first, which depends on the order they arrived in.
fn ties_were_trimmed(rust: &Safe, python: &Safe) -> bool {
    let Some(limit) = rust.history_max_items() else {
        return false;
    };
    let times = |safe: &Safe, id: Uuid| -> Option<Vec<Option<Time>>> {
        let mut times: Vec<_> = safe.entry(id)?.history().map(|v| v.modified()).collect();
        times.sort();
        Some(times)
    };
    // Without the histories that are full, everything has to be the same.
    let mut full = Vec::new();
    for id in rust.entries().filter_map(|e| e.uuid()) {
        let (Some(a), Some(b)) = (times(rust, id), times(python, id)) else {
            return false;
        };
        if a.len() as u64 == limit && a == b {
            full.push(id);
        }
    }
    let nothing = HashSet::new();
    let bare = |safe: &Safe| {
        let mut copy = safe.document().root.clone();
        fn strip(element: &mut Element, full: &[Uuid]) {
            let id = element.child("UUID").and_then(|u| u.text());
            let id = id.and_then(|text| Uuid::decode(&text));
            if element.name == "Entry" && id.is_some_and(|id| full.contains(&id)) {
                element
                    .children
                    .retain(|n| !matches!(n, Node::Element(e) if e.name == "History"));
            }
            for child in element.elements_mut() {
                strip(child, full);
            }
        }
        strip(&mut copy, &full);
        let mut out = String::new();
        Normal {
            digests: digests(safe),
            known: None,
            times: Vec::new(),
            renamed: HashMap::new(),
            empty_last: false,
            in_time_order: nothing.clone(),
            around: HashSet::new(),
        }
        .write(&mut out, &copy, "", 0);
        out
    };
    !full.is_empty() && bare(rust) == bare(python)
}

#[test]
fn merges_are_those_of_python() {
    let pairs = sets("merge");
    let total = pairs.len();
    let mut failures = Vec::new();
    let mut associations = 0;
    let mut second_pass = 0;
    let mut intended = 0;
    let mut two_bins = 0;
    let mut ties = 0;
    for directory in pairs {
        let result = json(&directory, "result.json");
        let password = result["password"].as_str().unwrap();
        let mut ours = read(&directory, "ours.kdbx", password);
        let theirs = read(&directory, "theirs.kdbx", password);
        let python = read(&directory, "merged.kdbx", password);
        let before = custom_data(&ours);
        let had: HashSet<Uuid> = ours.entries().filter_map(|e| e.uuid()).collect();
        // Python leaves two recycle bins, and here they become one. Tested in
        // regressions.rs and merge_devices.rs.
        if let (Some(one), Some(other)) = (ours.recycle_bin(), theirs.recycle_bin()) {
            if one != other {
                two_bins += 1;
                continue;
            }
        }
        let untouched = read(&directory, "ours.kdbx", password);
        let got = merge(&mut ours, &theirs).unwrap();

        // Custom data of both sides stays, where Python keeps only the
        // target's.
        let mut united = custom_data(&theirs);
        united.extend(before.clone());
        if united != before {
            associations += 1;
        }
        // The history of an entry new to the target is put in order at once;
        // Python does it only when the same file is merged again.
        let new: HashSet<String> = theirs
            .entries()
            .filter_map(|e| e.uuid())
            .filter(|&id| !had.contains(&id))
            .map(|id| id.encode())
            .collect();
        let normal = |safe: &Safe| Normal::sorting(safe, new.clone());
        let (a, b) = (normal(&ours), normal(&python));
        if Normal::of(&ours) != Normal::of(&python) && a == b {
            second_pass += 1;
        }
        let counts = [
            (got.added, "added"),
            (got.updated, "updated"),
            (got.removed, "removed"),
            (got.moved, "moved"),
            (got.kept, "kept"),
        ];
        let mut wrong = Vec::new();
        // The same goes for trimming that history to the limits.
        let twice = read(&directory, "merged-again.kdbx", password);
        let mut excused = false;
        if a != b {
            let rust = Parts::of(&ours, &new);
            if ties_were_trimmed(&ours, &python) || ties_were_trimmed(&ours, &twice) {
                excused = true;
                ties += 1;
            } else if a == normal(&twice) {
                // Either that, or Python brings back what it should not have
                // dropped the first time.
                if is_intended(&untouched, &theirs, &rust, &Parts::of(&python, &new)).is_ok() {
                    excused = true;
                    intended += 1;
                } else {
                    second_pass += 1;
                }
            } else {
                // History of new entries is trimmed only in the second pass.
                let reasons = [&python, &twice]
                    .map(|p| is_intended(&untouched, &theirs, &rust, &Parts::of(p, &new)));
                match &reasons {
                    [Err(first), Err(second)] => {
                        wrong.push(format!("{first}\n{second}\n{}", difference(&a, &b)));
                    }
                    _ => {
                        excused = true;
                        intended += 1;
                    }
                }
            }
        }
        for (count, name) in counts {
            if !excused && result[name].as_u64() != Some(count as u64) {
                wrong.push(format!("{name}: {count}, python {}", result[name]));
            }
        }
        if custom_data(&ours) != united {
            wrong.push("custom data".into());
        }
        if custom_data(&python) != before {
            wrong.push("python's custom data".into());
        }
        // Everything it wrote reads back.
        let again = support_reopen(&mut ours, password);
        if Normal::of(&again) != Normal::of(&ours) {
            wrong.push("reads back differently".into());
        }
        // Merging the same source again does nothing. In Python it can bring
        // back what was deleted with a group.
        if merge(&mut ours, &theirs).unwrap().target_changed() {
            wrong.push("merging again changes something".into());
        }
        if !excused {
            let (a, b) = (normal(&ours), normal(&twice));
            if a != b && !ties_were_trimmed(&ours, &twice) {
                wrong.push(format!("merging again: {}", difference(&a, &b)));
            }
        }
        if !wrong.is_empty() {
            failures.push(format!("{}: {}", directory.display(), wrong.join("\n")));
        }
    }
    eprintln!(
        "merge oracle: {} of {total} pairs agree, {intended} more differ only as intended in \
         what a deleted group takes along; {associations} had custom data to unite, \
         {second_pass} differ in the history of new entries; {two_bins} not compared, with a \
         recycle bin on each side; {ties} trimmed another of several versions from one second",
        total - failures.len() - intended - two_bins - ties
    );
    assert!(
        failures.is_empty(),
        "{} differ:\n{}",
        failures.len(),
        failures[..failures.len().min(15)].join("\n\n")
    );
}

fn support_reopen(safe: &mut Safe, password: &str) -> Safe {
    let file = safe.serialize(cipher_core::KdfSeed::Keep).unwrap();
    let credentials = Credentials::password(password);
    safe.verify_written(&file, &credentials).unwrap();
    Safe::open(&file, credentials).unwrap()
}

fn all_uuids(element: &Element, found: &mut HashSet<String>) {
    if element.name == "UUID" {
        if let Some(text) = element.text() {
            found.insert(text.to_string());
        }
    }
    for child in element.elements() {
        all_uuids(child, found);
    }
}

/// The groups in which an operation will put or remove something.
fn groups_around(safe: &Safe, names: &HashMap<String, Uuid>, op: &Value) -> Vec<Uuid> {
    let lookup = |key: &str| {
        let name = op[key].as_str()?;
        names.get(name).copied().or_else(|| Uuid::decode(name))
    };
    let parent = || safe.parent_of(lookup("id")?);
    match op["op"].as_str().unwrap() {
        "new_entry" | "new_group" => vec![lookup("group")],
        "move" => vec![parent(), lookup("group")],
        "delete" | "duplicate" => vec![parent()],
        // The root group too, if the recycle bin is made.
        "trash" if op["new"].is_string() => vec![parent(), safe.root_uuid()],
        "trash" => vec![parent()],
        _ => Vec::new(),
    }
    .into_iter()
    .flatten()
    .collect()
}

fn apply(safe: &mut Safe, names: &mut HashMap<String, Uuid>, op: &Value) {
    let text = |key: &str| op[key].as_str().unwrap_or_default().to_owned();
    let lookup = |key: &str| -> Uuid {
        let name = text(key);
        names
            .get(&name)
            .copied()
            .or_else(|| Uuid::decode(&name))
            .unwrap_or_else(|| panic!("no element {name}"))
    };
    let new = text("new");
    let data = || BASE64.decode(text("data")).unwrap();
    let index = || usize::try_from(op["index"].as_u64().unwrap()).unwrap();
    match op["op"].as_str().unwrap() {
        "new_entry" => {
            let group = lookup("group");
            let id = safe
                .add_entry(group, &text("title"), &text("user"), &text("password"))
                .unwrap();
            names.insert(new, id);
        }
        "new_group" => {
            let parent = lookup("group");
            let icon = op["icon"].as_u64().map(|i| u32::try_from(i).unwrap());
            let id = safe
                .add_group(parent, &text("name"), icon, &text("notes"))
                .unwrap();
            names.insert(new, id);
        }
        "name" => {
            safe.set_name(lookup("id"), &text("value")).unwrap();
        }
        "notes" => {
            safe.set_notes(lookup("id"), &text("value")).unwrap();
        }
        "meta" => {
            let value = text("value");
            match text("what").as_str() {
                "name" => safe.set_database_name(&value),
                "description" => safe.set_description(&value),
                _ => safe.set_default_username(&value),
            };
        }
        "move" => {
            safe.move_to(lookup("id"), lookup("group")).unwrap();
        }
        "trash" | "delete" => {
            let id = lookup("id");
            if op["op"] == "trash" {
                safe.trash(id).unwrap();
            } else {
                safe.delete(id).unwrap();
            }
            if !new.is_empty() {
                names.insert(new, safe.recycle_bin().unwrap());
            }
        }
        "provisional" => {
            let id = safe.add_provisional_entry(lookup("group")).unwrap();
            safe.discard(id).unwrap();
        }
        "field" => {
            let (id, value) = (lookup("id"), text("value"));
            match text("field").as_str() {
                "username" => safe.set_username(id, &value),
                "password" => safe.set_password(id, &value),
                _ => safe.set_url(id, &value),
            }
            .unwrap();
        }
        "attribute" => {
            let protected = op["protected"].as_bool().unwrap();
            safe.set_attribute(lookup("id"), &text("key"), &text("value"), protected)
                .unwrap();
        }
        "delete_attribute" => {
            safe.remove_attribute(lookup("id"), &text("key")).unwrap();
        }
        "color" => {
            let color = Color::from_stored(&text("value")).unwrap();
            safe.set_color(lookup("id"), color).unwrap();
        }
        "icon" => {
            let icon = u32::try_from(op["value"].as_u64().unwrap()).unwrap();
            safe.set_icon(lookup("id"), icon).unwrap();
        }
        "tags" => {
            let tags: Vec<String> = serde_json::from_value(op["value"].clone()).unwrap();
            // A ; in a tag makes two of it in Python; here it is refused.
            let tags: Vec<String> = tags
                .iter()
                .flat_map(|tag| tag.split(';'))
                .map(str::to_owned)
                .collect();
            safe.set_tags(lookup("id"), &tags).unwrap();
        }
        "otp" => {
            safe.set_otp_secret(lookup("id"), &text("value")).unwrap();
        }
        "expires" => {
            let value = op["value"].as_bool().unwrap();
            safe.set_expires(lookup("id"), value).unwrap();
        }
        "expiry" => {
            let time = Time::from_unix(op["value"].as_i64().unwrap());
            safe.set_expiry_time(lookup("id"), time).unwrap();
        }
        "custom_icon" => {
            safe.set_custom_icon(lookup("id"), &data(), Some(&text("name")))
                .unwrap();
        }
        "clear_icon" => {
            safe.clear_custom_icon(lookup("id")).unwrap();
        }
        "attach" => {
            safe.add_attachment(lookup("id"), &text("name"), &data())
                .unwrap();
        }
        "detach" => safe.remove_attachment(lookup("id"), index()).unwrap(),
        "save_history" => safe.save_history(lookup("id")).unwrap(),
        "delete_history" => safe.delete_history(lookup("id"), index()).unwrap(),
        "duplicate" => {
            let id = safe.duplicate_entry(lookup("id"), &text("title")).unwrap();
            names.insert(new, id);
        }
        other => panic!("unknown operation {other}"),
    }
}

#[test]
fn edits_are_those_of_python() {
    let scripts = sets("edit");
    let total = scripts.len();
    let mut failures = Vec::new();
    let mut count = 0;
    let mut only_around = 0;
    for directory in scripts {
        let script = json(&directory, "ops.json");
        let password = script["password"].as_str().unwrap();
        let mut safe = read(&directory, "base.kdbx", password);
        let python = read(&directory, "result.kdbx", password);
        let mut known = HashSet::new();
        all_uuids(&safe.document().root, &mut known);
        let mut names = HashMap::new();
        // Python counts adding, moving and deleting as a change of the group.
        // Here only what is done to the group itself is one.
        let mut around = HashSet::new();
        let mut changed = HashSet::new();
        let before: HashMap<Uuid, Option<Time>> = safe
            .groups()
            .map(|g| (g.uuid().unwrap(), g.modified()))
            .collect();
        for op in script["ops"].as_array().unwrap() {
            around.extend(groups_around(&safe, &names, op));
            if matches!(op["op"].as_str(), Some("name" | "notes")) {
                let name = op["id"].as_str().unwrap();
                changed.extend(names.get(name).copied().or_else(|| Uuid::decode(name)));
            }
            apply(&mut safe, &mut names, op);
            count += 1;
        }
        // Setting a name to what it is already is none either.
        changed.retain(|id| safe.group(*id).map(|g| g.modified()) != before.get(id).copied());
        for group in safe.groups() {
            let id = group.uuid().unwrap();
            if let Some(time) = before.get(&id).filter(|_| !changed.contains(&id)) {
                assert_eq!(group.modified(), *time, "{}", directory.display());
            }
        }
        // A group that was made or changed in the script has the time of the
        // script on both sides, so that is compared as usual.
        let around: HashSet<String> = around
            .difference(&changed)
            .map(|id| id.encode())
            .filter(|id| known.contains(id))
            .collect();
        only_around += around.len();
        let times = vec![script["made"].as_i64().unwrap(), Time::now().unix()];
        let again = support_reopen(&mut safe, password);
        let a = Normal::edited(&again, known.clone(), times.clone(), around.clone());
        let b = Normal::of_pykeepass(&python, Some(known), times, around);
        if a != b {
            eprintln!(
                "DIFF {} {}",
                directory.display(),
                difference(&a, &b).lines().next().unwrap()
            );
            failures.push(format!("{}: {}", directory.display(), difference(&a, &b)));
        }
    }
    eprintln!(
        "edit oracle: {} of {total} scripts agree, {count} operations; in {only_around} groups \
         something was added, moved or deleted, which Python counts as a change of the group",
        total - failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} differ:\n{}",
        failures.len(),
        failures[..failures.len().min(15)].join("\n\n")
    );
}
