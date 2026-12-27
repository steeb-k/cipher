// SPDX-License-Identifier: GPL-3.0-only
//! Merging two copies of the same safe. A port of `gsecrets/merge.py`; see
//! `docs/merge.md`.
//!
//! [`merge`] brings everything the source knows into the target and leaves the
//! source alone:
//!
//! - an entry or group present on only one side is kept, unless the other
//!   side recorded deleting that very entry or group after its last change;
//! - an entry changed on both sides keeps the version changed last, and the
//!   other version goes into the entry's history, so no password is dropped;
//! - histories, deletion records, custom icons and custom data are united.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::binaries::{for_each_ref, refs_in, DANGLING};
use crate::edit::over_limits;
use crate::id::Uuid;
use crate::time::Time;
use crate::xml::{Element, Node};
use crate::{Error, Safe};

/// Parts of an entry that change without the entry itself having been edited.
const VOLATILE_TIMES: [&str; 3] = ["LastAccessTime", "UsageCount", "LocationChanged"];

/// The parts of a group that KeePass defines. Anything else in the older copy
/// of a group is kept when the newer one takes its place.
const GROUP_PARTS: [&str; 16] = [
    "UUID",
    "Name",
    "Notes",
    "Tags",
    "IconID",
    "CustomIconUUID",
    "Times",
    "IsExpanded",
    "DefaultAutoTypeSequence",
    "EnableAutoType",
    "EnableSearching",
    "LastTopVisibleEntry",
    "CustomData",
    "PreviousParentGroup",
    "Entry",
    "Group",
];

/// The two safes cannot be merged.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MergeError {
    #[error("the two files use different versions of the KDBX format")]
    Version,
    #[error("one of the files has no root group")]
    NoRootGroup,
    #[error("an attachment cannot be read")]
    Attachment(#[source] Error),
}

/// What a merge brought into the target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeResult {
    /// Entries and groups that only the source had.
    pub added: usize,
    /// Entries and groups the source had a newer version of.
    pub updated: usize,
    /// Entries and groups the source had deleted.
    pub removed: usize,
    /// Entries and groups the source had moved.
    pub moved: usize,
    /// Entries where the target's newer version won.
    pub kept: usize,
    /// Items of custom data taken from the source.
    pub custom_data: usize,
    /// Whether the target is any different, which it can be with nothing
    /// counted: an older version of an entry went into its history, or a
    /// deletion was taken note of.
    pub changed: bool,
}

impl MergeResult {
    /// Whether the target has to be saved.
    pub fn target_changed(&self) -> bool {
        self.changed
    }
}

/// What [`adopt_merged`] gives back.
pub struct Adopted {
    /// The safe to carry on with.
    pub safe: Safe,
    /// What the copy in memory held that the file did not. If it changed
    /// anything, the safe needs saving.
    pub contributed: MergeResult,
    /// Why the two could not be merged, in which case the file simply won.
    pub error: Option<MergeError>,
}

/// Take up the file as it is now, keeping what only the copy in memory has.
///
/// For a file that changed underneath a safe without unsaved changes. A sync
/// client that finds a file changed on two devices keeps one version; if the
/// one set aside was ours, the copy in memory is the only place what was last
/// saved here still exists. Refusing while there are unsaved changes is the
/// caller's job.
pub fn adopt_merged(mut file: Safe, memory: &Safe) -> Adopted {
    let (contributed, error) = match merge_with(&mut file, memory, false) {
        Ok(result) => (result, None),
        Err(error) => (MergeResult::default(), Some(error)),
    };
    Adopted {
        safe: file,
        contributed,
        error,
    }
}

//
// The group tree taken apart, so that entries and groups keep their identity
// while they are moved around
//

enum Child {
    Other(Node),
    Item(usize),
}

enum Kind {
    Group {
        attributes: Vec<(String, String)>,
        children: Vec<Child>,
    },
    Entry(Element),
}

struct Item {
    parent: usize,
    kind: Kind,
}

/// `Root` and everything in it. Item 0 stands for `Root` itself.
struct Tree {
    items: Vec<Item>,
}

/// Items by UUID text, in the order of the document; of two with the same
/// UUID the later one counts.
#[derive(Default)]
struct Index {
    order: Vec<String>,
    items: HashMap<String, usize>,
}

impl Index {
    fn insert(&mut self, uuid: String, item: usize) {
        if self.items.insert(uuid.clone(), item).is_none() {
            self.order.push(uuid);
        }
    }

    fn get(&self, uuid: &str) -> Option<usize> {
        self.items.get(uuid).copied()
    }

    fn contains(&self, uuid: &str) -> bool {
        self.items.contains_key(uuid)
    }

    fn remove(&mut self, uuid: &str) {
        self.items.remove(uuid);
        self.order.retain(|other| other != uuid);
    }

    fn iter(&self) -> impl Iterator<Item = (&String, usize)> {
        self.order
            .iter()
            .filter_map(|uuid| Some((uuid, self.get(uuid)?)))
    }
}

impl Tree {
    fn new(root: Element) -> Self {
        let mut tree = Self { items: Vec::new() };
        tree.dissolve(0, root, true);
        tree
    }

    /// Add a group (or `Root`) and what is in it.
    fn dissolve(&mut self, parent: usize, element: Element, top: bool) -> usize {
        let id = self.items.len();
        self.items.push(Item {
            parent,
            kind: Kind::Group {
                attributes: element.attributes,
                children: Vec::new(),
            },
        });
        let children = element
            .children
            .into_iter()
            .map(|node| match node {
                Node::Element(child) if child.name == "Group" => {
                    Child::Item(self.dissolve(id, child, false))
                }
                Node::Element(child) if child.name == "Entry" && !top => {
                    Child::Item(self.add(id, Kind::Entry(child)))
                }
                other => Child::Other(other),
            })
            .collect();
        if let Kind::Group { children: slot, .. } = &mut self.items[id].kind {
            *slot = children;
        }
        id
    }

    fn add(&mut self, parent: usize, kind: Kind) -> usize {
        self.items.push(Item { parent, kind });
        self.items.len() - 1
    }

    fn assemble(&mut self, id: usize, name: &str) -> Element {
        let kind = std::mem::replace(&mut self.items[id].kind, Kind::Entry(Element::new("")));
        match kind {
            Kind::Entry(element) => element,
            Kind::Group {
                attributes,
                children,
            } => {
                let children = children
                    .into_iter()
                    .map(|child| match child {
                        Child::Other(node) => node,
                        Child::Item(item) => {
                            let name = match self.items[item].kind {
                                Kind::Group { .. } => "Group",
                                Kind::Entry(_) => "Entry",
                            };
                            Node::Element(self.assemble(item, name))
                        }
                    })
                    .collect();
                Element {
                    name: name.into(),
                    attributes,
                    children,
                }
            }
        }
    }

    fn children(&self, id: usize) -> &[Child] {
        match &self.items[id].kind {
            Kind::Group { children, .. } => children,
            Kind::Entry(_) => &[],
        }
    }

    fn children_mut(&mut self, id: usize) -> Option<&mut Vec<Child>> {
        match &mut self.items[id].kind {
            Kind::Group { children, .. } => Some(children),
            Kind::Entry(_) => None,
        }
    }

    /// The first child element of that name of a group, groups and entries
    /// aside, or of an entry.
    fn child(&self, id: usize, name: &str) -> Option<&Element> {
        match &self.items[id].kind {
            Kind::Entry(element) => element.child(name),
            Kind::Group { children, .. } => children.iter().find_map(|child| match child {
                Child::Other(Node::Element(e)) if e.name == name => Some(e),
                _ => None,
            }),
        }
    }

    fn child_mut(&mut self, id: usize, name: &str) -> Option<&mut Element> {
        match &mut self.items[id].kind {
            Kind::Entry(element) => element.child_mut(name),
            Kind::Group { children, .. } => children.iter_mut().find_map(|child| match child {
                Child::Other(Node::Element(e)) if e.name == name => Some(e),
                _ => None,
            }),
        }
    }

    fn uuid(&self, id: usize) -> String {
        self.child(id, "UUID")
            .and_then(Element::text)
            .map(|text| text.to_string())
            .unwrap_or_default()
    }

    fn time_text(&self, id: usize, name: &str) -> Option<String> {
        let text = self.child(id, "Times")?.text_of(name);
        (!text.is_empty()).then_some(text)
    }

    /// A time of an entry or group, or the earliest possible one if unset.
    fn time(&self, id: usize, name: &str) -> Time {
        self.time_text(id, name)
            .and_then(|text| Time::parse(&text))
            .unwrap_or(Time::EPOCH)
    }

    fn set_time_text(&mut self, id: usize, name: &str, text: &str) {
        match &mut self.items[id].kind {
            Kind::Entry(element) => element.ensure_child("Times").set_child_text(name, text),
            Kind::Group { .. } => {
                if self.child(id, "Times").is_none() {
                    if let Some(children) = self.children_mut(id) {
                        children.push(Child::Other(Node::Element(Element::new("Times"))));
                    }
                }
                if let Some(times) = self.child_mut(id, "Times") {
                    times.set_child_text(name, text);
                }
            }
        }
    }

    fn parent_uuid(&self, id: usize) -> String {
        match self.items[id].parent {
            0 => String::new(),
            parent => self.uuid(parent),
        }
    }

    /// The groups an item is in, nearest first.
    fn ancestors(&self, id: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(self.items[id].parent), |&at| {
            (at != 0).then(|| self.items[at].parent)
        })
        .take_while(|&at| at != 0)
    }

    /// When an entry was last changed, as far as a deletion elsewhere is
    /// concerned. Having been moved counts: whoever moved it wanted it kept.
    /// Being thrown into the recycle bin does not.
    fn last_change(&self, id: usize, bins: &[String; 2]) -> Time {
        let changed = self.time(id, "LastModificationTime");
        if self
            .ancestors(id)
            .any(|group| bins.contains(&self.uuid(group)))
        {
            return changed;
        }
        changed.max(self.time(id, "LocationChanged"))
    }

    /// For an entry that is there only because it was moved after it was
    /// deleted elsewhere: count the move as a change of the entry. Other
    /// programs, and Cipher before the rewrite, compare a deletion with the
    /// time of the last change alone and would delete the entry again.
    fn outlive(&mut self, id: usize, deleted: Option<&Time>) {
        if deleted.is_some_and(|&when| when >= self.time(id, "LastModificationTime")) {
            if let Some(moved) = self.time_text(id, "LocationChanged") {
                self.set_time_text(id, "LastModificationTime", &moved);
            }
        }
    }

    fn entry(&self, id: usize) -> Option<&Element> {
        match &self.items[id].kind {
            Kind::Entry(element) => Some(element),
            Kind::Group { .. } => None,
        }
    }

    /// Take an item out of its group.
    fn detach(&mut self, id: usize) {
        let parent = self.items[id].parent;
        if let Some(children) = self.children_mut(parent) {
            children.retain(|child| !matches!(child, Child::Item(item) if *item == id));
        }
    }

    /// Put an item at the end of a group, taking it from where it was.
    fn append(&mut self, group: usize, id: usize) {
        self.detach(id);
        self.items[id].parent = group;
        if let Some(children) = self.children_mut(group) {
            children.push(Child::Item(id));
        }
    }

    /// The root group and, by UUID, every group and current entry.
    fn index(&self) -> Option<(usize, Index, Index)> {
        let root = self.children(0).iter().find_map(|child| match child {
            Child::Item(item) => Some(*item),
            Child::Other(_) => None,
        })?;
        let (mut groups, mut entries) = (Index::default(), Index::default());
        let mut stack: Vec<usize> = vec![0];
        while let Some(id) = stack.pop() {
            if id != 0 {
                match self.items[id].kind {
                    Kind::Group { .. } => groups.insert(self.uuid(id), id),
                    Kind::Entry(_) => entries.insert(self.uuid(id), id),
                }
            }
            stack.extend(
                self.children(id)
                    .iter()
                    .rev()
                    .filter_map(|child| match child {
                        Child::Item(item) => Some(*item),
                        Child::Other(_) => None,
                    }),
            );
        }
        Some((root, groups, entries))
    }

    /// The deletion records, with the time of each, in order.
    fn deleted_objects(&self) -> impl Iterator<Item = &Element> {
        self.child(0, "DeletedObjects")
            .into_iter()
            .flat_map(|deleted| deleted.children_named("DeletedObject"))
    }
}

/// When each deleted entry or group was deleted, by UUID text.
fn tombstones(tree: &Tree) -> HashMap<String, Time> {
    let mut out: HashMap<String, Time> = HashMap::new();
    for item in tree.deleted_objects() {
        let uuid = item.text_of("UUID");
        if uuid.is_empty() {
            continue;
        }
        let when = Time::parse(&item.text_of("DeletionTime")).unwrap_or(Time::EPOCH);
        let slot = out.entry(uuid).or_insert(when);
        *slot = when.max(*slot);
    }
    out
}

//
// Comparing and combining versions of one entry
//

type Digests = HashMap<u64, [u8; 32]>;

fn feed(hash: &mut Sha256, text: &[u8]) {
    hash.update((text.len() as u64).to_le_bytes());
    hash.update(text);
}

/// Fields that every entry has. Programs differ in whether they write one that
/// is empty, and mark them as protected by the settings of the safe.
const STANDARD_FIELDS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

/// What the path to a part of an entry calls the `String` of one of these.
const STANDARD_STRING: &str = "String of a standard field";

fn is_true(text: &str) -> bool {
    text.trim().eq_ignore_ascii_case("true")
}

/// Whether an element holds nothing at all.
fn is_blank(element: &Element) -> bool {
    element.attributes.is_empty()
        && element.elements().next().is_none()
        && element.text().is_none_or(|text| text.trim().is_empty())
}

/// Whether a part of an entry says no more than leaving it out would. `path`
/// leads to what it is in, from the entry on. KeePass, KeePassXC, KeePassDX
/// and Cipher each leave out others of these, and each writes the whole safe
/// its own way when it changes one entry.
fn says_nothing(path: &[String], part: &Element) -> bool {
    let plain = part.attributes.is_empty() && part.elements().next().is_none();
    let text = || part.text().map(|text| text.trim().to_owned());
    let text_is = |wanted: &str| plain && text().is_none_or(|t| t.is_empty() || t == wanted);
    let all_say_nothing = || {
        let mut inner = path.to_vec();
        inner.push(part.name.clone());
        part.attributes.is_empty()
            && part.elements().all(|child| says_nothing(&inner, child))
            && (part.elements().next().is_some() || is_blank(part))
    };
    let path: Vec<&str> = path.iter().skip(1).map(String::as_str).collect();
    match (path.as_slice(), part.name.as_str()) {
        ([], "History" | "PreviousParentGroup") => true,
        ([], "Times") => part
            .elements()
            .all(|time| VOLATILE_TIMES.contains(&time.name.as_str())),
        (["Times"], name) => VOLATILE_TIMES.contains(&name),
        ([], "ForegroundColor" | "BackgroundColor" | "OverrideURL" | "Tags") => is_blank(part),
        ([], "IconID") => text_is("0"),
        ([], "CustomIconUUID") => {
            is_blank(part) || plain && text().is_some_and(|t| Uuid::decode(&t) == Some(Uuid::NIL))
        }
        ([], "QualityCheck") => plain && text().is_none_or(|t| t.is_empty() || is_true(&t)),
        ([], "CustomData") => is_blank(part),
        ([], "String") => {
            STANDARD_FIELDS.contains(&part.text_of("Key").as_str())
                && part
                    .child("Value")
                    .is_none_or(|value| value.text().is_none_or(|text| text.is_empty()))
                && part
                    .elements()
                    .all(|child| child.name == "Key" || child.name == "Value")
        }
        ([], "AutoType") | (["AutoType"], "Association") => all_say_nothing(),
        (["AutoType"], "Enabled") => plain && text().is_none_or(|t| t.is_empty() || is_true(&t)),
        (["AutoType"], "DataTransferObfuscation") => text_is("0"),
        (["AutoType"], "DefaultSequence") => is_blank(part),
        (["AutoType", "Association"], "Window" | "KeystrokeSequence") => is_blank(part),
        _ => false,
    }
}

/// The text of a part of an entry in one spelling, if it has several.
fn one_spelling(path: &[String], part: &Element) -> Option<String> {
    let path: Vec<&str> = path.iter().skip(1).map(String::as_str).collect();
    let text = || part.text().map(|text| text.trim().to_owned());
    match (path.as_slice(), part.name.as_str()) {
        (["Times"], "Expires") | (["AutoType"], "Enabled") | ([], "QualityCheck") => {
            Some(is_true(&text()?).to_string())
        }
        (["Times"], _) => Some(Time::parse(&text()?)?.unix().to_string()),
        ([], "ForegroundColor" | "BackgroundColor") => Some(text()?.to_ascii_uppercase()),
        ([], "Tags") => Some(
            text()?
                .split([';', ','])
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .collect::<Vec<_>>()
                .join(";"),
        ),
        _ => None,
    }
}

/// Hash what an element says, and not how a program happens to write it: the
/// order of attributes and of parts with different names, the kinds of text and
/// parts that say nothing make no difference. What is not known here does.
fn hash_element(hash: &mut Sha256, element: &Element, path: &mut Vec<String>, digests: &Digests) {
    hash.update(b"<");
    feed(hash, element.name.as_bytes());
    // A reference is compared by the content it refers to.
    let reference = path.len() == 2 && path[1] == "Binary" && element.name == "Value";
    let field_value = path.len() == 2
        && element.name == "Value"
        && [STANDARD_STRING, "String"].contains(&path[1].as_str());
    let mut attributes: Vec<_> = element.attributes.iter().collect();
    attributes.sort();
    for (name, value) in attributes {
        if field_value && name == "Protected" {
            // Said by the settings of the safe for the fields every entry has.
            if is_true(value) && path[1] == "String" {
                feed(hash, b"Protected");
            }
            continue;
        }
        feed(hash, name.as_bytes());
        if reference && name == "Ref" {
            let digest = value.parse().ok().and_then(|n: u64| digests.get(&n));
            let digest = digest
                .copied()
                .unwrap_or_else(|| Sha256::digest(b"").into());
            feed(hash, &digest);
        } else {
            feed(hash, value.as_bytes());
        }
    }
    hash.update(b">");
    // White space between elements is only indentation.
    let has_elements = element.elements().next().is_some();
    let mut text = zeroize::Zeroizing::new(Vec::new());
    let flush = |hash: &mut Sha256, text: &mut Vec<u8>| {
        if !(text.is_empty() || has_elements && text.iter().all(u8::is_ascii_whitespace)) {
            hash.update(b"t");
            feed(hash, text);
        }
        text.clear();
    };
    let spelled = one_spelling(path, element);
    if let Some(spelled) = &spelled {
        text.extend_from_slice(spelled.as_bytes());
    }
    let standard = element.name == "String"
        && path.len() == 1
        && STANDARD_FIELDS.contains(&element.text_of("Key").as_str());
    path.push(if standard {
        STANDARD_STRING.to_owned()
    } else {
        element.name.clone()
    });
    let mut parts: Vec<(&str, String, &Element)> = Vec::new();
    for node in &element.children {
        match node {
            Node::Text(_) | Node::CData(_) if spelled.is_some() => {}
            Node::Text(part) | Node::CData(part) => text.extend_from_slice(part.as_bytes()),
            Node::Protected(value) => text.extend_from_slice(value.expose()),
            Node::Element(child) => {
                if !says_nothing(path, child) {
                    let key = match child.name.as_str() {
                        "String" | "Binary" | "Item" => child.text_of("Key"),
                        _ => String::new(),
                    };
                    parts.push((&child.name, key, child));
                }
            }
            Node::Comment(part) | Node::Instruction(part) | Node::Doctype(part) => {
                flush(hash, &mut text);
                hash.update(b"!");
                feed(hash, part.as_bytes());
            }
        }
    }
    flush(hash, &mut text);
    // Parts of one name and key stay in their order, which can mean something.
    parts.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    for (.., part) in parts {
        hash_element(hash, part, path, digests);
    }
    path.pop();
    hash.update(b"/");
}

/// A digest of what an entry holds, ignoring its history and bookkeeping.
fn fingerprint(entry: &Element, digests: &Digests) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash_element(&mut hash, entry, &mut Vec::new(), digests);
    hash.finalize().into()
}

/// Whether two versions of an entry differ only in that one counts its move as
/// its last change, which is what [`Tree::outlive`] does. That is no version
/// worth a place in the history.
fn only_outlived(a: &Element, b: &Element, digests: &Digests) -> bool {
    let time = |entry, name| crate::model::time_of(entry, name);
    let changed = "LastModificationTime";
    let (mut older, newer) = if time(a, changed) < time(b, changed) {
        (a.clone(), b)
    } else {
        (b.clone(), a)
    };
    let text = newer.child("Times").map(|times| times.text_of(changed));
    let (Some(text), Some(times)) = (text, older.child_mut("Times")) else {
        return false;
    };
    times.set_child_text(changed, text);
    time(newer, changed) == time(newer, "LocationChanged")
        && fingerprint(&older, digests) == fingerprint(newer, digests)
}

/// [`fingerprint`] without the time of the last change. KeePassDX moves that
/// when it moves an entry, into the recycle bin for one, and keeps no version.
fn content(entry: &Element, digests: &Digests) -> [u8; 32] {
    let mut copy = without_history(entry);
    if let Some(times) = copy.child_mut("Times") {
        times
            .children
            .retain(|node| !matches!(node, Node::Element(e) if e.name == "LastModificationTime"));
    }
    fingerprint(&copy, digests)
}

fn without_history(entry: &Element) -> Element {
    let mut copy = entry.clone();
    copy.children
        .retain(|node| !matches!(node, Node::Element(e) if e.name == "History"));
    copy
}

fn versions(entry: &Element) -> Vec<Element> {
    crate::model::history_of(entry).cloned().collect()
}

struct History<'a> {
    digests: &'a Digests,
    limits: (Option<u64>, Option<u64>),
    sizes: &'a BTreeMap<u64, usize>,
    /// Put a history in order and within the limits even if nothing is added
    /// to it.
    tidy: bool,
}

impl History<'_> {
    /// Add versions to an entry's history, oldest first, without duplicates.
    fn combine(&self, entry: &mut Element, added: Vec<Element>) {
        if added.is_empty() && !self.tidy {
            return;
        }
        let existing = versions(entry);
        let mut seen = HashSet::from([fingerprint(entry, self.digests)]);
        let mut merged: Vec<(Time, [u8; 32], Element)> = Vec::new();
        let mut new = HashSet::new();
        let before = existing.len();
        for (at, version) in existing.iter().cloned().chain(added).enumerate() {
            let digest = fingerprint(&version, self.digests);
            if seen.insert(digest) {
                if at >= before {
                    new.insert(digest);
                }
                let time =
                    crate::model::time_of(&version, "LastModificationTime").unwrap_or(Time::EPOCH);
                merged.push((time, digest, version));
            }
        }
        if !self.tidy {
            // Only a version that tells something that is not here yet is a
            // reason to write the file, and not that it was there at another
            // time as well.
            if !new.is_empty() {
                let known: HashSet<[u8; 32]> = existing
                    .iter()
                    .chain([&*entry])
                    .map(|version| content(version, self.digests))
                    .collect();
                for (_, digest, version) in &merged {
                    if new.contains(digest) && known.contains(&content(version, self.digests)) {
                        new.remove(digest);
                    }
                }
            }
            if new.is_empty() {
                return;
            }
        }
        merged.sort_by_key(|(time, ..)| *time);

        // Of versions from the same second, which one goes does not depend on
        // the order they came in, so that merging again changes nothing.
        let mut newest_first: Vec<usize> = (0..merged.len()).collect();
        newest_first.sort_by_key(|&at| std::cmp::Reverse((merged[at].0, merged[at].1)));
        let candidates: Vec<&Element> = merged.iter().map(|(.., version)| version).collect();
        let dropped = over_limits(entry, &candidates, &newest_first, self.limits, self.sizes);
        let stays = |at: &usize| !dropped.contains(at);
        let new_stays = merged
            .iter()
            .enumerate()
            .any(|(at, (_, digest, _))| stays(&at) && new.contains(digest));
        if !self.tidy && !new_stays {
            return;
        }
        let merged: Vec<Element> = merged
            .into_iter()
            .enumerate()
            .filter(|(at, _)| stays(at))
            .map(|(_, (.., version))| version)
            .collect();
        if merged == existing {
            return;
        }
        let history = entry.ensure_child("History");
        history
            .children
            .retain(|node| !matches!(node, Node::Element(e) if e.name == "Entry"));
        for version in merged {
            history.push(version);
        }
    }
}

//
// Custom data
//

fn item_time(item: &Element) -> Time {
    Time::parse(&item.text_of("LastModificationTime")).unwrap_or(Time::EPOCH)
}

/// Add to `winner` what only `loser` has, and take from `loser` what it
/// changed later than `winner` did, where the items say when that was.
fn unite_custom_data(winner: &mut Element, loser: &Element) {
    // Of two items with one key, the last is the one that counts.
    let effective: BTreeMap<String, &Element> = loser
        .children_named("Item")
        .map(|item| (item.text_of("Key"), item))
        .collect();
    for item in loser.children_named("Item") {
        let key = item.text_of("Key");
        if key.is_empty()
            || !effective
                .get(&key)
                .is_some_and(|&last| std::ptr::eq(last, item))
        {
            continue;
        }
        let existing = winner
            .elements_mut()
            .filter(|other| other.name == "Item" && other.text_of("Key") == key)
            .last();
        match existing {
            None => winner.push(item.clone()),
            Some(other) if item_time(item) > item_time(other) => *other = item.clone(),
            Some(_) => {}
        }
    }
}

fn custom_values(data: Option<&Element>) -> BTreeMap<String, String> {
    data.into_iter()
        .flat_map(|data| data.children_named("Item"))
        .map(|item| (item.text_of("Key"), item.text_of("Value")))
        .filter(|(key, _)| !key.is_empty())
        .collect()
}

/// How many items are new or different in `after`.
fn custom_changes(before: &BTreeMap<String, String>, after: Option<&Element>) -> usize {
    custom_values(after)
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(value))
        .count()
}

//
// The merge
//

/// The source's attachments, and where they are in the target.
struct Binaries {
    source: BTreeMap<u64, (zeroize::Zeroizing<Vec<u8>>, u8)>,
    /// Target numbers by content.
    known: HashMap<[u8; 32], u64>,
    /// Digests by target number.
    digests: Digests,
    sizes: BTreeMap<u64, usize>,
    added: BTreeSet<u64>,
}

impl Binaries {
    fn new(target: &Safe, source: &Safe) -> Result<Self, Error> {
        let mut out = Self {
            source: BTreeMap::new(),
            known: HashMap::new(),
            digests: HashMap::new(),
            sizes: BTreeMap::new(),
            added: BTreeSet::new(),
        };
        for (number, data) in source.pool()? {
            out.source.insert(number, (data, source.pool_flags(number)));
        }
        for (number, data) in target.pool()? {
            out.note(number, &data);
        }
        Ok(out)
    }

    fn note(&mut self, number: u64, data: &[u8]) {
        let digest: [u8; 32] = Sha256::digest(data).into();
        self.known.insert(digest, number);
        self.digests.insert(number, digest);
        self.sizes.insert(number, data.len());
    }

    /// Point a copied entry's attachments at the target's own data.
    fn adopt(&mut self, target: &mut Safe, element: &mut Element) -> Result<(), Error> {
        let mut failed = None;
        for_each_ref(element, &mut |reference| {
            let Ok(number) = reference.parse::<u64>() else {
                return;
            };
            let Some((data, flags)) = self.source.get(&number) else {
                // Keep it referring to nothing.
                if number < DANGLING {
                    *reference = (DANGLING + number).to_string();
                }
                return;
            };
            let digest: [u8; 32] = Sha256::digest(data).into();
            let at = match self.known.get(&digest) {
                Some(&at) => at,
                None => match target.pool_add(data, *flags) {
                    Ok(at) => {
                        self.known.insert(digest, at);
                        self.digests.insert(at, digest);
                        self.sizes.insert(at, data.len());
                        self.added.insert(at);
                        at
                    }
                    Err(error) => {
                        failed = Some(error);
                        return;
                    }
                },
            };
            *reference = at.to_string();
        });
        failed.map_or(Ok(()), Err)
    }
}

fn take_root(safe: &mut Safe) -> Option<(usize, Element)> {
    let children = &mut safe.document.root.children;
    let at = children
        .iter()
        .position(|node| matches!(node, Node::Element(e) if e.name == "Root"))?;
    match std::mem::replace(&mut children[at], Node::Comment(String::new())) {
        Node::Element(root) => Some((at, root)),
        _ => None,
    }
}

/// Bring everything the source knows into the target.
///
/// The target is changed in place; the source is only read. On an error the
/// target is as it was.
pub fn merge(target: &mut Safe, source: &Safe) -> Result<MergeResult, MergeError> {
    merge_with(target, source, true)
}

/// [`merge`]. Without `tidy`, a history that the source adds nothing to stays
/// as it is, so that the target counts as changed only if the source had
/// something it lacks.
fn merge_with(target: &mut Safe, source: &Safe, tidy: bool) -> Result<MergeResult, MergeError> {
    if target.version().major != source.version().major {
        // Times and attachments are stored differently, so elements cannot be
        // carried across as they are.
        return Err(MergeError::Version);
    }
    let has_root_group = |safe: &Safe| crate::model::root_group_element(safe).is_some();
    if !has_root_group(target) || !has_root_group(source) {
        return Err(MergeError::NoRootGroup);
    }
    let binaries = Binaries::new(target, source).map_err(MergeError::Attachment)?;
    let source_root = source
        .document
        .root
        .child("Root")
        .cloned()
        .ok_or(MergeError::NoRootGroup)?;

    let document = target.document.clone();
    let inner = target.container.inner.clone();
    let mut result = run(target, source, binaries, Tree::new(source_root), tidy);
    match &mut result {
        Ok(result) => {
            result.changed = target.document != document || target.container.inner != inner;
        }
        Err(_) => {
            target.document = document;
            target.container.inner = inner;
        }
    }
    result
}

/// `Meta/RecycleBinUUID` as it is written.
fn recycle_bin_text(safe: &Safe) -> String {
    safe.document
        .root
        .child("Meta")
        .map(|meta| meta.text_of("RecycleBinUUID"))
        .unwrap_or_default()
}

/// Whether the source is the side that says where this item is.
fn moved_there(theirs: &Tree, source: usize, ours: &Tree, target: usize) -> bool {
    theirs.time(source, "LocationChanged") > ours.time(target, "LocationChanged")
}

fn run(
    target: &mut Safe,
    source: &Safe,
    mut binaries: Binaries,
    theirs: Tree,
    tidy: bool,
) -> Result<MergeResult, MergeError> {
    let limits = target.history_limits();
    let before_refs = refs_in(&target.document.root);
    let (root_at, root) = take_root(target).ok_or(MergeError::NoRootGroup)?;
    let mut ours = Tree::new(root);
    let (Some((target_root, mut target_groups, mut target_entries)), Some(source_index)) =
        (ours.index(), theirs.index())
    else {
        return Err(MergeError::NoRootGroup);
    };
    let (source_root, source_groups, source_entries) = source_index;
    let mut result = MergeResult::default();
    let mut target_dead = tombstones(&ours);
    let source_dead = tombstones(&theirs);

    // The root groups stand for each other whatever their UUIDs: a database
    // has exactly one.
    let source_root_uuid = theirs.uuid(source_root);
    let target_parent_for = |item: usize, groups: &Index| {
        let parent = theirs.parent_uuid(item);
        if parent == source_root_uuid {
            target_root
        } else {
            groups.get(&parent).unwrap_or(target_root)
        }
    };
    // Usually one and the same.
    let bins = [recycle_bin_text(target), recycle_bin_text(source)];

    // A deletion record speaks for the entry or group it names and for
    // nothing else. KeePass, KeePassXC and KeePassDX write one for everything
    // in a group they delete, so what has none was not known where the group
    // was deleted: somebody added it here in the meantime.

    // Entries the source has and the target lacks, unless deleted here since.
    let incoming: HashSet<String> = source_entries
        .iter()
        .filter(|&(uuid, item)| {
            !target_entries.contains(uuid)
                && target_dead
                    .get(uuid)
                    .is_none_or(|&when| when < theirs.last_change(item, &bins))
        })
        .map(|(uuid, _)| uuid.clone())
        .collect();

    // And the reverse: what the source deleted after the target last changed
    // it. Both are decided before anything moves, so that it does not matter
    // which side is the target.
    let mut gone: Vec<(String, usize)> = Vec::new();
    let mut spared = Vec::new();
    for (uuid, item) in target_entries.iter() {
        let Some(when) = source_dead.get(uuid) else {
            continue;
        };
        if source_entries.contains(uuid) {
            continue;
        }
        if *when >= ours.last_change(item, &bins) {
            gone.push((uuid.clone(), item));
        } else {
            spared.push((item, when));
        }
    }

    // Groups the source has and the target lacks. One deleted here comes back
    // if it was changed since, or if something is going to be in it.
    let mut wanted: HashSet<String> = HashSet::new();
    let want_groups_around = |item: usize, wanted: &mut HashSet<String>| {
        for group in theirs.ancestors(item) {
            let uuid = theirs.uuid(group);
            if target_groups.contains(&uuid) || !wanted.insert(uuid) {
                break;
            }
        }
    };
    for (uuid, item) in source_entries.iter() {
        let arrives = match target_entries.get(uuid) {
            None => incoming.contains(uuid),
            Some(ours_at) => moved_there(&theirs, item, &ours, ours_at),
        };
        if arrives {
            want_groups_around(item, &mut wanted);
        }
    }
    for (uuid, group) in source_groups.iter() {
        let arrives = match target_groups.get(uuid) {
            None => target_dead
                .get(uuid)
                .is_none_or(|&when| when < theirs.time(group, "LastModificationTime")),
            Some(ours_at) => moved_there(&theirs, group, &ours, ours_at),
        };
        if arrives {
            want_groups_around(group, &mut wanted);
            if !target_groups.contains(uuid) {
                wanted.insert(uuid.clone());
            }
        }
    }

    // Document order visits a parent before its children, so a new group's
    // parent is always in place by the time it is needed.
    for (uuid, source_group) in source_groups.iter() {
        if source_group == source_root {
            continue;
        }
        let shallow = || -> Vec<Node> {
            theirs
                .children(source_group)
                .iter()
                .filter_map(|child| match child {
                    Child::Other(node) => Some(node.clone()),
                    Child::Item(_) => None,
                })
                .collect()
        };
        let Some(group) = target_groups.get(uuid) else {
            if !wanted.contains(uuid) {
                continue;
            }
            let parent = target_parent_for(source_group, &target_groups);
            let attributes = match &theirs.items[source_group].kind {
                Kind::Group { attributes, .. } => attributes.clone(),
                Kind::Entry(_) => Vec::new(),
            };
            let new = ours.add(
                parent,
                Kind::Group {
                    attributes,
                    children: shallow().into_iter().map(Child::Other).collect(),
                },
            );
            ours.append(parent, new);
            target_groups.insert(uuid.clone(), new);
            target_dead.remove(uuid);
            result.added += 1;
            continue;
        };
        if group == target_root {
            continue;
        }

        let newer = theirs.time(source_group, "LastModificationTime")
            > ours.time(group, "LastModificationTime");
        let moved = moved_there(&theirs, source_group, &ours, group);

        let old_custom = ours.child(group, "CustomData").cloned();
        if newer {
            let location = ours.time_text(group, "LocationChanged");
            let mut parts = shallow();
            let mut items = Vec::new();
            if let Some(children) = ours.children_mut(group) {
                for child in std::mem::take(children) {
                    match child {
                        Child::Item(item) => items.push(Child::Item(item)),
                        Child::Other(Node::Element(e))
                            if !GROUP_PARTS.contains(&e.name.as_str())
                                && theirs.child(source_group, &e.name).is_none() =>
                        {
                            parts.push(Node::Element(e));
                        }
                        Child::Other(_) => {}
                    }
                }
                *children = parts.into_iter().map(Child::Other).chain(items).collect();
            }
            if let (false, Some(location)) = (moved, location) {
                if ours.child(group, "Times").is_some() {
                    ours.set_time_text(group, "LocationChanged", &location);
                }
            }
            result.updated += 1;
        }
        // Whichever version of the group won, custom data of both stays.
        let other = if newer {
            old_custom.clone()
        } else {
            theirs.child(source_group, "CustomData").cloned()
        };
        if let Some(other) = other.filter(|d| d.child("Item").is_some()) {
            if ours.child(group, "CustomData").is_none() {
                if let Some(children) = ours.children_mut(group) {
                    let at = children
                        .iter()
                        .position(|c| matches!(c, Child::Item(_)))
                        .unwrap_or(children.len());
                    children.insert(at, Child::Other(Node::Element(Element::new("CustomData"))));
                }
            }
            if let Some(data) = ours.child_mut(group, "CustomData") {
                unite_custom_data(data, &other);
            }
        }
        result.custom_data += custom_changes(
            &custom_values(old_custom.as_ref()),
            ours.child(group, "CustomData"),
        );

        if moved && theirs.parent_uuid(source_group) != ours.parent_uuid(group) {
            let destination = target_parent_for(source_group, &target_groups);
            let mut inside = ours.ancestors(destination).any(|a| a == group);
            if inside {
                // Each side moved one group into the other. The later move
                // stays, and what the earlier one moved goes back to where it
                // is on the side that did not move it.
                let when = theirs.time(source_group, "LocationChanged");
                let earlier = std::iter::once(destination)
                    .chain(ours.ancestors(destination))
                    .take_while(|&at| at != group)
                    .filter(|&at| ours.time(at, "LocationChanged") < when)
                    .filter_map(|at| {
                        let there = source_groups.get(&ours.uuid(at))?;
                        let parent = target_parent_for(there, &target_groups);
                        let free = parent != group
                            && parent != at
                            && !ours.ancestors(parent).any(|a| a == group || a == at);
                        free.then_some((at, parent))
                    })
                    .min_by_key(|&(at, _)| ours.time(at, "LocationChanged"));
                if let Some((at, parent)) = earlier {
                    ours.append(parent, at);
                    inside = false;
                }
            }
            if destination != group && !inside {
                ours.append(destination, group);
                if let Some(location) = theirs.time_text(source_group, "LocationChanged") {
                    ours.set_time_text(group, "LocationChanged", &location);
                }
                result.moved += 1;
            }
        }
    }

    // Entries.
    for (uuid, source_item) in source_entries.iter() {
        let Some(source_entry) = theirs.entry(source_item) else {
            continue;
        };
        let Some(item) = target_entries.get(uuid) else {
            if !incoming.contains(uuid) {
                continue;
            }
            let mut new_entry = source_entry.clone();
            binaries
                .adopt(target, &mut new_entry)
                .map_err(MergeError::Attachment)?;
            // A copy from elsewhere may have its history out of order or
            // over the limits of this safe. Put it right, since it is new here
            // anyway.
            History {
                digests: &binaries.digests,
                limits,
                sizes: &binaries.sizes,
                tidy: true,
            }
            .combine(&mut new_entry, Vec::new());
            let parent = target_parent_for(source_item, &target_groups);
            let new = ours.add(parent, Kind::Entry(new_entry));
            ours.append(parent, new);
            target_entries.insert(uuid.clone(), new);
            ours.outlive(new, target_dead.remove(uuid).as_ref());
            result.added += 1;
            continue;
        };

        let source_time = theirs.time(source_item, "LastModificationTime");
        let target_time = ours.time(item, "LastModificationTime");
        let source_moved = moved_there(&theirs, source_item, &ours, item);
        let location = ours.time_text(item, "LocationChanged");

        // The source's versions, with attachments pointing at target data, so
        // they can be compared with and kept beside the target's own.
        let mut adopted = source_entry.clone();
        binaries
            .adopt(target, &mut adopted)
            .map_err(MergeError::Attachment)?;
        let their_history = versions(&adopted);
        let their_current = without_history(&adopted);
        let history = History {
            digests: &binaries.digests,
            limits,
            sizes: &binaries.sizes,
            tidy,
        };
        let Kind::Entry(entry) = &mut ours.items[item].kind else {
            continue;
        };
        let same = fingerprint(&their_current, history.digests)
            == fingerprint(entry, history.digests)
            || only_outlived(&their_current, entry, history.digests);

        if !same && source_time > target_time {
            // Theirs is the newer one: it takes the entry's place and ours
            // becomes history.
            let mut all = versions(entry);
            all.extend(their_history);
            all.push(without_history(entry));
            let mut replacement = their_current;
            // What else either history element holds stays.
            let mut shell = Element::new("History");
            for side in [&adopted, &*entry] {
                for node in side.child("History").into_iter().flat_map(|h| &h.children) {
                    let version = matches!(node, Node::Element(e) if e.name == "Entry");
                    if !version && !shell.children.contains(node) {
                        shell.children.push(node.clone());
                    }
                }
            }
            if !shell.children.is_empty() || adopted.child("History").is_some() {
                replacement.push(shell);
            }
            if let (false, Some(location)) = (source_moved, &location) {
                replacement
                    .ensure_child("Times")
                    .set_child_text("LocationChanged", location.as_str());
            }
            history.combine(&mut replacement, all);
            *entry = replacement;
            result.updated += 1;
        } else {
            // Ours stays. Theirs is kept as history when it differs, which
            // covers both an older version and one changed in the same second.
            if same && source_time > target_time {
                if let Some(time) = theirs.time_text(source_item, "LastModificationTime") {
                    entry
                        .ensure_child("Times")
                        .set_child_text("LastModificationTime", time.as_str());
                }
            }
            let before = crate::model::history_of(entry).count();
            let mut all = their_history;
            if !same {
                all.push(their_current);
            }
            history.combine(entry, all);
            if !same {
                result.kept += 1;
            } else if crate::model::history_of(entry).count() != before {
                result.updated += 1;
            }
        }

        if source_moved && theirs.parent_uuid(source_item) != ours.parent_uuid(item) {
            let destination = target_parent_for(source_item, &target_groups);
            ours.append(destination, item);
            if let Some(location) = theirs.time_text(source_item, "LocationChanged") {
                ours.set_time_text(item, "LocationChanged", &location);
            }
            result.moved += 1;
        }
    }

    for (item, when) in spared {
        ours.outlive(item, Some(when));
    }
    for (uuid, item) in gone {
        ours.detach(item);
        target_entries.remove(&uuid);
        result.removed += 1;
    }

    // Groups last and deepest first, and only once nothing is left in them: a
    // group deleted there may hold something added here.
    let mut doomed: Vec<(String, usize, usize)> = target_groups
        .iter()
        .filter(|&(uuid, group)| {
            !source_groups.contains(uuid)
                && group != target_root
                && source_dead
                    .get(uuid)
                    .is_some_and(|&when| when >= ours.time(group, "LastModificationTime"))
        })
        .map(|(uuid, group)| (uuid.clone(), group, ours.ancestors(group).count()))
        .collect();
    doomed.sort_by_key(|&(.., depth)| std::cmp::Reverse(depth));
    for (uuid, group, _) in doomed {
        if ours
            .children(group)
            .iter()
            .any(|c| matches!(c, Child::Item(_)))
        {
            continue;
        }
        ours.detach(group);
        target_groups.remove(&uuid);
        result.removed += 1;
    }

    // Deletion records: the union, minus anything that exists after all.
    let mut records = source_dead.clone();
    for (uuid, when) in &target_dead {
        let slot = records.entry(uuid.clone()).or_insert(*when);
        *slot = (*when).max(*slot);
    }
    records.retain(|uuid, _| !target_entries.contains(uuid) && !target_groups.contains(uuid));
    if records != tombstones(&ours) {
        write_tombstones(&mut ours, &theirs, records);
    }

    settle_recycle_bin(target, source, &mut ours, &target_groups);
    let root = ours.assemble(0, "Root");
    target.document.root.children[root_at] = Node::Element(root);

    merge_icons(target, source);
    merge_descriptions(target, source);
    merge_custom_data(target, source, &mut result);

    // Attachments this merge left without a user, and no others.
    let mut candidates = before_refs;
    candidates.extend(binaries.added);
    target.release(&candidates);

    Ok(result)
}

/// Make the target's deletion records say `records`, keeping the elements
/// that are there.
fn write_tombstones(ours: &mut Tree, theirs: &Tree, mut records: HashMap<String, Time>) {
    let source: Vec<&Element> = theirs.deleted_objects().collect();
    // Keep the record with the latest time of those the source has.
    let source_record = |uuid: &str, when: Time| {
        source.iter().find(|item| {
            item.text_of("UUID") == uuid
                && Time::parse(&item.text_of("DeletionTime")).unwrap_or(Time::EPOCH) == when
        })
    };
    if ours.child(0, "DeletedObjects").is_none() {
        if records.is_empty() {
            return;
        }
        if let Some(children) = ours.children_mut(0) {
            children.push(Child::Other(Node::Element(Element::new("DeletedObjects"))));
        }
    }
    let Some(deleted) = ours.child_mut(0, "DeletedObjects") else {
        return;
    };
    let mut written = Vec::new();
    for node in std::mem::take(&mut deleted.children) {
        match node {
            Node::Element(mut item)
                if item.name == "DeletedObject" && !item.text_of("UUID").is_empty() =>
            {
                let Some(when) = records.remove(&item.text_of("UUID")) else {
                    continue;
                };
                let old = Time::parse(&item.text_of("DeletionTime")).unwrap_or(Time::EPOCH);
                if old != when {
                    let text = source_record(&item.text_of("UUID"), when)
                        .map(|other| other.text_of("DeletionTime"));
                    if let Some(text) = text {
                        item.set_child_text("DeletionTime", text);
                    }
                }
                written.push(Node::Element(item));
            }
            other => written.push(other),
        }
    }
    for item in &source {
        let uuid = item.text_of("UUID");
        let Some(&when) = records.get(&uuid) else {
            continue;
        };
        if let Some(record) = source_record(&uuid, when) {
            records.remove(&uuid);
            written.push(Node::Element((*record).clone()));
        }
    }
    deleted.children = written;
}

fn merge_icons(target: &mut Safe, source: &Safe) {
    let Some(icons) = source
        .document
        .root
        .child("Meta")
        .and_then(|meta| meta.child("CustomIcons"))
        .filter(|icons| icons.elements().next().is_some())
    else {
        return;
    };
    let ours = target.icons_mut();
    let known: HashSet<String> = ours
        .children_named("Icon")
        .map(|icon| icon.text_of("UUID"))
        .collect();
    for icon in icons.children_named("Icon") {
        if !known.contains(&icon.text_of("UUID")) {
            ours.push(icon.clone());
        }
    }
}

/// The name of the safe and such, where the source says it changed its own
/// later.
fn merge_descriptions(target: &mut Safe, source: &Safe) {
    let Some(theirs) = source.document.root.child("Meta") else {
        return;
    };
    let ours = target.document.root.ensure_child("Meta");
    for name in ["DatabaseName", "DatabaseDescription", "DefaultUserName"] {
        let dated = format!("{name}Changed");
        let time = |meta: &Element| Time::parse(&meta.text_of(&dated)).unwrap_or(Time::EPOCH);
        if time(theirs) > time(ours) {
            ours.set_child_text(name, theirs.text_of(name));
            ours.set_child_text(&dated, theirs.text_of(&dated));
        }
    }
}

fn merge_custom_data(target: &mut Safe, source: &Safe, result: &mut MergeResult) {
    let Some(theirs) = source
        .document
        .root
        .child("Meta")
        .and_then(|meta| meta.child("CustomData"))
        .filter(|data| data.child("Item").is_some())
    else {
        return;
    };
    let meta = target.document.root.ensure_child("Meta");
    let before = custom_values(meta.child("CustomData"));
    let data = meta.ensure_child("CustomData");
    unite_custom_data(data, theirs);
    result.custom_data += custom_changes(&before, Some(data));
}

/// Agree on one recycle bin: the one set up later, or the only one. The other
/// goes into it, or what was thrown away there would look like it is in use.
fn settle_recycle_bin(target: &mut Safe, source: &Safe, tree: &mut Tree, groups: &Index) {
    let usable = |text: &str| {
        !text.is_empty()
            && groups.contains(text)
            && Uuid::decode(text).is_some_and(|id| id != Uuid::NIL)
    };
    let since = |safe: &Safe| {
        let meta = safe.document.root.child("Meta");
        let text = meta.map(|meta| meta.text_of("RecycleBinChanged"));
        text.unwrap_or_default()
    };
    let (ours, theirs) = (recycle_bin_text(target), recycle_bin_text(source));
    if ours == theirs || !usable(&theirs) {
        return;
    }
    let (our_text, their_text) = (since(target), since(source));
    let time = |text: &str| Time::parse(text).unwrap_or(Time::EPOCH);
    let (our_time, their_time) = (time(&our_text), time(&their_text));
    let take = !usable(&ours) || their_time > our_time;
    if usable(&ours) && our_time != their_time {
        let (bin, other, when) = if take {
            (&theirs, &ours, &their_text)
        } else {
            (&ours, &theirs, &our_text)
        };
        if let (Some(bin), Some(other)) = (groups.get(bin), groups.get(other)) {
            let apart = |a: usize, b: usize| !tree.ancestors(a).any(|at| at == b);
            if apart(bin, other) && apart(other, bin) {
                tree.append(bin, other);
                if tree.time(other, "LocationChanged") < time(when) {
                    tree.set_time_text(other, "LocationChanged", when);
                }
            }
        }
    }
    if take {
        let meta = target.document.root.ensure_child("Meta");
        meta.set_child_text("RecycleBinUUID", theirs);
        if their_time > our_time {
            meta.set_child_text("RecycleBinChanged", their_text);
        }
    }
}
