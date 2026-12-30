// SPDX-License-Identifier: GPL-3.0-only
//! Changes to the groups and entries of a safe.
//!
//! Each does what Cipher's Python application does through pykeepass, element
//! for element; `docs/model.md` lists where it deliberately does otherwise.
//! Elements that are already there are moved or given new text, never built
//! anew, so that whatever else is in them stays.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

use crate::binaries::refs_in;
use crate::id::Uuid;
use crate::model::{
    custom_keys, element_at, element_at_mut, is_key, locate, string_field, time_of, uuid_of,
    value_of, Color, COLOR_KEY, OTP_KEY, RESERVED_KEYS,
};
use crate::time::Time;
use crate::xml::{Element, Node};
use crate::{Error, Safe};

/// Where [`Safe::trash`] put something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trashed {
    /// It is in the recycle bin.
    Recycled,
    /// It was in the recycle bin, or was the bin, and is gone.
    Deleted,
}

/// The time an element can be given with [`Safe::set_time`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeField {
    Created,
    Modified,
    Accessed,
    Expiry,
    LocationChanged,
}

impl TimeField {
    fn name(self) -> &'static str {
        match self {
            Self::Created => "CreationTime",
            Self::Modified => "LastModificationTime",
            Self::Accessed => "LastAccessTime",
            Self::Expiry => "ExpiryTime",
            Self::LocationChanged => "LocationChanged",
        }
    }
}

const RECYCLE_BIN_NAME: &str = "Recycle Bin";

fn bool_text(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

/// `Times` of a new element.
fn new_times(now: Time, major: u16, expires: bool, expiry: Option<Time>) -> Element {
    let now = now.encode(major);
    let expiry = expiry.map_or_else(|| now.clone(), |time| time.encode(major));
    Element::with_children(
        "Times",
        vec![
            Element::leaf("CreationTime", now.clone()),
            Element::leaf("LastModificationTime", now.clone()),
            Element::leaf("LastAccessTime", now.clone()),
            Element::leaf("ExpiryTime", expiry),
            Element::leaf("Expires", bool_text(expires)),
            Element::leaf("UsageCount", "0"),
            Element::leaf("LocationChanged", now),
        ],
    )
}

/// The time of a change made now to something last changed at `last`. That can
/// be in the future, when the other device's clock is ahead; the new change
/// still has to be the later one, or a merge would undo it.
fn time_after(last: Option<Time>) -> Time {
    let now = Time::now();
    match last {
        Some(last) if last > now => last.plus(1),
        _ => now,
    }
}

pub(crate) fn set_time_of(element: &mut Element, name: &str, time: Time, major: u16) {
    element
        .ensure_child("Times")
        .set_child_text(name, time.encode(major));
}

fn set_attribute_value(element: &mut Element, name: &str, value: &str) {
    match element.attributes.iter_mut().find(|(key, _)| key == name) {
        Some((_, old)) => value.clone_into(old),
        None => element.attributes.push((name.into(), value.into())),
    }
}

/// A `String` element. `protected` of `None` writes no `Protected` attribute.
fn new_string(key: &str, value: &str, protected: Option<bool>) -> Element {
    let mut content = Element::new("Value");
    if let Some(protected) = protected {
        set_attribute_value(&mut content, "Protected", bool_text(protected));
    }
    content.set_text(value);
    Element::with_children("String", vec![Element::leaf("Key", key), content])
}

/// Set a field as pykeepass does: the field goes to the end of the entry, and
/// `protected` of `None` leaves its protection as it was.
fn put_string(entry: &mut Element, key: &str, value: &str, protected: Option<bool>) {
    let mut found = entry.children.iter().enumerate().filter(
        |(_, node)| matches!(node, Node::Element(e) if e.name == "String" && is_key(e, key)),
    );
    let first = found.next().map(|(at, _)| at);
    // With a key twice, moving the first one would let the second take over.
    let repeated = found.next().is_some();
    let Some(at) = first else {
        entry.push(new_string(key, value, protected));
        return;
    };
    let mut node = entry.children.remove(at);
    if let Node::Element(string) = &mut node {
        let content = string.ensure_child("Value");
        if let Some(protected) = protected {
            set_attribute_value(content, "Protected", bool_text(protected));
        }
        content.set_text(value);
    }
    if repeated {
        entry.children.insert(at, node);
    } else {
        entry.children.push(node);
    }
}

fn field_text(entry: &Element, key: &str) -> String {
    value_of(entry, key)
        .and_then(Element::text)
        .map(|text| text.to_string())
        .unwrap_or_default()
}

/// Remove and return the node at `path`, which leads to an element.
pub(crate) fn detach(root: &mut Element, path: &[usize]) -> Option<Element> {
    let (&last, parent) = path.split_last()?;
    let parent = element_at_mut(root, parent)?;
    if !matches!(parent.children.get(last), Some(Node::Element(_))) {
        return None;
    }
    match parent.children.remove(last) {
        Node::Element(element) => Some(element),
        _ => None,
    }
}

/// The UUIDs of an element and of everything inside it, history aside, each
/// with the time its deletion now has to have to be later than its last
/// change.
fn uuids_inside(element: &Element, now: Time, found: &mut Vec<(String, Time)>) {
    let uuid = element.text_of("UUID");
    if !uuid.is_empty() {
        let last = ["LastModificationTime", "LocationChanged"]
            .into_iter()
            .filter_map(|name| time_of(element, name))
            .fold(now, Time::max);
        found.push((uuid, last));
    }
    if element.name == "Group" {
        for child in element.elements() {
            if child.name == "Group" || child.name == "Entry" {
                uuids_inside(child, now, found);
            }
        }
    }
}

/// How much an earlier version counts toward `HistoryMaxSize`, as KeePassXC
/// counts: the text of its fields, window associations, tags and custom data,
/// and each attached file that nothing newer has already counted.
fn version_size(
    version: &Element,
    sizes: &BTreeMap<u64, usize>,
    counted: &mut BTreeSet<u64>,
) -> usize {
    let mut size = 0;
    for string in version.children_named("String") {
        size += string.text_of("Key").len() + string.text_of("Value").len();
    }
    for association in version
        .child("AutoType")
        .into_iter()
        .flat_map(|auto| auto.children_named("Association"))
    {
        size += association.text_of("Window").len();
        size += association.text_of("KeystrokeSequence").len();
    }
    for number in refs_in(version) {
        if counted.insert(number) {
            size += sizes.get(&number).copied().unwrap_or(0);
        }
    }
    size += version
        .text_of("Tags")
        .split([';', ','])
        .map(str::len)
        .sum::<usize>();
    for item in version
        .child("CustomData")
        .into_iter()
        .flat_map(|data| data.children_named("Item"))
    {
        size += item.text_of("Key").len() + item.text_of("Value").len();
    }
    size
}

/// Which earlier versions have to go to get within the limits of the safe.
/// `newest_first` says in which order they are kept.
pub(crate) fn over_limits(
    current: &Element,
    versions: &[&Element],
    newest_first: &[usize],
    limits: (Option<u64>, Option<u64>),
    sizes: &BTreeMap<u64, usize>,
) -> BTreeSet<usize> {
    let (max_items, max_size) = limits;
    let mut dropped = BTreeSet::new();
    let mut counted = refs_in_current(current);
    let (mut items, mut size) = (0u64, 0u64);
    for &index in newest_first {
        items += 1;
        let Some(version) = versions.get(index) else {
            continue;
        };
        if max_items.is_some_and(|max| items > max) {
            dropped.insert(index);
            continue;
        }
        if let Some(max) = max_size {
            if size <= max {
                size = size.saturating_add(version_size(version, sizes, &mut counted) as u64);
            }
            if size > max {
                dropped.insert(index);
            }
        }
    }
    dropped
}

/// The files of the current version, without those of its history.
fn refs_in_current(entry: &Element) -> BTreeSet<u64> {
    entry
        .children_named("Binary")
        .filter_map(|binary| binary.child("Value")?.attribute("Ref")?.parse().ok())
        .collect()
}

impl Safe {
    fn major(&self) -> u16 {
        self.version().major
    }

    fn root_element_mut(&mut self) -> Result<&mut Element, Error> {
        self.document.root.child_mut("Root").ok_or(Error::NotFound)
    }

    fn path(&self, id: Uuid) -> Result<Vec<usize>, Error> {
        self.document
            .root
            .child("Root")
            .and_then(|root| locate(root, id))
            .ok_or(Error::NotFound)
    }

    fn at(&self, path: &[usize]) -> Result<&Element, Error> {
        self.document
            .root
            .child("Root")
            .and_then(|root| element_at(root, path))
            .ok_or(Error::NotFound)
    }

    fn at_mut(&mut self, path: &[usize]) -> Result<&mut Element, Error> {
        element_at_mut(self.root_element_mut()?, path).ok_or(Error::NotFound)
    }

    /// The group or entry with this UUID.
    fn element_mut(&mut self, id: Uuid) -> Result<&mut Element, Error> {
        let path = self.path(id)?;
        self.at_mut(&path)
    }

    fn element_ref(&self, id: Uuid) -> Result<&Element, Error> {
        self.at(&self.path(id)?)
    }

    fn entry_mut(&mut self, id: Uuid) -> Result<&mut Element, Error> {
        let element = self.element_mut(id)?;
        if element.name == "Entry" {
            Ok(element)
        } else {
            Err(Error::NotFound)
        }
    }

    fn entry_element(&self, id: Uuid) -> Result<&Element, Error> {
        let element = self.element_ref(id)?;
        if element.name == "Entry" {
            Ok(element)
        } else {
            Err(Error::NotFound)
        }
    }

    fn is_root(&self, path: &[usize]) -> bool {
        path.len() == 1
    }

    /// Note that an entry or group was used, and with `modify` that it was
    /// changed.
    pub fn touch(&mut self, id: Uuid, modify: bool) -> Result<(), Error> {
        let (now, major) = (Time::now(), self.major());
        let element = self.element_mut(id)?;
        set_time_of(element, "LastAccessTime", now, major);
        if modify {
            let time = time_after(time_of(element, "LastModificationTime"));
            set_time_of(element, "LastModificationTime", time, major);
        }
        Ok(())
    }

    /// Give an entry or group a particular time, as when importing.
    pub fn set_time(&mut self, id: Uuid, field: TimeField, time: Time) -> Result<(), Error> {
        let major = self.major();
        set_time_of(self.element_mut(id)?, field.name(), time, major);
        Ok(())
    }

    fn updated(&mut self, id: Uuid) -> Result<(), Error> {
        self.touch(id, true)
    }

    //
    // Fields
    //

    fn set_field(&mut self, id: Uuid, key: &str, value: &str) -> Result<bool, Error> {
        let entry = self.entry_mut(id)?;
        let old = field_text(entry, key);
        if old == value {
            return Ok(false);
        }
        // pykeepass protects a password or one-time password that had no
        // content yet, and otherwise keeps what there was.
        let protected = ((key == "Password" || key == OTP_KEY) && old.is_empty()).then_some(true);
        put_string(entry, key, value, protected);
        self.updated(id)?;
        Ok(true)
    }

    /// The title of an entry or the name of a group.
    pub fn set_name(&mut self, id: Uuid, name: &str) -> Result<bool, Error> {
        if self.element_ref(id)?.name == "Entry" {
            return self.set_field(id, "Title", name);
        }
        self.set_group_text(id, "Name", name)
    }

    pub fn set_notes(&mut self, id: Uuid, notes: &str) -> Result<bool, Error> {
        if self.element_ref(id)?.name == "Entry" {
            return self.set_field(id, "Notes", notes);
        }
        self.set_group_text(id, "Notes", notes)
    }

    fn set_group_text(&mut self, id: Uuid, tag: &str, value: &str) -> Result<bool, Error> {
        let group = self.element_mut(id)?;
        if group.text_of(tag) == value {
            return Ok(false);
        }
        group.set_child_text_last(tag, value);
        self.updated(id)?;
        Ok(true)
    }

    pub fn set_username(&mut self, id: Uuid, username: &str) -> Result<bool, Error> {
        self.set_field(id, "UserName", username)
    }

    pub fn set_password(&mut self, id: Uuid, password: &str) -> Result<bool, Error> {
        self.set_field(id, "Password", password)
    }

    pub fn set_url(&mut self, id: Uuid, url: &str) -> Result<bool, Error> {
        self.set_field(id, "URL", url)
    }

    /// Add or change an attribute of the user's own.
    pub fn set_attribute(
        &mut self,
        id: Uuid,
        key: &str,
        value: &str,
        protected: bool,
    ) -> Result<bool, Error> {
        if RESERVED_KEYS.contains(&key) {
            return Err(Error::NotAllowed("that name is taken by a standard field"));
        }
        let entry = self.entry_mut(id)?;
        // An empty value is set again, as pykeepass reads it as no value.
        let same = !value.is_empty()
            && value_of(entry, key).is_some_and(|content| {
                content.is_protected() == protected
                    && content.text().is_some_and(|text| *text == *value)
            });
        if same {
            return Ok(false);
        }
        put_string(entry, key, value, Some(protected));
        self.updated(id)?;
        Ok(true)
    }

    pub fn remove_attribute(&mut self, id: Uuid, key: &str) -> Result<bool, Error> {
        if RESERVED_KEYS.contains(&key) {
            return Err(Error::NotAllowed("standard fields stay"));
        }
        let entry = self.entry_mut(id)?;
        let Some(at) = entry.children.iter().position(
            |node| matches!(node, Node::Element(e) if e.name == "String" && is_key(e, key)),
        ) else {
            return Ok(false);
        };
        entry.children.remove(at);
        self.updated(id)?;
        Ok(true)
    }

    pub fn set_color(&mut self, id: Uuid, color: Color) -> Result<bool, Error> {
        let entry = self.entry_mut(id)?;
        let old = field_text(entry, COLOR_KEY);
        let old = if old.is_empty() {
            Color::None.stored()
        } else {
            &old
        };
        if old == color.stored() {
            return Ok(false);
        }
        put_string(entry, COLOR_KEY, color.stored(), Some(false));
        self.updated(id)?;
        Ok(true)
    }

    /// Set the tags, which cannot contain `;` or `,`.
    pub fn set_tags(&mut self, id: Uuid, tags: &[String]) -> Result<(), Error> {
        if tags.iter().any(|tag| tag.contains([';', ','])) {
            return Err(Error::NotAllowed("a tag cannot contain ; or ,"));
        }
        self.entry_mut(id)?
            .set_child_text_last("Tags", tags.join(";"));
        self.updated(id)
    }

    /// Set the secret of the one-time password; an empty one removes it.
    pub fn set_otp_secret(&mut self, id: Uuid, secret: &str) -> Result<bool, Error> {
        let entry = self.entry_element(id)?;
        let name = field_text(entry, "Title");
        let field = zeroize::Zeroizing::new(field_text(entry, OTP_KEY));
        match crate::otp::updated(&field, secret, &name) {
            Some(new) => self.set_field(id, OTP_KEY, &new),
            None => Ok(false),
        }
    }

    /// Set the whole one-time password field, such as an `otpauth://` URI.
    pub fn set_otp(&mut self, id: Uuid, field: &str) -> Result<bool, Error> {
        self.set_field(id, OTP_KEY, field)
    }

    pub fn set_icon(&mut self, id: Uuid, icon: u32) -> Result<bool, Error> {
        let element = self.element_mut(id)?;
        let icon = icon.to_string();
        if element.text_of("IconID") == icon {
            return Ok(false);
        }
        element.set_child_text_last("IconID", icon);
        self.updated(id)?;
        Ok(true)
    }

    pub fn set_expires(&mut self, id: Uuid, expires: bool) -> Result<bool, Error> {
        let element = self.element_mut(id)?;
        let old = element
            .child("Times")
            .is_some_and(|times| times.text_of("Expires") == "True");
        if old == expires {
            return Ok(false);
        }
        element
            .ensure_child("Times")
            .set_child_text("Expires", bool_text(expires));
        self.updated(id)?;
        Ok(true)
    }

    /// When an entry expires. It only does if [`set_expires`](Self::set_expires)
    /// says so.
    pub fn set_expiry_time(&mut self, id: Uuid, time: Time) -> Result<(), Error> {
        self.set_time(id, TimeField::Expiry, time)?;
        self.updated(id)
    }

    //
    // Icons of an entry or group
    //

    fn set_icon_reference(element: &mut Element, icon: Option<Uuid>) {
        let existing = element.take_child("CustomIconUUID");
        let Some(icon) = icon else {
            return;
        };
        let mut reference = existing.unwrap_or_else(|| Element::new("CustomIconUUID"));
        reference.set_text(icon.encode());
        // Beside IconID, where KeePass puts it.
        match element
            .children
            .iter()
            .position(|node| matches!(node, Node::Element(e) if e.name == "IconID"))
        {
            Some(at) => element.children.insert(at + 1, Node::Element(reference)),
            None => element.push(reference),
        }
    }

    /// Give an entry or group its own icon. The built-in icon number stays
    /// underneath.
    pub fn set_custom_icon(
        &mut self,
        id: Uuid,
        data: &[u8],
        name: Option<&str>,
    ) -> Result<Uuid, Error> {
        self.path(id)?;
        let icon = self.add_icon(data, name)?;
        Self::set_icon_reference(self.element_mut(id)?, Some(icon));
        self.updated(id)?;
        Ok(icon)
    }

    pub fn clear_custom_icon(&mut self, id: Uuid) -> Result<bool, Error> {
        let element = self.element_mut(id)?;
        if Uuid::decode(&element.text_of("CustomIconUUID")).is_none() {
            return Ok(false);
        }
        Self::set_icon_reference(element, None);
        self.updated(id)?;
        Ok(true)
    }

    //
    // Attachments
    //

    pub fn add_attachment(&mut self, id: Uuid, name: &str, data: &[u8]) -> Result<(), Error> {
        self.entry_element(id)?;
        let number = self.pool_add(data, 1)?;
        let mut value = Element::new("Value");
        value.attributes.push(("Ref".into(), number.to_string()));
        self.entry_mut(id)?.push(Element::with_children(
            "Binary",
            vec![Element::leaf("Key", name), value],
        ));
        self.updated(id)
    }

    /// Remove the attachment at this place among the entry's attachment names.
    /// Its content goes too if no other entry or earlier version holds it.
    pub fn remove_attachment(&mut self, id: Uuid, index: usize) -> Result<(), Error> {
        let entry = self.entry_mut(id)?;
        let at = entry
            .children
            .iter()
            .enumerate()
            .filter(|(_, node)| matches!(node, Node::Element(e) if e.name == "Binary"))
            .nth(index)
            .map(|(at, _)| at)
            .ok_or(Error::NotFound)?;
        let Node::Element(removed) = entry.children.remove(at) else {
            return Err(Error::NotFound);
        };
        let holder = Element::with_children("Entry", vec![removed]);
        self.release(&refs_in(&holder));
        self.updated(id)
    }

    //
    // History
    //

    pub(crate) fn history_limits(&self) -> (Option<u64>, Option<u64>) {
        // Negative, missing and unreadable all mean no limit.
        let read = |name| {
            self.document
                .root
                .child("Meta")
                .and_then(|meta| meta.child(name))
                .and_then(Element::text)
                .and_then(|text| text.trim().parse::<u64>().ok())
        };
        (read("HistoryMaxItems"), read("HistoryMaxSize"))
    }

    /// The size of every file. One that cannot be read counts as nothing: it is
    /// no reason to refuse saving a version of some other entry.
    fn pool_sizes(&self) -> BTreeMap<u64, usize> {
        if self.history_limits().1.is_none() {
            return BTreeMap::new();
        }
        if self.major() >= 4 {
            let sizes = self.container().binaries().map(<[u8]>::len);
            return (0..).zip(sizes).collect();
        }
        self.meta_binaries()
            .filter_map(|binary| {
                let number = binary.attribute("ID")?.parse().ok()?;
                Some((number, self.stored(binary).map_or(0, |data| data.len())))
            })
            .collect()
    }

    /// Drop the oldest earlier versions beyond the limits of the safe.
    fn trim_history(&mut self, id: Uuid) -> Result<(), Error> {
        let limits = self.history_limits();
        let sizes = self.pool_sizes();
        let entry = self.entry_element(id)?;
        let versions: Vec<&Element> = entry
            .child("History")
            .into_iter()
            .flat_map(|history| history.children_named("Entry"))
            .collect();
        let newest_first: Vec<usize> = (0..versions.len()).rev().collect();
        let dropped = over_limits(entry, &versions, &newest_first, limits, &sizes);
        if !dropped.is_empty() {
            self.remove_versions(id, &dropped)?;
        }
        Ok(())
    }

    fn remove_versions(&mut self, id: Uuid, indices: &BTreeSet<usize>) -> Result<(), Error> {
        let history = self
            .entry_mut(id)?
            .child_mut("History")
            .ok_or(Error::NotFound)?;
        let mut index = 0;
        let mut removed = BTreeSet::new();
        history.children.retain(|node| {
            let Node::Element(version) = node else {
                return true;
            };
            if version.name != "Entry" {
                return true;
            }
            let drop = indices.contains(&index);
            index += 1;
            if drop {
                removed.extend(refs_in(version));
            }
            !drop
        });
        self.release(&removed);
        Ok(())
    }

    /// Put a copy of the entry as it is at the end of its history.
    fn archive(&mut self, id: Uuid) -> Result<(), Error> {
        let entry = self.entry_mut(id)?;
        let mut copy = entry.clone();
        copy.take_child("History");
        entry.ensure_child("History").push(copy);
        Ok(())
    }

    /// Save the current version of an entry in its history.
    pub fn save_history(&mut self, id: Uuid) -> Result<(), Error> {
        self.archive(id)?;
        self.updated(id)?;
        self.trim_history(id)
    }

    /// Delete the earlier version at this place, counted from the oldest.
    pub fn delete_history(&mut self, id: Uuid, index: usize) -> Result<(), Error> {
        let count = crate::model::history_of(self.entry_element(id)?).count();
        if index >= count {
            return Err(Error::NotFound);
        }
        self.remove_versions(id, &BTreeSet::from([index]))?;
        self.updated(id)
    }

    /// Make an earlier version the current one, keeping what it replaces in
    /// the history.
    pub fn restore_history(&mut self, id: Uuid, index: usize) -> Result<(), Error> {
        let mut version = crate::model::history_of(self.entry_element(id)?)
            .nth(index)
            .cloned()
            .ok_or(Error::NotFound)?;
        self.archive(id)?;
        let major = self.major();
        let entry = self.entry_mut(id)?;
        version.take_child("History");
        if let Some(history) = entry.take_child("History") {
            version.push(history);
        }
        // Restoring does not move the entry.
        if let Some(location) = entry
            .child("Times")
            .and_then(|times| times.child("LocationChanged"))
        {
            let location = location.clone();
            let times = version.ensure_child("Times");
            times.take_child("LocationChanged");
            times.push(location);
        }
        // Nor does it make the entry older than what it replaces, which can be
        // from a device whose clock is ahead.
        if let Some(changed) = time_of(entry, "LastModificationTime") {
            set_time_of(&mut version, "LastModificationTime", changed, major);
        }
        *entry = version;
        self.updated(id)?;
        self.trim_history(id)
    }

    //
    // Creating
    //

    fn new_entry(
        &mut self,
        group: Uuid,
        title: &str,
        username: &str,
        password: &str,
    ) -> Result<Uuid, Error> {
        let username = if username.is_empty() {
            self.default_username()
        } else {
            username.to_owned()
        };
        let id = Uuid::random()?;
        let entry = Element::with_children(
            "Entry",
            vec![
                Element::leaf("UUID", id.encode()),
                Element::leaf("IconID", "0"),
                new_times(Time::now(), self.major(), false, None),
                new_string("Title", title, None),
                new_string("UserName", &username, None),
                new_string("Password", password, Some(true)),
                default_auto_type(),
            ],
        );
        self.group_mut(group)?.push(entry);
        Ok(id)
    }

    fn group_mut(&mut self, id: Uuid) -> Result<&mut Element, Error> {
        let element = self.element_mut(id)?;
        if element.name == "Group" {
            Ok(element)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Add an entry to a group. An empty user name becomes the safe's default.
    pub fn add_entry(
        &mut self,
        group: Uuid,
        title: &str,
        username: &str,
        password: &str,
    ) -> Result<Uuid, Error> {
        self.new_entry(group, title, username, password)
    }

    /// Add an entry for the user to fill in. If nothing is entered,
    /// [`discard`](Self::discard) it, as long as the safe has not been saved
    /// in between. After a save it is in the file, and has to be
    /// [`delete`](Self::delete)d.
    pub fn add_provisional_entry(&mut self, group: Uuid) -> Result<Uuid, Error> {
        self.new_entry(group, "", "", "")
    }

    /// Put back a provisional entry that was [discarded](Self::discard) for as
    /// long as the safe was saved or merged, so that it is in neither.
    pub fn restore_provisional_entry(&mut self, group: Uuid, entry: Element) -> Result<(), Error> {
        let id = Uuid::decode(&entry.text_of("UUID")).ok_or(Error::NotFound)?;
        if entry.name != "Entry" || !refs_in(&entry).is_empty() || self.path(id).is_ok() {
            return Err(Error::NotAllowed("not a provisional entry"));
        }
        self.group_mut(group)?.push(entry);
        Ok(())
    }

    /// Take an entry or group out again without recording a deletion: only
    /// for what has never been saved.
    pub fn discard(&mut self, id: Uuid) -> Result<(), Error> {
        let path = self.path(id)?;
        if self.is_root(&path) {
            return Err(Error::NotAllowed("the root group stays"));
        }
        let removed = detach(self.root_element_mut()?, &path).ok_or(Error::NotFound)?;
        self.release(&refs_in(&removed));
        Ok(())
    }

    fn new_group(
        &mut self,
        parent: Uuid,
        name: &str,
        icon: Option<u32>,
        notes: &str,
    ) -> Result<Uuid, Error> {
        let id = Uuid::random()?;
        let mut children = vec![Element::leaf("UUID", id.encode())];
        if let Some(icon) = icon {
            children.push(Element::leaf("IconID", icon.to_string()));
        }
        children.push(new_times(Time::now(), self.major(), false, None));
        children.push(Element::leaf("Name", name));
        if !notes.is_empty() {
            children.push(Element::leaf("Notes", notes));
        }
        self.group_mut(parent)?
            .push(Element::with_children("Group", children));
        Ok(id)
    }

    pub fn add_group(
        &mut self,
        parent: Uuid,
        name: &str,
        icon: Option<u32>,
        notes: &str,
    ) -> Result<Uuid, Error> {
        self.new_group(parent, name, icon, notes)
    }

    /// A copy of an entry beside it, with a title of its own. It has no
    /// history.
    pub fn duplicate_entry(&mut self, id: Uuid, title: &str) -> Result<Uuid, Error> {
        let parent = self.parent_of(id).ok_or(Error::NotFound)?;
        let source = self.entry_element(id)?;
        let copy_id = Uuid::random()?;

        let mut children = vec![Element::leaf("UUID", copy_id.encode())];
        let icon = source.text_of("IconID");
        if !icon.is_empty() {
            children.push(Element::leaf("IconID", icon));
        }
        children.extend(source.child("CustomIconUUID").cloned());
        let expires = source
            .child("Times")
            .is_some_and(|times| times.text_of("Expires") == "True");
        let expiry = crate::model::time_of(source, "ExpiryTime");
        children.push(new_times(Time::now(), self.major(), expires, expiry));

        // A field keeps the protection it had.
        let protection = |key: &str| {
            value_of(source, key)
                .is_some_and(Element::is_protected)
                .then_some(true)
        };
        let title_protection = protection("Title");
        children.push(new_string("Title", title, title_protection));
        for key in ["UserName", "Password", "URL", "Notes"] {
            let value = zeroize::Zeroizing::new(field_text(source, key));
            let protected = if key == "Password" {
                Some(true)
            } else {
                protection(key)
            };
            if key == "UserName" || key == "Password" || !value.is_empty() {
                children.push(new_string(key, &value, protected));
            }
        }
        let tags = source.text_of("Tags");
        if !tags.is_empty() {
            children.push(Element::leaf("Tags", tags.replace(',', ";")));
        }
        children.push(
            source
                .child("AutoType")
                .cloned()
                .unwrap_or_else(default_auto_type),
        );
        let otp = zeroize::Zeroizing::new(field_text(source, OTP_KEY));
        if !otp.is_empty() {
            children.push(new_string(OTP_KEY, &otp, Some(true)));
        }
        for key in custom_keys(source) {
            let protected = string_field(source, &key)
                .and_then(|string| string.child("Value"))
                .is_some_and(Element::is_protected);
            let value = zeroize::Zeroizing::new(field_text(source, &key));
            children.push(new_string(&key, &value, Some(protected)));
        }
        children.extend(source.children_named("Binary").cloned());

        let copy = Element::with_children("Entry", children);
        self.group_mut(parent)?.push(copy);
        Ok(copy_id)
    }

    //
    // Moving and deleting
    //

    fn relocate(&mut self, id: Uuid, destination: Uuid) -> Result<(), Error> {
        let path = self.path(id)?;
        if self.is_root(&path) {
            return Err(Error::NotAllowed("the root group cannot be moved"));
        }
        if self.is_inside(destination, id) {
            return Err(Error::NotAllowed("a group cannot be moved into itself"));
        }
        self.group_mut(destination)?;
        let element = detach(self.root_element_mut()?, &path).ok_or(Error::NotFound)?;
        let time = time_after(time_of(&element, "LocationChanged"));
        self.group_mut(destination)?.push(element);
        self.set_time(id, TimeField::LocationChanged, time)
    }

    /// Move an entry or group into another group. Returns whether it was
    /// somewhere else before.
    pub fn move_to(&mut self, id: Uuid, destination: Uuid) -> Result<bool, Error> {
        let parent = self.parent_of(id).ok_or(Error::NotFound)?;
        if parent == destination {
            return Ok(false);
        }
        self.relocate(id, destination)?;
        Ok(true)
    }

    /// The recycle bin, if the safe has one: the group that the safe names as
    /// its bin, whatever it is called. Never the root group, or everything
    /// would count as deleted, and deleting anything would be for good.
    pub fn recycle_bin(&self) -> Option<Uuid> {
        let text = self.document.root.child("Meta")?.text_of("RecycleBinUUID");
        let id =
            Uuid::decode(&text).filter(|&id| id != Uuid::NIL && Some(id) != self.root_uuid())?;
        self.group(id).map(|_| id)
    }

    /// Put an entry or group into the recycle bin, making the bin if there is
    /// none, or delete it if it is in there already.
    pub fn trash(&mut self, id: Uuid) -> Result<Trashed, Error> {
        let path = self.path(id)?;
        if self.is_root(&path) {
            return Err(Error::NotAllowed("the root group cannot be trashed"));
        }
        if let Some(bin) = self.recycle_bin() {
            if self.is_inside(id, bin) {
                self.delete(id)?;
                return Ok(Trashed::Deleted);
            }
            if self.is_inside(bin, id) {
                return Err(Error::NotAllowed("it holds the recycle bin"));
            }
        }
        let bin = match self.recycle_bin() {
            Some(bin) => bin,
            None => {
                let root = self
                    .root_group()
                    .and_then(|group| group.uuid())
                    .ok_or(Error::NotFound)?;
                let bin = self.new_group(root, RECYCLE_BIN_NAME, None, "")?;
                self.document
                    .root
                    .ensure_child("Meta")
                    .set_child_text("RecycleBinUUID", bin.encode());
                self.meta_changed("RecycleBinChanged");
                bin
            }
        };
        self.relocate(id, bin)?;
        Ok(Trashed::Recycled)
    }

    /// Delete an entry or group for good, and record that, so that a merge
    /// with another copy does not bring it back.
    pub fn delete(&mut self, id: Uuid) -> Result<(), Error> {
        let path = self.path(id)?;
        if self.is_root(&path) {
            return Err(Error::NotAllowed("the root group stays"));
        }
        let mut uuids = Vec::new();
        uuids_inside(self.at(&path)?, Time::now(), &mut uuids);
        for (uuid, when) in uuids {
            self.add_tombstone_text(&uuid, when)?;
        }
        let removed = detach(self.root_element_mut()?, &path).ok_or(Error::NotFound)?;
        self.release(&refs_in(&removed));
        Ok(())
    }

    fn add_tombstone_text(&mut self, uuid: &str, when: Time) -> Result<(), Error> {
        let major = self.major();
        self.root_element_mut()?
            .ensure_child("DeletedObjects")
            .push(Element::with_children(
                "DeletedObject",
                vec![
                    Element::leaf("UUID", uuid),
                    Element::leaf("DeletionTime", when.encode(major)),
                ],
            ));
        Ok(())
    }

    /// Record a deletion without deleting anything, as when importing.
    pub fn add_tombstone(&mut self, id: Uuid, when: Time) -> Result<(), Error> {
        self.add_tombstone_text(&id.encode(), when)
    }

    //
    // The safe as a whole
    //

    fn meta_text(&self, name: &str) -> String {
        self.document
            .root
            .child("Meta")
            .map(|meta| meta.text_of(name))
            .unwrap_or_default()
    }

    fn set_meta_text(&mut self, name: &str, value: &str) -> bool {
        if self.meta_text(name) == value {
            return false;
        }
        self.document
            .root
            .ensure_child("Meta")
            .set_child_text(name, value);
        true
    }

    /// Note when a value of `Meta` was changed, in the element that says so.
    /// KeePass and KeePassDX take over the later value when they merge.
    pub(crate) fn meta_changed(&mut self, name: &str) {
        let major = self.major();
        let meta = self.document.root.ensure_child("Meta");
        let last = Time::parse(&meta.text_of(name));
        meta.set_child_text(name, time_after(last).encode(major));
    }

    fn set_dated_meta_text(&mut self, name: &str, value: &str) -> bool {
        let changed = self.set_meta_text(name, value);
        if changed {
            self.meta_changed(&format!("{name}Changed"));
        }
        changed
    }

    pub fn database_name(&self) -> String {
        self.meta_text("DatabaseName")
    }

    pub fn set_database_name(&mut self, name: &str) -> bool {
        self.set_dated_meta_text("DatabaseName", name)
    }

    pub fn description(&self) -> String {
        self.meta_text("DatabaseDescription")
    }

    pub fn set_description(&mut self, description: &str) -> bool {
        self.set_dated_meta_text("DatabaseDescription", description)
    }

    pub fn default_username(&self) -> String {
        self.meta_text("DefaultUserName")
    }

    pub fn set_default_username(&mut self, username: &str) -> bool {
        self.set_dated_meta_text("DefaultUserName", username)
    }

    /// How many earlier versions an entry keeps; `None` for no limit.
    pub fn history_max_items(&self) -> Option<u64> {
        self.history_limits().0
    }

    /// How large they can be together, in bytes; `None` for no limit.
    pub fn history_max_size(&self) -> Option<u64> {
        self.history_limits().1
    }

    /// Change the limits. Histories are trimmed to them as they next change.
    pub fn set_history_limits(&mut self, items: Option<u64>, size: Option<u64>) {
        let text = |limit: Option<u64>| limit.map_or_else(|| "-1".into(), |l| l.to_string());
        let items = self.set_meta_text("HistoryMaxItems", &text(items));
        let size = self.set_meta_text("HistoryMaxSize", &text(size));
        if items || size {
            self.meta_changed("SettingsChanged");
        }
    }

    //
    // Custom icons
    //

    fn icon_elements(&self) -> impl Iterator<Item = &Element> {
        self.document
            .root
            .child("Meta")
            .and_then(|meta| meta.child("CustomIcons"))
            .into_iter()
            .flat_map(|icons| icons.children_named("Icon"))
    }

    pub(crate) fn icons_mut(&mut self) -> &mut Element {
        let meta = self.document.root.ensure_child("Meta");
        if meta.child("CustomIcons").is_none() {
            // Where KeePass writes it.
            let at = meta
                .children
                .iter()
                .position(|node| matches!(node, Node::Element(e) if e.name == "MemoryProtection"))
                .map_or(meta.children.len(), |at| at + 1);
            meta.children
                .insert(at, Node::Element(Element::new("CustomIcons")));
        }
        meta.ensure_child("CustomIcons")
    }

    /// Every custom icon in the safe.
    pub fn icons(&self) -> Vec<(Uuid, Vec<u8>)> {
        self.icon_elements()
            .filter_map(|icon| {
                Some((
                    Uuid::decode(&icon.text_of("UUID"))?,
                    crate::model::icon_data(icon)?,
                ))
            })
            .collect()
    }

    /// The image data of one icon.
    pub fn icon_data(&self, id: Uuid) -> Option<Vec<u8>> {
        self.icon_elements()
            .find(|icon| Uuid::decode(&icon.text_of("UUID")) == Some(id))
            .and_then(crate::model::icon_data)
    }

    /// Store an image as a custom icon, once however often it is added.
    pub fn add_icon(&mut self, data: &[u8], name: Option<&str>) -> Result<Uuid, Error> {
        if let Some((id, _)) = self.icons().into_iter().find(|(_, old)| old == data) {
            return Ok(id);
        }
        let id = Uuid::random()?;
        let mut children = vec![
            Element::leaf("UUID", id.encode()),
            Element::leaf("Data", BASE64.encode(data)),
        ];
        let version = self.version();
        if (version.major, version.minor) >= (4, 1) {
            if let Some(name) = name.filter(|name| !name.is_empty()) {
                children.push(Element::leaf("Name", name));
            }
            children.push(Element::leaf(
                "LastModificationTime",
                Time::now().encode(version.major),
            ));
        }
        self.icons_mut()
            .push(Element::with_children("Icon", children));
        Ok(id)
    }

    /// Drop icons that no entry, group or earlier version points at, returning
    /// how many went. Meant for a deliberate cleanup.
    pub fn remove_unreferenced_icons(&mut self) -> usize {
        fn referenced(element: &Element, found: &mut BTreeSet<Uuid>) {
            for child in element.elements() {
                if child.name == "CustomIconUUID" {
                    found.extend(child.text().and_then(|text| Uuid::decode(&text)));
                }
                referenced(child, found);
            }
        }
        let mut keep = BTreeSet::new();
        if let Some(root) = self.document.root.child("Root") {
            referenced(root, &mut keep);
        }
        let Some(icons) = self
            .document
            .root
            .child_mut("Meta")
            .and_then(|meta| meta.child_mut("CustomIcons"))
        else {
            return 0;
        };
        let before = icons.children.len();
        icons.children.retain(|node| {
            !matches!(node, Node::Element(icon) if icon.name == "Icon"
                && !Uuid::decode(&icon.text_of("UUID")).is_some_and(|id| keep.contains(&id)))
        });
        before - icons.children.len()
    }

    //
    // Custom data of the safe, where browser associations are
    //

    fn custom_items(&self) -> impl Iterator<Item = &Element> {
        self.document
            .root
            .child("Meta")
            .and_then(|meta| meta.child("CustomData"))
            .into_iter()
            .flat_map(|data| data.children_named("Item"))
    }

    /// The keys and values of `Meta/CustomData`.
    pub fn custom_data(&self) -> Vec<(String, String)> {
        self.custom_items()
            .map(|item| (item.text_of("Key"), item.text_of("Value")))
            .filter(|(key, _)| !key.is_empty())
            .collect()
    }

    pub fn set_custom_data(&mut self, key: &str, value: &str) {
        let data = self
            .document
            .root
            .ensure_child("Meta")
            .ensure_child("CustomData");
        let existing = data
            .elements_mut()
            .filter(|item| item.name == "Item" && item.text_of("Key") == key)
            .last();
        match existing {
            Some(item) => item.set_child_text("Value", value),
            None => data.push(Element::with_children(
                "Item",
                vec![Element::leaf("Key", key), Element::leaf("Value", value)],
            )),
        }
    }

    pub fn remove_custom_data(&mut self, key: &str) -> bool {
        let Some(data) = self
            .document
            .root
            .child_mut("Meta")
            .and_then(|meta| meta.child_mut("CustomData"))
        else {
            return false;
        };
        let before = data.children.len();
        data.children.retain(|node| {
            !matches!(node, Node::Element(item) if item.name == "Item" && item.text_of("Key") == key)
        });
        before != data.children.len()
    }

    /// The UUID of the root group.
    pub fn root_uuid(&self) -> Option<Uuid> {
        crate::model::root_group_element(self).and_then(uuid_of)
    }
}

fn default_auto_type() -> Element {
    Element::with_children(
        "AutoType",
        vec![
            Element::leaf("Enabled", "True"),
            Element::leaf("DataTransferObfuscation", "0"),
            Element::leaf("DefaultSequence", ""),
            Element::with_children(
                "Association",
                vec![
                    Element::leaf("Window", ""),
                    Element::leaf("KeystrokeSequence", ""),
                ],
            ),
        ],
    )
}
