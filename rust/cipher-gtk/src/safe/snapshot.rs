// SPDX-License-Identifier: GPL-3.0-only
//! What the main loop holds of an unlocked safe: plain copies of the groups and
//! entries, without passwords, protected values or attachments. Those are asked
//! for when they are shown or copied.

use std::collections::hash_map::Entry as Slot;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use cipher_core::{Color, EntryRef, GroupRef, Otp, OtpError, Safe, Time, Uuid};
use zeroize::Zeroizing;

/// An entry or a group.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub id: Uuid,
    /// `None` for the root group.
    pub parent: Option<Uuid>,
    pub is_group: bool,
    /// The title of an entry or the name of a group.
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: Zeroizing<String>,
    pub tags: Vec<String>,
    pub color: Color,
    pub icon: u32,
    pub custom_icon: Option<Uuid>,
    pub has_password: bool,
    /// Whether a one-time password can be made.
    pub has_otp: bool,
    /// Seconds since 1970.
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    pub expires: bool,
    pub expiry: Option<i64>,
    pub attachments: Vec<String>,
    pub history: usize,
}

impl Item {
    /// One with nothing in it.
    pub fn empty(id: Uuid) -> Self {
        Self {
            id,
            parent: None,
            is_group: false,
            title: String::new(),
            username: String::new(),
            url: String::new(),
            notes: Zeroizing::default(),
            tags: Vec::new(),
            color: Color::None,
            icon: 0,
            custom_icon: None,
            has_password: false,
            has_otp: false,
            created: None,
            modified: None,
            accessed: None,
            expires: false,
            expiry: None,
            attachments: Vec::new(),
            history: 0,
        }
    }

    pub fn expired(&self, now: i64) -> bool {
        self.expires && self.expiry.is_some_and(|expiry| now > expiry)
    }
}

/// The groups and entries of a safe at one moment.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub root: Option<Uuid>,
    pub recycle_bin: Option<Uuid>,
    pub items: HashMap<Uuid, Item>,
    /// What each group holds: groups first, then entries, in file order.
    pub children: HashMap<Uuid, Vec<Uuid>>,
    /// Every item in file order.
    pub order: Vec<Uuid>,
    pub name: String,
    pub description: String,
    pub default_username: String,
    pub custom_icons: HashMap<Uuid, Arc<Vec<u8>>>,
}

impl Snapshot {
    pub fn get(&self, id: Uuid) -> Option<&Item> {
        self.items.get(&id)
    }

    pub fn root_uuid(&self) -> Uuid {
        self.root.unwrap_or(Uuid::NIL)
    }

    /// Whether `id` is `group` or somewhere below it.
    pub fn is_inside(&self, id: Uuid, group: Uuid) -> bool {
        let mut at = Some(id);
        // A damaged tree with repeated UUIDs must not loop.
        for _ in 0..=self.items.len() {
            match at {
                Some(current) if current == group => return true,
                Some(current) => at = self.get(current).and_then(|item| item.parent),
                None => return false,
            }
        }
        false
    }

    /// Whether `id` is the recycle bin or somewhere in it.
    pub fn is_deleted(&self, id: Uuid) -> bool {
        self.recycle_bin.is_some_and(|bin| self.is_inside(id, bin))
    }

    pub fn entries(&self) -> impl Iterator<Item = &Item> {
        self.order
            .iter()
            .filter_map(|id| self.get(*id))
            .filter(|item| !item.is_group)
    }

    pub fn groups(&self) -> impl Iterator<Item = &Item> {
        self.order
            .iter()
            .filter_map(|id| self.get(*id))
            .filter(|item| item.is_group)
    }

    pub(crate) fn take(safe: &Safe) -> Self {
        let now = Time::now().unix();
        let mut out = Self {
            root: safe.root_uuid(),
            recycle_bin: safe.recycle_bin(),
            name: safe.database_name(),
            description: safe.description(),
            default_username: safe.default_username(),
            ..Self::default()
        };
        if let Some(root) = safe.root_group() {
            out.add_group(safe, root, None, now);
        }
        let used: HashSet<Uuid> = out
            .items
            .values()
            .filter_map(|item| item.custom_icon)
            .collect();
        for id in used {
            if let Some(data) = safe.icon_data(id) {
                out.custom_icons.insert(id, Arc::new(data));
            }
        }
        out
    }

    fn add_group(&mut self, safe: &Safe, group: GroupRef<'_>, parent: Option<Uuid>, now: i64) {
        let Some(id) = group.uuid() else {
            return;
        };
        // Of two with one UUID the first is the one an operation reaches.
        if self.items.contains_key(&id) {
            return;
        }
        let item = Item {
            id,
            parent,
            is_group: true,
            title: group.name(),
            notes: Zeroizing::new(group.notes()),
            icon: group.icon().unwrap_or(48),
            custom_icon: group.custom_icon(),
            created: group.created().map(|t| t.unix()),
            modified: group.modified().map(|t| t.unix()),
            accessed: group.accessed().map(|t| t.unix()),
            ..Item::empty(id)
        };
        self.items.insert(id, item);
        self.order.push(id);
        let mut children = Vec::new();
        for child in group.subgroups() {
            if let Some(child_id) = child.uuid() {
                if !self.items.contains_key(&child_id) {
                    children.push(child_id);
                    self.add_group(safe, child, Some(id), now);
                }
            }
        }
        for entry in group.entries() {
            if let Some(entry_id) = entry.uuid() {
                if let Slot::Vacant(slot) = self.items.entry(entry_id) {
                    slot.insert(entry_item(safe, entry, id, now));
                    children.push(entry_id);
                    self.order.push(entry_id);
                }
            }
        }
        self.children.insert(id, children);
    }

    /// What differs from `before`.
    pub(crate) fn changes_since(&self, before: &Snapshot) -> Changes {
        Changes {
            added: self
                .order
                .iter()
                .filter(|id| !before.items.contains_key(id))
                .copied()
                .collect(),
            changed: self
                .order
                .iter()
                .filter(|id| {
                    before
                        .get(**id)
                        .is_some_and(|old| Some(old) != self.get(**id))
                })
                .copied()
                .collect(),
            removed: before
                .order
                .iter()
                .filter(|id| !self.items.contains_key(id))
                .copied()
                .collect(),
            details_changed: self.name != before.name
                || self.description != before.description
                || self.default_username != before.default_username,
            external: false,
            replaced: Some(Vec::new()),
        }
    }
}

fn entry_item(safe: &Safe, entry: EntryRef<'_>, parent: Uuid, now: i64) -> Item {
    let text = |value: Option<Zeroizing<String>>| value.map(|v| v.to_string()).unwrap_or_default();
    let id = entry.uuid().unwrap_or(Uuid::NIL);
    Item {
        id,
        parent: Some(parent),
        is_group: false,
        title: text(entry.title()),
        username: text(entry.username()),
        url: text(entry.url()),
        notes: entry.notes().unwrap_or_default(),
        tags: entry.tags(),
        color: entry.color(),
        icon: entry.icon().unwrap_or(0),
        custom_icon: entry.custom_icon(),
        has_password: entry.password().is_some_and(|p| !p.is_empty()),
        has_otp: safe.otp_code(id, now.max(0) as u64).is_some(),
        created: entry.created().map(|t| t.unix()),
        modified: entry.modified().map(|t| t.unix()),
        accessed: None,
        expires: entry.expires(),
        expiry: entry.expiry_time().map(|t| t.unix()),
        attachments: entry.attachment_names(),
        history: entry.history().count(),
    }
}

/// What one update of the snapshot brought.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: Vec<Uuid>,
    pub changed: Vec<Uuid>,
    pub removed: Vec<Uuid>,
    pub details_changed: bool,
    /// Something in it came from the file.
    pub external: bool,
    /// Whatever the file changed, also where the snapshot does not show it, so
    /// that what is shown of it is stale. `None` if that can be anything.
    pub replaced: Option<Vec<Uuid>>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.changed.is_empty()
            && self.removed.is_empty()
            && !self.details_changed
    }
}

/// An attribute of the user's own.
#[derive(Clone, Debug, PartialEq)]
pub struct Attribute {
    pub key: String,
    pub value: Zeroizing<String>,
    pub protected: bool,
}

/// What the entry page shows beyond the snapshot, the secrets included.
#[derive(Clone, Debug)]
pub struct EntryDetail {
    pub password: Zeroizing<String>,
    /// The secret of the one-time password, or the whole field if none can be
    /// read from it.
    pub otp_secret: Zeroizing<String>,
    pub otp: Option<Result<Otp, OtpError>>,
    pub attributes: Vec<Attribute>,
    pub attachments: Vec<String>,
}

impl EntryDetail {
    pub(crate) fn take(safe: &Safe, id: Uuid) -> Option<Self> {
        let entry = safe.entry(id)?;
        let attributes = entry
            .attribute_keys()
            .into_iter()
            .map(|key| Attribute {
                value: entry.field(&key).unwrap_or_default(),
                protected: entry.is_protected(&key),
                key,
            })
            .collect();
        Some(Self {
            password: entry.password().unwrap_or_default(),
            otp_secret: entry
                .otp_secret()
                .or_else(|| entry.otp())
                .unwrap_or_default(),
            otp: safe.one_time_password(id),
            attributes,
            attachments: entry.attachment_names(),
        })
    }
}

/// An earlier version of an entry.
#[derive(Clone, Debug)]
pub struct Version {
    /// Among the versions, oldest first.
    pub index: usize,
    pub password: Zeroizing<String>,
    pub modified: Option<i64>,
}

pub(crate) fn versions(safe: &Safe, id: Uuid) -> Vec<Version> {
    let Some(entry) = safe.entry(id) else {
        return Vec::new();
    };
    entry
        .history()
        .enumerate()
        .map(|(index, version)| Version {
            index,
            password: version.password().unwrap_or_default(),
            modified: version.modified().map(|t| t.unix()),
        })
        .collect()
}
