// SPDX-License-Identifier: GPL-3.0-only
//! Searching and ordering, as the list of the application does them. See
//! `docs/search.md`.

use std::cmp::Ordering;
use std::collections::HashSet;

use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

use crate::model::{EntryRef, GroupRef};
use crate::{Safe, Time, Uuid};

/// The order of groups and of entries. Groups always come first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortOrder {
    TitleAscending,
    TitleDescending,
    #[default]
    OldestFirst,
    NewestFirst,
}

impl SortOrder {
    /// From the number of the `sort-order` setting.
    pub fn from_setting(value: i32) -> Option<Self> {
        Some(match value {
            0 => Self::TitleAscending,
            1 => Self::TitleDescending,
            2 => Self::OldestFirst,
            3 => Self::NewestFirst,
            _ => return None,
        })
    }
}

/// A row of a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListItem {
    Group(Uuid),
    Entry(Uuid),
}

#[derive(Clone, Copy, Debug)]
pub struct SearchOptions {
    /// Whether what is in the recycle bin is found, as it is in Python.
    pub include_recycled: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            include_recycled: true,
        }
    }
}

/// Letters without their case and accents first, so that "Éclair" sorts among
/// the E's; then with them, so that the order is the same every time.
fn collation_key(text: &str) -> (String, String) {
    let lower = text.to_lowercase();
    let base = lower.nfkd().filter(|&c| !is_combining_mark(c)).collect();
    (base, lower)
}

struct Row {
    item: ListItem,
    title: (String, String),
    created: i64,
}

fn row(item: ListItem, title: &str, created: Option<Time>) -> Row {
    Row {
        item,
        title: collation_key(title),
        created: created.map_or(-1, |time| time.unix()),
    }
}

fn sort(rows: &mut [Row], order: SortOrder) {
    // Stable: rows that compare equal stay in the order of the file.
    rows.sort_by(|a, b| -> Ordering {
        match order {
            SortOrder::TitleAscending => a.title.cmp(&b.title),
            SortOrder::TitleDescending => b.title.cmp(&a.title),
            SortOrder::OldestFirst => a.created.cmp(&b.created),
            SortOrder::NewestFirst => b.created.cmp(&a.created),
        }
    });
}

fn group_row(group: GroupRef<'_>) -> Option<Row> {
    Some(row(
        ListItem::Group(group.uuid()?),
        &group.name(),
        group.created(),
    ))
}

fn entry_row(entry: EntryRef<'_>) -> Option<Row> {
    Some(row(
        ListItem::Entry(entry.uuid()?),
        &entry.title().unwrap_or_default(),
        entry.created(),
    ))
}

fn ordered(mut groups: Vec<Row>, mut entries: Vec<Row>, order: SortOrder) -> Vec<ListItem> {
    sort(&mut groups, order);
    sort(&mut entries, order);
    groups.into_iter().chain(entries).map(|r| r.item).collect()
}

/// Whether `query`, already in lower case, is in one of the texts.
fn any_contains<'a>(query: &str, texts: impl IntoIterator<Item = &'a str>) -> bool {
    texts
        .into_iter()
        .any(|text| text.to_lowercase().contains(query))
}

fn entry_matches(entry: EntryRef<'_>, query: &str) -> bool {
    let tags = entry.tags();
    let fields = [entry.title(), entry.notes(), entry.url(), entry.username()];
    any_contains(query, tags.iter().map(String::as_str))
        || any_contains(query, fields.iter().flatten().map(|f| f.as_str()))
}

fn group_matches(group: GroupRef<'_>, query: &str) -> bool {
    any_contains(query, [group.name().as_str(), group.notes().as_str()])
}

fn add_inside(group: GroupRef<'_>, found: &mut HashSet<Uuid>) {
    found.extend(group.uuid());
    found.extend(group.entries().filter_map(|entry| entry.uuid()));
    for child in group.subgroups() {
        add_inside(child, found);
    }
}

impl Safe {
    /// The UUIDs of the recycle bin and of everything in it. In one pass, for
    /// whoever asks about every entry.
    pub fn recycled_ids(&self) -> HashSet<Uuid> {
        let mut found = HashSet::new();
        if let Some(bin) = self.recycle_bin().and_then(|bin| self.group(bin)) {
            add_inside(bin, &mut found);
        }
        found
    }

    /// What a group holds, groups first.
    pub fn list_group(&self, group: Uuid, order: SortOrder) -> Vec<ListItem> {
        let Some(group) = self.group(group) else {
            return Vec::new();
        };
        ordered(
            group.subgroups().filter_map(group_row).collect(),
            group.entries().filter_map(entry_row).collect(),
            order,
        )
    }

    /// The groups and entries anywhere below the root group that match
    /// `query`, by name, notes and, for entries, URL, user name and tags.
    /// Case does not count. An empty query matches everything.
    pub fn search(&self, query: &str, order: SortOrder, options: SearchOptions) -> Vec<ListItem> {
        let query = query.to_lowercase();
        let root = self.root_uuid();
        let recycled = if options.include_recycled {
            HashSet::new()
        } else {
            self.recycled_ids()
        };
        let hidden = |id: Option<Uuid>| id.is_some_and(|id| recycled.contains(&id));
        let groups = self
            .groups()
            .filter(|group| group.uuid() != root)
            .filter(|&group| query.is_empty() || group_matches(group, &query))
            .filter(|group| !hidden(group.uuid()))
            .filter_map(group_row)
            .collect();
        let entries = self
            .entries()
            .filter(|&entry| query.is_empty() || entry_matches(entry, &query))
            .filter(|entry| !hidden(entry.uuid()))
            .filter_map(entry_row)
            .collect();
        ordered(groups, entries, order)
    }
}
