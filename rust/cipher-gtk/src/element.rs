// SPDX-License-Identifier: GPL-3.0-only
//! What the list shows: one [`Element`] per group or entry, which stays the
//! same object for as long as the UUID exists, and the rules for which of them
//! are listed and in what order (`widgets/browsing_panel.py`).

use std::sync::OnceLock;

use gettextrs::gettext;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gio, glib};

use crate::config_manager::SortOrder;
use crate::safe::{Item, Snapshot};

mod imp {
    use std::cell::{Cell, RefCell};

    use glib::subclass::Signal;

    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::Element)]
    pub struct Element {
        #[property(get, set)]
        pub selected: Cell<bool>,
        /// Cut and waiting to be pasted.
        #[property(get, set)]
        pub cut: Cell<bool>,
        #[property(get, set, name = "selection-mode")]
        pub selection_mode: Cell<bool>,
        /// Listed by a search although it is in the recycle bin.
        #[property(get, set)]
        pub deleted: Cell<bool>,
        pub item: RefCell<Option<Item>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Element {
        const NAME: &'static str = "CipherElement";
        type Type = super::Element;
    }

    #[glib::derived_properties]
    impl ObjectImpl for Element {
        fn signals() -> &'static [Signal] {
            static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| vec![Signal::builder("changed").build()])
        }
    }

    #[derive(Default)]
    pub struct Selection {
        pub model: OnceCell<gio::ListStore>,
        pub selected: Cell<Option<cipher_core::Uuid>>,
    }

    use std::cell::OnceCell;

    #[glib::object_subclass]
    impl ObjectSubclass for Selection {
        const NAME: &'static str = "CipherSelection";
        type Type = super::Selection;
        type Interfaces = (gio::ListModel, gtk::SelectionModel);
    }

    impl ObjectImpl for Selection {}

    impl ListModelImpl for Selection {
        fn item_type(&self) -> glib::Type {
            super::Element::static_type()
        }

        fn n_items(&self) -> u32 {
            self.model.get().map_or(0, |model| model.n_items())
        }

        fn item(&self, position: u32) -> Option<glib::Object> {
            self.model.get()?.item(position)
        }
    }

    // Nothing the list view does selects anything: with `single-click-activate`
    // it would select whatever is under the pointer.
    impl SelectionModelImpl for Selection {
        fn is_selected(&self, position: u32) -> bool {
            self.selected.get().is_some()
                && self
                    .item(position)
                    .and_downcast::<super::Element>()
                    .map(|element| element.id())
                    == self.selected.get()
        }
    }
}

glib::wrapper! {
    pub struct Element(ObjectSubclass<imp::Element>);
}

impl Element {
    pub fn new(item: Item) -> Self {
        let element: Self = glib::Object::new();
        element.imp().item.replace(Some(item));
        element
    }

    pub fn item(&self) -> Item {
        self.imp()
            .item
            .borrow()
            .clone()
            .unwrap_or_else(|| Item::empty(cipher_core::Uuid::NIL))
    }

    pub fn id(&self) -> cipher_core::Uuid {
        self.imp()
            .item
            .borrow()
            .as_ref()
            .map_or(cipher_core::Uuid::NIL, |item| item.id)
    }

    pub fn is_group(&self) -> bool {
        self.imp()
            .item
            .borrow()
            .as_ref()
            .is_some_and(|item| item.is_group)
    }

    /// Takes a newer copy, telling whoever shows it.
    pub fn update(&self, item: &Item) {
        if self.imp().item.borrow().as_ref() != Some(item) {
            self.imp().item.replace(Some(item.clone()));
            self.emit_by_name::<()>("changed", &[]);
        }
    }

    pub fn connect_changed(&self, callback: impl Fn(&Self) + 'static) -> glib::SignalHandlerId {
        self.connect_local("changed", false, move |values| {
            if let Ok(element) = values[0].get::<Self>() {
                callback(&element);
            }
            None
        })
    }
}

glib::wrapper! {
    pub struct Selection(ObjectSubclass<imp::Selection>)
        @implements gio::ListModel, gtk::SelectionModel;
}

impl Selection {
    pub fn new(model: &gio::ListStore) -> Self {
        let selection: Self = glib::Object::new();
        selection
            .imp()
            .model
            .set(model.clone())
            .expect("a new object has no model");
        let weak = selection.downgrade();
        model.connect_items_changed(move |_, position, removed, added| {
            if let Some(selection) = weak.upgrade() {
                selection.items_changed(position, removed, added);
            }
        });
        selection
    }

    /// Highlights the row of what is open.
    pub fn set_selected_id(&self, id: Option<cipher_core::Uuid>) {
        if self.imp().selected.replace(id) != id {
            let n_items = self.n_items();
            if n_items > 0 {
                self.selection_changed(0, n_items);
            }
        }
    }
}

/// The mark of a deleted search result, hidden until a row needs it. It goes
/// after the titles, which follow `icon` in the row templates.
pub(crate) fn deleted_label(icon: &impl IsA<gtk::Widget>) -> gtk::Label {
    let label = gtk::Label::builder()
        .label(gettext("Deleted"))
        .valign(gtk::Align::Center)
        .visible(false)
        .build();
    label.add_css_class("deleted-mark");
    let titles = icon.next_sibling();
    let row = icon.parent().and_downcast::<gtk::Box>();
    if let Some(row) = row {
        row.insert_child_after(&label, titles.as_ref());
    }
    label
}

/// What a list is to hold, in order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub found: Vec<cipher_core::Uuid>,
    /// The matches of a search that are in the recycle bin, which are shown
    /// only when the user asks. Empty without a search.
    pub deleted: Vec<cipher_core::Uuid>,
}

/// The group's groups and entries, or everything that matches `search`, in the
/// order they are listed. A search keeps the recycle bin apart, as
/// `Safe::search_with_deleted` does.
pub fn listed(
    snapshot: &Snapshot,
    group: cipher_core::Uuid,
    search: Option<&str>,
    order: SortOrder,
) -> Listed {
    let mut items: Vec<&Item> = match search {
        None => snapshot
            .children
            .get(&group)
            .into_iter()
            .flatten()
            .filter_map(|id| snapshot.get(*id))
            .collect(),
        Some(term) => {
            let term = term.to_lowercase();
            snapshot
                .order
                .iter()
                .filter_map(|id| snapshot.get(*id))
                .filter(|item| Some(item.id) != snapshot.root && matches(item, &term))
                .collect()
        }
    };
    let title = |item: &Item| glib::CollationKey::from(item.title.to_lowercase().as_str());
    match order {
        SortOrder::AToZ => items.sort_by_cached_key(|item| (!item.is_group, title(item))),
        SortOrder::ZToA => {
            items.sort_by_cached_key(|item| (!item.is_group, std::cmp::Reverse(title(item))));
        }
        SortOrder::OldestFirst => items.sort_by_key(|item| (!item.is_group, item.created)),
        SortOrder::NewestFirst => {
            items.sort_by_key(|item| (!item.is_group, std::cmp::Reverse(item.created)));
        }
    }
    let mut listed = Listed::default();
    for item in items {
        if search.is_none() || !snapshot.is_deleted(item.id) {
            listed.found.push(item.id);
        } else if Some(item.id) != snapshot.recycle_bin {
            listed.deleted.push(item.id);
        }
    }
    listed
}

/// `term` is lower case. Passwords and attributes are not searched.
fn matches(item: &Item, term: &str) -> bool {
    let contains = |text: &str| text.to_lowercase().contains(term);
    if item.is_group {
        contains(&item.title) || contains(&item.notes)
    } else {
        item.tags.iter().any(|tag| contains(tag))
            || contains(&item.title)
            || contains(&item.notes)
            || contains(&item.url)
            || contains(&item.username)
    }
}

/// Makes `store` hold `elements`, touching only what differs, so that the list
/// keeps its place.
pub fn splice(store: &gio::ListStore, elements: &[Element]) {
    let old = store.n_items() as usize;
    let at = |index: usize| store.item(index as u32).and_downcast::<Element>();
    let same = |index: usize, element: &Element| at(index).as_ref() == Some(element);
    let mut start = 0;
    while start < old && start < elements.len() && same(start, &elements[start]) {
        start += 1;
    }
    let mut end = 0;
    while end < old - start
        && end < elements.len() - start
        && same(old - 1 - end, &elements[elements.len() - 1 - end])
    {
        end += 1;
    }
    let removed = old - start - end;
    let added = &elements[start..elements.len() - end];
    if removed > 0 || !added.is_empty() {
        store.splice(start as u32, removed as u32, added);
    }
}

#[cfg(test)]
mod tests {
    use cipher_core::Uuid;

    use super::*;

    fn snapshot(items: &[(u8, bool, &str, i64)]) -> Snapshot {
        let mut snapshot = Snapshot {
            root: Some(Uuid([0; 16])),
            ..Snapshot::default()
        };
        for (n, is_group, title, created) in items {
            let id = Uuid([*n; 16]);
            let item = Item {
                is_group: *is_group,
                title: (*title).to_owned(),
                created: Some(*created),
                parent: snapshot.root,
                ..Item::empty(id)
            };
            snapshot.items.insert(id, item);
            snapshot.order.push(id);
            snapshot.children.entry(Uuid([0; 16])).or_default().push(id);
        }
        snapshot
    }

    fn names(snapshot: &Snapshot, search: Option<&str>, order: SortOrder) -> Vec<String> {
        listed(snapshot, Uuid([0; 16]), search, order)
            .found
            .into_iter()
            .map(|id| snapshot.get(id).unwrap().title.clone())
            .collect()
    }

    #[test]
    fn groups_come_first_and_each_order_is_what_it_says() {
        let snapshot = snapshot(&[
            (1, false, "beta", 3),
            (2, false, "Alpha", 1),
            (3, true, "zeta", 2),
            (4, false, "gamma", 2),
        ]);
        assert_eq!(
            names(&snapshot, None, SortOrder::AToZ),
            ["zeta", "Alpha", "beta", "gamma"]
        );
        // Python sorts A-Z here.
        assert_eq!(
            names(&snapshot, None, SortOrder::ZToA),
            ["zeta", "gamma", "beta", "Alpha"]
        );
        assert_eq!(
            names(&snapshot, None, SortOrder::OldestFirst),
            ["zeta", "Alpha", "gamma", "beta"]
        );
        assert_eq!(
            names(&snapshot, None, SortOrder::NewestFirst),
            ["zeta", "beta", "gamma", "Alpha"]
        );
    }

    #[test]
    fn search_ignores_case_and_looks_at_the_right_fields() {
        let mut snapshot = snapshot(&[(1, false, "one", 1), (2, false, "two", 1)]);
        snapshot.items.get_mut(&Uuid([2; 16])).unwrap().tags = vec!["Work".into()];
        assert_eq!(names(&snapshot, Some("wORK"), SortOrder::AToZ), ["two"]);
        assert_eq!(names(&snapshot, Some("ONE"), SortOrder::AToZ), ["one"]);
        assert!(names(&snapshot, Some("zzz"), SortOrder::AToZ).is_empty());
    }

    /// How many searches found something of both kinds.
    fn agree(safe: &cipher_core::Safe) -> usize {
        use cipher_core::ListItem;
        let snapshot = Snapshot::take(safe);
        let bin = safe.recycle_bin();
        let sorted = |mut ids: Vec<Uuid>| {
            ids.sort_by_key(|id| id.0);
            ids
        };
        let ids = |items: &[ListItem]| {
            let ids = items.iter().map(|item| match item {
                ListItem::Group(id) | ListItem::Entry(id) => *id,
            });
            sorted(ids.collect())
        };
        let mut both = 0;
        for query in ["b", "BANK", "stras", "ß", "ü", "recycle", "1", "zzz", " "] {
            let ours = listed(
                &snapshot,
                snapshot.root_uuid(),
                Some(query),
                SortOrder::OldestFirst,
            );
            let theirs = safe.search_with_deleted(query, cipher_core::SortOrder::OldestFirst);
            assert_eq!(sorted(ours.found.clone()), ids(&theirs.found), "{query}");
            assert_eq!(
                sorted(ours.deleted.clone()),
                ids(&theirs.deleted),
                "{query}"
            );
            both += usize::from(!ours.found.is_empty() && !ours.deleted.is_empty());
            for id in ours.found.iter().chain(&ours.deleted) {
                let inside = bin.is_some_and(|bin| safe.is_inside(*id, bin));
                assert_eq!(ours.deleted.contains(id), inside);
            }
        }
        both
    }

    /// The core has the same rule for other front ends. On trees made at
    /// random, both find the same and take the same for deleted.
    #[test]
    fn the_core_agrees_on_what_is_found_and_what_is_deleted() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut below = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as usize % n
        };
        let words = [
            "Bank",
            "bank old",
            "Übung",
            "STRASSE",
            "straße",
            "Recycle Bin",
            "",
        ];
        let mut both = 0;
        for _round in 0..60 {
            let mut safe = cipher_core::Safe::create(cipher_core::NewSafeOptions {
                kdf: cipher_core::Kdf::Aes { rounds: 1 },
                ..Default::default()
            })
            .unwrap()
            .unlock_with(cipher_core::Credentials::password("p"))
            .unwrap();
            let root = safe.root_uuid().unwrap();
            let (mut groups, mut entries) = (vec![root], Vec::new());
            for _step in 0..60 {
                let group = groups[below(groups.len())];
                let word = words[below(words.len())];
                let any = [groups[below(groups.len())]]
                    .into_iter()
                    .chain(entries.get(below(entries.len() + 1)).copied())
                    .last()
                    .unwrap();
                match below(10) {
                    0..=2 => groups.push(safe.add_group(group, word, None, "").unwrap()),
                    3..=5 => {
                        let id = safe.add_entry(group, word, "", "").unwrap();
                        let other = words[below(words.len())];
                        match below(5) {
                            0 => drop(safe.set_url(id, other).unwrap()),
                            1 => drop(safe.set_username(id, other).unwrap()),
                            2 => drop(safe.set_notes(id, other).unwrap()),
                            3 => safe.set_tags(id, &[other.to_owned()]).unwrap(),
                            // Not searched by either.
                            _ => drop(safe.set_attribute(id, "Key", other, true).unwrap()),
                        }
                        entries.push(id);
                    }
                    // Refused for the root group and what holds the bin.
                    6..=7 => drop(safe.trash(any)),
                    8 => drop(safe.move_to(any, group)),
                    _ => drop(safe.set_name(any, word)),
                }
                groups.retain(|id| safe.group(*id).is_some());
                entries.retain(|id| safe.entry(*id).is_some());
                // The bin can be moved about and named like anything else.
                groups.extend(safe.recycle_bin().filter(|bin| !groups.contains(bin)));
            }
            both += agree(&safe);
        }
        assert!(both > 100, "the trees say little: {both}");
    }

    #[test]
    fn the_core_agrees_on_files_of_other_programs() {
        for (file, password) in [
            ("kdbx31_base.kdbx", "demopass"),
            ("keepassdx/1-recycled-one.kdbx", "lab-master-pass-1"),
            ("keepassdx/2-recycled-both.kdbx", "lab-master-pass-1"),
            ("formats/lab/xc-on-kdbx31.kdbx", "demopass"),
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../cipher-core/tests/data")
                .join(file);
            let bytes = std::fs::read(path).unwrap();
            let credentials = cipher_core::Credentials::password(password);
            let mut safe = cipher_core::Safe::open(&bytes, credentials).unwrap();
            agree(&safe);
            // Everything but one, and that includes what is in the bin.
            let ids: Vec<Uuid> = safe.entries().filter_map(|entry| entry.uuid()).collect();
            for id in ids.iter().skip(1) {
                let _ = safe.trash(*id);
            }
            assert!(safe.recycle_bin().is_some(), "{file}");
            agree(&safe);
        }
    }
}
