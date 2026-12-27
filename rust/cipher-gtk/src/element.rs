// SPDX-License-Identifier: GPL-3.0-only
//! What the list shows: one [`Element`] per group or entry, which stays the
//! same object for as long as the UUID exists, and the rules for which of them
//! are listed and in what order (`widgets/browsing_panel.py`).

use std::sync::OnceLock;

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

/// The group's groups and entries, or everything that matches `search`, in the
/// order they are listed.
pub fn listed(
    snapshot: &Snapshot,
    group: cipher_core::Uuid,
    search: Option<&str>,
    order: SortOrder,
) -> Vec<cipher_core::Uuid> {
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
    items.into_iter().map(|item| item.id).collect()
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
}
