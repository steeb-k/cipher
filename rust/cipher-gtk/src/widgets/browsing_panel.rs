// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/browsing_panel.py`. What is listed is decided by
//! `crate::element`.
use adw::subclass::prelude::*;
use cipher_core::Uuid;
use gtk::prelude::*;
use gtk::{gio, glib};

use crate::element::{Element, Selection};
use crate::entry_row::EntryRow;
use crate::group_row::GroupRow;
use crate::unlocked_database::UnlockedDatabase;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/browsing_panel.ui")]
    pub struct BrowsingPanel {
        #[template_child]
        pub _empty_group_box: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub _empty_search_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub _list_view: TemplateChild<gtk::ListView>,
        #[template_child]
        pub _scrolled_window: TemplateChild<gtk::ScrolledWindow>,
        #[template_child]
        pub _stack: TemplateChild<gtk::Stack>,

        pub store: std::cell::OnceCell<gio::ListStore>,
        pub selection: std::cell::OnceCell<Selection>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BrowsingPanel {
        const NAME: &'static str = "BrowsingPanel";
        type Type = super::BrowsingPanel;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl BrowsingPanel {}

    impl ObjectImpl for BrowsingPanel {
        fn constructed(&self) {
            self.parent_constructed();
            let store = gio::ListStore::new::<Element>();
            let selection = Selection::new(&store);
            self._list_view.set_model(Some(&selection));
            self._list_view
                .set_factory(Some(&super::factory(&self.obj())));
            let panel = self.obj().downgrade();
            self._list_view.connect_activate(move |_, position| {
                let Some(panel) = panel.upgrade() else {
                    return;
                };
                let element = panel.store().item(position).and_downcast::<Element>();
                let database = panel
                    .ancestor(UnlockedDatabase::static_type())
                    .and_downcast::<UnlockedDatabase>();
                if let (Some(element), Some(database)) = (element, database) {
                    database.element_activated(&element);
                }
            });
            self.store.set(store).expect("constructed once");
            self.selection.set(selection).expect("constructed once");
        }
    }
    impl WidgetImpl for BrowsingPanel {}
    impl BinImpl for BrowsingPanel {}
}

glib::wrapper! {
    pub struct BrowsingPanel(ObjectSubclass<imp::BrowsingPanel>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// Makes the rows, which are of two kinds.
fn factory(panel: &BrowsingPanel) -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    let panel = panel.downgrade();
    factory.connect_bind(move |_, object| {
        let Some(list_item) = object.downcast_ref::<gtk::ListItem>() else {
            return;
        };
        let Some(element) = list_item.item().and_downcast::<Element>() else {
            return;
        };
        let Some(database) = panel.upgrade().and_then(|panel| {
            panel
                .ancestor(UnlockedDatabase::static_type())
                .and_downcast::<UnlockedDatabase>()
        }) else {
            return;
        };
        let snapshot = database.snapshot();
        if element.is_group() {
            let row = list_item
                .child()
                .and_downcast::<GroupRow>()
                .unwrap_or_default();
            list_item.set_child(Some(&row));
            row.bind(&element, snapshot.clone());
            let database = database.downgrade();
            follow(&element, &row, move |row, element| {
                if let Some(database) = database.upgrade() {
                    row.refresh(element, &database.snapshot());
                }
            });
        } else {
            let row = list_item
                .child()
                .and_downcast::<EntryRow>()
                .unwrap_or_default();
            list_item.set_child(Some(&row));
            row.bind(&element, snapshot.clone());
            let database = database.downgrade();
            follow(&element, &row, move |row, element| {
                if let Some(database) = database.upgrade() {
                    row.refresh(element, &database.snapshot());
                }
            });
        }
    });
    factory.connect_unbind(|_, object| {
        let Some(child) = object
            .downcast_ref::<gtk::ListItem>()
            .and_then(gtk::ListItem::child)
        else {
            return;
        };
        unfollow(&child);
        if let Some(row) = child.downcast_ref::<GroupRow>() {
            row.unbind();
        } else if let Some(row) = child.downcast_ref::<EntryRow>() {
            row.unbind();
        }
    });
    factory
}

const FOLLOWED: &str = "cipher-followed";

/// Refreshes `row` when the element it shows changes.
fn follow<R: IsA<gtk::Widget>>(
    element: &Element,
    row: &R,
    refresh: impl Fn(&R, &Element) + 'static,
) {
    let weak = row.downgrade();
    let handler = element.connect_changed(move |element| {
        if let Some(row) = weak.upgrade() {
            refresh(&row, element);
        }
    });
    // SAFETY: the key is only ever set and taken with this type, on the main
    // thread.
    unsafe {
        row.set_data(FOLLOWED, (element.clone(), handler));
    }
}

fn unfollow(row: &gtk::Widget) {
    // SAFETY: as in `follow`.
    let followed = unsafe { row.steal_data::<(Element, glib::SignalHandlerId)>(FOLLOWED) };
    if let Some((element, handler)) = followed {
        element.disconnect(handler);
    }
}

impl BrowsingPanel {
    pub fn store(&self) -> gio::ListStore {
        self.imp()
            .store
            .get()
            .expect("made when constructed")
            .clone()
    }

    pub fn selection(&self) -> Selection {
        self.imp()
            .selection
            .get()
            .expect("made when constructed")
            .clone()
    }

    /// Lists `elements`, or says why there is nothing to list.
    pub fn show(&self, elements: &[Element], searching: bool) {
        let imp = self.imp();
        crate::element::splice(&self.store(), elements);
        let child: gtk::Widget = if !elements.is_empty() {
            imp._scrolled_window.get().upcast()
        } else if searching {
            imp._empty_search_page.get().upcast()
        } else {
            imp._empty_group_box.get().upcast()
        };
        imp._stack.set_visible_child(&child);
    }

    /// Scrolls no further than it takes to show the row of this element.
    pub fn reveal(&self, id: Uuid) {
        let at = self
            .store()
            .iter::<Element>()
            .position(|element| element.is_ok_and(|element| element.id() == id));
        if let Some(at) = at.and_then(|at| u32::try_from(at).ok()) {
            self.imp()
                ._list_view
                .scroll_to(at, gtk::ListScrollFlags::NONE, None);
        }
    }

    pub fn scroll_to_top(&self) {
        let imp = self.imp();
        imp._scrolled_window.vadjustment().set_value(0.0);
    }
}
