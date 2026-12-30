// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/browsing_panel.py`. What is listed is decided by
//! `crate::element`.
use adw::prelude::BinExt;
use adw::subclass::prelude::*;
use cipher_core::Uuid;
use gettextrs::ngettext;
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
        /// Below the results, offers the deleted matches of a search.
        pub deleted_button: std::cell::OnceCell<gtk::Button>,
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
            // The template has no place for a row below the list.
            let button = super::deleted_button();
            let panel = self.obj().downgrade();
            button.connect_clicked(move |_| {
                let database = panel.upgrade().and_then(|panel| {
                    panel
                        .ancestor(UnlockedDatabase::static_type())
                        .and_downcast::<UnlockedDatabase>()
                });
                if let Some(database) = database {
                    database.show_deleted_matches();
                }
            });
            let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
            self.obj().set_child(None::<&gtk::Widget>);
            self._stack.set_vexpand(true);
            column.append(&*self._stack);
            column.append(&button);
            self.obj().set_child(Some(&column));
            self.deleted_button.set(button).expect("constructed once");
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

/// Hidden until a search leaves something out.
fn deleted_button() -> gtk::Button {
    let label = gtk::Label::builder()
        .use_underline(true)
        .wrap(true)
        .justify(gtk::Justification::Center)
        .build();
    let button = gtk::Button::builder()
        .child(&label)
        .visible(false)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(6)
        .margin_end(6)
        .build();
    button.add_css_class("flat");
    label.set_mnemonic_widget(Some(&button));
    button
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

    /// Says that `count` deleted items match the search and are not listed,
    /// with a way to list them; nothing if there is none.
    pub fn offer_deleted(&self, count: usize) {
        let Some(button) = self.imp().deleted_button.get() else {
            return;
        };
        button.set_visible(count > 0);
        if count == 0 {
            return;
        }
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let text = ngettext(
            "{count} deleted item matches. _Show it",
            "{count} deleted items match. _Show them",
            count,
        )
        .replace("{count}", &count.to_string());
        if let Some(label) = button.child().and_downcast::<gtk::Label>() {
            label.set_label(&text);
        }
    }

    /// Scrolls to the row of an element that was just listed and gives it the
    /// keyboard. A row takes that only once it is on screen, which is after the
    /// next layout; also, GTK gives the focus of a widget that was hidden to
    /// another one before then.
    pub fn focus_soon(&self, id: Uuid) {
        let frames = std::cell::Cell::new(0);
        self.add_tick_callback(move |panel, _| {
            if frames.replace(frames.get() + 1) == 0 {
                return glib::ControlFlow::Continue;
            }
            // Not if another search has taken it off the list again.
            if let Some(at) = panel.position(id) {
                let list = &panel.imp()._list_view;
                // This only says which row is to have it when the list does.
                list.scroll_to(at, gtk::ListScrollFlags::FOCUS, None);
                list.grab_focus();
            }
            glib::ControlFlow::Break
        });
    }

    fn position(&self, id: Uuid) -> Option<u32> {
        let at = self
            .store()
            .iter::<Element>()
            .position(|element| element.is_ok_and(|element| element.id() == id));
        at.and_then(|at| u32::try_from(at).ok())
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
        if let Some(at) = self.position(id) {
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
