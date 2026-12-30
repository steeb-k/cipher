// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/unlocked_database.py`: browsing, editing, selecting, deleting and
//! locking an open safe. Saving and taking in outside changes is in `sync`,
//! selection mode in `selection`.

mod selection;
mod sync;

pub use sync::{KEY_DIALOG, OTHER_SAFE_DIALOG};

use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::{Error, ExitOutcome, Safe, Uuid};
use futures_util::StreamExt;
use gettextrs::{gettext, ngettext};
use gtk::{gio, glib};

use crate::clipboard::copy_and_clear_later;
use crate::config_manager;
use crate::element::{self, Element};
use crate::entry_page::EntryPage;
use crate::group_page::GroupPage;
use crate::safe::{Changes, SafeSession, Snapshot, UnlockedSafe};
use crate::unlocked_headerbar::UnlockedHeaderBar;
use crate::widgets::browsing_panel::BrowsingPanel;
use crate::widgets::window::{View, Window};

/// What `win.db.undo_delete` puts back: elements and where they were.
struct UndoData {
    elements: Vec<(Uuid, Uuid)>,
    toast: adw::Toast,
}

struct AttributeUndoData {
    toast: adw::Toast,
    entry: Uuid,
    key: String,
    value: zeroize::Zeroizing<String>,
    protected: bool,
}

mod imp {
    use std::cell::{Cell, OnceCell, RefCell};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    use super::*;

    #[derive(Default, gtk::CompositeTemplate, glib::Properties)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/unlocked_database.ui")]
    #[properties(wrapper_type = super::UnlockedDatabase)]
    pub struct UnlockedDatabase {
        #[template_child]
        pub _problem_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub headerbar_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub _split_view: TemplateChild<adw::NavigationSplitView>,
        #[template_child]
        pub toolbar_view: TemplateChild<adw::ToolbarView>,
        #[template_child]
        pub _select_entry_status_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub _empty_page: TemplateChild<adw::NavigationPage>,
        #[template_child]
        pub _search_bar: TemplateChild<gtk::SearchBar>,
        #[template_child]
        pub _search_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub _selection_mode_headerbar: TemplateChild<adw::HeaderBar>,
        #[template_child]
        pub _selection_mode_action_bar: TemplateChild<gtk::ActionBar>,
        #[template_child]
        pub _delete_selection_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _cut_selection_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _paste_selection_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _selection_mode_title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub _cut_paste_button_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub _clear_selection_button: TemplateChild<gtk::Button>,

        #[property(name = "search-active", get, set = Self::set_search_active, explicit_notify)]
        pub search_active: Cell<bool>,
        #[property(name = "selection-mode", get, set = Self::set_selection_mode, explicit_notify)]
        pub selection_mode: Cell<bool>,

        pub window: glib::WeakRef<Window>,
        pub session: OnceCell<SafeSession>,
        pub headerbar: OnceCell<UnlockedHeaderBar>,
        pub panel: OnceCell<BrowsingPanel>,

        /// One object for each group and entry, kept for as long as it exists.
        pub elements: RefCell<HashMap<Uuid, Element>>,
        /// Set by the button below the search results, for the search that is
        /// typed; never remembered beyond it.
        pub show_deleted: Cell<bool>,
        /// The group being browsed.
        pub current: Cell<Option<Uuid>>,
        /// What the page on the right shows.
        pub open: Cell<Option<Uuid>>,
        /// The new entry that goes away if nothing is entered into it.
        pub draft: Cell<Option<Uuid>>,
        /// Counts pages asked for, so that a late answer is dropped.
        pub generation: Cell<u64>,

        /// The selection, in the order it was made.
        pub selected: RefCell<Vec<Uuid>>,
        pub cut: RefCell<Vec<Uuid>>,

        pub(super) undo: RefCell<Option<UndoData>>,
        pub(super) attribute_undo: RefCell<Option<AttributeUndoData>>,

        pub sync: sync::State,
        pub lock_timer: RefCell<Option<glib::SourceId>>,
        /// Set while website icons are fetched; true stops it.
        pub icon_download: RefCell<Option<Arc<AtomicBool>>>,
        /// Set when this view is finished with: locked, or replaced.
        pub closed: Cell<bool>,
        pub handlers: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
    }

    impl UnlockedDatabase {
        fn set_search_active(&self, active: bool) {
            if self.search_active.replace(active) == active {
                return;
            }
            self.show_deleted.set(false);
            self._search_bar.set_search_mode(active);
            if active {
                self._search_entry.grab_focus();
            } else {
                self._search_entry.set_text("");
            }
            self.obj().refresh_list();
            self.obj().notify_search_active();
        }

        fn set_selection_mode(&self, active: bool) {
            if self.selection_mode.replace(active) == active {
                return;
            }
            self.obj().on_selection_mode_changed();
            self.obj().notify_selection_mode();
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for UnlockedDatabase {
        const NAME: &'static str = "UnlockedDatabase";
        type Type = super::UnlockedDatabase;
        type ParentType = adw::BreakpointBin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl UnlockedDatabase {
        #[template_callback]
        fn _on_selection_go_back_button_clicked(
            _emitter: &gtk::Button,
            page: &super::UnlockedDatabase,
        ) {
            crate::record_call(page, "_on_selection_go_back_button_clicked");
            page.browse_parent();
        }

        #[template_callback]
        fn _on_selection_cancel_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::record_call(page, "_on_selection_cancel_clicked");
            page.set_selection_mode(false);
        }

        #[template_callback]
        fn _on_problem_banner_button_clicked(
            _emitter: &adw::Banner,
            page: &super::UnlockedDatabase,
        ) {
            crate::record_call(page, "_on_problem_banner_button_clicked");
            page.on_problem_banner_button();
        }

        #[template_callback]
        fn _on_clear_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::record_call(page, "_on_clear_selection_clicked");
            page.clear_selection();
        }

        #[template_callback]
        fn _on_delete_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::record_call(page, "_on_delete_selection_clicked");
            page.delete_selection();
        }

        #[template_callback]
        fn _on_cut_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::record_call(page, "_on_cut_selection_clicked");
            page.cut_selection();
        }

        #[template_callback]
        fn _on_paste_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::record_call(page, "_on_paste_selection_clicked");
            page.paste_selection();
        }
    }

    #[glib::derived_properties]
    impl ObjectImpl for UnlockedDatabase {
        fn constructed(&self) {
            self.parent_constructed();
            // The Python class builds these two and puts them into the template.
            let headerbar: UnlockedHeaderBar = glib::Object::new();
            self.headerbar_stack.add_child(&headerbar);
            self.headerbar_stack.set_visible_child(&headerbar);
            let panel: BrowsingPanel = glib::Object::new();
            self.toolbar_view.set_content(Some(&panel));
            // The template cannot name the application icon.
            self._select_entry_status_page
                .set_icon_name(Some(&[crate::config::APP_ID, "symbolic"].join("-")));
            self.headerbar.set(headerbar).expect("constructed once");
            self.panel.set(panel).expect("constructed once");

            // At once, unlike `search-changed`: another search hides the
            // deleted matches again, also if it ends up the same.
            let weak = self.obj().downgrade();
            self._search_entry.connect_changed(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.imp().show_deleted.set(false);
                }
            });
            let weak = self.obj().downgrade();
            self._search_entry.connect_search_changed(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.start_lock_timer();
                    page.refresh_list();
                }
            });
            let weak = self.obj().downgrade();
            self._search_entry.connect_next_match(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.open_neighbor(1);
                }
            });
            let weak = self.obj().downgrade();
            self._search_entry.connect_previous_match(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.open_neighbor(-1);
                }
            });
            let weak = self.obj().downgrade();
            self._search_entry.connect_stop_search(move |_| {
                if let Some(page) = weak.upgrade() {
                    page.set_search_active(false);
                }
            });
        }

        fn dispose(&self) {
            self.obj().shut_down();
        }
    }
    impl WidgetImpl for UnlockedDatabase {}
    impl BreakpointBinImpl for UnlockedDatabase {}
}

glib::wrapper! {
    pub struct UnlockedDatabase(ObjectSubclass<imp::UnlockedDatabase>)
        @extends adw::BreakpointBin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl UnlockedDatabase {
    /// The view of an unlocked `session`, browsing `group` or else the root.
    pub fn new(window: &Window, session: &SafeSession, group: Option<Uuid>) -> Self {
        let page: Self = glib::Object::new();
        let imp = page.imp();
        imp.window.set(Some(window));
        imp.session
            .set(session.clone())
            .expect("a new object has no session");
        imp._search_bar.set_key_capture_widget(Some(window));
        imp._search_bar.connect_entry(&*imp._search_entry);

        let weak = page.downgrade();
        imp._search_bar
            .connect_search_mode_enabled_notify(move |bar| {
                if let Some(page) = weak.upgrade() {
                    page.set_search_active(bar.is_search_mode());
                }
            });

        let search = gio::PropertyAction::new("db.search", &page, "search-active");
        window.add_action(&search);
        page.setup_headerbar();

        let snapshot = session.snapshot();
        let group = group
            .filter(|id| snapshot.get(*id).is_some_and(|item| item.is_group))
            .unwrap_or_else(|| snapshot.root_uuid());
        imp.current.set(Some(group));
        page.update_elements(&snapshot, None);
        page.refresh_list();
        page.update_headerbar();

        let weak = page.downgrade();
        session.connect_changed(move |_, changes| {
            if let Some(page) = weak.upgrade() {
                page.on_changed(changes);
            }
        });
        let weak = page.downgrade();
        let handler = session.connect_panicked(move |_| {
            if let Some(page) = weak.upgrade().filter(Self::is_live) {
                // Not translated: it is never meant to be seen.
                page.toast("Something went wrong. The last change may not have been made.");
            }
        });
        imp.handlers
            .borrow_mut()
            .push((session.clone().upcast(), handler));
        let weak = page.downgrade();
        let store = config_manager::settings();
        let handler = store.connect_changed(Some(config_manager::SORT_ORDER), move |_, _| {
            if let Some(page) = weak.upgrade() {
                page.refresh_list();
            }
        });
        imp.handlers.borrow_mut().push((store.upcast(), handler));
        page.setup_sync(window);
        page.setup_session_lock(window);
        page.start_lock_timer();
        page
    }

    pub fn session(&self) -> SafeSession {
        self.imp()
            .session
            .get()
            .expect("set when constructed")
            .clone()
    }

    pub fn window(&self) -> Option<Window> {
        self.imp().window.upgrade()
    }

    /// Empty before there is a session and while it is locked.
    pub fn snapshot(&self) -> Rc<Snapshot> {
        self.imp()
            .session
            .get()
            .map(SafeSession::snapshot)
            .unwrap_or_default()
    }

    /// Whether this view is still the one showing the safe.
    pub fn is_live(&self) -> bool {
        !self.imp().closed.get() && self.imp().session.get().is_some()
    }

    pub fn current_group(&self) -> Uuid {
        self.imp()
            .current
            .get()
            .unwrap_or_else(|| self.snapshot().root_uuid())
    }

    /// What the page on the right shows.
    pub fn open_id(&self) -> Option<Uuid> {
        self.imp().open.get()
    }

    pub fn panel(&self) -> BrowsingPanel {
        self.imp()
            .panel
            .get()
            .expect("made when constructed")
            .clone()
    }

    pub fn entry_page(&self) -> Option<EntryPage> {
        self.imp()._split_view.content()?.child().and_downcast()
    }

    pub fn group_page(&self) -> Option<GroupPage> {
        self.imp()._split_view.content()?.child().and_downcast()
    }

    /// Runs `future` on the main loop.
    pub(crate) fn spawn(&self, future: impl std::future::Future<Output = ()> + 'static) {
        glib::spawn_future_local(future);
    }

    pub fn toast(&self, message: &str) {
        if let Some(window) = self.window() {
            window.send_notification(message);
        }
    }

    /// Changes the safe, saying why if it cannot be done.
    pub fn apply<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut Safe) -> Result<T, Error> + Send + 'static,
    ) {
        let done = self.edit(change);
        self.spawn(async move {
            done.await;
        });
    }

    /// The same, for a caller that goes on with the result.
    pub fn edit<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut Safe) -> Result<T, Error> + Send + 'static,
    ) -> impl std::future::Future<Output = Option<T>> {
        self.start_lock_timer();
        // Sent now, so that edits keep their order.
        let done = self.session().edit(change);
        let page = self.downgrade();
        async move {
            match done.await? {
                Ok(value) => Some(value),
                Err(err) => {
                    log::error!("Could not change the safe: {err}");
                    if let Some(page) = page.upgrade() {
                        page.toast(&err.to_string());
                    }
                    None
                }
            }
        }
    }

    // The list.

    fn element(&self, id: Uuid) -> Option<Element> {
        self.imp().elements.borrow().get(&id).cloned()
    }

    /// Brings the list's objects in line with `snapshot`.
    fn update_elements(&self, snapshot: &Snapshot, changes: Option<&Changes>) {
        let imp = self.imp();
        match changes {
            None => {
                for id in &snapshot.order {
                    if let Some(item) = snapshot.get(*id) {
                        self.add_element(item.clone());
                    }
                }
            }
            Some(changes) => {
                for id in &changes.removed {
                    imp.elements.borrow_mut().remove(id);
                    imp.selected.borrow_mut().retain(|other| other != id);
                    imp.cut.borrow_mut().retain(|other| other != id);
                }
                for id in &changes.changed {
                    if let (Some(element), Some(item)) = (self.element(*id), snapshot.get(*id)) {
                        element.update(item);
                    }
                }
                for id in &changes.added {
                    if let Some(item) = snapshot.get(*id) {
                        self.add_element(item.clone());
                    }
                }
            }
        }
    }

    fn add_element(&self, item: crate::safe::Item) {
        let id = item.id;
        let element = Element::new(item);
        element.set_selection_mode(self.selection_mode());
        let weak = self.downgrade();
        element.connect_selected_notify(move |element| {
            if let Some(page) = weak.upgrade() {
                page.on_element_selected(element);
            }
        });
        self.imp().elements.borrow_mut().insert(id, element);
    }

    pub fn refresh_list(&self) {
        if !self.is_live() {
            return;
        }
        let imp = self.imp();
        let snapshot = self.snapshot();
        let search = imp.search_active.get().then(|| imp._search_entry.text());
        let search = search.as_deref().filter(|text| !text.is_empty());
        let listed = element::listed(
            &snapshot,
            self.current_group(),
            search,
            config_manager::get_sort_order(),
        );
        let show_deleted = imp.show_deleted.get();
        let deleted: &[Uuid] = if show_deleted { &listed.deleted } else { &[] };
        let marked = listed.found.iter().map(|id| (id, false));
        let elements: Vec<Element> = marked
            .chain(deleted.iter().map(|id| (id, true)))
            .filter_map(|(id, deleted)| {
                let element = self.element(*id)?;
                if element.deleted() != deleted {
                    element.set_deleted(deleted);
                }
                Some(element)
            })
            .collect();
        let panel = self.panel();
        panel.offer_deleted(if show_deleted {
            0
        } else {
            listed.deleted.len()
        });
        panel.show(&elements, search.is_some());
        panel.selection().set_selected_id(imp.open.get());
    }

    /// Lists the deleted matches of the search too, until it is another one.
    pub fn show_deleted_matches(&self) {
        if !self.is_live() {
            return;
        }
        self.start_lock_timer();
        self.imp().show_deleted.set(true);
        self.refresh_list();
        // The button is gone, and the keyboard goes to what it brought.
        let panel = self.panel();
        let first = panel
            .store()
            .iter::<Element>()
            .filter_map(Result::ok)
            .find(Element::deleted);
        if let Some(first) = first {
            panel.focus_soon(first.id());
        }
    }

    fn on_changed(&self, changes: &Changes) {
        if !self.is_live() {
            return;
        }
        let imp = self.imp();
        let snapshot = self.snapshot();
        self.update_elements(&snapshot, Some(changes));
        if snapshot.get(self.current_group()).is_none() {
            imp.current.set(snapshot.root);
        }
        self.refresh_list();
        self.update_headerbar();
        self.update_selection();

        if let Some(open) = imp.open.get() {
            if snapshot.get(open).is_none() {
                self.close_page();
            } else if changes
                .replaced
                .as_ref()
                .is_none_or(|ids| ids.contains(&open))
            {
                // What the page shows is from before the file was read.
                self.present_page(open, self.imp().draft.get() == Some(open));
            }
        }
        self.schedule_save();
    }

    // Navigation.

    fn setup_headerbar(&self) {
        let headerbar = self.imp().headerbar.get().expect("made when constructed");
        let weak = self.downgrade();
        headerbar.imp()._go_back_button.connect_clicked(move |_| {
            if let Some(page) = weak.upgrade() {
                page.browse_parent();
            }
        });
    }

    fn update_headerbar(&self) {
        let imp = self.imp();
        let at_root = Some(self.current_group()) == self.snapshot().root;
        if let Some(headerbar) = imp.headerbar.get() {
            headerbar.imp()._go_back_button.set_visible(!at_root);
        }
    }

    fn browse_parent(&self) {
        let parent = self
            .snapshot()
            .get(self.current_group())
            .and_then(|item| item.parent);
        if let Some(parent) = parent {
            self.browse(parent);
        }
    }

    /// `show_browser_page`.
    pub fn browse(&self, group: Uuid) {
        if !self.is_live() || self.snapshot().get(group).is_none() {
            return;
        }
        self.start_lock_timer();
        self.discard_draft(None);
        let imp = self.imp();
        imp.current.set(Some(group));
        imp._split_view.set_show_content(false);
        self.set_search_active(false);
        self.refresh_list();
        self.update_headerbar();
        self.panel().scroll_to_top();
    }

    pub fn element_activated(&self, element: &Element) {
        self.start_lock_timer();
        if element.is_group() {
            if !element.cut() {
                self.browse(element.id());
            }
        } else if self.selection_mode() {
            element.set_selected(!element.selected());
        } else {
            self.open_element(element.id());
        }
    }

    /// Shows the page of a group or an entry.
    pub fn open_element(&self, id: Uuid) {
        if !self.is_live() || self.snapshot().get(id).is_none() {
            return;
        }
        self.start_lock_timer();
        self.imp()._split_view.set_show_content(true);
        if self.imp().open.get() == Some(id) {
            return;
        }
        self.discard_draft(Some(id));
        self.session().touch(id);
        self.present_page(id, false);
    }

    fn present_page(&self, id: Uuid, new: bool) {
        let imp = self.imp();
        let Some(is_group) = self.snapshot().get(id).map(|item| item.is_group) else {
            return;
        };
        imp.open.set(Some(id));
        imp.generation.set(imp.generation.get() + 1);
        self.panel().selection().set_selected_id(Some(id));
        let generation = imp.generation.get();
        let mut detail = self.session().detail(id);
        let weak = self.downgrade();
        self.spawn(async move {
            loop {
                let answer = detail.await;
                let Some(page) = weak.upgrade() else {
                    return;
                };
                if page.imp().generation.get() != generation || !page.is_live() {
                    return;
                }
                if page.session().has_pending_edits() {
                    // Something was typed into the old page meanwhile. The new
                    // one has to show it, or the next key would undo it.
                    detail = page.session().detail(id);
                    continue;
                }
                if page.snapshot().get(id).is_none() {
                    return;
                }
                let focus = page.focused_input(id);
                if is_group {
                    page.set_content(&GroupPage::new(&page, id));
                } else if let Some(detail) = &answer {
                    page.set_content(&EntryPage::new(&page, id, detail, new));
                }
                page.restore_focus(focus);
                return;
            }
        });
    }

    /// Which of the inputs of the page of `id` has the keyboard, and where in
    /// its text.
    fn focused_input(&self, id: Uuid) -> Option<(usize, i32)> {
        let page = self.imp()._split_view.content()?.child()?;
        let shown = page
            .downcast_ref::<EntryPage>()
            .map_or_else(|| page.downcast_ref::<GroupPage>()?.id(), EntryPage::id);
        if shown != Some(id) {
            return None;
        }
        let focus = self.root()?.focus()?;
        let at = inputs(&page).iter().position(|input| *input == focus)?;
        Some((at, cursor(&focus)))
    }

    /// Someone may be in the middle of a word when the page is replaced.
    fn restore_focus(&self, focus: Option<(usize, i32)>) {
        let (Some((at, position)), Some(page)) = (
            focus,
            self.imp()
                ._split_view
                .content()
                .and_then(|page| page.child()),
        ) else {
            return;
        };
        if inputs(&page)
            .iter()
            .any(|input| Some(input) == self.root().and_then(|root| root.focus()).as_ref())
        {
            return;
        }
        if let Some(input) = inputs(&page).into_iter().nth(at) {
            input.grab_focus();
            if let Some(text) = input.downcast_ref::<gtk::Text>() {
                text.set_position(position.min(i32::from(text.text_length())));
            } else if let Some(view) = input.downcast_ref::<gtk::TextView>() {
                let buffer = view.buffer();
                buffer.place_cursor(&buffer.iter_at_offset(position));
            }
        }
    }

    fn set_content(&self, child: &impl IsA<gtk::Widget>) {
        let page = adw::NavigationPage::new(child, "Edit");
        self.imp()._split_view.set_content(Some(&page));
    }

    /// Nothing is open anymore.
    fn close_page(&self) {
        let imp = self.imp();
        imp.open.set(None);
        imp.generation.set(imp.generation.get() + 1);
        imp._split_view.set_content(Some(&*imp._empty_page));
        imp._split_view.set_show_content(false);
        self.panel().selection().set_selected_id(None);
    }

    /// Reads the open entry again, after something other than its input fields
    /// changed it.
    pub fn reload_page(&self) {
        if let Some(open) = self.imp().open.get() {
            let new = self.imp().draft.get() == Some(open);
            self.present_page(open, new);
        }
    }

    fn open_neighbor(&self, step: i32) {
        let store = self.panel().store();
        let ids: Vec<Uuid> = (0..store.n_items())
            .filter_map(|i| store.item(i).and_downcast::<Element>())
            .map(|element| element.id())
            .collect();
        if ids.is_empty() {
            return;
        }
        let next = match self
            .open_id()
            .and_then(|open| ids.iter().position(|id| *id == open))
        {
            Some(at) => (at as i32 + step).rem_euclid(ids.len() as i32) as usize,
            None if step > 0 => 0,
            None => ids.len() - 1,
        };
        self.open_element(ids[next]);
    }

    /// `UnlockedDatabase.go_back`.
    fn go_back(&self) {
        if self.search_active() {
            self.set_search_active(false);
        } else if self.selection_mode() {
            self.set_selection_mode(false);
        } else if let Some(open) = self.open_id() {
            let parent = self.snapshot().get(open).and_then(|item| item.parent);
            self.close_page();
            self.browse(parent.unwrap_or_else(|| self.current_group()));
            // A new entry is the last one unless sorted otherwise, and looks
            // lost if the list shows its top.
            self.panel().reveal(open);
        } else {
            self.browse_parent();
        }
    }

    // New elements.

    fn leave_modes(&self) -> bool {
        if self.selection_mode() {
            return false;
        }
        self.set_search_active(false);
        true
    }

    fn add_entry(&self) {
        if !self.leave_modes() {
            return;
        }
        self.discard_draft(None);
        let group = self.current_group();
        let draft = self.session().add_draft(group);
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(id), Some(page)) = (draft.await, weak.upgrade()) else {
                return;
            };
            if page.is_live() {
                page.imp().draft.set(Some(id));
                page.imp()._split_view.set_show_content(true);
                page.present_page(id, true);
            }
        });
    }

    fn add_group(&self) {
        if !self.leave_modes() {
            return;
        }
        self.discard_draft(None);
        let parent = self.current_group();
        let added = self.edit(move |safe| safe.add_group(parent, "", None, ""));
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(id), Some(page)) = (added.await, weak.upgrade()) else {
                return;
            };
            page.open_element(id);
        });
    }

    /// Drops the new entry if it was left without anything entered.
    fn discard_draft(&self, unless: Option<Uuid>) {
        let imp = self.imp();
        let Some(draft) = imp.draft.get() else {
            return;
        };
        if unless == Some(draft) {
            return;
        }
        imp.draft.set(None);
        let done = self.session().discard_draft();
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(id), Some(page)) = (done.await, weak.upgrade()) else {
                return;
            };
            if page.is_live() && page.open_id() == Some(id) {
                page.close_page();
            }
        });
    }

    // Deleting.

    fn delete_open(&self) {
        let Some(open) = self.open_id() else {
            return;
        };
        let snapshot = self.snapshot();
        // From the recycle bin it goes for good, as in a selection.
        if snapshot.is_deleted(open) {
            let weak = self.downgrade();
            self.ask_to_delete_for_good(move || {
                if let Some(page) = weak.upgrade() {
                    if page.is_live() && page.open_id() == Some(open) {
                        page.delete_open_now(open);
                    }
                }
            });
        } else {
            self.delete_open_now(open);
        }
    }

    fn delete_open_now(&self, open: Uuid) {
        let snapshot = self.snapshot();
        let Some(parent) = snapshot.get(open).and_then(|item| item.parent) else {
            return;
        };
        self.imp().draft.set(None);
        self.delete_elements(vec![(open, parent)]);
        self.close_page();
        let back = if snapshot.is_inside(self.current_group(), open) {
            parent
        } else {
            self.current_group()
        };
        self.browse(back);
    }

    /// Recycles each, or deletes what is in the recycle bin already, and says
    /// so with a way back for the former.
    fn delete_elements(&self, elements: Vec<(Uuid, Uuid)>) {
        let done = self.edit(move |safe| {
            let mut recycled = Vec::new();
            for (id, parent) in elements {
                // Gone along with a group that was deleted before it.
                if safe.entry(id).is_none() && safe.group(id).is_none() {
                    continue;
                }
                if safe.trash(id)? == cipher_core::Trashed::Recycled {
                    recycled.push((id, parent));
                }
            }
            Ok(recycled)
        });
        let weak = self.downgrade();
        self.spawn(async move {
            if let (Some(recycled), Some(page)) = (done.await, weak.upgrade()) {
                page.deleted_notification(recycled);
            }
        });
    }

    fn deleted_notification(&self, elements: Vec<(Uuid, Uuid)>) {
        let Some(window) = self.window() else {
            return;
        };
        let imp = self.imp();
        if let Some(old) = imp.undo.take() {
            old.toast.dismiss();
        }
        let n = elements.len();
        if n == 0 {
            window.send_notification(&gettext("Deletion completed"));
            return;
        }
        let title = if n == 1 {
            gettext("Element deleted")
        } else {
            ngettext("{} Elements deleted", "{} Elements deleted", n as u32)
                .replace("{}", &n.to_string())
        };
        if let Some(window) = self.window() {
            window.record_notification(&title);
        }
        let toast = adw::Toast::new(&title);
        toast.set_button_label(Some(&gettext("Undo")));
        toast.set_action_name(Some("win.db.undo_delete"));
        imp.undo.replace(Some(UndoData {
            elements,
            toast: toast.clone(),
        }));
        window.imp().toast_overlay.add_toast(toast);
    }

    fn undo_delete(&self) {
        let Some(data) = self.imp().undo.take() else {
            return;
        };
        data.toast.dismiss();
        self.apply(move |safe| {
            // The other way around, so that a group is back before what was in
            // it.
            for (id, parent) in data.elements.into_iter().rev() {
                safe.move_to(id, parent)?;
            }
            Ok(())
        });
    }

    /// Removes an attribute, with a way back.
    pub fn delete_attribute(
        &self,
        entry: Uuid,
        key: String,
        value: zeroize::Zeroizing<String>,
        protected: bool,
    ) {
        let removed = key.clone();
        let done = self.edit(move |safe| safe.remove_attribute(entry, &removed));
        let weak = self.downgrade();
        self.spawn(async move {
            let (Some(_), Some(page)) = (done.await, weak.upgrade()) else {
                return;
            };
            let Some(window) = page.window() else {
                return;
            };
            window.record_notification(&gettext("Attribute deleted"));
            let toast = adw::Toast::new(&gettext("Attribute deleted"));
            toast.set_button_label(Some(&gettext("Undo")));
            toast.set_action_name(Some("win.db.undo_attribute_delete"));
            let old = page.imp().attribute_undo.replace(Some(AttributeUndoData {
                toast: toast.clone(),
                entry,
                key,
                value,
                protected,
            }));
            if let Some(old) = old {
                old.toast.dismiss();
            }
            window.imp().toast_overlay.add_toast(toast);
        });
    }

    fn undo_attribute_delete(&self) {
        let Some(data) = self.imp().attribute_undo.take() else {
            return;
        };
        data.toast.dismiss();
        let entry = data.entry;
        self.apply(move |safe| safe.set_attribute(entry, &data.key, &data.value, data.protected));
        if self.open_id() == Some(entry) {
            self.reload_page();
        }
    }

    fn duplicate_open(&self) {
        let Some(open) = self.open_id() else {
            return;
        };
        let Some(item) = self.snapshot().get(open).cloned() else {
            return;
        };
        if item.is_group {
            return;
        }
        // NOTE: cloned entry's name, as in Python.
        let title = format!("{} - {}", item.title, gettext("Clone"));
        self.apply(move |safe| safe.duplicate_entry(open, &title));
    }

    // Clipboard.

    pub fn send_to_clipboard(&self, text: &str, message: &str) {
        if let Some(window) = self.window() {
            self.start_lock_timer();
            copy_and_clear_later(&window, text, message, &window.imp().toast_overlay);
        }
    }

    pub fn copy_password(&self, id: Uuid) {
        let password = self.session().password(id);
        let weak = self.downgrade();
        self.spawn(async move {
            if let (Some(password), Some(page)) = (password.await, weak.upgrade()) {
                page.send_to_clipboard(&password, &gettext("Password copied"));
            }
        });
    }

    pub fn copy_otp(&self, id: Uuid, message: &'static str) {
        let code = self.session().otp_code(id);
        let weak = self.downgrade();
        self.spawn(async move {
            if let (Some(code), Some(page)) = (code.await, weak.upgrade()) {
                page.send_to_clipboard(&code, &gettext(message));
            }
        });
    }

    // Locking.

    /// Counts the inactivity time from now.
    pub fn start_lock_timer(&self) {
        let imp = self.imp();
        if let Some(id) = imp.lock_timer.take() {
            id.remove();
        }
        let minutes = config_manager::get_database_lock_timeout();
        if minutes <= 0 || !self.is_live() {
            return;
        }
        let weak = self.downgrade();
        let id =
            glib::timeout_add_local_once(Duration::from_secs(60 * minutes as u64), move || {
                if let Some(page) = weak.upgrade() {
                    page.imp().lock_timer.take();
                    page.lock_for_inactivity();
                }
            });
        imp.lock_timer.replace(Some(id));
    }

    pub(crate) fn lock_for_inactivity(&self) {
        let window = self.window();
        self.lock_safe();
        if let Some(window) = window {
            window.send_notification(&gettext("Safe locked due to inactivity"));
        }
    }

    fn setup_session_lock(&self, window: &Window) {
        let Some(app) = window.application() else {
            return;
        };
        let weak = self.downgrade();
        let handler = app.connect_screensaver_active_notify(move |app| {
            if let Some(page) = weak.upgrade() {
                if app.is_screensaver_active()
                    && page.is_live()
                    && config_manager::get_lock_on_session_lock()
                {
                    page.lock_for_inactivity();
                }
            }
        });
        self.imp()
            .handlers
            .borrow_mut()
            .push((app.upcast(), handler));
    }

    /// Saves, forgets the contents and shows the unlock page.
    pub fn lock_safe(&self) {
        if !self.is_live() {
            return;
        }
        let Some(window) = self.window() else {
            return;
        };
        // Dialogs show what is in the safe.
        for _attempt in 0..8 {
            let Some(dialog) = window.visible_dialog() else {
                break;
            };
            dialog.force_close();
        }
        let session = self.session();
        let path = session.path();
        let group = self.imp().current.get();
        // The worker discards an untouched new entry itself.
        self.imp().draft.set(None);
        self.shut_down();
        let locked = session.lock();
        self.imp().current.set(group);
        window.start_database_opening_routine(&path);
        window.imp().unlocked_db_bin.set_child(None::<&gtk::Widget>);
        let weak_window = window.downgrade();
        glib::spawn_future_local(async move {
            let outcome = locked.await;
            let (Some(outcome), Some(window)) = (outcome, weak_window.upgrade()) else {
                return;
            };
            let message = match outcome {
                ExitOutcome::NotSaved(problem) => {
                    log::error!("Could not save the safe on locking: {}", problem.kind);
                    sync::banner_text(&problem.kind)
                }
                // A state the Python application does not show.
                ExitOutcome::SetAside(name) => {
                    log::warn!("Unsaved changes were set aside in {name}");
                    gettext("The last changes could not be saved in the safe\u{2019}s file. They were set aside as {name} and are taken up again when the safe is unlocked with the same password.")
                        .replace("{name}", &name)
                }
                _ => return,
            };
            if window.view() == View::UnlockDatabase {
                window.show_banner(&message);
            }
        });
    }

    /// `download_website_icons`: an icon for every entry that has a URL and
    /// none of its own. Entries in the recycle bin are left out, so that their
    /// sites are not asked; Python asks them too.
    pub fn download_website_icons(&self) {
        let imp = self.imp();
        if imp.icon_download.borrow().is_some() {
            self.toast(&gettext("Website icons are already being downloaded"));
            return;
        }
        let snapshot = self.snapshot();
        let jobs: Vec<(Uuid, String)> = snapshot
            .entries()
            .filter(|item| !item.url.is_empty() && item.custom_icon.is_none())
            .filter(|item| !snapshot.is_deleted(item.id))
            .map(|item| (item.id, item.url.clone()))
            .collect();
        if jobs.is_empty() {
            self.toast(&gettext("Every entry with a URL already has an icon"));
            return;
        }
        let count = jobs.len() as u32;
        self.toast(
            &ngettext(
                "Downloading the icon for {count} entry…",
                "Downloading icons for {count} entries…",
                count,
            )
            .replace("{count}", &count.to_string()),
        );
        let cancel = Arc::new(AtomicBool::new(false));
        imp.icon_download.replace(Some(cancel.clone()));
        let mut results = crate::favicons::fetch_all(jobs, cancel);
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (mut found, mut missing) = (0u32, 0u32);
            while let Some(site) = results.next().await {
                let Some(page) = weak.upgrade().filter(UnlockedDatabase::is_live) else {
                    return;
                };
                let entries = site.entries.len() as u32;
                let Some(icon) = site.icon else {
                    missing += entries;
                    continue;
                };
                found += entries;
                let (ids, fetched) = (site.entries, site.url);
                let name = cipher_core::icon_name(&fetched);
                // Not through `edit`, which would put off locking.
                let set = page.session().edit(move |safe| {
                    for id in ids {
                        // It may have been given an icon or another address, or
                        // been deleted, meanwhile.
                        let wanted = safe.entry(id).is_some_and(|entry| {
                            entry.custom_icon().is_none()
                                && crate::favicons::still_wanted(
                                    entry.url().as_deref().map(String::as_str),
                                    &fetched,
                                )
                        });
                        if !wanted {
                            continue;
                        }
                        if let Err(err) = safe.set_custom_icon(id, &icon, name.as_deref()) {
                            log::warn!("Could not set an icon: {err}");
                        }
                    }
                });
                set.await;
                if let Some(entry) = page.entry_page() {
                    entry.refill_icons();
                }
            }
            let Some(page) = weak.upgrade().filter(UnlockedDatabase::is_live) else {
                return;
            };
            page.imp().icon_download.take();
            let message = if found > 0 {
                let mut message =
                    ngettext("Downloaded {found} icon", "Downloaded {found} icons", found)
                        .replace("{found}", &found.to_string());
                if missing > 0 {
                    message.push(' ');
                    message.push_str(
                        &ngettext(
                            "({missing} site had none)",
                            "({missing} sites had none)",
                            missing,
                        )
                        .replace("{missing}", &missing.to_string()),
                    );
                }
                page.auto_save();
                message
            } else {
                gettext("No icons found")
            };
            page.toast(&message);
        });
    }

    /// Takes the contents off screen and stops everything that was running.
    pub fn shut_down(&self) {
        let imp = self.imp();
        if imp.closed.replace(true) {
            return;
        }
        if let Some(id) = imp.lock_timer.take() {
            id.remove();
        }
        self.stop_sync();
        if let Some(cancel) = imp.icon_download.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        for (object, handler) in imp.handlers.take() {
            object.disconnect(handler);
        }
        if let Some(window) = self.window() {
            window.remove_action("db.search");
            if let Some(action) = window
                .lookup_action("db.save_dirty")
                .and_downcast::<gio::SimpleAction>()
            {
                action.set_enabled(false);
            }
        }
        imp._search_bar.set_key_capture_widget(None::<&gtk::Widget>);
        if let Some(undo) = imp.undo.take() {
            undo.toast.dismiss();
        }
        if let Some(undo) = imp.attribute_undo.take() {
            undo.toast.dismiss();
        }
        imp.open.set(None);
        imp.generation.set(imp.generation.get() + 1);
        if imp.panel.get().is_some() {
            self.panel().store().remove_all();
            imp._split_view.set_content(Some(&*imp._empty_page));
        }
        imp.elements.borrow_mut().clear();
        imp.selected.borrow_mut().clear();
        imp.cut.borrow_mut().clear();
    }
}

/// The widgets of a page that take text, in order.
fn inputs(page: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = page.first_child();
    while let Some(widget) = child {
        if widget.is::<gtk::Text>() || widget.is::<gtk::TextView>() {
            found.push(widget.clone());
        } else {
            found.extend(inputs(&widget));
        }
        child = widget.next_sibling();
    }
    found
}

fn cursor(input: &gtk::Widget) -> i32 {
    if let Some(text) = input.downcast_ref::<gtk::Text>() {
        return text.position();
    }
    input
        .downcast_ref::<gtk::TextView>()
        .map_or(0, |view| view.buffer().cursor_position())
}

impl UnlockedSafe for UnlockedDatabase {
    fn path(&self) -> PathBuf {
        self.session().path()
    }

    fn is_locked(&self) -> bool {
        self.session().is_locked()
    }

    fn is_dirty(&self) -> bool {
        self.session().is_dirty()
    }

    fn is_busy(&self) -> bool {
        self.session().is_busy()
    }

    fn when_idle(&self, done: Box<dyn FnOnce()>) {
        let idle = self.session().idle();
        glib::spawn_future_local(async move {
            idle.await;
            done();
        });
    }

    fn mark_clean(&self) {
        self.session().discard_on_exit();
    }

    fn auto_save(&self) {
        let session = self.session();
        if session.is_dirty() && !session.is_locked() && config_manager::get_save_automatically() {
            self.synchronize(false, Some(true), None);
        }
    }

    fn dispose(&self) {
        self.shut_down();
    }

    fn cleanup(&self) {
        crate::entry_page::remove_temporary_files();
    }

    fn start_lock_timer(&self) {
        UnlockedDatabase::start_lock_timer(self);
    }

    fn lock(&self) {
        self.lock_safe();
    }

    fn activate(&self, name: &str, param: Option<&glib::Variant>) {
        if !self.is_live() {
            return;
        }
        match name {
            "db.save" => self.save_action(),
            "db.save_dirty" => self.save_action(),
            "db.save_copy" => self.save_copy(),
            "db.merge" => self.merge_from_file(),
            "db.download_icons" => self.download_website_icons(),
            "db.add_entry" => self.add_entry(),
            "db.add_group" => self.add_group(),
            "db.settings" => self.show_settings(),
            "db.selection" => self.select_all(param.and_then(glib::Variant::str) == Some("all")),
            "db.undo_delete" => self.undo_delete(),
            "db.undo_attribute_delete" => self.undo_attribute_delete(),
            "element.delete" => self.delete_open(),
            "entry.duplicate" => self.duplicate_open(),
            "entry.references" => self.show_references(),
            "element.properties" => self.show_properties(),
            _ => log::warn!("Unknown action {name}"),
        }
    }

    fn go_back(&self) {
        UnlockedDatabase::go_back(self);
    }

    fn save(&self, asked: bool, on_done: Box<dyn FnOnce(bool)>) {
        if asked {
            self.put_back_with_next_save();
        }
        self.synchronize(false, Some(true), Some(on_done));
    }

    fn has_problem(&self) -> bool {
        let session = self.session();
        session.current_problem().is_some() || (session.is_locked() && session.is_dirty())
    }

    fn present_unsaved_dialog(&self, quitting: bool) {
        self.show_unsaved_dialog(quitting);
    }

    fn save_before_exit(&self) {
        self.session().save_before_exit_blocking();
    }

    fn save_before_exit_then(&self, on_done: Box<dyn FnOnce()>) {
        let saved = self.session().save_before_exit();
        glib::spawn_future_local(async move {
            saved.await;
            on_done();
        });
    }

    fn send_to_clipboard(&self, text: &str, message: &str, toast_overlay: &adw::ToastOverlay) {
        if let Some(window) = self.window() {
            self.start_lock_timer();
            copy_and_clear_later(&window, text, message, toast_overlay);
        }
    }

    fn session(&self) -> Option<SafeSession> {
        self.imp().session.get().cloned()
    }
}

impl UnlockedDatabase {
    /// The group shown when the safe was locked.
    pub fn remembered_group(&self) -> Option<Uuid> {
        self.imp().current.get()
    }

    fn show_settings(&self) {
        crate::widgets::database_settings_dialog::DatabaseSettingsDialog::new(self)
            .present(Some(self));
    }

    fn show_references(&self) {
        let Some(id) = self
            .open_id()
            .filter(|id| self.snapshot().get(*id).is_some_and(|item| !item.is_group))
        else {
            return;
        };
        crate::widgets::references_dialog::ReferencesDialog::new(self, id).present(Some(self));
    }

    fn show_properties(&self) {
        let id = self.open_id().unwrap_or_else(|| self.current_group());
        crate::widgets::properties_dialog::PropertiesDialog::new(self, id).present(Some(self));
    }
}
