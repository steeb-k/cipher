// SPDX-License-Identifier: GPL-3.0-only
//! Selection mode (`selection_manager.py`).

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::Uuid;
use gettextrs::{gettext, ngettext};

use super::UnlockedDatabase;
use crate::element::Element;

impl UnlockedDatabase {
    pub(super) fn on_selection_mode_changed(&self) {
        if !self.is_live() {
            return;
        }
        let imp = self.imp();
        let active = self.selection_mode();
        imp._selection_mode_action_bar.set_revealed(active);
        if active {
            imp.headerbar_stack
                .set_visible_child(&*imp._selection_mode_headerbar);
        } else {
            if let Some(headerbar) = imp.headerbar.get() {
                imp.headerbar_stack.set_visible_child(headerbar);
            }
            self.clear_selection();
        }
        let elements: Vec<Element> = imp.elements.borrow().values().cloned().collect();
        for element in elements {
            element.set_selection_mode(active);
        }
        self.update_selection();
    }

    /// A right click on a row.
    pub fn secondary_press(&self, element: &Element) {
        self.start_lock_timer();
        if self.selection_mode() {
            element.set_selected(!element.selected());
        } else {
            self.set_selection_mode(true);
            element.set_selected(true);
        }
    }

    /// A long press on a row, on a touch screen.
    pub fn long_press(&self, element: &Element) {
        self.set_selection_mode(true);
        element.set_selected(!element.selected());
    }

    pub(super) fn on_element_selected(&self, element: &Element) {
        self.start_lock_timer();
        let id = element.id();
        {
            let mut selected = self.imp().selected.borrow_mut();
            selected.retain(|other| *other != id);
            if element.selected() {
                selected.push(id);
            }
        }
        self.update_selection();
    }

    pub(super) fn update_selection(&self) {
        let imp = self.imp();
        let n = imp.selected.borrow().len();
        let cutting = !imp.cut.borrow().is_empty();
        imp._selection_mode_title.set_title(&if n == 0 {
            gettext("Select Items")
        } else {
            ngettext("{} Selected", "{} Selected", n as u32).replace("{}", &n.to_string())
        });
        imp._clear_selection_button.set_sensitive(n > 0 || cutting);
        imp._delete_selection_button
            .set_sensitive(n > 0 && !cutting);
        imp._cut_selection_button.set_sensitive(n > 0);
        let button = if cutting {
            &imp._paste_selection_button
        } else {
            &imp._cut_selection_button
        };
        imp._cut_paste_button_stack.set_visible_child(&**button);
    }

    pub(super) fn clear_selection(&self) {
        let imp = self.imp();
        imp.cut.borrow_mut().clear();
        let elements: Vec<Element> = imp.elements.borrow().values().cloned().collect();
        for element in elements {
            element.set_cut(false);
            element.set_selected(false);
        }
        imp.selected.borrow_mut().clear();
        self.update_selection();
    }

    /// Selects everything listed, or nothing.
    pub(super) fn select_all(&self, all: bool) {
        if !self.selection_mode() {
            return;
        }
        let store = self.panel().store();
        let listed: Vec<Element> = (0..store.n_items())
            .filter_map(|i| store.item(i).and_downcast())
            .collect();
        for element in listed {
            element.set_selected(all);
        }
    }

    /// Goes up until the group that is shown is none of `ids` and inside none
    /// of them. Whether it had to.
    fn leave_groups(&self, ids: &[Uuid]) -> bool {
        let snapshot = self.snapshot();
        let mut group = self.current_group();
        let mut left = false;
        while ids.iter().any(|id| snapshot.is_inside(group, *id)) {
            let Some(parent) = snapshot.get(group).and_then(|item| item.parent) else {
                break;
            };
            group = parent;
            left = true;
        }
        if left {
            self.browse(group);
        }
        left
    }

    pub(super) fn delete_selection(&self) {
        if !self.is_live() {
            return;
        }
        let snapshot = self.snapshot();
        let selected = self.imp().selected.borrow().clone();
        let permanent = |id: Uuid| {
            snapshot
                .recycle_bin
                .is_some_and(|bin| snapshot.is_inside(id, bin))
        };
        // Anything that goes for good is asked about, on its own too. Python
        // asks only about a mix, and does not look below the bin's own items.
        let for_good = selected.iter().any(|id| permanent(*id));

        // Entries first, so that each is recycled on its own, as in Python.
        let mut elements: Vec<(Uuid, Uuid, bool)> = selected
            .iter()
            .filter_map(|id| {
                let item = snapshot.get(*id)?;
                Some((*id, item.parent?, item.is_group))
            })
            .collect();
        elements.sort_by_key(|(_, _, is_group)| *is_group);
        let elements: Vec<(Uuid, Uuid)> = elements.iter().map(|(a, b, _)| (*a, *b)).collect();

        let weak = self.downgrade();
        let delete = move || {
            let Some(page) = weak.upgrade() else {
                return;
            };
            if page.open_id().is_some_and(|open| {
                elements
                    .iter()
                    .any(|(id, _)| page.snapshot().is_inside(open, *id))
            }) {
                page.close_page();
            }
            // A group that holds the one being looked at is left first.
            let ids: Vec<Uuid> = elements.iter().map(|(id, _)| *id).collect();
            page.leave_groups(&ids);
            page.delete_elements(elements.clone());
            page.clear_selection();
        };
        if !for_good {
            delete();
            return;
        }
        self.ask_to_delete_for_good(delete);
    }

    /// Runs `delete` once the user agrees that there is no way back.
    pub(super) fn ask_to_delete_for_good(&self, delete: impl Fn() + 'static) {
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Warning")),
            Some(&gettext(
                "You are deleting elements in the trash bin, these deletions cannot be undone.",
            )),
        );
        dialog.add_response("cancel", &gettext("_Cancel"));
        dialog.add_response("delete", &gettext("_Delete"));
        dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.connect_response(Some("delete"), move |_, _| delete());
        dialog.present(Some(self));
    }

    pub(super) fn cut_selection(&self) {
        let imp = self.imp();
        let selected = imp.selected.borrow().clone();
        for id in &selected {
            if let Some(element) = self.element(*id) {
                element.set_cut(true);
            }
        }
        imp.cut.replace(selected);
        self.update_selection();
    }

    pub(super) fn paste_selection(&self) {
        if !self.is_live() {
            return;
        }
        let cut = self.imp().cut.borrow().clone();
        // Nothing moves into itself. Going up leaves it all cut, as neither the
        // group above nor any other is what was asked for.
        if self.leave_groups(&cut) {
            self.toast(&gettext(
                "A group cannot be moved into itself. Open another group and paste there.",
            ));
            return;
        }
        let destination = self.current_group();
        let done = self.edit(move |safe| {
            for id in cut {
                // Deleted elsewhere since it was cut.
                if safe.entry(id).is_none() && safe.group(id).is_none() {
                    continue;
                }
                safe.move_to(id, destination)?;
            }
            Ok(())
        });
        let weak = self.downgrade();
        self.spawn(async move {
            if let (Some(()), Some(page)) = (done.await, weak.upgrade()) {
                page.toast(&gettext("Move completed"));
            }
        });
        self.clear_selection();
    }
}
