// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/recent_manager.py`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::{Rc, Weak};

use adw::prelude::*;
use gtk::gio;

use crate::config_manager;

const MAX_RECENT_ITEMS: usize = 10;

type Callback = Rc<dyn Fn()>;

struct Inner {
    settings: gio::Settings,
    /// Oldest first.
    recents: RefCell<VecDeque<gio::File>>,
    changed: RefCell<Vec<Callback>>,
}

impl Inner {
    fn load(&self) {
        let uris = self.settings.strv(config_manager::LAST_OPENED_LIST);
        let skip = uris.len().saturating_sub(MAX_RECENT_ITEMS);
        let items = uris.iter().skip(skip).map(|uri| gio::File::for_uri(uri));
        self.recents.replace(items.collect());
    }

    fn save(&self) {
        // Collected first: writing reloads the list before returning.
        let uris: Vec<String> = self
            .recents
            .borrow()
            .iter()
            .map(|f| f.uri().into())
            .collect();
        let uris: Vec<&str> = uris.iter().map(String::as_str).collect();
        if let Err(err) = self
            .settings
            .set_strv(config_manager::LAST_OPENED_LIST, uris.as_slice())
        {
            log::warn!("Could not save the recent files: {err}");
        }
    }

    fn emit(&self) {
        let callbacks = self.changed.borrow().clone();
        for callback in callbacks {
            callback();
        }
    }
}

/// The recently opened safes. Clones share their state.
#[derive(Clone)]
pub struct RecentManager(Rc<Inner>);

impl Default for RecentManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RecentManager {
    pub fn new() -> Self {
        let inner = Rc::new(Inner {
            settings: config_manager::new_settings(),
            recents: RefCell::default(),
            changed: RefCell::default(),
        });
        // Connected before the first read, which is what arms the signal.
        let weak: Weak<Inner> = Rc::downgrade(&inner);
        inner
            .settings
            .connect_changed(Some(config_manager::LAST_OPENED_LIST), move |_, _| {
                if let Some(inner) = weak.upgrade() {
                    inner.load();
                    inner.emit();
                }
            });
        inner.load();
        Self(inner)
    }

    /// Calls `callback` whenever the list changes.
    pub fn connect_changed(&self, callback: impl Fn() + 'static) {
        self.0.changed.borrow_mut().push(Rc::new(callback));
    }

    /// Oldest first.
    pub fn items(&self) -> Vec<gio::File> {
        self.0.recents.borrow().iter().cloned().collect()
    }

    /// Puts `item` at the newest end.
    pub fn add_item(&self, item: &gio::File) {
        {
            let mut recents = self.0.recents.borrow_mut();
            let uri = item.uri();
            let item = match recents.iter().position(|f| f.uri() == uri) {
                Some(position) if position + 1 == recents.len() => return,
                Some(position) => recents.remove(position).unwrap_or_else(|| item.clone()),
                None => item.clone(),
            };
            recents.push_back(item);
            while recents.len() > MAX_RECENT_ITEMS {
                recents.pop_front();
            }
        }
        self.0.save();
        self.0.emit();
    }

    pub fn is_empty(&self) -> bool {
        self.0.recents.borrow().is_empty()
    }

    pub fn purge_items(&self) {
        if self.is_empty() {
            return;
        }
        self.0.recents.borrow_mut().clear();
        self.0.save();
        self.0.emit();
    }
}
