// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/provider/yubikey_provider.py`: the YubiKey row of the unlock page,
//! the create page and the safe settings. Keys are listed and asked on other
//! threads.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use gettextrs::gettext;
use gtk::subclass::prelude::*;
use gtk::{gio, glib};

use super::key::{TokenKey, Waiting};
use crate::config_manager;
use crate::safe::KeyChange;

/// The provider's name in the saved configuration, as in Python.
pub const CONFIG_NAME: &str = "YubiKeyProvider";

mod imp {
    use std::cell::{Cell, RefCell};
    use std::marker::PhantomData;

    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::YubiKeyInfo)]
    pub struct YubiKeyInfo {
        #[property(get, set, construct_only)]
        description: RefCell<String>,
        // The Python class declares these two as strings but stores integers.
        #[property(get, set, construct_only)]
        serial: Cell<u32>,
        #[property(get, set, construct_only)]
        slot: Cell<u32>,
        #[property(name = "label", get = Self::label)]
        label: PhantomData<String>,
    }

    impl YubiKeyInfo {
        fn label(&self) -> String {
            let description = self.description.borrow();
            if description.is_empty() {
                return gettext("No Key");
            }
            // An entry that stands for a choice and not for a key.
            if self.slot.get() == 0 {
                return description.clone();
            }
            gettext("{description} [{serial}] - Slot {slot}")
                .replace("{serial}", &self.serial.get().to_string())
                .replace("{slot}", &self.slot.get().to_string())
                // Last, so that braces in a description stay.
                .replace("{description}", &description)
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for YubiKeyInfo {
        const NAME: &'static str = "YubiKeyInfo";
        type Type = super::YubiKeyInfo;
    }

    #[glib::derived_properties]
    impl ObjectImpl for YubiKeyInfo {}
}

glib::wrapper! {
    pub struct YubiKeyInfo(ObjectSubclass<imp::YubiKeyInfo>);
}

impl YubiKeyInfo {
    pub fn new(description: &str, serial: u32, slot: u32) -> Self {
        glib::Object::builder()
            .property("description", description)
            .property("serial", serial)
            .property("slot", slot)
            .build()
    }
}

#[derive(Default)]
struct State {
    /// The safe uses a YubiKey already.
    has_current: bool,
    /// The serial and slot this safe was opened with last.
    preferred: Option<(u32, u32)>,
    listing: bool,
    found: Vec<YubiKeyInfo>,
}

struct Parts {
    row: adw::ComboRow,
    state: RefCell<State>,
}

#[derive(Clone)]
pub struct YubiKeyRow(Rc<Parts>);

impl YubiKeyRow {
    fn new(subtitle: Option<&str>) -> Self {
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, item| {
            if let Some(item) = item.downcast_ref::<gtk::ListItem>() {
                item.set_child(Some(&gtk::Label::builder().xalign(0.0).build()));
            }
        });
        factory.connect_bind(|_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let label = item.child().and_downcast::<gtk::Label>();
            let info = item.item().and_downcast::<YubiKeyInfo>();
            if let (Some(label), Some(info)) = (label, info) {
                label.set_label(&info.label());
            }
        });
        let row = adw::ComboRow::builder()
            .title(gettext("YubiKey"))
            .factory(&factory)
            // Shown once there is something to choose.
            .visible(false)
            .build();
        if let Some(subtitle) = subtitle {
            row.set_subtitle(&gettext(subtitle));
        }
        let refresh = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .tooltip_text(gettext("Select YubiKey slot"))
            .valign(gtk::Align::Center)
            .build();
        refresh.add_css_class("flat");
        row.add_suffix(&refresh);
        let this = Self(Rc::new(Parts {
            row,
            state: RefCell::default(),
        }));
        this.fill();
        let weak = Rc::downgrade(&this.0);
        refresh.connect_clicked(move |_| {
            if let Some(parts) = weak.upgrade() {
                YubiKeyRow(parts).refresh(true);
            }
        });
        this
    }

    /// The unlock page's row, which remembers the key and slot of `safe`.
    pub fn for_unlocking(safe: Option<&Path>) -> Self {
        let this = Self::new(Some("Select key"));
        let preferred = safe
            .and_then(|safe| config_manager::get_provider_config(safe, CONFIG_NAME))
            .and_then(|config| {
                let number = |name: &str| u32::try_from(config.get(name)?.as_u64()?).ok();
                Some((number("serial")?, number("slot")?))
            });
        if preferred.is_some() {
            // The safe needs one, so say where it goes.
            this.0.row.set_visible(true);
            this.0.state.borrow_mut().preferred = preferred;
        }
        this.refresh(false);
        this
    }

    /// The row of the create page and of the safe settings.
    pub fn for_creating() -> Self {
        let this = Self::new(None);
        this.refresh(false);
        this
    }

    pub fn widget(&self) -> &adw::ComboRow {
        &self.0.row
    }

    /// Says whether the safe being changed uses a YubiKey.
    pub fn set_current(&self, has_token: bool) {
        self.0.state.borrow_mut().has_current = has_token;
        if has_token {
            self.0.row.set_visible(true);
        }
        self.fill();
        self.0.row.set_selected(0);
    }

    fn fill(&self) {
        let selected = self.selected().map(|info| (info.serial(), info.slot()));
        let model = gio::ListStore::new::<YubiKeyInfo>();
        let position;
        {
            let state = self.0.state.borrow();
            if state.has_current {
                model.append(&YubiKeyInfo::new(&gettext("Keep the YubiKey in Use"), 0, 0));
                model.append(&YubiKeyInfo::new(&gettext("Remove the YubiKey"), 0, 0));
            } else {
                model.append(&YubiKeyInfo::new("", 0, 0));
            }
            let first = model.n_items();
            model.extend_from_slice(&state.found);
            position = selected.or(state.preferred).and_then(|wanted| {
                state
                    .found
                    .iter()
                    .position(|info| (info.serial(), info.slot()) == wanted)
                    .map(|index| first + index as u32)
            });
        }
        self.0.row.set_model(Some(&model));
        self.0.row.set_selected(position.unwrap_or(0));
    }

    /// Look for keys. With `choose_last` the last one found is chosen, as the
    /// refresh button does.
    pub fn refresh(&self, choose_last: bool) {
        if std::mem::replace(&mut self.0.state.borrow_mut().listing, true) {
            return;
        }
        let keys = super::yubikeys();
        let this = self.clone();
        glib::spawn_future_local(async move {
            let found = gio::spawn_blocking(move || keys.list())
                .await
                .unwrap_or_default();
            let infos: Vec<YubiKeyInfo> = found
                .iter()
                .flat_map(|key| {
                    key.slots.iter().map(|&slot| {
                        YubiKeyInfo::new(&key.description, key.serial, u32::from(slot))
                    })
                })
                .collect();
            let any = !infos.is_empty();
            {
                let mut state = this.0.state.borrow_mut();
                state.found = infos;
                state.listing = false;
            }
            this.fill();
            if any {
                this.0.row.set_visible(true);
                if choose_last {
                    if let Some(model) = this.0.row.model() {
                        this.0.row.set_selected(model.n_items() - 1);
                    }
                }
            }
        });
    }

    /// The key and slot the safe was opened with last are not there, and
    /// nothing else was chosen.
    pub fn missing(&self) -> bool {
        if self.selected().is_some() {
            return false;
        }
        let state = self.0.state.borrow();
        state.preferred.is_some_and(|wanted| {
            !state
                .found
                .iter()
                .any(|info| (info.serial(), info.slot()) == wanted)
        })
    }

    /// The key and slot chosen.
    pub fn selected(&self) -> Option<YubiKeyInfo> {
        self.0
            .row
            .selected_item()
            .and_downcast::<YubiKeyInfo>()
            .filter(|info| info.slot() != 0)
    }

    /// Waits for keys that are being looked for.
    pub async fn settled(&self) {
        while self.0.state.borrow().listing {
            glib::timeout_future(std::time::Duration::from_millis(20)).await;
        }
    }

    pub fn token(&self) -> Option<Arc<TokenKey>> {
        let info = self.selected()?;
        let slot = u8::try_from(info.slot()).ok()?;
        Some(TokenKey::new(
            super::yubikeys(),
            info.serial(),
            slot,
            Some(self.waiting()),
        ))
    }

    /// Says "Touch YubiKey" while the key is asked.
    fn waiting(&self) -> Waiting {
        let weak = glib::SendWeakRef::from(self.0.row.downgrade());
        Arc::new(move |waiting| {
            let weak = weak.clone();
            // Never on this thread, as `MainContext::invoke` may.
            glib::timeout_add_once(std::time::Duration::ZERO, move || {
                if let Some(row) = weak.upgrade() {
                    super::rows::show_touch(&row, waiting);
                }
            });
        })
    }

    /// What the row asks for in the safe settings.
    pub fn change(&self) -> KeyChange<Arc<TokenKey>> {
        if let Some(token) = self.token() {
            return KeyChange::Set(token);
        }
        let remove = self.0.state.borrow().has_current && self.0.row.selected() == 1;
        if remove {
            KeyChange::Remove
        } else {
            KeyChange::Keep
        }
    }

    pub fn clear(&self) {
        self.0.row.set_selected(0);
    }
}
