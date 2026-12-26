// SPDX-License-Identifier: GPL-3.0-only
//! YubiKey rows of `gsecrets/provider/yubikey_provider.py`, with the list item
//! type and factory. No USB device is queried.

use adw::prelude::*;
use gettextrs::gettext;
use gtk::subclass::prelude::*;
use gtk::{gio, glib};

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

/// A combo row listing `keys` behind a "No Key" entry.
fn row(keys: &[YubiKeyInfo]) -> adw::ComboRow {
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

    let model = gio::ListStore::new::<YubiKeyInfo>();
    model.append(&YubiKeyInfo::new("", 0, 0));
    model.extend_from_slice(keys);

    let row = adw::ComboRow::builder()
        .title(gettext("YubiKey"))
        .factory(&factory)
        .model(&model)
        .build();
    let refresh = gtk::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text(gettext("Select YubiKey slot"))
        .valign(gtk::Align::Center)
        .build();
    refresh.add_css_class("flat");
    row.add_suffix(&refresh);
    row
}

pub fn unlock_row(keys: &[YubiKeyInfo]) -> adw::ComboRow {
    let row = row(keys);
    row.set_subtitle(&gettext("Select key"));
    // As in Python, "No Key" stays selected until the saved provider
    // configuration names a key. Only the refresh button selects the last one.
    row.set_selected(0);
    row
}

pub fn create_row(keys: &[YubiKeyInfo]) -> adw::ComboRow {
    row(keys)
}
