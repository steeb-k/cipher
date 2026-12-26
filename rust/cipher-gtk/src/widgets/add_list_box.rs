// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/add_list_box.py`: a boxed list that ends in an "add" row.

use std::sync::OnceLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib::subclass::Signal;
use gtk::{gio, glib};

mod imp {
    use std::cell::Cell;
    use std::marker::PhantomData;

    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::AddListBox)]
    pub struct AddListBox {
        #[property(name = "label", get = Self::label, set = Self::set_label)]
        label: PhantomData<String>,
        #[property(name = "action-name", get = Self::action_name, set = Self::set_action_name)]
        action_name: PhantomData<String>,
        pub list: gtk::ListBox,
        pub add_row: adw::ButtonRow,
        /// Rows in front of the add row.
        pub n_items: Cell<u32>,
    }

    impl AddListBox {
        fn label(&self) -> String {
            self.add_row.title().to_string()
        }

        fn set_label(&self, label: &str) {
            self.add_row.set_title(label);
        }

        fn action_name(&self) -> String {
            self.add_row
                .action_name()
                .map(Into::into)
                .unwrap_or_default()
        }

        fn set_action_name(&self, name: &str) {
            self.add_row.set_action_name(Some(name));
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AddListBox {
        const NAME: &'static str = "AddListBox";
        type Type = super::AddListBox;
        type ParentType = adw::Bin;
    }

    #[glib::derived_properties]
    impl ObjectImpl for AddListBox {
        fn signals() -> &'static [Signal] {
            static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| {
                vec![Signal::builder("row-activated")
                    .param_types([gtk::ListBoxRow::static_type()])
                    .build()]
            })
        }

        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            self.list.set_selection_mode(gtk::SelectionMode::None);
            self.list.add_css_class("boxed-list");
            self.add_row.set_start_icon_name(Some("list-add-symbolic"));
            self.add_row.set_use_underline(true);
            self.list.append(&self.add_row);
            obj.set_child(Some(&self.list));

            let weak = obj.downgrade();
            self.list.connect_row_activated(move |_, row| {
                if let Some(obj) = weak.upgrade() {
                    obj.emit_by_name::<()>("row-activated", &[row]);
                }
            });
        }
    }
    impl WidgetImpl for AddListBox {}
    impl BinImpl for AddListBox {}
}

glib::wrapper! {
    pub struct AddListBox(ObjectSubclass<imp::AddListBox>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl AddListBox {
    pub fn append(&self, row: &impl IsA<gtk::Widget>) {
        let imp = self.imp();
        self.insert(imp.n_items.get(), row);
    }

    fn insert(&self, position: u32, row: &impl IsA<gtk::Widget>) {
        let imp = self.imp();
        imp.list.insert(row, position as i32);
        imp.n_items.set(imp.n_items.get() + 1);
    }

    pub fn remove(&self, row: &impl IsA<gtk::Widget>) {
        let imp = self.imp();
        if row.parent().as_ref() != Some(imp.list.upcast_ref()) {
            return;
        }
        imp.list.remove(row);
        imp.n_items.set(imp.n_items.get() - 1);
    }

    /// Keeps one row per item of `model` in front of the add row.
    pub fn set_model(
        &self,
        model: &impl IsA<gio::ListModel>,
        factory: impl Fn(&glib::Object) -> gtk::Widget + 'static,
    ) {
        let weak = self.downgrade();
        let update = move |model: &gio::ListModel, position: u32, removed: u32, added: u32| {
            let Some(list_box) = weak.upgrade() else {
                return;
            };
            for _ in 0..removed {
                if let Some(row) = list_box.imp().list.row_at_index(position as i32) {
                    list_box.remove(&row);
                }
            }
            for index in position..position + added {
                if let Some(item) = model.item(index) {
                    list_box.insert(index, &factory(&item));
                }
            }
        };
        let model = model.upcast_ref::<gio::ListModel>();
        update(model, 0, 0, model.n_items());
        model.connect_items_changed(update);
    }

    pub fn n_items(&self) -> u32 {
        self.imp().n_items.get()
    }
}
