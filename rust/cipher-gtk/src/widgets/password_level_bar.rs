// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/password_level_bar.py`.

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::password_generator::strength;

mod imp {
    use std::cell::{Cell, RefCell};

    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::PasswordLevelBar)]
    pub struct PasswordLevelBar {
        #[property(get, set = Self::set_password)]
        password: RefCell<String>,
        pub level_bar: gtk::LevelBar,
        /// Counts the passwords set, to drop a score that arrives too late.
        generation: Cell<u64>,
    }

    impl PasswordLevelBar {
        fn set_password(&self, password: String) {
            let generation = self.generation.get().wrapping_add(1);
            self.generation.set(generation);
            self.password.replace(password.clone());
            if password.is_empty() {
                self.level_bar.set_value(0.0);
                return;
            }
            // zxcvbn takes long enough to be kept off the main thread.
            let weak = self.obj().downgrade();
            glib::spawn_future_local(async move {
                let score = gio::spawn_blocking(move || strength(&password)).await;
                if let (Ok(score), Some(bar)) = (score, weak.upgrade()) {
                    let imp = bar.imp();
                    if imp.generation.get() == generation {
                        imp.level_bar.set_value(f64::from(score));
                    }
                }
            });
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PasswordLevelBar {
        const NAME: &'static str = "PasswordLevelBar";
        type Type = super::PasswordLevelBar;
        type ParentType = adw::Bin;
    }

    #[glib::derived_properties]
    impl ObjectImpl for PasswordLevelBar {
        fn constructed(&self) {
            self.parent_constructed();
            let bar = &self.level_bar;
            bar.update_property(&[gtk::accessible::Property::Label(&gettext(
                "Password Strength",
            ))]);
            bar.set_max_value(4.0);
            bar.set_mode(gtk::LevelBarMode::Discrete);
            // Values in discrete mode are rounded instead of floored.
            bar.add_offset_value("insecure", 0.49);
            bar.add_offset_value("weak", 1.49);
            bar.add_offset_value("medium", 2.49);
            bar.add_offset_value("strong", 3.49);
            bar.add_offset_value("secure", 4.0);
            self.obj().set_child(Some(bar));
        }
    }
    impl WidgetImpl for PasswordLevelBar {}
    impl BinImpl for PasswordLevelBar {}
}

glib::wrapper! {
    pub struct PasswordLevelBar(ObjectSubclass<imp::PasswordLevelBar>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl PasswordLevelBar {
    pub fn value(&self) -> f64 {
        self.imp().level_bar.value()
    }
}
