// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/provider/base_provider.py`: the two signals that the pages listen
//! to. The provider interface itself belongs with the key handling.

use std::sync::OnceLock;

use gtk::glib;
use gtk::glib::subclass::prelude::*;
use gtk::glib::subclass::Signal;
use gtk::prelude::*;

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct BaseProvider;

    #[glib::object_subclass]
    impl ObjectSubclass for BaseProvider {
        const NAME: &'static str = "BaseProvider";
        type Type = super::BaseProvider;
    }

    impl ObjectImpl for BaseProvider {
        fn signals() -> &'static [Signal] {
            static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| {
                vec![
                    Signal::builder("show-message")
                        .param_types([String::static_type()])
                        .build(),
                    Signal::builder("hide-message").build(),
                ]
            })
        }
    }
}

glib::wrapper! {
    pub struct BaseProvider(ObjectSubclass<imp::BaseProvider>);
}
