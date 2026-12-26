// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/password_generator_popover.py`.

use std::sync::OnceLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;
use gtk::glib::subclass::Signal;

use crate::config_manager;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/password_generator_popover.ui")]
    pub struct PasswordGeneratorPopover {
        #[template_child]
        pub _digit_spin_row: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub _generate_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _high_letter_toggle_btn: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub _low_letter_toggle_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub _number_toggle_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub _separator_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub _special_toggle_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub _stack: TemplateChild<adw::ViewStack>,
        #[template_child]
        pub _words_spin_row: TemplateChild<adw::SpinRow>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PasswordGeneratorPopover {
        const NAME: &'static str = "PasswordGeneratorPopover";
        type Type = super::PasswordGeneratorPopover;
        type ParentType = gtk::Popover;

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
    impl PasswordGeneratorPopover {
        #[template_callback]
        fn _on_generate_button_clicked(
            _emitter: &gtk::Button,
            page: &super::PasswordGeneratorPopover,
        ) {
            crate::record_call(page, "_on_generate_button_clicked");
            page.generate();
        }
    }

    impl ObjectImpl for PasswordGeneratorPopover {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().load_options();
        }

        fn signals() -> &'static [Signal] {
            static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| {
                vec![Signal::builder("generated")
                    .param_types([String::static_type()])
                    .build()]
            })
        }
    }
    impl WidgetImpl for PasswordGeneratorPopover {}
    impl PopoverImpl for PasswordGeneratorPopover {}
}

glib::wrapper! {
    pub struct PasswordGeneratorPopover(ObjectSubclass<imp::PasswordGeneratorPopover>)
        @extends gtk::Popover, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native, gtk::ShortcutManager;
}

impl Default for PasswordGeneratorPopover {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl PasswordGeneratorPopover {
    fn load_options(&self) {
        let imp = self.imp();
        imp._low_letter_toggle_button
            .set_active(config_manager::get_generator_use_lowercase());
        imp._high_letter_toggle_btn
            .set_active(config_manager::get_generator_use_uppercase());
        imp._number_toggle_button
            .set_active(config_manager::get_generator_use_numbers());
        imp._special_toggle_button
            .set_active(config_manager::get_generator_use_symbols());
        imp._digit_spin_row
            .set_value(f64::from(config_manager::get_generator_length()));
        imp._separator_entry
            .set_text(&config_manager::get_generator_separator());
        if let Some(delegate) = imp._separator_entry.delegate().and_downcast::<gtk::Text>() {
            delegate.set_max_length(1);
        }
        imp._words_spin_row
            .set_value(f64::from(config_manager::get_generator_words()));

        for button in [
            &imp._low_letter_toggle_button,
            &imp._high_letter_toggle_btn,
            &imp._number_toggle_button,
            &imp._special_toggle_button,
        ] {
            let weak = self.downgrade();
            button.connect_toggled(move |_| {
                if let Some(popover) = weak.upgrade() {
                    popover.set_tooltips();
                }
            });
        }
        self.set_tooltips();
    }

    fn set_tooltips(&self) {
        let imp = self.imp();
        let set = |button: &gtk::ToggleButton, include: &str, exclude: &str| {
            let text = if button.is_active() { include } else { exclude };
            button.set_tooltip_text(Some(&gettext(text)));
        };
        set(
            &imp._low_letter_toggle_button,
            "Include Lowercase",
            "Exclude Lowercase",
        );
        set(
            &imp._high_letter_toggle_btn,
            "Include Uppercase",
            "Exclude Uppercase",
        );
        set(
            &imp._number_toggle_button,
            "Include Numbers",
            "Exclude Numbers",
        );
        set(
            &imp._special_toggle_button,
            "Include Symbols",
            "Exclude Symbols",
        );
    }

    /// What the Generate button does: emits `generated` with a password or a
    /// passphrase, depending on the page shown.
    fn generate(&self) {
        let imp = self.imp();
        let text = if imp._stack.visible_child_name().as_deref() == Some("password") {
            crate::password_generator::generate(
                imp._digit_spin_row.value() as usize,
                imp._high_letter_toggle_btn.is_active(),
                imp._low_letter_toggle_button.is_active(),
                imp._number_toggle_button.is_active(),
                imp._special_toggle_button.is_active(),
            )
        } else {
            crate::passphrase_generator::generate(
                &crate::word_list(),
                imp._words_spin_row.value() as usize,
                &imp._separator_entry.text(),
            )
        };
        self.emit_by_name::<()>("generated", &[&text]);
    }

    pub fn connect_generated(&self, callback: impl Fn(&str) + 'static) {
        self.connect_local("generated", false, move |values| {
            if let Some(Ok(text)) = values.get(1).map(|v| v.get::<String>()) {
                callback(&text);
            }
            None
        });
    }
}
