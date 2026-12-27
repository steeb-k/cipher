// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/color_widget.py` and `gsecrets/icon_color.py`.

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::config_manager;

// (style class in data/style.css, msgid of the tooltip), in the order of the
// Python enums. For icon colors the style class is also the setting's nick.
const ENTRY_COLORS: [(&str, &str); 8] = [
    ("white", "White"),
    ("blue", "Blue"),
    ("green", "Green"),
    ("yellow", "Yellow"),
    ("orange", "Orange"),
    ("red", "Red"),
    ("purple", "Purple"),
    ("brown", "Brown"),
];

/// The style class of an entry's color.
pub fn css_class(color: cipher_core::Color) -> &'static str {
    use cipher_core::Color;
    match color {
        Color::None => "white",
        Color::Blue => "blue",
        Color::Green => "green",
        Color::Yellow => "yellow",
        Color::Orange => "orange",
        Color::Red => "red",
        Color::Purple => "purple",
        Color::Brown => "brown",
    }
}

const ICON_COLORS: [(&str, &str); 9] = [
    ("pink", "Pink"),
    ("blue", "Blue"),
    ("green", "Green"),
    ("yellow", "Yellow"),
    ("orange", "Orange"),
    ("red", "Red"),
    ("purple", "Purple"),
    ("brown", "Brown"),
    ("monochrome", "Monochrome"),
];

mod imp {
    use super::*;

    #[derive(Default, glib::Properties, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/color_button.ui")]
    #[properties(wrapper_type = super::ColorButton)]
    pub struct ColorButton {
        #[property(name = "is-selected", get, set = Self::set_is_selected)]
        pub is_selected: std::cell::Cell<bool>,
        #[template_child]
        pub _button: TemplateChild<gtk::Button>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ColorButton {
        const NAME: &'static str = "ColorButton";
        type Type = super::ColorButton;
        type ParentType = gtk::FlowBoxChild;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ColorButton {
        fn set_is_selected(&self, is_selected: bool) {
            self.is_selected.set(is_selected);
            self._button.set_icon_name(if is_selected {
                "checkmark-symbolic"
            } else {
                ""
            });
        }
    }

    #[gtk::template_callbacks]
    impl ColorButton {}

    #[glib::derived_properties]
    impl ObjectImpl for ColorButton {}
    impl WidgetImpl for ColorButton {}
    impl FlowBoxChildImpl for ColorButton {}

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/color_entry_row.ui")]
    pub struct ColorEntryRow {
        #[template_child]
        pub _flowbox: TemplateChild<gtk::FlowBox>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ColorEntryRow {
        const NAME: &'static str = "ColorEntryRow";
        type Type = super::ColorEntryRow;
        type ParentType = adw::PreferencesGroup;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl ColorEntryRow {}

    impl ObjectImpl for ColorEntryRow {
        fn constructed(&self) {
            self.parent_constructed();
            // The first one stands in for the color of an entry without one.
            for (i, (css_class, tooltip)) in ENTRY_COLORS.iter().enumerate() {
                let button = super::ColorButton::new(css_class, &gettext(*tooltip), i == 0);
                self._flowbox.append(&button);
                let row = self.obj().downgrade();
                button.imp()._button.connect_clicked(move |_| {
                    if let Some(row) = row.upgrade() {
                        row.on_color_clicked(cipher_core::Color::ALL[i]);
                    }
                });
            }
        }
    }
    impl WidgetImpl for ColorEntryRow {}
    impl PreferencesGroupImpl for ColorEntryRow {}

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/icon_color_row.ui")]
    pub struct IconColorRow {
        #[template_child]
        pub _flowbox: TemplateChild<gtk::FlowBox>,
        /// The swatches by the setting's nick.
        pub swatches: std::cell::RefCell<Vec<(&'static str, super::ColorButton)>>,
        pub settings: std::cell::OnceCell<gtk::gio::Settings>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for IconColorRow {
        const NAME: &'static str = "IconColorRow";
        type Type = super::IconColorRow;
        type ParentType = adw::PreferencesGroup;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl IconColorRow {}

    impl ObjectImpl for IconColorRow {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            let current = config_manager::get_icon_color();
            for (nick, name) in ICON_COLORS {
                let button = super::ColorButton::new(nick, &gettext(name), nick == current);
                self._flowbox.append(&button);
                let weak = obj.downgrade();
                button.imp()._button.connect_clicked(move |_| {
                    if let Some(row) = weak.upgrade() {
                        row.on_color_clicked(nick);
                    }
                });
                self.swatches.borrow_mut().push((nick, button));
            }

            // Follow the setting too, so a second window's dialog cannot show
            // a color that is no longer set.
            let settings = self.settings.get_or_init(config_manager::new_settings);
            let weak = obj.downgrade();
            settings.connect_changed(Some(config_manager::ICON_COLOR), move |_, _| {
                if let Some(row) = weak.upgrade() {
                    row.select(&config_manager::get_icon_color());
                }
            });
            settings.string(config_manager::ICON_COLOR);
        }
    }
    impl WidgetImpl for IconColorRow {}
    impl PreferencesGroupImpl for IconColorRow {}
}

glib::wrapper! {
    pub struct ColorButton(ObjectSubclass<imp::ColorButton>)
        @extends gtk::FlowBoxChild, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl ColorButton {
    /// A swatch with the style class of `data/style.css`.
    pub fn new(css_class: &str, tooltip: &str, is_selected: bool) -> Self {
        let button: Self = glib::Object::new();
        button.imp()._button.add_css_class(css_class);
        button.imp()._button.set_tooltip_text(Some(tooltip));
        button.set_is_selected(is_selected);
        button
    }
}

glib::wrapper! {
    pub struct ColorEntryRow(ObjectSubclass<imp::ColorEntryRow>)
        @extends adw::PreferencesGroup, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

glib::wrapper! {
    pub struct IconColorRow(ObjectSubclass<imp::IconColorRow>)
        @extends adw::PreferencesGroup, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl IconColorRow {
    fn select(&self, color: &str) {
        for (nick, button) in self.imp().swatches.borrow().iter() {
            button.set_is_selected(*nick == color);
        }
    }

    fn on_color_clicked(&self, color: &str) {
        self.select(color);
        config_manager::set_icon_color(color);
    }
}

impl ColorEntryRow {
    /// Marks `color` as the one in use.
    pub fn select(&self, color: cipher_core::Color) {
        for (i, other) in cipher_core::Color::ALL.iter().enumerate() {
            if let Some(button) = self
                .imp()
                ._flowbox
                .child_at_index(i as i32)
                .and_downcast::<ColorButton>()
            {
                button.set_is_selected(*other == color);
            }
        }
    }

    fn on_color_clicked(&self, color: cipher_core::Color) {
        let page = self
            .ancestor(crate::entry_page::EntryPage::static_type())
            .and_downcast::<crate::entry_page::EntryPage>();
        if let Some((database, id)) = page.and_then(|page| page.context()) {
            self.select(color);
            database.apply(move |safe| safe.set_color(id, color));
        }
    }
}
