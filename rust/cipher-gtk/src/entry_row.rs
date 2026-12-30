// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/entry_row.py`.
use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::glib;

use crate::element::Element;
use crate::safe::Snapshot;
use crate::unlocked_database::UnlockedDatabase;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/entry_row.ui")]
    #[properties(wrapper_type = super::EntryRow)]
    pub struct EntryRow {
        #[property(name = "title", get, set)]
        pub title: std::cell::RefCell<String>,
        #[property(name = "subtitle", get, set)]
        pub subtitle: std::cell::RefCell<String>,
        #[template_child]
        pub _prefix_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub _entry_icon: TemplateChild<gtk::Image>,
        #[template_child]
        pub _selection_checkbox: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub _entry_copy_otp_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _entry_copy_user_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _entry_copy_pass_button: TemplateChild<gtk::Button>,

        /// What the row shows, and the handlers on it.
        pub shown: std::cell::RefCell<Option<(Element, Vec<glib::SignalHandlerId>)>>,
        pub check_handler: std::cell::RefCell<Option<glib::SignalHandlerId>>,
        /// Marks a search result that is in the recycle bin.
        pub deleted_label: std::cell::OnceCell<gtk::Label>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for EntryRow {
        const NAME: &'static str = "EntryRow";
        type Type = super::EntryRow;
        type ParentType = adw::Bin;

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
    impl EntryRow {
        #[template_callback]
        fn _on_entry_row_button_pressed(
            gesture: &gtk::GestureClick,
            _n_press: i32,
            _x: f64,
            _y: f64,
            page: &super::EntryRow,
        ) {
            crate::record_call(page, "_on_entry_row_button_pressed");
            if let Some((database, element)) = page.context() {
                gesture.set_state(gtk::EventSequenceState::Claimed);
                database.secondary_press(&element);
            }
        }

        #[template_callback]
        fn _on_long_press_gesture_pressed(
            gesture: &gtk::GestureLongPress,
            _x: f64,
            _y: f64,
            page: &super::EntryRow,
        ) {
            crate::record_call(page, "_on_long_press_gesture_pressed");
            if let Some((database, element)) = page.context() {
                gesture.set_state(gtk::EventSequenceState::Claimed);
                database.long_press(&element);
            }
        }

        #[template_callback]
        fn on_entry_copy_otp_button_clicked(_emitter: &gtk::Button, page: &super::EntryRow) {
            crate::record_call(page, "on_entry_copy_otp_button_clicked");
            if let Some((database, element)) = page.context() {
                database.copy_otp(element.id(), "One-Time Password copied");
            }
        }

        #[template_callback]
        fn on_entry_copy_user_button_clicked(_emitter: &gtk::Button, page: &super::EntryRow) {
            crate::record_call(page, "on_entry_copy_user_button_clicked");
            if let Some((database, element)) = page.context() {
                database.send_to_clipboard(&element.item().username, &gettext("Username copied"));
            }
        }

        #[template_callback]
        fn on_entry_copy_pass_button_clicked(_emitter: &gtk::Button, page: &super::EntryRow) {
            crate::record_call(page, "on_entry_copy_pass_button_clicked");
            if let Some((database, element)) = page.context() {
                database.copy_password(element.id());
            }
        }
    }

    #[glib::derived_properties]
    impl ObjectImpl for EntryRow {
        fn constructed(&self) {
            self.parent_constructed();
            let label = crate::element::deleted_label(&*self._prefix_stack);
            self.deleted_label.set(label).expect("constructed once");
        }
    }
    impl WidgetImpl for EntryRow {}
    impl BinImpl for EntryRow {}
}

glib::wrapper! {
    pub struct EntryRow(ObjectSubclass<imp::EntryRow>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl EntryRow {
    pub fn new() -> Self {
        glib::Object::new()
    }

    fn context(&self) -> Option<(UnlockedDatabase, Element)> {
        let database = self
            .ancestor(UnlockedDatabase::static_type())
            .and_downcast::<UnlockedDatabase>()?;
        let element = self.imp().shown.borrow().as_ref()?.0.clone();
        Some((database, element))
    }

    /// Shows `element` until [`unbind`](Self::unbind).
    pub fn bind(&self, element: &Element, snapshot: std::rc::Rc<Snapshot>) {
        self.unbind();
        self.refresh(element, &snapshot);
        let weak = self.downgrade();
        let handlers = vec![element.connect_notify_local(None, {
            let weak = weak.clone();
            move |element, _| {
                if let Some(row) = weak.upgrade() {
                    row.refresh_state(element);
                }
            }
        })];
        let weak_row = weak;
        let toggled = element.clone();
        let check = self
            .imp()
            ._selection_checkbox
            .connect_toggled(move |button| {
                if weak_row.upgrade().is_some() {
                    toggled.set_selected(button.is_active());
                }
            });
        self.imp().check_handler.replace(Some(check));
        self.imp().shown.replace(Some((element.clone(), handlers)));
        self.refresh_state(element);
    }

    pub fn unbind(&self) {
        if let Some(handler) = self.imp().check_handler.take() {
            self.imp()._selection_checkbox.disconnect(handler);
        }
        if let Some((element, handlers)) = self.imp().shown.take() {
            for handler in handlers {
                element.disconnect(handler);
            }
        }
    }

    fn refresh_state(&self, element: &Element) {
        let imp = self.imp();
        if element.selection_mode() {
            imp._prefix_stack
                .set_visible_child(&*imp._selection_checkbox);
        } else {
            imp._prefix_stack.set_visible_child(&*imp._entry_icon);
        }
        imp._selection_checkbox.set_active(element.selected());
        if let Some(label) = imp.deleted_label.get() {
            label.set_visible(element.deleted());
        }
        self.set_sensitive(!element.cut());
    }

    pub fn refresh(&self, element: &Element, snapshot: &Snapshot) {
        let imp = self.imp();
        let item = element.item();
        if item.title.is_empty() {
            self.add_css_class("italic-title");
            self.set_title(gettext("Title not Specified"));
        } else {
            self.remove_css_class("italic-title");
            self.set_title(glib::markup_escape_text(&item.title).as_str());
        }
        self.set_subtitle(glib::markup_escape_text(&item.username).as_str());
        imp._entry_copy_user_button
            .set_visible(!item.username.is_empty());
        imp._entry_copy_pass_button.set_visible(item.has_password);
        imp._entry_copy_otp_button.set_visible(item.has_otp);
        crate::icons::set_entry_icon(&imp._entry_icon, &item, snapshot);
        for color in cipher_core::Color::ALL {
            imp._entry_icon
                .remove_css_class(crate::color_widget::css_class(color));
        }
        imp._entry_icon
            .add_css_class(crate::color_widget::css_class(item.color));
        if item.expired(cipher_core::Time::now().unix()) {
            self.add_css_class("strikethrough");
        } else {
            self.remove_css_class("strikethrough");
        }
    }
}

impl Default for EntryRow {
    fn default() -> Self {
        Self::new()
    }
}
