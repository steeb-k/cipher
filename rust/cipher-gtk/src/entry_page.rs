// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/entry_page.py`: everything about one entry. The page fills its
//! fields once and then sends what is typed; it is replaced by a new one when
//! the entry is changed by something else.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use adw::subclass::prelude::*;
use cipher_core::{Otp, OtpError, Uuid};
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::color_widget::ColorEntryRow;
use crate::safe::{Attribute, EntryDetail, Item};
use crate::unlocked_database::UnlockedDatabase;
use crate::widgets::add_list_box::AddListBox;
use crate::widgets::attachment_entry_row::AttachmentEntryRow;
use crate::widgets::attribute_entry_row::AttributeEntryRow;
use crate::widgets::entry_page_icon::EntryPageIcon;
use crate::widgets::entry_page_tag::EntryPageTag;

/// Name of the icon picker's child for the entry's own picture.
const CUSTOM_ICON_NAME: &str = "website";

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/entry_page.ui")]
    pub struct EntryPage {
        #[template_child]
        pub title_entry_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub url_entry_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub credentials_group: TemplateChild<crate::widgets::credentials_group::CredentialsGroup>,
        #[template_child]
        pub otp_error_revealer: TemplateChild<crate::widgets::error_revealer::ErrorRevealer>,
        #[template_child]
        pub otp_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub otp_progress_icon: TemplateChild<crate::widgets::progress_icon::ProgressIcon>,
        #[template_child]
        pub otp_secret_entry_row: TemplateChild<adw::PasswordEntryRow>,
        #[template_child]
        pub otp_token_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub notes_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub notes_property_value_entry: TemplateChild<gtk::TextView>,
        #[template_child]
        pub color_property_bin: TemplateChild<adw::Bin>,
        #[template_child]
        pub icon_entry_box: TemplateChild<gtk::FlowBox>,
        #[template_child]
        pub download_icon_button: TemplateChild<gtk::Button>,
        /// An icon is being fetched.
        pub downloading: std::cell::Cell<bool>,
        #[template_child]
        pub _tags_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub _tag_entry_box: TemplateChild<adw::WrapBox>,
        #[template_child]
        pub attachments_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub attachment_list_box: TemplateChild<AddListBox>,
        #[template_child]
        pub attribute_list_box: TemplateChild<AddListBox>,
        #[template_child]
        pub attributes_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub expiration_date_preferences_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub expiration_date_row:
            TemplateChild<crate::widgets::expiration_date_row::ExpirationDateRow>,
        #[template_child]
        pub _window_title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub show_all_preferences_group: TemplateChild<adw::PreferencesGroup>,

        pub database: glib::WeakRef<UnlockedDatabase>,
        pub id: Cell<Option<Uuid>>,
        /// The one-time password of the field as it is now.
        pub otp: RefCell<Option<Result<Otp, OtpError>>>,
        pub otp_timer: RefCell<Option<glib::SourceId>>,
        pub tags: RefCell<Vec<String>>,
        pub attribute_keys: RefCell<Vec<String>>,
        pub attachments: RefCell<Vec<String>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for EntryPage {
        const NAME: &'static str = "EntryPage";
        type Type = super::EntryPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
            for action in [
                "entry.copy_password",
                "entry.copy_user",
                "entry.copy_otp",
                "entry.copy_url",
                "entry.add_attribute",
                "entry.add_attachment",
                "entry.download_icon",
                "entry.password_history",
                "entry.save_in_history",
            ] {
                klass.install_action(action, None, |page, name, _| {
                    crate::record_call(page, name);
                    page.run_action(name);
                });
            }
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl EntryPage {
        #[template_callback]
        fn on_visit_url_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::record_call(page, "on_visit_url_button_clicked");
            page.visit_url();
        }

        #[template_callback]
        fn _on_url_copy_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::record_call(page, "_on_url_copy_button_clicked");
            page.copy_url();
        }

        #[template_callback]
        fn on_otp_copy_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::record_call(page, "on_otp_copy_button_clicked");
            page.copy_otp();
        }

        #[template_callback]
        fn on_notes_detach_button_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::record_call(page, "on_notes_detach_button_clicked");
            if let Some((database, _)) = page.context() {
                database.start_lock_timer();
                crate::widgets::notes_dialog::NotesDialog::new(
                    &database,
                    &page.imp().notes_property_value_entry.buffer(),
                )
                .present(Some(page));
            }
        }

        #[template_callback]
        fn _on_tag_add_clicked(_emitter: &gtk::Button, page: &super::EntryPage) {
            crate::record_call(page, "_on_tag_add_clicked");
            page.ask_for_tag();
        }

        #[template_callback]
        fn on_attachment_list_box_activated(
            _emitter: &AddListBox,
            row: &gtk::ListBoxRow,
            page: &super::EntryPage,
        ) {
            crate::record_call(page, "on_attachment_list_box_activated");
            if let Some(row) = row.downcast_ref::<AttachmentEntryRow>() {
                page.ask_to_open(row.index().max(0) as usize);
            }
        }

        #[template_callback]
        fn on_show_all_properties_button_clicked(
            _emitter: &adw::ButtonRow,
            page: &super::EntryPage,
        ) {
            crate::record_call(page, "on_show_all_properties_button_clicked");
            page.show_all();
        }
    }

    impl ObjectImpl for EntryPage {}

    impl WidgetImpl for EntryPage {
        fn unroot(&self) {
            if let Some(id) = self.otp_timer.take() {
                id.remove();
            }
            self.parent_unroot();
        }
    }

    impl BinImpl for EntryPage {}
}

glib::wrapper! {
    pub struct EntryPage(ObjectSubclass<imp::EntryPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// Where opened attachments are written for other programs to read.
fn temporary_directory() -> PathBuf {
    crate::safe::cache_dir().join("tmp")
}

pub fn remove_temporary_files() {
    let Ok(entries) = std::fs::read_dir(temporary_directory()) else {
        return;
    };
    for entry in entries.flatten() {
        if let Err(err) = std::fs::remove_file(entry.path()) {
            log::warn!("Could not remove {}: {err}", entry.path().display());
        }
    }
}

impl EntryPage {
    /// The page of the entry `id`. `new` shows every field.
    pub fn new(database: &UnlockedDatabase, id: Uuid, detail: &EntryDetail, new: bool) -> Self {
        let page: Self = glib::Object::new();
        let imp = page.imp();
        imp.database.set(Some(database));
        imp.id.set(Some(id));
        let snapshot = database.snapshot();
        if let Some(item) = snapshot.get(id) {
            page.fill(item, detail, new);
            page.connect_fields();
        }
        page
    }

    pub fn id(&self) -> Option<Uuid> {
        self.imp().id.get()
    }

    pub(crate) fn context(&self) -> Option<(UnlockedDatabase, Uuid)> {
        let database = self.imp().database.upgrade()?;
        let id = self.imp().id.get()?;
        database.is_live().then_some((database, id))
    }

    fn fill(&self, item: &Item, detail: &EntryDetail, new: bool) {
        let imp = self.imp();
        self.set_window_title(&item.title);
        imp.title_entry_row.set_text(&item.title);
        imp.url_entry_row.set_text(&item.url);
        imp.credentials_group.fill(&item.username, &detail.password);

        imp.otp_secret_entry_row.set_text(&detail.otp_secret);
        crate::clipboard::guard_field(&*imp.otp_secret_entry_row);
        imp.otp.replace(detail.otp.clone());
        self.update_otp();

        imp.notes_property_value_entry
            .buffer()
            .set_text(&item.notes);

        let colors: ColorEntryRow = glib::Object::new();
        colors.select(item.color);
        imp.color_property_bin.set_child(Some(&colors));

        self.fill_icons(item);
        imp.tags.replace(item.tags.clone());
        self.fill_tags();
        self.fill_attachments(&detail.attachments);
        self.fill_attributes(&detail.attributes);
        imp.expiration_date_row.fill(item);

        let has_otp = detail.otp.is_some();
        let groups: [(&adw::PreferencesGroup, bool); 6] = [
            (&imp.otp_preferences_group, has_otp),
            (&imp.notes_preferences_group, !item.notes.is_empty()),
            (
                &imp.attachments_preferences_group,
                !detail.attachments.is_empty(),
            ),
            (
                &imp.attributes_preferences_group,
                !detail.attributes.is_empty(),
            ),
            (&imp.expiration_date_preferences_group, item.expires),
            (&imp._tags_group, !item.tags.is_empty()),
        ];
        let mut hidden = false;
        for (group, filled) in groups {
            group.set_visible(filled || new);
            hidden |= !(filled || new);
        }
        imp.show_all_preferences_group.set_visible(hidden);

        self.action_set_enabled("entry.password_history", item.history > 0);
        self.update_download_action(&item.url);
    }

    /// Sends what is typed from now on.
    fn connect_fields(&self) {
        let imp = self.imp();
        let weak = self.downgrade();
        imp.title_entry_row.connect_changed(move |row| {
            let Some((database, id)) = weak.upgrade().and_then(|page| {
                page.set_window_title(&row.text());
                page.context()
            }) else {
                return;
            };
            let text = row.text().to_string();
            database.apply(move |safe| safe.set_name(id, &text));
        });
        let weak = self.downgrade();
        imp.url_entry_row.connect_changed(move |row| {
            if let Some(page) = weak.upgrade() {
                page.update_download_action(&row.text());
            }
            if let Some((database, id)) = weak.upgrade().and_then(|page| page.context()) {
                let text = row.text().to_string();
                database.apply(move |safe| safe.set_url(id, &text));
            }
        });
        let weak = self.downgrade();
        imp.otp_secret_entry_row.connect_changed(move |row| {
            if let Some(page) = weak.upgrade() {
                page.set_otp(&row.text());
            }
        });
        let weak = self.downgrade();
        imp.notes_property_value_entry
            .buffer()
            .connect_changed(move |buffer| {
                if let Some((database, id)) = weak.upgrade().and_then(|page| page.context()) {
                    let text = buffer
                        .text(&buffer.start_iter(), &buffer.end_iter(), false)
                        .to_string();
                    database.apply(move |safe| safe.set_notes(id, &text));
                }
            });
        let weak = self.downgrade();
        imp.icon_entry_box
            .connect_selected_children_changed(move |flowbox| {
                if let Some(page) = weak.upgrade() {
                    page.on_icon_selected(flowbox);
                }
            });
    }

    /// The entry's title, after its group's name if that is not the root.
    fn set_window_title(&self, title: &str) {
        let parent = self.context().and_then(|(database, id)| {
            let snapshot = database.snapshot();
            let parent = snapshot.get(snapshot.get(id)?.parent?)?;
            parent.parent.is_some().then(|| parent.title.clone())
        });
        let title = match parent {
            Some(parent) => format!("{parent} \u{27e9} {title}"),
            None => title.to_owned(),
        };
        self.imp()._window_title.set_title(&title);
    }

    pub fn window_title(&self) -> glib::GString {
        self.imp()._window_title.title()
    }

    fn set_otp(&self, text: &str) {
        let Some((database, id)) = self.context() else {
            return;
        };
        let secret = zeroize::Zeroizing::new(text.to_owned());
        database.apply(move |safe| safe.set_otp_secret(id, &secret));
        // Read after the edit, so it is of the field as it is now.
        let otp = database
            .session()
            .read(move |safe| safe.one_time_password(id));
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let (Some(otp), Some(page)) = (otp.await, weak.upgrade()) else {
                return;
            };
            page.imp().otp.replace(otp);
            page.update_otp();
        });
    }

    fn update_otp(&self) {
        let imp = self.imp();
        if let Some(id) = imp.otp_timer.take() {
            id.remove();
        }
        let running = self.show_otp_token();
        if running {
            let weak = self.downgrade();
            let id = glib::timeout_add_local(Duration::from_millis(100), move || {
                if let Some(page) = weak.upgrade() {
                    if page.show_otp_token() {
                        return glib::ControlFlow::Continue;
                    }
                }
                glib::ControlFlow::Break
            });
            imp.otp_timer.replace(Some(id));
        }
        let broken = matches!(*imp.otp.borrow(), Some(Err(_)));
        imp.otp_error_revealer.reveal(broken, None);
        if broken {
            imp.otp_secret_entry_row.add_css_class("error");
        } else {
            imp.otp_secret_entry_row.remove_css_class("error");
        }
    }

    /// Whether the token changes with time.
    fn show_otp_token(&self) -> bool {
        let imp = self.imp();
        let otp = imp.otp.borrow();
        let Some(Ok(otp)) = otp.as_ref() else {
            imp.otp_token_row.set_visible(false);
            return false;
        };
        let now = unix_now();
        imp.otp_token_row.set_visible(true);
        imp.otp_token_row.set_title(&otp.code(now));
        match (otp.remaining(now), otp.period()) {
            (Some(remaining), Some(period)) if period > 0 => {
                imp.otp_progress_icon
                    .set_progress(remaining as f64 / period as f64);
                true
            }
            // A counter-based one only changes when the counter does.
            _ => {
                imp.otp_progress_icon.set_progress(0.0);
                false
            }
        }
    }

    fn update_download_action(&self, url: &str) {
        let enabled = !self.imp().downloading.get() && cipher_core::site_page(url).is_some();
        self.action_set_enabled("entry.download_icon", enabled);
    }

    /// One click means one fetch.
    fn download_icon(&self) {
        let Some((database, id)) = self.context() else {
            return;
        };
        database.start_lock_timer();
        let url = self.imp().url_entry_row.text().to_string();
        let Some(host) = cipher_core::icon_name(&url) else {
            return;
        };
        if self.imp().downloading.replace(true) {
            return;
        }
        self.update_download_action(&url);
        let fetched = crate::favicons::fetch(url.clone());
        let weak = self.downgrade();
        let weak_database = database.downgrade();
        glib::spawn_future_local(async move {
            let icon = fetched.await.ok().flatten();
            if let Some(page) = weak.upgrade() {
                page.imp().downloading.set(false);
                page.update_download_action(&page.imp().url_entry_row.text());
            }
            // Nothing is written to a safe that was locked meanwhile.
            let Some(database) = weak_database.upgrade().filter(|d| d.is_live()) else {
                return;
            };
            let Some(icon) = icon else {
                database.toast(&gettext("No icon found for {host}").replace("{host}", &host));
                return;
            };
            let set = database.edit(move |safe| {
                // Not if the address was changed to another site meanwhile.
                let wanted = safe.entry(id).is_some_and(|entry| {
                    crate::favicons::still_wanted(entry.url().as_deref().map(String::as_str), &url)
                });
                if wanted {
                    safe.set_custom_icon(id, &icon, Some(&host))?;
                }
                Ok(())
            });
            if set.await.is_some() {
                if let Some(page) = database.entry_page().filter(|p| p.id() == Some(id)) {
                    page.refill_icons();
                }
            }
        });
    }

    /// Show the entry's icon as it is now.
    pub(crate) fn refill_icons(&self) {
        let Some((database, id)) = self.context() else {
            return;
        };
        let snapshot = database.snapshot();
        let Some(item) = snapshot.get(id) else {
            return;
        };
        let icons = &self.imp().icon_entry_box;
        icons.unselect_all();
        while let Some(child) = icons.child_at_index(0) {
            icons.remove(&child);
        }
        self.fill_icons(item);
    }

    fn fill_icons(&self, item: &Item) {
        let imp = self.imp();
        if let Some((database, _)) = self.context() {
            if let Some(texture) = crate::icons::custom_texture(item, &database.snapshot()) {
                let image = gtk::Image::builder()
                    .paintable(&texture)
                    .pixel_size(24)
                    .margin_start(6)
                    .margin_end(6)
                    .margin_top(6)
                    .margin_bottom(6)
                    .accessible_role(gtk::AccessibleRole::Presentation)
                    .build();
                let child = gtk::FlowBoxChild::builder()
                    .child(&image)
                    .tooltip_text(gettext("Website Icon"))
                    .name(CUSTOM_ICON_NAME)
                    .build();
                imp.icon_entry_box.insert(&child, -1);
                imp.icon_entry_box.select_child(&child);
            }
        }
        let has_custom = imp.icon_entry_box.child_at_index(0).is_some();
        for (number, (name, visible)) in crate::icons::ICONS.iter().enumerate() {
            if !visible {
                continue;
            }
            let child = EntryPageIcon::new(name, number as u32);
            imp.icon_entry_box.insert(&child, -1);
            if !has_custom && number as u32 == item.icon {
                imp.icon_entry_box.select_child(&child);
            }
        }
    }

    fn on_icon_selected(&self, flowbox: &gtk::FlowBox) {
        let Some((database, id)) = self.context() else {
            return;
        };
        let Some(child) = flowbox.selected_children().first().cloned() else {
            return;
        };
        let Ok(number) = child.widget_name().parse::<u32>() else {
            return;
        };
        // Choosing a built-in icon is how the entry's own one is given up.
        database.apply(move |safe| {
            safe.clear_custom_icon(id)?;
            safe.set_icon(id, number)
        });
        let custom = flowbox
            .child_at_index(0)
            .filter(|first| first.widget_name() == CUSTOM_ICON_NAME);
        if let Some(custom) = custom {
            flowbox.remove(&custom);
        }
    }

    // Tags.

    fn fill_tags(&self) {
        let imp = self.imp();
        while let Some(child) = imp._tag_entry_box.first_child() {
            imp._tag_entry_box.remove(&child);
        }
        for tag in imp.tags.borrow().iter() {
            let widget = EntryPageTag::new(tag);
            let weak = self.downgrade();
            let tag = tag.clone();
            widget.imp().remove_button.connect_clicked(move |_| {
                if let Some(page) = weak.upgrade() {
                    let mut tags = page.imp().tags.borrow().clone();
                    tags.retain(|other| *other != tag);
                    page.set_tags(tags);
                }
            });
            imp._tag_entry_box.append(&widget);
        }
    }

    fn set_tags(&self, tags: Vec<String>) {
        let Some((database, id)) = self.context() else {
            return;
        };
        let stored = tags.clone();
        database.apply(move |safe| safe.set_tags(id, &stored));
        self.imp().tags.replace(tags);
        self.fill_tags();
    }

    pub fn add_tag(&self, tag: &str) {
        let Some((database, _)) = self.context() else {
            return;
        };
        let mut tags = self.imp().tags.borrow().clone();
        if tag.is_empty() {
            return;
        }
        if tags.iter().any(|other| other == tag) {
            database.toast(&gettext("The tag already exists"));
            return;
        }
        // The two characters that separate tags in the file.
        if tag.contains([';', ',']) {
            database.toast(&gettext("Attribute key contains an illegal character"));
            return;
        }
        tags.push(tag.to_owned());
        self.set_tags(tags);
    }

    fn ask_for_tag(&self) {
        let Some((database, _)) = self.context() else {
            return;
        };
        let entry = adw::EntryRow::builder()
            .activates_default(true)
            .title(gettext("Enter tag name"))
            .build();
        let group = adw::PreferencesGroup::new();
        group.add(&entry);
        let dialog = adw::AlertDialog::new(Some(&gettext("Add New Tag")), None);
        dialog.add_response("cancel", &gettext("_Cancel"));
        dialog.add_response("add", &gettext("_Add"));
        dialog.set_default_response(Some("add"));
        dialog.set_close_response("cancel");
        dialog.set_extra_child(Some(&group));
        let weak = self.downgrade();
        let name = entry.clone();
        dialog.connect_response(Some("add"), move |_, _| {
            if let Some(page) = weak.upgrade() {
                page.add_tag(&name.text());
            }
        });
        dialog.present(database.window().as_ref());
        entry.grab_focus();
    }

    // Attributes.

    fn fill_attributes(&self, attributes: &[Attribute]) {
        let imp = self.imp();
        imp.attribute_keys.replace(
            attributes
                .iter()
                .map(|attribute| attribute.key.clone())
                .collect(),
        );
        for attribute in attributes {
            if attribute.protected {
                imp.attribute_list_box
                    .append(&self.protected_attribute_row(attribute));
            } else {
                let row = AttributeEntryRow::new(&attribute.key, &attribute.value);
                imp.attribute_list_box.append(&row);
            }
        }
    }

    /// `ProtectedAttributeEntryRow`, which has no template.
    fn protected_attribute_row(&self, attribute: &Attribute) -> adw::PasswordEntryRow {
        let row = adw::PasswordEntryRow::builder()
            .title(glib::markup_escape_text(&attribute.key))
            .text(attribute.value.as_str())
            .build();
        crate::clipboard::guard_field(&row);
        let button = |icon: &str, tooltip: &str| {
            let button = gtk::Button::from_icon_name(icon);
            button.set_valign(gtk::Align::Center);
            button.set_tooltip_text(Some(&gettext(tooltip)));
            button.add_css_class("flat");
            button
        };
        let copy = button("edit-copy-symbolic", "Copy Attribute");
        let remove = button("user-trash-symbolic", "Remove Attribute");
        row.add_suffix(&copy);
        row.add_suffix(&remove);

        let weak = self.downgrade();
        let text = row.downgrade();
        copy.connect_clicked(move |_| {
            if let (Some(page), Some(row)) = (weak.upgrade(), text.upgrade()) {
                page.copy_attribute(&row.text());
            }
        });
        let weak = self.downgrade();
        let text = row.downgrade();
        let key = attribute.key.clone();
        remove.connect_clicked(move |_| {
            if let (Some(page), Some(row)) = (weak.upgrade(), text.upgrade()) {
                page.remove_attribute(&key, &row.text(), true, row.upcast_ref());
            }
        });
        let weak = self.downgrade();
        let key = attribute.key.clone();
        row.connect_changed(move |row| {
            if let Some(page) = weak.upgrade() {
                page.set_attribute(&key, &row.text(), true);
            }
        });
        row
    }

    pub(crate) fn set_attribute(&self, key: &str, value: &str, protected: bool) {
        if let Some((database, id)) = self.context() {
            let key = key.to_owned();
            let value = zeroize::Zeroizing::new(value.to_owned());
            database.apply(move |safe| safe.set_attribute(id, &key, &value, protected));
        }
    }

    pub(crate) fn copy_attribute(&self, value: &str) {
        if let Some((database, _)) = self.context() {
            database.send_to_clipboard(value, &gettext("Attribute copied"));
        }
    }

    pub(crate) fn remove_attribute(
        &self,
        key: &str,
        value: &str,
        protected: bool,
        row: &gtk::Widget,
    ) {
        if let Some((database, id)) = self.context() {
            database.delete_attribute(
                id,
                key.to_owned(),
                zeroize::Zeroizing::new(value.to_owned()),
                protected,
            );
            self.imp()
                .attribute_keys
                .borrow_mut()
                .retain(|other| other != key);
            self.imp().attribute_list_box.remove(row);
        }
    }

    pub fn has_attribute(&self, key: &str) -> bool {
        self.imp()
            .attribute_keys
            .borrow()
            .iter()
            .any(|other| other == key)
    }

    // Attachments.

    fn fill_attachments(&self, names: &[String]) {
        let imp = self.imp();
        imp.attachments.replace(names.to_vec());
        for name in names {
            imp.attachment_list_box
                .append(&AttachmentEntryRow::new(name));
        }
    }

    fn attachment_name(&self, index: usize) -> Option<String> {
        self.imp().attachments.borrow().get(index).cloned()
    }

    /// Adds the files as attachments.
    pub fn add_files(&self, files: Vec<gio::File>) {
        let Some((database, id)) = self.context() else {
            return;
        };
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            for file in files {
                let data = match file.load_bytes_future().await {
                    Ok((bytes, _)) => zeroize::Zeroizing::new(bytes.to_vec()),
                    Err(err) => {
                        log::error!("Could not read attachment: {err}");
                        continue;
                    }
                };
                let name = file
                    .basename()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                database
                    .edit(move |safe| safe.add_attachment(id, &name, &data))
                    .await;
            }
            // The page may have been left meanwhile.
            if weak.upgrade().and_then(|page| page.context()).is_some() {
                database.reload_page();
            }
        });
    }

    fn choose_attachments(&self) {
        let Some((database, _)) = self.context() else {
            return;
        };
        let chooser = gtk::FileDialog::builder()
            // NOTE: Filechooser title for selecting attachment file
            .title(gettext("Select Attachments"))
            .accept_label(gettext("_Add"))
            .build();
        let weak = self.downgrade();
        chooser.open_multiple(
            database.window().as_ref(),
            gio::Cancellable::NONE,
            move |result| match result {
                Ok(files) => {
                    let files = (0..files.n_items())
                        .filter_map(|i| files.item(i).and_downcast::<gio::File>())
                        .collect();
                    if let Some(page) = weak.upgrade() {
                        page.add_files(files);
                    }
                }
                Err(err) => {
                    if !err.matches(gtk::DialogError::Dismissed) {
                        log::error!("Could not open files: {err}");
                    }
                }
            },
        );
    }

    pub(crate) fn choose_download(&self, index: usize) {
        let (Some((database, _)), Some(name)) = (self.context(), self.attachment_name(index))
        else {
            return;
        };
        let chooser = gtk::FileDialog::builder()
            // NOTE: Filechooser title for downloading an attachment
            .title(gettext("Save Attachment"))
            .initial_name(file_name(&name))
            .build();
        let weak = self.downgrade();
        chooser.save(
            database.window().as_ref(),
            gio::Cancellable::NONE,
            move |result| match result {
                Ok(file) => {
                    if let Some(page) = weak.upgrade() {
                        page.download(index, file);
                    }
                }
                Err(err) => {
                    if !err.matches(gtk::DialogError::Dismissed) {
                        log::error!("Could not save file: {err}");
                    }
                }
            },
        );
    }

    pub fn download(&self, index: usize, file: gio::File) {
        let Some((database, id)) = self.context() else {
            return;
        };
        let data = database.session().attachment(id, index);
        glib::spawn_future_local(async move {
            let Some(data) = data.await else {
                return;
            };
            if let Err(err) = write_private(&file, data.to_vec()).await {
                log::error!("Could not store attachment: {err}");
                database.toast(
                    &gettext("Could not store attachment: {cause}")
                        .replace("{cause}", &err.to_string()),
                );
            }
        });
    }

    pub(crate) fn ask_to_delete(&self, index: usize) {
        let (Some((database, id)), Some(name)) = (self.context(), self.attachment_name(index))
        else {
            return;
        };
        let dialog = crate::attachment_delete_dialog::AttachmentDeleteDialog::new(&name, {
            let database = database.clone();
            move || {
                let removed = database.edit(move |safe| safe.remove_attachment(id, index));
                let database = database.clone();
                glib::spawn_future_local(async move {
                    removed.await;
                    database.reload_page();
                });
            }
        });
        dialog.present(database.window().as_ref());
    }

    fn ask_to_open(&self, index: usize) {
        let Some((database, _)) = self.context() else {
            return;
        };
        database.start_lock_timer();
        let weak = self.downgrade();
        let dialog = crate::attachment_warning_dialog::AttachmentWarningDialog::new(move || {
            if let Some(page) = weak.upgrade() {
                page.open_attachment(index);
            }
        });
        dialog.present(Some(self));
    }

    /// Writes the attachment to the cache directory and opens it from there.
    fn open_attachment(&self, index: usize) {
        let (Some((database, id)), Some(name)) = (self.context(), self.attachment_name(index))
        else {
            return;
        };
        let data = database.session().attachment(id, index);
        glib::spawn_future_local(async move {
            let Some(data) = data.await else {
                return;
            };
            let directory = temporary_directory();
            let file = gio::File::for_path(directory.join(file_name(&name)));
            let written = match std::fs::create_dir_all(&directory) {
                Ok(()) => write_private(&file, data.to_vec())
                    .await
                    .map_err(|err| err.to_string()),
                Err(err) => Err(err.to_string()),
            };
            let window = database.window();
            let launched = match written {
                Ok(()) => gtk::FileLauncher::new(Some(&file))
                    .launch_future(window.as_ref())
                    .await
                    .or_else(unless_dismissed)
                    .map_err(|err| err.to_string()),
                Err(err) => Err(err),
            };
            if let Err(err) = launched {
                log::error!("Could not load attachment: {err}");
                database.toast(
                    &gettext("Could not load attachment: {cause}")
                        .replace("{cause}", &err.to_string()),
                );
            }
        });
    }

    // Buttons and actions.

    fn run_action(&self, name: &str) {
        let Some((database, id)) = self.context() else {
            return;
        };
        match name {
            "entry.copy_user" => database.send_to_clipboard(
                &self.imp().credentials_group.username(),
                &gettext("Username copied"),
            ),
            "entry.copy_password" => self.imp().credentials_group.copy_password(),
            "entry.copy_url" => self.copy_url(),
            "entry.copy_otp" => self.copy_otp(),
            "entry.add_attribute" => {
                crate::widgets::add_attribute_dialog::AddAttributeDialog::new(self)
                    .present(database.window().as_ref());
            }
            "entry.add_attachment" => {
                database.start_lock_timer();
                self.choose_attachments();
            }
            "entry.password_history" => {
                crate::widgets::history_window::HistoryWindow::new(&database, id)
                    .present(Some(self));
            }
            "entry.save_in_history" => self.save_in_history(),
            "entry.download_icon" => self.download_icon(),
            _ => log::info!("{name} is not available yet"),
        }
    }

    pub(crate) fn save_in_history(&self) {
        let Some((database, id)) = self.context() else {
            return;
        };
        database.apply(move |safe| safe.save_history(id));
        self.action_set_enabled("entry.password_history", true);
        database.toast(&gettext("Saved in history"));
    }

    fn copy_url(&self) {
        if let Some((database, _)) = self.context() {
            database
                .send_to_clipboard(&self.imp().url_entry_row.text(), &gettext("Address copied"));
        }
    }

    fn copy_otp(&self) {
        let Some((database, _)) = self.context() else {
            return;
        };
        if let Some(Ok(otp)) = self.imp().otp.borrow().as_ref() {
            database.send_to_clipboard(&otp.code(unix_now()), &gettext("One-time password copied"));
        }
    }

    fn visit_url(&self) {
        let Some((database, _)) = self.context() else {
            return;
        };
        database.start_lock_timer();
        let Some(address) = web_address(&self.imp().url_entry_row.text()) else {
            database.toast(&gettext("The address is not valid"));
            return;
        };
        let window = database.window();
        gtk::UriLauncher::new(&address).launch(
            window.as_ref(),
            gio::Cancellable::NONE,
            move |result| {
                // Choosing no program when asked for one is no error.
                if let Err(err) = result.or_else(unless_dismissed) {
                    log::error!("Could not launch uri: {err}");
                    database.toast(
                        &gettext("Could not open URL: {cause}").replace("{cause}", err.message()),
                    );
                }
            },
        );
    }

    fn show_all(&self) {
        let imp = self.imp();
        if let Some((database, _)) = self.context() {
            database.start_lock_timer();
        }
        for group in [
            &imp.otp_preferences_group,
            &imp.notes_preferences_group,
            &imp.attachments_preferences_group,
            &imp.attributes_preferences_group,
            &imp.expiration_date_preferences_group,
            &imp._tags_group,
        ] {
            group.set_visible(true);
        }
        imp.show_all_preferences_group.set_visible(false);
    }
}

/// The last part of an attachment's name, so that a safe cannot choose where a
/// file is written.
fn file_name(name: &str) -> String {
    std::path::Path::new(name)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "attachment".into())
}

async fn write_private(file: &gio::File, data: Vec<u8>) -> Result<(), glib::Error> {
    file.replace_contents_future(
        data,
        None,
        false,
        gio::FileCreateFlags::PRIVATE | gio::FileCreateFlags::REPLACE_DESTINATION,
    )
    .await
    .map(|_| ())
    .map_err(|(_, err)| err)
}

fn unless_dismissed(err: glib::Error) -> Result<(), glib::Error> {
    match err.matches(gtk::DialogError::Dismissed) {
        true => Ok(()),
        false => Err(err),
    }
}

/// What a browser can be given for the entry's address: an address without a
/// scheme is taken to be one of a website.
fn web_address(text: &str) -> Option<String> {
    let valid = |address: &str| {
        let Ok(uri) = glib::Uri::parse(address, glib::UriFlags::NONE) else {
            return false;
        };
        let host = uri.host().map(String::from).unwrap_or_default();
        ["http", "https", "ftp"].contains(&uri.scheme().as_str())
            && !address.contains(char::is_whitespace)
            && (host == "localhost" || host.contains(['.', ':']))
    };
    if valid(text) {
        return Some(text.to_owned());
    }
    let prefixed = format!("https://{text}");
    valid(&prefixed).then_some(prefixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_addresses_are_opened() {
        assert_eq!(
            web_address("example.org/a").as_deref(),
            Some("https://example.org/a")
        );
        assert_eq!(
            web_address("http://example.org").as_deref(),
            Some("http://example.org")
        );
        for bad in [
            "",
            "not an address",
            "file:///etc/passwd",
            "cmd://x",
            "word",
        ] {
            assert_eq!(web_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_attachment_cannot_name_a_directory() {
        assert_eq!(file_name("../../.bashrc"), ".bashrc");
        assert_eq!(file_name(".."), "attachment");
        assert_eq!(file_name("a.txt"), "a.txt");
    }
}
