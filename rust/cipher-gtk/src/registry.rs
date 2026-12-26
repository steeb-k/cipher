// SPDX-License-Identifier: GPL-3.0-only
//! Every composite template type, for type registration and the self-check.

use adw::prelude::*;
use gtk::glib;
use gtk::subclass::widget::CompositeTemplateCallbacks;

/// One type whose template lives in `data/gtk`.
pub struct Template {
    /// File name in `data/gtk`, without the extension.
    pub ui: &'static str,
    /// Registers the type, so that other templates can name it.
    pub ensure_type: fn(),
    /// Builds an instance.
    pub construct: fn() -> gtk::Widget,
    /// The GType of the Rust subclass.
    pub gtype: fn() -> glib::Type,
    /// Names of the handlers that the Rust type registers.
    pub handlers: fn() -> Vec<&'static str>,
}

macro_rules! templates {
    ($($ui:literal => $($path:ident)::+, $type:ident;)+) => {
        pub const TEMPLATES: &[Template] = &[$(Template {
            ui: $ui,
            ensure_type: <crate::$($path::)+$type>::ensure_type,
            construct: || glib::Object::new::<crate::$($path::)+$type>().upcast(),
            gtype: <crate::$($path::)+$type>::static_type,
            handlers: || handler_names::<crate::$($path::)+$type>(),
        },)+];

        fn handler_names<T: glib::object::ObjectSubclassIs>() -> Vec<&'static str>
        where
            T::Subclass: CompositeTemplateCallbacks,
        {
            T::Subclass::CALLBACKS.iter().map(|callback| callback.0).collect()
        }
    };
}

templates! {
    "add_attribute_dialog" => widgets::add_attribute_dialog, AddAttributeDialog;
    "attachment_delete_dialog" => attachment_delete_dialog, AttachmentDeleteDialog;
    "attachment_entry_row" => widgets::attachment_entry_row, AttachmentEntryRow;
    "attachment_warning_dialog" => attachment_warning_dialog, AttachmentWarningDialog;
    "attribute_entry_row" => widgets::attribute_entry_row, AttributeEntryRow;
    "browsing_panel" => widgets::browsing_panel, BrowsingPanel;
    "color_button" => color_widget, ColorButton;
    "color_entry_row" => color_widget, ColorEntryRow;
    "create_database" => create_database, CreateDatabase;
    "credentials_group" => widgets::credentials_group, CredentialsGroup;
    "database_settings_dialog" => widgets::database_settings_dialog, DatabaseSettingsDialog;
    "entry_page" => entry_page, EntryPage;
    "entry_page_icon" => widgets::entry_page_icon, EntryPageIcon;
    "entry_page_tag" => widgets::entry_page_tag, EntryPageTag;
    "entry_row" => entry_row, EntryRow;
    "error_revealer" => widgets::error_revealer, ErrorRevealer;
    "expiration_date_row" => widgets::expiration_date_row, ExpirationDateRow;
    "group_page" => group_page, GroupPage;
    "group_row" => group_row, GroupRow;
    "history_row" => widgets::history_row, HistoryRow;
    "history_window" => widgets::history_window, HistoryWindow;
    "icon_color_row" => color_widget, IconColorRow;
    "locked_headerbar" => widgets::locked_headerbar, LockedHeaderBar;
    "notes_dialog" => widgets::notes_dialog, NotesDialog;
    "password_generator_dialog" => password_generator_dialog, PasswordGeneratorDialog;
    "password_generator_popover" => password_generator_popover, PasswordGeneratorPopover;
    "properties_dialog" => widgets::properties_dialog, PropertiesDialog;
    "references_dialog" => widgets::references_dialog, ReferencesDialog;
    "save_dialog" => save_dialog, SaveDialog;
    "settings_dialog" => settings_dialog, SettingsDialog;
    "unlock_database" => unlock_database, UnlockDatabase;
    "unlocked_database" => unlocked_database, UnlockedDatabase;
    "unlocked_headerbar" => unlocked_headerbar, UnlockedHeaderBar;
    "welcome_page" => welcome_page, WelcomePage;
    "window" => widgets::window, Window;
}
