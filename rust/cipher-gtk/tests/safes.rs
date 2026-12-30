// SPDX-License-Identifier: GPL-3.0-only
//! Safes from end to end: created, unlocked, edited, saved, locked and checked
//! again with `cipher-core`, all through the application's widgets and actions.
//! Runs itself under `headless.sh`, like `shell.rs`, with the same rules.
//!
//! With `CIPHER_SHOTS` set to a directory, pictures of the main pages are saved
//! there with `grim`.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use adw::prelude::*;
use cipher_core::{Credentials, KeySource};
use cipher_gtk::config_manager as settings;
use cipher_gtk::entry_row::EntryRow;
use cipher_gtk::group_row::GroupRow;
use cipher_gtk::safe::{Changes, SafeSession};
use cipher_gtk::unlocked_database::{UnlockedDatabase, KEY_DIALOG, OTHER_SAFE_DIALOG};
use cipher_gtk::widgets::window::{View, Window};
use common::*;
use gtk::{gio, glib};

const TESTS: &[Test] = &[
    ("create_unlock_and_lock", create_unlock_and_lock),
    ("edit_every_field", edit_every_field),
    ("duplicate_keeps_everything", duplicate_keeps_everything),
    ("history", history),
    ("attributes_and_attachments", attributes_and_attachments),
    ("groups_selection_and_delete", groups_selection_and_delete),
    ("search_and_sort", search_and_sort),
    ("search_hides_the_recycle_bin", search_hides_the_recycle_bin),
    (
        "deleted_results_while_things_change",
        deleted_results_while_things_change,
    ),
    ("deleted_results_in_a_selection", deleted_results_selected),
    ("deleted_results_stand_out", deleted_results_stand_out),
    ("deleted_ones_are_counted_apart", counted_apart),
    ("untouched_new_entry", untouched_new_entry),
    ("saving", saving),
    ("outside_change_is_merged", outside_change_is_merged),
    ("outside_change_with_another_password", conflict),
    ("unwritable_and_quit", unwritable_and_quit),
    ("locked_holding_changes", locked_holding_changes),
    ("quit_with_two_dialogs_and_two_safes", quit_with_two_dialogs),
    ("change_credentials", change_credentials),
    ("key_file", key_file),
    ("counter_based_and_broken_otp", odd_one_time_passwords),
    ("dialogs", dialogs),
    ("merge_and_copy", merge_and_copy),
    ("the_session_without_widgets", session_without_widgets),
    ("quit_asks_when_not_saving_by_itself", quit_asks),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

// Tests

fn create_unlock_and_lock(app: &adw::Application) {
    let path = scratch("created.kdbx");
    let window = open_window(app);
    window.create_database_in_window(&path);
    wait_until("the create page", || window.view() == View::CreateDatabase);
    let page = window.create_page().unwrap();
    let rows = all::<adw::PasswordEntryRow>(&page);
    rows[0].set_text(PASSWORD);
    rows[1].set_text(PASSWORD);
    assert!(!path.exists(), "written before it was asked for");
    button(&page, "C_reate").emit_clicked();
    let open_button = button(&page, "_Open Safe");
    wait_until("the safe to be written", || {
        path.exists() && open_button.is_mapped()
    });
    assert!(open_file(&path, Credentials::password("")).is_none());
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_some());
    open_button.emit_clicked();
    wait_until("the unlock page", || window.view() == View::UnlockDatabase);
    shoot("unlock");

    try_password(&window, "wrong");
    wait_until("the refusal", || toasted(&window, "Failed to unlock Safe"));
    assert_eq!(window.view(), View::UnlockDatabase);
    assert!(password_row(&window).has_css_class("error"));
    assert_eq!(password_row(&window).text(), "");

    let database = unlock(&window, PASSWORD);
    assert!(listed(&database).is_empty());
    assert!(!database.session().is_dirty());
    shoot("empty");

    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    wait_until("the worker", || !database.session().is_busy());
    assert!(database.session().is_locked());
    assert!(database.snapshot().items.is_empty(), "contents kept");
    assert!(window.unlocked_database().is_none());

    let again = unlock(&window, PASSWORD);
    assert_eq!(again.session(), database.session(), "a new session");
}

fn edit_every_field(app: &adw::Application) {
    let path = safe_in("edit", |_, _| {});
    let (window, database) = open(app, &path);

    activate(&window, "win.db.add_entry");
    wait_until("the new entry", || database.entry_page().is_some());
    let page = database.entry_page().unwrap();
    let id = page.id().unwrap();
    // Markup and XPath characters, and those that end a URI's label.
    let title = "A \"quoted\" <b> & ?#:+ title";
    row::<adw::EntryRow>(&page, "_Title").set_text(title);
    row::<adw::EntryRow>(&page, "_Username").set_text("us\"er");
    row::<adw::PasswordEntryRow>(&page, "_Password").set_text("s3cret <&>");
    row::<adw::EntryRow>(&page, "U_RL").set_text("example.org");
    row::<adw::PasswordEntryRow>(&page, "One-_Time Password Secret")
        .set_text("JBSW Y3DP EHPK 3PXP");
    let notes = all::<gtk::TextView>(&page).into_iter().next().unwrap();
    notes.buffer().set_text("first\nsecond");
    // The color and the icon.
    button_tip(&page, "Red").emit_clicked();
    let icons = all::<gtk::FlowBox>(&page)
        .into_iter()
        .find(|flowbox| flowbox.observe_children().n_items() > 8)
        .expect("no icon picker");
    let icon = all::<gtk::FlowBoxChild>(&icons)
        .into_iter()
        .filter_map(|child| Some((child.widget_name().parse::<u32>().ok()?, child)))
        .find(|(number, _)| *number > 0)
        .expect("no second icon");
    let (number, icon) = icon;
    icons.select_child(&icon);
    page.add_tag("work");
    page.add_tag("work");
    assert!(toasted(&window, "The tag already exists"));
    // The expiry date.
    all::<cipher_gtk::widgets::expiration_date_row::ExpirationDateRow>(&page)
        .first()
        .expect("no expiry row")
        .set_date();
    settle(&database);

    // The one-time password shows.
    let token = all::<adw::ActionRow>(&page)
        .into_iter()
        .map(|row| row.title().to_string())
        .find(|title| title.len() == 6 && title.chars().all(|c| c.is_ascii_digit()));
    assert!(token.is_some(), "no token");
    assert_eq!(listed(&database), [title]);
    assert_eq!(page.window_title(), title);
    assert!(database.session().is_dirty());
    shoot("entry");

    save(&window, &database);
    assert!(toasted(&window, "Safe saved"));
    assert!(!database.session().is_dirty());
    read_file(&path, |safe| {
        let entry = safe.entry(id).expect("entry");
        assert_eq!(*entry.title().unwrap(), title);
        assert_eq!(*entry.username().unwrap(), "us\"er");
        assert_eq!(*entry.password().unwrap(), "s3cret <&>");
        assert_eq!(*entry.url().unwrap(), "example.org");
        assert_eq!(*entry.notes().unwrap(), "first\nsecond");
        assert_eq!(entry.tags(), ["work"]);
        assert_eq!(entry.color(), cipher_core::Color::Red);
        assert_eq!(entry.icon(), Some(number));
        assert!(entry.expires());
        let otp = safe.one_time_password(id).expect("otp").expect("readable");
        assert_eq!(otp.secret().replace(' ', ""), "JBSWY3DPEHPK3PXP");
    });

    keep(&path, "edited.kdbx");

    // Read back by the application itself.
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    let database = unlock(&window, PASSWORD);
    let page = open_page(&database, id);
    assert_eq!(row::<adw::EntryRow>(&page, "_Title").text(), title);
    assert_eq!(
        row::<adw::PasswordEntryRow>(&page, "_Password").text(),
        "s3cret <&>"
    );
    assert!(!database.session().is_dirty(), "opening a page changed it");
}

fn duplicate_keeps_everything(app: &adw::Application) {
    // A one pixel PNG.
    const PNG: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8,
        0xcf, 0xc0, 0xf0, 0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    let title = "Say \"hi\"";
    let path = safe_in("duplicate", |safe, root| {
        let id = safe.add_entry(root, title, "u\"", "p").unwrap();
        safe.set_attribute(id, "pin", "1234", true).unwrap();
        safe.add_attachment(id, "a.bin", b"bytes").unwrap();
        safe.set_custom_icon(id, PNG, Some("site")).unwrap();
        safe.set_tags(id, &["t".into()]).unwrap();
    });
    let (window, database) = open(app, &path);
    let original = item(&database, title);
    open_page(&database, original.id);
    shoot("entry-custom-icon");
    activate(&window, "win.entry.duplicate");
    settle(&database);
    let clone = item(&database, &format!("{title} - Clone"));
    assert_eq!(clone.custom_icon, original.custom_icon);
    assert!(clone.custom_icon.is_some());
    save(&window, &database);
    read_file(&path, |safe| {
        let entry = safe.entry(clone.id).unwrap();
        assert!(entry.is_protected("pin"));
        assert_eq!(*entry.field("pin").unwrap(), "1234");
        assert_eq!(*entry.attachment_data(0).unwrap().unwrap(), b"bytes");
        assert_eq!(entry.tags(), ["t"]);
    });
    keep(&path, "duplicated.kdbx");
}

fn history(app: &adw::Application) {
    let path = safe_in("history", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    let password = row::<adw::PasswordEntryRow>(&page, "_Password");

    activate(&window, "win.entry.duplicate");
    settle(&database);
    // Saved in history, then changed twice.
    WidgetExt::activate_action(&page, "entry.save_in_history", None).unwrap();
    password.set_text("second");
    password.emit_by_name::<()>("apply", &[]);
    password.set_text("third");
    settle(&database);
    assert_eq!(item(&database, "Mail").history, 2);

    WidgetExt::activate_action(&page, "entry.password_history", None).unwrap();
    let history: cipher_gtk::widgets::history_window::HistoryWindow = dialog(&window);
    type Row = cipher_gtk::widgets::history_row::HistoryRow;
    wait_until("the versions", || all::<Row>(&history).len() == 2);
    let newest = all::<Row>(&history).remove(0);
    assert_eq!(newest.title(), "\u{2022}".repeat(6));
    newest.activate_action("historyrow.reveal", None).unwrap();
    assert_eq!(newest.title(), "second");
    button_tip(&newest, "Remove from History").emit_clicked();
    wait_until("one version", || all::<Row>(&history).len() == 1);
    button_tip(&all::<Row>(&history)[0], "Remove from History").emit_clicked();
    wait_until("the window to close", || window.visible_dialog().is_none());
    settle(&database);
    assert_eq!(item(&database, "Mail").history, 0);
}

fn attributes_and_attachments(app: &adw::Application) {
    let path = safe_in("attributes", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    open_page(&database, id);

    let add = |key: &str, value: &str, protected: bool| {
        let page = database.entry_page().unwrap();
        WidgetExt::activate_action(&page, "entry.add_attribute", None).unwrap();
        type Dialog = cipher_gtk::widgets::add_attribute_dialog::AddAttributeDialog;
        let add: Dialog = dialog(&window);
        row::<adw::EntryRow>(&add, "Key").set_text(key);
        row::<adw::EntryRow>(&add, "Value").set_text(value);
        row::<adw::SwitchRow>(&add, "Sensitive").set_active(protected);
        button(&add, "_Add").emit_clicked();
        spin(100);
        if window.visible_dialog().is_some() {
            add.force_close();
            spin(300);
            return false;
        }
        settle(&database);
        true
    };
    assert!(add("Plain \"one\"", "value", false));
    assert!(add("Secret's", "hidden", true));
    assert!(!add("Plain \"one\"", "again", false), "a duplicate name");
    assert!(!add("Password", "x", false), "a standard field");

    let page_now = database.entry_page().unwrap();
    let file = scratch("attachment.txt");
    std::fs::write(&file, b"contents").unwrap();
    page_now.add_files(vec![gio::File::for_path(&file)]);
    wait_until("the attachment", || {
        item(&database, "Mail").attachments == ["attachment.txt"]
    });
    settle(&database);
    spin(200);
    shoot("entry-attributes");

    let page = database.entry_page().unwrap();
    let target = scratch("downloaded.txt");
    page.download(0, gio::File::for_path(&target));
    wait_until("the download", || target.exists());
    assert_eq!(std::fs::read(&target).unwrap(), b"contents");
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o077,
        0
    );
    save(&window, &database);
    read_file(&path, |safe| {
        let entry = safe.entry(id).unwrap();
        assert_eq!(*entry.field("Plain \"one\"").unwrap(), "value");
        assert!(entry.is_protected("Secret's"));
        assert_eq!(*entry.attachment_data(0).unwrap().unwrap(), b"contents");
    });

    // Remove an attribute and take it back.
    let plain = row::<adw::EntryRow>(&page, "Plain &quot;one&quot;");
    button_tip(&plain, "Remove Attribute").emit_clicked();
    settle(&database);
    assert!(toasted(&window, "Attribute deleted"));
    assert!(database
        .entry_page()
        .is_some_and(|page| !page.has_attribute("Plain \"one\"")));
    activate(&window, "win.db.undo_attribute_delete");
    settle(&database);
    wait_until("the attribute back", || {
        database
            .entry_page()
            .is_some_and(|page| page.has_attribute("Plain \"one\""))
    });

    // Delete the attachment.
    let page = database.entry_page().unwrap();
    button_tip(&page, "Remove Attachment").emit_clicked();
    respond(&window, "delete");
    wait_until("no attachment", || {
        item(&database, "Mail").attachments.is_empty()
    });
}

fn groups_selection_and_delete(app: &adw::Application) {
    let path = safe_in("groups", |safe, root| {
        safe.add_entry(root, "one", "", "1").unwrap();
        safe.add_entry(root, "two", "", "2").unwrap();
        safe.add_group(root, "Work", None, "").unwrap();
    });
    settings::settings()
        .set_string("sort-order", "a-z")
        .unwrap();
    let (window, database) = open(app, &path);
    assert_eq!(listed(&database), ["Work", "one", "two"]);

    activate(&window, "win.db.add_group");
    wait_until("the group page", || database.group_page().is_some());
    let page = database.group_page().unwrap();
    row::<adw::EntryRow>(&page, "_Title").set_text("Home");
    settle(&database);
    assert_eq!(listed(&database), ["Home", "Work", "one", "two"]);
    shoot("group");

    // Move an entry and a group into Work.
    let element = |title: &str| {
        let store = database.panel().store();
        (0..store.n_items())
            .filter_map(|i| store.item(i).and_downcast::<cipher_gtk::element::Element>())
            .find(|element| element.item().title == title)
            .unwrap_or_else(|| panic!("{title} is not listed"))
    };
    database.set_selection_mode(true);
    database.element_activated(&element("one"));
    element("Home").set_selected(true);
    spin(100);
    assert!(labels(&database).iter().any(|l| l == "2 Selected"));
    shoot("selection");
    button_tip(&database, "Move Selection").emit_clicked();
    database.element_activated(&element("Work"));
    settle(&database);
    assert_eq!(database.current_group(), item(&database, "Work").id);
    button_tip(&database, "Paste Selection").emit_clicked();
    settle(&database);
    assert!(toasted(&window, "Move completed"));
    assert_eq!(listed(&database), ["Home", "one"]);
    database.set_selection_mode(false);

    // Deleting puts it in the recycle bin, with a way back.
    let one = item(&database, "one").id;
    open_page(&database, one);
    activate(&window, "win.element.delete");
    settle(&database);
    assert!(toasted(&window, "Element deleted"));
    let bin = database.snapshot().recycle_bin.expect("a recycle bin");
    assert!(database.snapshot().is_inside(one, bin));
    activate(&window, "win.db.undo_delete");
    settle(&database);
    assert_eq!(
        item(&database, "one").parent,
        Some(item(&database, "Work").id)
    );

    // In the bin, deleting is for good.
    open_page(&database, one);
    activate(&window, "win.element.delete");
    settle(&database);
    database.browse(bin);
    assert_eq!(listed(&database), ["one"]);
    open_page(&database, one);
    activate(&window, "win.element.delete");
    respond(&window, "cancel");
    settle(&database);
    assert!(has_item(&database, "one"), "deleted for good all the same");
    assert!(database.entry_page().is_some_and(|page| page.is_mapped()));
    activate(&window, "win.element.delete");
    respond(&window, "delete");
    settle(&database);
    assert!(toasted(&window, "Deletion completed"));
    assert!(!has_item(&database, "one"));

    // A mix of both asks first.
    database.browse(database.snapshot().root_uuid());
    database.set_selection_mode(true);
    element("two").set_selected(true);
    button_tip(&database, "Delete Selection").emit_clicked();
    settle(&database);
    database.set_selection_mode(false);
    database.browse(bin);
    database.set_selection_mode(true);
    element("two").set_selected(true);
    database.set_selection_mode(true);
    database.browse(database.snapshot().root_uuid());
    element("Work").set_selected(true);
    button_tip(&database, "Delete Selection").emit_clicked();
    respond(&window, "cancel");
    assert!(has_item(&database, "two"));
    button_tip(&database, "Delete Selection").emit_clicked();
    respond(&window, "delete");
    settle(&database);
    assert!(!has_item(&database, "two"));
    assert!(database
        .snapshot()
        .is_inside(item(&database, "Work").id, bin));
    database.set_selection_mode(false);
    save(&window, &database);
    assert!(entry_titles(&path).is_empty());
}

fn search_and_sort(app: &adw::Application) {
    let path = safe_in("search", |safe, root| {
        let group = safe.add_group(root, "Bank", None, "").unwrap();
        safe.add_entry(group, "Deep", "x", "").unwrap();
        safe.add_entry(root, "beta", "", "").unwrap();
        safe.add_entry(root, "Alpha", "bank clerk", "").unwrap();
    });
    settings::settings()
        .set_string("sort-order", "a-z")
        .unwrap();
    let (window, database) = open(app, &path);
    assert_eq!(listed(&database), ["Bank", "Alpha", "beta"]);
    shoot("browser");

    settings::settings()
        .set_string("sort-order", "z-a")
        .expect("set the order");
    wait_until("the order", || {
        listed(&database) == ["Bank", "beta", "Alpha"]
    });
    settings::settings()
        .set_string("sort-order", "a-z")
        .unwrap();
    wait_until("the order", || {
        listed(&database) == ["Bank", "Alpha", "beta"]
    });

    activate(&window, "win.db.search");
    let entry = all::<gtk::SearchEntry>(&database)
        .into_iter()
        .next()
        .unwrap();
    entry.set_text("bank");
    wait_until("the results", || listed(&database) == ["Bank", "Alpha"]);
    entry.set_text("deep");
    wait_until("the results", || listed(&database) == ["Deep"]);
    entry.emit_by_name::<()>("next-match", &[]);
    wait_until("the match to open", || database.entry_page().is_some());
    entry.set_text("nothing at all");
    wait_until("no results", || listed(&database).is_empty());
    assert!(labels(&database).iter().any(|l| l == "No Search Results"));
    activate(&window, "win.go_back");
    assert!(!database.search_active());
    assert_eq!(listed(&database), ["Bank", "Alpha", "beta"]);
}

/// The button that offers the deleted matches, if it is there.
fn offer(database: &UnlockedDatabase) -> Option<gtk::Button> {
    all::<gtk::Button>(&database.panel())
        .into_iter()
        .filter(|button| button.is_visible())
        .find(|button| labels(button).iter().any(|l| l.contains(" deleted item")))
}

fn offered(database: &UnlockedDatabase) -> Option<String> {
    offer(database).map(|button| labels(&button).join(""))
}

/// The titles of the listed rows that are marked as deleted on screen.
fn marked(database: &UnlockedDatabase) -> usize {
    spin(100);
    all::<gtk::Label>(&database.panel())
        .into_iter()
        .filter(|label| label.label() == "Deleted" && label.is_mapped())
        .count()
}

fn search_hides_the_recycle_bin(app: &adw::Application) {
    let path = safe_in("search-bin", |safe, root| {
        safe.add_entry(root, "Bank now", "", "").unwrap();
        safe.add_entry(root, "Mail", "", "").unwrap();
        let group = safe.add_group(root, "Old bank", None, "").unwrap();
        let inner = safe.add_group(group, "inner", None, "").unwrap();
        safe.add_entry(inner, "Bank before", "", "").unwrap();
        let gone = safe.add_entry(root, "Shop closed", "", "").unwrap();
        safe.trash(group).unwrap();
        safe.trash(gone).unwrap();
    });
    settings::settings()
        .set_string("sort-order", "a-z")
        .unwrap();
    let (window, database) = open(app, &path);
    let bin = database.snapshot().recycle_bin.expect("a recycle bin");
    activate(&window, "win.db.search");
    let search = all::<gtk::SearchEntry>(&database)
        .into_iter()
        .next()
        .unwrap();
    let type_in = |text: &str, expected: &[&str]| {
        search.set_text(text);
        wait_until("the results", || listed(&database) == expected);
        spin(300);
        assert_eq!(listed(&database), expected, "{text}");
    };
    const TWO: &str = "2 deleted items match. _Show them";
    const ONE: &str = "1 deleted item matches. _Show it";

    type_in("bank", &["Bank now"]);
    assert_eq!(offered(&database).as_deref(), Some(TWO));
    assert_eq!(marked(&database), 0);
    shoot("search-offer");
    offer(&database).unwrap().emit_clicked();
    assert_eq!(listed(&database), ["Bank now", "Old bank", "Bank before"]);
    assert_eq!(offered(&database), None);
    assert_eq!(marked(&database), 2);
    shoot("search-deleted");

    // Another search hides them, and so does typing the same one anew.
    type_in("ban", &["Bank now"]);
    assert_eq!(offered(&database).as_deref(), Some(TWO));
    offer(&database).unwrap().emit_clicked();
    search.set_text("bank");
    search.set_text("ban");
    wait_until("hidden again", || listed(&database) == ["Bank now"]);
    assert_eq!(marked(&database), 0);

    // Only deleted matches: no results, and the offer.
    type_in("shop", &[]);
    assert!(labels(&database).iter().any(|l| l == "No Search Results"));
    assert_eq!(offered(&database).as_deref(), Some(ONE));
    shoot("search-only-deleted");
    offer(&database).unwrap().emit_clicked();
    assert_eq!(listed(&database), ["Shop closed"]);
    assert_eq!(marked(&database), 1);

    // Nothing deleted matches: no offer. Nor is the bin itself a match.
    type_in("mail", &["Mail"]);
    assert_eq!(offered(&database), None);
    type_in("recycle", &[]);
    assert_eq!(offered(&database), None);

    // Leaving the search and coming back.
    type_in("shop", &[]);
    offer(&database).unwrap().emit_clicked();
    activate(&window, "win.go_back");
    assert!(!database.search_active());
    assert_eq!(offered(&database), None);
    activate(&window, "win.db.search");
    type_in("shop", &[]);
    assert_eq!(offered(&database).as_deref(), Some(ONE));

    // Browsing the bin is as before, and a search from there as elsewhere.
    database.browse(bin);
    settle(&database);
    assert_eq!(listed(&database), ["Old bank", "Shop closed"]);
    assert_eq!(marked(&database), 0);
    assert_eq!(offered(&database), None);
    activate(&window, "win.db.search");
    type_in("shop", &[]);
    offer(&database).unwrap().emit_clicked();
    assert_eq!(marked(&database), 1);
    // The rows that stay lose their mark with the search.
    activate(&window, "win.go_back");
    assert_eq!(listed(&database), ["Old bank", "Shop closed"]);
    assert_eq!(marked(&database), 0);

    // By keyboard: Tab reaches the button, and so does its mnemonic.
    activate(&window, "win.db.search");
    type_in("bank", &["Bank now"]);
    let button = offer(&database).unwrap();
    search.grab_focus();
    let where_ = || gtk::prelude::GtkWindowExt::focus(&window);
    let mut reached = false;
    for _ in 0..12 {
        // The window has no focus until a keyboard appears.
        keyboard(&["-s", "300", "-k", "Tab"]);
        reached = where_().is_some_and(|focus| focus == *button.upcast_ref::<gtk::Widget>());
        if reached {
            break;
        }
    }
    assert!(reached, "Tab does not reach the offer");
    keyboard(&["-s", "300", "-k", "space"]);
    wait_until("the deleted ones", || listed(&database).len() == 3);
    // The button is gone, so the keyboard is on the first of what it brought.
    let on_row = |title: &str| {
        let mut on = false;
        keyboard(&["-s", "200"]);
        let row = row_of(&database, title);
        if let Some(focus) = where_() {
            on = focus.is_ancestor(&row) || row.is_ancestor(&focus);
        }
        on
    };
    assert!(on_row("Old bank"), "{:?}", where_());
    type_in("shop", &[]);
    search.grab_focus();
    keyboard(&["-s", "300", "-M", "alt", "-k", "s", "-m", "alt"]);
    wait_until("the deleted one", || listed(&database) == ["Shop closed"]);
    assert!(on_row("Shop closed"), "{:?}", where_());
    keyboard(&["-s", "200", "-k", "Return"]);
    wait_until("the entry", || {
        database.open_id() == Some(item(&database, "Shop closed").id)
    });

    // Locked and unlocked, nothing is shown of what was chosen.
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    drop(database);
    let database = unlock(&window, PASSWORD);
    activate(&window, "win.db.search");
    let search = all::<gtk::SearchEntry>(&database)
        .into_iter()
        .next()
        .unwrap();
    search.set_text("shop");
    wait_until("the offer", || offered(&database).as_deref() == Some(ONE));
    assert!(listed(&database).is_empty());
}

fn search_entry(database: &UnlockedDatabase) -> gtk::SearchEntry {
    all::<gtk::SearchEntry>(database)
        .into_iter()
        .next()
        .unwrap()
}

/// The row on screen with this title.
#[track_caller]
fn row_of(database: &UnlockedDatabase, title: &str) -> gtk::Widget {
    spin(100);
    descendants(&database.panel())
        .into_iter()
        .filter(|widget| widget.is_mapped())
        .find(|widget| {
            widget.is::<EntryRow>() && widget.property::<String>("title") == title
                || widget.is::<GroupRow>() && widget.property::<String>("title") == title
        })
        .unwrap_or_else(|| panic!("no row {title}"))
}

fn is_marked(database: &UnlockedDatabase, title: &str) -> bool {
    all::<gtk::Label>(&row_of(database, title))
        .into_iter()
        .any(|label| label.label() == "Deleted" && label.is_mapped())
}

/// Two live ones, one three groups down in the bin and one at its top.
fn pays(safe: &mut cipher_core::Safe, root: cipher_core::Uuid) {
    safe.add_entry(root, "Pay a now", "", "live a").unwrap();
    safe.add_entry(root, "Pay b later", "", "live b").unwrap();
    let mut group = root;
    let mut top = None;
    for name in ["one", "two", "three"] {
        group = safe.add_group(group, name, None, "").unwrap();
        top.get_or_insert(group);
    }
    safe.add_entry(group, "Pay c deep", "", "dead c").unwrap();
    let gone = safe.add_entry(root, "Pay d gone", "", "dead d").unwrap();
    safe.trash(top.unwrap()).unwrap();
    safe.trash(gone).unwrap();
}

const ALL: [&str; 4] = ["Pay a now", "Pay b later", "Pay c deep", "Pay d gone"];

fn deleted_results_while_things_change(app: &adw::Application) {
    let path = safe_in("search-changes", pays);
    settings::settings()
        .set_string("sort-order", "a-z")
        .unwrap();
    settings::set_save_automatically(true);
    let (window, database) = open(app, &path);
    let root = database.current_group();
    let id = |title: &str| item(&database, title).id;
    let search = search_entry(&database);
    activate(&window, "win.db.search");
    search.set_text("pay");
    wait_until("the offer", || offer(&database).is_some());
    assert_eq!(listed(&database), ["Pay a now", "Pay b later"]);
    offer(&database).unwrap().emit_clicked();
    assert_eq!(listed(&database), ALL);
    assert_eq!(marked(&database), 2);

    // A copy button is about its own row.
    for (title, password) in [("Pay c deep", "dead c"), ("Pay b later", "live b")] {
        button_tip(&row_of(&database, title), "Copy Password").emit_clicked();
        settle(&database);
        wait_until("the copy", || {
            on_clipboard(&window) && clipboard_text(&window) == password
        });
    }

    // Restored: one of the live ones, at once, with its own buttons.
    let gone = id("Pay d gone");
    database.apply(move |safe| safe.move_to(gone, root));
    settle(&database);
    assert_eq!(
        listed(&database),
        ["Pay a now", "Pay b later", "Pay d gone", "Pay c deep"]
    );
    assert!(!is_marked(&database, "Pay d gone"));
    assert!(is_marked(&database, "Pay c deep"));
    button_tip(&row_of(&database, "Pay d gone"), "Copy Password").emit_clicked();
    wait_until("the copy", || clipboard_text(&window) == "dead d");

    // Deleted by another device while all are listed, and one added there.
    wait_until("the save", || !database.session().is_dirty());
    std::thread::sleep(Duration::from_millis(1100));
    let now = id("Pay a now");
    let mut other = open_file(&path, Credentials::password(PASSWORD)).unwrap();
    other.edit(|safe| {
        safe.trash(now).unwrap();
        safe.add_entry(root, "Pay e new", "", "live e").unwrap();
    });
    other.save();
    wait_until("the change", || has_item(&database, "Pay e new"));
    settle(&database);
    assert_eq!(
        listed(&database),
        [
            "Pay b later",
            "Pay d gone",
            "Pay e new",
            "Pay a now",
            "Pay c deep"
        ]
    );
    assert!(is_marked(&database, "Pay a now") && !is_marked(&database, "Pay e new"));

    // Deleted for good: the row goes, and those that stay are what they were.
    let deep = id("Pay c deep");
    database.apply(move |safe| safe.delete(deep));
    settle(&database);
    assert_eq!(marked(&database), 1);
    button_tip(&row_of(&database, "Pay a now"), "Copy Password").emit_clicked();
    wait_until("the copy", || clipboard_text(&window) == "live a");

    // Another order is the same search.
    settings::settings()
        .set_string("sort-order", "z-a")
        .unwrap();
    wait_until("the order", || {
        listed(&database) == ["Pay e new", "Pay d gone", "Pay b later", "Pay a now"]
    });

    // Every way out of the search hides them, also to the same text again.
    let hidden = || {
        assert!(!listed(&database).contains(&"Pay a now".to_owned()));
        assert_eq!(marked(&database), 0);
        assert_eq!(
            offered(&database).as_deref(),
            Some("1 deleted item matches. _Show it")
        );
    };
    let again = || {
        activate_search(&database);
        search.set_text("pay");
        wait_until("the results", || offer(&database).is_some());
        hidden();
        offer(&database).unwrap().emit_clicked();
        assert_eq!(marked(&database), 1);
    };
    let leave: [(&str, &dyn Fn()); 5] = [
        ("Escape", &|| search.emit_by_name("stop-search", &[])),
        ("the clear button", &|| search.set_text("")),
        ("the search button", &|| activate(&window, "win.db.search")),
        ("another group", &|| database.browse(root)),
        ("a new entry", &|| {
            activate(&window, "win.db.add_entry");
            settle(&database);
            database.browse(root);
        }),
    ];
    for (how, leave) in leave {
        search.set_text("");
        again();
        leave();
        spin(300);
        assert_eq!(marked(&database), 0, "{how}");
        assert_eq!(offered(&database), None, "{how}");
    }

    // Another window with another safe knows nothing of it.
    again();
    let second = safe_in("search-changes-2", pays);
    let (other_window, other) = open(app, &second);
    activate(&other_window, "win.db.search");
    search_entry(&other).set_text("pay");
    wait_until("the offer", || offer(&other).is_some());
    assert_eq!(marked(&other), 0);
}

fn clipboard_text(window: &Window) -> String {
    let text = run(window.clipboard().read_text_future());
    text.ok().flatten().unwrap_or_default().into()
}

fn activate_search(database: &UnlockedDatabase) {
    database.set_search_active(true);
    spin(50);
}

fn deleted_results_selected(app: &adw::Application) {
    let path = safe_in("search-selection", pays);
    settings::settings()
        .set_string("sort-order", "a-z")
        .unwrap();
    let (window, database) = open(app, &path);
    let bin = database.snapshot().recycle_bin.unwrap();
    activate_search(&database);
    search_entry(&database).set_text("pay");
    wait_until("the offer", || offer(&database).is_some());
    database.set_selection_mode(true);
    // Everything listed, and that leaves out what is not.
    let select_all = || {
        WidgetExt::activate_action(&window, "win.db.selection", Some(&"all".to_variant())).unwrap();
        spin(100);
    };
    select_all();
    assert!(labels(&database).iter().any(|l| l == "2 Selected"));
    offer(&database).unwrap().emit_clicked();
    select_all();
    assert!(labels(&database).iter().any(|l| l == "4 Selected"));
    assert_eq!(marked(&database), 2);
    shoot("search-selection");

    // Two would go for good, so it is asked about.
    button_tip(&database, "Delete Selection").emit_clicked();
    respond(&window, "cancel");
    settle(&database);
    assert_eq!(listed(&database), ALL);
    button_tip(&database, "Delete Selection").emit_clicked();
    respond(&window, "delete");
    settle(&database);
    assert!(!has_item(&database, "Pay c deep") && !has_item(&database, "Pay d gone"));
    // The live ones are in the bin now, and still listed, as deleted.
    for title in ["Pay a now", "Pay b later"] {
        assert_eq!(item(&database, title).parent, Some(bin));
        assert!(is_marked(&database, title));
    }

    // Undone.
    activate(&window, "win.db.undo_delete");
    settle(&database);
    assert_eq!(listed(&database), ["Pay a now", "Pay b later"]);
    assert_eq!(marked(&database), 0);

    // One alone that is live is not asked about.
    select(&database, "Pay a now");
    button_tip(&database, "Delete Selection").emit_clicked();
    settle(&database);
    assert!(window.visible_dialog().is_none());
    assert!(is_marked(&database, "Pay a now"));

    // Opened from the results, a deleted one is deleted for good on request.
    database.set_selection_mode(false);
    let element = database.panel().store().item(1).and_downcast().unwrap();
    database.element_activated(&element);
    let id = item(&database, "Pay a now").id;
    wait_until("the page", || database.entry_page().is_some());
    settle(&database);
    assert_eq!(database.open_id(), Some(id));
    activate(&window, "win.element.delete");
    respond(&window, "delete");
    settle(&database);
    assert!(!has_item(&database, "Pay a now"));
}

fn select(database: &UnlockedDatabase, title: &str) {
    let store = database.panel().store();
    (0..store.n_items())
        .filter_map(|i| store.item(i).and_downcast::<cipher_gtk::element::Element>())
        .find(|element| element.item().title == title)
        .unwrap_or_else(|| panic!("{title} is not listed"))
        .set_selected(true);
    spin(100);
}

/// However long the title, however little room there is.
fn deleted_results_stand_out(app: &adw::Application) {
    let long = "A very long title of the kind that a website gives itself ".repeat(3);
    let title = long.clone();
    let path = safe_in("search-long", move |safe, root| {
        safe.add_entry(root, &title, "someone@example.com", "1")
            .unwrap();
        let id = safe
            .add_entry(root, &title, "someone@example.com", "2")
            .unwrap();
        safe.set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();
        safe.trash(id).unwrap();
        let group = safe.add_group(root, &title, None, "").unwrap();
        safe.trash(group).unwrap();
    });
    let (window, database) = open(app, &path);
    activate_search(&database);
    search_entry(&database).set_text("website");
    wait_until("the offer", || offer(&database).is_some());
    shoot("search-long-offer");
    offer(&database).unwrap().emit_clicked();
    // Now that the list is what is shown, its first deleted row has the focus.
    let check = |size: &str| {
        assert_eq!(marked(&database), 2, "{size}");
        for mark in all::<gtk::Label>(&database.panel())
            .into_iter()
            .filter(|label| label.label() == "Deleted" && label.is_mapped())
        {
            assert!(!mark.layout().is_ellipsized());
            let bounds = mark.compute_bounds(&window).unwrap();
            let panel = database.panel().compute_bounds(&window).unwrap();
            assert!(panel.contains_rect(&bounds), "{size}: {bounds:?} {panel:?}");
            assert!(bounds.width() > 40.0);
        }
    };
    check("wide");
    shoot("search-long");
    resize_screen(360, 640);
    check("narrow");
    shoot("search-long-narrow");
    for (scheme, name) in [
        (adw::ColorScheme::ForceDark, "search-long-dark"),
        (adw::ColorScheme::Default, "search-long-light"),
    ] {
        adw::StyleManager::default().set_color_scheme(scheme);
        shoot(name);
    }
    resize_screen(1280, 720);
}

/// The window fills the screen of the headless session.
fn resize_screen(width: i32, height: i32) {
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap();
    let socket = std::fs::read_dir(runtime)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().contains("sway-ipc"))
        .expect("sway's socket");
    let status = std::process::Command::new("swaymsg")
        .arg("-s")
        .arg(socket)
        .arg(format!("output HEADLESS-1 resolution {width}x{height}"))
        .status();
    assert!(status.is_ok_and(|status| status.success()), "swaymsg");
    spin(500);
}

/// What was deleted is neither in use nor counted as if it were.
fn counted_apart(app: &adw::Application) {
    let path = safe_in("counts", |safe, root| {
        safe.add_entry(root, "Live", "", "correct zebra battery 93")
            .unwrap();
        safe.add_entry(root, "Empty", "", "").unwrap();
        let group = safe.add_group(root, "Group", None, "").unwrap();
        safe.add_entry(group, "Same password", "", "correct zebra battery 93")
            .unwrap();
        safe.add_entry(group, "Weak", "", "1234").unwrap();
        safe.trash(group).unwrap();
    });
    let (window, _database) = open(app, &path);
    let settings = settings_of(&window);
    let says = |title: &str| {
        row::<adw::ActionRow>(&settings, title)
            .subtitle()
            .unwrap_or_default()
    };
    wait_until("the audit", || !says("Unique Passwords").is_empty());
    assert_eq!(says("Unique Passwords"), "1");
    assert_eq!(says("Reused Passwords"), "0");
    row::<adw::ActionRow>(&settings, "No weak passwords found");
    assert_eq!(says("Number of Entries"), "2, and 2 in the recycle bin");
    // The root group and the bin itself.
    assert_eq!(says("Number of Groups"), "2, and 1 in the recycle bin");
    assert_eq!(says("Passwords"), "1, and 2 in the recycle bin");
    settings.set_visible_page_name("report_page");
    shoot("counted-apart");
}

fn untouched_new_entry(app: &adw::Application) {
    let path = safe_in("draft", |safe, root| {
        safe.add_group(root, "Work", None, "").unwrap();
    });
    let before = std::fs::read(&path).unwrap();
    let (window, database) = open(app, &path);
    activate(&window, "win.db.add_entry");
    wait_until("the new entry", || database.entry_page().is_some());
    settle(&database);
    assert!(!database.session().is_dirty());
    assert_eq!(database.snapshot().entries().count(), 1);
    database.browse(item(&database, "Work").id);
    settle(&database);
    assert_eq!(database.snapshot().entries().count(), 0);
    assert!(database.entry_page().is_none());
    assert!(!database.session().is_dirty());

    // Nor does locking or closing keep it.
    activate(&window, "win.db.add_entry");
    wait_until("the new entry", || database.entry_page().is_some());
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    spin(300);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let database = unlock(&window, PASSWORD);
    assert_eq!(database.snapshot().entries().count(), 0);

    // One that something is typed into stays.
    activate(&window, "win.db.add_entry");
    wait_until("the new entry", || database.entry_page().is_some());
    let page = database.entry_page().unwrap();
    row::<adw::EntryRow>(&page, "_Title").set_text("kept");
    database.browse(database.snapshot().root_uuid());
    settle(&database);
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["kept"]);
}

fn saving(app: &adw::Application) {
    settings::set_save_automatically(true);
    // On its own.
    let path = safe_in("autosave", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    assert!(!window.lookup_action("db.save_dirty").unwrap().is_enabled());
    row::<adw::EntryRow>(&page, "_Title").set_text("Post");
    assert!(database.session().is_dirty());
    assert!(window.lookup_action("db.save_dirty").unwrap().is_enabled());
    wait_until("the automatic save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Post"]);

    // Only when asked to.
    settings::set_save_automatically(false);
    row::<adw::EntryRow>(&page, "_Title").set_text("Letter");
    spin(3000);
    assert!(database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Post"]);
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["Letter"]);
    save(&window, &database);
    assert!(toasted(&window, "No changes made"));

    // Closing asks, and saving then closes.
    row::<adw::EntryRow>(&page, "_Title").set_text("Card");
    window.close();
    spin(200);
    assert!(window.is_visible());
    respond(&window, "save");
    wait_until("the window to close", || !window.is_visible());
    assert_eq!(entry_titles(&path), ["Card"]);
}

fn outside_change_is_merged(app: &adw::Application) {
    let path = safe_in("merge", one_entry);
    settings::set_save_automatically(false);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);

    // Another program adds an entry and renames the one that is open. Times are
    // kept to the second, so not within the one the safe was made in.
    std::thread::sleep(Duration::from_millis(1100));
    let mut other = open_file(&path, Credentials::password(PASSWORD)).unwrap();
    other.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "From elsewhere", "", "").unwrap();
        // Keeping the old version, or it would count as something that only
        // this side has.
        safe.save_history(id).unwrap();
        safe.set_username(id, "them").unwrap();
    });
    other.save();
    wait_until("the change to show", || {
        has_item(&database, "From elsewhere")
    });
    spin(500);
    assert!(
        toasted(&window, "Safe updated with changes made elsewhere"),
        "{:?}",
        window.notifications()
    );
    wait_until("the page to follow", || {
        database.entry_page().is_some_and(|now| {
            now != page && row::<adw::EntryRow>(&now, "_Username").text() == "them"
        })
    });
    assert!(!database.session().is_dirty());

    // Both sides changed something.
    let page = database.entry_page().unwrap();
    row::<adw::EntryRow>(&page, "U_RL").set_text("here.example");
    settle(&database);
    std::thread::sleep(Duration::from_millis(1100));
    let mut other = open_file(&path, Credentials::password(PASSWORD)).unwrap();
    other.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "And another", "", "").unwrap();
    });
    other.save();
    save(&window, &database);
    assert!(toasted(&window, "Merged with changes made elsewhere"));
    assert_eq!(
        entry_titles(&path),
        ["And another", "From elsewhere", "Mail"]
    );
    read_file(&path, |safe| {
        assert_eq!(*safe.entry(id).unwrap().url().unwrap(), "here.example");
        assert_eq!(*safe.entry(id).unwrap().username().unwrap(), "them");
    });
}

fn conflict(app: &adw::Application) {
    settings::set_save_automatically(false);
    for (answer, expected) in [("overwrite", "Mine"), ("load", "Theirs")] {
        let path = safe_in(answer, one_entry);
        let (window, database) = open(app, &path);
        let id = item(&database, "Mail").id;
        let page = open_page(&database, id);
        row::<adw::EntryRow>(&page, "_Title").set_text("Mine");
        settle(&database);
        // Replaced by a safe with the same key names but another password.
        let other = scratch("other.kdbx");
        make_safe(&other, "something else", |safe, root| {
            safe.add_entry(root, "Theirs", "", "").unwrap();
        });
        if answer == "load" {
            // Theirs has to open for it to be loaded.
            let mut theirs = open_file(&path, Credentials::password(PASSWORD)).unwrap();
            theirs.edit(|safe| safe.set_name(id, "Theirs").unwrap());
            theirs.save();
            std::fs::copy(&path, scratch("theirs.kdbx")).unwrap();
        }
        std::fs::copy(&other, &path).unwrap();
        wait_until("the banner", || banner_shown(&database).is_some());
        assert!(banner_shown(&database)
            .unwrap()
            .contains("could not be merged"));
        shoot("conflict");
        assert!(open_file(&path, Credentials::password("something else")).is_some());

        activate(&window, "win.db.save");
        let asked: adw::AlertDialog = dialog(&window);
        assert_eq!(asked.heading().unwrap(), "Safe Changed Elsewhere");
        shoot("conflict-dialog");
        if answer == "load" {
            std::fs::copy(scratch("theirs.kdbx"), &path).unwrap();
        }
        respond(&window, answer);
        settle(&database);
        wait_until("the resolution", || !database.session().is_dirty());
        assert_eq!(entry_titles(&path), [expected]);
        assert!(banner_shown(&database).is_none());
        window.destroy();
        database.shut_down();
        spin(100);
    }
}

fn unwritable_and_quit(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("unwritable", one_entry);
    let directory = path.parent().unwrap().to_owned();
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    set_mode(&directory, 0o500);
    row::<adw::EntryRow>(&page, "_Title").set_text("Held");
    wait_until("the banner", || banner_shown(&database).is_some());
    assert!(banner_shown(&database)
        .unwrap()
        .contains("could not be written"));
    assert!(toasted(&window, "Could not save Safe"));
    shoot("not-saved");

    app.activate_action("quit", None);
    let asked: adw::AlertDialog = dialog(&window);
    assert_eq!(asked.heading().unwrap(), "Could Not Save Safe");
    assert!(window.is_visible());
    respond(&window, "cancel");
    assert!(window.is_visible());
    assert!(database.session().is_dirty());

    // Writable again, it saves by itself.
    set_mode(&directory, 0o700);
    wait_until("the retry", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Held"]);
    wait_until("no banner", || banner_shown(&database).is_none());

    // Given up on purpose, nothing is written.
    set_mode(&directory, 0o500);
    row::<adw::EntryRow>(&page, "_Title").set_text("Lost");
    wait_until("the banner", || banner_shown(&database).is_some());
    app.activate_action("quit", None);
    respond(&window, "discard");
    wait_until("the window to close", || !window.is_visible());
    // Nothing may write it from now on, though it could. A write that was
    // already under way is let finish (and fail) first.
    let session = database.session();
    wait_until("the worker", || !session.is_busy());
    set_mode(&directory, 0o700);
    spin(300);
    database.session().save_before_exit_blocking();
    assert_eq!(entry_titles(&path), ["Held"]);
}

fn locked_holding_changes(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("held", one_entry);
    let directory = path.parent().unwrap().to_owned();
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    set_mode(&directory, 0o500);
    row::<adw::EntryRow>(&page, "_Title").set_text("Held");
    settle(&database);
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    let session = database.session();
    wait_until("the worker", || !session.is_busy());
    assert!(session.is_locked() && session.is_dirty());
    let unlock_page = window.unlock_page().unwrap();
    wait_until("the banner", || unlock_page.banner_text().is_some());
    shoot("locked-holding");

    app.activate_action("quit", None);
    let asked: adw::AlertDialog = dialog(&window);
    assert!(asked.body().contains("locked and holds changes"));
    respond(&window, "cancel");
    assert!(window.is_visible());

    set_mode(&directory, 0o700);
    let database = unlock(&window, PASSWORD);
    assert_eq!(database.session(), session);
    assert!(has_item(&database, "Held"));
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Held"]);
}

fn quit_with_two_dialogs(app: &adw::Application) {
    settings::set_save_automatically(true);
    let first = safe_in("first", one_entry);
    let second = safe_in("second", one_entry);
    let (window, database) = open(app, &first);
    let (other_window, other) = open(app, &second);
    assert_ne!(database.session(), other.session());
    for (database, title) in [(&database, "One"), (&other, "Two")] {
        let id = item(database, "Mail").id;
        let page = open_page(database, id);
        row::<adw::EntryRow>(&page, "_Title").set_text(title);
    }
    activate(&window, "win.db.settings");
    activate(&window, "win.about");
    spin(200);
    app.activate_action("quit", None);
    wait_until("both windows to close", || {
        !window.is_visible() && !other_window.is_visible()
    });
    assert_eq!(entry_titles(&first), ["One"]);
    assert_eq!(entry_titles(&second), ["Two"]);
}

fn change_credentials(app: &adw::Application) {
    let path = safe_in("credentials", one_entry);
    let directory = path.parent().unwrap().to_owned();
    let (window, database) = open(app, &path);
    let dialog = settings_of(&window);
    spin(300);
    shoot("settings-details");
    let current = row::<adw::PasswordEntryRow>(&dialog, "Current Password");
    let new = row::<adw::PasswordEntryRow>(&dialog, "New Password");
    let confirm = row::<adw::PasswordEntryRow>(&dialog, "Confirm New Password");
    let apply = button(&dialog, "_Apply Changes");
    let fill = |old: &str, password: &str| {
        current.set_text(old);
        new.set_text(password);
        confirm.set_text(password);
        settle(&database);
    };
    fill("wrong", "next");
    assert!(!apply.is_sensitive());
    fill(PASSWORD, "");
    apply.emit_clicked();
    settle(&database);
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_some());

    // A change that cannot be written changes nothing.
    set_mode(&directory, 0o500);
    fill(PASSWORD, "next");
    assert!(apply.is_sensitive());
    apply.emit_clicked();
    settle(&database);
    set_mode(&directory, 0o700);
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_some());
    assert!(open_file(&path, Credentials::password("next")).is_none());
    let right = database
        .session()
        .check_password(zeroize::Zeroizing::new(PASSWORD.into()));
    assert_eq!(glib::MainContext::default().block_on(right), Some(true));

    fill(PASSWORD, "next");
    assert!(apply.is_sensitive());
    apply.emit_clicked();
    wait_until("the change", || toasted(&window, "Changes Applied"));
    assert!(open_file(&path, Credentials::password("next")).is_some());
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_none());
}

fn key_file(app: &adw::Application) {
    let path = scratch("keyed.kdbx");
    let key = scratch("keyed.key");
    let window = open_window(app);
    window.create_database_in_window(&path);
    wait_until("the create page", || window.view() == View::CreateDatabase);
    let page = window.create_page().unwrap();
    page.keyfile().unwrap().generate_at(&key);
    wait_until("the key file", || page.keyfile().unwrap().key().is_some());
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o400
    );
    let bytes = std::fs::read(&key).unwrap();
    assert_eq!(bytes.len(), 128);
    let rows = all::<adw::PasswordEntryRow>(&page);
    rows[0].set_text(PASSWORD);
    rows[1].set_text(PASSWORD);
    button(&page, "C_reate").emit_clicked();
    wait_until("the safe", || button(&page, "_Open Safe").is_mapped());
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_none());
    let both = Credentials::password(PASSWORD).with_key(bytes, KeySource::Fixed);
    assert!(open_file(&path, both).is_some());

    button(&page, "_Open Safe").emit_clicked();
    wait_until("the unlock page", || window.view() == View::UnlockDatabase);
    try_password(&window, PASSWORD);
    wait_until("the refusal", || toasted(&window, "Failed to unlock Safe"));
    let unlock_page = window.unlock_page().unwrap();
    unlock_page.keyfile().unwrap().select(&key);
    wait_until("the key file", || {
        unlock_page.keyfile().unwrap().key().is_some()
    });
    unlock(&window, PASSWORD);

    // It is remembered for the next time.
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    let unlock_page = window.unlock_page().unwrap();
    wait_until("the remembered key file", || {
        unlock_page.keyfile().unwrap().path() == Some(key.clone())
    });
    wait_until("the key", || unlock_page.keyfile().unwrap().key().is_some());
    unlock(&window, PASSWORD);
}

fn odd_one_time_passwords(app: &adw::Application) {
    let path = safe_in("otp", |safe, root| {
        let hotp = safe.add_entry(root, "Counter", "", "").unwrap();
        safe.set_otp(hotp, "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")
            .unwrap();
        let broken = safe.add_entry(root, "Broken", "", "").unwrap();
        safe.set_otp(broken, "otpauth://totp/x?secret=!!!").unwrap();
    });
    let (window, database) = open(app, &path);
    assert_eq!(listed(&database), ["Counter", "Broken"]);
    let counter = open_page(&database, item(&database, "Counter").id);
    spin(300);
    WidgetExt::activate_action(&counter, "entry.copy_otp", None).unwrap();
    let broken = open_page(&database, item(&database, "Broken").id);
    spin(300);
    assert!(
        row::<adw::PasswordEntryRow>(&broken, "One-_Time Password Secret").has_css_class("error")
    );
    assert!(!database.session().is_dirty());
    drop(window);
}

fn dialogs(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("dialogs", |safe, root| {
        let group = safe.add_group(root, "Work", None, "").unwrap();
        let id = safe.add_entry(group, "Mail", "me", "a").unwrap();
        safe.set_notes(id, "needle in the notes").unwrap();
        safe.add_entry(root, "Other", "", "a").unwrap();
    });
    let (window, database) = open(app, &path);
    database.browse(item(&database, "Work").id);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    assert_eq!(page.window_title(), "Work \u{27e9} Mail");

    activate(&window, "win.entry.references");
    type References = cipher_gtk::widgets::references_dialog::ReferencesDialog;
    let references: References = dialog(&window);
    let entry = all::<gtk::Entry>(&references).remove(0);
    let hex = id.hex();
    assert_eq!(entry.text(), format!("{{REF:P@I:{hex}}}"));
    references.activate_action("reference.U", None).unwrap();
    assert_eq!(entry.text(), format!("{{REF:U@I:{hex}}}"));
    references.force_close();
    spin(400);

    activate(&window, "win.element.properties");
    type Properties = cipher_gtk::widgets::properties_dialog::PropertiesDialog;
    let properties: Properties = dialog(&window);
    wait_until("the times", || {
        all::<adw::ActionRow>(&properties)
            .iter()
            .all(|row| row.subtitle().is_some_and(|text| !text.is_empty()))
    });
    assert!(labels(&properties).iter().any(|l| l == &hex.to_uppercase()));
    properties.force_close();
    spin(400);

    button_tip(&page, "Edit in a Window").emit_clicked();
    type Notes = cipher_gtk::widgets::notes_dialog::NotesDialog;
    let notes: Notes = dialog(&window);
    let view = all::<gtk::TextView>(&notes).remove(0);
    view.buffer().set_text("changed in the window");
    settle(&database);
    assert_eq!(&*item(&database, "Mail").notes, "changed in the window");
    notes.force_close();
    spin(400);

    let settings = settings_of(&window);
    wait_until("the audit", || {
        row::<adw::ActionRow>(&settings, "Reused Passwords").subtitle() == Some("1".into())
    });
    row::<adw::EntryRow>(&settings, "Name").set_text("My safe");
    settle(&database);
    assert_eq!(database.snapshot().name, "My safe");
    assert_eq!(
        row::<adw::ActionRow>(&settings, "Encryption Algorithm")
            .subtitle()
            .unwrap(),
        "ChaCha20 256-bit"
    );
    settings.set_visible_page_name("report_page");
    shoot("settings-audit");

    // Locking takes the dialogs with it.
    activate(&window, "win.db.lock");
    wait_until("no dialog", || window.visible_dialog().is_none());

    // The clipboard is emptied again.
    let database = unlock(&window, PASSWORD);
    settings::settings().set_int("clear-clipboard", 1).unwrap();
    database.copy_password(item(&database, "Mail").id);
    wait_until("the copy", || toasted(&window, "Password copied"));
    assert!(on_clipboard(&window));
    // There is no keyboard here, so the window is never the active one and the
    // clipboard waits for that to change.
    spin(2500);
    window.notify("is-active");
    assert!(!on_clipboard(&window));
}

fn merge_and_copy(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("copies", one_entry);
    let (window, database) = open(app, &path);
    let copy = scratch("a copy.kdbx");
    database.save_copy_to(copy.clone());
    wait_until("the copy", || toasted(&window, "Copy saved"));
    assert_eq!(entry_titles(&copy), ["Mail"]);
    database.save_copy_to(path.clone());
    assert!(toasted(&window, "That is the safe that is open"));
    wait_button(&window, "_Choose Another");

    let mut other = open_file(&copy, Credentials::password(PASSWORD)).unwrap();
    other.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Added to the copy", "", "").unwrap();
    });
    other.save();
    database.merge_file(copy.clone());
    wait_until("the merge", || {
        toasted(&window, "Merged a copy of this safe: 1 entry changed")
    });
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Added to the copy", "Mail"]);

    let stranger = scratch("stranger.kdbx");
    make_safe(&stranger, "not this one", |_, _| {});
    database.merge_file(stranger);
    let asked: adw::AlertDialog = dialog(&window);
    assert_eq!(asked.widget_name(), KEY_DIALOG);
    respond(&window, "cancel");

    // Another safe that happens to have the same password: asked first.
    let other = scratch("another safe.kdbx");
    make_safe(&other, PASSWORD, |safe, root| {
        safe.add_entry(root, "From elsewhere", "", "").unwrap();
    });
    let asked = |window: &Window| {
        wait_until("the question", || {
            window
                .visible_dialog()
                .is_some_and(|dialog| dialog.widget_name() == OTHER_SAFE_DIALOG)
        });
    };
    database.merge_file(other.clone());
    asked(&window);
    respond(&window, "cancel");
    settle(&database);
    assert!(!has_item(&database, "From elsewhere"));
    database.merge_file(other);
    asked(&window);
    respond(&window, "merge");
    wait_until("the merge", || has_item(&database, "From elsewhere"));
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(
        entry_titles(&path),
        ["Added to the copy", "From elsewhere", "Mail"]
    );
}

// The wrapper around the session, by itself.

fn session_without_widgets(_app: &adw::Application) {
    let path = safe_in("seam", one_entry);

    // Every way of not opening has its own error.
    let unlock_error = |path: &Path, password: &str| {
        let session = SafeSession::new(path);
        let answer = run(session.unlock(key(password), None)).expect("an answer");
        let Err(error) = answer else {
            panic!("it must not open");
        };
        assert!(session.is_locked());
        format!("{error:?}").replacen("Open(", "", 1)
    };
    assert!(unlock_error(&path, "wrong").starts_with("WrongCredentials"));
    assert!(unlock_error(&scratch("missing.kdbx"), PASSWORD).starts_with("NotFound"));
    let garbage = scratch("garbage.kdbx");
    std::fs::write(&garbage, b"this is no safe").unwrap();
    let damaged = unlock_error(&garbage, PASSWORD);
    let old = scratch("old.kdb");
    std::fs::copy(&path, &old).unwrap();
    assert!(unlock_error(&old, PASSWORD).starts_with("Unsupported"));
    let cut = scratch("cut.kdbx");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
    println!(
        "    garbage: {damaged}; cut short: {}",
        unlock_error(&cut, PASSWORD)
    );

    let session = SafeSession::new(&path);
    let reported: std::rc::Rc<std::cell::RefCell<Vec<Changes>>> = Default::default();
    let seen = reported.clone();
    session.connect_changed(move |_, changes| seen.borrow_mut().push(changes.clone()));
    run(session.unlock(key(PASSWORD), None))
        .expect("an answer")
        .expect("it opens");
    assert!(!session.is_locked() && !session.is_dirty() && !session.is_busy());
    let snapshot = session.snapshot();
    let root = snapshot.root_uuid();
    let mail = snapshot.entries().next().unwrap().id;
    assert!(reported.borrow().last().unwrap().added.contains(&mail));

    // An edit is dirty at once, and reports what it did.
    reported.borrow_mut().clear();
    let added = session.edit(move |safe| {
        safe.set_name(mail, "Post").unwrap();
        safe.add_entry(root, "New", "", "").unwrap()
    });
    assert!(session.is_dirty() && session.is_busy());
    let added = run(added).expect("an answer");
    assert_eq!(reported.borrow().len(), 1);
    assert_eq!(reported.borrow()[0].added, [added]);
    assert!(reported.borrow()[0].changed.contains(&mail));

    // Another safe is none of its business.
    let other = SafeSession::new(&safe_in("seam-other", one_entry));
    run(other.unlock(key(PASSWORD), None)).unwrap().unwrap();
    assert!(!other.is_dirty());

    // Saving before leaving reports once.
    let first = run(session.save_before_exit());
    assert!(
        matches!(first, Some(cipher_core::ExitOutcome::Saved)),
        "{first:?}"
    );
    assert!(run(session.save_before_exit()).is_none());
    assert!(!session.is_dirty());
    assert_eq!(entry_titles(&path), ["New", "Post"]);

    // Locking twice is locking once.
    let first = run(session.lock());
    assert!(session.is_locked());
    assert!(session.snapshot().items.is_empty());
    assert!(run(session.lock()).is_none(), "after {first:?}");
    assert!(run(session.edit(|safe| safe.root_uuid())).is_none());
}

fn quit_asks(app: &adw::Application) {
    settings::set_save_automatically(false);
    let path = safe_in("asks", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    row::<adw::EntryRow>(&page, "_Title").set_text("Asked");
    settle(&database);
    activate(&window, "win.db.settings");
    activate(&window, "win.about");
    spin(200);
    app.activate_action("quit", None);
    let asked: adw::AlertDialog = dialog(&window);
    assert_eq!(asked.heading().unwrap(), "Unsaved Changes");
    assert_eq!(entry_titles(&path), ["Mail"]);
    respond(&window, "cancel");
    assert!(window.is_visible());
    app.activate_action("quit", None);
    respond(&window, "save");
    wait_until("the window to close", || !window.is_visible());
    assert_eq!(entry_titles(&path), ["Asked"]);
}
