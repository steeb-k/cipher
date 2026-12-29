// SPDX-License-Identifier: GPL-3.0-only
//! Attempts to lose something: edits that meet a save, a lock, an outside change
//! or a failure, and keys that change in parts. Everything that was typed has to
//! be in the file or be reported. Runs like `safes.rs`.

mod common;

use std::path::Path;
use std::process::ExitCode;

use adw::prelude::*;
use cipher_core::{Credentials, KeySource, Safe, Uuid};
use cipher_gtk::config_manager as settings;
use cipher_gtk::entry_page::EntryPage;
use cipher_gtk::unlocked_database::UnlockedDatabase;
use cipher_gtk::widgets::window::{View, Window};
use common::*;
use gtk::glib;

const TESTS: &[Test] = &[
    ("typing_while_a_merge_arrives", typing_during_merge),
    ("focus_survives_a_merge", focus_survives_merge),
    ("draft_stays_out_of_the_file", draft_stays_out),
    ("viewing_changes_nothing", viewing_changes_nothing),
    ("a_panic_is_reported_and_survived", panic_is_survived),
    ("edits_race_a_save_a_lock_and_a_quit", races),
    ("quit_right_after_lock", quit_right_after_lock),
    ("new_safe_while_changes_are_held", new_safe_while_held),
    ("set_aside_is_said", set_aside),
    ("deleted_and_damaged_files", deleted_and_damaged),
    ("one_file_under_two_names", two_names),
    ("key_changes_in_parts", key_changes_in_parts),
    ("a_failed_key_change_keeps_the_old_key", failed_key_change),
    ("key_file_only_safe_of_another_program", key_file_only),
    ("key_file_still_being_read", key_file_loading),
    ("create_page_focus", create_page_focus),
    ("unlock_page_focus_after_lock", unlock_page_focus),
    ("inactivity_lock_with_a_dialog_open", inactivity_lock),
    ("clipboard_is_marked_secret", clipboard),
    ("quit_in_a_conflict", quit_in_a_conflict),
    ("two_sessions_on_one_file", two_sessions),
    ("a_merge_in_selection_mode", merge_in_selection_mode),
    ("clipboard_clears_wherever_the_focus_is", clipboard_focus),
    ("what_is_copied_by_hand_is_secret_too", copied_by_hand),
    (
        "clipboard_of_the_generator_is_secret_and_cleared",
        clipboard_generator,
    ),
    ("full_disk", full_disk),
    ("inactivity_timer", inactivity_timer),
    ("secrets_after_lock", secrets_after_lock),
    ("one_edit_in_other_safes", other_safes),
    ("pictures", pictures),
    ("back_right_after_saving_a_new_entry", back_after_saving),
    ("deleted_on_a_phone", deleted_on_a_phone),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

/// Changes the file as another device would.
fn elsewhere<T>(path: &Path, change: impl FnOnce(&mut Safe) -> T) {
    let mut session = open_file(path, Credentials::password(PASSWORD)).expect("opens");
    session.edit(change).expect("unlocked");
    assert!(session.save().status != cipher_core::Status::Unchanged);
}

fn title(page: &EntryPage) -> adw::EntryRow {
    row::<adw::EntryRow>(page, "_Title")
}

fn notes(path: &Path, id: Uuid) -> String {
    read_file(path, |safe| {
        let entry = safe.entry(id).expect("the entry");
        entry.notes().map(|text| text.to_string())
    })
    .unwrap_or_default()
}

fn typing_during_merge(app: &adw::Application) {
    let path = safe_in("typing", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    elsewhere(&path, |safe| safe.set_notes(id, "from the phone").unwrap());
    // Typed letter by letter from before the merge until after it.
    activate(&window, "win.db.save");
    let word = "typed meanwhile";
    for end in 1..=word.len() {
        let page = database.entry_page().expect("an entry page");
        title(&page).set_text(&word[..end]);
        spin(if end % 3 == 0 { 15 } else { 0 });
    }
    settle(&database);
    spin(200);
    settle(&database);
    let now = database.entry_page().unwrap();
    assert_ne!(now, page, "the page shows the state before the merge");
    assert_eq!(title(&now).text(), word);
    // Typed after the new page was asked for and before it is there.
    database.reload_page();
    let word = "typed in between";
    title(&now).set_text(word);
    settle(&database);
    spin(200);
    let now = database.entry_page().unwrap();
    assert_eq!(title(&now).text(), word, "the page is behind the safe");
    save(&window, &database);
    assert_eq!(entry_titles(&path), [word]);
    assert_eq!(notes(&path, id), "from the phone");
}

fn focus_survives_merge(app: &adw::Application) {
    let path = safe_in("focus", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    let old = title(&page);
    old.grab_focus();
    old.set_position(2);
    elsewhere(&path, |safe| safe.set_notes(id, "other").unwrap());
    save(&window, &database);
    wait_until("the new page", || {
        database.entry_page() != Some(page.clone())
    });
    let new = title(&database.entry_page().unwrap());
    let focus = gtk::prelude::GtkWindowExt::focus(&window).expect("no focus");
    assert!(focus.is_ancestor(&new), "the keyboard went elsewhere");
    assert_eq!(new.position(), 2);
}

fn draft_stays_out(app: &adw::Application) {
    let path = safe_in("draft", one_entry);
    let (window, database) = open(app, &path);
    let mail = item(&database, "Mail").id;
    activate(&window, "win.db.add_entry");
    wait_until("the new entry", || database.entry_page().is_some());
    let draft = database.entry_page().unwrap().id().unwrap();
    // Something else is saved, and something arrives.
    database.apply(move |safe| safe.set_name(mail, "Post"));
    settle(&database);
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["Post"]);
    assert_eq!(read_file(&path, |safe| safe.entries().count()), 1);
    elsewhere(&path, |safe| safe.set_notes(mail, "x").unwrap());
    save(&window, &database);
    assert_eq!(database.open_id(), Some(draft), "taken away from the user");
    title(&database.entry_page().unwrap()).set_text("Kept");
    settle(&database);
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["Kept", "Post"]);
}

fn viewing_changes_nothing(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("viewing", |safe, root| {
        one_entry(safe, root);
        safe.add_entry(root, "Other", "you", "x").unwrap();
    });
    let before = std::fs::read(&path).unwrap();
    let (window, database) = open(app, &path);
    for title in ["Mail", "Other", "Mail"] {
        open_page(&database, item(&database, title).id);
    }
    activate(&window, "win.db.add_entry");
    settle(&database);
    activate(&window, "win.go_back");
    settle(&database);
    assert!(!database.session().is_dirty());
    spin(2500);
    activate(&window, "win.db.lock");
    wait_until("the worker", || !database.session().is_busy());
    assert!(
        std::fs::read(&path).unwrap() == before,
        "written for nothing"
    );
    let history = read_file(&path, |safe| {
        safe.entries()
            .map(|entry| entry.history().count())
            .sum::<usize>()
    });
    assert_eq!(history, 0);
}

fn panic_is_survived(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("panic", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    database.apply(move |safe| -> Result<(), cipher_core::Error> {
        safe.set_name(id, "Before the panic")?;
        panic!("on purpose");
    });
    wait_until("the message", || {
        window
            .notifications()
            .iter()
            .any(|message| message.starts_with("Something went wrong"))
    });
    settle(&database);
    // The session goes on, and nothing that was done is lost.
    let page = open_page(&database, id);
    row::<adw::EntryRow>(&page, "_Username").set_text("after");
    settle(&database);
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Before the panic"]);
    let user = read_file(&path, |safe| {
        let entry = safe.entry(id).unwrap();
        entry.username().map(|text| text.to_string())
    });
    assert_eq!(user.as_deref(), Some("after"));
    assert!(banner_shown(&database).is_none());
}

fn races(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("races", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let page = open_page(&database, id);
    for round in 0..25 {
        title(&page).set_text(&format!("save {round}"));
        activate(&window, "win.db.save");
        title(&page).set_text(&format!("later {round}"));
    }
    activate(&window, "win.db.lock");
    wait_until("the lock", || !database.session().is_busy());
    assert_eq!(entry_titles(&path), ["later 24"]);

    // An edit that comes after the lock is refused, not swallowed later.
    let late = run(database
        .session()
        .edit(move |safe| safe.set_name(id, "too late")));
    assert!(late.is_none());

    let database = unlock(&window, PASSWORD);
    let page = open_page(&database, id);
    activate(&window, "win.db.save");
    title(&page).set_text("quit");
    app.activate_action("quit", None);
    wait_until("the window to close", || !window.is_visible());
    assert_eq!(entry_titles(&path), ["quit"]);
}

fn quit_right_after_lock(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("lockquit", one_entry);
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    title(&page).set_text("Locked away");
    gtk::prelude::WidgetExt::activate_action(&window, "win.db.lock", None).unwrap();
    app.activate_action("quit", None);
    wait_until("the window to close", || {
        assert!(window.visible_dialog().is_none(), "asked for nothing");
        !window.is_visible()
    });
    assert_eq!(entry_titles(&path), ["Locked away"]);
}

/// Locked with changes that could be written nowhere.
fn hold(
    app: &adw::Application,
    name: &str,
) -> (
    cipher_gtk::widgets::window::Window,
    cipher_gtk::safe::SafeSession,
    std::path::PathBuf,
) {
    settings::set_save_automatically(true);
    let path = safe_in(name, one_entry);
    let directory = path.parent().unwrap().to_owned();
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    set_mode(&directory, 0o500);
    title(&page).set_text("Held");
    settle(&database);
    activate(&window, "win.db.lock");
    let session = database.session();
    wait_until("the worker", || !session.is_busy());
    assert!(session.is_dirty());
    (window, session, path)
}

fn new_safe_while_held(app: &adw::Application) {
    let (window, session, path) = hold(app, "heldnew");
    let before = app.windows().len();
    window.create_database_in_window(&scratch("another.kdbx"));
    spin(200);
    assert_eq!(app.windows().len(), before + 1, "no window of its own");
    set_mode(path.parent().unwrap(), 0o700);
    let database = unlock(&window, PASSWORD);
    assert_eq!(database.session(), session, "the changes were dropped");
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Held"]);
}

fn set_aside(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("aside", one_entry);
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    // Another password: this cannot be merged, and must not be overwritten.
    make_safe(&path, "other password", one_entry);
    let theirs = std::fs::read(&path).unwrap();
    title(&page).set_text("Aside");
    activate(&window, "win.db.lock");
    wait_until("the worker", || !database.session().is_busy());
    assert!(std::fs::read(&path).unwrap() == theirs, "overwritten");
    let unlock_page = window.unlock_page().unwrap();
    wait_until("the banner", || unlock_page.banner_text().is_some());
    println!("    {}", unlock_page.banner_text().unwrap());
    shoot("set-aside");
    // They are still there, and that is said, with the other password too.
    unlock(&window, "other password");
    assert!(window
        .notifications()
        .iter()
        .any(|message| message.contains("set aside earlier")));
}

fn deleted_and_damaged(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("gone", one_entry);
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    std::fs::remove_file(&path).unwrap();
    title(&page).set_text("Back again");
    settle(&database);
    save(&window, &database);
    let there = path.exists();
    println!(
        "    deleted: written {there}, banner {:?}",
        banner_shown(&database)
    );
    assert!(there || banner_shown(&database).is_some(), "silent");
    if there {
        assert_eq!(entry_titles(&path), ["Back again"]);
    }

    let bytes = b"not a safe at all".to_vec();
    std::fs::write(&path, &bytes).unwrap();
    title(&database.entry_page().unwrap()).set_text("In memory");
    settle(&database);
    activate(&window, "win.db.save");
    settle(&database);
    wait_until("the message", || {
        banner_shown(&database).is_some() || window.visible_dialog().is_some()
    });
    assert!(
        std::fs::read(&path).unwrap() == bytes,
        "overwritten unasked"
    );
    assert!(database.session().is_dirty());
}

fn two_names(app: &adw::Application) {
    let path = safe_in("names", one_entry);
    let link = path.with_file_name("link.kdbx");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let (_window, _database) = open(app, &path);
    let second = open_window(app);
    second.start_database_opening_routine(&link);
    try_password(&second, PASSWORD);
    spin(500);
    // Sent to the window that has it, and this page is left.
    assert_eq!(second.view(), View::Welcome, "opened twice");
    let third = open_window(app);
    third.create_database_in_window(&link);
    assert_ne!(third.view(), View::CreateDatabase, "about to be replaced");
}

fn with_key(password: &str, key: &[u8]) -> Credentials {
    Credentials::password(password).with_key(key.to_vec(), KeySource::Fixed)
}

fn key_changes_in_parts(app: &adw::Application) {
    let path = safe_in("parts", one_entry);
    let first = path.with_file_name("first.key");
    let second = path.with_file_name("second.key");
    std::fs::write(&first, [1u8; 200]).unwrap();
    std::fs::write(&second, [2u8; 200]).unwrap();
    let (one, two) = ([1u8; 200], [2u8; 200]);
    let opens = |credentials: Credentials| open_file(&path, credentials).is_some();
    let (window, database) = open(app, &path);
    let dialog = settings_of(&window);
    settle(&database);
    let current = row::<adw::PasswordEntryRow>(&dialog, "Current Password");
    let new = row::<adw::PasswordEntryRow>(&dialog, "New Password");
    let confirm = row::<adw::PasswordEntryRow>(&dialog, "Confirm New Password");
    let apply = button(&dialog, "_Apply Changes");
    let keyfile = dialog.keyfile().unwrap();
    let fill = |old: &str, password: &str| {
        current.set_text(old);
        new.set_text(password);
        confirm.set_text(password);
        settle(&database);
        assert!(apply.is_sensitive());
        apply.emit_clicked();
        spin(100);
    };
    let applied = || {
        wait_until("the change", || {
            current.text().is_empty() && !database.session().is_busy()
        });
        settle(&database);
    };

    // A key file is added and the password kept, which has to be said.
    keyfile.select(&first);
    fill(PASSWORD, "");
    respond(&window, "cancel");
    assert!(opens(Credentials::password(PASSWORD)));
    current.set_text("");
    fill(PASSWORD, "");
    respond(&window, "keep");
    applied();
    assert!(opens(with_key(PASSWORD, &one)));
    assert!(!opens(Credentials::password(PASSWORD)));

    // Another password: the key file stays.
    assert!(keyfile.has_current());
    shoot("settings-key-in-use");
    fill(PASSWORD, "second");
    applied();
    assert!(opens(with_key("second", &one)), "the key file was dropped");
    assert!(
        !opens(Credentials::password("second")),
        "weaker than before"
    );

    // Another key file: the password stays.
    keyfile.select(&second);
    fill("second", "");
    respond(&window, "keep");
    applied();
    assert!(opens(with_key("second", &two)));

    // Only the key file.
    fill("second", "");
    respond(&window, "remove");
    applied();
    assert!(opens(with_key("", &two)));

    // Neither is refused.
    button_tip(&dialog, "Remove Keyfile").emit_clicked();
    settle(&database);
    assert!(apply.is_sensitive());
    apply.emit_clicked();
    spin(300);
    assert!(opens(with_key("", &two)));
    assert!(!opens(Credentials::password("")));

    // And back to only a password.
    new.set_text(PASSWORD);
    confirm.set_text(PASSWORD);
    settle(&database);
    apply.emit_clicked();
    wait_until("the change", || opens(Credentials::password(PASSWORD)));
    settle(&database);
    assert!(!keyfile.has_current());
    assert_eq!(entry_titles(&path), ["Mail"]);
}

fn failed_key_change(app: &adw::Application) {
    let path = safe_in("failedkey", one_entry);
    let key = path.with_file_name("some.key");
    std::fs::write(&key, [3u8; 99]).unwrap();
    let directory = path.parent().unwrap().to_owned();
    let (window, database) = open(app, &path);
    let dialog = settings_of(&window);
    dialog.keyfile().unwrap().select(&key);
    spin(200);
    set_mode(&directory, 0o500);
    row::<adw::PasswordEntryRow>(&dialog, "Current Password").set_text(PASSWORD);
    row::<adw::PasswordEntryRow>(&dialog, "New Password").set_text("new");
    row::<adw::PasswordEntryRow>(&dialog, "Confirm New Password").set_text("new");
    settle(&database);
    button(&dialog, "_Apply Changes").emit_clicked();
    spin(200);
    settle(&database);
    set_mode(&directory, 0o700);
    dialog.force_close();
    let id = item(&database, "Mail").id;
    database.apply(move |safe| safe.set_name(id, "Still the old key"));
    settle(&database);
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["Still the old key"]);
    activate(&window, "win.db.lock");
    unlock(&window, PASSWORD);
}

fn key_file_only(app: &adw::Application) {
    let path = safe_in("keyonly", |_, _| {});
    let key = path.with_file_name("only.key");
    std::fs::write(&key, [7u8; 150]).unwrap();
    let credentials = Credentials::new(None).with_key(vec![7u8; 150], KeySource::Fixed);
    let mut session = open_file(&path, Credentials::password(PASSWORD)).unwrap();
    session
        .change_credentials(credentials.clone(), None)
        .unwrap();
    drop(session);
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    let page = window.unlock_page().unwrap();
    page.keyfile().unwrap().select(&key);
    let database = unlock(&window, "");
    // It goes on without a password after a save.
    database.apply(|safe| {
        safe.set_database_name("Changed");
        Ok(())
    });
    settle(&database);
    save(&window, &database);
    assert!(open_file(&path, credentials).is_some());
}

/// The password can be typed right after locking.
fn unlock_page_focus(app: &adw::Application) {
    let path = safe_in("lockfocus", one_entry);
    let (window, database) = open(app, &path);
    activate(&window, "win.db.add_entry");
    settle(&database);
    // Where typing goes without a focus.
    database.set_search_active(true);
    spin(300);
    activate(&window, "win.db.lock");
    spin(500);
    let focus = gtk::prelude::GtkWindowExt::focus(&window).expect("no focus");
    assert!(focus.is_ancestor(&password_row(&window)));
}

/// Typing goes into the first row, not into the one that confirms it.
fn create_page_focus(app: &adw::Application) {
    let window = open_window(app);
    window.create_new_database(&scratch("focus-new.kdbx"));
    spin(500);
    let rows = all::<adw::PasswordEntryRow>(&window.create_page().unwrap());
    let focus = gtk::prelude::GtkWindowExt::focus(&window).expect("no focus");
    assert!(focus.is_ancestor(&rows[0]));
}

fn key_file_loading(app: &adw::Application) {
    let path = scratch("loading.kdbx");
    let key = scratch("loading.key");
    std::fs::write(&key, vec![9u8; 4 << 20]).unwrap();
    let window = open_window(app);
    window.create_database_in_window(&path);
    let page = window.create_page().unwrap();
    let rows = all::<adw::PasswordEntryRow>(&page);
    rows[0].set_text(PASSWORD);
    rows[1].set_text(PASSWORD);
    page.keyfile().unwrap().select(&key);
    assert!(page.keyfile().unwrap().key().is_none(), "read already");
    button(&page, "C_reate").emit_clicked();
    wait_until("the safe", || button(&page, "_Open Safe").is_mapped());
    assert!(
        open_file(&path, Credentials::password(PASSWORD)).is_none(),
        "the key file was left out"
    );
    assert!(open_file(&path, with_key(PASSWORD, &vec![9u8; 4 << 20])).is_some());

    // One that cannot be read stops it.
    let path = scratch("loading-not.kdbx");
    window.create_database_in_window(&path);
    let page = window.create_page().unwrap();
    let rows = all::<adw::PasswordEntryRow>(&page);
    rows[0].set_text(PASSWORD);
    rows[1].set_text(PASSWORD);
    page.keyfile().unwrap().select(&scratch("no-such.key"));
    button(&page, "C_reate").emit_clicked();
    spin(500);
    assert!(!path.exists(), "made without the key file");
}

fn inactivity_lock(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("inactive", one_entry);
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    title(&page).set_text("Typed last");
    activate(&window, "win.db.settings");
    database.lock_safe();
    wait_until("the lock", || !database.session().is_busy());
    assert!(window.visible_dialog().is_none(), "a dialog stayed open");
    assert_eq!(window.view(), View::UnlockDatabase);
    assert_eq!(entry_titles(&path), ["Typed last"]);
}

fn clipboard(app: &adw::Application) {
    let path = safe_in("clip", one_entry);
    let (window, database) = open(app, &path);
    let _keyboard = Keyboard::new(&window);
    database.copy_password(item(&database, "Mail").id);
    settle(&database);
    wait_until("the copy", || toasted(&window, "Password copied"));
    assert_eq!(secret_hint(&window), "secret");
    let text = run(window.clipboard().read_text_future()).unwrap();
    assert_eq!(text.as_deref(), Some("hunter2"));
}

/// What clipboard managers are told about the copy.
#[track_caller]
fn secret_hint(window: &Window) -> String {
    // GTK does not know the type of a clipboard that is not its own.
    if let Some(offered) = seen_outside(&["-l"]) {
        assert!(offered.contains("x-kde-passwordManagerHint"), "{offered}");
        return seen_outside(&["-n", "-t", "x-kde-passwordManagerHint"]).unwrap_or_default();
    }
    let clipboard = window.clipboard();
    let (stream, _) =
        run(clipboard.read_future(&["x-kde-passwordManagerHint"], glib::Priority::DEFAULT))
            .expect("the hint");
    let bytes = run(stream.read_bytes_future(64, glib::Priority::DEFAULT)).expect("its value");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// With no safe open the generator copies the same way.
fn clipboard_generator(app: &adw::Application) {
    let window = open_window(app);
    assert!(window.unlocked_safe().is_none());
    settings::settings().set_int("clear-clipboard", 1).unwrap();
    let _keyboard = Keyboard::new(&window);
    app.activate_action("password_generator", None);
    wait_until("the generator", || window.visible_dialog().is_some());
    let generator = window.visible_dialog().unwrap();
    let copy = all::<gtk::Button>(&generator)
        .into_iter()
        .find(|button| button.label().as_deref() == Some("_Copy"))
        .expect("no copy button");
    copy.emit_clicked();
    wait_until("the copy", || on_clipboard(&window));
    assert_eq!(secret_hint(&window), "secret");
    let text = run(window.clipboard().read_text_future()).unwrap();
    assert!(text.is_some_and(|text| !text.is_empty()));
    wait_until("the clearing", || !on_clipboard(&window));
}

fn quit_in_a_conflict(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("conflictquit", one_entry);
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    make_safe(&path, "other password", one_entry);
    let theirs = std::fs::read(&path).unwrap();
    title(&page).set_text("Mine");
    app.activate_action("quit", None);
    wait_until("the question", || window.visible_dialog().is_some());
    assert!(window.is_visible());
    assert!(std::fs::read(&path).unwrap() == theirs, "overwritten");
    respond(&window, "cancel");
    assert!(database.session().is_dirty());
    assert!(has_item(&database, "Mine"));
}

/// As two running copies of the application would.
fn two_sessions(app: &adw::Application) {
    let path = safe_in("twosessions", |safe, root| {
        one_entry(safe, root);
        safe.add_entry(root, "Other", "", "").unwrap();
    });
    let (window, database) = open(app, &path);
    let second = cipher_gtk::safe::SafeSession::new(&path);
    run(second.unlock(key(PASSWORD), None)).unwrap().unwrap();
    let (mail, other) = (item(&database, "Mail").id, item(&database, "Other").id);
    for round in 0..8 {
        let (mine, theirs) = (format!("m{round}"), format!("t{round}"));
        database.apply(move |safe| safe.set_name(mail, &mine));
        drop(second.edit(move |safe| safe.set_name(other, &theirs)));
        WidgetExt::activate_action(&window, "win.db.save", None).unwrap();
        run(second.save_before_exit());
        settle(&database);
    }
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["m7", "t7"]);
}

fn merge_in_selection_mode(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("selecting", |safe, root| {
        one_entry(safe, root);
        safe.add_entry(root, "Other", "", "").unwrap();
    });
    let (window, database) = open(app, &path);
    let mail = item(&database, "Mail").id;
    database.set_selection_mode(true);
    let store = database.panel().store();
    for at in 0..store.n_items() {
        let element = store
            .item(at)
            .and_downcast::<cipher_gtk::element::Element>();
        element.unwrap().set_selected(true);
    }
    elsewhere(&path, |safe| safe.delete(mail).unwrap());
    save(&window, &database);
    assert_eq!(listed(&database), ["Other"]);
    activate(&window, "win.db.lock");
    wait_until("the worker", || !database.session().is_busy());
    assert_eq!(entry_titles(&path), ["Other"]);
}

/// The seat has a keyboard, and with it a focus, while `wtype` runs.
/// A keyboard, and with it the focus, for as long as this lives.
struct Keyboard(std::process::Child);

impl Keyboard {
    fn new(window: &Window) -> Self {
        let keyboard = std::process::Command::new("wtype")
            // The compositor takes a clipboard only from a program that was
            // given a key or a click.
            .args(["-s", "500", "-k", "Shift_L", "-s", "60000"])
            .spawn()
            .expect("wtype");
        wait_until("the focus", || window.is_active());
        spin(800);
        Self(keyboard)
    }
}

impl Drop for Keyboard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The clipboard as another program sees it: what is offered, or the text.
/// `None` without `wl-clipboard`, or if there is nothing on it.
fn seen_outside(arguments: &[&str]) -> Option<String> {
    let mut paste = std::process::Command::new("wl-paste")
        .args(arguments)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    // This program is the one that has to answer.
    wait_until("wl-paste", || paste.try_wait().unwrap().is_some());
    let mut output = String::new();
    std::io::Read::read_to_string(&mut paste.stdout.take()?, &mut output).ok()?;
    (!output.is_empty()).then_some(output)
}

fn clipboard_focus(app: &adw::Application) {
    let path = safe_in("focusclip", one_entry);
    let (window, database) = open(app, &path);
    let clear_after = |seconds: i32| {
        settings::settings()
            .set_int("clear-clipboard", seconds)
            .unwrap();
    };
    clear_after(3);
    let keyboard = Keyboard::new(&window);
    let mail = item(&database, "Mail").id;
    let copy = || {
        database.copy_password(mail);
        wait_until("the copy", || on_clipboard(&window));
    };
    copy();
    assert_eq!(seen_outside(&["-n"]).as_deref(), Some("hunter2"));
    let offered = seen_outside(&["-l"]).unwrap_or_default();
    assert!(offered.contains("x-kde-passwordManagerHint"), "{offered}");
    // Klipper compares the value, which GTK alone would not give.
    assert_eq!(
        seen_outside(&["-n", "-t", "x-kde-passwordManagerHint"]).as_deref(),
        Some("secret")
    );
    wait_until("the clearing", || !on_clipboard(&window));
    assert_eq!(seen_outside(&["-n"]), None);

    clear_after(1);

    // Also while the user is where the password was needed.
    let other = gtk::Window::builder().title("other").build();
    copy();
    other.present();
    wait_until("the other window", || !window.is_active());
    assert_eq!(seen_outside(&["-n"]).as_deref(), Some("hunter2"));
    spin(1800);
    assert!(!on_clipboard(&window));
    assert_eq!(seen_outside(&["-n"]), None);
    other.destroy();
    wait_until("the focus", || window.is_active());

    // What another program has copied since is not touched.
    copy();
    let mut elsewhere = std::process::Command::new("wl-copy")
        .args(["-f", "of another program"])
        .spawn()
        .expect("wl-copy");
    wait_until("the other copy", || {
        seen_outside(&["-n"]).as_deref() == Some("of another program")
    });
    spin(1800);
    assert_eq!(seen_outside(&["-n"]).as_deref(), Some("of another program"));
    let _ = elsewhere.kill();
    let _ = elsewhere.wait();

    // Nor is what was copied here since, before its own time.
    clear_after(2);
    copy();
    spin(1200);
    database.send_to_clipboard("second", "");
    spin(1200);
    assert_eq!(seen_outside(&["-n"]).as_deref(), Some("second"));
    wait_until("the clearing", || !on_clipboard(&window));

    // More than fits into a pipe, pasted here.
    let long = "long secret ".repeat(30_000);
    database.send_to_clipboard(&long, "");
    let pasted = run(window.clipboard().read_text_future()).unwrap();
    assert!(pasted.is_some_and(|pasted| pasted == long));

    // Nothing is left behind by quitting.
    copy();
    cipher_gtk::clipboard::clear_at_exit();
    wait_until("the clearing", || !on_clipboard(&window));
    window.clipboard().set_text("mine");
    cipher_gtk::clipboard::clear_at_exit();
    assert!(on_clipboard(&window));
    drop(keyboard);
}

/// Copying with the keyboard or the context menu, which the toolkit does.
fn copied_by_hand(app: &adw::Application) {
    let path = safe_in("byhand", |safe, root| {
        let id = safe.add_entry(root, "Mail", "me", "hunter2").unwrap();
        safe.set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();
        safe.set_attribute(id, "Pin", "4711", true).unwrap();
    });
    let (window, database) = open(app, &path);
    let _keyboard = Keyboard::new(&window);
    let text_of = |window: &Window| {
        assert_eq!(secret_hint(window), "secret");
        run(window.clipboard().read_text_future()).unwrap()
    };
    let page = open_page(&database, item(&database, "Mail").id);
    let texts: Vec<gtk::Text> = all::<adw::PasswordEntryRow>(&page)
        .iter()
        .map(|row| all::<gtk::Text>(row).remove(0))
        .collect();
    assert_eq!(texts.len(), 3, "password, one-time password, attribute");
    for text in &texts {
        let whole = text.text();
        text.select_region(0, -1);
        window
            .clipboard()
            .set_content(None::<&gtk::gdk::ContentProvider>)
            .unwrap();
        text.emit_copy_clipboard();
        assert!(!on_clipboard(&window), "hidden, yet copied");
        text.set_visibility(true);
        text.emit_copy_clipboard();
        assert_eq!(text_of(&window), Some(whole.clone()));
        text.select_region(1, 3);
        text.activate_action("clipboard.copy", None).unwrap();
        assert_eq!(text_of(&window).as_deref(), Some(&whole[1..3]));
    }
    // Cut, which the safe follows.
    let password = &texts[0];
    password.select_region(0, 3);
    password.emit_cut_clipboard();
    assert_eq!(text_of(&window).as_deref(), Some("hun"));
    assert_eq!(password.text(), "ter2");
    settle(&database);
    let kept = run(database.session().password(item(&database, "Mail").id));
    assert_eq!(kept.unwrap().as_str(), "ter2");
    password.set_text("hunter2");
    password.select_region(2, 2);
    window.clipboard().set_text("before");
    password.emit_copy_clipboard();
    assert_eq!(
        run(window.clipboard().read_text_future())
            .unwrap()
            .as_deref(),
        Some("before"),
        "nothing was selected"
    );

    // The buttons.
    // The pages that are not in front have no part in this.
    let copy_buttons: Vec<gtk::Button> = all::<gtk::Button>(&page)
        .into_iter()
        .filter(|button| {
            button.is_mapped()
                && button
                    .tooltip_text()
                    .is_some_and(|tip| tip.starts_with("Copy"))
        })
        .collect();
    let copied: Vec<String> = copy_buttons
        .iter()
        .map(|button| {
            window.clipboard().set_text("before");
            button.emit_clicked();
            spin(200);
            text_of(&window).unwrap().into()
        })
        .collect();
    for expected in ["me", "hunter2", "4711"] {
        assert!(copied.iter().any(|text| text == expected), "{copied:?}");
    }
    assert!(copied
        .iter()
        .any(|text| text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit())));

    app.activate_action("password_generator", None);
    wait_until("the generator", || window.visible_dialog().is_some());
    let label = all::<gtk::Label>(&window.visible_dialog().unwrap())
        .into_iter()
        .find(|label| label.is_selectable())
        .expect("the password");
    label.set_label("p\u{e4}ss \u{1f511} word");
    label.select_region(1, 6);
    label.emit_copy_clipboard();
    assert_eq!(text_of(&window).as_deref(), Some("\u{e4}ss \u{1f511}"));
    window.clipboard().set_text("before");
    button(&window.visible_dialog().unwrap(), "_Copy").emit_clicked();
    assert_eq!(text_of(&window).as_deref(), Some(&*label.label()));
}

/// Needs a small file system of its own in `CIPHER_SMALL_DISK`.
fn full_disk(app: &adw::Application) {
    let Ok(disk) = std::env::var("CIPHER_SMALL_DISK") else {
        println!("    skipped, for CIPHER_SMALL_DISK is not set");
        return;
    };
    settings::set_save_automatically(true);
    let path = Path::new(&disk).join("full.kdbx");
    make_safe(&path, PASSWORD, one_entry);
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    let filler = Path::new(&disk).join("filler");
    let mut file = std::fs::File::create(&filler).unwrap();
    while std::io::Write::write_all(&mut file, &[0u8; 512]).is_ok() {}
    drop(file);
    title(&page).set_text("No room");
    wait_until("the banner", || banner_shown(&database).is_some());
    println!("    {}", banner_shown(&database).unwrap());
    assert!(database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Mail"], "the old file is damaged");
    app.activate_action("quit", None);
    respond(&window, "cancel");
    std::fs::remove_file(&filler).unwrap();
    wait_until("the retry", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["No room"]);
}

/// Takes more than a minute, so it only runs with `CIPHER_SLOW` set.
fn inactivity_timer(app: &adw::Application) {
    if std::env::var("CIPHER_SLOW").is_err() {
        println!("    skipped, for CIPHER_SLOW is not set");
        return;
    }
    settings::set_save_automatically(false);
    settings::settings()
        .set_int("database-lock-timeout", 1)
        .unwrap();
    let path = safe_in("timer", one_entry);
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    title(&page).set_text("Typed and left");
    activate(&window, "win.db.settings");
    let start = std::time::Instant::now();
    while window.view() == View::UnlockedDatabase && start.elapsed().as_secs() < 75 {
        spin(200);
    }
    assert_eq!(window.view(), View::UnlockDatabase);
    assert!(window.visible_dialog().is_none());
    wait_until("the worker", || !database.session().is_busy());
    assert_eq!(entry_titles(&path), ["Typed and left"]);
}

/// How often `needle` is in the writable memory of this process.
fn in_memory(needle: &[u8]) -> usize {
    use std::io::{Read, Seek, SeekFrom};
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut memory = std::fs::File::open("/proc/self/mem").unwrap();
    let mut found = 0;
    // One buffer for all, or the copies in it would be found as well.
    let mut buffer = vec![0u8; 1 << 20];
    let own = buffer.as_ptr() as u64;
    for line in maps.lines().filter(|line| line.contains(" rw-p ")) {
        let (range, _) = line.split_once(' ').unwrap();
        let (start, end) = range.split_once('-').unwrap();
        let start = u64::from_str_radix(start, 16).unwrap();
        let end = u64::from_str_radix(end, 16).unwrap();
        if (start..end).contains(&own) {
            continue;
        }
        let mut at = start;
        while at < end {
            let size = buffer.len().min((end - at) as usize);
            memory.seek(SeekFrom::Start(at)).unwrap();
            let Ok(read) = memory.read(&mut buffer[..size]) else {
                break;
            };
            if read == 0 {
                break;
            }
            // The first letter is written differently in this program.
            found += buffer[..read]
                .windows(needle.len() + 1)
                .filter(|window| window[0] == b'Q' && &window[1..] == needle)
                .count();
            at += read as u64;
        }
    }
    found
}

/// Counts what is left of secrets after locking. GTK's own copies of what was
/// shown cannot be wiped, so only an entry that was not opened has to be gone.
fn secrets_after_lock(app: &adw::Application) {
    let secret = |tail: &str| ["Q", tail].concat();
    let path = safe_in("memory", |safe, root| {
        let id = safe.add_entry(root, "Unopened", "", "").unwrap();
        safe.set_password(id, &secret("zunopened-7f3a9c")).unwrap();
        let id = safe.add_entry(root, "Opened", "", "").unwrap();
        safe.set_password(id, &secret("zopened-51be02")).unwrap();
    });
    let (window, database) = open(app, &path);
    let count = |when: &str| {
        let counts = [in_memory(b"zunopened-7f3a9c"), in_memory(b"zopened-51be02")];
        println!("    {when}: unopened {}, opened {}", counts[0], counts[1]);
        counts
    };
    open_page(&database, item(&database, "Opened").id);
    assert!(count("unlocked")[0] > 0, "the search finds nothing");
    activate(&window, "win.db.lock");
    wait_until("the worker", || !database.session().is_busy());
    drop(database);
    spin(500);
    assert_eq!(count("locked")[0], 0, "a password outlives the lock");
}

/// Opens every safe that `CIPHER_SAFES` lists (a file with a path, a password
/// and a key file or nothing in each line, separated by tabs), changes the notes of one entry and saves, leaving the
/// results in `CIPHER_KEEP` to be compared with the originals. Does nothing
/// without it.
fn other_safes(app: &adw::Application) {
    let (Ok(list), Ok(results)) = (std::env::var("CIPHER_SAFES"), std::env::var("CIPHER_KEEP"))
    else {
        println!("    skipped, for CIPHER_SAFES and CIPHER_KEEP are not set");
        return;
    };
    for line in std::fs::read_to_string(list).unwrap().lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        let (original, password, key) = (Path::new(parts[0]), parts[1], parts[2]);
        let name = original.file_name().unwrap();
        let path = Path::new(&results).join(name);
        std::fs::copy(original, &path).unwrap();
        set_mode(&path, 0o600);
        let window = open_window(app);
        window.start_database_opening_routine(&path);
        if !key.is_empty() {
            let page = window.unlock_page().unwrap();
            page.keyfile().unwrap().select(Path::new(key));
        }
        try_password(&window, password);
        let start = std::time::Instant::now();
        while window.view() != View::UnlockedDatabase
            && start.elapsed().as_secs() < 30
            && !window
                .notifications()
                .iter()
                .any(|m| m.contains("unlock") || m.contains("load"))
        {
            spin(20);
        }
        let Some(database) = window.unlocked_database() else {
            println!("    {name:?}: not opened: {:?}", window.notifications());
            window.destroy();
            continue;
        };
        settle(&database);
        let first = database.snapshot().entries().next().map(|entry| entry.id);
        if let Some(id) = first {
            let page = open_page(&database, id);
            let view = all::<gtk::TextView>(&page).into_iter().next().unwrap();
            view.buffer().set_text("changed in the application");
        }
        settle(&database);
        save(&window, &database);
        let id = first.map(|id| id.encode()).unwrap_or_default();
        println!(
            "    {name:?}: entry {id}, dirty {}, banner {:?}",
            database.session().is_dirty(),
            banner_shown(&database)
        );
        window.unlocked_safe().unwrap().dispose();
        window.destroy();
    }
}

/// Pictures of the pages of the safe `CIPHER_FIXTURE` (password "p"), to be
/// compared with those of the Python application. Needs `CIPHER_SHOTS` too.
fn pictures(app: &adw::Application) {
    let Ok(original) = std::env::var("CIPHER_FIXTURE") else {
        println!("    skipped, for CIPHER_FIXTURE is not set");
        return;
    };
    let path = scratch("fixture.kdbx");
    std::fs::copy(original, &path).unwrap();
    settings::settings()
        .set_string("sort-order", "a-z")
        .unwrap();
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    shoot("unlock");
    let database = unlock(&window, "p");
    spin(6000);
    shoot("browser");
    let end = |page: &gtk::Widget| {
        for scrolled in all::<gtk::ScrolledWindow>(page) {
            let adjustment = scrolled.vadjustment();
            adjustment.set_value(adjustment.upper());
        }
    };
    for title in ["Alpha", "Colored", "Expired"] {
        let page = open_page(&database, item(&database, title).id);
        shoot(&format!("entry-{title}"));
        end(page.upcast_ref());
        shoot(&format!("entry-{title}-end"));
    }
    for (action, name) in [
        ("win.element.properties", "properties"),
        ("win.entry.references", "references"),
    ] {
        activate(&window, action);
        shoot(name);
        window.visible_dialog().unwrap().force_close();
        spin(400);
    }
    let page = open_page(&database, item(&database, "Colored").id);
    for (action, name) in [
        ("entry.password_history", "history"),
        ("entry.add_attribute", "attribute"),
    ] {
        if page.activate_action(action, None).is_ok() {
            spin(300);
            shoot(name);
        }
        if let Some(dialog) = window.visible_dialog() {
            dialog.force_close();
            spin(400);
        }
    }
    let settings = settings_of(&window);
    for (name, number) in [("auth_page", 1), ("general_page", 2), ("report_page", 3)] {
        settings.set_visible_page_name(name);
        shoot(&format!("settings-{number}"));
    }
    settings.force_close();
    window.unlocked_safe().unwrap().dispose();
    window.create_new_database(&scratch("shown.kdbx"));
    shoot("create");
}

/// It said "No changes made", since the entry had already been saved without
/// asking, and the list showed its top while a new entry is at the end.
fn back_after_saving(app: &adw::Application) {
    let many = |safe: &mut Safe, root| {
        for number in 0..60 {
            let title = format!("entry {number:02}");
            safe.add_entry(root, &title, "", "").unwrap();
        }
    };
    // How long after the last change Ctrl+S is pressed: at once, while the
    // automatic save runs, and after it.
    for (name, automatic, wait) in [
        ("back-at-once", true, 0),
        ("back-during", true, 2005),
        ("back-after", true, 4000),
        ("back-manual", false, 0),
    ] {
        settings::set_save_automatically(automatic);
        let path = safe_in(name, many);
        let (window, database) = open(app, &path);
        activate(&window, "win.db.add_entry");
        wait_until("the new entry", || database.entry_page().is_some());
        let page = database.entry_page().unwrap();
        title(&page).set_text("1afakery");
        spin(wait);
        activate(&window, "win.db.save");
        activate(&window, "win.go_back");
        wait_until("the save", || {
            !database.session().is_dirty() && !database.session().is_busy()
        });
        spin(300);
        assert!(
            entry_titles(&path).contains(&"1afakery".to_owned()),
            "{name}"
        );
        assert!(
            toasted(&window, "Safe saved"),
            "{name}: {:?}",
            window.notifications()
        );
        assert!(!toasted(&window, "No changes made"), "{name}");
        assert_eq!(listed(&database).last().unwrap(), "1afakery", "{name}");
        shoot(name);
        // In sight, and not only in the list.
        let label = all::<gtk::Inscription>(&database)
            .into_iter()
            .find(|label| label.text().as_deref() == Some("1afakery") && label.is_mapped());
        let bounds = label.and_then(|label| label.compute_bounds(&database));
        assert!(
            bounds.is_some_and(|bounds| {
                bounds.y() > 0.0 && bounds.y() + bounds.height() <= database.height() as f32
            }),
            "{name}: the new entry is out of sight: {bounds:?}"
        );
        // Nothing has changed since, and it was said that all is saved.
        save(&window, &database);
        assert!(toasted(&window, "No changes made"), "{name}");
        window.force_close();
    }
}

/// What KeePassDX and the Nextcloud client do to the file. The app has it open,
/// saves by itself, and must neither write nor bring anything back.
fn deleted_on_a_phone(app: &adw::Application) {
    let fixture = |name: &str| {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"));
        let directory = directory.join("../cipher-core/tests/data/keepassdx");
        std::fs::read(directory.join(name)).unwrap()
    };
    let download = |path: &Path, contents: &[u8]| {
        let part = path.with_file_name(".safe.~part");
        std::fs::write(&part, contents).unwrap();
        std::fs::rename(part, path).unwrap();
    };
    let live = |database: &UnlockedDatabase| -> Vec<String> {
        listed(database)
            .into_iter()
            .filter(|title| title.starts_with('1'))
            .collect()
    };
    settings::set_save_automatically(true);
    let path = scratch("phone.kdbx");
    std::fs::write(&path, fixture("0-cipher.kdbx")).unwrap();
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    let database = unlock(&window, "lab-master-pass-1");
    assert_eq!(live(&database), ["1a-n1", "1b-n1"]);

    for (name, left) in [("1-recycled-one.kdbx", 1), ("2-recycled-both.kdbx", 0)] {
        let theirs = fixture(name);
        download(&path, &theirs);
        wait_until("the deletion", || live(&database).len() == left);
        assert!(!database.session().is_dirty());
        // Longer than it takes to save by itself.
        spin(3000);
        assert!(
            std::fs::read(&path).unwrap() == theirs,
            "{name} is written over"
        );
        assert!(toasted(&window, "Safe updated with changes made elsewhere"));
        assert!(!toasted(&window, "Merged with changes made elsewhere"));
    }

    // Something is typed here while they are deleted for good, so that the
    // client finds both changed.
    let id = item(&database, "seed-i0").id;
    title(&open_page(&database, id)).set_text("typed here");
    wait_until("the save", || !database.session().is_dirty());
    let ours = path.with_file_name("phone (conflicted copy 2026-12-27 101510).kdbx");
    std::fs::rename(&path, &ours).unwrap();
    spin(6000);
    assert!(!path.exists(), "the file is written while the client works");
    download(&path, &fixture("4-deleted-both.kdbx"));
    wait_until("the deletions", || {
        !has_item(&database, "1a-n1") && !has_item(&database, "1b-n1")
    });
    wait_until("the save", || {
        let safe = open_file(&path, Credentials::password("lab-master-pass-1"));
        safe.is_some_and(|safe| {
            let titles: Vec<String> = safe
                .safe()
                .unwrap()
                .entries()
                .filter_map(|entry| entry.title())
                .map(|title| title.to_string())
                .collect();
            titles.contains(&"typed here".to_owned())
                && !titles.iter().any(|title| title.starts_with('1'))
        })
    });
}
