// SPDX-License-Identifier: GPL-3.0-only
//! What the first use of the application brought up: the defaults, the backup
//! before the first save, choosing a safe that is open already, and messages
//! that led nowhere. Runs itself under `headless.sh`, like `safes.rs`.
//!
//! `CIPHER_SMALL_DISK` names a small tmpfs, as for `losses.rs`, to take a
//! backup on a full disk.

mod common;

use std::cell::OnceCell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use cipher_core::{BackupKind, Credentials};
use cipher_gtk::config_manager as settings;
use cipher_gtk::settings_dialog::SettingsDialog;
use cipher_gtk::unlock_database::BACKUP_DIALOG;
use cipher_gtk::unlocked_database::{UnlockedDatabase, KEY_DIALOG, OTHER_SAFE_DIALOG};
use cipher_gtk::widgets::database_settings_dialog::{BACKUP_ROW, DAILY_BACKUP_ROW};
use cipher_gtk::widgets::window::{View, Window};
use cipher_gtk::{safe, tray};
use common::fakes::Fakes;
use common::*;
use gtk::{gio, glib};

const TESTS: &[Test] = &[
    ("new_defaults", new_defaults),
    ("backup_before_the_first_save", backup_before_first_save),
    ("backup_that_cannot_be_taken", backup_unwritable),
    ("backup_on_a_full_disk", backup_full_disk),
    ("backup_offered_for_a_lost_file", backup_offered),
    ("open_safe_again", open_again),
    ("open_safe_again_from_outside", open_again_outside),
    ("open_safe_again_by_the_portal_path", open_again_portal),
    ("new_window_and_a_second_unlock_page", second_windows),
    ("one_safe_unlocked_in_two_windows_at_once", unlocked_at_once),
    ("create_page_of_a_safe_opened_since", create_over_opened),
    ("same_file_is_not_a_similar_one", similar_files),
    ("looking_writes_nothing", looking_writes_nothing),
    ("backup_is_what_the_save_replaces", backup_of_their_version),
    ("backup_survives_a_damaged_file", backup_survives_damage),
    ("backup_survives_a_file_put_back", backup_survives_put_back),
    ("backup_with_a_file_opened_from_a_copy", backup_from_copy),
    (
        "backup_offered_when_the_copy_is_damaged",
        backup_after_bad_copy,
    ),
    (
        "backup_is_not_taken_again_for_each_attempt",
        backup_once_per_file,
    ),
    ("backup_and_a_password_change", backup_and_password),
    ("backup_of_an_earlier_day", backup_of_an_earlier_day),
    ("messages_with_a_way_on", ways_on),
    ("merge_a_file_with_another_password", other_password_file),
    ("changed_elsewhere_with_another_password", their_password),
    ("changes_elsewhere_loaded_again", loaded_again),
    ("delete_or_move_the_group_one_is_in", leave_the_group),
    ("paste_into_a_group_that_is_cut", paste_into_cut),
    ("deleting_for_good_can_still_be_declined", declined_deletion),
    ("deep_in_the_bin", deep_in_the_bin),
    ("groups_and_the_bin_itself_for_good", bin_itself),
    ("a_message_with_a_button_comes_first", button_comes_first),
    ("opening_what_is_in_an_entry", opening_with_a_program),
    ("conflicted_copies", conflicted_copies),
    ("errors_that_say_why", errors_with_causes),
    ("errors_about_other_files", errors_of_files),
    ("another_folder_for_the_new_safe", another_folder),
    ("newest_recovery_copy_damaged", newest_copy_damaged),
    ("no_tray_closing_quits", no_tray_close),
    ("no_tray_closing_with_changes", no_tray_unsaved),
    ("no_tray_start_minimized", no_tray_minimized),
    ("tray_without_a_host", watcher_without_host),
    ("tray_that_goes_away", tray_goes_away),
    (
        "background_switched_off_with_a_hidden_window",
        background_off,
    ),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

thread_local! {
    static FAKES: OnceCell<std::rc::Rc<Fakes>> = const { OnceCell::new() };
}

fn fakes() -> std::rc::Rc<Fakes> {
    let fakes = FAKES.with(|f| f.get_or_init(|| std::rc::Rc::new(Fakes::start())).clone());
    fakes.reset();
    fakes
}

fn new_defaults(app: &adw::Application) {
    assert!(settings::get_run_in_background());
    assert!(settings::get_browser_integration());
    assert!(settings::get_save_automatically());

    let window = open_window(app);
    activate(&window, "win.settings");
    let dialog: SettingsDialog = dialog(&window);
    for action in [
        "settings.run-in-background",
        "settings.browser-integration",
        "settings.save-automatically",
    ] {
        assert!(switch(&dialog, action).is_active(), "{action}");
    }
    // No tray in this session, and the row says what that means.
    let row = switch(&dialog, "settings.run-in-background");
    let subtitle = row.subtitle().unwrap_or_default();
    assert!(
        subtitle.starts_with("No system tray was found"),
        "{subtitle}"
    );
    row.set_active(false);
    spin(100);
    assert!(!row.subtitle().unwrap_or_default().starts_with("No system"));
    row.set_active(true);
    spin(100);
    assert!(row.subtitle().unwrap_or_default().starts_with("No system"));
    dialog.force_close();
}

fn switch(widget: &impl IsA<gtk::Widget>, action: &str) -> adw::SwitchRow {
    all::<adw::SwitchRow>(widget)
        .into_iter()
        .find(|row| row.action_name().as_deref() == Some(action))
        .unwrap_or_else(|| panic!("no switch {action}"))
}

// The backup

fn backups_of(path: &Path) -> Vec<PathBuf> {
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    let mut found: Vec<PathBuf> = std::fs::read_dir(safe::backup_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|own| {
            own.file_name()
                .to_string_lossy()
                .starts_with(&format!("{stem}-"))
        })
        .flat_map(|own| std::fs::read_dir(own.path()).unwrap())
        .map(|entry| entry.unwrap().path())
        .collect();
    found.sort();
    found
}

/// A safe with a name of its own, so that its backups are told apart.
fn named(name: &str) -> PathBuf {
    let directory = scratch(name);
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(format!("{name}.kdbx"));
    make_safe(&path, PASSWORD, one_entry);
    path
}

fn retitle(database: &cipher_gtk::unlocked_database::UnlockedDatabase, from: &str, to: &str) {
    let id = item(database, from).id;
    let page = open_page(database, id);
    row::<adw::EntryRow>(&page, "_Title").set_text(to);
    settle(database);
    wait_until("the automatic save", || !database.session().is_dirty());
}

fn lock(window: &Window) {
    activate(window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    let safe = window.unlocked_safe().expect("kept");
    wait_until("the worker", || !safe.is_busy());
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn backup_before_first_save(app: &adw::Application) {
    let path = named("backed");
    let original = std::fs::read(&path).unwrap();
    let (window, database) = open(app, &path);
    assert!(backups_of(&path).is_empty(), "nothing was saved yet");

    let shown = settings_of(&window);
    let row = backup_row(&shown);
    assert_eq!(row.title(), "No Backup Yet");
    shown.force_close();
    spin(200);

    // Saved by itself: that is what the default does.
    retitle(&database, "Mail", "One");
    assert_eq!(entry_titles(&path), ["One"]);
    let backups = backups_of(&path);
    assert_eq!(backups.len(), 1, "{backups:?}");
    let backup = &backups[0];
    let name = backup.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        name.starts_with("backed (backup 20") && name.ends_with(").kdbx"),
        "{name}"
    );
    assert_eq!(std::fs::read(backup).unwrap(), original, "the same bytes");
    assert_eq!(mode(backup), 0o600);
    assert_eq!(mode(backup.parent().unwrap()), 0o700);
    assert_eq!(mode(&safe::backup_dir()), 0o700);

    // Later saves leave it.
    retitle(&database, "One", "Two");
    assert_eq!(std::fs::read(&backups[0]).unwrap(), original);

    // After the next unlock, the next save replaces it.
    lock(&window);
    let before = std::fs::read(&path).unwrap();
    let database = unlock(&window, PASSWORD);
    assert_eq!(std::fs::read(&backups_of(&path)[0]).unwrap(), original);
    retitle(&database, "Two", "Three");
    let backups = backups_of(&path);
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(std::fs::read(&backups[0]).unwrap(), before);

    // Safe Settings shows it and hands out a copy.
    let shown = settings_of(&window);
    let row = backup_row(&shown);
    wait_until("the date", || row.title().starts_with("Backup from "));
    assert!(row.subtitle().unwrap().starts_with("Kept in "));
    button(&row, "Save a Copy…");
    let page = row
        .ancestor(adw::PreferencesPage::static_type())
        .and_downcast::<adw::PreferencesPage>()
        .expect("a page");
    shown.set_visible_page(&page);
    spin(200);
    if let Some(scrolled) = all::<gtk::ScrolledWindow>(&page).first() {
        scrolled.vadjustment().set_value(f64::MAX);
    }
    shoot("backup");
    let destination = scratch("copy of the backup.kdbx");
    let save_to =
        |destination: &Path| cipher_gtk::backup::save_to(&window, &path, &backups[0], destination);
    assert_eq!(save_to(&destination), "Copy saved");
    assert_eq!(std::fs::read(&destination).unwrap(), before);
    assert_eq!(mode(&destination), 0o600);
    // Never over an open safe.
    let saved = std::fs::read(&path).unwrap();
    assert!(save_to(&path).starts_with("That safe is open"));
    assert_eq!(std::fs::read(&path).unwrap(), saved);
    assert!(save_to(Path::new("/proc/nowhere.kdbx")).starts_with("Could not save the copy"));
}

fn backup_row(dialog: &impl IsA<gtk::Widget>) -> adw::ActionRow {
    row_named(dialog, BACKUP_ROW)
}

fn row_named(dialog: &impl IsA<gtk::Widget>, name: &str) -> adw::ActionRow {
    let mut found = None;
    wait_until("the backup row", || {
        found = all::<adw::ActionRow>(dialog)
            .into_iter()
            .find(|row| row.widget_name() == name);
        found.is_some()
    });
    spin(300);
    found.unwrap()
}

const NO_BACKUP: &str = "The safe was saved, but no backup of it could be made first";

fn times(window: &Window, message: &str) -> usize {
    window
        .notifications()
        .iter()
        .filter(|sent| *sent == message)
        .count()
}

fn backup_unwritable(app: &adw::Application) {
    let path = named("unkept");
    std::fs::create_dir_all(safe::backup_dir()).unwrap();
    set_mode(&safe::backup_dir(), 0o500);
    let (window, database) = open(app, &path);
    retitle(&database, "Mail", "One");
    set_mode(&safe::backup_dir(), 0o700);
    assert_eq!(entry_titles(&path), ["One"], "saved all the same");
    assert_eq!(times(&window, NO_BACKUP), 1);
    // Told once, and not made up later from what was already changed.
    retitle(&database, "One", "Two");
    assert_eq!(times(&window, NO_BACKUP), 1);
    assert!(backups_of(&path).is_empty());
}

fn backup_full_disk(app: &adw::Application) {
    let Ok(disk) = std::env::var("CIPHER_SMALL_DISK") else {
        println!("    skipped: set CIPHER_SMALL_DISK to a small tmpfs");
        return;
    };
    let path = named("full");
    let backups = safe::backup_dir();
    let aside = scratch("backups aside");
    let had = std::fs::rename(&backups, &aside).is_ok();
    std::fs::create_dir_all(backups.parent().unwrap()).unwrap();
    let disk = Path::new(&disk).join("backups");
    std::fs::create_dir_all(&disk).unwrap();
    std::os::unix::fs::symlink(&disk, &backups).unwrap();
    let filler = disk.join("filler");
    let mut file = std::fs::File::create(&filler).unwrap();
    while std::io::Write::write_all(&mut file, &[1; 4096]).is_ok() {}

    let (window, database) = open(app, &path);
    retitle(&database, "Mail", "One");
    let told = times(&window, NO_BACKUP);
    let left = backups_of(&path).len();

    std::fs::remove_file(&filler).unwrap();
    std::fs::remove_file(&backups).unwrap();
    if had {
        std::fs::rename(&aside, &backups).unwrap();
    }
    assert_eq!(entry_titles(&path), ["One"]);
    assert_eq!((told, left), (1, 0), "no half of a backup");
}

fn backup_offered(app: &adw::Application) {
    let path = named("lost");
    let original = std::fs::read(&path).unwrap();
    let (window, database) = open(app, &path);
    retitle(&database, "Mail", "One");
    lock(&window);
    window.destroy();
    let saved = std::fs::read(&path).unwrap();

    for (damage, message) in [
        (true, "This safe\u{2019}s file is damaged"),
        (false, "The safe\u{2019}s file is not available"),
    ] {
        if damage {
            std::fs::write(&path, &saved[..saved.len() / 2]).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
        let window = open_window(app);
        window.start_database_opening_routine(&path);
        try_password(&window, PASSWORD);
        let offered: adw::AlertDialog = dialog(&window);
        assert_eq!(offered.widget_name(), BACKUP_DIALOG);
        assert!(toasted(&window, message));
        button(&window, "_Open Another");
        shoot("backup-offer");
        respond(&window, "cancel");
        // Not where the file is missing or damaged, although nothing is open.
        let there = std::fs::read(&path).ok();
        let said = cipher_gtk::backup::save_to(&window, &path, &backups_of(&path)[0], &path);
        assert!(
            said.starts_with("That is where the safe itself goes"),
            "{said}"
        );
        assert!(std::fs::read(&path).ok() == there);
        window.destroy();
    }
    assert_eq!(std::fs::read(&backups_of(&path)[0]).unwrap(), original);
}

// A safe that is open already

fn visible(app: &adw::Application) -> usize {
    cipher_gtk::application::windows(app).len()
}

/// Hides `holder`, asks `asker` for `path`, and expects `holder` to come back
/// with nothing else changed.
#[track_caller]
fn switches(app: &adw::Application, holder: &Window, asker: &Window, path: &Path) {
    let (windows, view) = (visible(app), asker.view());
    holder.set_visible(false);
    WidgetExt::activate_action(
        asker,
        "win.open_database",
        Some(&path.to_string_lossy().to_variant()),
    )
    .unwrap();
    wait_until("the window that has it", || holder.is_visible());
    spin(100);
    assert_eq!(visible(app), windows, "{}", path.display());
    assert_eq!(asker.view(), view, "{}", path.display());
    assert!(
        !asker.notifications().iter().any(|m| m.contains("already")),
        "{:?}",
        asker.notifications()
    );
}

fn spellings(path: &Path) -> Vec<PathBuf> {
    let directory = path.parent().unwrap();
    let name = path.file_name().unwrap();
    let link = directory.join("link.kdbx");
    let _ = std::os::unix::fs::symlink(path, &link);
    let through = directory.join("through");
    let _ = std::os::unix::fs::symlink(directory, &through);
    let parent = directory.parent().unwrap();
    vec![
        path.to_owned(),
        link,
        through.join(name),
        directory.join(".").join(name),
        parent
            .join(directory.file_name().unwrap())
            .join("..")
            .join(directory.file_name().unwrap())
            .join(name),
        PathBuf::from(format!(
            "{}//{}",
            directory.display(),
            name.to_string_lossy()
        )),
    ]
}

fn open_again(app: &adw::Application) {
    let path = named("twice");
    let (holder, database) = open(app, &path);
    let other = named("twice-other");
    let (asker, _) = open(app, &other);
    let welcome = open_window(app);
    for spelling in spellings(&path) {
        switches(app, &holder, &asker, &spelling);
        switches(app, &holder, &welcome, &spelling);
        // And in the window itself nothing happens at all.
        holder.open_database_in_window(&spelling);
        assert_eq!(holder.view(), View::UnlockedDatabase);
        assert_eq!(visible(app), 3);
    }
    assert!(holder
        .notifications()
        .iter()
        .all(|m| !m.contains("already")));

    // Locked: its unlock page comes forward, with what it holds.
    lock(&holder);
    switches(app, &holder, &asker, &path);
    assert_eq!(holder.view(), View::UnlockDatabase);
    let session = holder.unlocked_safe().unwrap().session().unwrap();
    holder.open_database_in_window(&spellings(&path)[1]);
    assert_eq!(holder.view(), View::UnlockDatabase);
    let database_again = unlock(&holder, PASSWORD);
    assert!(database_again.session() == session, "the session went on");
    drop(database);

    // One that is only asking for the password is gone to as well.
    let waiting = named("twice-waiting");
    let first = open_window(app);
    first.start_database_opening_routine(&waiting);
    switches(app, &first, &welcome, &waiting);

    // Over an open one, nothing new is made, and the toast leads there.
    asker.create_database_in_window(&path);
    spin(300);
    let said =
        "Cannot create a Safe over an open one. Choose another name, or close that Safe first.";
    assert!(toasted(&asker, said));
    assert_eq!(visible(app), 4);
    holder.set_visible(false);
    button(&asker, "_Show Safe").emit_clicked();
    wait_until("the window that has it", || holder.is_visible());
}

/// As a second start of the application, or a file manager, does.
fn open_again_outside(app: &adw::Application) {
    let path = named("outside");
    let (holder, _) = open(app, &path);
    for spelling in spellings(&path) {
        holder.set_visible(false);
        app.open(&[gio::File::for_path(&spelling)], "");
        wait_until("the window", || holder.is_visible());
        assert_eq!(visible(app), 1, "{}", spelling.display());
    }
    // Twice in one go, one window.
    let new = named("outside-new");
    let file = gio::File::for_path(&new);
    app.open(&[file.clone(), file], "");
    spin(200);
    assert_eq!(visible(app), 2);
}

/// The document portal shows a file elsewhere and says where it really is.
fn open_again_portal(app: &adw::Application) {
    for name in ["portal", "pörtal ключ"] {
        let path = named(name);
        let shown = in_portal("1a2b", &path);
        assert_eq!(safe::portal_host_path(&shown).as_deref(), Some(&*path));
        assert!(safe::same_file(&shown, &path), "{name}");
        assert!(safe::same_file(&path, &shown), "{name}");

        let (holder, _) = open(app, &path);
        let welcome = open_window(app);
        switches(app, &holder, &welcome, &shown);
        reset(app);
    }
}

/// Copies the file to where the portal would show it, saying where it is from.
fn in_portal(id: &str, path: &Path) -> PathBuf {
    let directory = gtk::glib::user_runtime_dir().join("doc").join(id);
    std::fs::create_dir_all(&directory).unwrap();
    let shown = directory.join(path.file_name().unwrap());
    std::fs::copy(path, &shown).unwrap();
    say_host_path(&shown, path);
    shown
}

fn say_host_path(file: &Path, host: &Path) {
    gio::File::for_path(file)
        .set_attribute_string(
            "xattr::document-portal.host-path",
            &escaped(host),
            gio::FileQueryInfoFlags::NONE,
            gio::Cancellable::NONE,
        )
        .expect("an extended attribute");
}

/// As GIO takes the value of an extended attribute.
fn escaped(path: &Path) -> String {
    path.as_os_str()
        .as_encoded_bytes()
        .iter()
        .map(|&byte| match byte {
            32..=126 if byte != b'\\' => char::from(byte).to_string(),
            _ => format!("\\x{byte:02x}"),
        })
        .collect()
}

fn second_windows(app: &adw::Application) {
    let path = named("second");
    // Two pages asking for one safe, which is then unlocked in one of them.
    let (first, second) = (open_window(app), open_window(app));
    first.start_database_opening_routine(&path);
    second.start_database_opening_routine(&path);
    unlock(&first, PASSWORD);
    // Where it is open, it stays, whatever another page asks for.
    second.set_visible(false);
    first.open_database_in_window(&path);
    spin(200);
    assert!(!second.is_visible());
    second.set_visible(true);
    first.set_visible(false);
    try_password(&second, PASSWORD);
    wait_until("the other window", || first.is_visible());
    assert_eq!(second.view(), View::Welcome);

    // A new window does not reopen what another has.
    assert_eq!(
        settings::get_last_opened_database(),
        gio::File::for_path(&path).uri()
    );
    let before = visible(app);
    app.activate_action("new-window", None);
    spin(200);
    let windows = cipher_gtk::application::windows(app);
    assert_eq!(windows.len(), before + 1);
    let new = windows
        .into_iter()
        .find(|window| *window != first && *window != second)
        .unwrap();
    assert_eq!(new.view(), View::Welcome);
}

/// Both unlock buttons are pressed before either safe is open.
fn unlocked_at_once(app: &adw::Application) {
    let path = named("at-once");
    let (first, second) = (open_window(app), open_window(app));
    for window in [&first, &second] {
        window.start_database_opening_routine(&path);
    }
    try_password(&first, PASSWORD);
    try_password(&second, PASSWORD);
    let has = |window: &Window| window.view() == View::UnlockedDatabase;
    wait_until("one of them", || has(&first) || has(&second));
    spin(1500);
    assert!(has(&first) != has(&second), "open twice");
    let other = if has(&first) { &second } else { &first };
    assert_eq!(other.view(), View::Welcome);
    assert!(other.unlocked_safe().is_none());
}

fn create_over_opened(app: &adw::Application) {
    let path = named("creating");
    let window = open_window(app);
    window.create_database_in_window(&path);
    assert_eq!(window.view(), View::CreateDatabase);
    let (_holder, _) = open(app, &path);
    let before = std::fs::read(&path).unwrap();
    let page = window.create_page().unwrap();
    for row in all::<adw::PasswordEntryRow>(&page).iter().take(2) {
        row.set_text("something new");
    }
    button(&page, "C_reate").emit_clicked();
    spin(1500);
    assert!(
        std::fs::read(&path).unwrap() == before,
        "replaced while open"
    );
    let banner = all::<adw::Banner>(&page)
        .into_iter()
        .find(|banner| banner.is_revealed())
        .expect("nothing said");
    assert!(banner.title().contains("is open in another window"));
}

fn similar_files(_app: &adw::Application) {
    let (one, other) = (named("similar"), scratch("similar/other/similar.kdbx"));
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::copy(&one, &other).unwrap();
    assert!(!safe::same_file(&one, &other), "the same contents");

    // Two documents of the portal with one name.
    let (shown, other_shown) = (in_portal("aaaa", &one), in_portal("bbbb", &other));
    assert!(!safe::same_file(&shown, &other_shown));
    assert!(!safe::same_file(&shown, &other));
    assert!(safe::same_file(&other_shown, &other));

    // A copy made with its attributes is not what it was copied from.
    say_host_path(&other, &one);
    assert!(!safe::same_file(&one, &other), "a copy with the attribute");

    // A hard link is the same file until a save gives this name another.
    let hard = one.with_file_name("hard.kdbx");
    std::fs::hard_link(&one, &hard).unwrap();
    assert!(safe::same_file(&one, &hard));
    let upper = one.with_file_name("SIMILAR.kdbx");
    std::fs::copy(&one, &upper).unwrap();
    assert!(!safe::same_file(&one, &upper));

    // Not there, however it is spelled.
    std::fs::remove_file(&one).unwrap();
    let dotted = one.parent().unwrap().join("other/..").join("similar.kdbx");
    assert!(safe::same_file(&one, &dotted));
    assert!(!safe::same_file(&one, &one.with_file_name("another.kdbx")));
}

// Writes that nobody asked for

fn hash(path: &Path) -> (Vec<u8>, i64, i64, u64) {
    use std::os::unix::fs::MetadataExt;
    let found = std::fs::metadata(path).unwrap();
    let bytes = std::fs::read(path).unwrap();
    (bytes, found.ctime(), found.ctime_nsec(), found.ino())
}

fn looking_writes_nothing(app: &adw::Application) {
    settings::set_quick_unlock(true);
    let path = named("looked-at");
    make_safe(&path, PASSWORD, |safe, root| {
        one_entry(safe, root);
        let group = safe.add_group(root, "Group", None, "a\r\nnote").unwrap();
        let entry = safe.add_entry(group, "Odd\ntitle", " you ", "x").unwrap();
        // What a text field or view could give back in another form.
        safe.set_notes(entry, "one\r\ntwo\rthree\u{2028}four\t\n")
            .unwrap();
        safe.set_url(entry, "HTTP://Example.org:80/ä?b").unwrap();
        safe.set_attribute(entry, "odd", "a\r\nb", false).unwrap();
        safe.set_attribute(entry, "odd too", "a\nb", true).unwrap();
        safe.set_otp_secret(entry, "jbsw y3dp ehpk 3pxp").unwrap();
        safe.add_attachment(entry, "a.txt", b"attached").unwrap();
        safe.set_tags(entry, &["b".into(), "a".into()]).unwrap();
    });
    let before = hash(&path);
    let (window, database) = open(app, &path);
    let unchanged = |after: &str| {
        assert!(!database.session().is_dirty(), "dirty after {after}");
        assert!(hash(&path) == before, "written after {after}");
    };
    let odd = item(&database, "Odd\ntitle").id;
    let group = item(&database, "Group").id;
    database.browse(group);
    settle(&database);
    unchanged("browsing");
    let page = open_page(&database, odd);
    unchanged("opening an entry");
    for row in all::<gtk::Text>(&page) {
        row.set_visibility(true);
        row.grab_focus();
        spin(20);
    }
    for view in all::<gtk::TextView>(&page) {
        view.grab_focus();
        spin(20);
    }
    settle(&database);
    unchanged("revealing and going through the fields");
    database.copy_password(odd);
    database.copy_otp(odd, "One-time password copied");
    settle(&database);
    unchanged("copying");
    for action in [
        "win.element.properties",
        "win.entry.references",
        "win.db.settings",
    ] {
        activate(&window, action);
        settle(&database);
        spin(300);
        if let Some(dialog) = window.visible_dialog() {
            dialog.force_close();
        }
        spin(300);
        unchanged(action);
    }
    database.open_element(group);
    settle(&database);
    spin(200);
    unchanged("opening a group");
    activate(&window, "win.go_back");
    activate(&window, "win.db.search");
    all::<gtk::SearchEntry>(&database)[0].set_text("odd");
    spin(500);
    unchanged("searching");
    activate(&window, "win.go_back");
    for order in ["z-a", "last_modified", "a-z"] {
        let _ = WidgetExt::activate_action(&window, "win.sort-order", Some(&order.to_variant()));
        spin(100);
    }
    unchanged("sorting");
    activate(&window, "win.db.add_entry");
    settle(&database);
    // Longer than the automatic save and a look at the file take.
    spin(6000);
    unchanged("leaving a new entry open");
    activate(&window, "win.go_back");
    settle(&database);
    activate(&window, "win.db.save");
    settle(&database);
    unchanged("Ctrl+S");
    lock(&window);
    assert!(hash(&path) == before, "written by locking");
    try_password(&window, &PASSWORD[PASSWORD.len() - 4..]);
    wait_until("the quick unlock", || {
        window.view() == View::UnlockedDatabase
    });
    app.activate_action("quit", None);
    wait_until("the end", || visible(app) == 0);
    spin(300);
    assert!(hash(&path) == before, "written by quitting");
    assert!(backups_of(&path).is_empty());
}

// More of the backup

fn only_backup(path: &Path) -> Vec<u8> {
    let backups = backups_of(path);
    assert_eq!(backups.len(), 1, "{backups:?}");
    std::fs::read(&backups[0]).unwrap()
}

/// Leaves a backup of an earlier unlock, returned, and the safe open again.
fn with_earlier_backup(
    app: &adw::Application,
    name: &str,
) -> (
    PathBuf,
    Window,
    cipher_gtk::unlocked_database::UnlockedDatabase,
    Vec<u8>,
) {
    let path = named(name);
    let good = std::fs::read(&path).unwrap();
    let (window, database) = open(app, &path);
    retitle(&database, "Mail", "One");
    assert!(only_backup(&path) == good);
    lock(&window);
    let database = unlock(&window, PASSWORD);
    (path, window, database, good)
}

fn set_title(database: &cipher_gtk::unlocked_database::UnlockedDatabase, from: &str, to: &str) {
    let page = open_page(database, item(database, from).id);
    row::<adw::EntryRow>(&page, "_Title").set_text(to);
    settle(database);
}

fn backup_of_their_version(app: &adw::Application) {
    let (path, _window, database, _) = with_earlier_backup(app, "theirs");
    let mut session = open_file(&path, Credentials::password(PASSWORD)).unwrap();
    session.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Theirs", "", "").unwrap();
    });
    session.save();
    let theirs = std::fs::read(&path).unwrap();
    retitle(&database, "One", "Mine");
    assert_eq!(entry_titles(&path), ["Mine", "Theirs"]);
    assert!(only_backup(&path) == theirs, "not what was replaced");
}

/// The file is overwritten on request although it does not open: what it held
/// is set aside, and the backup of a good one is not given up for it.
fn backup_survives_damage(app: &adw::Application) {
    let (path, window, database, good) = with_earlier_backup(app, "damaged");
    std::fs::write(&path, b"half of a safe").unwrap();
    set_title(&database, "One", "Kept");
    activate(&window, "win.db.save");
    respond(&window, "overwrite");
    settle(&database);
    assert_eq!(entry_titles(&path), ["Kept"]);
    assert!(only_backup(&path) == good, "junk in place of the backup");
    retitle(&database, "Kept", "Later");
    assert!(only_backup(&path) == good, "a later save took one");
    // Another safe, with another password, is the same case.
    lock(&window);
    let database = unlock(&window, PASSWORD);
    make_safe(&path, "other password", one_entry);
    set_title(&database, "Later", "Again");
    activate(&window, "win.db.save");
    respond(&window, "overwrite");
    settle(&database);
    assert_eq!(entry_titles(&path), ["Again"]);
    assert!(only_backup(&path) == good, "another safe as the backup");
}

fn backup_survives_put_back(app: &adw::Application) {
    let (path, window, database, good) = with_earlier_backup(app, "put-back");
    std::fs::remove_file(&path).unwrap();
    set_title(&database, "One", "Back");
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["Back"]);
    retitle(&database, "Back", "After");
    assert!(only_backup(&path) == good, "of what this unlock wrote");
}

fn backup_from_copy(app: &adw::Application) {
    let (path, window, database, good) = with_earlier_backup(app, "from-copy");
    let saved = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"damaged").unwrap();
    set_title(&database, "One", "Aside");
    lock(&window);
    // With a session of its own, for which no backup is due yet.
    window.destroy();
    spin(100);
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    try_password(&window, PASSWORD);
    respond(&window, "open");
    wait_until("the copy", || window.view() == View::UnlockedDatabase);
    let database = window.unlocked_database().unwrap();
    settle(&database);
    respond(&window, "later");
    assert!(only_backup(&path) == good);
    // The good file comes back from another device: that is worth a backup.
    std::fs::write(&path, &saved).unwrap();
    wait_until("the merged save", || {
        std::fs::read(&path).unwrap() != saved && !database.session().is_dirty()
    });
    assert_eq!(entry_titles(&path), ["Aside"]);
    assert!(only_backup(&path) == saved);
}

fn backup_after_bad_copy(app: &adw::Application) {
    let (path, window, database, good) = with_earlier_backup(app, "bad-copy");
    std::fs::write(&path, b"damaged").unwrap();
    set_title(&database, "One", "Aside");
    lock(&window);
    let mut copies = 0;
    for entry in std::fs::read_dir(path.parent().unwrap()).unwrap().flatten() {
        if entry.file_name().to_string_lossy().contains("(recovery") {
            std::fs::write(entry.path(), b"damaged too").unwrap();
            copies += 1;
        }
    }
    assert_eq!(copies, 1);
    try_password(&window, PASSWORD);
    respond(&window, "open");
    wait_until("the backup", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() == BACKUP_DIALOG)
    });
    respond(&window, "cancel");
    assert!(only_backup(&path) == good);
}

/// A folder that cannot be written is tried again every few seconds.
fn backup_once_per_file(app: &adw::Application) {
    let (path, _window, database, _) = with_earlier_backup(app, "retried");
    let current = std::fs::read(&path).unwrap();
    let folder = path.parent().unwrap().to_owned();
    set_mode(&folder, 0o500);
    set_title(&database, "One", "Two");
    wait_until("the failure", || {
        database.session().current_problem().is_some()
    });
    let taken = |bytes: &[u8]| {
        backups_of(&path)
            .into_iter()
            .find(|backup| std::fs::read(backup).unwrap() == bytes)
    };
    let backup = taken(&current).expect("kept before the attempt");
    let first = hash(&backup);
    assert_eq!(backups_of(&path).len(), 2, "the earlier one went too soon");
    spin(11_000);
    let same = hash(&backup) == first;
    set_mode(&folder, 0o700);
    assert!(same, "written again for each attempt");
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Two"]);
    assert!(only_backup(&path) == current);
}

fn backup_and_password(app: &adw::Application) {
    let path = named("new-password");
    let (window, database) = open(app, &path);
    let shown = settings_of(&window);
    let row = backup_row(&shown);
    assert_eq!(row.title(), "No Backup Yet");
    let changes = safe::KeyChanges {
        password: safe::KeyChange::Set(zeroize::Zeroizing::new("new password".into())),
        ..Default::default()
    };
    run(database.session().change_credentials(changes))
        .unwrap()
        .unwrap();
    // The dialog follows, and says which password it takes.
    wait_until("the date", || row.title().starts_with("Backup from "));
    assert!(row
        .subtitle()
        .unwrap()
        .contains("the password the safe had then"));
    let copy = scratch("before the new password.kdbx");
    let said = run(cipher_gtk::backup::save_latest_to(
        &window,
        &database.session(),
        BackupKind::Recent,
        &copy,
    ));
    assert_eq!(said, "Copy saved");
    assert_eq!(entry_titles(&copy), ["Mail"]);
    assert!(open_file(&path, Credentials::password("new password")).is_some());
}

/// Gives the recent backup a name of an earlier day, as if it had been taken
/// then.
fn age_backup(path: &Path, day: &str) {
    let recent = backups_of(path)
        .into_iter()
        .find(|backup| backup.to_string_lossy().contains(" (backup "))
        .expect("a backup");
    let name = recent.file_name().unwrap().to_string_lossy().into_owned();
    let start = name.find(" (backup ").unwrap() + " (backup ".len();
    let aged = format!("{}{day}{}", &name[..start], &name[start + day.len()..]);
    std::fs::rename(&recent, recent.with_file_name(aged)).unwrap();
}

fn backup_of_an_earlier_day(app: &adw::Application) {
    let path = named("two-days");
    let first = std::fs::read(&path).unwrap();
    let (window, database) = open(app, &path);
    let shown = settings_of(&window);
    let daily = row_named(&shown, DAILY_BACKUP_ROW);
    assert!(!daily.is_visible(), "there is none yet");
    shown.force_close();
    spin(200);
    retitle(&database, "Mail", "One");
    lock(&window);
    age_backup(&path, "2020-01-01");
    let second = std::fs::read(&path).unwrap();
    let database = unlock(&window, PASSWORD);
    retitle(&database, "One", "Two");
    assert_eq!(backups_of(&path).len(), 2);

    let shown = settings_of(&window);
    let recent = row_named(&shown, BACKUP_ROW);
    let daily = row_named(&shown, DAILY_BACKUP_ROW);
    wait_until("both dates", || {
        recent.title().starts_with("Backup from ") && daily.is_visible()
    });
    assert!(daily.title().starts_with("Daily Backup from "));
    // On a page of their own, where they are found.
    shown.set_visible_page_name("backup_page");
    assert_eq!(
        shown.visible_page_name().as_deref(),
        Some("backup_page"),
        "the backups have their page"
    );
    shoot("backups");
    for row in [&recent, &daily] {
        assert!(row
            .subtitle()
            .unwrap()
            .contains("the password the safe had then"));
        button(row, "Save a Copy\u{2026}");
    }
    for (kind, expected) in [(BackupKind::Recent, &second), (BackupKind::Daily, &first)] {
        let copy = scratch(&format!("copy of {kind:?}.kdbx"));
        let said = run(cipher_gtk::backup::save_latest_to(
            &window,
            &database.session(),
            kind,
            &copy,
        ));
        assert_eq!(said, "Copy saved");
        assert!(std::fs::read(&copy).unwrap() == *expected, "{kind:?}");
    }
    shown.force_close();
    spin(200);

    // For a lost file the newer one is offered, and the older one mentioned.
    lock(&window);
    window.destroy();
    std::fs::remove_file(&path).unwrap();
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    try_password(&window, PASSWORD);
    let offered: adw::AlertDialog = dialog(&window);
    assert_eq!(offered.widget_name(), BACKUP_DIALOG);
    assert!(offered
        .body()
        .contains("There is also an older backup from "));
    assert!(offered.has_response("older") && offered.has_response("copy"));
    shoot("backup-offer-two");
    respond(&window, "cancel");
    window.destroy();
}

// Ways on

fn ways_on(app: &adw::Application) {
    let window = open_window(app);
    window.create_new_database(&scratch("no/such/folder.kdbx"));
    spin(300);
    assert!(toasted(
        &window,
        "Could not create new Safe: that folder is not there"
    ));
    wait_button(&window, "_Choose Another");

    let window = open_window(app);
    let junk = scratch("junk.kdbx");
    std::fs::write(&junk, b"no safe at all, but long enough to be looked at").unwrap();
    window.start_database_opening_routine(&junk);
    try_password(&window, PASSWORD);
    wait_until("the message", || !window.notifications().is_empty());
    spin(300);
    button(&window, "_Open Another");
}

// Messages that led nowhere

fn key_dialog(window: &Window) -> adw::AlertDialog {
    wait_until("the password question", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() == KEY_DIALOG)
    });
    dialog(window)
}

fn other_password_file(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("other-password", one_entry);
    let (window, database) = open(app, &path);

    // A copy of the safe whose password was changed.
    let copy = scratch("other password copy.kdbx");
    std::fs::copy(&path, &copy).unwrap();
    let mut session = open_file(&copy, Credentials::password(PASSWORD)).unwrap();
    session
        .change_credentials(Credentials::password("newer"), None)
        .unwrap();
    session.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "From the copy", "", "").unwrap();
    });
    session.save();

    database.merge_file(copy.clone());
    let question = key_dialog(&window);
    let field = all::<adw::PasswordEntryRow>(&question).remove(0);
    field.set_text("not it");
    respond(&window, "merge");
    wait_until("the refusal", || {
        toasted(&window, "That password or key does not open it")
    });
    // What was typed is still there.
    let question = key_dialog(&window);
    let field = all::<adw::PasswordEntryRow>(&question).remove(0);
    assert_eq!(field.text(), "not it");
    field.set_text("newer");
    respond(&window, "merge");
    wait_until("the merge", || {
        toasted(&window, "Merged a copy of this safe: 1 entry changed")
    });
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["From the copy", "Mail"]);

    // The same file again: nothing is new.
    database.merge_file(copy);
    let question = key_dialog(&window);
    all::<adw::PasswordEntryRow>(&question)[0].set_text("newer");
    respond(&window, "merge");
    wait_until("the answer", || {
        toasted(
            &window,
            "That file is a copy of this safe, with nothing new in it",
        )
    });

    // Another safe altogether is still asked about.
    let stranger = scratch("other password stranger.kdbx");
    make_safe(&stranger, "theirs", |safe, root| {
        safe.add_entry(root, "Stranger", "", "").unwrap();
    });
    database.merge_file(stranger);
    let question = key_dialog(&window);
    all::<adw::PasswordEntryRow>(&question)[0].set_text("theirs");
    respond(&window, "merge");
    wait_until("the question", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() == OTHER_SAFE_DIALOG)
    });
    respond(&window, "merge");
    wait_until("the merge", || {
        toasted(&window, "File merged into the safe")
    });
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["From the copy", "Mail", "Stranger"]);
}

/// Another program gives the file a new password and adds an entry.
fn change_elsewhere(path: &Path, password: &str) {
    let mut session = open_file(path, Credentials::password(PASSWORD)).unwrap();
    session
        .change_credentials(Credentials::password(password), None)
        .unwrap();
    session.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Theirs", "", "").unwrap();
    });
    session.save();
}

fn their_password(app: &adw::Application) {
    settings::set_save_automatically(false);
    let path = safe_in("their-password", one_entry);
    let (window, database) = open(app, &path);
    set_title(&database, "Mail", "Mine");
    change_elsewhere(&path, "newer");
    wait_until("the banner", || banner_shown(&database).is_some());
    activate(&window, "win.db.save");
    wait_until("the conflict", || {
        window
            .visible_dialog()
            .and_downcast::<adw::AlertDialog>()
            .is_some_and(|dialog| dialog.has_response("password"))
    });
    // Theirs cannot be loaded without it, and the choices come back.
    respond(&window, "load");
    wait_until("the refusal", || {
        toasted(&window, "Their version could not be opened")
    });
    wait_until("the choices again", || {
        window
            .visible_dialog()
            .and_downcast::<adw::AlertDialog>()
            .is_some_and(|dialog| dialog.has_response("password"))
    });
    respond(&window, "password");
    let question = key_dialog(&window);
    all::<adw::PasswordEntryRow>(&question)[0].set_text("newer");
    respond(&window, "merge");
    wait_until("the merge", || {
        toasted(&window, "Merged with changes made elsewhere")
    });
    wait_until("the save", || !database.session().is_dirty());
    let file = open_file(&path, Credentials::password("newer")).expect("their password");
    let titles: Vec<String> = file
        .safe()
        .unwrap()
        .entries()
        .filter_map(|entry| entry.title().map(|title| title.to_string()))
        .collect();
    assert!(titles.contains(&"Mine".to_owned()) && titles.contains(&"Theirs".to_owned()));
}

fn loaded_again(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("load-again", one_entry);
    let (window, database) = open(app, &path);
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"half a file, as a sync client may leave it").unwrap();
    wait_until("the message", || {
        toasted(&window, "Could not load changes made to the safe elsewhere")
    });
    let mut theirs = good.clone();
    std::fs::write(&path, &theirs).unwrap();
    let mut session = open_file(&path, Credentials::password(PASSWORD)).unwrap();
    session.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Theirs", "", "").unwrap();
    });
    session.save();
    theirs.clear();
    wait_button(&window, "_Try Again").emit_clicked();
    wait_until("their entry", || has_item(&database, "Theirs"));
}

fn leave_the_group(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("leaving", |safe, root| {
        let outer = safe.add_group(root, "Outer", None, "").unwrap();
        let inner = safe.add_group(outer, "Inner", None, "").unwrap();
        safe.add_entry(inner, "Deep", "", "1").unwrap();
    });
    let (window, database) = open(app, &path);
    let element = |title: &str| {
        let store = database.panel().store();
        (0..store.n_items())
            .filter_map(|i| store.item(i).and_downcast::<cipher_gtk::element::Element>())
            .find(|element| element.item().title == title)
            .unwrap_or_else(|| panic!("{title} is not listed"))
    };
    let root = database.current_group();

    // Cut a group, go into it, paste: there is nowhere for it to go.
    database.set_selection_mode(true);
    element("Outer").set_selected(true);
    spin(100);
    button_tip(&database, "Move Selection").emit_clicked();
    database.browse(item(&database, "Inner").id);
    button_tip(&database, "Paste Selection").emit_clicked();
    settle(&database);
    assert!(toasted(
        &window,
        "A group cannot be moved into itself. Open another group and paste there."
    ));
    assert_eq!(database.current_group(), root);
    assert_eq!(item(&database, "Outer").parent, Some(root));
    database.set_selection_mode(false);

    // Delete the group one is in: up first, then delete.
    database.set_selection_mode(true);
    element("Outer").set_selected(true);
    spin(100);
    database.browse(item(&database, "Inner").id);
    button_tip(&database, "Delete Selection").emit_clicked();
    settle(&database);
    assert_eq!(database.current_group(), root);
    let bin = database.snapshot().recycle_bin.expect("a recycle bin");
    assert_eq!(item(&database, "Outer").parent, Some(bin));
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

/// The other things that were cut with the group stay where they are too, and
/// all of it can still be pasted elsewhere.
fn paste_into_cut(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("into-cut", |safe, root| {
        let place = safe.add_group(root, "Place", None, "").unwrap();
        let outer = safe.add_group(place, "Outer", None, "").unwrap();
        safe.add_group(outer, "Inner", None, "").unwrap();
        safe.add_group(root, "Elsewhere", None, "").unwrap();
        safe.add_entry(root, "Loose", "", "1").unwrap();
    });
    let (window, database) = open(app, &path);
    let root = database.current_group();
    let id = |title: &str| item(&database, title).id;
    let parent = |title: &str| item(&database, title).parent;
    database.set_selection_mode(true);
    select(&database, "Loose");
    database.browse(id("Place"));
    select(&database, "Outer");
    button_tip(&database, "Move Selection").emit_clicked();
    database.browse(id("Inner"));
    button_tip(&database, "Paste Selection").emit_clicked();
    settle(&database);
    assert_eq!(database.current_group(), id("Place"));
    assert_eq!(parent("Outer"), Some(id("Place")));
    assert_eq!(parent("Loose"), Some(root), "moved where nobody asked");
    assert!(!toasted(&window, "Move completed"));

    // One of the two is deleted by another device in the meantime.
    let loose = id("Loose");
    database.apply(move |safe| safe.delete(loose).map(drop));
    settle(&database);
    database.browse(id("Elsewhere"));
    button_tip(&database, "Paste Selection").emit_clicked();
    settle(&database);
    assert_eq!(parent("Outer"), Some(id("Elsewhere")));
    assert_eq!(parent("Inner"), Some(id("Outer")));
}

/// Something in the recycle bin and something outside of it: that is asked
/// about, and until it is answered nothing happens.
fn declined_deletion(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("declined", |safe, root| {
        let outer = safe.add_group(root, "Outer", None, "").unwrap();
        safe.add_group(outer, "Inner", None, "").unwrap();
        let old = safe.add_entry(root, "Old", "", "1").unwrap();
        safe.trash(old).unwrap();
    });
    let (window, database) = open(app, &path);
    let root = database.current_group();
    let bin = database.snapshot().recycle_bin.expect("a bin");
    let inner = item(&database, "Inner").id;
    let begin = || {
        database.set_selection_mode(true);
        select(&database, "Outer");
        database.browse(bin);
        select(&database, "Old");
        database.browse(inner);
        button_tip(&database, "Delete Selection").emit_clicked();
        spin(200);
    };
    begin();
    respond(&window, "cancel");
    assert_eq!(database.current_group(), inner, "still where one was");
    assert!(has_item(&database, "Old"));
    database.set_selection_mode(false);
    database.browse(root);
    begin();
    respond(&window, "delete");
    settle(&database);
    assert_eq!(database.current_group(), root);
    assert!(!has_item(&database, "Old"));
    assert_eq!(item(&database, "Outer").parent, Some(bin));
    activate(&window, "win.db.undo_delete");
    settle(&database);
    assert_eq!(item(&database, "Outer").parent, Some(root));
    assert_eq!(
        item(&database, "Inner").parent,
        Some(item(&database, "Outer").id)
    );
}

/// What is two levels down in the recycle bin goes for good like the rest of
/// it, so it is asked about, alone or with things from outside.
fn deep_in_the_bin(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("deepbin", |safe, root| {
        let outer = safe.add_group(root, "Outer", None, "").unwrap();
        let middle = safe.add_group(outer, "Middle", None, "").unwrap();
        safe.add_entry(middle, "Deep", "", "1").unwrap();
        safe.add_group(middle, "Below", None, "").unwrap();
        safe.add_entry(root, "Loose", "", "2").unwrap();
        safe.trash(outer).unwrap();
    });
    let (window, database) = open(app, &path);
    let root = database.current_group();
    let middle = item(&database, "Middle").id;
    let there = |title: &str| has_item(&database, title);
    for (chosen, with_loose) in [
        ("Deep", false),
        ("Below", false),
        ("Deep", true),
        ("Below", true),
    ] {
        database.browse(root);
        database.set_selection_mode(true);
        if with_loose {
            select(&database, "Loose");
        }
        database.browse(middle);
        select(&database, chosen);
        button_tip(&database, "Delete Selection").emit_clicked();
        spin(200);
        respond(&window, "cancel");
        settle(&database);
        assert!(there(chosen) && there("Loose"), "{chosen}: deleted unasked");
        database.set_selection_mode(false);
    }

    database.set_selection_mode(true);
    select(&database, "Deep");
    select(&database, "Below");
    button_tip(&database, "Delete Selection").emit_clicked();
    spin(200);
    respond(&window, "delete");
    settle(&database);
    assert!(!there("Deep") && !there("Below"));
    assert!(there("Middle") && there("Loose"));
}

/// The bin as a whole, a group in it by its own menu, and a safe without one.
fn bin_itself(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("wholebin", |safe, root| {
        let group = safe.add_group(root, "Group", None, "").unwrap();
        safe.add_entry(group, "Inside", "", "1").unwrap();
        safe.add_entry(root, "Loose", "", "2").unwrap();
    });
    let (window, database) = open(app, &path);
    let root = database.current_group();
    // No bin yet: nothing goes for good, so nothing is asked.
    assert!(database.snapshot().recycle_bin.is_none());
    database.set_selection_mode(true);
    select(&database, "Group");
    button_tip(&database, "Delete Selection").emit_clicked();
    settle(&database);
    assert!(window.visible_dialog().is_none());
    let bin = database.snapshot().recycle_bin.expect("a bin");
    let group = item(&database, "Group").id;
    assert!(database.snapshot().is_inside(group, bin));
    database.set_selection_mode(false);

    // The group's own "Delete".
    database.open_element(group);
    wait_until("the page", || database.open_id() == Some(group));
    settle(&database);
    activate(&window, "win.element.delete");
    respond(&window, "cancel");
    settle(&database);
    assert!(has_item(&database, "Group") && has_item(&database, "Inside"));
    // Escape and Enter are no as well.
    activate(&window, "win.element.delete");
    let asked: adw::AlertDialog = dialog(&window);
    assert_eq!(asked.default_response().as_deref(), Some("cancel"));
    asked.close();
    spin(400);
    assert!(has_item(&database, "Group"));
    // Locked under the question: gone, and nothing is deleted.
    activate(&window, "win.element.delete");
    let asked: adw::AlertDialog = dialog(&window);
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    assert!(window.visible_dialog().is_none());
    asked.emit_by_name_with_details::<()>(
        "response",
        glib::Quark::from_str("delete"),
        &[&"delete"],
    );
    drop(database);
    let database = unlock(&window, PASSWORD);
    assert!(has_item(&database, "Group") && has_item(&database, "Inside"));

    // The bin with all that is in it.
    database.browse(root);
    database.set_selection_mode(true);
    let bin_title = database.snapshot().get(bin).unwrap().title.clone();
    select(&database, &bin_title);
    button_tip(&database, "Delete Selection").emit_clicked();
    respond(&window, "cancel");
    settle(&database);
    assert!(has_item(&database, "Inside"));
    button_tip(&database, "Delete Selection").emit_clicked();
    respond(&window, "delete");
    settle(&database);
    assert!(!has_item(&database, "Group") && !has_item(&database, "Inside"));
    assert!(has_item(&database, "Loose"));
}

/// Toasts wait for each other for five seconds each.
fn button_comes_first(app: &adw::Application) {
    let window = open_window(app);
    for text in ["First", "Second", "Third"] {
        window.send_notification(text);
    }
    spin(300);
    window.notify_with_button("Something to do", "_Do It", |_| {});
    spin(1000);
    let shown = |text: &str| {
        all::<gtk::Label>(&window)
            .iter()
            .any(|label| label.label() == text && label.is_mapped())
    };
    assert!(shown("Something to do"), "it waits behind the others");
    // What it pushed aside comes back.
    wait_until("the first one again", || shown("First") || shown("Second"));
}

fn conflicted_copies(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("conflicted", |safe, root| {
        for title in ["Edited", "Deleted here", "Deleted there", "Same"] {
            safe.add_entry(root, title, "", "old").unwrap();
        }
        safe.add_group(root, "Group", None, "").unwrap();
    });
    let older = std::fs::read(&path).unwrap();
    // Times in a safe count seconds.
    spin(1100);
    let find = |safe: &cipher_core::Safe, title: &str| {
        let found = safe
            .entries()
            .find(|entry| entry.title().is_some_and(|other| other.as_str() == title));
        found.and_then(|entry| entry.uuid()).unwrap()
    };
    let change = |file: &Path, change: &dyn Fn(&mut cipher_core::Safe)| {
        let mut session = open_file(file, Credentials::password(PASSWORD)).unwrap();
        session.edit(|safe| change(safe)).unwrap();
        session.save();
        assert!(!session.is_dirty());
    };
    let copy = path.with_file_name("safe (conflicted copy 2026-12-27 101010).kdbx");
    std::fs::write(&copy, &older).unwrap();
    change(&copy, &|safe| {
        let gone = find(safe, "Deleted there");
        safe.delete(gone).unwrap();
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Added there", "", "").unwrap();
    });
    change(&path, &|safe| {
        let gone = find(safe, "Deleted here");
        safe.delete(gone).unwrap();
        let edited = find(safe, "Edited");
        safe.set_password(edited, "new").unwrap();
    });
    let (window, database) = open(app, &path);
    let password = || {
        let id = item(&database, "Edited").id;
        run(database.session().password(id)).unwrap().to_string()
    };
    let merge = |file: &Path, message: &str| {
        database.merge_file(file.to_owned());
        wait_until(message, || toasted(&window, message));
        wait_until("the save", || !database.session().is_dirty());
    };

    // Edits on one side and deletions on the other.
    merge(&copy, "Merged a copy of this safe: 2 entries changed");
    let all = ["Added there", "Edited", "Same"];
    assert_eq!(entry_titles(&path), all);
    assert_eq!(password(), "new");

    // One from before all of that brings nothing back.
    let before = std::fs::read(&path).unwrap();
    let old = path.with_file_name("safe (conflicted copy 2026-12-01 101010).kdbx");
    std::fs::write(&old, &older).unwrap();
    merge(
        &old,
        "That file is a copy of this safe, with nothing new in it",
    );
    assert_eq!(entry_titles(&path), all);
    assert_eq!(password(), "new");
    assert!(std::fs::read(&path).unwrap() == before);

    // Only a group is different.
    let groups = path.with_file_name("safe (conflicted copy 2026-12-28 101010).kdbx");
    std::fs::write(&groups, &before).unwrap();
    change(&groups, &|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_group(root, "Another group", None, "").unwrap();
    });
    merge(
        &groups,
        "Merged a copy of this safe: only groups, older versions or settings changed",
    );
    assert!(has_item(&database, "Another group"));
}

fn errors_with_causes(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("causes", one_entry);
    let (window, database) = open(app, &path);
    let settings_dialog = settings_of(&window);

    // A file that cannot be written.
    let directory = path.parent().unwrap();
    set_mode(directory, 0o500);
    set_mode(&path, 0o400);
    for (title, text) in [
        ("Current Password", PASSWORD),
        ("New Password", "another"),
        ("Confirm New Password", "another"),
    ] {
        row::<adw::PasswordEntryRow>(&settings_dialog, title).set_text(text);
    }
    let apply = button(&settings_dialog, "_Apply Changes");
    wait_until("the button", || apply.is_sensitive());
    apply.emit_clicked();
    wait_until("the offer", || {
        all::<gtk::Button>(&settings_dialog)
            .iter()
            .any(|button| button.label().as_deref() == Some("Save a _Copy…"))
    });
    assert!(labels(&settings_dialog)
        .iter()
        .any(|label| label.starts_with("Could not apply changes: ")));
    let typed = row::<adw::PasswordEntryRow>(&settings_dialog, "New Password");
    assert_eq!(typed.text(), "another");
    set_mode(directory, 0o700);
    set_mode(&path, 0o600);
    settings_dialog.force_close();
    run(database.session().synchronize(false, true, true));
    spin(400);

    // A file to merge that is no safe.
    let junk = scratch("junk to merge.kdbx");
    std::fs::write(&junk, b"no safe at all, but long enough to be looked at").unwrap();
    database.merge_file(junk);
    wait_until("the cause", || {
        labels(&window)
            .iter()
            .chain(window.notifications().iter())
            .any(|label| label.starts_with("Could not merge the file: "))
    });
    wait_button(&window, "_Choose Another");
}

fn errors_of_files(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("file-errors", |safe, root| {
        let id = safe.add_entry(root, "Mail", "me", "a").unwrap();
        safe.add_attachment(id, "note.txt", b"text").unwrap();
    });
    let (window, database) = open(app, &path);
    database.save_copy_to(scratch("not/there.kdbx"));
    let said = |start: &str| {
        labels(&window)
            .iter()
            .chain(window.notifications().iter())
            .any(|label| label.starts_with(start))
    };
    wait_until("the cause", || said("Could not save the copy: "));
    wait_button(&window, "Save a _Copy…");

    let (window, database) = open(
        app,
        &safe_in("attachment-error", |safe, root| {
            let id = safe.add_entry(root, "Mail", "me", "a").unwrap();
            safe.add_attachment(id, "note.txt", b"text").unwrap();
        }),
    );
    let page = open_page(&database, item(&database, "Mail").id);
    page.download(0, gio::File::for_path(scratch("not/there.txt")));
    wait_until("the cause", || {
        labels(&window)
            .iter()
            .chain(window.notifications().iter())
            .any(|label| label.starts_with("Could not store attachment: "))
    });
}

/// Addresses and attachments go to the program for them, here a script that
/// writes down what it was given.
fn opening_with_a_program(app: &adw::Application) {
    let log = scratch("opened.txt");
    let script = scratch("open.sh");
    let text = format!(
        "#!/bin/sh\nstat -c '%a' \"$1\" >>'{0}' 2>/dev/null\nprintf '%s\\n' \"$1\" >>'{0}'\n",
        log.display()
    );
    std::fs::write(&script, text).unwrap();
    let programs = glib::user_data_dir().join("applications");
    std::fs::create_dir_all(&programs).unwrap();
    let kinds = "x-scheme-handler/https;text/plain;";
    std::fs::write(
        programs.join("stub.desktop"),
        format!(
            "[Desktop Entry]\nType=Application\nName=Stub\nExec=sh {} %u\nMimeType={kinds}\n",
            script.display()
        ),
    )
    .unwrap();
    std::fs::create_dir_all(glib::user_config_dir()).unwrap();
    std::fs::write(
        glib::user_config_dir().join("mimeapps.list"),
        "[Default Applications]\nx-scheme-handler/https=stub.desktop\ntext/plain=stub.desktop\n",
    )
    .unwrap();
    let stub = || {
        gio::AppInfo::default_for_uri_scheme("https")
            .and_then(|found| found.id())
            .is_some_and(|id| id == "stub.desktop")
    };
    wait_until("the stub", stub);

    let path = safe_in("opening", |safe, root| {
        let id = safe.add_entry(root, "Mail", "me", "a").unwrap();
        safe.set_url(id, "example.org/a?b=c").unwrap();
        safe.add_attachment(id, "../a note.txt", b"text").unwrap();
    });
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    let lines = || -> Vec<String> {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        text.lines().map(str::to_owned).collect()
    };
    button_tip(&page, "Open Address").emit_clicked();
    wait_until("the browser", || lines() == ["https://example.org/a?b=c"]);

    let row = all::<adw::ActionRow>(&page)
        .into_iter()
        .find(|row| row.title().contains("a note"))
        .expect("the attachment");
    let list = row.parent().and_downcast::<gtk::ListBox>().unwrap();
    list.emit_by_name::<()>("row-activated", &[&row]);
    respond(&window, "proceed");
    wait_until("the viewer", || lines().len() == 3);
    let opened = PathBuf::from(&lines()[2]);
    assert!(opened.starts_with(glib::user_cache_dir()), "{opened:?}");
    assert_eq!(lines()[1], "600");
    assert_eq!(std::fs::read(&opened).unwrap(), b"text");
    assert!(window.notifications().is_empty());
}

fn another_folder(app: &adw::Application) {
    let window = open_window(app);
    let path = scratch("folder-gone").join("new.kdbx");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    window.create_database_in_window(&path);
    wait_until("the create page", || window.view() == View::CreateDatabase);
    let page = window.create_page().unwrap();
    let fields = all::<adw::PasswordEntryRow>(&page);
    for field in &fields {
        field.set_text(PASSWORD);
    }
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    button(&page, "C_reate").emit_clicked();
    wait_until("the cause", || {
        all::<adw::Banner>(&page).iter().any(|banner| {
            banner.is_revealed()
                && banner.title().starts_with("Unable to create database: ")
                && banner.button_label().as_deref() == Some("Choose Another _Folder…")
        })
    });
    assert_eq!(fields[0].text(), PASSWORD, "nothing typed is lost");
    let other = scratch("folder-there.kdbx");
    page.create_at(&other);
    wait_until("the safe", || other.exists());
}

fn recovery_name(path: &Path, number: u8) -> PathBuf {
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    path.with_file_name(format!("{stem} (recovery {number:016x}).kdbx"))
}

fn newest_copy_damaged(app: &adw::Application) {
    let path = safe_in("two-copies", one_entry);
    let older = recovery_name(&path, 1);
    make_safe(&older, PASSWORD, |safe, root| {
        safe.add_entry(root, "From the older copy", "", "").unwrap();
    });
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options()
        .write(true)
        .open(&older)
        .unwrap()
        .set_modified(past)
        .unwrap();
    std::fs::write(recovery_name(&path, 2), b"this is no safe").unwrap();
    std::fs::write(&path, b"and neither is this").unwrap();
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    spin(500);
    try_password(&window, PASSWORD);
    let question: adw::AlertDialog = dialog(&window);
    assert!(question.has_response("open"));
    respond(&window, "open");
    wait_until("the older copy", || window.view() == View::UnlockedDatabase);

    // None of them opens: the cause.
    let path = safe_in("no-good-copy", one_entry);
    std::fs::write(recovery_name(&path, 1), b"this is no safe").unwrap();
    std::fs::write(&path, b"and neither is this").unwrap();
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    spin(500);
    try_password(&window, PASSWORD);
    let question: adw::AlertDialog = dialog(&window);
    assert!(question.has_response("open"));
    respond(&window, "open");
    wait_until("the cause", || {
        window
            .notifications()
            .iter()
            .any(|sent| sent.starts_with("No recovery copy could be opened: "))
    });
}

// Without a tray

fn no_tray_close(app: &adw::Application) {
    let _fakes = fakes();
    assert!(settings::get_run_in_background() && tray::is_published());
    assert!(!tray::has_host() && !tray::can_hide());
    settings::set_minimize_after_unlock(true);
    let path = named("closing");
    let (window, _) = open(app, &path);
    spin(200);
    assert!(window.is_visible(), "not hidden after unlock either");
    window.close();
    spin(300);
    assert_eq!(visible(app), 0, "closed, not hidden");
}

/// Closing is quitting then, with something typed a moment ago.
fn no_tray_unsaved(app: &adw::Application) {
    let _fakes = fakes();
    let path = named("closing-unsaved");
    let (window, database) = open(app, &path);
    let page = open_page(&database, item(&database, "Mail").id);
    row::<adw::EntryRow>(&page, "_Title").set_text("Typed");
    window.close();
    wait_until("the end", || visible(app) == 0);
    assert_eq!(entry_titles(&path), ["Typed"]);

    settings::set_save_automatically(false);
    let (window, database) = open(app, &path);
    set_title(&database, "Typed", "Asked");
    spin(3000);
    assert_eq!(entry_titles(&path), ["Typed"], "saved without being asked");
    window.close();
    wait_until("the question", || window.visible_dialog().is_some());
    assert_eq!(entry_titles(&path), ["Typed"]);
    respond(&window, "save");
    wait_until("the end", || visible(app) == 0);
    assert_eq!(entry_titles(&path), ["Asked"]);
}

fn no_tray_minimized(app: &adw::Application) {
    let _fakes = fakes();
    settings::set_start_minimized(true);
    app.activate();
    let window = cipher_gtk::application::windows(app).remove(0);
    spin(500);
    assert!(!window.is_visible(), "a panel may still be coming");
    wait_until("the window after all", || window.is_visible());
    window.destroy();
    spin(100);

    // With one that comes in time, it stays away.
    let fakes = fakes();
    app.activate();
    let window = cipher_gtk::application::windows(app).remove(0);
    fakes.serve("watcher");
    spin(12_000);
    assert!(!window.is_visible());
}

fn watcher_without_host(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("watcher");
    assert!(tray::has_host() && tray::can_hide());
    let window = open_window(app);
    window.close();
    spin(200);
    assert!(!window.is_visible(), "hidden while there is a tray");
    window.present();

    fakes.mode("IsStatusNotifierHostRegistered", "no");
    assert!(!tray::has_host());
    window.close();
    spin(200);
    assert_eq!(visible(app), 0);
}

/// What hid a window is gone: it comes back by itself, unless the tray does.
fn tray_goes_away(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("watcher");
    let window = open_window(app);
    window.close();
    spin(200);
    assert!(!window.is_visible());
    fakes.stop("watcher");
    spin(1500);
    assert!(!window.is_visible(), "a panel may be starting again");
    fakes.serve("watcher");
    spin(11_000);
    assert!(!window.is_visible(), "it did");
    fakes.stop("watcher");
    wait_until("the window", || window.is_visible());

    // The watcher stays, but nothing shows icons anymore.
    fakes.serve("watcher");
    window.close();
    spin(200);
    assert!(!window.is_visible());
    fakes.mode("IsStatusNotifierHostRegistered", "no");
    fakes.emit("tray-host-gone", true);
    wait_until("the window", || window.is_visible());
}

fn background_off(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("watcher");
    let (hidden, open) = (open_window(app), open_window(app));
    hidden.close();
    spin(200);
    assert!(!hidden.is_visible() && open.is_visible());
    settings::set_run_in_background(false);
    wait_until("the hidden window", || hidden.is_visible());
}
