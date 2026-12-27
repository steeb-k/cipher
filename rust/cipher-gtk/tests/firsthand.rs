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
use cipher_gtk::config_manager as settings;
use cipher_gtk::settings_dialog::SettingsDialog;
use cipher_gtk::unlock_database::BACKUP_DIALOG;
use cipher_gtk::widgets::database_settings_dialog::BACKUP_ROW;
use cipher_gtk::widgets::window::{View, Window};
use cipher_gtk::{safe, tray};
use common::fakes::Fakes;
use common::*;
use gtk::gio;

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
    ("messages_with_a_way_on", ways_on),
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
    let mut found = None;
    wait_until("the backup row", || {
        found = all::<adw::ActionRow>(dialog)
            .into_iter()
            .find(|row| row.widget_name() == BACKUP_ROW);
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
    let mut session = open_file(&path, cipher_core::Credentials::password(PASSWORD)).unwrap();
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
        &copy,
    ));
    assert_eq!(said, "Copy saved");
    assert_eq!(entry_titles(&copy), ["Mail"]);
    assert!(open_file(&path, cipher_core::Credentials::password("new password")).is_some());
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
    button(&window, "_Choose Another");

    let window = open_window(app);
    let junk = scratch("junk.kdbx");
    std::fs::write(&junk, b"no safe at all, but long enough to be looked at").unwrap();
    window.start_database_opening_routine(&junk);
    try_password(&window, PASSWORD);
    wait_until("the message", || !window.notifications().is_empty());
    spin(300);
    button(&window, "_Open Another");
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
