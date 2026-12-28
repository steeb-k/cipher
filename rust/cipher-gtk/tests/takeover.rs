// SPDX-License-Identifier: GPL-3.0-only
//! Taking over from the Python application, which has the same ID and so the
//! same settings and data. `tests/data/python_app_leaves.py` writes them with
//! that application's own code, this application reads them as at its first
//! start, and the script then reads them back, as after going back.
//!
//! Runs itself under `headless.sh`, and there once more with the settings in a
//! keyfile, as a Flatpak keeps them, instead of in memory.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use adw::prelude::*;
use cipher_core::{Credentials, FileStorage, KeySource, Safe, Session};
use cipher_gtk::config_manager::{self as settings, SortOrder};
use cipher_gtk::recent_files_menu::recent_files_menu;
use cipher_gtk::recent_manager::RecentManager;
use cipher_gtk::unlock_database::UNMERGED_DIALOG;
use cipher_gtk::widgets::window::{View, Window};
use cipher_gtk::{application, config};
use common::*;
use gtk::{gio, glib};

/// The second start, with the keyfile settings backend.
const INNER: &str = "CIPHER_TAKEOVER";
const OLD_PASSWORD: &str = "the password before";

fn main() -> ExitCode {
    if std::env::var_os(INNER).is_some() {
        return inner();
    }
    if !in_headless_session() {
        // Under headless.sh, which `common` starts.
        return common::main(&[]);
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .env(INNER, "1")
        .env("GSETTINGS_BACKEND", "keyfile")
        .status()
        .expect("cannot start again");
    match status.success() {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    }
}

struct Left {
    safe: PathBuf,
    keyfile: PathBuf,
    /// A safe with changes set aside under its password, and where.
    same: (PathBuf, PathBuf),
    /// One whose password was changed after they were.
    changed: (PathBuf, PathBuf),
}

fn python(mode: &str, safe: &Path, keyfile: &Path, others: &[&Path]) -> Vec<PathBuf> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = Command::new("python3")
        .arg("-B")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/python_app_leaves.py"))
        .arg(source)
        .arg(config::APP_ID)
        .arg(mode)
        .args([safe, keyfile])
        .args(others)
        .env("GSETTINGS_SCHEMA_DIR", config::SCHEMA_DIR)
        .env("GSETTINGS_BACKEND", "keyfile")
        .output()
        .expect("python3");
    assert!(
        output.status.success(),
        "{mode}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(PathBuf::from)
        .collect()
}

/// The safe as it is, with one more entry, written where Python would set it
/// aside.
fn set_aside(safe: &Path, password: &str, place: &Path, title: &str) {
    let mut session = open_file(safe, Credentials::password(password)).expect("opens");
    session.edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, title, "", "").unwrap();
    });
    let bytes = session.export().unwrap().unwrap();
    std::fs::create_dir_all(place.parent().unwrap()).unwrap();
    std::fs::write(place, bytes).unwrap();
}

fn leave() -> Left {
    let directory = scratch("left");
    std::fs::create_dir_all(&directory).unwrap();
    let keyfile = directory.join("the.key");
    std::fs::write(&keyfile, [7_u8; 64]).unwrap();
    let safe = directory.join("main.kdbx");
    let element = cipher_core::key_file_element(&[7_u8; 64]).unwrap();
    let credentials = Credentials::password(PASSWORD).with_key(element.to_vec(), KeySource::Fixed);
    let new = Safe::create(Default::default()).unwrap();
    let mut made = new.unlock_with(credentials).unwrap();
    let root = made.root_uuid().unwrap();
    made.add_entry(root, "Mail", "me", "hunter2").unwrap();
    Session::create(FileStorage::new(&safe), made, true).unwrap();

    let same = directory.join("same.kdbx");
    make_safe(&same, PASSWORD, one_entry);
    let changed = directory.join("changed.kdbx");
    make_safe(&changed, OLD_PASSWORD, one_entry);
    let places = python("write", &safe, &keyfile, &[&same, &changed]);
    let [same_place, changed_place, _] = &places[..] else {
        panic!("{places:?}");
    };
    assert!(
        same_place.starts_with(glib::user_data_dir()),
        "{same_place:?}"
    );

    set_aside(&same, PASSWORD, same_place, "Unsaved");
    set_aside(&changed, OLD_PASSWORD, changed_place, "Older");
    // And then the password was changed on another device.
    let mut session = open_file(&changed, Credentials::password(OLD_PASSWORD)).unwrap();
    session
        .change_credentials(Credentials::password(PASSWORD), None)
        .expect("a new password");

    Left {
        safe,
        keyfile,
        same: (same, same_place.clone()),
        changed: (changed, changed_place.clone()),
    }
}

fn every_setting_means_the_same() {
    assert!(!settings::get_lock_on_session_lock());
    assert!(!settings::get_lock_on_suspend());
    assert!(!settings::get_save_automatically());
    assert!(!settings::get_remember_unlock_method());
    assert!(settings::get_development_backup_mode());
    assert!(!settings::get_generator_use_uppercase());
    assert!(!settings::get_generator_use_lowercase());
    assert!(settings::get_generator_use_numbers());
    assert!(settings::get_generator_use_symbols());
    assert!(settings::get_quick_unlock());
    assert!(settings::get_fingerprint_quick_unlock());
    assert!(!settings::get_browser_integration());
    assert!(settings::get_autostart());
    assert!(!settings::get_run_in_background());
    assert!(settings::get_minimize_after_unlock());
    assert!(settings::get_start_minimized());
    assert!(settings::get_remember_composite_key());
    assert!(settings::get_first_start_screen());
    assert_eq!(settings::get_database_lock_timeout(), 17);
    assert_eq!(settings::get_clear_clipboard(), 45);
    assert_eq!(settings::get_generator_length(), 24);
    assert_eq!(settings::get_generator_words(), 5);
    assert_eq!(settings::get_generator_separator(), "+");
    assert_eq!(settings::get_window_size(), (900, 700));
    assert_eq!(settings::get_sort_order(), SortOrder::ZToA);
    assert_eq!(settings::get_icon_color(), "green");
}

fn run_checks(app: &adw::Application) {
    // What Python wrote is what is read, before anything here writes.
    let left = leave_done();
    every_setting_means_the_same();

    let card = Path::new("/nowhere/with a card.kdbx");
    let config = |safe: &Path, name: &str| settings::get_provider_config(safe, name);
    assert_eq!(config(card, "Pkcs11Provider").unwrap()["label"], "My Card");
    let token = config(card, "YubiKeyProvider").unwrap();
    assert_eq!(
        (token["serial"].as_u64(), token["slot"].as_u64()),
        (Some(4711), Some(2))
    );

    // The recent safes, without the one that has no path.
    let recents = RecentManager::new();
    assert_eq!(recents.items().len(), 5);
    let menu = recent_files_menu(&recents).expect("a menu");
    let section = menu.item_link(0, gio::MENU_LINK_SECTION).unwrap();
    let names: Vec<String> = (0..section.n_items())
        .map(|i| {
            let label = section.item_attribute_value(i, "label", None).unwrap();
            let target = section.item_attribute_value(i, "target", None).unwrap();
            assert!(target.str().unwrap().starts_with('/'), "{target}");
            label.str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(
        names,
        ["main.kdbx", "changed.kdbx", "same.kdbx", "with a card.kdbx"]
    );

    // The last safe is offered at once, with its key file filled in.
    let window = application::new_window(app);
    assert_eq!(
        (window.default_width(), window.default_height()),
        (900, 700)
    );
    window.invoke_initial_screen();
    window.present();
    wait_until("the unlock page", || window.view() == View::UnlockDatabase);
    let page = window.unlock_page().unwrap();
    wait_until("the key file", || page.keyfile().unwrap().key().is_some());
    assert_eq!(page.keyfile().unwrap().path().unwrap(), left.keyfile);
    let database = unlock(&window, PASSWORD);
    assert!(has_item(&database, "Mail"));
    database.session().discard_on_exit();
    window.destroy();
    spin(200);

    // Changes that Python could not save are taken in and kept.
    let (safe, place) = &left.same;
    let bytes = std::fs::read(place).unwrap();
    let window = open_window(app);
    window.start_database_opening_routine(safe);
    let database = unlock(&window, PASSWORD);
    wait_until("the save", || !place.exists());
    assert!(has_item(&database, "Unsaved"));
    assert_eq!(entry_titles(safe), ["Mail", "Unsaved"]);
    assert_eq!(merged_from(place), Some(bytes), "removed");
    window.destroy();
    spin(200);

    // Ones under an earlier password are asked about.
    let (safe, place) = &left.changed;
    let bytes = std::fs::read(place).unwrap();
    let window = open_window(app);
    window.start_database_opening_routine(safe);
    let database = unlock(&window, PASSWORD);
    let asked: adw::AlertDialog = dialog(&window);
    assert_eq!(asked.widget_name(), UNMERGED_DIALOG);
    answer(&window, "not it");
    assert!(place.exists());
    answer(&window, OLD_PASSWORD);
    wait_until("the save", || {
        activate_save(&window);
        !place.exists()
    });
    settle(&database);
    assert_eq!(entry_titles(safe), ["Mail", "Older"]);
    assert_eq!(merged_from(place), Some(bytes), "removed");
    window.destroy();
    spin(200);
}

/// The save that follows a merge: saving automatically is off here.
fn activate_save(window: &Window) {
    let _ = WidgetExt::activate_action(window, "win.db.save", None);
    spin(200);
}

fn answer(window: &Window, password: &str) {
    let asked: adw::AlertDialog = dialog(window);
    assert_eq!(asked.widget_name(), UNMERGED_DIALOG);
    all::<adw::PasswordEntryRow>(&asked)[0].set_text(password);
    respond(window, "merge");
}

/// What became of the file that was at `place`.
fn merged_from(place: &Path) -> Option<Vec<u8>> {
    let stem = place.file_stem().unwrap().to_string_lossy().into_owned();
    std::fs::read_dir(place.parent().unwrap())
        .unwrap()
        .flatten()
        .find(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with(&format!("{stem}.merged-"))
        })
        .map(|entry| std::fs::read(entry.path()).unwrap())
}

thread_local! {
    static LEFT: std::cell::OnceCell<std::rc::Rc<Left>> = const { std::cell::OnceCell::new() };
}

fn leave_done() -> std::rc::Rc<Left> {
    LEFT.with(|left| left.get().expect("written").clone())
}

fn inner() -> ExitCode {
    assert!(std::env::var_os("CIPHER_HEADLESS").is_some());
    capture_log_messages();
    cipher_gtk::init();
    gtk::init().expect("cannot initialize GTK");
    // Before the application has read or written anything.
    let left = std::rc::Rc::new(leave());
    LEFT.with(|cell| cell.set(left.clone()).ok());
    let app = application::build(gio::ApplicationFlags::NON_UNIQUE);
    app.register(gio::Cancellable::NONE)
        .expect("cannot register");
    spin(100);
    take_problems();

    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_checks(&app);
        gio::Settings::sync();
        // Back to the Python application, after all of the above.
        python("check", &left.safe, &left.keyfile, &[]);
    }))
    .is_ok();
    let problems = take_problems();
    for problem in &problems {
        eprintln!("    logged: {problem}");
    }
    let passed = checked && problems.is_empty();
    println!(
        "test takes_over_from_python ... {}",
        if passed { "ok" } else { "FAILED" }
    );
    println!(
        "\ntest result: {} passed; {} failed",
        u8::from(passed),
        u8::from(!passed)
    );
    match passed {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    }
}
