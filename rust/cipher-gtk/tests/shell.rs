// SPDX-License-Identifier: GPL-3.0-only
//! The application shell, driven through its widgets in a private headless
//! session. `cargo test` re-runs this file under `headless.sh`, so it never
//! opens a window on the real desktop or touches the user's files. Any GLib
//! warning or critical fails the test that caused it.
//!
//! Needs `sway`, `dbus-run-session`, `python3` and the `en_US.UTF-8` locale.
//! Arguments that do not start with `-` filter the tests by name.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::rc::Rc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use adw::prelude::*;
use cipher_gtk::application::{self, ACCELERATORS};
use cipher_gtk::config::{self, APP_ID};
use cipher_gtk::config_manager as settings;
use cipher_gtk::password_generator::{satisfies_requirements, strength};
use cipher_gtk::password_generator_dialog::PasswordGeneratorDialog;
use cipher_gtk::password_generator_popover::PasswordGeneratorPopover;
use cipher_gtk::recent_manager::RecentManager;
use cipher_gtk::safe::UnlockedSafe;
use cipher_gtk::save_dialog::SaveDialog;
use cipher_gtk::settings_dialog::{SettingsDialog, SWITCH_KEYS};
use cipher_gtk::widgets::add_list_box::AddListBox;
use cipher_gtk::widgets::locked_headerbar::LockedHeaderBar;
use cipher_gtk::widgets::password_level_bar::PasswordLevelBar;
use cipher_gtk::widgets::window::{self, View, Window};
use gtk::{gdk, gio, glib};

#[allow(dead_code)]
#[path = "common/fakes.rs"]
mod fakes;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

static PROBLEMS: Mutex<Vec<String>> = Mutex::new(Vec::new());

type Test = (&'static str, fn(&adw::Application));

const TESTS: &[Test] = &[
    ("actions_and_accelerators", actions_and_accelerators),
    ("msgids_match_python", msgids_match_python),
    ("strength_matches_python", strength_matches_python),
    ("typed_settings", typed_settings),
    ("settings_dialog_switches", settings_dialog_switches),
    (
        "settings_dialog_values_colors_and_clear",
        settings_dialog_values,
    ),
    ("generator_dialog", generator_dialog),
    ("generator_popover", generator_popover),
    ("level_bar_scores", level_bar_scores),
    ("recent_files", recent_files),
    ("add_list_box_removes_several_rows", add_list_box),
    ("initial_screen_and_unlock_page", initial_screen),
    ("new_safe", new_safe),
    ("file_choosers", file_choosers),
    ("open_from_the_command_line", open_files),
    ("window_with_a_safe", window_with_a_safe),
    ("closing_and_quitting", closing_and_quitting),
    ("single_instance_signals_and_options", processes),
    ("self_check_in_narrow_windows", narrow_self_check),
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !in_headless_session() {
        let exe = std::env::current_exe().expect("no path to the test");
        let status = Command::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/headless.sh"))
            .arg(exe)
            .args(&args)
            .status()
            .expect("cannot run tests/headless.sh");
        return if status.success() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    capture_log_messages();
    let german = args.iter().any(|a| a == "--german");
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let wanted =
        |name: &str| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str()));

    cipher_gtk::init();
    gtk::init().expect("cannot initialize GTK");
    let app = application::build(gio::ApplicationFlags::NON_UNIQUE);
    app.register(gio::Cancellable::NONE)
        .expect("cannot register");
    spin(100);
    take_problems();

    let tests: &[Test] = if german {
        &[("german", german_strings)]
    } else {
        TESTS
    };
    let (mut passed, mut failed) = (0, 0);
    for (name, test) in tests {
        if !german && !wanted(name) {
            continue;
        }
        reset(&app);
        take_problems();
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test(&app))).is_ok();
        reset(&app);
        let problems = take_problems();
        for problem in &problems {
            eprintln!("    logged: {problem}");
        }
        if ok && problems.is_empty() {
            passed += 1;
            println!("test {name} ... ok");
        } else {
            failed += 1;
            println!("test {name} ... FAILED");
        }
    }

    if !german && wanted("german") {
        let status = Command::new(std::env::current_exe().expect("no path to the test"))
            .arg("--german")
            .env("LANGUAGE", "de")
            .status()
            .expect("cannot run the German test");
        if status.success() {
            passed += 1;
        } else {
            failed += 1;
        }
    }
    if !german {
        println!("\ntest result: {passed} passed; {failed} failed");
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn in_headless_session() -> bool {
    let (Ok(scratch), Ok(runtime)) = (
        std::env::var("CIPHER_HEADLESS"),
        std::env::var("XDG_RUNTIME_DIR"),
    ) else {
        return false;
    };
    runtime == format!("{scratch}/run")
        && std::env::var("GSETTINGS_BACKEND").as_deref() == Ok("memory")
}

fn scratch(name: &str) -> PathBuf {
    Path::new(&std::env::var("CIPHER_HEADLESS").expect("not headless")).join(name)
}

fn capture_log_messages() {
    glib::log_set_writer_func(|level, fields| {
        if matches!(
            level,
            glib::LogLevel::Error | glib::LogLevel::Critical | glib::LogLevel::Warning
        ) {
            let field = |key: &str| {
                fields
                    .iter()
                    .find(|f| f.key() == key)
                    .and_then(|f| f.value_str())
                    .unwrap_or_default()
            };
            PROBLEMS.lock().unwrap().push(format!(
                "{level:?} {}: {}",
                field("GLIB_DOMAIN"),
                field("MESSAGE")
            ));
        }
        glib::log_writer_default(level, fields)
    });
}

fn take_problems() -> Vec<String> {
    std::mem::take(&mut PROBLEMS.lock().unwrap())
}

fn spin(milliseconds: u64) {
    let main_loop = glib::MainLoop::new(None, false);
    let quit = main_loop.clone();
    glib::timeout_add_local_once(Duration::from_millis(milliseconds), move || quit.quit());
    main_loop.run();
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        spin(20);
    }
}

/// A tray, without which no window is hidden, until it is dropped.
fn tray_host() -> fakes::Fakes {
    let fakes = fakes::Fakes::start();
    fakes.serve("watcher");
    fakes
}

/// Default settings and no windows.
fn reset(app: &adw::Application) {
    for window in app.windows() {
        window.destroy();
    }
    spin(100);
    let store = settings::settings();
    for key in store.settings_schema().expect("no schema").list_keys() {
        store.reset(&key);
    }
    spin(50);
}

fn open_window(app: &adw::Application) -> Window {
    let window = application::new_window(app);
    window.invoke_initial_screen();
    window.present();
    wait_until("the window", || window.is_mapped());
    spin(100);
    window
}

fn descendants(widget: &impl IsA<gtk::Widget>) -> Vec<gtk::Widget> {
    let mut found = vec![widget.clone().upcast::<gtk::Widget>()];
    let mut child = widget.first_child();
    while let Some(widget) = child {
        found.extend(descendants(&widget));
        child = widget.next_sibling();
    }
    found
}

fn all<T: IsA<gtk::Widget>>(widget: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(widget)
        .into_iter()
        .filter_map(|w| w.downcast().ok())
        .collect()
}

fn labels(widget: &impl IsA<gtk::Widget>) -> Vec<String> {
    all::<gtk::Label>(widget)
        .iter()
        .map(|label| label.label().into())
        .collect()
}

fn button_with_label(widget: &impl IsA<gtk::Widget>, label: &str) -> gtk::Button {
    all::<gtk::Button>(widget)
        .into_iter()
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
}

fn activate(window: &Window, action: &str) {
    WidgetExt::activate_action(window, action, None).expect(action);
    spin(100);
}

fn file_uri(path: &Path) -> String {
    gio::File::for_path(path).uri().into()
}

// Actions, strings and scores against the Python application

/// The `set_accels_for_action` calls of `application.py`.
fn python_accelerators() -> BTreeSet<(String, String)> {
    let source = std::fs::read_to_string(format!("{ROOT}/gsecrets/application.py")).unwrap();
    source
        .lines()
        .filter_map(|line| line.trim().strip_prefix("self.set_accels_for_action("))
        .map(|call| {
            let parts: Vec<&str> = call.split('"').collect();
            (parts[1].to_owned(), parts[3].to_owned())
        })
        .collect()
}

fn actions_and_accelerators(app: &adw::Application) {
    let expected = python_accelerators();
    assert_eq!(expected.len(), 12);
    let ours: BTreeSet<(String, String)> = ACCELERATORS
        .iter()
        .map(|(a, k)| ((*a).to_owned(), (*k).to_owned()))
        .collect();
    assert_eq!(ours, expected);
    for (action, accel) in &expected {
        let set = app.accels_for_action(action);
        assert_eq!(set.len(), 1, "{action}");
        assert_eq!(
            gtk::accelerator_parse(set[0].as_str()),
            gtk::accelerator_parse(accel.as_str()),
            "{action}"
        );
    }

    let mut actions = app.list_actions();
    actions.sort();
    assert_eq!(
        actions,
        ["new-window", "password_generator", "quit", "shortcuts"]
    );

    let window = open_window(app);
    let mut actions = window.list_actions();
    actions.sort();
    assert_eq!(
        actions,
        [
            "about",
            "db.add_entry",
            "db.add_group",
            "db.download_icons",
            "db.lock",
            "db.merge",
            "db.save",
            "db.save_copy",
            "db.save_dirty",
            "db.selection",
            "db.settings",
            "db.undo_attribute_delete",
            "db.undo_delete",
            "element.delete",
            "element.properties",
            "entry.duplicate",
            "entry.references",
            "go_back",
            "open_database",
            "settings",
            "sort-order",
        ]
    );
    assert!(!window.is_action_enabled("db.save_dirty"));
    assert_eq!(
        window.action_state("sort-order"),
        Some("oldest_first".to_variant())
    );
    window.change_action_state("sort-order", &"a-z".to_variant());
    assert_eq!(settings::get_sort_order(), settings::SortOrder::AToZ);
    assert!(window.has_css_class("devel"));

    // Escape is left to a dialog while one is open.
    assert!(window.is_action_enabled("go_back"));
    activate(&window, "win.about");
    let about = window
        .visible_dialog()
        .and_downcast::<adw::AboutDialog>()
        .expect("no About dialog");
    assert!(!window.is_action_enabled("go_back"));
    assert_eq!(about.application_name(), "Cipher");
    assert_eq!(about.version(), config::VERSION);
    assert_eq!(about.developers(), ["steeb-k https://github.com/steeb-k"]);
    assert_eq!(about.designers(), ["Christopher Davis", "Tobias Bernard"]);
    assert!(about.copyright().contains("2026 steeb-k"));
    about.force_close();
    wait_until("go_back", || window.is_action_enabled("go_back"));

    // One settings dialog at a time.
    activate(&window, "win.settings");
    let first = window.visible_dialog().expect("no settings dialog");
    activate(&window, "win.settings");
    assert_eq!(window.visible_dialog(), Some(first.clone()));
    first.force_close();

    app.activate_action("new-window", None);
    spin(200);
    assert_eq!(application::windows(app).len(), 2);
}

/// For states that the Python application does not show.
const NEW_STRINGS: &[&str] = &[
    "The smartcard is blocked after too many wrong passphrases",
    "More than one certificate on the smartcard has this name",
    "The safe is locked and holds changes that could not be saved. Unlock it to save them or a copy of them.",
    "The last changes could not be saved in the safe\u{2019}s file. They were set aside as {name} and are taken up again when the safe is unlocked with the same password.",
    "Changes that were set aside earlier need another password and were not taken up",
    "This safe\u{2019}s file is damaged",
    "This file is not a safe that Cipher can open",
    // Keeping, removing or replacing the parts of the key.
    "In use, and kept unless you replace or remove it",
    "Will be removed when you apply the changes",
    "Remove the Password?",
    "No new password was entered. Without a password, anyone who has the keyfile or hardware key can open this safe.",
    "_Remove Password",
    "_Keep Password",
    // The network, merging another safe and a second instance.
    "Could not check for breaches",
    "The breach service could not be reached. Try again later.",
    "Merge a Different Safe?",
    "{name} is not a copy of this safe. Merging adds everything in it to this safe.",
    "Another instance of Cipher is already serving browsers. Quit it, then switch this on again.",
    "Browser integration could not be started. Switch this on to try again.",
    "The YubiKey used for this safe is not connected",
    // Key providers, recovery copies and browsers.
    "Paired Browsers",
    "Unlock a safe to see the browsers paired with it",
    "Revoke Access",
    "No browser is paired with this safe",
    "Allow Browser Access?",
    "A browser extension is asking to read passwords from this safe. Only allow this if you started the request yourself.",
    "Browser",
    "Name",
    "Deny",
    "Allow",
    "Last used: {label}",
    "Keep the Smartcard in Use",
    "Remove the Smartcard",
    "Keep the YubiKey in Use",
    "Remove the YubiKey",
    "The safe\u{2019}s file cannot be found.",
    "The safe\u{2019}s file is damaged.",
    "Cipher set aside a copy of it on {date}, when changes could not be saved. You can open that copy and then save it back as the safe.\n\nIf the file may still be on its way from another device, cancel and try again later.",
    "Open a Recovery Copy?",
    "_Open Copy",
    "The recovery copy of {date} needs the password it was written with. Enter it and unlock.",
    "The recovery copy could not be opened",
    "an unknown date",
    "This safe was opened from the recovery copy of {date}. Saving writes it back to the safe\u{2019}s file.",
    "The damaged file is kept beside the copies.",
    "Save the Copy as the Safe?",
    "_Not Now",
    "_Save as Safe",
    "Password",
    "Merge Changes Set Aside Earlier?",
    "A copy written on {date} does not open with this safe\u{2019}s password. Enter the password it was written with to merge it into the safe.",
    "_Later",
    "Merged the copy into the safe",
    "The copy does not open with that password",
    // What the first use of the application brought up.
    "The safe was saved, but no backup of it could be made first",
    "No system tray was found, so closing the window quits Cipher. On GNOME this takes an extension for tray icons.",
    "Cipher kept a backup of it from {date}. You can save a copy of the backup under a new name and open that, with the password the safe had then.\n\nIf the file may still be on its way from another device, cancel and try again later.",
    "Save a Copy of the Backup?",
    "_Open Another",
    "Backups",
    "Copies of the safe as it was before Cipher saved changes to it",
    "No Backup Yet",
    "One is made before the first save after unlocking, and of each day",
    "Backup from {date}",
    "Daily Backup from {date}",
    "There is also an older backup from {date}, which opens with the password the safe had at that time.",
    "Save the _Older One\u{2026}",
    "Kept in {folder}. It opens with the password the safe had then.",
    "The Safe at this place is open in another window. Go back and choose another name.",
    "That is where the safe itself goes. Choose another name for the copy.",
    "The backup is not there anymore",
    "Save a Copy\u{2026}",
    "_Choose Another",
    "Cannot create a Safe over an open one. Choose another name, or close that Safe first.",
    "_Show Safe",
    "Could not create new Safe: that folder is not there",
    "That safe is open. Choose another name for the copy.",
    "Could not save the copy. Try another folder.",
    // Messages that say why, and lead on.
    "Could not apply changes: {cause}",
    "the safe is locked",
    "the safe was changed elsewhere",
    "enter a new password or change a key",
    "the safe needs a password or a key",
    "_Retry",
    "The YubiKey did not answer",
    "A group cannot be moved into itself. Open another group and paste there.",
    "That file is a copy of this safe, with nothing new in it",
    "Merged a copy of this safe: {n} entry changed",
    "Merged a copy of this safe: only groups, older versions or settings changed",
    "That password or key does not open it",
    "_Enter Its Password…",
    "_Try Again",
    "The safe was given another password or key elsewhere. Enter it to merge both sets of changes. It is then the safe\u{2019}s password here too.",
    "Password of the Changed Safe",
    "Could not merge the file: {cause}",
    "{name} does not open with this safe\u{2019}s password. Enter what it takes to open it, to merge it.",
    "Password of the Other File",
    "Could not save the copy: {cause}",
    "Could not store attachment: {cause}",
    "Could not load attachment: {cause}",
    "Could not open URL: {cause}",
    "The YubiKey used for this safe is not connected. Connect it, then unlock again.",
    "No recovery copy could be opened: {cause}",
    "the password or key is wrong",
    "the keyfile cannot be used",
    "the file is damaged or is not a safe",
    "Cipher cannot read this kind of file",
    "the file is not there",
    "the two cannot be merged",
    "it is another safe",
    "what was written could not be confirmed",
    "the file keeps being changed by another program",
    "it is not connected",
    "it did not answer in time",
    "its answer was damaged",
    "it has no such slot",
    "it gave two different answers",
    "USB error: {cause}",
    "The YubiKey could not make the key: {cause}",
    "no smartcard is present",
    "it is locked",
    "the passphrase was not accepted",
    "it is blocked after too many wrong passphrases",
    "two certificates on it have the chosen name",
    "the chosen certificate is not on it",
    "The smartcard could not make the key: {cause}",
    "there is already a file of that name",
    "Unable to create database: {cause}",
    "Choose Another _Folder…",
    "Connect Browser?",
    "Connect",
    "{browser} wants to connect to the safe “{safe}”. It will be able to read passwords from it. Only connect if you started this yourself.",
    "A browser wants to connect to the safe “{safe}”. It will be able to read passwords from it. Only connect if you started this yourself.",
    "{browser} on {computer}, {date}",
    "{browser}, {date}",
    "Too many requests to connect a browser. New ones are refused for a while. Try again later.",
    "Deleted",
    "{count}, and {deleted} in the recycle bin",
    "{count} deleted item matches. _Show it",
    "{count} deleted items match. _Show them",
    "Rename",
    "Rename Browser",
    "Leave the name empty to use the original one.",
];

/// Every literal passed to `gettext` is a msgid of the Python application, so
/// that the translations apply.
fn msgids_match_python(_app: &adw::Application) {
    let script = r#"
import ast, pathlib, sys
for path in pathlib.Path(sys.argv[1]).rglob("*.py"):
    for node in ast.walk(ast.parse(path.read_text())):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", "")
        wanted = {"_": 1, "ngettext": 2}.get(name, 0)
        for arg in node.args[:wanted]:
            if isinstance(arg, ast.Constant):
                sys.stdout.buffer.write(arg.value.encode() + b"\0")
"#;
    let output = Command::new("python3")
        .args(["-I", "-c", script])
        .arg(format!("{ROOT}/gsecrets"))
        .output()
        .expect("cannot run python3");
    assert!(output.status.success());
    let python: BTreeSet<String> = String::from_utf8(output.stdout)
        .unwrap()
        .split_terminator('\0')
        .map(str::to_owned)
        .collect();

    fn sources(dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(std::fs::read_to_string(path).unwrap());
            }
        }
    }
    let mut files = Vec::new();
    sources(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")),
        &mut files,
    );

    let mut checked = 0;
    let mut missing = Vec::new();
    for source in files {
        for after in source.split("gettext(").skip(1) {
            let Some(literal) = after.trim_start().strip_prefix('"') else {
                continue;
            };
            let Some(end) = literal.find('"') else {
                continue;
            };
            let msgid = literal[..end]
                .replace("\\u{2019}", "\u{2019}")
                .replace("\\u{201c}", "\u{201c}")
                .replace("\\u{201d}", "\u{201d}")
                .replace("\\n", "\n");
            checked += 1;
            if !python.contains(&msgid) && !NEW_STRINGS.contains(&msgid.as_str()) {
                missing.push(msgid);
            }
        }
    }
    println!("    {checked} gettext literals");
    assert!(checked > 30);
    assert!(missing.is_empty(), "not in Python: {missing:?}");
}

/// Scores recorded from the Python application's `zxcvbn_rs_py`; see
/// `tests/data/generate_strength_scores.py`.
fn strength_matches_python(_app: &adw::Application) {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("data/strength_scores.json")).unwrap();
    let cases = fixture.as_array().unwrap();
    assert!(cases.len() >= 300);
    let mut seen = [0usize; 5];
    for case in cases {
        let password = case[0].as_str().unwrap();
        let score = strength(password);
        assert_eq!(u64::from(score), case[1].as_u64().unwrap(), "{password:?}");
        seen[usize::from(score)] += 1;
    }
    println!("    {} passwords, per score {seen:?}", cases.len());
    assert!(seen.iter().all(|count| *count >= 10));
}

// Settings

fn typed_settings(_app: &adw::Application) {
    // The defaults of the schema.
    assert!(settings::get_lock_on_session_lock());
    assert!(settings::get_lock_on_suspend());
    assert!(settings::get_first_start_screen());
    assert!(settings::get_save_automatically());
    assert_eq!(settings::get_database_lock_timeout(), 5);
    assert_eq!(settings::get_clear_clipboard(), 30);
    assert_eq!(settings::get_window_size(), (1050, 600));
    assert!(settings::get_last_opened_list().is_empty());
    assert_eq!(settings::get_last_opened_database(), "");
    assert!(settings::get_remember_composite_key());
    assert!(settings::get_last_used_key_provider().is_empty());
    assert!(settings::get_remember_unlock_method());
    assert!(!settings::get_development_backup_mode());
    assert_eq!(settings::get_sort_order(), settings::SortOrder::OldestFirst);
    assert!(settings::get_generator_use_uppercase());
    assert!(settings::get_generator_use_lowercase());
    assert!(!settings::get_generator_use_numbers());
    assert!(!settings::get_generator_use_symbols());
    assert_eq!(settings::get_generator_length(), 16);
    assert_eq!(settings::get_generator_words(), 8);
    assert_eq!(settings::get_generator_separator(), "-");
    assert!(!settings::get_quick_unlock());
    assert!(!settings::get_fingerprint_quick_unlock());
    assert!(settings::get_browser_integration());
    assert!(!settings::get_autostart());
    assert!(settings::get_run_in_background());
    assert!(!settings::get_start_minimized());
    assert_eq!(settings::get_icon_color(), "pink");
    assert!(!settings::get_minimize_after_unlock());

    settings::set_window_size(800, 700);
    assert_eq!(settings::get_window_size(), (800, 700));
    // What quitting the Python application from the tray can leave behind.
    settings::set_window_size(0, 0);
    assert_eq!(settings::get_window_size(), (1050, 600));
    settings::set_sort_order(settings::SortOrder::NewestFirst);
    assert_eq!(settings::get_sort_order(), settings::SortOrder::NewestFirst);

    // The provider history, as `database_manager.py` writes it.
    let path = Path::new("/tmp/a safe.kdbx");
    let mut providers = serde_json::Map::new();
    providers.insert(
        file_uri(path),
        r#"{"FileProvider": {"type": "keyfile", "path": "/k"}}"#.into(),
    );
    settings::set_last_used_key_provider(&providers);
    assert_eq!(settings::get_last_used_key_provider(), providers);
    let config = settings::get_provider_config(path, "FileProvider").unwrap();
    assert_eq!(config["path"], "/k");
    assert_eq!(settings::get_provider_config(path, "YubiKeyProvider"), None);
    assert_eq!(
        settings::get_provider_config(Path::new("/other"), "FileProvider"),
        None
    );
}

fn settings_dialog(app: &adw::Application) -> (Window, SettingsDialog) {
    let window = open_window(app);
    activate(&window, "win.settings");
    let dialog = window
        .visible_dialog()
        .and_downcast::<SettingsDialog>()
        .expect("no settings dialog");
    wait_until("the dialog", || dialog.is_mapped());
    (window, dialog)
}

fn settings_dialog_switches(app: &adw::Application) {
    let (_window, dialog) = settings_dialog(app);
    let rows = all::<adw::SwitchRow>(&dialog);
    let row_of = |key: &str| {
        rows.iter()
            .find(|row| row.action_name().as_deref() == Some(&format!("settings.{key}")))
            .unwrap_or_else(|| panic!("no switch for {key}"))
    };
    assert_eq!(rows.len(), SWITCH_KEYS.len());
    let store = settings::settings();

    // Both depend on running in the background.
    store.set_boolean("run-in-background", false).unwrap();
    spin(50);
    for key in ["start-minimized", "minimize-after-unlock"] {
        assert!(!row_of(key).is_sensitive(), "{key}");
    }
    store.set_boolean("run-in-background", true).unwrap();
    spin(50);
    for key in ["start-minimized", "minimize-after-unlock"] {
        assert!(row_of(key).is_sensitive(), "{key}");
    }

    for key in SWITCH_KEYS {
        let row = row_of(key);
        // From the store to the widget.
        for value in [false, true, false] {
            store.set_boolean(key, value).unwrap();
            spin(10);
            assert_eq!(row.is_active(), value, "{key}");
        }
        // From the widget to the store. run-in-background goes first off and
        // on again, so that the rows that depend on it stay usable.
        for value in [true, false, true] {
            assert!(WidgetExt::activate(row), "{key}");
            spin(10);
            assert_eq!(store.boolean(key), value, "{key}");
            assert_eq!(row.is_active(), value, "{key}");
        }
    }

    // Turning off "remember composite key" forgets what was remembered.
    store.set_boolean("remember-composite-key", true).unwrap();
    let mut providers = serde_json::Map::new();
    providers.insert("file:///a".into(), "{}".into());
    settings::set_last_used_key_provider(&providers);
    spin(50);
    WidgetExt::activate(row_of("remember-composite-key"));
    spin(50);
    assert!(settings::get_last_used_key_provider().is_empty());
}

fn settings_dialog_values(app: &adw::Application) {
    settings::set_last_opened_database("file:///a.kdbx");
    let recents = RecentManager::new();
    recents.add_item(&gio::File::for_path("/a.kdbx"));
    let (window, dialog) = settings_dialog(app);
    let imp_rows = all::<adw::SpinRow>(&dialog);
    let spin_row = |title: &str| {
        imp_rows
            .iter()
            .find(|row| row.title() == title)
            .unwrap_or_else(|| panic!("no spin row {title}"))
    };
    let store = settings::settings();
    for (title, key, value) in [
        ("Password Length", "generator-length", 42),
        ("Passphrase Length", "generator-words", 5),
        ("Safe Lock Timeout", "database-lock-timeout", 17),
        ("Clear Clipboard", "clear-clipboard", 99),
    ] {
        let row = spin_row(title);
        assert_eq!(row.value() as i32, store.int(key), "{key}");
        row.set_value(f64::from(value));
        spin(10);
        assert_eq!(store.int(key), value, "{key}");
        store.set_int(key, value + 1).unwrap();
        spin(10);
        assert_eq!(row.value() as i32, value + 1, "{key}");
    }

    let separator = all::<adw::EntryRow>(&dialog)
        .into_iter()
        .find(|row| row.title() == "Separator")
        .expect("no separator row");
    assert_eq!(separator.text(), "-");
    separator.set_text("+");
    spin(10);
    assert_eq!(settings::get_generator_separator(), "+");
    settings::set_generator_separator("_");
    spin(10);
    assert_eq!(separator.text(), "_");
    // One character at most.
    separator.set_text("abc");
    spin(10);
    assert_eq!(separator.text(), "a");

    // The icon color swatches.
    let swatches = all::<gtk::FlowBoxChild>(&dialog);
    let buttons: Vec<gtk::Button> = swatches
        .iter()
        .map(|swatch| all::<gtk::Button>(swatch).remove(0))
        .collect();
    let checked = || -> Vec<String> {
        buttons
            .iter()
            .filter(|b| b.icon_name().as_deref() == Some("checkmark-symbolic"))
            .map(|b| b.tooltip_text().unwrap().into())
            .collect()
    };
    assert_eq!(buttons.len(), 9);
    assert_eq!(checked(), ["Pink"]);
    for button in &buttons {
        let name = button.tooltip_text().unwrap().to_lowercase();
        button.emit_clicked();
        spin(10);
        assert_eq!(settings::get_icon_color(), name);
        assert_eq!(checked().len(), 1);
    }
    settings::set_icon_color("green");
    spin(10);
    assert_eq!(checked(), ["Green"]);

    let clear = all::<gtk::Button>(&dialog)
        .into_iter()
        .find(|b| b.icon_name().as_deref() == Some("eraser2-symbolic"))
        .expect("no clear button");
    assert!(clear.is_sensitive());
    clear.emit_clicked();
    spin(50);
    assert!(settings::get_last_opened_list().is_empty());
    assert_eq!(settings::get_last_opened_database(), "");
    assert!(!clear.is_sensitive());
    dialog.force_close();
    spin(200);

    activate(&window, "win.settings");
    let dialog = window.visible_dialog().expect("no settings dialog");
    let clear = all::<gtk::Button>(&dialog)
        .into_iter()
        .find(|b| b.icon_name().as_deref() == Some("eraser2-symbolic"))
        .expect("no clear button");
    assert!(!clear.is_sensitive());
}

// Password generator

fn set_options(mask: u8) -> [bool; 4] {
    let options = [0, 1, 2, 3].map(|bit| mask & (1 << bit) != 0);
    settings::set_generator_use_uppercase(options[0]);
    settings::set_generator_use_lowercase(options[1]);
    settings::set_generator_use_numbers(options[2]);
    settings::set_generator_use_symbols(options[3]);
    options
}

fn assert_obeys(password: &str, length: usize, [upper, lower, numbers, symbols]: [bool; 4]) {
    assert_eq!(password.chars().count(), length, "{password}");
    assert!(
        satisfies_requirements(password, upper, lower, numbers, symbols),
        "{password}"
    );
    if upper || lower || numbers || symbols {
        for c in password.chars() {
            assert!(
                (upper && c.is_ascii_uppercase())
                    || (lower && c.is_ascii_lowercase())
                    || (numbers && c.is_ascii_digit())
                    || (symbols && c.is_ascii_punctuation()),
                "{c} in {password}"
            );
        }
    }
}

fn clipboard_text() -> String {
    let clipboard = gdk::Display::default().expect("no display").clipboard();
    glib::MainContext::default()
        .block_on(clipboard.read_text_future())
        .expect("cannot read the clipboard")
        .map(Into::into)
        .unwrap_or_default()
}

fn generator_dialog(app: &adw::Application) {
    let window = open_window(app);
    app.activate_action("password_generator", None);
    spin(200);
    let dialog = window
        .visible_dialog()
        .and_downcast::<PasswordGeneratorDialog>()
        .expect("no generator");
    wait_until("the dialog", || dialog.is_mapped());
    let password = || -> String {
        all::<gtk::Label>(&dialog)
            .into_iter()
            .find(|label| label.has_css_class("monospace"))
            .expect("no password label")
            .label()
            .into()
    };
    assert_obeys(&password(), 16, [true, true, false, false]);

    settings::set_generator_length(20);
    let regenerate = button_with_label(&dialog, "_Regenerate");
    for mask in 0..16 {
        let options = set_options(mask);
        let before = password();
        regenerate.emit_clicked();
        assert_ne!(password(), before);
        assert_obeys(&password(), 20, options);
    }

    button_with_label(&dialog, "_Copy").emit_clicked();
    spin(100);
    assert_eq!(clipboard_text(), password());
    assert!(labels(&dialog).iter().any(|l| l == "Password copied"));

    settings::set_generator_words(5);
    settings::set_generator_separator("+");
    let passphrase = all::<adw::SwitchRow>(&dialog).remove(0);
    passphrase.set_active(true);
    spin(50);
    assert_eq!(password().split('+').count(), 5, "{}", password());
    assert!(password().split('+').all(|word| !word.is_empty()));
    passphrase.set_active(false);
    spin(50);
    assert_eq!(password().chars().count(), 20);
}

fn generator_popover(app: &adw::Application) {
    settings::set_generator_length(24);
    settings::set_generator_use_numbers(true);
    settings::set_generator_words(4);
    settings::set_generator_separator(".");

    let window = open_window(app);
    window.create_new_database(&scratch("popover.kdbx"));
    wait_until("the create page", || window.view() == View::CreateDatabase);
    let page = window.create_page().expect("no create page");
    let menu = all::<gtk::MenuButton>(&page)
        .into_iter()
        .find(|b| b.icon_name().as_deref() == Some("dice3-symbolic"))
        .expect("no generator button");
    assert_eq!(
        menu.tooltip_text().as_deref(),
        Some("Generate New Password")
    );
    let popover = menu
        .popover()
        .and_downcast::<PasswordGeneratorPopover>()
        .expect("no popover");
    let generated = Rc::new(RefCell::new(String::new()));
    let seen = generated.clone();
    popover.connect_generated(move |password| {
        seen.replace(password.to_owned());
    });
    menu.popup();
    wait_until("the popover", || popover.is_mapped());

    let toggles: Vec<gtk::ToggleButton> = all::<gtk::ToggleButton>(&popover)
        .into_iter()
        .filter(|t| {
            ["A-Z", "a-z", "0-9", "#§*"]
                .iter()
                .any(|l| t.label().as_deref() == Some(*l))
        })
        .collect();
    assert_eq!(toggles.len(), 4);
    let active: Vec<bool> = toggles.iter().map(|t| t.is_active()).collect();
    assert_eq!(active, [true, true, true, false]);
    let tooltip = |i: usize| toggles[i].tooltip_text().unwrap().to_string();
    assert_eq!(tooltip(3), "Exclude Symbols");
    toggles[3].set_active(true);
    assert_eq!(tooltip(3), "Include Symbols");

    let generate = button_with_label(&popover, "_Generate");
    for mask in 0..16u8 {
        let options = [0, 1, 2, 3].map(|bit| mask & (1 << bit) != 0);
        for (toggle, on) in toggles.iter().zip(options) {
            toggle.set_active(on);
        }
        generate.emit_clicked();
        assert_obeys(&generated.borrow(), 24, options);
    }

    // The generated password fills both rows of the create page.
    let rows = all::<adw::PasswordEntryRow>(&page);
    assert_eq!(rows[0].text(), generated.borrow().as_str());
    assert_eq!(rows[1].text(), generated.borrow().as_str());

    let stack = all::<adw::ViewStack>(&popover).remove(0);
    stack.set_visible_child_name("passphrase");
    spin(100);
    generate.emit_clicked();
    let words: Vec<String> = generated.borrow().split('.').map(str::to_owned).collect();
    assert_eq!(words.len(), 4, "{words:?}");
    menu.popdown();
    spin(100);
}

fn level_bar_scores(app: &adw::Application) {
    let window = open_window(app);
    let bar: PasswordLevelBar = glib::Object::new();
    window.set_content(Some(&bar));
    for password in ["password", "correct horse battery staple", "Tr0ub4dour&3"] {
        bar.set_password(password);
        wait_until("the score", || bar.value() == f64::from(strength(password)));
    }
    bar.set_password("");
    assert_eq!(bar.value(), 0.0);
    // A score still on its way is not shown for a newer password.
    bar.set_password("correct horse battery staple");
    bar.set_password("");
    spin(1000);
    assert_eq!(bar.value(), 0.0);
}

// Recent files and lists

/// The labels and targets of the recent files menu of a header bar.
fn recent_menu(bar: &LockedHeaderBar) -> Option<Vec<(String, String)>> {
    let button = all::<adw::SplitButton>(bar).remove(0);
    let menu = button.menu_model()?;
    let heading = menu.item_attribute_value(0, "label", None)?;
    assert_eq!(heading.str(), Some("Recent Files"));
    let section = menu.item_link(0, "section").expect("no section");
    let text = |i, name| {
        section
            .item_attribute_value(i, name, None)
            .and_then(|v| v.str().map(str::to_owned))
            .unwrap_or_default()
    };
    Some(
        (0..section.n_items())
            .map(|i| {
                assert_eq!(text(i, "action"), "win.open_database");
                (text(i, "label"), text(i, "target"))
            })
            .collect(),
    )
}

fn recent_files(app: &adw::Application) {
    let window = open_window(app);
    let bars = all::<LockedHeaderBar>(&window);
    // Welcome page and spinner.
    assert_eq!(bars.len(), 2);
    assert_eq!(recent_menu(&bars[0]), None);

    let recents = RecentManager::new();
    let file = |i: usize| gio::File::for_path(format!("/safes/{i} (x).kdbx"));
    let entry = |i: usize| (format!("{i} (x).kdbx"), format!("/safes/{i} (x).kdbx"));
    recents.add_item(&file(1));
    recents.add_item(&file(2));
    spin(50);
    for bar in &bars {
        assert_eq!(recent_menu(bar), Some(vec![entry(2), entry(1)]));
    }
    // Added again, an item moves to the newest end.
    recents.add_item(&file(1));
    recents.add_item(&file(1));
    spin(50);
    assert_eq!(recent_menu(&bars[0]), Some(vec![entry(1), entry(2)]));

    for i in 3..=12 {
        recents.add_item(&file(i));
    }
    spin(50);
    let expected: Vec<_> = (3..=12).rev().map(entry).collect();
    assert_eq!(recent_menu(&bars[0]), Some(expected));
    assert_eq!(settings::get_last_opened_list().len(), 10);

    // A change made by someone else.
    settings::set_last_opened_list(&["file:///other/safe.kdbx"]);
    spin(50);
    assert_eq!(
        recent_menu(&bars[0]),
        Some(vec![("safe.kdbx".into(), "/other/safe.kdbx".into())])
    );
    assert_eq!(recents.items().len(), 1);

    recents.purge_items();
    spin(50);
    assert_eq!(recent_menu(&bars[0]), None);

    // A menu item opens its safe's unlock page.
    WidgetExt::activate_action(
        &window,
        "win.open_database",
        Some(&"/safes/chosen.kdbx".to_variant()),
    )
    .unwrap();
    spin(100);
    assert_eq!(window.view(), View::UnlockDatabase);
    assert_eq!(window.unlock_page().unwrap().title(), "chosen.kdbx");
}

fn add_list_box(app: &adw::Application) {
    let window = open_window(app);
    let list: AddListBox = glib::Object::builder().property("label", "Add").build();
    window.set_content(Some(&list));
    let model = gtk::StringList::new(&["a", "b", "c", "d", "e", "f"]);
    list.set_model(&model, |item| {
        let row = adw::ActionRow::new();
        row.set_title(&item.downcast_ref::<gtk::StringObject>().unwrap().string());
        row.upcast()
    });
    let titles = || -> Vec<String> {
        let inner = list.child().and_downcast::<gtk::ListBox>().unwrap();
        (0..)
            .map_while(|i| inner.row_at_index(i))
            .map(|row| {
                row.downcast::<adw::PreferencesRow>()
                    .unwrap()
                    .title()
                    .into()
            })
            .collect()
    };
    assert_eq!(titles(), ["a", "b", "c", "d", "e", "f", "Add"]);
    model.splice(1, 3, &[]);
    assert_eq!(titles(), ["a", "e", "f", "Add"]);
    model.splice(0, 2, &["x", "y", "z"]);
    assert_eq!(titles(), ["x", "y", "z", "f", "Add"]);
    model.splice(0, 4, &[]);
    assert_eq!(titles(), ["Add"]);
    assert_eq!(list.n_items(), 0);
    model.append("g");
    assert_eq!(titles(), ["g", "Add"]);
}

// The window shell

fn initial_screen(app: &adw::Application) {
    // Nothing to reopen.
    let window = open_window(app);
    assert_eq!(window.view(), View::Welcome);
    assert_eq!(window.visible_page().as_deref(), Some("welcome"));
    assert!(labels(&window).iter().any(|l| l == "Keep Your Secrets"));
    window.send_notification("A toast");
    spin(100);
    assert!(labels(&window).iter().any(|l| l == "A toast"));
    window.destroy();

    let path = scratch("synced.kdbx");
    settings::set_last_opened_database(&file_uri(&path));
    // Not in the recent list: not reopened.
    assert_eq!(open_window(app).view(), View::Welcome);

    // Reopened although the file is not there yet, and says so.
    RecentManager::new().add_item(&gio::File::for_path(&path));
    let window = open_window(app);
    assert_eq!(window.view(), View::UnlockDatabase);
    let page = window.unlock_page().unwrap();
    assert_eq!(page.title(), "synced.kdbx");
    assert_eq!(
        page.banner_text().as_deref(),
        Some("This safe\u{2019}s file cannot be found. It may not have synced yet.")
    );
    let focus = gtk::prelude::GtkWindowExt::focus(&window).expect("no focus");
    assert!(focus
        .ancestor(adw::PasswordEntryRow::static_type())
        .is_some());

    // The banner goes when the file is back.
    std::fs::write(&path, b"x").unwrap();
    window.set_visible(false);
    spin(100);
    window.present();
    wait_until("no banner", || page.banner_text().is_none());
    window.show_banner("From a provider");
    assert_eq!(page.banner_text().as_deref(), Some("From a provider"));
    window.close_banner();
    assert_eq!(page.banner_text(), None);

    // Unless reopening is turned off.
    settings::set_first_start_screen(false);
    assert_eq!(open_window(app).view(), View::Welcome);
    std::fs::remove_file(path).unwrap();
}

fn new_safe(app: &adw::Application) {
    let window = open_window(app);
    let path = scratch("new.kdbx");
    std::fs::write(&path, b"something older").unwrap();
    window.create_database_in_window(&path);
    wait_until("the create page", || window.view() == View::CreateDatabase);
    // Nothing is written before there is a password for it.
    assert_eq!(std::fs::read(&path).unwrap(), b"something older");

    let page = window.create_page().unwrap();
    let rows = all::<adw::PasswordEntryRow>(&page);
    let create = button_with_label(&page, "C_reate");
    rows[0].set_text("abc");
    assert!(!create.is_sensitive());
    assert!(rows[1].has_css_class("error"));
    assert!(labels(&page).iter().any(|l| l == "Passwords do not match"));
    rows[1].set_text("abc");
    assert!(create.is_sensitive());
    assert!(!rows[1].has_css_class("error"));
    rows[0].set_text("");
    rows[1].set_text("");
    assert!(!create.is_sensitive());

    // Escape goes back.
    activate(&window, "win.go_back");
    assert_eq!(window.view(), View::Welcome);

    window.create_new_database(&scratch("no/such/directory.kdbx"));
    wait_until("the failure", || {
        labels(&window)
            .iter()
            .any(|l| l.starts_with("Could not create new Safe"))
    });
    assert_eq!(window.view(), View::Welcome);
}

/// The file chooser that is open, if any.
fn chooser(title: &str) -> Option<gtk::Window> {
    gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Window>().ok())
        .find(|w| w.is_visible() && w.title().as_deref() == Some(title))
}

fn file_choosers(app: &adw::Application) {
    let names = |dialog: &gtk::FileDialog| -> Vec<String> {
        let filters = dialog.filters().expect("no filters");
        (0..filters.n_items())
            .map(|i| {
                let filter = filters.item(i).and_downcast::<gtk::FileFilter>().unwrap();
                filter.name().unwrap().into()
            })
            .collect()
    };
    let open = window::open_dialog();
    assert_eq!(open.title(), "Select Safe");
    assert_eq!(names(&open), ["KeePass 3.1/4 Safe", "Any file type"]);
    let create = window::create_dialog();
    assert_eq!(create.title(), "Create Safe");
    assert_eq!(names(&create), ["KeePass 3.1/4 Safe"]);
    assert_eq!(create.initial_name().as_deref(), Some("Safe.kdbx"));
    assert_eq!(create.accept_label().as_deref(), Some("_Create"));

    let window = open_window(app);
    for (action, title) in [
        ("win.new_database", "Create Safe"),
        ("win.open_database", "Select Safe"),
    ] {
        let target = (action == "win.open_database").then(|| "".to_variant());
        WidgetExt::activate_action(&window, action, target.as_ref()).unwrap();
        wait_until(title, || chooser(title).is_some());
        spin(300);
        chooser(title).unwrap().close();
        wait_until("no chooser", || chooser(title).is_none());
        spin(200);
        // Dismissing changes nothing.
        assert_eq!(window.view(), View::Welcome);
    }
}

fn open_files(app: &adw::Application) {
    let there = scratch("there.kdbx");
    std::fs::write(&there, b"x").unwrap();
    let missing = scratch("missing.kdbx");
    app.open(
        &[gio::File::for_path(&there), gio::File::for_path(&missing)],
        "",
    );
    spin(300);
    let mut pages: Vec<(String, bool)> = application::windows(app)
        .iter()
        .map(|window| {
            assert_eq!(window.view(), View::UnlockDatabase);
            let page = window.unlock_page().unwrap();
            (page.title().into(), page.banner_text().is_some())
        })
        .collect();
    pages.sort();
    assert_eq!(
        pages,
        [("missing.kdbx".into(), true), ("there.kdbx".into(), false)]
    );
    // Each window is in its own group.
    let windows = application::windows(app);
    assert_ne!(windows[0].group(), windows[1].group());

    // An open safe is not opened again.
    windows[0].set_unlocked_safe(Some(FakeSafe::new(&there)));
    app.open(&[gio::File::for_path(&there)], "");
    spin(200);
    assert_eq!(application::windows(app).len(), 2);
    std::fs::remove_file(there).unwrap();
}

// The seam to the core

#[derive(Default)]
struct FakeSafe {
    path: PathBuf,
    locked: Cell<bool>,
    dirty: Cell<bool>,
    save_fails: Cell<bool>,
    problem: Cell<bool>,
    calls: RefCell<Vec<String>>,
}

impl FakeSafe {
    fn new(path: &Path) -> Rc<Self> {
        Rc::new(Self {
            path: path.to_owned(),
            ..Self::default()
        })
    }

    fn call(&self, what: impl Into<String>) {
        self.calls.borrow_mut().push(what.into());
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.calls.borrow_mut())
    }
}

impl UnlockedSafe for FakeSafe {
    fn is_busy(&self) -> bool {
        false
    }

    fn when_idle(&self, done: Box<dyn FnOnce()>) {
        done();
    }

    fn path(&self) -> PathBuf {
        self.path.clone()
    }
    fn is_locked(&self) -> bool {
        self.locked.get()
    }
    fn is_dirty(&self) -> bool {
        self.dirty.get()
    }
    fn mark_clean(&self) {
        self.dirty.set(false);
        self.call("mark_clean");
    }
    fn auto_save(&self) {
        self.call("auto_save");
    }
    fn dispose(&self) {
        self.call("dispose");
    }
    fn cleanup(&self) {
        self.call("cleanup");
    }
    fn start_lock_timer(&self) {}
    fn lock(&self) {
        self.locked.set(true);
        self.call("lock");
    }
    fn activate(&self, name: &str, param: Option<&glib::Variant>) {
        match param.and_then(glib::Variant::str) {
            Some(param) => self.call(format!("{name} {param}")),
            None => self.call(name),
        }
    }
    fn go_back(&self) {
        self.call("go_back");
    }
    fn save(&self, _asked: bool, on_done: Box<dyn FnOnce(bool)>) {
        self.call("save");
        let saved = !self.save_fails.get();
        if saved {
            self.dirty.set(false);
        }
        on_done(saved);
    }
    fn has_problem(&self) -> bool {
        self.problem.get()
    }
    fn present_unsaved_dialog(&self, quitting: bool) {
        self.call(format!("present_unsaved_dialog {quitting}"));
    }
    fn save_before_exit(&self) {
        self.call("save_before_exit");
    }
    fn send_to_clipboard(&self, _text: &str, message: &str, _overlay: &adw::ToastOverlay) {
        self.call(format!("send_to_clipboard {message}"));
    }
}

fn window_with_a_safe(app: &adw::Application) {
    let window = open_window(app);
    let safe = FakeSafe::new(Path::new("/safes/one.kdbx"));
    window.set_unlocked_safe(Some(safe.clone()));

    activate(&window, "win.db.save");
    activate(&window, "win.entry.duplicate");
    WidgetExt::activate_action(&window, "win.db.selection", Some(&"all".to_variant())).unwrap();
    activate(&window, "win.go_back");
    assert_eq!(
        safe.take(),
        ["db.save", "entry.duplicate", "db.selection all", "go_back"]
    );
    activate(&window, "win.db.lock");
    activate(&window, "win.db.save");
    activate(&window, "win.go_back");
    assert_eq!(safe.take(), ["lock"]);

    app.activate_action("password_generator", None);
    spin(200);
    let dialog = window.visible_dialog().expect("no generator");
    button_with_label(&dialog, "_Copy").emit_clicked();
    assert_eq!(safe.take(), ["send_to_clipboard Password copied"]);
    dialog.force_close();
    spin(200);

    // The same safe again, locked: back to its unlock page.
    let count = || application::windows(app).len();
    window.open_database_in_window(Path::new("/safes/one.kdbx"));
    assert_eq!(window.view(), View::UnlockDatabase);
    assert_eq!(count(), 1);
    // Another one while this one is unlocked: a new window.
    safe.locked.set(false);
    window.open_database_in_window(Path::new("/safes/one.kdbx"));
    spin(100);
    assert!(window.is_visible());
    assert!(!window
        .notifications()
        .iter()
        .any(|l| l.contains("already open")));
    window.open_database_in_window(Path::new("/safes/two.kdbx"));
    spin(100);
    assert_eq!(count(), 2);
    assert!(window.unlocked_safe().is_some());
    // Toasts queue up, so clear the one on screen first.
    all::<adw::ToastOverlay>(&window)[0].dismiss_all();
    spin(500);
    window.create_database_in_window(Path::new("/safes/one.kdbx"));
    spin(500);
    assert!(labels(&window)
        .iter()
        .any(|l| l.starts_with("Cannot create a Safe over an open one")));
    assert_eq!(count(), 2);
    // Locked with unsaved changes: kept, another window.
    safe.locked.set(true);
    safe.dirty.set(true);
    window.open_database_in_window(Path::new("/safes/three.kdbx"));
    spin(100);
    assert_eq!(count(), 3);
    assert_eq!(safe.take(), Vec::<String>::new());
    // Locked and clean: replaced.
    safe.dirty.set(false);
    settings::set_save_automatically(true);
    window.open_database_in_window(Path::new("/safes/four.kdbx"));
    spin(100);
    assert_eq!(safe.take(), ["auto_save", "dispose"]);
    assert!(window.unlocked_safe().is_none());
    assert_eq!(window.unlock_page().unwrap().title(), "four.kdbx");
    assert_eq!(count(), 3);

    // Hiding after unlocking needs running in the background, and a tray.
    let _tray = tray_host();
    settings::set_run_in_background(false);
    settings::set_minimize_after_unlock(true);
    window.set_view(View::UnlockedDatabase);
    spin(100);
    assert!(window.is_visible());
    settings::set_run_in_background(true);
    window.set_view(View::UnlockedDatabase);
    wait_until("hidden", || !window.is_visible());
}

fn save_dialog(window: &Window) -> SaveDialog {
    spin(200);
    window
        .visible_dialog()
        .and_downcast::<SaveDialog>()
        .expect("no save dialog")
}

fn closing_and_quitting(app: &adw::Application) {
    let count = || application::windows(app).len();

    // The size is remembered.
    let window = open_window(app);
    let size = (window.width(), window.height());
    window.close();
    spin(100);
    assert_eq!(count(), 0);
    assert_eq!(settings::get_window_size(), size);
    settings::set_window_size(700, 500);
    assert_eq!(open_window(app).default_size(), (700, 500));
    reset(app);

    // Unsaved changes: ask, and close only when answered. That is for who does
    // not have them saved by themselves.
    settings::set_save_automatically(false);
    let window = open_window(app);
    let safe = FakeSafe::new(Path::new("/a"));
    safe.dirty.set(true);
    window.set_unlocked_safe(Some(safe.clone()));
    window.close();
    let dialog = save_dialog(&window);
    assert_eq!(count(), 1);
    button_with_label(&dialog, "_Quit Without Saving").emit_clicked();
    spin(500);
    assert_eq!(count(), 0);
    assert_eq!(safe.take(), ["mark_clean", "cleanup"]);

    let window = open_window(app);
    safe.dirty.set(true);
    window.set_unlocked_safe(Some(safe.clone()));
    window.close();
    let dialog = save_dialog(&window);
    button_with_label(&dialog, "_Save and Quit").emit_clicked();
    spin(500);
    assert_eq!(count(), 0);
    assert_eq!(safe.take(), ["save", "cleanup"]);

    // Saving automatically, and failing to.
    settings::set_save_automatically(true);
    let window = open_window(app);
    safe.dirty.set(true);
    safe.save_fails.set(true);
    window.set_unlocked_safe(Some(safe.clone()));
    window.close();
    spin(200);
    assert_eq!(count(), 1);
    assert_eq!(
        safe.take(),
        ["save", "save", "save", "present_unsaved_dialog true"]
    );
    safe.problem.set(true);
    window.close();
    spin(100);
    assert_eq!(safe.take(), ["save", "present_unsaved_dialog true"]);
    safe.save_fails.set(false);
    window.close();
    spin(200);
    assert_eq!(count(), 0);
    reset(app);

    // In the background, closing only hides, while there is a tray.
    let _tray = tray_host();
    settings::set_run_in_background(true);
    settings::set_window_size(710, 510);
    let window = open_window(app);
    let hidden_size = (window.width(), window.height());
    window.close();
    spin(100);
    assert!(!window.is_visible());
    assert_eq!(count(), 1);

    // Quitting closes anyway, hidden windows and open dialogs included.
    let other = open_window(app);
    activate(&other, "win.settings");
    app.activate_action("password_generator", None);
    spin(200);
    assert_eq!(count(), 2);
    app.activate_action("quit", None);
    spin(300);
    assert_eq!(count(), 0);

    // Quitting while hidden keeps the size saved on hiding.
    let window = open_window(app);
    window.close();
    spin(100);
    assert_eq!(settings::get_window_size(), hidden_size);
    app.activate_action("quit", None);
    spin(300);
    assert_eq!(count(), 0);
    assert_eq!(settings::get_window_size(), hidden_size);

    // A window that was started minimized and never shown can be quit, too.
    settings::set_start_minimized(true);
    app.activate();
    spin(200);
    assert!(!application::windows(app)[0].is_realized());
    app.activate_action("quit", None);
    spin(200);
    assert_eq!(count(), 0);
    assert_eq!(settings::get_window_size(), hidden_size);

    // Starting minimized: the window exists but is not shown.
    app.activate();
    spin(200);
    assert_eq!(count(), 1);
    assert!(!application::windows(app)[0].is_visible());
    app.activate();
    spin(200);
    assert_eq!(count(), 1);
    assert!(application::windows(app)[0].is_visible());
}

// Whole processes

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cipher-gtk"));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

fn name_has_owner(bus: &gio::DBusConnection) -> bool {
    bus.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameHasOwner",
        Some(&(APP_ID,).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
    )
    .ok()
    .and_then(|reply| reply.get::<(bool,)>())
    .is_some_and(|(owned,)| owned)
}

fn finish(mut child: Child, what: &str) -> String {
    wait_until(what, || child.try_wait().expect("cannot wait").is_some());
    let output = child.wait_with_output().expect("cannot read the output");
    let log = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{what}: {} {log}", output.status);
    assert!(
        !log.contains("WARNING **") && !log.contains("CRITICAL **") && !log.contains("| WARNING |"),
        "{what}: {log}"
    );
    log
}

fn processes(_app: &adw::Application) {
    let help = binary().arg("--help").output().expect("cannot run");
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(
        help.contains("-d, --debug") && help.contains("Enable debug logging"),
        "{help}"
    );

    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).expect("no bus");
    let path = format!("/{}", APP_ID.replace('.', "/"));
    let safe = scratch("cli.kdbx");

    let first = binary().spawn().expect("cannot run");
    wait_until("the first instance", || name_has_owner(&bus));
    spin(1000);
    // A second start hands its file to the first and exits.
    let second = binary().arg(&safe).spawn().expect("cannot run");
    finish(second, "the second instance");
    spin(500);
    gio::DBusActionGroup::get(&bus, Some(APP_ID), &path).list_actions();
    spin(500);
    gio::DBusActionGroup::get(&bus, Some(APP_ID), &path).activate_action("quit", None);
    bus.flush_sync(gio::Cancellable::NONE).unwrap();
    let log = finish(first, "quitting");
    assert!(log.contains("cli.kdbx does not exist"), "{log}");

    for signal in ["-TERM", "-INT", "-HUP"] {
        wait_until("the name to be free", || !name_has_owner(&bus));
        let child = binary().spawn().expect("cannot run");
        wait_until("an instance", || name_has_owner(&bus));
        spin(1000);
        let id = child.id().to_string();
        assert!(Command::new("kill")
            .args([signal, &id])
            .status()
            .expect("cannot run kill")
            .success());
        let log = finish(child, signal);
        assert!(log.contains("Asked to stop; saving first"), "{log}");
    }
}

// German

/// The single-line entries of `po/de.po`.
/// Sway shows windows side by side, so with two others there the windows of the
/// self-check are narrow and its dialogs are bottom sheets. That happened by
/// chance when a window took long to go away, and aborted in libadwaita.
fn narrow_self_check(app: &adw::Application) {
    let others: Vec<adw::ApplicationWindow> = (0..2)
        .map(|_| {
            let window = adw::ApplicationWindow::new(app);
            window.set_size_request(1, 1);
            window.present();
            window
        })
        .collect();
    spin(500);
    let child = binary().arg("--self-check").spawn().expect("cannot run");
    let narrow = Rc::new(Cell::new(false));
    // Its first window leaves these a third of the screen.
    let seen = narrow.clone();
    let first = others[0].clone();
    let watch = glib::timeout_add_local(Duration::from_millis(50), move || {
        seen.set(seen.get() || (1..=450).contains(&first.width()));
        glib::ControlFlow::Continue
    });
    let output = glib::MainContext::default()
        .block_on(gio::spawn_blocking(move || child.wait_with_output()))
        .expect("the self-check could not be waited for")
        .expect("cannot run");
    watch.remove();
    for window in others {
        window.destroy();
    }
    assert!(narrow.get(), "the windows were not narrow");
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn german_catalog() -> std::collections::HashMap<String, String> {
    let po = std::fs::read_to_string(format!("{ROOT}/po/de.po")).unwrap();
    let lines: Vec<&str> = po.lines().collect();
    let quoted = |line: &str, key: &str| {
        line.strip_prefix(key)?
            .strip_prefix(" \"")?
            .strip_suffix('"')
            .map(str::to_owned)
    };
    lines
        .windows(2)
        .filter_map(|pair| Some((quoted(pair[0], "msgid")?, quoted(pair[1], "msgstr")?)))
        .filter(|(id, text)| !id.is_empty() && !text.is_empty())
        .collect()
}

fn german_strings(app: &adw::Application) {
    let catalog = german_catalog();
    let german = |msgid: &str| {
        catalog
            .get(msgid)
            .unwrap_or_else(|| panic!("de.po does not translate {msgid:?}"))
            .clone()
    };

    assert_ne!(german("_New Safe"), "_New Safe");
    let window = open_window(app);
    // Strings of templates.
    button_with_label(&window, &german("_New Safe"));
    // Strings of the code.
    assert_eq!(window::open_dialog().title(), german("Select Safe"));
    assert_eq!(
        window::create_dialog().initial_name().as_deref(),
        Some(format!("{}.kdbx", german("Safe")).as_str())
    );

    let file = gio::File::for_path(scratch("de.kdbx"));
    RecentManager::new().add_item(&file);
    spin(100);
    let bar = all::<LockedHeaderBar>(&window).remove(0);
    let menu = all::<adw::SplitButton>(&bar)
        .remove(0)
        .menu_model()
        .expect("no recent files");
    let heading = menu.item_attribute_value(0, "label", None).unwrap();
    assert_eq!(heading.str(), Some(german("Recent Files").as_str()));

    window.start_database_opening_routine(&scratch("de.kdbx"));
    spin(200);
    let page = window.unlock_page().unwrap();
    let shown = labels(&page);
    assert!(shown.contains(&german("Unlock Safe")), "{shown:?}");
    button_with_label(&page, &german("_Unlock"));
    assert!(shown.contains(&german("Keyfile")), "{shown:?}");

    window.create_new_database(&scratch("de-new.kdbx"));
    wait_until("the create page", || window.view() == View::CreateDatabase);
    let page = window.create_page().unwrap();
    all::<adw::PasswordEntryRow>(&page)[0].set_text("abc");
    assert!(labels(&page).contains(&german("Passwords do not match")));

    activate(&window, "win.settings");
    let dialog = window.visible_dialog().unwrap();
    wait_until("the dialog", || dialog.is_mapped());
    let titles: Vec<String> = all::<adw::PreferencesRow>(&dialog)
        .iter()
        .map(|row| row.title().into())
        .collect();
    assert!(
        titles.contains(&german("_Save Automatically")),
        "{titles:?}"
    );
}
