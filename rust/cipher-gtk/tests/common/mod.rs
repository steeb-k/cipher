// SPDX-License-Identifier: GPL-3.0-only
//! What the tests that drive the application with real safes have in common.
#![allow(dead_code)]

pub mod fakes;
pub mod server;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use adw::prelude::*;
use cipher_core::{Credentials, FileStorage, Safe, Session, Uuid};
use cipher_gtk::application;
use cipher_gtk::config_manager as settings;
use cipher_gtk::safe::{Item, Key};
use cipher_gtk::unlocked_database::UnlockedDatabase;
use cipher_gtk::widgets::window::{View, Window};
use gtk::{gio, glib};

static PROBLEMS: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub type Test = (&'static str, fn(&adw::Application));

pub const PASSWORD: &str = "correct horse";

/// Runs the tests that the arguments name, or all.
pub fn main(tests: &[Test]) -> ExitCode {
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
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    cipher_gtk::init();
    gtk::init().expect("cannot initialize GTK");
    let app = application::build(gio::ApplicationFlags::NON_UNIQUE);
    app.register(gio::Cancellable::NONE)
        .expect("cannot register");
    spin(100);
    take_problems();

    let (mut passed, mut failed) = (0, 0);
    for (name, test) in tests {
        if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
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
    println!("\ntest result: {passed} passed; {failed} failed");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// A program or library the build left near this test. Where cargo puts the
/// tests under the target directory has changed between versions, so every
/// directory above this one is tried, and `deps` in each.
pub fn built(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("no path to the test");
    exe.ancestors()
        .skip(1)
        .flat_map(|directory| [directory.join(name), directory.join("deps").join(name)])
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{name} is not built; run cargo build --workspace first"))
}

pub fn in_headless_session() -> bool {
    let (Ok(scratch), Ok(runtime)) = (
        std::env::var("CIPHER_HEADLESS"),
        std::env::var("XDG_RUNTIME_DIR"),
    ) else {
        return false;
    };
    runtime == format!("{scratch}/run")
        && std::env::var("GSETTINGS_BACKEND").as_deref() == Ok("memory")
}

/// Warnings and criticals of the toolkit fail a test. The application's own
/// warnings are how it reports the trouble that these tests make on purpose.
pub fn capture_log_messages() {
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

pub fn take_problems() -> Vec<String> {
    std::mem::take(&mut PROBLEMS.lock().unwrap())
}

/// Leaves a copy of a written file in `CIPHER_KEEP`, for checking with another
/// KeePass implementation.
pub fn keep(path: &Path, name: &str) {
    if let Ok(directory) = std::env::var("CIPHER_KEEP") {
        std::fs::copy(path, Path::new(&directory).join(name)).expect("keep a copy");
    }
}

pub fn scratch(name: &str) -> PathBuf {
    Path::new(&std::env::var("CIPHER_HEADLESS").expect("not headless")).join(name)
}

pub fn spin(milliseconds: u64) {
    let main_loop = glib::MainLoop::new(None, false);
    let quit = main_loop.clone();
    glib::timeout_add_local_once(Duration::from_millis(milliseconds), move || quit.quit());
    main_loop.run();
}

#[track_caller]
pub fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        spin(20);
    }
}

/// What is stored on how a safe was opened says where the parts of the key
/// are, never what they are.
fn check_remembered_providers() {
    for (safe, config) in settings::get_last_used_key_provider() {
        let config: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(config.as_str().expect("a string")).expect("JSON");
        for (provider, value) in &config {
            let mut keys: Vec<_> = value.as_object().expect("an object").keys().collect();
            keys.sort();
            assert!(
                keys == ["url"] || keys == ["label"] || keys == ["serial", "slot"],
                "{safe}: {provider} stores {keys:?}"
            );
        }
    }
}

pub fn reset(app: &adw::Application) {
    check_remembered_providers();
    for window in app.windows() {
        if let Some(window) = window.downcast_ref::<Window>() {
            if let Some(safe) = window.unlocked_safe() {
                safe.dispose();
            }
        }
        window.destroy();
    }
    spin(100);
    let store = settings::settings();
    for key in store.settings_schema().expect("no schema").list_keys() {
        store.reset(&key);
    }
    spin(50);
}

pub fn descendants(widget: &impl IsA<gtk::Widget>) -> Vec<gtk::Widget> {
    let mut found = vec![widget.clone().upcast::<gtk::Widget>()];
    let mut child = widget.first_child();
    while let Some(widget) = child {
        found.extend(descendants(&widget));
        child = widget.next_sibling();
    }
    found
}

pub fn all<T: IsA<gtk::Widget>>(widget: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(widget)
        .into_iter()
        .filter_map(|w| w.downcast().ok())
        .collect()
}

pub fn labels(widget: &impl IsA<gtk::Widget>) -> Vec<String> {
    all::<gtk::Label>(widget)
        .iter()
        .map(|label| label.label().into())
        .collect()
}

#[track_caller]
pub fn button(widget: &impl IsA<gtk::Widget>, label: &str) -> gtk::Button {
    all::<gtk::Button>(widget)
        .into_iter()
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
}

/// Waits for a button, as one of a toast that is coming up.
#[track_caller]
pub fn wait_button(widget: &impl IsA<gtk::Widget>, label: &str) -> gtk::Button {
    let mut found = None;
    wait_until(label, || {
        found = all::<gtk::Button>(widget)
            .into_iter()
            .find(|button| button.label().as_deref() == Some(label));
        found.is_some()
    });
    found.unwrap()
}

#[track_caller]
pub fn button_tip(widget: &impl IsA<gtk::Widget>, tooltip: &str) -> gtk::Button {
    all::<gtk::Button>(widget)
        .into_iter()
        .find(|button| button.tooltip_text().as_deref() == Some(tooltip))
        .unwrap_or_else(|| panic!("no button with tooltip {tooltip}"))
}

/// The preferences row of a kind with this title.
#[track_caller]
pub fn row<T: IsA<gtk::Widget> + IsA<adw::PreferencesRow>>(
    widget: &impl IsA<gtk::Widget>,
    title: &str,
) -> T {
    all::<T>(widget)
        .into_iter()
        .find(|row| row.title() == title)
        .unwrap_or_else(|| panic!("no row {title}"))
}

pub fn activate(window: &Window, action: &str) {
    WidgetExt::activate_action(window, action, None).expect(action);
    spin(50);
}

/// Whether the window was ever told to show this. Toasts queue up, so what is
/// on screen says little.
pub fn toasted(window: &Window, message: &str) -> bool {
    window.notifications().iter().any(|sent| sent == message)
        || labels(window).iter().any(|label| label == message)
}

pub fn shoot(name: &str) {
    let Ok(directory) = std::env::var("CIPHER_SHOTS") else {
        return;
    };
    spin(600);
    let path = Path::new(&directory).join(format!("{name}.png"));
    let status = Command::new("grim").arg(&path).status();
    assert!(status.is_ok_and(|status| status.success()), "grim failed");
}

// Safes

pub fn open_window(app: &adw::Application) -> Window {
    let window = application::new_window(app);
    window.present();
    wait_until("the window", || window.is_mapped());
    window
}

/// Writes a safe with `cipher-core`, filled by `fill`.
pub fn make_safe(path: &Path, password: &str, fill: impl FnOnce(&mut Safe, Uuid)) {
    let new = Safe::create(Default::default()).expect("new safe");
    let mut safe = new
        .unlock_with(Credentials::password(password))
        .expect("credentials");
    let root = safe.root_uuid().expect("root");
    fill(&mut safe, root);
    Session::create(FileStorage::new(path), safe, true).expect("write the safe");
}

/// Reads the file back.
pub fn open_file(path: &Path, credentials: Credentials) -> Option<Session<FileStorage>> {
    let mut session = Session::new(FileStorage::new(path));
    session.unlock(credentials).ok()?;
    Some(session)
}

pub fn read_file<T>(path: &Path, read: impl FnOnce(&Safe) -> T) -> T {
    let session = open_file(path, Credentials::password(PASSWORD)).expect("the file opens");
    read(session.safe().expect("unlocked"))
}

pub fn entry_titles(path: &Path) -> Vec<String> {
    read_file(path, |safe| {
        let mut titles: Vec<String> = safe
            .entries()
            .filter_map(|entry| Some(entry.title()?.to_string()))
            .collect();
        titles.sort();
        titles
    })
}

pub fn password_row(window: &Window) -> adw::PasswordEntryRow {
    all::<adw::PasswordEntryRow>(&window.unlock_page().expect("no unlock page"))
        .into_iter()
        .next()
        .expect("no password row")
}

pub fn try_password(window: &Window, password: &str) {
    let page = window.unlock_page().expect("no unlock page");
    password_row(window).set_text(password);
    button(&page, "_Unlock").emit_clicked();
}

pub fn unlock(window: &Window, password: &str) -> UnlockedDatabase {
    try_password(window, password);
    wait_until("the unlocked safe", || {
        window.view() == View::UnlockedDatabase
    });
    let database = window.unlocked_database().expect("no view");
    settle(&database);
    database
}

pub fn open(app: &adw::Application, path: &Path) -> (Window, UnlockedDatabase) {
    let window = open_window(app);
    window.start_database_opening_routine(path);
    let database = unlock(&window, PASSWORD);
    (window, database)
}

/// Waits until the worker has done everything asked of it.
pub fn settle(database: &UnlockedDatabase) {
    spin(30);
    wait_until("the worker", || !database.session().is_busy());
    spin(30);
}

pub fn item(database: &UnlockedDatabase, title: &str) -> Item {
    database
        .snapshot()
        .items
        .values()
        .find(|item| item.title == title)
        .unwrap_or_else(|| panic!("no item {title}"))
        .clone()
}

pub fn has_item(database: &UnlockedDatabase, title: &str) -> bool {
    database
        .snapshot()
        .items
        .values()
        .any(|item| item.title == title)
}

pub fn open_page(database: &UnlockedDatabase, id: Uuid) -> cipher_gtk::entry_page::EntryPage {
    database.open_element(id);
    wait_until("the entry page", || {
        database
            .entry_page()
            .is_some_and(|page| page.id() == Some(id) && page.is_mapped())
    });
    settle(database);
    database.entry_page().expect("no entry page")
}

/// The titles of the rows listed, in order.
pub fn listed(database: &UnlockedDatabase) -> Vec<String> {
    let store = database.panel().store();
    (0..store.n_items())
        .filter_map(|i| store.item(i).and_downcast::<cipher_gtk::element::Element>())
        .map(|element| element.item().title)
        .collect()
}

pub fn save(window: &Window, database: &UnlockedDatabase) {
    activate(window, "win.db.save");
    settle(database);
}

pub fn dialog<T: IsA<adw::Dialog>>(window: &Window) -> T {
    wait_until("the dialog", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.is::<T>())
    });
    spin(100);
    window
        .visible_dialog()
        .and_downcast()
        .expect("no such dialog")
}

/// Answers the dialog the way a click does.
pub fn respond(window: &Window, response: &str) {
    let dialog: adw::AlertDialog = dialog(window);
    // As with one that is held back for a moment.
    wait_until("the button", || dialog.is_response_enabled(response));
    let label = dialog.response_label(response);
    button(&dialog, &label).emit_clicked();
    spin(400);
}

/// What a keyboard sends, as `wtype` takes it. While this runs there is one, so
/// that the window in front has the focus.
pub fn keyboard(arguments: &[&str]) {
    let mut keyboard = Command::new("wtype")
        .args(arguments)
        .spawn()
        .expect("wtype");
    wait_until("the typing", || keyboard.try_wait().unwrap().is_some());
}

pub fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A directory of the test's own, with a safe in it.
pub fn safe_in(directory: &str, fill: impl FnOnce(&mut Safe, Uuid)) -> PathBuf {
    let directory = scratch(directory);
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("safe.kdbx");
    make_safe(&path, PASSWORD, fill);
    path
}

pub fn one_entry(safe: &mut Safe, root: Uuid) {
    safe.add_entry(root, "Mail", "me", "hunter2").unwrap();
}

pub fn banner_shown(database: &UnlockedDatabase) -> Option<String> {
    all::<adw::Banner>(database)
        .into_iter()
        .find(|banner| banner.is_revealed())
        .map(|banner| banner.title().into())
}

pub fn settings_of(
    window: &Window,
) -> cipher_gtk::widgets::database_settings_dialog::DatabaseSettingsDialog {
    activate(window, "win.db.settings");
    dialog(window)
}

pub fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    glib::MainContext::default().block_on(future)
}

pub fn key(password: &str) -> Key {
    Key {
        password: Some(zeroize::Zeroizing::new(password.into())),
        ..Default::default()
    }
}

/// Whether there is anything on the clipboard, by this program or another.
pub fn on_clipboard(window: &Window) -> bool {
    !window.clipboard().formats().mime_types().is_empty() || window.clipboard().content().is_some()
}
