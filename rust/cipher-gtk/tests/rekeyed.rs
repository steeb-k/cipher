// SPDX-License-Identifier: GPL-3.0-only
//! The open safe's file gets another password or key elsewhere, or another safe
//! takes its place: what "Enter Its Password…" does then, and what it leaves
//! alone. Runs itself under `headless.sh`, like `safes.rs`.

mod common;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use adw::prelude::*;
use cipher_core::{Credentials, Kdf, KdfSeed, KeySource, NewSafeOptions, Safe};
use cipher_gtk::config_manager as settings;
use cipher_gtk::provider::set_yubikeys;
use cipher_gtk::provider::sim::{SimKey, SimKeys};
use cipher_gtk::unlock_database::UNMERGED_DIALOG;
use cipher_gtk::unlocked_database::{UnlockedDatabase, KEY_DIALOG};
use cipher_gtk::widgets::window::{View, Window};
use common::*;
use hmac::{Hmac, KeyInit, Mac};

const TESTS: &[Test] = &[
    ("another_safe_with_its_password", another_safe),
    ("another_safe_with_the_same_password", same_password),
    ("wrong_passwords_and_giving_up", wrong_and_cancel),
    ("locked_while_asked", locked_while_asked),
    ("solved_while_asked", solved_while_asked),
    ("asked_once_at_a_time", asked_once),
    ("quitting_while_asked", quitting_while_asked),
    ("quick_unlock_afterward", quick_afterward),
    ("with_a_key_file", with_a_key_file),
    ("with_a_yubikey", with_a_yubikey),
    ("new_seed_and_new_password", new_seed_and_password),
    ("backups_of_both_passwords", backups_of_both),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

const NEWER: &str = "newer password";

/// Another program gives the file a new key and adds an entry.
fn rekey(path: &Path, from: Credentials, to: Credentials, title: &str) -> Vec<u8> {
    let mut safe = Safe::open(&std::fs::read(path).unwrap(), from).unwrap();
    let root = safe.root_uuid().unwrap();
    safe.add_entry(root, title, "", "").unwrap();
    safe.set_credentials(to).unwrap();
    let bytes = safe.serialize(KdfSeed::Keep).unwrap();
    std::fs::write(path, &bytes).unwrap();
    bytes
}

fn rekeyed(path: &Path) -> Vec<u8> {
    let (old, new) = (
        Credentials::password(PASSWORD),
        Credentials::password(NEWER),
    );
    rekey(path, old, new, "Theirs")
}

fn titles(path: &Path, credentials: Credentials) -> Vec<String> {
    let session = open_file(path, credentials).expect("the file opens");
    let mut titles: Vec<String> = session
        .safe()
        .unwrap()
        .entries()
        .filter_map(|entry| Some(entry.title()?.to_string()))
        .collect();
    titles.sort();
    titles
}

fn add(database: &UnlockedDatabase, title: &'static str) {
    database.apply(move |safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, title, "", "").map(drop)
    });
    settle(database);
}

fn mine(database: &UnlockedDatabase) -> Vec<String> {
    let mut titles: Vec<String> = database
        .snapshot()
        .entries()
        .map(|item| item.title.clone())
        .collect();
    titles.sort();
    titles
}

fn has_dialog(window: &Window, name: &str) -> bool {
    window
        .visible_dialog()
        .is_some_and(|dialog| dialog.widget_name() == name)
}

/// Not to a button, which a space in the password would press.
fn typing_goes_into_the_password(window: &Window) {
    wait_until("the focus in the password", || {
        gtk::prelude::GtkWindowExt::focus(window).is_some_and(|focus| {
            focus
                .ancestor(adw::PasswordEntryRow::static_type())
                .is_some_and(|row| row.ancestor(adw::AlertDialog::static_type()).is_some())
        })
    });
}

fn question(window: &Window) -> adw::AlertDialog {
    wait_until("the password question", || has_dialog(window, KEY_DIALOG));
    typing_goes_into_the_password(window);
    dialog(window)
}

/// From the banner to the question.
fn ask(window: &Window, database: &UnlockedDatabase) -> adw::AlertDialog {
    wait_until("the banner", || banner_shown(database).is_some());
    save(window, database);
    respond(window, "password");
    question(window)
}

fn answer(window: &Window, password: &str) {
    let question = question(window);
    all::<adw::PasswordEntryRow>(&question)[0].set_text(password);
    respond(window, "merge");
}

/// The safe goes on under the password it was opened with.
fn assert_as_before(database: &UnlockedDatabase, path: &Path, file: &[u8], titles: &[&str]) {
    assert!(std::fs::read(path).unwrap() == file, "the file was written");
    assert_eq!(mine(database), titles);
    assert!(database.session().is_dirty());
    let check = |text: &str| {
        run(database
            .session()
            .check_password(zeroize::Zeroizing::new(text.into())))
    };
    assert_eq!((check(PASSWORD), check(NEWER)), (Some(true), Some(false)));
}

fn recoveries(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains(" (recovery "))
        .collect()
}

/// Two safes as the Python application makes them, with one root group.
fn twins(directory: &str) -> (PathBuf, PathBuf) {
    let path = safe_in(directory, |_, _| {});
    let other = path.with_file_name("other.kdbx");
    let stock = include_bytes!("../../cipher-core/tests/data/stock-database.kdbx");
    let mut safe = Safe::open(stock, Credentials::password("liufhre86ewoiwejmrcu8owe")).unwrap();
    safe.set_credentials(Credentials::password(PASSWORD))
        .unwrap();
    let bytes = safe.serialize(KdfSeed::Keep).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    std::fs::write(&other, &bytes).unwrap();
    for (path, title) in [(&path, "Mail"), (&other, "Not ours")] {
        let password = || Credentials::password(PASSWORD);
        rekey(path, password(), password(), title);
    }
    (path, other)
}

fn another_safe(app: &adw::Application) {
    settings::set_save_automatically(true);
    let (path, other) = twins("another-safe");
    rekeyed(&other);
    let (window, database) = open(app, &path);
    std::fs::copy(&other, &path).unwrap();
    let file = std::fs::read(&path).unwrap();
    add(&database, "Mine");
    ask(&window, &database);
    answer(&window, NEWER);
    wait_until("the refusal", || {
        toasted(&window, "Could not merge the file: it is another safe")
    });
    settle(&database);
    assert_as_before(&database, &path, &file, &["Mail", "Mine"]);
    // Also after the timers had their turn.
    spin(6000);
    assert_as_before(&database, &path, &file, &["Mail", "Mine"]);
    let copies = recoveries(&path);
    assert_eq!(copies.len(), 1);
    assert_eq!(entry_titles(&copies[0]), ["Mail", "Mine"]);
    database.session().discard_on_exit();
}

fn same_password(app: &adw::Application) {
    settings::set_save_automatically(true);
    let (path, other) = twins("same-password");
    let (window, database) = open(app, &path);
    std::fs::copy(&other, &path).unwrap();
    let file = std::fs::read(&path).unwrap();
    wait_until("the message", || {
        toasted(&window, "Could not load changes made to the safe elsewhere")
    });
    assert_eq!(mine(&database), ["Mail"]);
    assert!(std::fs::read(&path).unwrap() == file);
}

fn wrong_and_cancel(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("wrong", one_entry);
    let (window, database) = open(app, &path);
    let file = rekeyed(&path);
    add(&database, "Mine");
    ask(&window, &database);
    for wrong in ["", PASSWORD, "Newer password"] {
        answer(&window, wrong);
        let asked = question(&window);
        let field = &all::<adw::PasswordEntryRow>(&asked)[0];
        assert!(field.has_css_class("error"), "{wrong:?}");
        assert_as_before(&database, &path, &file, &["Mail", "Mine"]);
    }
    respond(&window, "cancel");
    settle(&database);
    assert!(window.visible_dialog().is_none());
    assert_as_before(&database, &path, &file, &["Mail", "Mine"]);
    assert!(banner_shown(&database).is_some(), "there is still a way on");
    assert_eq!(recoveries(&path).len(), 1);
    // Edited meanwhile, and then the right one.
    add(&database, "More");
    ask(&window, &database);
    answer(&window, NEWER);
    wait_until("the save", || !database.session().is_dirty());
    let all = ["Mail", "Mine", "More", "Theirs"];
    assert_eq!(titles(&path, Credentials::password(NEWER)), all);
    assert_eq!(mine(&database), all);
    assert!(recoveries(&path).is_empty());
    assert_eq!(banner_shown(&database), None);
    // Nothing goes back to the old one.
    add(&database, "Later");
    wait_until("the save", || !database.session().is_dirty());
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_none());
}

fn lock_now(window: &Window) {
    window.unlocked_database().unwrap().lock_safe();
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    spin(300);
}

fn locked_while_asked(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("locked-asked", one_entry);
    let (window, database) = open(app, &path);
    let file = rekeyed(&path);
    add(&database, "Mine");
    let asked = ask(&window, &database);
    all::<adw::PasswordEntryRow>(&asked)[0].set_text(NEWER);
    lock_now(&window);
    assert!(window.visible_dialog().is_none(), "the question is gone");
    assert!(std::fs::read(&path).unwrap() == file);
    let copies = recoveries(&path);
    assert_eq!(copies.len(), 1);
    assert_eq!(entry_titles(&copies[0]), ["Mail", "Mine"]);

    // Both are there after the next unlock, each with its password.
    try_password(&window, NEWER);
    wait_until("the question", || has_dialog(&window, UNMERGED_DIALOG));
    typing_goes_into_the_password(&window);
    let asked: adw::AlertDialog = dialog(&window);
    all::<adw::PasswordEntryRow>(&asked)[0].set_text(PASSWORD);
    respond(&window, "merge");
    let database = window.unlocked_database().unwrap();
    wait_until("the save", || {
        recoveries(&path).is_empty() && !database.session().is_dirty()
    });
    let all = ["Mail", "Mine", "Theirs"];
    assert_eq!(titles(&path, Credentials::password(NEWER)), all);
}

/// The other device goes back to the old password while the question is open.
fn solved_while_asked(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("solved", one_entry);
    let before = std::fs::read(&path).unwrap();
    let (window, database) = open(app, &path);
    rekeyed(&path);
    add(&database, "Mine");
    ask(&window, &database);
    std::fs::write(&path, before).unwrap();
    wait_until("the save", || !database.session().is_dirty());
    answer(&window, NEWER);
    question(&window);
    respond(&window, "cancel");
    settle(&database);
    assert_eq!(entry_titles(&path), ["Mail", "Mine"]);
}

fn asked_once(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("once", one_entry);
    let (window, database) = open(app, &path);
    rekeyed(&path);
    wait_button(&window, "_Try Again").emit_clicked();
    question(&window);
    // The toast button cannot be reached now; the action behind it can be late.
    add(&database, "Mine");
    wait_until("the banner", || banner_shown(&database).is_some());
    respond(&window, "cancel");
    settle(&database);
    assert!(window.visible_dialog().is_none(), "asked twice");
    assert!(database.session().is_dirty());
    database.session().discard_on_exit();
}

fn quitting_while_asked(app: &adw::Application) {
    settings::set_save_automatically(true);
    settings::set_run_in_background(false);
    let path = safe_in("quitting", one_entry);
    let (window, database) = open(app, &path);
    let file = rekeyed(&path);
    add(&database, "Mine");
    ask(&window, &database);
    // Closing closes the question, and then asks about what is unsaved.
    window.close();
    spin(400);
    assert!(!has_dialog(&window, KEY_DIALOG));
    if window.visible_dialog().is_none() {
        window.close();
        spin(400);
    }
    let asked: adw::AlertDialog = dialog(&window);
    assert!(asked.has_response("discard") && asked.has_response("password"));
    respond(&window, "password");
    answer(&window, NEWER);
    wait_until("the save", || !database.session().is_dirty());
    assert!(std::fs::read(&path).unwrap() != file);
    let all = ["Mail", "Mine", "Theirs"];
    assert_eq!(titles(&path, Credentials::password(NEWER)), all);
}

/// The key that is kept while locked is the new one.
fn quick_afterward(app: &adw::Application) {
    settings::set_save_automatically(true);
    settings::set_quick_unlock(true);
    let path = safe_in("quick-after", one_entry);
    let (window, database) = open(app, &path);
    rekeyed(&path);
    add(&database, "Mine");
    ask(&window, &database);
    answer(&window, NEWER);
    wait_until("the save", || !database.session().is_dirty());
    lock_now(&window);
    let old = &PASSWORD[PASSWORD.len() - 4..];
    try_password(&window, old);
    // However long that takes: until then another attempt is not taken.
    let page = window.unlock_page().unwrap();
    wait_until("the refusal", || button(&page, "_Unlock").is_sensitive());
    assert_eq!(window.view(), View::UnlockDatabase, "the old key was kept");
    unlock(&window, NEWER);
    lock_now(&window);
    let database = unlock(&window, &NEWER[NEWER.len() - 4..]);
    assert_eq!(mine(&database), ["Mail", "Mine", "Theirs"]);

    // And at once, without the whole password in between.
    let path = safe_in("quick-at-once", one_entry);
    let (window, database) = open(app, &path);
    rekeyed(&path);
    add(&database, "Mine");
    ask(&window, &database);
    answer(&window, NEWER);
    wait_until("the save", || !database.session().is_dirty());
    lock_now(&window);
    unlock(&window, &NEWER[NEWER.len() - 4..]);
}

fn with_a_key_file(app: &adw::Application) {
    settings::set_save_automatically(true);
    settings::set_remember_composite_key(true);
    let path = safe_in("key-file", one_entry);
    let keyfile = path.with_file_name("the.key");
    std::fs::write(&keyfile, [7_u8; 64]).unwrap();
    let element = cipher_core::key_file_element(&[7_u8; 64]).unwrap();
    let theirs = || Credentials::password(NEWER).with_key(element.to_vec(), KeySource::Fixed);
    let (window, database) = open(app, &path);
    let file = rekey(&path, Credentials::password(PASSWORD), theirs(), "Theirs");
    add(&database, "Mine");
    ask(&window, &database);
    answer(&window, NEWER);
    assert_as_before(&database, &path, &file, &["Mail", "Mine"]);
    let asked = question(&window);
    let choose = |asked: &adw::AlertDialog, path: &Path| {
        // The row is where the user picks one; the file chooser is not here.
        let rows = database.key_question_rows().expect("the rows");
        rows.keyfile.select(path);
        spin(200);
        assert!(!all::<adw::ActionRow>(asked).is_empty());
    };
    choose(&asked, &keyfile);
    respond(&window, "merge");
    wait_until("the save", || !database.session().is_dirty());
    let all = ["Mail", "Mine", "Theirs"];
    assert_eq!(titles(&path, theirs()), all);

    // It is remembered, and changing the password keeps it.
    let kept = settings::get_provider_config(&path, "FileProvider").expect("remembered");
    assert_eq!(kept["url"], keyfile.to_string_lossy().as_ref());
    lock_now(&window);
    let page = window.unlock_page().unwrap();
    wait_until("the key file", || page.keyfile().unwrap().key().is_some());
    unlock(&window, NEWER);
}

const SECRET: &[u8] = b"0123456789abcdefghij";
const SERIAL: u32 = 1_234_567;

fn with_answer(seed: &[u8], password: &str) -> Credentials {
    // Seeds here do not end in a zero byte, so that the padding is no matter.
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(SECRET).unwrap();
    mac.update(seed);
    let answer = mac.finalize().into_bytes().to_vec();
    Credentials::password(password).with_key(answer, KeySource::ChallengeResponse)
}

fn new_safe_with_seed() -> cipher_core::NewSafe {
    loop {
        let new = Safe::create(NewSafeOptions {
            kdf: Kdf::Aes { rounds: 10 },
            ..Default::default()
        })
        .unwrap();
        if new.kdf_seed().last() != Some(&0) {
            return new;
        }
    }
}

fn seed_of(path: &Path) -> Vec<u8> {
    cipher_core::kdf_seed(&std::fs::read(path).unwrap()).unwrap()
}

/// Under a new seed, with the YubiKey and this password.
fn reseed(path: &Path, from: Credentials, password: &str, title: &str) -> Vec<u8> {
    let mut safe = Safe::open(&std::fs::read(path).unwrap(), from).unwrap();
    let root = safe.root_uuid().unwrap();
    safe.add_entry(root, title, "", "").unwrap();
    let seed = loop {
        // A change of the key draws a new seed.
        safe.set_credentials(Credentials::password(password))
            .unwrap();
        let seed = safe.kdf_seed().unwrap();
        if seed.last() != Some(&0) {
            break seed;
        }
    };
    safe.set_credentials(with_answer(&seed, password)).unwrap();
    let bytes = safe.serialize(KdfSeed::Keep).unwrap();
    std::fs::write(path, &bytes).unwrap();
    bytes
}

fn choose_yubikey(rows: &cipher_gtk::provider::rows::ProviderRows) {
    let row = rows.token.widget().clone();
    wait_until("the key to be listed", || {
        row.model().is_some_and(|model| model.n_items() > 1)
    });
    row.set_selected(1);
}

/// The other device locked the safe to a YubiKey.
fn with_a_yubikey(app: &adw::Application) {
    settings::set_save_automatically(true);
    let key = SimKey::new(SERIAL, None, Some(SECRET));
    set_yubikeys(Arc::new(SimKeys(vec![key.clone()])));
    let path = safe_in("yubikey", one_entry);
    let (window, database) = open(app, &path);
    let file = reseed(&path, Credentials::password(PASSWORD), NEWER, "Theirs");
    add(&database, "Mine");
    ask(&window, &database);
    answer(&window, NEWER);
    assert_as_before(&database, &path, &file, &["Mail", "Mine"]);
    question(&window);
    choose_yubikey(&database.key_question_rows().unwrap());
    respond(&window, "merge");
    wait_until("the save", || !database.session().is_dirty());
    assert!(toasted(&window, "Touch YubiKey"));
    let seed = cipher_core::kdf_seed(&file).unwrap();
    assert_eq!(seed_of(&path), seed, "the answer is to this seed");
    let all = ["Mail", "Mine", "Theirs"];
    assert_eq!(titles(&path, with_answer(&seed, NEWER)), all);
    // Saving does not take the key, and the seed stays.
    key.set_connected(false);
    add(&database, "Later");
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(titles(&path, with_answer(&seed, NEWER)).len(), 4);
}

/// Another program, which draws a new seed for each save, also changed the
/// password: the answer to the new seed is not enough.
fn new_seed_and_password(app: &adw::Application) {
    let key = SimKey::new(SERIAL, None, Some(SECRET));
    set_yubikeys(Arc::new(SimKeys(vec![key])));
    let safe_at = |name: &str| {
        let path = safe_in(name, |_, _| {});
        let new = new_safe_with_seed();
        let credentials = with_answer(new.kdf_seed(), PASSWORD);
        let mut safe = new.unlock_with(credentials).unwrap();
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Mail", "", "").unwrap();
        std::fs::write(&path, safe.serialize(KdfSeed::Keep).unwrap()).unwrap();
        path
    };
    let open = |path: &Path| {
        let window = open_window(app);
        window.start_database_opening_routine(path);
        choose_yubikey(&window.unlock_page().unwrap().rows().unwrap());
        let database = unlock(&window, PASSWORD);
        (window, database)
    };

    // With something unsaved, by way of the banner.
    settings::set_save_automatically(true);
    let path = safe_at("seed-password");
    let (window, database) = open(&path);
    let old = with_answer(&seed_of(&path), PASSWORD);
    let file = reseed(&path, old, NEWER, "Theirs");
    add(&database, "Mine");
    ask(&window, &database);
    choose_yubikey(&database.key_question_rows().unwrap());
    answer(&window, NEWER);
    wait_until("the save", || !database.session().is_dirty());
    let seed = cipher_core::kdf_seed(&file).unwrap();
    let all = ["Mail", "Mine", "Theirs"];
    assert_eq!(titles(&path, with_answer(&seed, NEWER)), all);
    window.destroy();

    // With nothing unsaved, by way of "Try Again". With the seed alone that
    // helps at once; with the password too it asks.
    for (name, password) in [("seed-only", PASSWORD), ("seed-both", NEWER)] {
        let path = safe_at(name);
        let (window, database) = open(&path);
        let old = with_answer(&seed_of(&path), PASSWORD);
        reseed(&path, old, password, "Theirs");
        wait_button(&window, "_Try Again").emit_clicked();
        if password == NEWER {
            question(&window);
            choose_yubikey(&database.key_question_rows().unwrap());
            answer(&window, NEWER);
        }
        wait_until("their entry", || has_item(&database, "Theirs"));
        assert!(!has_dialog(&window, KEY_DIALOG));
        window.destroy();
    }
}

/// The recent backup is the file that the first save after the merge replaced,
/// and so opens with the new password; the file before that was never replaced
/// from here.
fn backups_of_both(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = safe_in("rekeyed-backups", one_entry);
    let (window, database) = open(app, &path);
    let file = rekeyed(&path);
    add(&database, "Mine");
    ask(&window, &database);
    answer(&window, NEWER);
    wait_until("the save", || !database.session().is_dirty());
    let backups = run(database.session().backups()).unwrap();
    assert_eq!(backups.len(), 1);
    assert!(std::fs::read(&backups[0].path).unwrap() == file);
}
