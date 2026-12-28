// SPDX-License-Identifier: GPL-3.0-only
//! Recovery copies at unlock, the smart card and the YubiKey, through the
//! application's widgets. The YubiKey is `provider::sim`; the smart card is
//! the module in `test-pkcs11`, with keys made by `openssl`. Runs itself under
//! `headless.sh`, with the same rules as `shell.rs`.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;

use adw::prelude::*;
use cipher_core::{
    Credentials, FileStorage, Kdf, KdfSeed, KeySource, NewSafeOptions, Safe, Session,
};
use cipher_gtk::config_manager as settings;
use cipher_gtk::provider::card::CardError;
use cipher_gtk::provider::key::TokenKey;
use cipher_gtk::provider::sim::{Fault, SimKey, SimKeys};
use cipher_gtk::provider::{card, pkcs11_provider, set_yubikeys, yubikeys};
use cipher_gtk::safe::{legacy_recovery_path, Key, KeyChange, KeyChanges, SafeSession};
use cipher_gtk::unlock_database::{RECOVERY_DIALOG, SAVE_BACK_DIALOG, UNMERGED_DIALOG};
use cipher_gtk::unlocked_database::{UnlockedDatabase, KEY_DIALOG};
use cipher_gtk::widgets::database_settings_dialog::DatabaseSettingsDialog;
use cipher_gtk::widgets::window::{View, Window};
use common::*;
use hmac::{Hmac, KeyInit, Mac};

const TESTS: &[Test] = &[
    ("copy_of_a_missing_file", copy_of_a_missing_file),
    (
        "copy_of_a_damaged_file_with_an_old_password",
        damaged_and_old,
    ),
    ("copy_offer_declined", copy_offer_declined),
    ("unmerged_copy_after_unlock", unmerged_copy),
    ("yubikey_create_unlock_and_change", yubikey),
    ("yubikey_faults_write_nothing", yubikey_faults),
    ("smart_card", smart_card),
    ("smart_card_for_a_changed_file", card_for_a_changed_file),
    ("copy_saved_back_spares_a_good_file", save_back_spares),
    ("copy_not_saved_back_stays_a_copy", not_saved_back),
    ("quitting_in_front_of_a_question", quit_at_questions),
    ("the_newest_good_copy_is_taken", several_copies),
    (
        "what_python_set_aside_for_another_safe",
        foreign_legacy_copy,
    ),
    ("copies_no_password_helps_with", unusable_copies),
    ("every_kind_of_damage_offers_the_copy", kinds_of_damage),
    ("yubikey_after_a_new_seed_elsewhere", new_seed_elsewhere),
    ("yubikey_kept_is_an_answer_that_opened", kept_answer),
    ("every_key_to_every_other", every_key),
    ("smart_card_that_is_no_good", bad_cards),
    ("softhsm", softhsm),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

// Recovery copies

fn copy_name(path: &Path) -> PathBuf {
    path.with_file_name("safe (recovery 0123456789abcdef).kdbx")
}

fn alert(window: &Window, name: &str) -> adw::AlertDialog {
    wait_until(name, || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() == name)
    });
    dialog(window)
}

/// A safe, and a recovery copy of it that has one more entry.
fn with_copy(directory: &str, copy_password: &str) -> PathBuf {
    let path = safe_in(directory, one_entry);
    let bytes = std::fs::read(&path).unwrap();
    let mut copy = Safe::open(&bytes, Credentials::password(PASSWORD)).unwrap();
    let root = copy.root_uuid().unwrap();
    copy.add_entry(root, "Set aside", "", "").unwrap();
    copy.set_credentials(Credentials::password(copy_password))
        .unwrap();
    std::fs::write(copy_name(&path), copy.serialize(KdfSeed::Keep).unwrap()).unwrap();
    path
}

fn start(app: &adw::Application, path: &Path, password: &str) -> Window {
    let window = open_window(app);
    window.start_database_opening_routine(path);
    try_password(&window, password);
    window
}

fn unlocked(window: &Window) -> UnlockedDatabase {
    wait_until("the unlocked safe", || {
        window.view() == View::UnlockedDatabase
    });
    let database = window.unlocked_database().expect("no view");
    settle(&database);
    database
}

fn copy_of_a_missing_file(app: &adw::Application) {
    let path = with_copy("missing", PASSWORD);
    std::fs::remove_file(&path).unwrap();
    let window = start(app, &path, PASSWORD);
    let offer = alert(&window, RECOVERY_DIALOG);
    assert!(offer.body().contains("cannot be found"), "{}", offer.body());
    shoot("recovery-offer");
    respond(&window, "open");
    let database = unlocked(&window);
    assert!(has_item(&database, "Set aside"));
    let save = alert(&window, SAVE_BACK_DIALOG);
    assert!(!save.body().contains("damaged"));
    assert!(!path.exists(), "written before it was asked for");
    respond(&window, "save");
    settle(&database);
    wait_until("the file", || path.exists());
    assert_eq!(entry_titles(&path), ["Mail", "Set aside"]);
    assert!(!database.session().is_dirty());
}

fn damaged_and_old(app: &adw::Application) {
    let path = with_copy("damaged", "the old one");
    std::fs::write(&path, b"this is no safe").unwrap();
    let window = start(app, &path, PASSWORD);
    let offer = alert(&window, RECOVERY_DIALOG);
    assert!(offer.body().contains("is damaged"), "{}", offer.body());
    respond(&window, "open");
    // The copy was written under another password.
    wait_until("the question", || {
        window
            .unlock_page()
            .and_then(|page| page.banner_text())
            .is_some_and(|text| text.contains("needs the password"))
    });
    shoot("recovery-password");
    try_password(&window, "the old one");
    let database = unlocked(&window);
    assert!(has_item(&database, "Set aside"));
    let save = alert(&window, SAVE_BACK_DIALOG);
    assert!(save.body().contains("damaged"));
    respond(&window, "save");
    settle(&database);
    wait_until("the save", || !database.session().is_dirty());
    let saved = open_file(&path, Credentials::password("the old one")).expect("saved");
    assert_eq!(saved.safe().unwrap().entries().count(), 2);
}

fn copy_offer_declined(app: &adw::Application) {
    let path = with_copy("declined", PASSWORD);
    std::fs::write(&path, b"this is no safe").unwrap();
    let window = start(app, &path, PASSWORD);
    alert(&window, RECOVERY_DIALOG);
    respond(&window, "cancel");
    assert_eq!(window.view(), View::UnlockDatabase);
    assert_eq!(std::fs::read(&path).unwrap(), b"this is no safe");
    assert!(copy_name(&path).exists());
}

fn unmerged_copy(app: &adw::Application) {
    settings::set_save_automatically(true);
    let path = with_copy("unmerged", "the old one");
    let window = start(app, &path, PASSWORD);
    let database = unlocked(&window);
    let question = alert(&window, UNMERGED_DIALOG);
    shoot("unmerged-copy");
    let entry = all::<adw::PasswordEntryRow>(&question).remove(0);
    entry.set_text("not it");
    respond(&window, "merge");
    wait_until("the refusal", || {
        toasted(&window, "The copy does not open with that password")
    });
    let question = alert(&window, UNMERGED_DIALOG);
    all::<adw::PasswordEntryRow>(&question)[0].set_text("the old one");
    respond(&window, "merge");
    wait_until("the merge", || has_item(&database, "Set aside"));
    wait_until("the save", || !database.session().is_dirty());
    assert_eq!(entry_titles(&path), ["Mail", "Set aside"]);
}

// Key providers

fn combo(widget: &impl IsA<gtk::Widget>, title: &str) -> adw::ComboRow {
    row::<adw::ComboRow>(widget, title)
}

fn choices(row: &adw::ComboRow) -> u32 {
    row.model().map_or(0, |model| model.n_items())
}

fn create_page(app: &adw::Application, path: &Path) -> Window {
    let window = open_window(app);
    window.create_database_in_window(path);
    wait_until("the create page", || window.view() == View::CreateDatabase);
    window
}

fn press_create(window: &Window) {
    let page = window.create_page().unwrap();
    let rows = all::<adw::PasswordEntryRow>(&page);
    rows[0].set_text(PASSWORD);
    rows[1].set_text(PASSWORD);
    button(&page, "C_reate").emit_clicked();
}

fn open_after_creating(window: &Window) {
    let page = window.create_page().unwrap();
    let open = button(&page, "_Open Safe");
    wait_until("the safe", || open.is_mapped());
    open.emit_clicked();
    wait_until("the unlock page", || window.view() == View::UnlockDatabase);
}

fn lock(window: &Window) {
    activate(window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    spin(200);
}

fn apply_change(window: &Window, choose: impl FnOnce(&DatabaseSettingsDialog)) {
    let dialog = settings_of(window);
    spin(400);
    choose(&dialog);
    for title in ["Current Password", "New Password", "Confirm New Password"] {
        row::<adw::PasswordEntryRow>(&dialog, title).set_text(PASSWORD);
    }
    let apply = button(&dialog, "_Apply Changes");
    wait_until("the button", || apply.is_sensitive());
    apply.emit_clicked();
    spin(800);
    if let Some(database) = window.unlocked_database() {
        settle(&database);
    }
    dialog.force_close();
    spin(200);
}

const SECRET: &[u8] = b"0123456789abcdefghij";
const SERIAL: u32 = 1_234_567;

fn plug_in() -> SimKey {
    let key = SimKey::new(SERIAL, None, Some(SECRET));
    set_yubikeys(Arc::new(SimKeys(vec![key.clone()])));
    key
}

/// What the Python application would give pykeepass, computed here on its own:
/// the seed padded as python-yubico does, and HMAC-SHA1 of that.
fn answer_to(seed: &[u8], password: &str, before: &[u8]) -> Credentials {
    let mut challenge = seed.to_vec();
    let fill = if challenge.last() == Some(&0) {
        0xff
    } else {
        0
    };
    challenge.resize(64, fill);
    // The key takes the padding off again.
    let last = challenge[63];
    while challenge.last() == Some(&last) {
        challenge.pop();
    }
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(SECRET).unwrap();
    mac.update(&challenge);
    let mut composite = before.to_vec();
    composite.extend_from_slice(&mac.finalize().into_bytes());
    Credentials::password(password).with_key(composite, KeySource::ChallengeResponse)
}

fn with_yubikey(path: &Path, before: &[u8]) -> Credentials {
    let bytes = std::fs::read(path).expect("the file");
    let seed = cipher_core::kdf_seed(&bytes).expect("a seed");
    answer_to(&seed, PASSWORD, before)
}

fn yubikey_row(widget: &impl IsA<gtk::Widget>) -> adw::ComboRow {
    let row = combo(widget, "YubiKey");
    wait_until("the key to be listed", || {
        row.is_visible() && choices(&row) > 1
    });
    row
}

fn yubikey(app: &adw::Application) {
    settings::set_remember_composite_key(true);
    settings::set_save_automatically(true);
    let key = plug_in();
    let path = scratch("yubikey.kdbx");
    let window = create_page(app, &path);
    let row = yubikey_row(&window.create_page().unwrap());
    row.set_selected(1);
    press_create(&window);
    open_after_creating(&window);
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_none());
    assert!(open_file(&path, with_yubikey(&path, b"")).is_some());

    yubikey_row(&window.unlock_page().unwrap()).set_selected(1);
    unlock(&window, PASSWORD);
    lock(&window);

    // Remembered and chosen again, so only the password is typed.
    let row = yubikey_row(&window.unlock_page().unwrap());
    wait_until("the remembered slot", || row.selected() == 1);
    shoot("yubikey-unlock");
    let database = unlock(&window, PASSWORD);

    // The key is not needed to save: the seed stays.
    let seed = cipher_core::kdf_seed(&std::fs::read(&path).unwrap()).unwrap();
    key.set_connected(false);
    activate(&window, "win.db.add_entry");
    wait_until("the new entry", || database.entry_page().is_some());
    let page = database.entry_page().unwrap();
    common::row::<adw::EntryRow>(&page, "_Title").set_text("Without the key");
    settle(&database);
    save(&window, &database);
    assert_eq!(
        cipher_core::kdf_seed(&std::fs::read(&path).unwrap()).unwrap(),
        seed
    );
    key.set_connected(true);
    assert!(open_file(&path, with_yubikey(&path, b"")).is_some());

    // Changing something else keeps the YubiKey, with a key file beside it.
    let keyfile = scratch("beside.key");
    apply_change(&window, |dialog| {
        let rows = dialog.rows().unwrap();
        rows.keyfile.generate_at(&keyfile);
    });
    let file = std::fs::read(&keyfile).expect("a key file");
    assert!(open_file(&path, with_yubikey(&path, &file)).is_some());
    assert!(open_file(&path, with_yubikey(&path, b"")).is_none());

    // Removing it, and keeping the key file.
    apply_change(&window, |dialog| {
        let row = yubikey_row(dialog);
        assert_eq!(row.selected(), 0, "keeping is the default");
        row.set_selected(1);
    });
    let only_file = Credentials::password(PASSWORD).with_key(file.clone(), KeySource::Fixed);
    assert!(open_file(&path, only_file).is_some());

    // And adding it again, which takes a new seed.
    apply_change(&window, |dialog| {
        let row = yubikey_row(dialog);
        row.set_selected(choices(&row) - 1);
    });
    assert!(open_file(&path, with_yubikey(&path, &file)).is_some());

    // Without the key the safe does not open, and says why.
    lock(&window);
    key.set_connected(false);
    try_password(&window, PASSWORD);
    wait_until("the refusal", || toasted(&window, MISSING_KEY));
    assert_eq!(window.view(), View::UnlockDatabase);
    key.set_connected(true);

    // Not there when the page appears: the remembered key is missed by name,
    // the password is not called wrong.
    unlock(&window, PASSWORD);
    lock(&window);
    key.set_connected(false);
    let other = open_window(app);
    window.close();
    spin(300);
    other.start_database_opening_routine(&path);
    spin(500);
    try_password(&other, PASSWORD);
    wait_until("the refusal", || toasted(&other, MISSING_KEY));
    assert!(!toasted(&other, "Failed to unlock Safe"));
    // Plugged in afterward, Retry unlocks with what was typed.
    key.set_connected(true);
    wait_button(&other, "_Retry").emit_clicked();
    wait_until("the safe", || other.view() == View::UnlockedDatabase);
}

const MISSING_KEY: &str =
    "The YubiKey used for this safe is not connected. Connect it, then unlock again.";

fn yubikey_faults(app: &adw::Application) {
    settings::set_save_automatically(true);
    let key = plug_in();
    for (number, fault) in [Fault::Unsteady, Fault::Corrupt, Fault::Silent]
        .into_iter()
        .enumerate()
    {
        let path = scratch(&format!("fault{number}.kdbx"));
        key.set_fault(Fault::None);
        let window = create_page(app, &path);
        yubikey_row(&window.create_page().unwrap()).set_selected(1);
        key.set_fault(fault);
        press_create(&window);
        let page = window.create_page().unwrap();
        wait_until("the refusal", || {
            all::<adw::Banner>(&page).iter().any(|banner| {
                banner.is_revealed()
                    && banner
                        .title()
                        .starts_with("The YubiKey could not make the key: ")
            })
        });
        assert!(!path.exists(), "{fault:?}");
        reset(app);
    }
    // Pulled out between the two answers.
    key.set_fault(Fault::None);
    let path = scratch("pulled.kdbx");
    let window = create_page(app, &path);
    yubikey_row(&window.create_page().unwrap()).set_selected(1);
    key.unplug_after(1);
    press_create(&window);
    spin(1500);
    assert!(!path.exists());
    reset(app);
    key.set_connected(true);

    // A change that fails leaves the old key in force (Python issue #2).
    let path = safe_in("fault-change", one_entry);
    let (window, database) = open(app, &path);
    let add = |fault: Fault| {
        key.set_fault(Fault::None);
        apply_change(&window, |dialog| {
            yubikey_row(dialog).set_selected(1);
            key.set_fault(fault);
        });
    };
    add(Fault::Unsteady);
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_some());

    // Unwritable: nothing changes, in the file or in the session.
    let directory = path.parent().unwrap().to_owned();
    set_mode(&directory, 0o500);
    add(Fault::None);
    set_mode(&directory, 0o700);
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_some());
    // The next save is still under the old key.
    database.apply(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "After", "", "").map(drop)
    });
    settle(&database);
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["After", "Mail"]);

    add(Fault::None);
    assert!(open_file(&path, with_yubikey(&path, b"")).is_some());
}

// The smart card

const PIN: &str = "123456";

struct Token {
    directory: PathBuf,
}

impl Token {
    fn new(labels: &[&str]) -> Self {
        let directory = scratch("token");
        // A test before this one may have left a card that is no good.
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("pin"), PIN).unwrap();
        for label in labels {
            let made = Command::new("openssl")
                .args(["genpkey", "-quiet", "-algorithm", "RSA", "-out"])
                .arg(directory.join(format!("{label}.pem")))
                .status()
                .expect("openssl");
            assert!(made.success());
        }
        // Built as a dependency of the tests.
        let module = built("libtest_pkcs11.so");
        std::env::set_var("CIPHER_TEST_TOKEN", &directory);
        std::env::set_var(card::MODULE_VARIABLE, &module);
        Self { directory }
    }

    /// The signature as `openssl` makes it.
    fn signature(&self, label: &str) -> Vec<u8> {
        let text = self.directory.join("text");
        std::fs::write(&text, card::SIGNED_TEXT).unwrap();
        let output = Command::new("openssl")
            .args(["dgst", "-sha1", "-sign"])
            .arg(self.directory.join(format!("{label}.pem")))
            .arg(&text)
            .output()
            .expect("openssl");
        assert!(output.status.success());
        output.stdout
    }
}

fn card_credentials(signature: Vec<u8>) -> Credentials {
    Credentials::password(PASSWORD).with_key(signature, KeySource::Fixed)
}

#[track_caller]
fn give_pin(window: &Window, row: &adw::ComboRow, pin: &str) {
    // The button is a spinner while the card is being looked at.
    let refresh = button_tip(row, "Refresh Certificate List");
    spin(500);
    wait_until("the button", || refresh.is_child_visible());
    refresh.emit_clicked();
    let entry = || {
        let question = window.visible_dialog()?;
        all::<adw::PasswordEntryRow>(&question).into_iter().next()
    };
    wait_until("the question for the PIN", || entry().is_some());
    entry().unwrap().set_text(pin);
    respond(window, "unlock");
}

fn smart_card(app: &adw::Application) {
    settings::set_remember_composite_key(true);
    settings::set_save_automatically(true);
    let token = Token::new(&["Alpha", "Bravo"]);
    card::close();

    let path = scratch("card.kdbx");
    let window = create_page(app, &path);
    let row = combo(&window.create_page().unwrap(), "Smartcard");
    assert_eq!(choices(&row), 1);
    give_pin(&window, &row, "000000");
    wait_until("the refusal", || {
        toasted(&window, "Failed to unlock Smartcard")
    });
    give_pin(&window, &row, PIN);
    wait_until("the certificates", || choices(&row) == 3);
    row.set_selected(2);
    press_create(&window);
    open_after_creating(&window);
    let signature = token.signature("Bravo");
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_none());
    assert!(open_file(&path, card_credentials(signature.clone())).is_some());

    let row = combo(&window.unlock_page().unwrap(), "Smartcard");
    wait_until("the certificates", || choices(&row) == 3);
    row.set_selected(2);
    unlock(&window, PASSWORD);
    lock(&window);

    // Still logged in: the certificate is chosen already.
    let row = combo(&window.unlock_page().unwrap(), "Smartcard");
    wait_until("the certificate", || row.selected() == 2);
    let database = unlock(&window, PASSWORD);

    // A change of something else keeps the card.
    let keyfile = scratch("card.key");
    apply_change(&window, |dialog| {
        dialog.rows().unwrap().keyfile.generate_at(&keyfile);
    });
    let file = std::fs::read(&keyfile).unwrap();
    let both: Vec<u8> = [file.as_slice(), signature.as_slice()].concat();
    assert!(open_file(&path, card_credentials(both.clone())).is_some());
    drop(database);

    // As if the application had been started anew (Python issue #3).
    reset_window_only(app);
    card::close();
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    let page = window.unlock_page().unwrap();
    let row = combo(&page, "Smartcard");
    assert_eq!(row.subtitle().as_deref(), Some("Last used: Bravo"));
    give_pin(&window, &row, PIN);
    wait_until("the certificate", || row.selected() == 2);
    wait_until("the key file", || page.keyfile().unwrap().key().is_some());
    let database = unlock(&window, PASSWORD);

    // Removing the card.
    apply_change(&window, |dialog| {
        let row = combo(dialog, "Smartcard");
        assert_eq!(row.selected(), 0);
        row.set_selected(1);
    });
    assert!(open_file(&path, card_credentials(file)).is_some());
    drop(database);

    // Taken out: nothing to list, and no crash.
    std::fs::write(token.directory.join("removed"), "").unwrap();
    reset_window_only(app);
    let window = create_page(app, &scratch("none.kdbx"));
    let row = combo(&window.create_page().unwrap(), "Smartcard");
    spin(500);
    button_tip(&row, "Refresh Certificate List").emit_clicked();
    let message: adw::AlertDialog = dialog(&window);
    assert_eq!(message.heading().as_deref(), Some("No smartcard present"));
    // Retry looks again, and says so again while it is still out.
    respond(&window, "retry");
    let again: adw::AlertDialog = dialog(&window);
    assert_eq!(again.heading().as_deref(), Some("No smartcard present"));
    respond(&window, "ok");
    card::close();
}

/// Another device locked the open safe to a card: its passphrase is asked on top
/// of the question for the password, which stays.
fn card_for_a_changed_file(app: &adw::Application) {
    settings::set_save_automatically(true);
    let token = Token::new(&["Alpha"]);
    card::close();
    let path = safe_in("card-changed", one_entry);
    let (window, database) = open(app, &path);
    let theirs = || card_credentials(token.signature("Alpha"));
    let old = Credentials::password(PASSWORD);
    let mut safe = Safe::open(&std::fs::read(&path).unwrap(), old).unwrap();
    let root = safe.root_uuid().unwrap();
    safe.add_entry(root, "Theirs", "", "").unwrap();
    safe.set_credentials(theirs()).unwrap();
    std::fs::write(&path, safe.serialize(KdfSeed::Keep).unwrap()).unwrap();
    run(database.session().edit(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Mine", "", "").unwrap();
    }));
    wait_until("the banner", || banner_shown(&database).is_some());
    save(&window, &database);
    respond(&window, "password");
    let question = alert(&window, KEY_DIALOG);
    all::<adw::PasswordEntryRow>(&question)[0].set_text(PASSWORD);
    let row = combo(&question, "Smartcard");
    let refresh = button_tip(&row, "Refresh Certificate List");
    spin(500);
    wait_until("the button", || refresh.is_child_visible());
    refresh.emit_clicked();
    wait_until("the question for the PIN", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() != KEY_DIALOG)
    });
    let asked = window.visible_dialog().unwrap();
    all::<adw::PasswordEntryRow>(&asked)[0].set_text(PIN);
    respond(&window, "unlock");
    wait_until("the certificate", || choices(&row) == 2);
    row.set_selected(1);
    let question = alert(&window, KEY_DIALOG);
    let typed = all::<adw::PasswordEntryRow>(&question)[0].text();
    assert_eq!(typed, PASSWORD, "the password is still there");
    respond(&window, "merge");
    wait_until("the save", || !database.session().is_dirty());
    let titles = |session: Session<_>| session.safe().unwrap().entries().count();
    assert_eq!(titles(open_file(&path, theirs()).expect("the card's")), 3);
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_none());
    card::close();
}

/// Closes the windows and keeps the settings.
fn reset_window_only(app: &adw::Application) {
    for window in app.windows() {
        if let Some(window) = window.downcast_ref::<Window>() {
            if let Some(safe) = window.unlocked_safe() {
                safe.dispose();
            }
        }
        window.destroy();
    }
    spin(200);
}

// What a copy may replace

/// The safe at `path`, opened from its copy because the file was gone, with
/// the question whether to save it back still open.
fn opened_from_copy(app: &adw::Application, directory: &str) -> (PathBuf, Vec<u8>, Window) {
    let path = with_copy(directory, PASSWORD);
    let original = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let window = start(app, &path, PASSWORD);
    alert(&window, RECOVERY_DIALOG);
    respond(&window, "open");
    unlocked(&window);
    alert(&window, SAVE_BACK_DIALOG);
    (path, original, window)
}

fn save_back_spares(app: &adw::Application) {
    // The sync client delivers the file late: both are kept.
    let (path, original, window) = opened_from_copy(app, "late");
    std::fs::write(&path, &original).unwrap();
    respond(&window, "save");
    wait_until("the save", || {
        !window.unlocked_database().unwrap().session().is_dirty()
    });
    assert_eq!(entry_titles(&path), ["Mail", "Set aside"]);
    reset(app);

    // By now somebody gave the safe another password, or put another safe
    // there. Neither is this program's to replace unasked.
    for (directory, password) in [("rekeyed", "another"), ("replaced", PASSWORD)] {
        let (path, original, window) = opened_from_copy(app, directory);
        if directory == "rekeyed" {
            let mut safe = Safe::open(&original, Credentials::password(PASSWORD)).unwrap();
            safe.set_credentials(Credentials::password(password))
                .unwrap();
            std::fs::write(&path, safe.serialize(KdfSeed::Keep).unwrap()).unwrap();
        } else {
            make_safe(&path, password, one_entry);
        }
        let theirs = std::fs::read(&path).unwrap();
        respond(&window, "save");
        let database = window.unlocked_database().unwrap();
        settle(&database);
        assert_eq!(std::fs::read(&path).unwrap(), theirs, "{directory}");
        assert!(database.session().is_dirty());
        assert!(database.session().current_problem().is_some());
        assert!(toasted(&window, "Could not save Safe"));
        reset(app);
    }
}

#[track_caller]
fn quit(app: &adw::Application, window: &Window) {
    app.activate_action("quit", None);
    wait_until("the window to close", || !window.is_visible());
    spin(200);
}

fn alert_with(window: &Window, response: &str) {
    wait_until("the question", || {
        window.visible_dialog().is_some_and(|dialog| {
            dialog
                .downcast_ref::<adw::AlertDialog>()
                .is_some_and(|dialog| dialog.has_response(response))
        })
    });
}

/// Whatever is asked when the application is quit, nothing is lost and nothing
/// is written over.
fn quit_at_questions(app: &adw::Application) {
    let copies = |path: &Path| -> Vec<Vec<u8>> {
        let mut all: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|other| other != path)
            .map(|other| std::fs::read(other).unwrap())
            .collect();
        all.sort();
        all
    };
    // The offer of the copy.
    let path = with_copy("quit-offer", PASSWORD);
    std::fs::write(&path, b"damaged").unwrap();
    let before = copies(&path);
    let window = start(app, &path, PASSWORD);
    alert(&window, RECOVERY_DIALOG);
    quit(app, &window);
    assert_eq!(std::fs::read(&path).unwrap(), b"damaged");
    assert_eq!(copies(&path), before);
    reset(app);

    // Whether to save it back. The questions about saving are those of
    // somebody who does not have it done by itself.
    settings::set_save_automatically(false);
    let (path, _, window) = opened_from_copy(app, "quit-save-back");
    let before = copies(&path);
    app.activate_action("quit", None);
    alert_with(&window, "discard");
    respond(&window, "discard");
    wait_until("the window to close", || !window.is_visible());
    spin(200);
    assert!(!path.exists());
    assert_eq!(copies(&path), before);
    reset(app);
    settings::set_save_automatically(false);
    let window = start(app, &path, PASSWORD);
    alert(&window, RECOVERY_DIALOG);
    respond(&window, "open");
    assert!(has_item(&unlocked(&window), "Set aside"));
    alert(&window, SAVE_BACK_DIALOG);
    respond(&window, "later");
    spin(300);
    app.activate_action("quit", None);
    alert_with(&window, "save");
    respond(&window, "save");
    wait_until("the window to close", || !window.is_visible());
    assert_eq!(entry_titles(&path), ["Mail", "Set aside"]);
    reset(app);
    settings::set_save_automatically(false);

    // The password of a copy.
    let path = with_copy("quit-unmerged", "the old one");
    let (file, before) = (std::fs::read(&path).unwrap(), copies(&path));
    let window = start(app, &path, PASSWORD);
    alert(&window, UNMERGED_DIALOG);
    quit(app, &window);
    assert_eq!(std::fs::read(&path).unwrap(), file);
    assert_eq!(copies(&path), before);
}

/// The newest copy is damaged, and there is an older one.
fn several_copies(app: &adw::Application) {
    let path = with_copy("several", PASSWORD);
    std::fs::remove_file(&path).unwrap();
    let good = copy_name(&path);
    let newest = path.with_file_name("safe (recovery fedcba9876543210).kdbx");
    std::fs::write(&newest, &std::fs::read(&good).unwrap()[..300]).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    std::fs::File::options()
        .append(true)
        .open(&good)
        .unwrap()
        .set_modified(old)
        .unwrap();
    let window = start(app, &path, PASSWORD);
    alert(&window, RECOVERY_DIALOG);
    respond(&window, "open");
    assert!(has_item(&unlocked(&window), "Set aside"));
    alert(&window, SAVE_BACK_DIALOG);
    respond(&window, "save");
    wait_until("the file", || path.exists());
    assert_eq!(entry_titles(&path), ["Mail", "Set aside"]);
    assert!(newest.exists(), "a copy that nobody could read is deleted");
}

/// The file goes by the path, where another safe was.
fn foreign_legacy_copy(app: &adw::Application) {
    let path = safe_in("legacy", one_entry);
    let other = safe_in("legacy-other", |safe, root| {
        safe.add_entry(root, "Foreign", "", "").unwrap();
    });
    let legacy = legacy_recovery_path(&path);
    std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    std::fs::copy(&other, &legacy).unwrap();
    let (_window, database) = open(app, &path);
    settle(&database);
    assert!(!has_item(&database, "Foreign"));
    assert!(legacy.exists());
    reset(app);

    // Its own is taken in, and then gone.
    let mut own = Safe::open(
        &std::fs::read(&path).unwrap(),
        Credentials::password(PASSWORD),
    )
    .unwrap();
    let root = own.root_uuid().unwrap();
    own.add_entry(root, "From Python", "", "").unwrap();
    std::fs::write(&legacy, own.serialize(KdfSeed::Keep).unwrap()).unwrap();
    open(app, &path);
    wait_until("the save", || !legacy.exists());
    assert_eq!(entry_titles(&path), ["From Python", "Mail"]);
}

/// "Not Now" is an answer: nothing writes the file until it is asked for.
fn not_saved_back(app: &adw::Application) {
    settings::set_save_automatically(true);
    let (path, _, window) = opened_from_copy(app, "not-now");
    respond(&window, "later");
    let database = window.unlocked_database().unwrap();
    database.apply(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Added", "", "").map(drop)
    });
    // Longer than saving automatically waits.
    spin(3500);
    settle(&database);
    assert!(!path.exists());
    assert_eq!(
        banner_shown(&database).as_deref(),
        Some("Changes made here are not saved. The safe's file could not be written.")
    );
    run(database.session().lock());
    assert!(!path.exists());
    reset(app);

    // It is all in the copy, of which there is still one.
    let window = start(app, &path, PASSWORD);
    alert(&window, RECOVERY_DIALOG);
    respond(&window, "open");
    let database = unlocked(&window);
    assert!(has_item(&database, "Added") && has_item(&database, "Set aside"));
    let copies = std::fs::read_dir(path.parent().unwrap()).unwrap().count();
    assert_eq!(copies, 1);
    respond(&window, "later");
    // Saving by hand is asking for it.
    save(&window, &database);
    assert_eq!(entry_titles(&path), ["Added", "Mail", "Set aside"]);
}

fn unusable_copies(app: &adw::Application) {
    // Damaged: there is nothing to ask.
    let path = safe_in("bad-copy", one_entry);
    std::fs::write(copy_name(&path), b"this is no safe").unwrap();
    let window = start(app, &path, PASSWORD);
    unlocked(&window);
    spin(500);
    assert!(window.visible_dialog().is_none());
    assert!(copy_name(&path).exists());
    reset(app);

    // Of another safe: its password must not mix the two.
    let path = safe_in("foreign", one_entry);
    make_safe(&copy_name(&path), "the old one", |safe, root| {
        safe.add_entry(root, "Set aside", "", "").unwrap();
    });
    let window = start(app, &path, PASSWORD);
    let database = unlocked(&window);
    let question = alert(&window, UNMERGED_DIALOG);
    all::<adw::PasswordEntryRow>(&question)[0].set_text("the old one");
    respond(&window, "merge");
    wait_until("the refusal", || {
        toasted(&window, "Could not merge the file: it is another safe")
    });
    settle(&database);
    assert!(!has_item(&database, "Set aside"));
    assert!(copy_name(&path).exists());
}

fn kinds_of_damage(app: &adw::Application) {
    let path = with_copy("kinds", PASSWORD);
    let whole = std::fs::read(&path).unwrap();
    let mut flipped = whole.clone();
    let end = flipped.len() - 40;
    flipped[end] ^= 1;
    let copy = std::fs::read(copy_name(&path)).unwrap();
    for (what, contents) in [
        ("empty", &[][..]),
        ("zeros", &vec![0; whole.len()]),
        ("a few bytes", &whole[..7]),
        ("half a header", &whole[..60]),
        ("header only", &whole[..260]),
        ("cut short", &whole[..whole.len() - 1]),
        ("a flipped bit", &flipped),
    ] {
        std::fs::write(&path, contents).unwrap();
        let window = start(app, &path, PASSWORD);
        wait_until(what, || {
            window
                .visible_dialog()
                .is_some_and(|dialog| dialog.widget_name() == RECOVERY_DIALOG)
        });
        respond(&window, "cancel");
        assert_eq!(std::fs::read(&path).unwrap(), contents, "{what}");
        assert_eq!(std::fs::read(copy_name(&path)).unwrap(), copy, "{what}");
        reset(app);
    }
}

// Seeds

/// A safe with the YubiKey, made by the core so that it is quick to open.
fn yubikey_safe(path: &Path, titles: &[&str]) {
    let new = Safe::create(quick()).unwrap();
    let credentials = answer_to(new.kdf_seed(), PASSWORD, b"");
    let mut safe = new.unlock_with(credentials).unwrap();
    let root = safe.root_uuid().unwrap();
    for title in titles {
        safe.add_entry(root, title, "", "").unwrap();
    }
    Session::create(FileStorage::new(path), safe, true).unwrap();
}

fn quick() -> NewSafeOptions {
    NewSafeOptions {
        kdf: Kdf::Aes { rounds: 10 },
        ..Default::default()
    }
}

/// The safe in `path`, with another entry, under a new seed and its answer.
fn reseeded(path: &Path, title: &str) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap();
    let mut safe = Safe::open(&bytes, with_yubikey(path, b"")).unwrap();
    let root = safe.root_uuid().unwrap();
    safe.add_entry(root, title, "", "").unwrap();
    safe.set_credentials(Credentials::password(PASSWORD))
        .unwrap();
    let seed = safe.kdf_seed().unwrap();
    safe.set_credentials(answer_to(&seed, PASSWORD, b""))
        .unwrap();
    assert_eq!(safe.kdf_seed().unwrap(), seed);
    safe.serialize(KdfSeed::Keep).unwrap()
}

fn yubikey_titles(path: &Path) -> Vec<String> {
    let session = open_file(path, with_yubikey(path, b"")).expect("opens with the key");
    let safe = session.safe().unwrap();
    let mut titles: Vec<String> = safe
        .entries()
        .filter_map(|entry| Some(entry.title()?.to_string()))
        .collect();
    titles.sort();
    titles
}

fn open_with_yubikey(app: &adw::Application, path: &Path) -> (Window, UnlockedDatabase) {
    let window = open_window(app);
    window.start_database_opening_routine(path);
    yubikey_row(&window.unlock_page().unwrap()).set_selected(1);
    let database = unlock(&window, PASSWORD);
    (window, database)
}

fn new_seed_elsewhere(app: &adw::Application) {
    settings::set_save_automatically(false);
    let key = plug_in();
    let path = scratch("reseed.kdbx");
    yubikey_safe(&path, &["Mail"]);
    let (window, database) = open_with_yubikey(app, &path);
    let theirs = reseeded(&path, "Theirs");
    database.apply(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Mine", "", "").map(drop)
    });
    settle(&database);
    std::fs::write(&path, &theirs).unwrap();

    // Without the key, the file is left as it is.
    key.set_connected(false);
    save(&window, &database);
    respond(&window, "cancel");
    assert_eq!(std::fs::read(&path).unwrap(), theirs);
    // With it, both are kept, under the new seed.
    key.set_connected(true);
    save(&window, &database);
    assert_eq!(yubikey_titles(&path), ["Mail", "Mine", "Theirs"]);
    assert!(!database.session().is_dirty());

    // "Load theirs" also asks the key.
    std::fs::write(&path, reseeded(&path, "Later")).unwrap();
    database.apply(|safe| {
        let root = safe.root_uuid().unwrap();
        safe.add_entry(root, "Given up", "", "").map(drop)
    });
    settle(&database);
    run(database.session().synchronize(true, false, false));
    let status = run(database.session().load_theirs());
    assert_eq!(status, Some(cipher_core::Status::Unchanged));
    settle(&database);
    assert!(has_item(&database, "Later") && !has_item(&database, "Given up"));
}

/// Copies with other seeds are asked about in between, and the answer that
/// opened the safe is still the one it is given again.
fn kept_answer(_app: &adw::Application) {
    let key = plug_in();
    let path = scratch("kept/safe.kdbx");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    yubikey_safe(&path, &["Mail"]);
    std::fs::write(copy_name(&path), reseeded(&path, "Aside")).unwrap();

    let session = SafeSession::new(&path);
    let token = TokenKey::new(yubikeys(), SERIAL, 2, None);
    let opened = Key {
        token: Some(token),
        ..common::key(PASSWORD)
    };
    let info = run(session.unlock(opened, None)).unwrap().unwrap();
    assert!(info.recovered && info.unmerged.is_empty());
    assert_eq!(key.answered(), 2, "one for each seed");
    key.set_fault(Fault::Unsteady);
    let changed = run(session.change_credentials(KeyChanges {
        password: KeyChange::Set("new".to_owned().into()),
        ..Default::default()
    }));
    assert!(matches!(changed, Some(Ok(()))), "{changed:?}");
    let seed = cipher_core::kdf_seed(&std::fs::read(&path).unwrap()).unwrap();
    assert!(open_file(&path, answer_to(&seed, "new", b"")).is_some());
    run(session.lock());
}

// Every key to every other

const CARD: &[u8] = &[7; 256];

/// The parts in the order in which they are joined, computed here.
fn expected(path: &Path, parts: usize) -> Credentials {
    let seed = cipher_core::kdf_seed(&std::fs::read(path).unwrap()).unwrap();
    let password = if parts & 1 != 0 { PASSWORD } else { "" };
    let mut before = Vec::new();
    if parts & 2 != 0 {
        before.extend_from_slice(b"what is in the key file");
    }
    if parts & 4 != 0 {
        before.extend_from_slice(CARD);
    }
    if parts & 8 != 0 {
        answer_to(&seed, password, &before)
    } else if before.is_empty() {
        Credentials::password(password)
    } else {
        Credentials::password(password).with_key(before, KeySource::Fixed)
    }
}

fn parts_of(parts: usize) -> Key {
    let mut key = common::key(if parts & 1 != 0 { PASSWORD } else { "" });
    key.file = (parts & 2 != 0).then(|| b"what is in the key file".to_vec().into());
    key.card = (parts & 4 != 0).then(|| CARD.to_vec().into());
    key.token = (parts & 8 != 0).then(|| TokenKey::new(yubikeys(), SERIAL, 2, None));
    key
}

/// Only what differs is said, so that the rest has to be kept.
fn change_from(from: usize, to: usize) -> KeyChanges {
    fn part<T>(from: bool, to: Option<T>) -> KeyChange<T> {
        match (from, to) {
            (false, Some(new)) => KeyChange::Set(new),
            (true, None) => KeyChange::Remove,
            _ => KeyChange::Keep,
        }
    }
    let key = parts_of(to);
    KeyChanges {
        password: part(from & 1 != 0, key.password.filter(|text| !text.is_empty())),
        file: part(from & 2 != 0, key.file),
        card: part(from & 4 != 0, key.card),
        token: part(from & 8 != 0, key.token),
    }
}

fn every_key(_app: &adw::Application) {
    let sim = plug_in();
    let directory = scratch("every");
    std::fs::create_dir_all(&directory).unwrap();
    let opens = |path: &Path, parts: usize| open_file(path, expected(path, parts)).is_some();
    // 0 is a safe that anyone can open, and there is no way to one.
    for from in 1..16 {
        let made = directory.join(format!("made {from}.kdbx"));
        let session = SafeSession::new(&made);
        run(session.create(parts_of(from))).unwrap().unwrap();
        run(session.edit(|safe| {
            // Quick from here on.
            safe.set_kdf(Kdf::Aes { rounds: 10 }).unwrap();
            let root = safe.root_uuid().unwrap();
            safe.add_entry(root, "Mail", "", "").map(drop).unwrap();
        }));
        run(session.synchronize(false, true, false));
        run(session.lock());
        assert!(opens(&made, from), "{from} created");
        keep(&made, &format!("made {from}.kdbx"));

        for to in 0..16 {
            let path = directory.join("safe.kdbx");
            std::fs::copy(&made, &path).unwrap();
            let session = SafeSession::new(&path);
            sim.set_fault(Fault::None);
            sim.set_connected(true);
            run(session.unlock(parts_of(from), None)).unwrap().unwrap();
            let change = |what: &str, works: bool| {
                let before = std::fs::read(&path).unwrap();
                let result = run(session.change_credentials(change_from(from, to))).unwrap();
                assert_eq!(result.is_ok(), works, "{from} to {to}, {what}: {result:?}");
                if !works {
                    assert_eq!(
                        std::fs::read(&path).unwrap(),
                        before,
                        "{from} to {to}, {what}"
                    );
                }
            };
            if to == 0 {
                change("no key at all", false);
                continue;
            }
            // Only a YubiKey that is new is asked.
            if to & 8 != 0 && from & 8 == 0 {
                sim.set_connected(false);
                change("not plugged in", false);
                sim.set_connected(true);
                for fault in [Fault::Unsteady, Fault::Corrupt] {
                    sim.set_fault(fault);
                    change("a fault", false);
                }
                sim.set_fault(Fault::None);
                sim.unplug_after(1);
                change("pulled after one answer", false);
                sim.set_connected(true);
            }
            set_mode(&directory, 0o500);
            change("unwritable", false);
            set_mode(&directory, 0o700);
            // What is saved after a failure is still under the old key.
            run(session.edit(|safe| {
                let root = safe.root_uuid().unwrap();
                safe.add_entry(root, "After", "", "").map(drop).unwrap();
            }));
            run(session.synchronize(false, true, false));
            assert!(opens(&path, from), "{from} to {to}: the old key");

            change("nothing", true);
            assert!(opens(&path, to), "{from} to {to}: the new key");
            let weaker = (0..16).filter(|&other| other != to);
            for other in weaker {
                assert!(!opens(&path, other), "{from} to {to}: opens with {other}");
            }
            run(session.edit(|safe| {
                let root = safe.root_uuid().unwrap();
                safe.add_entry(root, "Later", "", "").map(drop).unwrap();
            }));
            run(session.synchronize(false, true, false));
            run(session.lock());
            assert!(opens(&path, to), "{from} to {to}: saved again");
            if from == 1 || to == 1 {
                keep(&path, &format!("changed {from} to {to}.kdbx"));
            }
        }
    }
}

// Cards in trouble

fn card_message(window: &Window) -> String {
    let message: adw::AlertDialog = dialog(window);
    message.heading().map(String::from).unwrap_or_default()
}

fn bad_cards(app: &adw::Application) {
    card::close();
    let token = Token::new(&["Alpha", "Twin", "Twin#2"]);
    let file = |name: &str| token.directory.join(name);
    let tries = || std::fs::read(file("tries")).map_or(0, |tries| tries.len());
    let path = scratch("bad-card.kdbx");
    let window = create_page(app, &path);
    let page = window.create_page().unwrap();
    let row = combo(&page, "Smartcard");

    // An empty PIN is no try, and nothing is tried again by itself.
    give_pin(&window, &row, "");
    spin(300);
    assert_eq!(tries(), 0);
    give_pin(&window, &row, "000000");
    spin(1000);
    assert_eq!(tries(), 1, "one PIN, one try");
    give_pin(&window, &row, "000000");
    give_pin(&window, &row, "000000");
    give_pin(&window, &row, PIN);
    wait_until("the explanation", || {
        toasted(
            &window,
            "The smartcard is blocked after too many wrong passphrases",
        )
    });
    std::fs::remove_file(file("tries")).unwrap();
    give_pin(&window, &row, PIN);
    wait_until("the certificates", || choices(&row) == 4);

    // Which of two keys of one name comes first may change.
    row.set_selected(2);
    press_create(&window);
    wait_until("the refusal", || {
        all::<adw::Banner>(&page).iter().any(|banner| {
            banner.title() == "More than one certificate on the smartcard has this name"
        }) || toasted(
            &window,
            "More than one certificate on the smartcard has this name",
        )
    });
    assert!(!path.exists());

    // A card that signs differently each time.
    row.set_selected(1);
    for trouble in ["unsteady", "removed"] {
        std::fs::write(file(trouble), "").unwrap();
        press_create(&window);
        spin(1500);
        assert!(!path.exists(), "{trouble}");
        std::fs::remove_file(file(trouble)).unwrap();
    }

    // Taken out and put back, it wants the PIN again; the page says so.
    give_pin_if_asked(&window, &row);
    wait_until("the certificates", || choices(&row) == 4);
    row.set_selected(1);

    // A module that hangs does not take the page with it.
    pkcs11_provider::set_patience(Some(std::time::Duration::from_millis(500)));
    std::fs::write(file("hang"), "").unwrap();
    press_create(&window);
    wait_until("the page to give up", || {
        button(&page, "C_reate").is_sensitive()
    });
    assert!(!path.exists());
    button_tip(&row, "Refresh Certificate List").emit_clicked();
    assert_eq!(card_message(&window), "No smartcard present");
    respond(&window, "ok");
    std::fs::remove_file(file("hang")).unwrap();
    pkcs11_provider::set_patience(None);
    spin(500);
    card::close();
}

fn give_pin_if_asked(window: &Window, row: &adw::ComboRow) {
    spin(500);
    button_tip(row, "Refresh Certificate List").emit_clicked();
    spin(500);
    if window.visible_dialog().is_some() {
        let question: adw::AlertDialog = dialog(window);
        all::<adw::PasswordEntryRow>(&question)[0].set_text(PIN);
        respond(window, "unlock");
    }
}

/// SoftHSM, an independent token, if `CIPHER_SOFTHSM` names its module and
/// `CIPHER_SOFTHSM_UTIL` its `softhsm2-util`.
fn softhsm(app: &adw::Application) {
    let (Some(module), Some(util)) = (
        std::env::var_os("CIPHER_SOFTHSM"),
        std::env::var_os("CIPHER_SOFTHSM_UTIL"),
    ) else {
        println!("    skipped: CIPHER_SOFTHSM and CIPHER_SOFTHSM_UTIL are not set");
        return;
    };
    card::close();
    let keys = Token::new(&["Alpha", "Bravo", "Other"]);
    let store = scratch("softhsm");
    std::fs::create_dir_all(store.join("tokens")).unwrap();
    let conf = store.join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\n",
            store.join("tokens").display()
        ),
    )
    .unwrap();
    std::env::set_var("SOFTHSM2_CONF", &conf);
    let call = |args: &[&str]| {
        let output = Command::new(&util)
            .arg("--module")
            .arg(&module)
            .args(args)
            .output()
            .expect("softhsm2-util");
        assert!(output.status.success(), "{args:?}: {output:?}");
    };
    let fill = |token: &str, labels: &[&str]| {
        call(&[
            "--init-token",
            "--free",
            "--label",
            token,
            "--pin",
            PIN,
            "--so-pin",
            "87654321",
        ]);
        for (number, label) in labels.iter().enumerate() {
            let file = keys.directory.join(format!("{label}.pem"));
            call(&[
                "--import",
                file.to_str().unwrap(),
                "--token",
                token,
                "--label",
                label,
                "--id",
                &format!("0{}", number + 1),
                "--pin",
                PIN,
            ]);
        }
    };
    fill("Card", &["Alpha", "Bravo"]);
    std::env::set_var(card::MODULE_VARIABLE, &module);

    let path = scratch("softhsm.kdbx");
    let window = create_page(app, &path);
    let row = combo(&window.create_page().unwrap(), "Smartcard");
    give_pin(&window, &row, "000000");
    wait_until("the refusal", || {
        toasted(&window, "Failed to unlock Smartcard")
    });
    give_pin(&window, &row, PIN);
    wait_until("the certificates", || choices(&row) > 1);
    let label = |index: u32| {
        row.set_selected(index);
        row.selected_item()
            .and_downcast::<gtk::StringObject>()
            .unwrap()
            .string()
            .to_string()
    };
    let listed: Vec<String> = (1..choices(&row)).map(label).collect();
    assert_eq!(listed.len(), 2);
    let chosen = listed.last().unwrap().clone();
    press_create(&window);
    open_after_creating(&window);
    let signature = keys.signature(&chosen);
    assert!(open_file(&path, card_credentials(signature.clone())).is_some());
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_none());
    keep(&path, "softhsm.kdbx");

    let row = combo(&window.unlock_page().unwrap(), "Smartcard");
    wait_until("the certificates", || choices(&row) > 1);
    row.set_selected(choices(&row) - 1);
    unlock(&window, PASSWORD);

    // Off and on again.
    apply_change(&window, |dialog| combo(dialog, "Smartcard").set_selected(1));
    assert!(open_file(&path, Credentials::password(PASSWORD)).is_some());
    apply_change(&window, |dialog| {
        let row = combo(dialog, "Smartcard");
        wait_until("the certificates", || choices(&row) > 1);
        row.set_selected(choices(&row) - 1);
    });
    assert!(open_file(&path, card_credentials(signature)).is_some());
    for label in ["Alpha", "Bravo"] {
        assert_eq!(*card::sign(label).unwrap(), keys.signature(label));
    }

    // Two keys of one name: not to be locked with, whichever is first.
    let twin = keys.directory.join("Other.pem");
    let twin = twin.to_str().unwrap();
    call(&[
        "--import", twin, "--token", "Card", "--label", "Alpha", "--id", "03", "--pin", PIN,
    ]);
    card::close();
    card::login(PIN.to_owned().into()).unwrap();
    assert_eq!(card::sign_to_lock("Alpha"), Err(CardError::Ambiguous));

    // With a second token, the first slot counts. That may be the other one,
    // where the key is not found, but nothing else is taken for it.
    card::close();
    fill("Second", &["Other"]);
    card::login(PIN.to_owned().into()).unwrap();
    match card::sign("Bravo") {
        Ok(signature) => assert_eq!(*signature, keys.signature("Bravo")),
        Err(error) => assert_eq!(error, CardError::NoSuchKey),
    }
    for label in &listed {
        keep(
            &keys.directory.join(format!("{label}.pem")),
            &format!("{label}.pem"),
        );
    }
    card::close();
    std::env::remove_var("SOFTHSM2_CONF");
}
