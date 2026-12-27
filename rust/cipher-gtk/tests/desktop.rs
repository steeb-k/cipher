// SPDX-License-Identifier: GPL-3.0-only
//! Quick and fingerprint unlock, suspend and screen lock, the tray and
//! starting at login, against fake services on the private bus. Runs itself
//! under `headless.sh`, with the same rules as `shell.rs`.

mod common;

use std::cell::OnceCell;
use std::process::{Child, Command, ExitCode};
use std::time::Duration;

use adw::prelude::*;
use cipher_gtk::config_manager as settings;
use cipher_gtk::widgets::window::{View, Window};
use cipher_gtk::{autostart, fingerprint, sleep, tray};
use common::fakes::Fakes;
use common::*;
use gtk::{gio, glib};

const TESTS: &[Test] = &[
    ("quick_unlock", quick_unlock),
    ("quick_unlock_keeps_nothing_when_off", quick_off),
    ("quick_unlock_after_the_password_changed", quick_stale),
    (
        "quick_unlock_when_the_key_cannot_be_made",
        quick_without_a_key,
    ),
    ("kept_keys_go", kept_keys_go),
    ("quick_unlock_with_changed_credentials", quick_changed),
    ("quick_unlock_next_to_the_reader", quick_and_finger),
    ("fingerprint_unlocks", finger_match),
    ("fingerprint_forged_directly", finger_forged),
    ("fingerprint_that_comes_too_late", finger_late),
    ("fingerprint_tries_are_per_lock", finger_tries_stay),
    ("fingerprint_three_wrong_fingers", finger_tries),
    ("fingerprint_after_manual_locks", finger_issue_8),
    ("fingerprint_retry_and_disconnect", finger_other_results),
    ("fingerprint_only_in_front", finger_in_front),
    ("fingerprint_service_trouble", finger_trouble),
    ("fingerprint_claimed_already", finger_claimed),
    ("lock_on_suspend", suspend),
    ("suspend_without_a_working_logind", suspend_trouble),
    ("fingerprint_and_suspend", suspend_finger),
    ("suspend_waits_for_the_reader", suspend_slow_reader),
    ("suspend_and_the_inhibitor", suspend_inhibitor),
    ("suspend_with_much_open", suspend_much),
    ("suspend_with_a_hung_save", suspend_hung),
    ("lock_with_the_screen", screen_lock),
    ("screen_lock_while_unlocking", screen_lock_unlocking),
    ("tray_item_and_menu", tray_item),
    ("tray_quit", tray_quit),
    ("tray_quit_loses_nothing", tray_quit_unsaved),
    ("tray_without_a_host", tray_late_host),
    ("autostart_entry", autostart_entry),
    ("autostart_portal", autostart_portal),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

thread_local! {
    static FAKES: OnceCell<std::rc::Rc<Fakes>> = const { OnceCell::new() };
}

/// The fakes, with nothing running and nothing recorded.
fn fakes() -> std::rc::Rc<Fakes> {
    let fakes = FAKES.with(|f| f.get_or_init(|| std::rc::Rc::new(Fakes::start())).clone());
    fakes.reset();
    fakes
}

/// A keyboard, without which no window is active in the headless session.
struct Keyboard(Child);

impl Keyboard {
    fn plug_in(window: &Window) -> Self {
        let child = Command::new("wtype")
            .args(["-k", "Shift_L", "-s", "600000"])
            .spawn()
            .expect("cannot run wtype");
        let keyboard = Self(child);
        wait_until("the window to be active", || window.is_active());
        keyboard
    }
}

impl Drop for Keyboard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const LAST_FOUR: &str = "orse";

fn lock(window: &Window) {
    activate(window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    let safe = window.unlocked_safe().expect("kept");
    wait_until("the worker", || !safe.is_busy());
    spin(150);
}

fn refused(window: &Window) {
    let page = window.unlock_page().expect("no unlock page");
    let unlock = button(&page, "_Unlock");
    wait_until("the refusal", || {
        unlock.is_sensitive() && toasted(window, "Failed to unlock Safe")
    });
}

/// However long a busy machine takes for it.
fn attempt_over(window: &Window) {
    let page = window.unlock_page().expect("no unlock page");
    let unlock = button(&page, "_Unlock");
    wait_until("the end of the attempt", || {
        unlock.is_sensitive() || window.view() == View::UnlockedDatabase
    });
    spin(500);
}

fn unlocked(window: &Window) {
    wait_until("the unlocked safe", || {
        window.view() == View::UnlockedDatabase
    });
    spin(100);
}

fn banner(window: &Window) -> Option<glib::GString> {
    window.unlock_page().and_then(|page| page.banner_text())
}

fn providers_shown(window: &Window) -> bool {
    let page = window.unlock_page().expect("no unlock page");
    all::<adw::PreferencesGroup>(&page)
        .iter()
        .all(|group| group.is_visible())
}

// Quick unlock

fn quick_unlock(app: &adw::Application) {
    settings::set_quick_unlock(true);
    let path = safe_in("quick", one_entry);
    let (window, _) = open(app, &path);

    lock(&window);
    assert_eq!(banner(&window).as_deref(), Some("Quick Unlock active"));
    assert!(!providers_shown(&window));
    try_password(&window, LAST_FOUR);
    unlocked(&window);

    // Once after each lock, and once only.
    lock(&window);
    try_password(&window, "xxxx");
    refused(&window);
    assert_eq!(banner(&window), None);
    assert!(providers_shown(&window), "Python leaves them hidden");
    try_password(&window, LAST_FOUR);
    attempt_over(&window);
    assert_eq!(window.view(), View::UnlockDatabase);
    // Choosing the safe again makes no new attempt.
    window.open_database_in_window(&path);
    spin(200);
    try_password(&window, LAST_FOUR);
    attempt_over(&window);
    assert_eq!(window.view(), View::UnlockDatabase);
    unlock(&window, PASSWORD);

    // The whole password works while quick unlock is offered.
    lock(&window);
    unlock(&window, PASSWORD);
}

fn quick_off(app: &adw::Application) {
    let path = safe_in("quick-off", one_entry);
    let (window, _) = open(app, &path);
    lock(&window);
    assert_eq!(banner(&window), None);
    try_password(&window, LAST_FOUR);
    refused(&window);

    // Switched on while locked, there is nothing kept to use.
    settings::set_quick_unlock(true);
    spin(200);
    assert_eq!(banner(&window), None);
    unlock(&window, PASSWORD);

    // Switched off while locked, what was kept goes, for good.
    lock(&window);
    assert!(banner(&window).is_some());
    settings::set_quick_unlock(false);
    spin(200);
    assert_eq!(banner(&window), None);
    assert!(providers_shown(&window));
    settings::set_quick_unlock(true);
    spin(200);
    assert_eq!(banner(&window), None);
    try_password(&window, LAST_FOUR);
    refused(&window);
}

fn quick_stale(app: &adw::Application) {
    settings::set_quick_unlock(true);
    let path = safe_in("quick-stale", one_entry);
    let (window, _) = open(app, &path);
    lock(&window);
    // Another device gives the safe another password.
    make_safe(&path, "something else", one_entry);
    try_password(&window, LAST_FOUR);
    refused(&window);
    assert_eq!(banner(&window), None);
    unlock(&window, "something else");
}

/// The one attempt ends in an error that has nothing to do with the password.
fn quick_without_a_key(app: &adw::Application) {
    settings::set_quick_unlock(true);
    let path = safe_in("quick-key", one_entry);
    let (window, _) = open(app, &path);
    lock(&window);
    assert!(!providers_shown(&window));
    // It is read until the attempt is under way, and then it cannot be.
    let (key, page) = (scratch("key"), window.unlock_page().unwrap());
    let made = Command::new("mkfifo").arg(&key).status();
    assert!(made.expect("cannot run mkfifo").success());
    page.keyfile().unwrap().select(&key);
    try_password(&window, "xxxx");
    spin(300);
    page.keyfile().unwrap().clear();
    wait_until("the refusal", || button(&page, "_Unlock").is_sensitive());
    assert!(toasted(&window, "Could not load keyfile"));
    // Lets go of the thread that reads it.
    drop(std::fs::File::options().write(true).open(&key).unwrap());
    assert_eq!(banner(&window), None);
    assert!(providers_shown(&window));
    let session = window.unlocked_safe().unwrap().session().unwrap();
    assert!(!session.quick_ready(), "the key is still kept");
}

/// Where the kept key is not needed anymore, it is not there anymore.
fn kept_keys_go(app: &adw::Application) {
    settings::set_quick_unlock(true);
    let path = safe_in("kept", one_entry);
    let other = safe_in("kept-other", one_entry);
    let session = |window: &Window| window.unlocked_safe().unwrap().session().unwrap();

    // Another safe takes the window: the session and its thread end.
    let (window, database) = open(app, &path);
    lock(&window);
    drop(database);
    let first = session(&window).downgrade();
    assert!(first.upgrade().unwrap().quick_ready());
    window.open_database_in_window(&other);
    spin(200);
    // What was kept for the first safe is no use for the second.
    assert_eq!(banner(&window), None);
    try_password(&window, LAST_FOUR);
    refused(&window);
    unlock(&window, PASSWORD);
    wait_until("the first session to end", || first.upgrade().is_none());

    // While the safe is open there is only the key it was opened with.
    assert!(!session(&window).quick_ready());

    // Given up when quitting without saving.
    let second = session(&window);
    second.discard_on_exit();
    run(second.lock());
    assert!(!second.quick_ready());
}

/// With the reader on the key stays after the one attempt, for a finger only.
fn quick_and_finger(app: &adw::Application) {
    let _fakes = fakes();
    settings::set_quick_unlock(true);
    settings::set_fingerprint_quick_unlock(true);
    let path = safe_in("quick-finger", one_entry);
    let (window, _) = open(app, &path);
    let ready = || {
        let session = window.unlocked_safe().unwrap().session().unwrap();
        session.quick_ready()
    };
    lock(&window);
    wait_until("the key to be kept", &ready);
    try_password(&window, "xxxx");
    refused(&window);
    assert!(ready());
    try_password(&window, LAST_FOUR);
    attempt_over(&window);
    assert_eq!(window.view(), View::UnlockDatabase, "a second attempt");
    unlock(&window, PASSWORD);

    // A key that does not open the file is no use for a finger either.
    lock(&window);
    wait_until("the key to be kept", &ready);
    make_safe(&path, "something else", one_entry);
    try_password(&window, LAST_FOUR);
    let page = window.unlock_page().unwrap();
    wait_until("the key to go", || {
        !ready() && button(&page, "_Unlock").is_sensitive()
    });
    unlock(&window, "something else");
}

fn quick_changed(app: &adw::Application) {
    settings::set_quick_unlock(true);
    let path = safe_in("quick-changed", one_entry);
    let (window, database) = open(app, &path);
    let changes = cipher_gtk::safe::KeyChanges {
        password: cipher_gtk::safe::KeyChange::Set(zeroize::Zeroizing::new("a new one".into())),
        ..Default::default()
    };
    run(database.session().change_credentials(changes))
        .expect("an answer")
        .expect("changed");
    lock(&window);
    try_password(&window, LAST_FOUR);
    refused(&window);
    unlock(&window, "a new one");
    lock(&window);
    try_password(&window, " one");
    unlocked(&window);
}

// Fingerprint

/// A locked safe with fingerprint unlock on, in the active window.
fn locked_with_reader(
    app: &adw::Application,
    name: &str,
    fakes: &Fakes,
) -> (Window, Keyboard, std::path::PathBuf) {
    settings::set_fingerprint_quick_unlock(true);
    let path = safe_in(name, one_entry);
    let (window, _) = open(app, &path);
    let keyboard = Keyboard::plug_in(&window);
    // Not before a password has opened the safe.
    assert_eq!(fakes.count("Claim"), 0);
    lock(&window);
    (window, keyboard, path)
}

fn icon_shown(window: &Window) -> bool {
    window.unlock_page().is_some_and(|page| {
        all::<gtk::Image>(&page)
            .iter()
            .any(|image| image.has_css_class("fingerprint-img") && image.is_visible())
    })
}

fn verifying(window: &Window) {
    wait_until("a verification", || {
        fingerprint::is_verifying() && icon_shown(window)
    });
    spin(100);
}

fn released() {
    wait_until("the release", || !fingerprint::is_claimed());
    spin(200);
}

const MAXIMUM: &str = "Maximum tries reached. Please unlock using the password.";
const USE_PASSWORD: &str = "Please unlock using the password.";

fn times(window: &Window, message: &str) -> usize {
    window
        .notifications()
        .iter()
        .filter(|sent| *sent == message)
        .count()
}

fn finger_match(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    let (window, _keyboard, _) = locked_with_reader(app, "finger", &fakes);
    verifying(&window);
    // Another program's result is not ours.
    fakes.emit("forged-match", true);
    spin(600);
    assert_eq!(window.view(), View::UnlockDatabase);
    fakes.finger("verify-match", true);
    unlocked(&window);
    released();
    assert_eq!(
        fakes.calls(),
        [
            "GetDefaultDevice",
            "Claim",
            "VerifyStart",
            "VerifyStop",
            "Release"
        ]
    );
    assert_eq!(
        item(&window.unlocked_database().unwrap(), "Mail").username,
        "me"
    );
}

/// A signal can be sent to one program, past what the bus filters.
fn finger_forged(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    let (window, _keyboard, _) = locked_with_reader(app, "forged", &fakes);
    verifying(&window);
    fakes.emit("forged-match-direct", true);
    spin(800);
    assert_eq!(window.view(), View::UnlockDatabase);
    assert!(fingerprint::is_verifying(), "taken for an answer");
}

fn still_locked(window: &Window, what: &str) {
    spin(2000);
    assert_eq!(window.view(), View::UnlockDatabase, "{what}");
    assert!(window.unlocked_safe().unwrap().is_locked(), "{what}");
}

/// A match counts only while the page asks for one.
fn finger_late(app: &adw::Application) {
    let fakes = fakes();
    for service in ["fprintd", "logind", "screensaver"] {
        fakes.serve(service);
    }
    // Closing is hiding only while there is a tray to come back from.
    fakes.serve("watcher");
    settings::set_run_in_background(true);
    let (window, _keyboard, _) = locked_with_reader(app, "late", &fakes);

    // The reader is let go with the screen, and taken again with it.
    verifying(&window);
    fakes.emit("screensaver", true);
    released();
    fakes.emit("screensaver", false);

    // Between the match and the unlocking.
    verifying(&window);
    fakes.finger("verify-match", true);
    fakes.emit("screensaver", true);
    still_locked(&window, "the screen was locked");
    fakes.emit("screensaver", false);
    verifying(&window);
    fakes.finger("verify-match", true);
    fakes.emit("sleep", true);
    still_locked(&window, "the machine went to sleep");
    fakes.emit("sleep", false);
    verifying(&window);
    fakes.finger("verify-match", true);
    spin(60);
    window.close();
    still_locked(&window, "the window was closed");
    window.present();
    verifying(&window);
    fakes.finger("verify-match", true);
    spin(60);
    settings::set_fingerprint_quick_unlock(false);
    still_locked(&window, "it was switched off");
    settings::set_fingerprint_quick_unlock(true);
    unlock(&window, PASSWORD);
    released();

    // The reader is slow to start, and the user has gone to another window.
    fakes.mode("VerifyStart", "slow");
    let starts = fakes.count("VerifyStart");
    lock(&window);
    wait_until("the start", || fakes.count("VerifyStart") > starts);
    let other = open_window(app);
    wait_until("the other window", || other.is_active());
    fakes.finger("verify-match", true);
    still_locked(&window, "another window was in front");
    other.destroy();
    fakes.mode("VerifyStart", "ok");
    unlock(&window, PASSWORD);
    released();

    // The same, with the screen locked or the machine on its way down.
    for (what, value) in [("screensaver", true), ("sleep", true)] {
        fakes.mode("VerifyStart", "slow");
        let starts = fakes.count("VerifyStart");
        lock(&window);
        wait_until("the start", || fakes.count("VerifyStart") > starts);
        fakes.emit(what, value);
        spin(50);
        fakes.finger("verify-match", true);
        still_locked(&window, what);
        fakes.mode("VerifyStart", "ok");
        fakes.emit(what, !value);
        unlock(&window, PASSWORD);
        released();
    }
}

/// Hiding the window and bringing it back gives no more tries.
fn finger_tries_stay(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    // Closing is hiding only while there is a tray to come back from.
    fakes.serve("watcher");
    settings::set_run_in_background(true);
    let (window, _keyboard, path) = locked_with_reader(app, "tries-stay", &fakes);
    let session = window.unlocked_safe().unwrap().session().unwrap();
    for quick in [false, true] {
        settings::set_quick_unlock(quick);
        let mut claims = 0;
        for attempt in 1..=3 {
            verifying(&window);
            fakes.finger("verify-no-match", true);
            wait_until("the count", || session.wrong_fingers() == attempt);
            window.close();
            released();
            claims = fakes.count("Claim");
            window.present();
            spin(300);
        }
        window.open_database_in_window(&path);
        spin(800);
        assert_eq!(fakes.count("Claim"), claims, "a fourth try");
        // The key stays while there is another way to use it, and no longer.
        assert_eq!(session.quick_ready(), quick);
        settings::set_quick_unlock(false);
        spin(200);
        assert!(!session.quick_ready());
        unlock(&window, PASSWORD);
        lock(&window);
    }
    assert_eq!(times(&window, MAXIMUM), 2);
    verifying(&window);
}

fn finger_tries(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    let (window, _keyboard, _) = locked_with_reader(app, "tries", &fakes);
    for attempt in 1..=3 {
        wait_until("the next claim", || {
            fakes.count("VerifyStart") == attempt && fingerprint::is_verifying()
        });
        spin(100);
        fakes.finger("verify-no-match", true);
    }
    released();
    spin(500);
    assert_eq!(fakes.count("Claim"), 3);
    assert_eq!(fakes.count("Release"), 3);
    assert_eq!(times(&window, MAXIMUM), 1);
    assert_eq!(times(&window, USE_PASSWORD), 0);
    unlock(&window, PASSWORD);
    // Three more after the next lock.
    lock(&window);
    verifying(&window);
    assert_eq!(fakes.count("Claim"), 4);

    // The reader refuses after a wrong finger.
    fakes.mode("Claim", "denied");
    fakes.finger("verify-no-match", true);
    wait_until("the toast", || times(&window, USE_PASSWORD) == 1);
    released();
}

/// Issue #8: locking by hand must not report that all attempts were used.
fn finger_issue_8(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    let (window, _keyboard, _) = locked_with_reader(app, "issue8", &fakes);
    for round in 1..=4 {
        verifying(&window);
        spin(300);
        assert_eq!(fakes.count("Claim"), round);
        assert_eq!(times(&window, MAXIMUM), 0);
        assert_eq!(times(&window, USE_PASSWORD), 0);
        // Unlocked with the password while the reader waits: the interrupted
        // verification reports a wrong finger, which counts for nothing.
        unlock(&window, PASSWORD);
        released();
        assert_eq!(fakes.count("Claim"), round);
        lock(&window);
    }
    verifying(&window);
    assert_eq!(times(&window, MAXIMUM), 0);
}

fn finger_other_results(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    let (window, _keyboard, _) = locked_with_reader(app, "retry", &fakes);
    verifying(&window);
    for result in [
        "verify-retry-scan",
        "verify-swipe-too-short",
        "verify-finger-not-centered",
        "verify-remove-and-retry",
        "something-new",
    ] {
        fakes.finger(result, false);
    }
    spin(300);
    assert!(fingerprint::is_verifying());
    assert_eq!(fakes.count("Claim"), 1);
    fakes.finger("verify-disconnected", true);
    released();
    spin(500);
    assert_eq!(fakes.count("Claim"), 1, "claimed again on its own");
    assert!(!icon_shown(&window));
    assert_eq!(times(&window, MAXIMUM), 0);
    // That was not a wrong finger.
    let session = window.unlocked_safe().unwrap().session().unwrap();
    assert_eq!(session.wrong_fingers(), 0);
    unlock(&window, PASSWORD);

    // A key kept for quick unlock alone does not turn the reader on.
    settings::set_quick_unlock(true);
    settings::set_fingerprint_quick_unlock(false);
    lock(&window);
    spin(800);
    assert!(session.quick_ready());
    assert_eq!(fakes.count("Claim"), 1);
    unlock(&window, PASSWORD);
}

fn finger_in_front(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    let (window, keyboard, _) = locked_with_reader(app, "front", &fakes);
    verifying(&window);
    // Another window takes over.
    let other = open_window(app);
    wait_until("the other window", || other.is_active());
    released();
    assert_eq!(fakes.count("Release"), 1);
    other.destroy();
    verifying(&window);
    // Hidden.
    // Closing is hiding only while there is a tray to come back from.
    fakes.serve("watcher");
    settings::set_run_in_background(true);
    window.close();
    released();
    spin(300);
    assert_eq!(fakes.count("Claim"), 2);
    window.present();
    verifying(&window);
    // Nobody at the keyboard.
    drop(keyboard);
    wait_until("no window active", || !window.is_active());
    released();
    settings::set_fingerprint_quick_unlock(false);
}

fn finger_trouble(app: &adw::Application) {
    let fakes = fakes();
    fingerprint::set_device_timeout(700);
    // No fprintd at all.
    let (window, _keyboard, _) = locked_with_reader(app, "trouble", &fakes);
    spin(800);
    assert!(!icon_shown(&window) && !fingerprint::is_claimed());
    unlock(&window, PASSWORD);

    fakes.serve("fprintd");
    for (method, mode) in [
        ("GetDefaultDevice", "no-device"),
        ("GetDefaultDevice", "garbage"),
        ("Claim", "denied"),
        ("Claim", "garbage"),
        ("VerifyStart", "denied"),
        ("VerifyStart", "garbage"),
    ] {
        fakes.mode(method, mode);
        let claims = fakes.count("GetDefaultDevice");
        lock(&window);
        wait_until("the attempt", || fakes.count("GetDefaultDevice") > claims);
        spin(500);
        assert!(!icon_shown(&window), "{method} {mode}");
        assert!(!fingerprint::is_claimed(), "{method} {mode}");
        assert_eq!(times(&window, MAXIMUM), 0, "{method} {mode}");
        fakes.mode(method, "ok");
        unlock(&window, PASSWORD);
    }

    // A claim that takes too long is taken back.
    fakes.mode("Claim", "hang");
    let releases = fakes.count("Release");
    lock(&window);
    wait_until("the release", || fakes.count("Release") > releases);
    released();
    assert!(!icon_shown(&window));
    fakes.mode("Claim", "ok");
    unlock(&window, PASSWORD);

    // It dies in the middle of a call, and while verifying.
    fakes.mode("VerifyStart", "die-once");
    lock(&window);
    spin(1500);
    assert!(!icon_shown(&window) && !fingerprint::is_claimed());
    unlock(&window, PASSWORD);
    fakes.serve("fprintd");
    lock(&window);
    verifying(&window);
    fakes.stop("fprintd");
    released();
    assert!(!icon_shown(&window));
    unlock(&window, PASSWORD);
    fingerprint::set_device_timeout(15000);
}

fn finger_claimed(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    // Our own claim that was never given back.
    fakes.mode("Claim", "claimed-once");
    let (window, _keyboard, _) = locked_with_reader(app, "claimed", &fakes);
    verifying(&window);
    assert_eq!(
        fakes.calls(),
        [
            "GetDefaultDevice",
            "Claim",
            "Release",
            "Claim",
            "VerifyStart"
        ]
    );
    unlock(&window, PASSWORD);
    released();
    // Someone else's is left alone.
    fakes.mode("Claim", "other-user");
    let releases = fakes.count("Release");
    let claims = fakes.count("Claim");
    lock(&window);
    wait_until("the attempt", || fakes.count("Claim") > claims);
    spin(500);
    assert_eq!(fakes.count("Claim"), claims + 1);
    assert_eq!(fakes.count("Release"), releases);
    assert!(!icon_shown(&window));
}

// Suspend

/// Lock-on-suspend is on by default; the fake logind came after the start.
fn hold_up_suspend(fakes: &Fakes) {
    fakes.serve("logind");
    settings::set_lock_on_suspend(false);
    spin(100);
    settings::set_lock_on_suspend(true);
    wait_until("the inhibitor", || {
        sleep::is_inhibiting() && fakes.inhibitors() == 1
    });
}

fn suspend(app: &adw::Application) {
    let fakes = fakes();
    hold_up_suspend(&fakes);
    assert!(fakes.calls().contains(&"Inhibit sleep delay".to_owned()));
    let path = safe_in("suspend", one_entry);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    let session = database.session();
    drop(session.edit(move |safe| safe.set_name(id, "Unsaved")));

    // Only logind is believed.
    fakes.emit("forged-sleep", true);
    fakes.emit("forged-sleep-direct", true);
    spin(500);
    assert_eq!(window.view(), View::UnlockedDatabase);

    fakes.emit("sleep", true);
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    wait_until("logind to be let go", || fakes.inhibitors() == 0);
    // Written before it was let go.
    assert_eq!(entry_titles(&path), ["Unsaved"]);
    assert!(session.is_locked());

    // Unlocking that runs into the suspend ends locked.
    try_password(&window, PASSWORD);
    spin(2500);
    fakes.emit("sleep", false);
    wait_until("the next inhibitor", || fakes.inhibitors() == 1);
    unlock(&window, PASSWORD);
    try_password_across_suspend(&window, &fakes);

    // Switched off, nothing is held up and nothing locks.
    fakes.emit("sleep", false);
    wait_until("the inhibitor", || fakes.inhibitors() == 1);
    unlock(&window, PASSWORD);
    settings::set_lock_on_suspend(false);
    wait_until("no inhibitor", || fakes.inhibitors() == 0);
    fakes.emit("sleep", true);
    spin(500);
    assert_eq!(window.view(), View::UnlockedDatabase);
    fakes.emit("sleep", false);
}

fn try_password_across_suspend(window: &Window, fakes: &Fakes) {
    lock(window);
    try_password(window, PASSWORD);
    fakes.emit("sleep", true);
    attempt_over(window);
    assert_eq!(window.view(), View::UnlockDatabase, "opened while asleep");
    assert_eq!(
        password_row(window).text(),
        "",
        "the password is still there"
    );
    assert!(window.unlocked_safe().unwrap().is_locked());
}

fn suspend_trouble(app: &adw::Application) {
    let fakes = fakes();
    let path = safe_in("suspend-trouble", one_entry);
    let (window, _) = open(app, &path);
    // No logind: nothing happens, and nothing breaks.
    settings::set_lock_on_suspend(false);
    settings::set_lock_on_suspend(true);
    spin(300);
    assert!(!sleep::is_inhibiting());
    fakes.serve("logind");
    for mode in ["denied", "garbage", "die-once", "ok"] {
        fakes.serve("logind");
        fakes.mode("Inhibit", mode);
        let asked = fakes.count("Inhibit");
        settings::set_lock_on_suspend(false);
        spin(100);
        settings::set_lock_on_suspend(true);
        wait_until("the request", || fakes.count("Inhibit") > asked);
        spin(300);
        assert_eq!(sleep::is_inhibiting(), mode == "ok", "{mode}");
        if mode == "die-once" {
            continue;
        }
        fakes.emit("sleep", true);
        wait_until("the lock", || window.view() == View::UnlockDatabase);
        fakes.emit("sleep", false);
        spin(300);
        unlock(&window, PASSWORD);
    }
}

fn suspend_finger(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    fakes.serve("logind");
    settings::set_lock_on_suspend(false);
    let (window, _keyboard, _) = locked_with_reader(app, "sleeping-finger", &fakes);
    verifying(&window);
    // Held for the reader, though locking on suspend is off.
    wait_until("the inhibitor", || fakes.inhibitors() == 1);
    fakes.emit("sleep", true);
    released();
    wait_until("logind to be let go", || fakes.inhibitors() == 0);
    assert_eq!(fakes.count("Release"), 1);
    assert_eq!(times(&window, MAXIMUM), 0);
    fakes.emit("sleep", false);
    verifying(&window);
    wait_until("the inhibitor", || fakes.inhibitors() == 1);
    unlock(&window, PASSWORD);
    wait_until("no inhibitor", || fakes.inhibitors() == 0);
}

/// It is held while awake, and never once the safes are dealt with.
fn suspend_inhibitor(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    fakes.serve("logind");
    // What is held since the test before is of a logind that is gone.
    settings::set_lock_on_suspend(false);
    wait_until("nothing to be held", || !sleep::is_inhibiting());
    settings::set_lock_on_suspend(true);
    let (window, _keyboard, _) = locked_with_reader(app, "inhibitor", &fakes);
    verifying(&window);
    wait_until("the inhibitor", || fakes.inhibitors() == 1);
    // Awake again before the reader is back: held for the next time.
    fakes.mode("Release", "slow");
    let releases = fakes.count("Release");
    fakes.emit("sleep", true);
    wait_until("the release", || fakes.count("Release") > releases);
    fakes.emit("sleep", false);
    spin(1500);
    assert_eq!(fakes.inhibitors(), 1, "let go while awake");
    fakes.mode("Release", "ok");

    // Granted only when the machine is on its way down.
    settings::set_fingerprint_quick_unlock(false);
    settings::set_lock_on_suspend(false);
    wait_until("nothing to be held", || fakes.inhibitors() == 0);
    fakes.mode("Inhibit", "slow");
    let asked = fakes.count("Inhibit");
    settings::set_lock_on_suspend(true);
    wait_until("the request", || fakes.count("Inhibit") > asked);
    fakes.emit("sleep", true);
    spin(1500);
    assert_eq!(fakes.inhibitors(), 0, "the suspend is held up");
    fakes.mode("Inhibit", "ok");
    fakes.emit("sleep", false);
    wait_until("the inhibitor again", || fakes.inhibitors() == 1);
}

/// Until fprintd has closed the device the machine may not go down.
fn suspend_slow_reader(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("fprintd");
    fakes.serve("logind");
    settings::set_lock_on_suspend(false);
    let (window, _keyboard, _) = locked_with_reader(app, "slow-reader", &fakes);
    verifying(&window);
    wait_until("the inhibitor", || fakes.inhibitors() == 1);
    fakes.mode("Release", "slow");
    fakes.emit("sleep", true);
    wait_until("the release", || fakes.count("Release") == 1);
    spin(300);
    assert_eq!(fakes.inhibitors(), 1, "let go while the device was open");
    wait_until("logind to be let go", || fakes.inhibitors() == 0);
    fakes.mode("Release", "ok");
    fakes.emit("sleep", false);
}

fn rename_unsaved(database: &cipher_gtk::unlocked_database::UnlockedDatabase, title: &'static str) {
    let id = item(database, "Mail").id;
    drop(
        database
            .session()
            .edit(move |safe| safe.set_name(id, title)),
    );
}

/// Two safes with changes, dialogs over both.
fn suspend_much(app: &adw::Application) {
    let fakes = fakes();
    hold_up_suspend(&fakes);
    let paths = [safe_in("much-1", one_entry), safe_in("much-2", one_entry)];
    let opened = paths.clone().map(|path| open(app, &path));
    for (window, database) in &opened {
        rename_unsaved(database, "Kept");
        settle(database);
        activate(window, "win.db.settings");
        activate(window, "win.about");
    }
    fakes.emit("sleep", true);
    wait_until("logind to be let go", || fakes.inhibitors() == 0);
    for path in &paths {
        assert_eq!(entry_titles(path), ["Kept"]);
    }
    for (window, _) in &opened {
        assert_eq!(window.view(), View::UnlockDatabase);
        assert!(window.visible_dialog().is_none());
        assert!(window.unlocked_safe().unwrap().is_locked());
    }
    fakes.emit("sleep", false);
}

/// logind waits five seconds at most, so holding on for longer is no use.
fn suspend_hung(app: &adw::Application) {
    let fakes = fakes();
    hold_up_suspend(&fakes);
    let path = safe_in("hung", one_entry);
    let (window, database) = open(app, &path);
    let hung = database
        .session()
        .edit(|_| std::thread::sleep(Duration::from_secs(7)));
    rename_unsaved(&database, "Late");
    let start = std::time::Instant::now();
    fakes.emit("sleep", true);
    wait_until("logind to be let go", || fakes.inhibitors() == 0);
    let waited = start.elapsed();
    assert!(
        waited > Duration::from_secs(3) && waited < Duration::from_millis(4900),
        "{waited:?}"
    );
    assert_eq!(window.view(), View::UnlockDatabase);
    fakes.emit("sleep", false);
    run(hung);
    // Late, but not lost.
    let session = database.session();
    wait_until("the worker", || !session.is_busy());
    assert_eq!(entry_titles(&path), ["Late"]);
}

/// A safe that is being opened when the screen is locked does not end up open
/// behind it, and what was typed does not wait for the next person.
fn screen_lock_unlocking(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("screensaver");
    let path = safe_in("screen-unlocking", one_entry);
    let (window, _) = open(app, &path);
    lock(&window);
    try_password(&window, PASSWORD);
    fakes.emit("screensaver", true);
    attempt_over(&window);
    still_locked(&window, "opened behind the lock screen");
    assert_eq!(password_row(&window).text(), "");
    fakes.emit("screensaver", false);
    // Not if the user does not want safes locked with the screen.
    settings::set_lock_on_session_lock(false);
    try_password(&window, PASSWORD);
    fakes.emit("screensaver", true);
    unlocked(&window);
    fakes.emit("screensaver", false);
}

fn screen_lock(app: &adw::Application) {
    let fakes = fakes();
    let path = safe_in("screen", one_entry);
    let (window, _) = open(app, &path);
    for saver in ["screensaver", "gnome-screensaver"] {
        fakes.serve(saver);
        fakes.emit("screensaver", true);
        wait_until("the lock", || window.view() == View::UnlockDatabase);
        assert!(sleep::is_screen_locked());
        fakes.emit("screensaver", false);
        spin(200);
        assert!(!sleep::is_screen_locked());
        unlock(&window, PASSWORD);
        fakes.stop(saver);
    }
    fakes.serve("gnome-screensaver");
    settings::set_lock_on_session_lock(false);
    fakes.emit("screensaver", true);
    spin(500);
    assert_eq!(window.view(), View::UnlockedDatabase);
    fakes.emit("screensaver", false);
}

// Tray

/// A call to the application's own item, which answers on the main loop.
fn item_call(
    path: &str,
    interface: &str,
    method: &str,
    parameters: Option<glib::Variant>,
) -> Result<glib::Variant, glib::Error> {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).expect("no bus");
    let name = bus.unique_name().expect("a name").to_string();
    run(bus.call_future(
        Some(&name),
        path,
        interface,
        method,
        parameters.as_ref(),
        None,
        gio::DBusCallFlags::NONE,
        5000,
    ))
}

fn run<T: 'static>(future: impl std::future::Future<Output = T> + 'static) -> T {
    let result = std::rc::Rc::new(std::cell::RefCell::new(None));
    let slot = result.clone();
    glib::spawn_future_local(async move {
        let value = future.await;
        slot.replace(Some(value));
    });
    wait_until("the answer", || result.borrow().is_some());
    let value = result.borrow_mut().take();
    value.expect("an answer")
}

fn property(name: &str) -> glib::Variant {
    item_call(
        tray::ITEM_PATH,
        "org.freedesktop.DBus.Properties",
        "Get",
        Some((tray::ITEM_INTERFACE, name).to_variant()),
    )
    .expect(name)
    .child_value(0)
    .as_variant()
    .expect("a variant")
}

fn icon() -> String {
    property("IconName").get().expect("a string")
}

fn click(id: i32) {
    let data = 0i32.to_variant();
    item_call(
        tray::MENU_PATH,
        tray::MENU_INTERFACE,
        "Event",
        Some((id, "clicked", data, 0u32).to_variant()),
    )
    .expect("Event");
}

const SHOW: i32 = 1;
const QUIT: i32 = 3;

fn registrations(fakes: &Fakes) -> usize {
    fakes.count("RegisterStatusNotifierItem")
}

fn tray_item(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("watcher");
    // On by default: off first, to see it come.
    settings::set_run_in_background(false);
    wait_until("no tray", || !tray::is_published());
    settings::set_run_in_background(true);
    wait_until("the registration", || registrations(&fakes) == 1);
    assert!(tray::is_published());

    let path = safe_in("tray", one_entry);
    assert!(icon().ends_with("-tray-locked"), "{}", icon());
    let (window, _) = open(app, &path);
    assert!(icon().ends_with("-tray-pink"), "{}", icon());
    settings::settings()
        .set_string("icon-color", "blue")
        .unwrap();
    spin(100);
    assert!(icon().ends_with("-tray-blue"), "{}", icon());

    let pixmap: Vec<(i32, i32, Vec<u8>)> = property("IconPixmap").get().expect("pixels");
    let (width, height, pixels) = &pixmap[0];
    assert_eq!((*width, *height, pixels.len()), (64, 64, 64 * 64 * 4));
    assert!(pixels.chunks(4).any(|p| p[0] == 255), "all transparent");
    assert_eq!(property("Category").str(), Some("ApplicationStatus"));
    assert_eq!(property("ItemIsMenu").get(), Some(false));
    assert_eq!(property("Menu").str(), Some(tray::MENU_PATH));

    let layout = item_call(
        tray::MENU_PATH,
        tray::MENU_INTERFACE,
        "GetLayout",
        Some((0i32, -1i32, Vec::<String>::new()).to_variant()),
    )
    .expect("GetLayout");
    let printed = layout.print(false);
    assert!(
        printed.contains("Show Window") && printed.contains("Quit"),
        "{printed}"
    );
    item_call(
        tray::MENU_PATH,
        tray::MENU_INTERFACE,
        "GetGroupProperties",
        Some((Vec::<i32>::new(), Vec::<String>::new()).to_variant()),
    )
    .expect("GetGroupProperties");

    // Closing hides; the menu and a click bring the window back.
    window.close();
    spin(200);
    assert!(!window.is_visible());
    click(SHOW);
    wait_until("the window", || window.is_visible());
    window.close();
    spin(200);
    item_call(
        tray::ITEM_PATH,
        tray::ITEM_INTERFACE,
        "Activate",
        Some((0i32, 0i32).to_variant()),
    )
    .expect("Activate");
    wait_until("the window", || window.is_visible());

    lock(&window);
    assert!(icon().ends_with("-tray-locked"), "{}", icon());

    settings::set_run_in_background(false);
    spin(200);
    assert!(!tray::is_published());
    assert!(item_call(
        tray::ITEM_PATH,
        "org.freedesktop.DBus.Properties",
        "Get",
        Some((tray::ITEM_INTERFACE, "Id").to_variant()),
    )
    .is_err());
}

fn windows(app: &adw::Application) -> usize {
    cipher_gtk::application::windows(app).len()
}

fn tray_quit(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("watcher");
    settings::set_window_size(720, 520);
    settings::set_run_in_background(true);

    // Issue #4: started minimized, the window was never shown.
    settings::set_start_minimized(true);
    app.activate();
    spin(300);
    assert_eq!(windows(app), 1);
    assert!(!cipher_gtk::application::windows(app)[0].is_visible());
    click(QUIT);
    wait_until("no window", || windows(app) == 0);
    // Issue #5.
    assert_eq!(settings::get_window_size(), (720, 520));

    // Issue #7: two dialogs open.
    let window = open_window(app);
    activate(&window, "win.settings");
    app.activate_action("password_generator", None);
    spin(300);
    click(QUIT);
    wait_until("no window", || windows(app) == 0);

    // Hidden, after unlocking by itself.
    settings::set_minimize_after_unlock(true);
    let path = safe_in("tray-quit", one_entry);
    let window = open_window(app);
    window.start_database_opening_routine(&path);
    try_password(&window, PASSWORD);
    wait_until("hidden", || {
        window.view() == View::UnlockedDatabase && !window.is_visible()
    });
    let size = settings::get_window_size();
    assert!(size.0 > 0 && size.1 > 0);
    click(QUIT);
    wait_until("no window", || windows(app) == 0);
    assert_eq!(settings::get_window_size(), size);

    // Hidden with changes and no saving by itself: asked where it can be seen.
    settings::set_save_automatically(false);
    settings::set_minimize_after_unlock(false);
    let (window, database) = open(app, &path);
    let id = item(&database, "Mail").id;
    drop(
        database
            .session()
            .edit(move |safe| safe.set_name(id, "Kept")),
    );
    settle(&database);
    window.close();
    spin(200);
    assert!(!window.is_visible());
    click(QUIT);
    wait_until("the question", || {
        window.is_visible() && window.visible_dialog().is_some()
    });
    respond(&window, "save");
    wait_until("no window", || windows(app) == 0);
    assert_eq!(entry_titles(&path), ["Kept"]);
}

/// Hidden windows with something to lose, and nobody watching.
fn tray_quit_unsaved(app: &adw::Application) {
    let fakes = fakes();
    fakes.serve("watcher");
    settings::set_run_in_background(true);
    settings::set_save_automatically(true);
    let (first, second) = (
        safe_in("tray-unsaved-1", one_entry),
        safe_in("tray-unsaved-2", one_entry),
    );
    let (one, database) = open(app, &first);
    let (two, other) = open(app, &second);
    let directory = second.parent().unwrap().to_owned();
    rename_unsaved(&database, "One");
    set_mode(&directory, 0o500);
    rename_unsaved(&other, "Two");
    settle(&other);
    one.close();
    two.close();
    spin(200);
    assert!(!one.is_visible() && !two.is_visible());
    click(QUIT);
    // One is written and gone. The other cannot be, and says so.
    wait_until("the question", || {
        two.is_visible() && two.visible_dialog().is_some()
    });
    wait_until("the first window to go", || windows(app) == 1);
    assert_eq!(entry_titles(&first), ["One"]);
    assert!(other.session().is_dirty());
    respond(&two, "cancel");

    // The same once it is locked and holds the change.
    activate(&two, "win.db.lock");
    wait_until("the lock", || two.view() == View::UnlockDatabase);
    wait_until("the worker", || !other.session().is_busy());
    assert!(other.session().is_dirty());
    two.close();
    spin(200);
    assert!(!two.is_visible());
    click(QUIT);
    wait_until("the question", || {
        two.is_visible() && two.visible_dialog().is_some()
    });
    respond(&two, "cancel");
    set_mode(&directory, 0o700);
    unlock(&two, PASSWORD);
    wait_until("the save", || !other.session().is_dirty());
    two.close();
    click(QUIT);
    wait_until("no window", || windows(app) == 0);
    assert_eq!(entry_titles(&second), ["Two"]);
}

fn tray_late_host(_app: &adw::Application) {
    let fakes = fakes();
    settings::set_run_in_background(true);
    spin(300);
    assert!(tray::is_published());
    // Nothing to hide to; see `firsthand.rs`.
    assert!(!tray::can_hide());
    // A panel that comes later, or again.
    fakes.serve("watcher");
    wait_until("the registration", || registrations(&fakes) == 1);
    fakes.stop("watcher");
    fakes.serve("watcher");
    wait_until("the second", || registrations(&fakes) == 2);
    fakes.mode("RegisterStatusNotifierItem", "denied");
    fakes.stop("watcher");
    fakes.serve("watcher");
    wait_until("the third", || registrations(&fakes) == 3);
    assert!(tray::is_published());
}

// Autostart

fn autostart_entry(_app: &adw::Application) {
    let path = autostart::entry_path();
    assert!(
        path.starts_with(scratch("config")),
        "not in the scratch directory: {}",
        path.display()
    );
    assert!(!path.exists());
    settings::set_autostart(true);
    wait_until("the entry", || path.exists());
    let entry = std::fs::read_to_string(&path).unwrap();
    let executable = std::env::current_exe().unwrap();
    assert!(
        entry.starts_with("[Desktop Entry]\n")
            && entry.contains(&format!("\nExec={}\n", executable.display())),
        "{entry}"
    );
    settings::set_autostart(false);
    wait_until("it to be gone", || !path.exists());

    // What cannot be written is not worth failing over.
    let directory = path.parent().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::write(directory, b"a file").unwrap();
    settings::set_autostart(true);
    spin(300);
    std::fs::remove_file(directory).unwrap();
}

fn autostart_portal(_app: &adw::Application) {
    let fakes = fakes();
    autostart::set_flatpak(true);
    fakes.serve("portal");
    settings::set_autostart(true);
    wait_until("the request", || fakes.count("RequestBackground") == 1);
    assert_eq!(
        fakes.calls()[0],
        "RequestBackground autostart=True commandline=cipher"
    );
    spin(300);
    assert!(settings::get_autostart());
    assert!(!autostart::entry_path().exists());
    settings::set_autostart(false);
    wait_until("the removal", || fakes.count("RequestBackground") == 2);
    spin(300);

    // Said no.
    fakes.mode("RequestBackground", "cancel");
    settings::set_autostart(true);
    wait_until("the refusal", || !settings::get_autostart());
    for mode in ["denied", "die-once"] {
        spin(300);
        fakes.serve("portal");
        fakes.mode("RequestBackground", mode);
        settings::set_autostart(true);
        wait_until("the failure", || !settings::get_autostart());
    }
    // No portal at all.
    fakes.stop("portal");
    settings::settings()
        .set_boolean("autostart", false)
        .unwrap();
    spin(200);
    // Right after a login it may only be late, which changes no setting.
    autostart::set_flatpak(false);
    settings::set_autostart(true);
    spin(200);
    autostart::set_flatpak(true);
    autostart::apply_at_startup();
    spin(800);
    assert!(settings::get_autostart(), "switched off by a late portal");
    settings::set_autostart(false);
    spin(200);
    settings::set_autostart(true);
    wait_until("the failure", || !settings::get_autostart());
    autostart::set_flatpak(false);
    spin(Duration::from_millis(100).as_millis() as u64);
}
