// SPDX-License-Identifier: GPL-3.0-only
//! The safe's file was given another password elsewhere, and somebody says what
//! it is: when that is taken for this safe, and what stays when it is not.

mod session_support;
mod support;

use std::path::Path;

use cipher_core::{
    Credentials, KeySource, OpenError, ProblemKind, Safe, Session, Status, Storage as _,
    ANOTHER_SAFE,
};
use session_support::*;
use support::*;

fn password(text: &str) -> Credentials {
    Credentials::password(text)
}

fn add_to(safe: &mut Safe, title: &str) {
    let root = root(safe);
    safe.add_entry(root, title, "u", "p").unwrap();
}

fn rekey(path: &Path, new: &str, change: impl FnOnce(&mut Safe)) {
    let mut safe = on_disk(path);
    safe.set_credentials(password(new)).unwrap();
    change(&mut safe);
    write_safe(path, &mut safe);
}

/// Two safes made from the stock file, as the Python application makes them, so
/// that they share the root group (issue #20).
fn from_one_stock(dir: &Directory) -> (std::path::PathBuf, std::path::PathBuf) {
    let stock = include_bytes!("data/stock-database.kdbx");
    let mut safe = Safe::open(stock, password("liufhre86ewoiwejmrcu8owe")).unwrap();
    safe.set_credentials(credentials()).unwrap();
    let (ours, other) = (dir.path("safe.kdbx"), dir.path("other.kdbx"));
    write_safe(&ours, &mut safe);
    write_safe(&other, &mut safe);
    (ours, other)
}

fn fill(path: &Path, title: &str) {
    let mut safe = on_disk(path);
    add_to(&mut safe, title);
    write_safe(path, &mut safe);
}

fn unmergeable(status: &Status) -> bool {
    matches!(status, Status::Failed(problem)
        if problem.kind == ProblemKind::Unmergeable(ANOTHER_SAFE.to_owned()))
}

/// Its password opens it, but that does not make it this safe.
#[test]
fn another_safe_does_not_take_over_with_its_password() {
    for theirs in [Some("not ours"), None] {
        let dir = Directory::new("rekeyedother");
        let (path, other) = from_one_stock(&dir);
        fill(&path, "ours");
        if let Some(title) = theirs {
            fill(&other, title);
        }
        rekey(&other, "theirs", |_| {});
        let mut s = session(&path);
        add(&mut s, "unsaved");
        std::fs::copy(&other, &path).unwrap();
        let file = std::fs::read(&path).unwrap();
        assert!(matches!(s.save().status, Status::Failed(_)));

        let report = s.reopen_with(password("theirs")).unwrap();
        assert!(unmergeable(&report.status), "{:?}", report.status);
        assert_eq!(session_titles(&s), ["ours", "unsaved"]);
        assert!(s.is_dirty());
        assert!(matches!(s.save().status, Status::Failed(_)));
        assert_eq!(std::fs::read(&path).unwrap(), file, "left alone");
        // What was set aside opens with the password that the user knows.
        let names = recoveries(&s);
        assert_eq!(names.len(), 1);
        let copy = s.storage().read_copy(&names[0]).unwrap();
        assert_eq!(titles(&open(&copy)), ["ours", "unsaved"]);
        // And the safe goes on under its own.
        assert_eq!(s.overwrite().status, Status::Written);
        assert_eq!(titles(&on_disk(&path)), ["ours", "unsaved"]);
    }
}

/// The same with the password in common, where nobody is asked anything.
#[test]
fn another_safe_with_the_same_password_is_not_mixed_in() {
    let dir = Directory::new("samepassword");
    let (path, other) = from_one_stock(&dir);
    fill(&path, "ours");
    fill(&other, "not ours");
    let mut s = session(&path);
    std::fs::copy(&other, &path).unwrap();
    let file = std::fs::read(&path).unwrap();
    assert!(unmergeable(&s.poll().status));
    assert_eq!(session_titles(&s), ["ours"]);
    add(&mut s, "more");
    assert!(unmergeable(&s.save().status));
    assert_eq!(std::fs::read(&path).unwrap(), file);
}

/// A new safe that another device filled and gave a new password: there is
/// nothing here that could be mixed into it.
#[test]
fn an_empty_safe_takes_what_is_there() {
    let dir = Directory::new("rekeyedempty");
    let path = dir.path("safe.kdbx");
    create(&path, &[]);
    let mut s = session(&path);
    rekey(&path, "new", |safe| add_to(safe, "phone"));
    s.reopen_with(password("new")).unwrap();
    assert_eq!(session_titles(&s), ["phone"]);
    assert!(!s.is_dirty());
}

#[test]
fn wrong_passwords_change_nothing() {
    let dir = Directory::new("rekeyedwrong");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    rekey(&path, "new", |safe| add_to(safe, "phone"));
    let file = std::fs::read(&path).unwrap();
    assert!(matches!(s.save().status, Status::Failed(_)));
    let (problem, names, revision) = (s.problem().cloned(), dir.names(), s.revision());
    for wrong in ["", "New", PASSWORD, "new "] {
        let result = s.reopen_with(password(wrong));
        assert_eq!(result.unwrap_err(), OpenError::WrongCredentials, "{wrong}");
    }
    assert_eq!(s.problem().cloned(), problem);
    assert_eq!((dir.names(), s.revision()), (names, revision));
    assert_eq!(session_titles(&s), ["a", "mine"]);
    assert_eq!(std::fs::read(&path).unwrap(), file);
}

/// Edits and deletions on both sides, and nothing is written under the old
/// password anymore.
#[test]
fn both_sides_are_kept_under_the_new_password() {
    let dir = Directory::new("rekeyedboth");
    let path = dir.path("safe.kdbx");
    create(&path, &["a", "gone here", "gone there"]);
    let mut s = session(&path);
    s.edit(|safe| {
        let id = entry(safe, "gone here");
        safe.delete(id).unwrap();
        add_to(safe, "mine");
    });
    rekey(&path, "new", |safe| {
        let id = entry(safe, "gone there");
        safe.delete(id).unwrap();
        add_to(safe, "phone");
    });
    assert!(matches!(s.save().status, Status::Failed(_)));
    s.reopen_with(password("new")).unwrap();
    assert!(s.is_dirty() && s.problem().is_none());

    // A save that fails now sets aside under the new one.
    set_mode(&dir.0, 0o500);
    let status = s.save().status;
    set_mode(&dir.0, 0o700);
    assert!(matches!(status, Status::Failed(_)));
    save_ok(&mut s);
    add(&mut s, "later");
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(s.save().status, Status::Failed(_)));
    for name in recoveries(&s) {
        let copy = s.storage().read_copy(&name).unwrap();
        assert!(Safe::open(&copy, password("new")).is_ok(), "{name}");
    }
    assert_eq!(s.overwrite().status, Status::Written);
    let file = std::fs::read(&path).unwrap();
    assert!(Safe::open(&file, credentials()).is_err());
    let safe = Safe::open(&file, password("new")).unwrap();
    assert_eq!(titles(&safe), ["a", "later", "mine", "phone"]);

    s.lock();
    assert!(s.unlock(credentials()).is_err(), "not with the old one");
    s.unlock(password("new")).unwrap();
}

fn hardware(text: &str, seed: &[u8]) -> Credentials {
    password(text).with_key([seed, b"secret"].concat(), KeySource::ChallengeResponse)
}

/// Another program gave it a new seed and a new password at once. The answer
/// to the seed alone does not open it.
#[test]
fn a_new_seed_and_a_new_password_at_once() {
    let dir = Directory::new("rekeyedseed");
    let path = dir.path("safe.kdbx");
    let mut safe = new_safe();
    let seed = safe.kdf_seed().unwrap();
    safe.set_credentials(hardware(PASSWORD, &seed)).unwrap();
    add_to(&mut safe, "a");
    write_safe(&path, &mut safe);
    let (mut s, _) = Session::open(Faulty::new(&path), hardware(PASSWORD, &seed)).unwrap();
    s.edit(|safe| add_to(safe, "mine")).unwrap();

    safe.set_credentials(credentials()).unwrap();
    let new_seed = safe.kdf_seed().unwrap();
    assert_ne!(seed, new_seed);
    safe.set_credentials(hardware("new", &new_seed)).unwrap();
    add_to(&mut safe, "theirs");
    write_safe(&path, &mut safe);

    assert!(matches!(s.save().status, Status::Failed(p) if p.kind == ProblemKind::SeedChanged));
    let asked = s.file_kdf_seed().unwrap();
    assert_eq!(
        s.reopen_with(hardware(PASSWORD, &asked)).unwrap_err(),
        OpenError::WrongCredentials
    );
    s.reopen_with(hardware("new", &asked)).unwrap();
    save_ok(&mut s);
    let file = std::fs::read(&path).unwrap();
    assert_eq!(cipher_core::kdf_seed(&file).unwrap(), new_seed);
    let safe = Safe::open(&file, hardware("new", &new_seed)).unwrap();
    assert_eq!(titles(&safe), ["a", "mine", "theirs"]);
}

/// A new safe opened on two devices, each of which adds its first entry.
#[test]
fn the_first_entries_of_two_devices_are_merged() {
    for new_password in [false, true] {
        let dir = Directory::new("rekeyedfirst");
        let (path, _) = from_one_stock(&dir);
        let mut s = session(&path);
        add(&mut s, "mine");
        if new_password {
            rekey(&path, "new", |safe| add_to(safe, "phone"));
            s.reopen_with(password("new")).unwrap();
        } else {
            fill(&path, "phone");
        }
        save_ok(&mut s);
        assert_eq!(session_titles(&s), ["mine", "phone"]);
    }
}

/// The root groups that count as shared are those of the files that were
/// shipped.
#[test]
fn a_root_group_of_its_own_is_proof_enough() {
    let dir = Directory::new("ownroot");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    // A program that records no deletions replaced everything in it.
    let mut theirs = on_disk(&path);
    let id = entry(&theirs, "a");
    theirs.discard(id).unwrap();
    add_to(&mut theirs, "b");
    write_safe(&path, &mut theirs);
    s.poll();
    assert_eq!(session_titles(&s), ["a", "b"]);
}
