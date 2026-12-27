// SPDX-License-Identifier: GPL-3.0-only
//! Ways a session could once lose something, or lock its user out.

mod session_support;
mod support;

use std::path::Path;

use cipher_core::{
    ChangeError, CopyKind, CreateError, Credentials, Error, ExitOutcome, FileStorage, KdfSeed,
    KeySource, OpenError, OuterCipher, ProblemKind, Safe, Session, Status, Storage,
};
use session_support::*;
use support::*;

fn elsewhere(path: &Path, change: impl FnOnce(&mut Safe)) {
    let mut safe = on_disk(path);
    change(&mut safe);
    write_safe(path, &mut safe);
}

fn add_to(safe: &mut Safe, title: &str) {
    let root = root(safe);
    safe.add_entry(root, title, "user", "first").unwrap();
}

fn problem(status: &Status) -> &cipher_core::Problem {
    match status {
        Status::Failed(problem) => problem,
        other => panic!("expected a problem, got {other:?}"),
    }
}

fn set(session: &TestSession, change: impl FnOnce(&mut Faults)) {
    change(&mut session.storage().faults.lock().unwrap());
}

fn setup(name: &str) -> (Directory, std::path::PathBuf, TestSession) {
    let dir = Directory::new(name);
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let session = session(&path);
    (dir, path, session)
}

/// The damaged file counted as the safe's own after an overwrite that failed,
/// so that the recovery copy went and memory was forgotten.
#[test]
fn an_overwrite_that_fails_gives_nothing_up() {
    let (_dir, path, mut s) = setup("overwritefails");
    std::fs::write(&path, b"garbage").unwrap();
    s.poll();
    assert_eq!(recoveries(&s).len(), 1);
    set(&s, |f| f.fail_replace = true);
    assert!(matches!(s.overwrite().status, Status::Failed(_)));
    assert!(s.is_dirty());
    set(&s, |f| f.fail_replace = false);
    // Nor does a save that nobody asked to overwrite anything.
    assert!(matches!(
        problem(&s.save().status).kind,
        ProblemKind::Unreadable(_)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), b"garbage");
    let name = recoveries(&s).remove(0);
    assert_eq!(s.lock(), Some(ExitOutcome::SetAside(name.clone())));
    let copy = s.storage().read_copy(&name).unwrap();
    assert_eq!(titles(&open(&copy)), ["a"]);
}

#[test]
fn a_failed_overwrite_does_not_let_a_save_create_the_file() {
    let (_dir, path, mut s) = setup("overwritemissing");
    std::fs::remove_file(&path).unwrap();
    set(&s, |f| f.fail_replace = true);
    s.overwrite();
    set(&s, |f| f.fail_replace = false);
    assert_eq!(problem(&s.save().status).kind, ProblemKind::Missing);
    assert!(!path.exists());
    assert_eq!(s.overwrite().status, Status::Written);
}

/// Another session had merged the copy when it held less, and removed it.
#[test]
fn a_recovery_copy_with_more_in_it_is_not_removed() {
    let (_dir, path, mut a) = setup("grown");
    add(&mut a, "one");
    set(&a, |f| f.fail_replace = true);
    a.save();
    let (mut b, unlocked) = Session::open(Faulty::new(&path), credentials()).unwrap();
    assert_eq!(unlocked.recovered.len(), 1);
    add(&mut a, "two");
    assert!(matches!(a.lock(), Some(ExitOutcome::SetAside(_))));
    save_ok(&mut b);
    let (mut s, _) = Session::open(Faulty::new(&path), credentials()).unwrap();
    assert_eq!(session_titles(&s), ["a", "one", "two"]);
    save_ok(&mut s);
    assert!(recoveries(&s).is_empty());
}

/// What was saved here and then replaced by a file with another password was
/// forgotten as "clean".
#[test]
fn what_was_saved_and_then_replaced_is_set_aside() {
    let (_dir, path, mut s) = setup("replaced");
    let old = std::fs::read(&path).unwrap();
    add(&mut s, "mine");
    save_ok(&mut s);
    std::fs::write(&path, old).unwrap();
    elsewhere(&path, |safe| {
        safe.set_credentials(Credentials::password("new")).unwrap();
    });
    let Some(ExitOutcome::SetAside(name)) = s.lock() else {
        panic!("not set aside");
    };
    let copy = open(&s.storage().read_copy(&name).unwrap());
    assert_eq!(titles(&copy), ["a", "mine"]);
}

#[test]
fn discarding_nothing_does_not_forget_what_was_saved() {
    let (_dir, path, mut s) = setup("discardnothing");
    let old = std::fs::read(&path).unwrap();
    add(&mut s, "mine");
    save_ok(&mut s);
    s.discard_local_changes();
    std::fs::write(&path, old).unwrap();
    elsewhere(&path, |safe| {
        safe.set_credentials(Credentials::password("new")).unwrap();
    });
    assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));
}

/// A session that never wrote has nothing the file did not have, so a password
/// changed elsewhere leaves no copy under the old one. Nor does reopening.
#[test]
fn a_new_password_elsewhere_leaves_no_copies() {
    let (_dir, path, mut s) = setup("nocopy");
    let new = |safe: &mut Safe| safe.set_credentials(Credentials::password("new")).unwrap();
    let (mut wrote, _) = Session::open(Faulty::new(&path), credentials()).unwrap();
    add(&mut wrote, "b");
    save_ok(&mut wrote);
    s.poll();
    elsewhere(&path, new);
    assert_eq!(s.lock(), Some(ExitOutcome::Clean));
    assert!(recoveries(&s).is_empty());

    assert!(problem(&wrote.poll().status).recovery.is_some());
    wrote.reopen_with(Credentials::password("new")).unwrap();
    assert!(!wrote.is_dirty() && wrote.problem().is_none());
    assert!(recoveries(&wrote).is_empty());
}

#[test]
fn locking_looks_at_the_file_again() {
    let (_dir, path, mut s) = setup("locklooks");
    let old = std::fs::read(&path).unwrap();
    add(&mut s, "mine");
    assert_eq!(s.save_before_exit(), Some(ExitOutcome::Saved));
    std::fs::write(&path, old).unwrap();
    assert_eq!(s.lock(), Some(ExitOutcome::Saved));
    assert_eq!(titles(&on_disk(&path)), ["a", "mine"]);
}

/// The time of the last change of settings counts seconds.
#[test]
fn settings_changed_twice_in_a_second_are_saved() {
    let (_dir, path, mut s) = setup("settingstwice");
    for cipher in [
        OuterCipher::Aes256,
        OuterCipher::ChaCha20,
        OuterCipher::Aes256,
    ] {
        s.edit(|safe| safe.set_cipher(cipher)).unwrap();
        save_ok(&mut s);
        assert_eq!(on_disk(&path).cipher().unwrap(), cipher);
    }
}

fn hardware(seed: &[u8]) -> Credentials {
    // Stands in for the key: another seed, another response.
    let response = [seed, b"secret"].concat();
    Credentials::password(PASSWORD).with_key(response, KeySource::ChallengeResponse)
}

/// The file would open with a response that no key gives for its seed.
#[test]
fn credentials_are_not_changed_in_an_edit() {
    let (_dir, path, mut s) = setup("editcredentials");
    let result = s
        .edit(|safe| safe.set_credentials(hardware(b"another seed")))
        .unwrap();
    assert!(matches!(result, Err(Error::NotAllowed(_))));
    assert!(!s.is_dirty());
    add(&mut s, "b");
    save_ok(&mut s);
    on_disk(&path);
}

/// KeePassXC draws a new seed whenever it saves. The key has to be asked again,
/// and nobody has to think that the password was changed.
#[test]
fn a_new_seed_elsewhere_asks_for_the_key_again() {
    let dir = Directory::new("newseed");
    let path = dir.path("safe.kdbx");
    let mut safe = new_safe();
    let seed = safe.kdf_seed().unwrap();
    safe.set_credentials(hardware(&seed)).unwrap();
    write_safe(&path, &mut safe);
    let (mut s, _) = Session::open(Faulty::new(&path), hardware(&seed)).unwrap();
    s.edit(|safe| add_to(safe, "mine")).unwrap();

    safe.set_credentials(credentials()).unwrap();
    let new_seed = safe.kdf_seed().unwrap();
    assert_ne!(seed, new_seed);
    safe.set_credentials(hardware(&new_seed)).unwrap();
    add_to(&mut safe, "theirs");
    write_safe(&path, &mut safe);

    let report = s.save();
    assert_eq!(problem(&report.status).kind, ProblemKind::SeedChanged);
    let name = problem(&report.status).recovery.clone().unwrap();
    // The copy opens with the response to its own seed.
    let copy = s.storage().read_copy(&name).unwrap();
    assert_eq!(cipher_core::kdf_seed(&copy).unwrap(), seed);
    Safe::open(&copy, hardware(&seed)).unwrap();

    let asked = s.file_kdf_seed().unwrap();
    assert_eq!(asked, new_seed);
    s.reopen_with(hardware(&asked)).unwrap();
    save_ok(&mut s);
    assert!(recoveries(&s).is_empty());
    let file = std::fs::read(&path).unwrap();
    assert_eq!(cipher_core::kdf_seed(&file).unwrap(), new_seed);
    let safe = Safe::open(&file, hardware(&new_seed)).unwrap();
    assert_eq!(titles(&safe), ["mine", "theirs"]);
}

/// It went on naming a recovery copy that was gone.
#[test]
fn a_problem_that_is_over_is_not_reported() {
    let (_dir, path, mut s) = setup("over");
    add(&mut s, "mine");
    set(&s, |f| f.fail_replace = true);
    s.save();
    assert_eq!(s.poll().status, Status::Unchanged);
    assert!(s.problem().is_some(), "still not written");
    set(&s, |f| f.fail_replace = false);
    save_ok(&mut s);
    assert!(s.problem().is_none());

    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, &good[..good.len() / 2]).unwrap();
    s.poll();
    assert!(s.problem().is_some());
    std::fs::write(&path, good).unwrap();
    s.poll();
    assert!(s.problem().is_none());
}

/// Another program writes right after the rename. That is no fault of the
/// storage, and what it wrote is taken in.
#[test]
fn a_write_right_after_ours_is_no_problem() {
    struct Followed(Faulty, std::cell::Cell<bool>);
    impl Storage for Followed {
        fn read(&self) -> std::io::Result<Vec<u8>> {
            self.0.read()
        }
        fn signature(&self) -> std::io::Result<cipher_core::Signature> {
            self.0.signature()
        }
        fn replace(
            &self,
            contents: &[u8],
            expected: Option<&cipher_core::Digest>,
        ) -> Result<(), cipher_core::ReplaceError> {
            self.0.replace(contents, expected)?;
            if !self.1.replace(true) {
                elsewhere(self.0.file.path(), |safe| add_to(safe, "right after"));
            }
            Ok(())
        }
        fn write_copy(
            &self,
            kind: CopyKind,
            contents: &[u8],
            replacing: Option<&str>,
        ) -> std::io::Result<String> {
            self.0.write_copy(kind, contents, replacing)
        }
        fn copies(&self, kind: CopyKind) -> std::io::Result<Vec<String>> {
            self.0.copies(kind)
        }
        fn read_copy(&self, name: &str) -> std::io::Result<Vec<u8>> {
            self.0.read_copy(name)
        }
        fn remove_copy(&self, name: &str) -> std::io::Result<()> {
            self.0.remove_copy(name)
        }
    }
    let dir = Directory::new("after");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let storage = Followed(Faulty::new(&path), false.into());
    let (mut s, _) = Session::open(storage, credentials()).unwrap();
    s.edit(|safe| add_to(safe, "mine")).unwrap();
    let report = s.save();
    assert_eq!(report.status, Status::Written);
    assert_eq!(report.external.unwrap().added.len(), 1);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine", "right after"]);
    assert_eq!(dir.names(), ["safe.kdbx"]);
}

/// A same-size change within one step of the file system's clock.
#[test]
fn a_poll_looks_again_once_the_times_can_be_trusted() {
    let dir = Directory::new("settle");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let faulty = Faulty::new(&path);
    faulty.faults.lock().unwrap().frozen_signature = true;
    let (mut s, _) = Session::open(faulty, credentials()).unwrap();
    elsewhere(&path, |safe| add_to(safe, "phone"));
    assert_eq!(s.poll().external, None);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert!(s.poll().external.is_some());
    // And after that only the signature is read.
    std::thread::sleep(std::time::Duration::from_millis(2100));
    s.poll();
    let reads = s.storage().faults.lock().unwrap().reads;
    s.poll();
    assert_eq!(s.storage().faults.lock().unwrap().reads, reads);
}

/// Unlocking failed, and the copies with everything in them were not offered.
#[test]
fn a_recovery_copy_unlocks_a_safe_whose_file_is_gone_or_damaged() {
    for damaged in [false, true] {
        let (_dir, path, mut s) = setup("fromcopy");
        std::fs::write(&path, b"half").unwrap();
        assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));
        if !damaged {
            std::fs::remove_file(&path).unwrap();
        }
        assert!(s.unlock(credentials()).is_err());
        let names = s.recovery_copies().unwrap();
        assert_eq!(
            s.unlock_from_copy(&names[0], Credentials::password("wrong")),
            Err(OpenError::WrongCredentials)
        );
        assert!(s.is_locked());
        let unlocked = s.unlock_from_copy(&names[0], credentials()).unwrap();
        assert_eq!(unlocked.recovered, names);
        assert!(s.is_dirty());
        // The file may be on its way, so it is written only when asked for,
        // and until then everything goes into the one copy.
        assert!(matches!(s.save().status, Status::Failed(_)));
        assert_eq!(recoveries(&s), names);
        add(&mut s, "b");
        assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));
        assert_eq!(path.exists(), damaged);
        assert_eq!(recoveries(&s).len(), 1);
        let name = s.recovery_copies().unwrap().remove(0);
        s.unlock_from_copy(&name, credentials()).unwrap();
        assert_eq!(s.overwrite().status, Status::Written);
        assert_eq!(titles(&on_disk(&path)), ["a", "b"]);
        assert!(recoveries(&s).is_empty());
    }
}

/// The sync client brings the file while a copy of it is open.
#[test]
fn a_file_that_comes_late_is_merged_with_the_copy() {
    let (_dir, path, mut s) = setup("late");
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));
    let name = s.recovery_copies().unwrap().remove(0);
    s.unlock_from_copy(&name, credentials()).unwrap();
    assert!(matches!(s.save().status, Status::Failed(_)));
    let mut late = Safe::open(&s.export().unwrap().unwrap(), credentials()).unwrap();
    add_to(&mut late, "late");
    std::fs::write(&path, late.serialize(KdfSeed::Keep).unwrap()).unwrap();
    add(&mut s, "mine");
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "late", "mine"]);
    assert!(recoveries(&s).is_empty());
}

#[test]
fn a_new_safe_is_created() {
    let dir = Directory::new("create");
    let path = dir.path("new.kdbx");
    let mut s = Session::create(FileStorage::new(&path), new_safe(), false).unwrap();
    assert!(!s.is_dirty() && !s.is_locked());
    s.edit(|safe| add_to(safe, "a")).unwrap();
    assert_eq!(s.save().status, Status::Written);
    let before = std::fs::read(&path).unwrap();
    let again = Session::create(FileStorage::new(&path), new_safe(), false);
    assert_eq!(again.err(), Some(CreateError::Exists));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(dir.names(), ["new.kdbx"]);

    let s = Session::create(FileStorage::new(&path), new_safe(), true).unwrap();
    let kept = s.storage().copies(CopyKind::Replaced).unwrap();
    assert_eq!(s.storage().read_copy(&kept[0]).unwrap(), before);
    assert!(titles(&on_disk(&path)).is_empty());
}

#[test]
fn the_revision_shows_every_reload() {
    let (_dir, path, mut s) = setup("revision");
    let start = s.revision();
    add(&mut s, "mine");
    assert_eq!(s.revision(), start, "an edit leaves what is held valid");
    elsewhere(&path, |safe| add_to(safe, "phone"));
    set(&s, |f| f.fail_replace = true);
    // Says nothing of the merge that preceded the failure.
    let error = s.change_credentials(Credentials::password("new"), None);
    assert!(matches!(error, Err(ChangeError::Failed(_))));
    let merged = s.revision();
    assert!(merged > start);
    s.lock();
    let locked = s.revision();
    assert!(locked > merged);
    s.unlock(credentials()).unwrap();
    assert!(s.revision() >= locked);
}

/// Copies in the application's directory, as in a sandbox that shows only the
/// safe itself.
#[cfg(unix)]
#[test]
fn copies_can_be_kept_elsewhere() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Directory::new("elsewhere");
    let safes = dir.path("safes");
    let other = dir.path("other");
    let own = dir.path("data/copies");
    for directory in [&safes, &other] {
        std::fs::create_dir(directory).unwrap();
        create(&directory.join("safe.kdbx"), &["a"]);
    }
    let path = safes.join("safe.kdbx");
    let storage = || FileStorage::with_copies_in(&path, &own);
    let (mut s, _) = Session::open(storage(), credentials()).unwrap();
    s.edit(|safe| add_to(safe, "mine")).unwrap();
    set_mode(&safes, 0o500);
    let outcome = s.lock();
    set_mode(&safes, 0o700);
    let Some(ExitOutcome::SetAside(name)) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(std::fs::read_dir(&safes).unwrap().count(), 1);
    let place = std::fs::read_dir(&own).unwrap().next().unwrap().unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&place.path()), 0o700);
    assert_eq!(mode(&place.path().join(&name)), 0o600);

    // A safe of the same name elsewhere is not offered it.
    let same_name = FileStorage::with_copies_in(other.join("safe.kdbx"), &own);
    assert!(same_name.copies(CopyKind::Recovery).unwrap().is_empty());
    // One beside the safe is found as well.
    let bytes = storage().read_copy(&name).unwrap();
    FileStorage::new(&path)
        .write_copy(CopyKind::Recovery, &bytes, None)
        .unwrap();
    let (mut s, unlocked) = Session::open(storage(), credentials()).unwrap();
    assert_eq!(unlocked.recovered.len(), 1);
    assert_eq!(s.save().status, Status::Written);
    assert!(s.recovery_copies().unwrap().is_empty());
    assert_eq!(titles(&on_disk(&path)), ["a", "mine"]);
}

#[cfg(unix)]
#[test]
fn a_name_that_is_not_text_is_no_problem() {
    use std::os::unix::ffi::OsStrExt;
    let dir = Directory::new("bytes");
    let path = dir
        .0
        .join(std::ffi::OsStr::from_bytes(b"s\xff\xfe\xe9fe.kdbx"));
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "b");
    save_ok(&mut s);
    add(&mut s, "c");
    set(&s, |f| f.fail_replace = true);
    assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));
    let (s, unlocked) = Session::open(Faulty::new(&path), credentials()).unwrap();
    assert_eq!(unlocked.recovered.len(), 1);
    assert_eq!(session_titles(&s), ["a", "b", "c"]);
}

/// The longest name there can be leaves no room for what copies add.
#[test]
fn the_longest_name_works() {
    let dir = Directory::new("long");
    let path = dir.path(&format!("{}.kdbx", "x".repeat(250)));
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "b");
    save_ok(&mut s);
    std::fs::write(&path, b"half").unwrap();
    assert!(problem(&s.poll().status).recovery.is_some());
}

/// Hard links are given up: the other name keeps the old contents. Writing into
/// the file instead could leave half of it.
#[cfg(unix)]
#[test]
fn another_hard_link_keeps_the_old_version() {
    let (dir, path, mut s) = setup("hardlink");
    std::fs::hard_link(&path, dir.path("other.kdbx")).unwrap();
    add(&mut s, "b");
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "b"]);
    assert_eq!(titles(&on_disk(&dir.path("other.kdbx"))), ["a"]);
}

#[test]
fn what_changed_is_listed() {
    let (_dir, path, mut s) = setup("listed");
    for title in ["edited", "gone", "moved"] {
        add(&mut s, title);
    }
    let folder = s
        .edit(|safe| {
            let root = root(safe);
            safe.add_group(root, "folder", None, "").unwrap()
        })
        .unwrap();
    save_ok(&mut s);
    let id = |title| entry(s.safe().unwrap(), title);
    let (edited, gone, moved) = (id("edited"), id("gone"), id("moved"));
    elsewhere(&path, |safe| {
        safe.save_history(edited).unwrap();
        safe.set_password(edited, "new").unwrap();
        safe.delete(gone).unwrap();
        safe.move_to(moved, folder).unwrap();
        safe.set_database_name("renamed");
    });
    let changes = s.poll().external.unwrap();
    let mut expected = [edited, moved];
    expected.sort();
    let mut changed = changes.changed.clone();
    changed.sort();
    assert_eq!(changed, expected);
    assert_eq!(changes.removed, [gone]);
    assert!(changes.added.is_empty() && changes.details_changed);
}

#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_read_is_not_written() {
    let (_dir, path, mut s) = setup("unreadable");
    add(&mut s, "mine");
    set_mode(&path, 0o200);
    if std::fs::read(&path).is_ok() {
        eprintln!("skipped: permissions do not apply to this user");
        return;
    }
    let report = s.save();
    assert!(matches!(
        problem(&report.status).kind,
        ProblemKind::ReadFailed(std::io::ErrorKind::PermissionDenied, _)
    ));
    assert!(problem(&report.status).recovery.is_some());
    set_mode(&path, 0o600);
    save_ok(&mut s);
    // With nothing unsaved: what the file holds is not known, so it may be less.
    set_mode(&path, 0o200);
    assert_eq!(s.poll().status, Status::Unchanged);
    assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));
}

/// The same for a session that never wrote.
#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_read_may_not_be_the_one_in_memory() {
    let (_dir, path, mut s) = setup("unreadablelock");
    set_mode(&path, 0o200);
    if std::fs::read(&path).is_ok() {
        eprintln!("skipped: permissions do not apply to this user");
        return;
    }
    assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));
}

/// Protected values that are not text mean that the file was written wrongly.
/// Merging would make them permanent.
#[test]
fn a_file_with_noise_in_it_is_not_merged() {
    use cipher_core::xml::{Element, Node, Protected};
    let (_dir, path, mut s) = setup("noisefile");
    add(&mut s, "mine");
    elsewhere(&path, |safe| {
        let mut value = Element::new("Value");
        value.attributes.push(("Protected".into(), "True".into()));
        value.children = vec![Node::Protected(Protected::new(b"\xff\xfe".to_vec()))];
        let mut string = Element::new("String");
        string.children.push(Node::Element(value));
        let root = &mut safe.document_mut().root;
        root.children.push(Node::Element(string));
    });
    let theirs = std::fs::read(&path).unwrap();
    assert!(matches!(
        problem(&s.save().status).kind,
        ProblemKind::Unreadable(OpenError::Damaged(_))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), theirs);
}

/// A copy that is not what was written is no copy: memory is kept.
#[test]
fn copies_are_read_back() {
    let (_dir, path, mut s) = setup("copiesback");
    add(&mut s, "mine");
    set(&s, |f| {
        f.fail_replace = true;
        f.garble_copies = true;
    });
    assert!(matches!(s.lock(), Some(ExitOutcome::NotSaved(_))));
    assert!(s.is_locked() && s.is_dirty());
    s.unlock(credentials()).unwrap();
    assert!(matches!(
        s.discard_local_changes().status,
        Status::Failed(_)
    ));
    assert_eq!(session_titles(&s), ["a", "mine"]);
    std::fs::write(&path, b"garbage").unwrap();
    assert!(matches!(s.overwrite().status, Status::Failed(_)));
    assert_eq!(std::fs::read(&path).unwrap(), b"garbage");
}

#[test]
fn another_safe_in_its_place_is_not_mixed_in() {
    let (_dir, path, mut s) = setup("anothersafe");
    create(&path, &["other"]);
    let theirs = std::fs::read(&path).unwrap();
    assert!(matches!(
        problem(&s.poll().status).kind,
        ProblemKind::Unmergeable(_)
    ));
    assert!(matches!(s.save().status, Status::Failed(_)));
    assert_eq!(std::fs::read(&path).unwrap(), theirs);
    s.discard_local_changes();
    assert_eq!(session_titles(&s), ["other"]);
    assert!(s.problem().is_none() && !s.is_dirty());
}

#[cfg(unix)]
#[test]
fn a_file_shared_with_a_group_stays_shared() {
    use std::os::unix::fs::MetadataExt;
    let (_dir, path, mut s) = setup("group");
    let own = std::fs::metadata(&path).unwrap().gid();
    // Any other group this user is in.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let groups = status.lines().find_map(|line| line.strip_prefix("Groups:"));
    let other = groups
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|group| group.parse().ok())
        .find(|group| *group != own);
    let Some(other) = other else {
        eprintln!("skipped: this user is in one group only");
        return;
    };
    if std::os::unix::fs::chown(&path, None, Some(other)).is_err() {
        eprintln!("skipped: the group cannot be changed");
        return;
    }
    set_mode(&path, 0o640);
    add(&mut s, "b");
    save_ok(&mut s);
    let found = std::fs::metadata(&path).unwrap();
    assert_eq!((found.gid(), found.mode() & 0o777), (other, 0o640));
}

#[test]
fn an_exported_copy_opens() {
    let (_dir, _path, mut s) = setup("export");
    add(&mut s, "mine");
    let bytes = s.export().unwrap().unwrap();
    assert_eq!(titles(&open(&bytes)), ["a", "mine"]);
    assert!(s.is_dirty());
    s.lock();
    assert!(s.export().is_none());
}

/// Only a process that is gone leaves these behind for long. The finished one
/// can be another program's version that nobody has read.
#[cfg(target_os = "linux")]
#[test]
fn files_of_a_running_save_are_left_alone() {
    let (dir, path, s) = setup("running");
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    let tag: String = {
        use sha2::Digest as _;
        sha2::Sha256::digest(b"safe.kdbx")[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    for end in ["tmp", "part.tmp"] {
        let name = format!(".cipher-{tag}-0123456789abcdef.{end}");
        std::fs::write(dir.path(&name), &bytes).unwrap();
    }
    let storage = FileStorage::new(&path);
    assert!(storage.copies(CopyKind::Recovery).unwrap().is_empty());
    assert_eq!(dir.names().len(), 3);
}

/// A worker thread that catches a panic goes on with the session. What the edit
/// had done was in memory without counting as unsaved, and nothing could be
/// saved anymore.
#[test]
fn an_edit_that_panics_counts_and_can_be_saved() {
    let (_dir, path, mut s) = setup("panics");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        s.edit(|safe| {
            add_to(safe, "half done");
            panic!("on purpose");
        })
    }));
    assert!(caught.is_err());
    assert!(s.is_dirty());
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "half done"]);
}

/// A new entry that nothing was entered into is no change, and can be taken out
/// for as long as a save takes.
#[test]
fn a_provisional_entry_can_be_put_back() {
    let (_dir, path, mut s) = setup("provisional");
    let (group, id) = s
        .edit_quietly(|safe| {
            let group = root(safe);
            (group, safe.add_provisional_entry(group).unwrap())
        })
        .unwrap();
    assert!(!s.is_dirty());
    let element = s.safe().unwrap().entry(id).unwrap().element().clone();
    s.edit_quietly(|safe| {
        // Not twice.
        assert!(safe
            .restore_provisional_entry(group, element.clone())
            .is_err());
        safe.discard(id).unwrap();
    });
    add(&mut s, "b");
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "b"]);
    s.edit_quietly(|safe| {
        safe.restore_provisional_entry(group, element.clone())
            .unwrap();
        assert_eq!(safe.entry(id).unwrap().element(), &element);
    });
    assert!(!s.is_dirty());
}

/// Both hold one recovery copy, the one that wrote it and the one that opened
/// it, and each has changes of its own by the time it is written again.
#[test]
fn a_recovery_copy_that_two_sessions_hold_keeps_the_changes_of_both() {
    for other_first in [false, true] {
        let (_dir, path, mut writer) = setup("shared");
        std::fs::write(&path, b"half").unwrap();
        add(&mut writer, "first");
        assert!(matches!(writer.save().status, Status::Failed(_)));
        let name = writer.recovery_copies().unwrap().remove(0);
        let mut other = Session::new(Faulty::new(&path));
        other.unlock_from_copy(&name, credentials()).unwrap();
        add(&mut writer, "writer");
        add(&mut other, "other");
        for turn in [other_first, !other_first] {
            let session = if turn { &mut other } else { &mut writer };
            assert!(matches!(session.save().status, Status::Failed(_)));
        }
        drop((writer, other));
        let mut later = Session::new(FileStorage::new(&path));
        let name = later.recovery_copies().unwrap().remove(0);
        later.unlock_from_copy(&name, credentials()).unwrap();
        assert_eq!(
            titles(later.safe().unwrap()),
            ["a", "first", "other", "writer"],
            "{other_first}"
        );
    }
}
