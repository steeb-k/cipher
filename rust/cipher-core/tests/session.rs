// SPDX-License-Identifier: GPL-3.0-only
//! A session and a file that other devices also change.

mod session_support;
mod support;

use cipher_core::{
    ChangeError, Credentials, ExitOutcome, FileStorage, Kdf, KdfSeed, KeySource, OpenError,
    OuterCipher, ProblemKind, ReplaceError, Safe, Session, Status, Storage,
};
use session_support::*;
use support::*;

/// What another device does: read the file, change it, write it.
fn elsewhere(path: &std::path::Path, change: impl FnOnce(&mut Safe)) {
    let mut safe = on_disk(path);
    change(&mut safe);
    write_safe(path, &mut safe);
}

fn add_elsewhere(path: &std::path::Path, title: &str) {
    elsewhere(path, |safe| {
        let root = root(safe);
        safe.add_entry(root, title, "user", "theirs").unwrap();
    });
}

fn failed(status: &Status) -> &cipher_core::Problem {
    match status {
        Status::Failed(problem) => problem,
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[test]
fn a_change_is_saved() {
    let dir = Directory::new("plain");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    assert!(!s.is_dirty() && !s.is_locked() && s.problem().is_none());
    let before = std::fs::read(&path).unwrap();
    assert_eq!(s.save().status, Status::Unchanged);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    s.edit(|safe| safe.history_max_items()).unwrap();
    assert!(!s.is_dirty(), "reading does not dirty");

    add(&mut s, "b");
    assert!(s.is_dirty());
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "b"]);
    assert_eq!(dir.names(), ["safe.kdbx"]);
}

#[test]
fn an_external_change_is_reloaded() {
    let dir = Directory::new("reload");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    assert_eq!(s.poll().external, None);
    add_elsewhere(&path, "phone");
    let report = s.poll();
    let changes = report.external.unwrap();
    assert_eq!(changes.added, [entry(s.safe().unwrap(), "phone")]);
    assert!(changes.removed.is_empty());
    assert!(!changes.contributed.target_changed());
    assert!(!s.is_dirty());
    assert_eq!(session_titles(&s), ["a", "phone"]);
    assert_eq!(s.poll().external, None);
}

#[test]
fn both_changed_are_merged_and_saved() {
    let dir = Directory::new("merge");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    add_elsewhere(&path, "phone");
    let report = s.save();
    assert_eq!(report.status, Status::Written);
    assert_eq!(report.external.unwrap().added.len(), 1);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine", "phone"]);
    assert_eq!(session_titles(&s), ["a", "mine", "phone"]);
    emit_file(&std::fs::read(&path).unwrap(), "session-merged", PASSWORD);
    assert!(s.problem().is_none());
}

#[test]
fn a_poll_merges_without_writing() {
    let dir = Directory::new("pollmerge");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    add_elsewhere(&path, "phone");
    let theirs = std::fs::read(&path).unwrap();
    assert!(s.poll().external.is_some());
    assert!(s.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), theirs);
    save_ok(&mut s);
}

/// What a sync client set aside is put back by a reload.
#[test]
fn an_older_file_gets_back_what_was_saved_here() {
    let dir = Directory::new("conflicted");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let old = std::fs::read(&path).unwrap();
    let mut s = session(&path);
    add(&mut s, "mine");
    save_ok(&mut s);
    std::fs::write(&path, old).unwrap();
    add_elsewhere(&path, "phone");
    s.poll();
    assert!(s.is_dirty());
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine", "phone"]);
}

#[test]
fn another_password_is_not_overwritten() {
    let dir = Directory::new("password");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    elsewhere(&path, |safe| {
        safe.set_credentials(Credentials::password("new")).unwrap();
        let root = root(safe);
        safe.add_entry(root, "phone", "u", "p").unwrap();
    });
    let theirs = std::fs::read(&path).unwrap();

    let report = s.save();
    let problem = failed(&report.status);
    assert_eq!(
        problem.kind,
        ProblemKind::Unreadable(OpenError::WrongCredentials)
    );
    let name = problem.recovery.clone().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), theirs);
    assert!(s.is_dirty());
    assert_eq!(s.problem(), Some(problem));
    let copy = open(&s.storage().read_copy(&name).unwrap());
    assert_eq!(titles(&copy), ["a", "mine"]);

    // Again, with the same outcome and no more files.
    assert_eq!(failed(&s.save().status).recovery, Some(name.clone()));
    add(&mut s, "more");
    assert_eq!(failed(&s.save().status).recovery, Some(name.clone()));
    assert_eq!(recoveries(&s), [name]);
    s.clear_problem();
    assert_eq!(s.poll().status, Status::Unchanged);
    assert!(s.problem().is_none(), "a poll does not nag");
    assert_eq!(std::fs::read(&path).unwrap(), theirs);

    assert_eq!(
        s.reopen_with(Credentials::password("wrong")).unwrap_err(),
        OpenError::WrongCredentials
    );
    s.reopen_with(Credentials::password("new")).unwrap();
    save_ok(&mut s);
    let file = std::fs::read(&path).unwrap();
    let merged = Safe::open(&file, Credentials::password("new")).unwrap();
    assert_eq!(titles(&merged), ["a", "mine", "more", "phone"]);
    emit_file(&file, "session-reopened", "new");
    assert!(recoveries(&s).is_empty());
}

#[test]
fn a_damaged_file_is_not_overwritten() {
    for garbage in [
        Vec::new(),
        b"not a safe at all".to_vec(),
        vec![0; 4000],
        Vec::from("truncate"),
    ] {
        let dir = Directory::new("damaged");
        let path = dir.path("safe.kdbx");
        create(&path, &["a"]);
        let mut s = session(&path);
        let garbage = if garbage == b"truncate" {
            let mut bytes = std::fs::read(&path).unwrap();
            bytes.truncate(bytes.len() / 2);
            bytes
        } else {
            garbage
        };
        add(&mut s, "mine");
        std::fs::write(&path, &garbage).unwrap();
        for report in [s.poll(), s.save(), s.refresh()] {
            assert_eq!(std::fs::read(&path).unwrap(), garbage);
            if let Status::Failed(problem) = &report.status {
                assert!(matches!(
                    problem.kind,
                    ProblemKind::Unreadable(OpenError::Damaged(_))
                ));
                assert!(problem.recovery.is_some());
            }
        }
        assert!(s.is_dirty() && s.problem().is_some());
        assert_eq!(recoveries(&s).len(), 1);

        // Overwriting keeps what is given up.
        assert_eq!(s.overwrite().status, Status::Written);
        assert!(s.problem().is_none());
        assert_eq!(titles(&on_disk(&path)), ["a", "mine"]);
        let kept = replaced(&s);
        assert_eq!(s.storage().read_copy(&kept[0]).unwrap(), garbage);
        assert!(recoveries(&s).is_empty());
    }
}

/// With nothing unsaved, memory may be the only good copy left.
#[test]
fn a_damaged_file_with_nothing_unsaved_keeps_a_recovery_copy() {
    let dir = Directory::new("damagedclean");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let good = std::fs::read(&path).unwrap();
    let mut s = session(&path);
    std::fs::write(&path, b"half").unwrap();
    assert!(failed(&s.poll().status).recovery.is_some());
    assert!(!s.is_dirty());
    // The writer finishes; the copy is not needed anymore.
    std::fs::write(&path, good).unwrap();
    s.poll();
    assert!(recoveries(&s).is_empty());
}

#[test]
fn a_change_between_check_and_rename_is_merged() {
    let dir = Directory::new("race");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    let other = path.clone();
    s.storage().faults.lock().unwrap().before_check =
        Some(Box::new(move || add_elsewhere(&other, "phone")));
    let report = s.save();
    assert_eq!(report.status, Status::Written);
    assert_eq!(report.external.unwrap().added.len(), 1);
    assert_eq!(s.storage().faults.lock().unwrap().replaces, 2);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine", "phone"]);
    assert_eq!(dir.names(), ["safe.kdbx"]);
}

#[test]
fn a_file_that_keeps_changing_is_left_alone() {
    let dir = Directory::new("churn");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    let other = path.clone();
    let mut count = 0;
    s.storage().faults.lock().unwrap().every_check = Some(Box::new(move || {
        count += 1;
        add_elsewhere(&other, &format!("phone{count}"));
    }));
    let report = s.save();
    let problem = failed(&report.status);
    assert_eq!(problem.kind, ProblemKind::KeepsChanging);
    assert!(problem.recovery.is_some());
    assert!(s.is_dirty());
    assert!(!titles(&on_disk(&path)).contains(&"mine".to_owned()));
    s.storage().faults.lock().unwrap().every_check = None;
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)).len(), 7);
}

#[test]
fn a_failed_write_leaves_the_file_as_it_was() {
    let dir = Directory::new("fail");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let before = std::fs::read(&path).unwrap();
    let mut s = session(&path);
    add(&mut s, "mine");
    s.storage().faults.lock().unwrap().fail_replace = true;
    let report = s.save();
    let problem = failed(&report.status);
    assert!(matches!(problem.kind, ProblemKind::WriteFailed(..)));
    assert!(problem.recovery.is_some());
    assert!(s.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn the_file_storage_cleans_up_after_a_failure() {
    let dir = Directory::new("cleanup");
    let path = dir.path("safe.kdbx");
    std::fs::write(&path, b"old").unwrap();
    let storage = FileStorage::new(&path);
    for expected in [None, Some(&[0; 32])] {
        assert!(matches!(
            storage.replace(b"new contents", expected),
            Err(ReplaceError::Changed)
        ));
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    assert_eq!(dir.names(), ["safe.kdbx"]);
}

#[test]
fn what_does_not_read_back_is_reported() {
    let dir = Directory::new("readback");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    s.storage().faults.lock().unwrap().garble_after_replace = true;
    let report = s.save();
    let problem = failed(&report.status);
    assert!(matches!(problem.kind, ProblemKind::Unverified(_)));
    let name = problem.recovery.clone().unwrap();
    assert!(s.is_dirty());
    let copy = open(&s.storage().read_copy(&name).unwrap());
    assert_eq!(titles(&copy), ["a", "mine"]);
    // The garbled file is not taken for ours.
    s.storage().faults.lock().unwrap().garble_after_replace = false;
    assert!(matches!(
        failed(&s.save().status).kind,
        ProblemKind::Unreadable(_)
    ));
}

#[cfg(unix)]
#[test]
fn a_read_only_directory_loses_nothing() {
    let dir = Directory::new("readonly");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let before = std::fs::read(&path).unwrap();
    let mut s = session(&path);
    add(&mut s, "mine");
    set_mode(&dir.0, 0o500);
    if std::fs::write(dir.path("probe"), b"").is_ok() {
        eprintln!("skipped: permissions do not apply to this user");
        return;
    }
    let report = s.save();
    let problem = failed(&report.status).clone();
    assert!(matches!(problem.kind, ProblemKind::WriteFailed(..)));
    assert_eq!(problem.recovery, None);
    assert!(problem.recovery_error.is_some());
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let outcome = s.lock().unwrap();
    assert!(matches!(outcome, ExitOutcome::NotSaved(_)));
    assert!(s.is_locked() && s.is_dirty() && s.safe().is_none());
    assert_eq!(s.lock(), None);
    assert_eq!(s.save().status, Status::Locked);
    assert_eq!(
        s.unlock(Credentials::password("wrong")),
        Err(OpenError::WrongCredentials)
    );
    s.unlock(credentials()).unwrap();
    assert_eq!(session_titles(&s), ["a", "mine"]);
    assert!(s.is_dirty());

    set_mode(&dir.0, 0o700);
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine"]);
}

#[test]
fn saving_before_exit_reports_once() {
    let dir = Directory::new("exit");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    assert_eq!(s.save_before_exit(), Some(ExitOutcome::Clean));
    assert_eq!(s.save_before_exit(), None);
    add(&mut s, "b");
    assert_eq!(s.save_before_exit(), Some(ExitOutcome::Saved));
    assert_eq!(s.save_before_exit(), None);
    assert_eq!(s.lock(), None);
    assert!(s.is_locked());
    assert_eq!(s.save_before_exit(), None);
    assert!(s.edit(|_| ()).is_none());
}

#[test]
fn what_is_set_aside_comes_back_at_the_next_unlock() {
    let dir = Directory::new("aside");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    s.storage().faults.lock().unwrap().fail_replace = true;
    let Some(ExitOutcome::SetAside(name)) = s.save_before_exit() else {
        panic!("not set aside");
    };
    assert_eq!(s.save_before_exit(), None);
    assert_eq!(
        s.storage().faults.lock().unwrap().replaces,
        2,
        "tried again"
    );
    drop(s);
    add_elsewhere(&path, "phone");

    let (mut s, unlocked) = Session::open(Faulty::new(&path), credentials()).unwrap();
    assert_eq!(unlocked.recovered, std::slice::from_ref(&name));
    assert!(s.is_dirty());
    // Kept until it is in the file.
    assert_eq!(recoveries(&s), [name]);
    save_ok(&mut s);
    assert!(recoveries(&s).is_empty());
    assert_eq!(titles(&on_disk(&path)), ["a", "mine", "phone"]);
}

#[test]
fn a_recovery_copy_that_does_not_open_stays() {
    let dir = Directory::new("unmerged");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    elsewhere(&path, |safe| {
        safe.set_credentials(Credentials::password("new")).unwrap();
    });
    assert!(matches!(s.lock(), Some(ExitOutcome::SetAside(_))));

    let new = Credentials::password("new");
    let unlocked = s.unlock(new).unwrap();
    assert_eq!(unlocked.unmerged.len(), 1);
    s.merge_copy(&unlocked.unmerged[0], &credentials())
        .unwrap()
        .unwrap();
    save_ok(&mut s);
    assert!(recoveries(&s).is_empty());
    let file = std::fs::read(&path).unwrap();
    let safe = Safe::open(&file, Credentials::password("new")).unwrap();
    assert_eq!(titles(&safe), ["a", "mine"]);
}

#[test]
fn a_missing_file_is_a_problem() {
    let dir = Directory::new("missing");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    std::fs::rename(&path, dir.path("renamed.kdbx")).unwrap();
    let report = s.save();
    let problem = failed(&report.status);
    assert_eq!(problem.kind, ProblemKind::Missing);
    assert!(problem.recovery.is_some());
    assert!(!path.exists());
    assert_eq!(s.overwrite().status, Status::Written);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine"]);
}

#[test]
fn local_changes_can_be_given_up_and_are_kept() {
    let dir = Directory::new("discard");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    add_elsewhere(&path, "phone");
    s.storage().faults.lock().unwrap().fail_copies = true;
    assert!(matches!(
        s.discard_local_changes().status,
        Status::Failed(_)
    ));
    assert!(s.is_dirty());
    assert_eq!(session_titles(&s), ["a", "mine"]);
    s.storage().faults.lock().unwrap().fail_copies = false;

    s.discard_local_changes();
    assert!(!s.is_dirty() && s.problem().is_none());
    assert_eq!(session_titles(&s), ["a", "phone"]);
    let kept = s.storage().read_copy(&replaced(&s)[0]).unwrap();
    assert_eq!(titles(&open(&kept)), ["a", "mine"]);
}

#[test]
fn another_file_can_be_merged_in() {
    let dir = Directory::new("mergefrom");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let other = dir.path("conflicted.kdbx");
    std::fs::copy(&path, &other).unwrap();
    add_elsewhere(&other, "phone");
    let mut s = session(&path);
    let bytes = std::fs::read(&other).unwrap();
    let result = s.merge_from(&bytes, &credentials()).unwrap().unwrap();
    assert_eq!(result.added, 1);
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "phone"]);
}

/// The Python application copies one stock file for every safe it makes, so
/// two of its safes have the same root group (issue #20).
#[test]
fn another_safe_is_told_from_a_copy() {
    let dir = Directory::new("whichsafe");
    let stock = dir.path("stock.kdbx");
    create(&stock, &[]);
    let copy_of = |from: &std::path::Path, name: &str| {
        let path = dir.path(name);
        std::fs::copy(from, &path).unwrap();
        path
    };
    let (path, second) = (copy_of(&stock, "one.kdbx"), copy_of(&stock, "two.kdbx"));
    add_elsewhere(&path, "mine");
    let copy = copy_of(&path, "copy.kdbx");
    let mut s = session(&path);
    let mut is_copy = |path: &std::path::Path| {
        let bytes = std::fs::read(path).unwrap();
        s.is_copy_of_this(&bytes, &credentials()).unwrap().unwrap()
    };
    // Nothing is in it that could tell, and nothing that could do harm.
    assert!(is_copy(&second));
    add_elsewhere(&second, "someone else's");
    assert!(!is_copy(&second));

    assert!(is_copy(&copy));
    add_elsewhere(&copy, "on the phone");
    assert!(is_copy(&copy));
    // What was in both is gone from one of them, and on record.
    let mut elsewhere = session(&copy);
    elsewhere.edit(|safe| {
        let gone: Vec<_> = safe
            .entries()
            .filter(|entry| entry.title().as_deref().map(String::as_str) == Some("mine"))
            .filter_map(|entry| entry.uuid())
            .collect();
        for id in gone {
            safe.delete(id).unwrap();
        }
    });
    save_ok(&mut elsewhere);
    assert!(is_copy(&copy));

    // A root group of its own.
    let third = dir.path("three.kdbx");
    create(&third, &["elsewhere"]);
    assert!(!is_copy(&third));
    // Also when it holds nothing yet.
    let empty = dir.path("empty.kdbx");
    create(&empty, &[]);
    assert!(!is_copy(&empty));
}

#[test]
fn credentials_are_changed_with_what_is_pending() {
    let dir = Directory::new("change");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    add_elsewhere(&path, "phone");
    let seed = s.safe().unwrap().kdf_seed().unwrap();
    let report = s
        .change_credentials(Credentials::password("new"), None)
        .unwrap();
    assert_eq!(report.status, Status::Written);
    assert!(report.external.is_some());
    let file = std::fs::read(&path).unwrap();
    let safe = Safe::open(&file, Credentials::password("new")).unwrap();
    assert_eq!(titles(&safe), ["a", "mine", "phone"]);
    assert_ne!(safe.kdf_seed().unwrap(), seed);
    add(&mut s, "after");
    save_ok(&mut s);
    emit_file(&std::fs::read(&path).unwrap(), "session-credentials", "new");
}

#[test]
fn a_failed_change_of_credentials_changes_nothing() {
    let dir = Directory::new("changefail");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    s.storage().faults.lock().unwrap().fail_replace = true;
    let error = s.change_credentials(Credentials::password("new"), None);
    assert!(matches!(error, Err(ChangeError::Failed(_))));
    assert!(!s.is_dirty());
    s.storage().faults.lock().unwrap().fail_replace = false;
    add(&mut s, "mine");
    save_ok(&mut s);
    on_disk(&path);
    assert!(matches!(
        s.change_credentials(Credentials::new(None), None),
        Err(ChangeError::Refused(_))
    ));
}

#[test]
fn an_unconfirmed_change_of_credentials_can_go_on() {
    let dir = Directory::new("unconfirmed");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    s.storage().faults.lock().unwrap().unconfirmed = true;
    assert!(s
        .change_credentials(Credentials::password("new"), None)
        .is_err());
    s.storage().faults.lock().unwrap().unconfirmed = false;
    add(&mut s, "mine");
    save_ok(&mut s);
    let file = std::fs::read(&path).unwrap();
    let safe = Safe::open(&file, Credentials::password("new")).unwrap();
    assert_eq!(titles(&safe), ["a", "mine"]);
}

fn hardware(response: &[u8]) -> Credentials {
    Credentials::password(PASSWORD).with_key(response.to_vec(), KeySource::ChallengeResponse)
}

#[test]
fn a_hardware_key_keeps_the_seed() {
    let dir = Directory::new("hardware");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    s.set_seed_policy(KdfSeed::Rotate);
    let seed = s.safe().unwrap().kdf_seed().unwrap();
    assert_eq!(
        s.change_credentials(hardware(b"response"), Some(b"another seed")),
        Err(ChangeError::SeedChanged)
    );
    s.change_credentials(hardware(b"response"), Some(&seed))
        .unwrap();
    add(&mut s, "mine");
    save_ok(&mut s);
    let file = std::fs::read(&path).unwrap();
    let safe = Safe::open(&file, hardware(b"response")).unwrap();
    assert_eq!(safe.kdf_seed().unwrap(), seed);
    assert_eq!(titles(&safe), ["a", "mine"]);
}

/// Giving the merged safe the old credentials back would pair the hardware
/// response with a seed it was not computed for.
#[test]
fn a_failed_change_from_a_hardware_key_locks_nobody_out() {
    let dir = Directory::new("hardwarefail");
    let path = dir.path("safe.kdbx");
    let mut safe = new_safe();
    safe.set_credentials(hardware(b"response")).unwrap();
    write_safe(&path, &mut safe);
    let seed = safe.kdf_seed().unwrap();
    let (mut s, _) = Session::open(Faulty::new(&path), hardware(b"response")).unwrap();
    let other = path.clone();
    let mut count = 0;
    s.storage().faults.lock().unwrap().every_check = Some(Box::new(move || {
        count += 1;
        let bytes = std::fs::read(&other).unwrap();
        let mut safe = Safe::open(&bytes, hardware(b"response")).unwrap();
        let root = root(&safe);
        safe.add_entry(root, &format!("phone{count}"), "u", "p")
            .unwrap();
        write_safe(&other, &mut safe);
    }));
    assert!(s
        .change_credentials(Credentials::password("new"), None)
        .is_err());
    s.storage().faults.lock().unwrap().every_check = None;
    add(&mut s, "mine");
    save_ok(&mut s);
    let file = std::fs::read(&path).unwrap();
    let safe = Safe::open(&file, hardware(b"response")).unwrap();
    assert_eq!(safe.kdf_seed().unwrap(), seed);
    assert!(titles(&safe).contains(&"mine".to_owned()));
    assert!(titles(&safe).contains(&"phone5".to_owned()));
}

#[test]
fn the_seed_policy_is_followed() {
    let dir = Directory::new("seed");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    let seed = on_disk(&path).kdf_seed().unwrap();
    add(&mut s, "b");
    save_ok(&mut s);
    assert_eq!(on_disk(&path).kdf_seed().unwrap(), seed);
    s.set_seed_policy(KdfSeed::Rotate);
    add(&mut s, "c");
    save_ok(&mut s);
    assert_ne!(on_disk(&path).kdf_seed().unwrap(), seed);
}

/// The merged safe is made from the file, whose settings are the old ones.
#[test]
fn settings_changed_here_survive_a_merge() {
    let dir = Directory::new("settings");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    let kdf = Kdf::Aes { rounds: 20 };
    s.edit(|safe| {
        safe.set_kdf(kdf).unwrap();
        safe.set_cipher(OuterCipher::Aes256);
        safe.set_history_limits(Some(33), None);
    })
    .unwrap();
    add_elsewhere(&path, "phone");
    save_ok(&mut s);
    let safe = on_disk(&path);
    assert_eq!(safe.kdf().unwrap(), kdf);
    assert_eq!(safe.cipher().unwrap(), OuterCipher::Aes256);
    assert_eq!(safe.history_max_items(), Some(33));
    assert_eq!(titles(&safe), ["a", "phone"]);
    emit_file(&std::fs::read(&path).unwrap(), "session-settings", PASSWORD);
}

const OLD: &[u8] = include_bytes!("data/kdbx31_base.kdbx");

fn old_password() -> Credentials {
    Credentials::password("demopass")
}

#[test]
fn a_3_1_safe_stays_3_1() {
    let dir = Directory::new("old");
    let path = dir.path("safe.kdbx");
    std::fs::write(&path, OLD).unwrap();
    let (mut s, _) = Session::open(FileStorage::new(&path), old_password()).unwrap();
    let mut other = Safe::open(OLD, old_password()).unwrap();
    let root_id = root(&other);
    other.add_entry(root_id, "phone", "u", "p").unwrap();
    write_safe(&path, &mut other);
    s.edit(|safe| {
        let root = root(safe);
        safe.add_entry(root, "mine", "u", "p").unwrap();
    })
    .unwrap();
    assert_eq!(s.save().status, Status::Written);
    let safe = Safe::open(&std::fs::read(&path).unwrap(), old_password()).unwrap();
    assert_eq!(safe.version().major, 3);
    emit_file(&std::fs::read(&path).unwrap(), "session-3.1", "demopass");
    assert!(titles(&safe).contains(&"mine".to_owned()));
    assert!(titles(&safe).contains(&"phone".to_owned()));
}

/// One side upgraded the format; both sides' changes are kept, in KDBX 4.
#[test]
fn a_safe_upgraded_elsewhere_is_merged() {
    let dir = Directory::new("upgrade");
    let path = dir.path("safe.kdbx");
    std::fs::write(&path, OLD).unwrap();
    let (mut s, _) = Session::open(FileStorage::new(&path), old_password()).unwrap();
    s.edit(|safe| {
        let root = root(safe);
        safe.add_entry(root, "mine", "u", "p").unwrap();
    })
    .unwrap();
    let mut other = Safe::open(OLD, old_password()).unwrap();
    other.upgrade_to_kdbx4(cheap_kdf()).unwrap();
    write_safe(&path, &mut other);
    assert_eq!(s.save().status, Status::Written);
    let safe = Safe::open(&std::fs::read(&path).unwrap(), old_password()).unwrap();
    assert_eq!(safe.version().major, 4);
    emit_file(
        &std::fs::read(&path).unwrap(),
        "session-upgraded",
        "demopass",
    );
    assert!(titles(&safe).contains(&"mine".to_owned()));
}

#[test]
fn unlock_errors_are_typed() {
    let dir = Directory::new("unlock");
    let path = dir.path("safe.kdbx");
    let open = |c| Session::open(FileStorage::new(&path), c).map(|_| ());
    assert_eq!(open(credentials()), Err(OpenError::NotFound));
    std::fs::write(&path, b"nonsense").unwrap();
    assert!(matches!(open(credentials()), Err(OpenError::Damaged(_))));
    create(&path, &[]);
    assert_eq!(
        open(Credentials::password("no")),
        Err(OpenError::WrongCredentials)
    );
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[10] = 9;
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        open(credentials()),
        Err(OpenError::Unsupported(_))
    ));
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(open(credentials()), Err(OpenError::Io(..))));
}

#[cfg(unix)]
#[test]
fn links_are_written_through_and_permissions_kept() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = Directory::new("links");
    std::fs::create_dir(dir.path("real")).unwrap();
    let real = dir.path("real/safe.kdbx");
    create(&real, &["a"]);
    set_mode(&real, 0o640);
    let link = dir.path("link.kdbx");
    symlink("real/safe.kdbx", &link).unwrap();
    let mut s = session(&link);
    add(&mut s, "b");
    save_ok(&mut s);
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(titles(&on_disk(&real)), ["a", "b"]);
    let mode = std::fs::metadata(&real).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);

    set_mode(&real, 0o400);
    add(&mut s, "c");
    let report = s.save();
    assert!(matches!(
        failed(&report.status).kind,
        ProblemKind::WriteFailed(std::io::ErrorKind::PermissionDenied, _)
    ));
    assert_eq!(titles(&on_disk(&real)), ["a", "b"]);
    // The copy is beside the real file, and only its owner can read it.
    let name = &recoveries(&s)[0];
    let mode = std::fs::metadata(dir.path("real").join(name))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn only_copies_of_the_file_are_reached_by_name() {
    let dir = Directory::new("names");
    let path = dir.path("safe.kdbx");
    std::fs::write(&path, b"x").unwrap();
    let storage = FileStorage::new(&path);
    for name in ["safe.kdbx", "../safe.kdbx", "other (recovery 0).kdbx"] {
        assert!(storage.read_copy(name).is_err());
        assert!(storage.remove_copy(name).is_err());
    }
    let long = "é".repeat(120);
    let storage = FileStorage::new(dir.path(&format!("{long}.kdbx")));
    let name = storage
        .write_copy(cipher_core::CopyKind::Recovery, b"1", None)
        .unwrap();
    let second = storage
        .write_copy(cipher_core::CopyKind::Recovery, b"2", None)
        .unwrap();
    assert_ne!(name, second);
    assert_eq!(storage.read_copy(&name).unwrap(), b"1");
}

/// Polling may miss such a change; saving must not.
#[test]
fn a_change_the_signature_does_not_show_is_still_merged() {
    let dir = Directory::new("coarse");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let faulty = Faulty::new(&path);
    faulty.faults.lock().unwrap().frozen_signature = true;
    let (mut s, _) = Session::open(faulty, credentials()).unwrap();
    add_elsewhere(&path, "phone");
    assert_eq!(s.poll().external, None);
    add(&mut s, "mine");
    save_ok(&mut s);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine", "phone"]);
}

#[test]
fn noise_in_protected_values_is_never_written() {
    use cipher_core::xml::{Element, Node, Protected};
    let dir = Directory::new("noise");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let before = std::fs::read(&path).unwrap();
    let mut s = session(&path);
    s.edit(|safe| {
        let mut value = Element::new("Value");
        value.attributes.push(("Protected".into(), "True".into()));
        value.children = vec![Node::Protected(Protected::new(b"\xff\xfe".to_vec()))];
        let mut string = Element::new("String");
        string.children.push(Node::Element(value));
        safe.document_mut()
            .root
            .children
            .push(Node::Element(string));
    })
    .unwrap();
    for report in [s.save(), s.overwrite()] {
        let problem = failed(&report.status);
        assert!(matches!(problem.kind, ProblemKind::Unsaveable(_)));
        assert_eq!(problem.recovery, None);
    }
    assert!(matches!(s.lock(), Some(ExitOutcome::NotSaved(_))));
    assert!(s.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(dir.names(), ["safe.kdbx"]);
}

#[test]
fn a_file_that_cannot_be_merged_is_not_overwritten() {
    let dir = Directory::new("noroot");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    add(&mut s, "mine");
    elsewhere(&path, |safe| {
        let root = safe.document_mut().root.child_mut("Root").unwrap();
        root.children.clear();
    });
    let theirs = std::fs::read(&path).unwrap();
    let report = s.save();
    assert!(matches!(
        failed(&report.status).kind,
        ProblemKind::Unmergeable(_)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), theirs);
    assert_eq!(s.overwrite().status, Status::Written);
    let kept = s.storage().read_copy(&replaced(&s)[0]).unwrap();
    assert_eq!(kept, theirs);
    assert_eq!(titles(&on_disk(&path)), ["a", "mine"]);
}

#[test]
fn another_safes_recovery_copy_is_not_merged() {
    let dir = Directory::new("foreign");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut other = new_safe();
    let root_id = root(&other);
    other.add_entry(root_id, "foreign", "u", "p").unwrap();
    let bytes = other.serialize(KdfSeed::Keep).unwrap();
    FileStorage::new(&path)
        .write_copy(cipher_core::CopyKind::Recovery, &bytes, None)
        .unwrap();
    // One that is damaged is not one that needs another password either.
    FileStorage::new(&path)
        .write_copy(cipher_core::CopyKind::Recovery, b"no safe", None)
        .unwrap();
    // Under another password it is only known to be foreign once opened.
    other.set_credentials(Credentials::password("old")).unwrap();
    let bytes = other.serialize(KdfSeed::Keep).unwrap();
    FileStorage::new(&path)
        .write_copy(cipher_core::CopyKind::Recovery, &bytes, None)
        .unwrap();
    let (mut s, unlocked) = Session::open(Faulty::new(&path), credentials()).unwrap();
    assert_eq!(unlocked.unusable.len(), 2);
    assert_eq!(unlocked.unmerged.len(), 1);
    let merged = s.merge_copy(&unlocked.unmerged[0], &Credentials::password("old"));
    assert!(matches!(merged, Some(Err(ProblemKind::Unmergeable(_)))));
    assert!(!s.is_dirty());
    assert_eq!(session_titles(&s), ["a"]);
    assert_eq!(recoveries(&s).len(), 3);
}

#[test]
fn a_damaged_file_and_no_room_for_a_copy_keeps_the_safe() {
    let dir = Directory::new("nowhere");
    let path = dir.path("safe.kdbx");
    create(&path, &["a"]);
    let mut s = session(&path);
    std::fs::write(&path, b"half").unwrap();
    s.storage().faults.lock().unwrap().fail_copies = true;
    assert!(matches!(s.lock(), Some(ExitOutcome::NotSaved(_))));
    assert!(s.is_locked() && s.is_dirty());
    s.unlock(credentials()).unwrap();
    assert_eq!(session_titles(&s), ["a"]);
}

#[test]
fn a_session_can_move_between_threads() {
    fn send<T: Send>() {}
    send::<Session<FileStorage>>();
}

/// Adds an entry through `edit_and_save`.
fn add_and_save(session: &mut TestSession, title: &str) -> Status {
    session
        .edit_and_save(|safe| {
            let root = root(safe);
            safe.add_entry(root, title, "user", "first").unwrap();
            true
        })
        .status
}

#[test]
fn a_change_that_cannot_be_saved_leaves_no_trace() {
    let directory = Directory::new("no-trace");
    let path = directory.path("safe.kdbx");
    create(&path, &["old"]);
    let mut session = session(&path);
    assert_eq!(add_and_save(&mut session, "first"), Status::Written);

    let faults = session.storage().faults.clone();
    faults.lock().unwrap().fail_replace = true;
    let revision = session.revision();
    let Status::Failed(problem) = add_and_save(&mut session, "failed") else {
        panic!("saved");
    };
    assert!(matches!(problem.kind, ProblemKind::WriteFailed(..)));
    assert_eq!(problem.recovery, None);
    assert_eq!(session_titles(&session), ["first", "old"]);
    assert!(session.revision() > revision);
    assert!(!session.is_dirty());
    assert_eq!(session.problem(), None);
    assert!(recoveries(&session).is_empty());

    // Nor does it come back later.
    faults.lock().unwrap().fail_replace = false;
    assert_eq!(session.save().status, Status::Unchanged);
    assert_eq!(add_and_save(&mut session, "second"), Status::Written);
    assert_eq!(titles(&on_disk(&path)), ["first", "old", "second"]);
}

#[test]
fn what_the_file_brought_is_not_lost_with_a_change_that_failed() {
    let directory = Directory::new("no-trace-external");
    let path = directory.path("safe.kdbx");
    create(&path, &["old"]);
    let mut session = session(&path);
    let other = path.clone();
    // Another device writes in the last moment, and then the disk is full.
    let faults = session.storage().faults.clone();
    let failing = faults.clone();
    faults.lock().unwrap().before_check = Some(Box::new(move || {
        let mut safe = on_disk(&other);
        let top = root(&safe);
        safe.add_entry(top, "theirs", "user", "x").unwrap();
        write_safe(&other, &mut safe);
        failing.lock().unwrap().fail_replace = true;
    }));
    assert!(matches!(
        add_and_save(&mut session, "failed"),
        Status::Failed(_)
    ));
    assert_eq!(session_titles(&session), ["old"]);
    faults.lock().unwrap().fail_replace = false;
    session.poll();
    assert_eq!(session_titles(&session), ["old", "theirs"]);
    assert_eq!(add_and_save(&mut session, "next"), Status::Written);
    assert_eq!(titles(&on_disk(&path)), ["next", "old", "theirs"]);
}

#[test]
fn unsaved_changes_of_the_user_survive_a_change_that_failed() {
    let directory = Directory::new("no-trace-dirty");
    let path = directory.path("safe.kdbx");
    create(&path, &["old"]);
    let mut session = session(&path);
    add(&mut session, "mine");
    session.storage().faults.lock().unwrap().fail_replace = true;
    // Not even tried: what is there cannot be saved.
    let status = session.edit_and_save(|_| panic!("changed")).status;
    assert!(matches!(status, Status::Failed(_)));
    assert!(session.is_dirty() && session.problem().is_some());
    assert_eq!(session_titles(&session), ["mine", "old"]);
    assert_eq!(recoveries(&session).len(), 1);

    session.storage().faults.lock().unwrap().fail_replace = false;
    // Undone if it says so, whatever it did.
    let report = session.edit_and_save(|safe| {
        let root = root(safe);
        safe.add_entry(root, "half", "", "").unwrap();
        false
    });
    assert_eq!(report.status, Status::Unchanged);
    assert_eq!(session_titles(&session), ["mine", "old"]);
    assert_eq!(titles(&on_disk(&path)), ["mine", "old"]);
    assert!(!session.is_dirty() && recoveries(&session).is_empty());
}

#[test]
fn a_change_that_may_be_in_the_file_stays() {
    let directory = Directory::new("no-trace-landed");
    let path = directory.path("safe.kdbx");
    create(&path, &["old"]);
    let mut session = session(&path);
    session.storage().faults.lock().unwrap().unconfirmed = true;
    assert!(matches!(
        add_and_save(&mut session, "maybe"),
        Status::Failed(_)
    ));
    assert_eq!(session_titles(&session), ["maybe", "old"]);
    assert_eq!(titles(&on_disk(&path)), ["maybe", "old"]);
    assert!(session.problem().is_some());
}
