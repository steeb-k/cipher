// SPDX-License-Identifier: GPL-3.0-only
//! Real processes that write one file at the same time and are killed while
//! they do. Whatever a session said was saved, or set aside, has to be found
//! afterward, and the file has to open at every moment.
//!
//! `CIPHER_HAMMER_SECONDS`, `CIPHER_HAMMER_WORKERS` and `CIPHER_HAMMER_KILLS`
//! (percent of the workers that are killed; the others lock and exit) change
//! how long and how hard. `CIPHER_HAMMER_FILE` runs it on a file that is there
//! already, for other file systems, and `CIPHER_HAMMER_COPIES` keeps copies in
//! that directory.

#![cfg(unix)]

mod session_support;
mod support;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cipher_core::{ExitOutcome, FileStorage, Safe, Session, Status};
use session_support::{create, on_disk, Directory};
use support::*;

const SHARED: &str = "shared";

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

fn storage(path: &Path) -> FileStorage {
    match std::env::var_os("CIPHER_HAMMER_COPIES") {
        Some(copies) => FileStorage::with_copies_in(path, copies),
        None => FileStorage::new(path),
    }
}

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state >> 11
}

/// One process: edits, saves, polls and locks at random. Everything that is
/// in the file or in a recovery copy by its session's word goes into a journal.
/// Not a test of its own; it does nothing unless started by the one below.
#[test]
fn worker() {
    let Some(path) = std::env::var_os("CIPHER_HAMMER_WORKER").map(PathBuf::from) else {
        return;
    };
    let seed = number("CIPHER_HAMMER_SEED", 1);
    let end = Instant::now() + Duration::from_millis(number("CIPHER_HAMMER_LIFE", 1000));
    let mut journal = std::fs::File::create(std::env::var_os("CIPHER_HAMMER_JOURNAL").unwrap())
        .expect("a journal");
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut session = Session::new(storage(&path));
    let mut pending: Vec<String> = Vec::new();
    let mut count = 0;
    let mut acknowledge = |pending: &mut Vec<String>| {
        let lines: String = pending.drain(..).map(|word| word + "\n").collect();
        journal.write_all(lines.as_bytes()).unwrap();
    };
    loop {
        if session.is_locked() {
            session.unlock(credentials()).expect("the file opens");
        }
        if Instant::now() > end {
            break;
        }
        match next(&mut state) % 10 {
            0..=3 => {
                count += 1;
                let word = format!("w{seed}-{count}");
                let shared = next(&mut state).is_multiple_of(2);
                session
                    .edit(|safe| {
                        if shared {
                            let id = entry(safe, SHARED);
                            safe.save_history(id).unwrap();
                            safe.set_password(id, &word).unwrap();
                        } else {
                            let root = root(safe);
                            safe.add_entry(root, "e", "u", &word).unwrap();
                        }
                    })
                    .unwrap();
                pending.push(word);
            }
            4..=6 => {
                let report = session.save();
                match report.status {
                    Status::Written | Status::Unchanged => acknowledge(&mut pending),
                    Status::Failed(problem) => {
                        println!("PROBLEM {:?}", problem.kind);
                        if problem.recovery.is_some() {
                            acknowledge(&mut pending);
                        }
                    }
                    Status::Locked => unreachable!(),
                }
            }
            7 | 8 => {
                session.poll();
            }
            _ => match session.lock() {
                Some(ExitOutcome::NotSaved(problem)) => panic!("{problem:?}"),
                _ => acknowledge(&mut pending),
            },
        }
        std::thread::sleep(Duration::from_micros(next(&mut state) % 3000));
    }
    assert!(!matches!(session.lock(), Some(ExitOutcome::NotSaved(_))));
    acknowledge(&mut pending);
}

fn words(safe: &Safe) -> BTreeSet<String> {
    safe.entries()
        .flat_map(|e| {
            let old: Vec<String> = e.history().map(|old| password(&old)).collect();
            old.into_iter().chain([password(&e)])
        })
        .collect()
}

#[test]
fn processes_that_are_killed_lose_nothing_that_was_acknowledged() {
    let dir = Directory::new("processes");
    let path = match std::env::var_os("CIPHER_HAMMER_FILE") {
        Some(path) => path.into(),
        None => dir.path("safe.kdbx"),
    };
    create(&path, &[SHARED]);
    let mut first = on_disk(&path);
    first.set_history_limits(None, None);
    session_support::write_safe(&path, &mut first);

    let workers = number("CIPHER_HAMMER_WORKERS", 4) as usize;
    let kills = number("CIPHER_HAMMER_KILLS", 60);
    let end = Instant::now() + Duration::from_secs(number("CIPHER_HAMMER_SECONDS", 4));
    let mut state = 0x2545_f491_4f6c_dd1d ^ u64::from(std::process::id());
    let mut started = 0;
    let mut killed = 0;
    let mut problems = 0;
    let mut looked = 0;
    let mut running: Vec<(Child, Option<Instant>)> = Vec::new();
    while Instant::now() < end || !running.is_empty() {
        while running.len() < workers && Instant::now() < end {
            started += 1;
            let life = 100 + next(&mut state) % 900;
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "worker", "--nocapture", "--test-threads=1"])
                .env("CIPHER_HAMMER_WORKER", &path)
                .env("CIPHER_HAMMER_SEED", started.to_string())
                .env("CIPHER_HAMMER_LIFE", life.to_string())
                .env(
                    "CIPHER_HAMMER_JOURNAL",
                    dir.path(&format!("journal-{started}")),
                )
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let doomed = next(&mut state) % 100 < kills;
            let at = Instant::now() + Duration::from_micros(next(&mut state) % (life * 1000));
            running.push((child, doomed.then_some(at)));
        }
        let mut left = Vec::new();
        for (mut child, at) in running {
            if at.is_some_and(|at| Instant::now() >= at) {
                child.kill().unwrap();
            }
            match child.try_wait().unwrap() {
                None => left.push((child, at)),
                Some(status) => {
                    use std::os::unix::process::ExitStatusExt;
                    let output = child.wait_with_output().unwrap();
                    let output = String::from_utf8_lossy(&output.stdout).into_owned();
                    problems += output.matches("PROBLEM").count();
                    if status.signal() == Some(9) {
                        killed += 1;
                    } else {
                        assert!(status.success(), "a worker failed: {output}");
                    }
                }
            }
        }
        running = left;
        // Never half a file, and never none.
        Safe::open(&std::fs::read(&path).unwrap(), credentials()).expect("opens at all times");
        looked += 1;
        std::thread::sleep(Duration::from_micros(500));
    }

    let mut acknowledged = BTreeSet::new();
    for number in 1..=started {
        // One that was killed at once has none.
        let journal = std::fs::read_to_string(dir.path(&format!("journal-{number}")));
        acknowledged.extend(journal.unwrap_or_default().lines().map(str::to_owned));
    }
    let (mut session, unlocked) = Session::open(storage(&path), credentials()).unwrap();
    let recovered = unlocked.recovered.len();
    if session.is_dirty() {
        assert_eq!(session.save().status, Status::Written);
    }
    let found = words(&on_disk(&path));
    let lost: Vec<_> = acknowledged.difference(&found).collect();
    // What a kill cost is only what nobody was told was saved; this counts
    // finished files left by it, which are collected after a minute.
    let left = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .filter(|e| {
            let name = e.as_ref().unwrap().file_name();
            name.to_string_lossy().ends_with(".tmp")
        })
        .count();
    println!(
        "{started} processes, {killed} killed, {} words acknowledged, {} lost, \
         {recovered} recovery copies at the end, {problems} problems, {left} temporary files, \
         opened {looked} times",
        acknowledged.len(),
        lost.len(),
    );
    assert!(lost.is_empty(), "lost {lost:?}");
    assert!(unlocked.unmerged.is_empty());
}
