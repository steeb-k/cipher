// SPDX-License-Identifier: GPL-3.0-only
//! A process that saves, takes backups and is killed at random, again and
//! again. After each kill the file and both backups have to be whole versions
//! of the file, and neither backup may be gone or older than it was.
//!
//! `CIPHER_BACKUP_KILLS` changes how often.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use cipher_core::{BackupKind, FileStorage, Storage as _};
use sha2::{Digest as _, Sha256};

/// Large enough that a kill often lands in the middle of a write.
const SIZE: usize = 200_000;

static DAY: AtomicU64 = AtomicU64::new(0);
static SECOND: AtomicU64 = AtomicU64::new(0);

fn stamp() -> String {
    let (day, second) = (DAY.load(Relaxed), SECOND.fetch_add(1, Relaxed));
    format!(
        "{}-{:02}-{:02} {:02}-{:02}-{:02}",
        2026 + day / 336,
        day / 28 % 12 + 1,
        day % 28 + 1,
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

fn version(number: u64) -> Vec<u8> {
    let mut bytes = format!("{number}\n").into_bytes();
    bytes.resize(SIZE, b'.');
    bytes
}

/// Which version this is, if it is a whole one.
fn number_of(path: &Path) -> u64 {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let text = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
    let number: u64 = std::str::from_utf8(text).unwrap().parse().unwrap();
    assert!(bytes == version(number), "half of {number} at {path:?}");
    number
}

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state >> 11
}

/// Not a test of its own; it does nothing unless started by the one below.
#[test]
fn worker() {
    let Some(root) = std::env::var_os("CIPHER_BACKUP_WORKER").map(PathBuf::from) else {
        return;
    };
    let number = |name: &str| std::env::var(name).unwrap().parse::<u64>().unwrap();
    let mut state = number("CIPHER_BACKUP_SEED").wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let first_day = number("CIPHER_BACKUP_DAY");
    DAY.store(first_day, Relaxed);
    let path = root.join("safe.kdbx");
    let backups = root.join("backups");
    let storage = FileStorage::new(&path);
    let end = Instant::now() + Duration::from_secs(2);
    let mut current = number_of(&path);
    while Instant::now() < end {
        match next(&mut state) % 8 {
            0 => storage.arm_backup(&backups, stamp),
            1 => {
                let day = DAY.load(Relaxed);
                DAY.store((day + 1).min(first_day + 3), Relaxed);
            }
            _ => {
                let was = Sha256::digest(version(current)).into();
                storage
                    .replace(&version(current + 1), Some(&was))
                    .expect("saved");
                current += 1;
                assert!(storage.take_backup_failure().is_none());
            }
        }
    }
}

#[test]
fn processes_that_are_killed_lose_neither_backup() {
    let kills: u64 = std::env::var("CIPHER_BACKUP_KILLS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(150);
    let root = std::env::temp_dir().join(format!("cipher-backup-kills-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let path = root.join("safe.kdbx");
    let backups = root.join("backups");
    fs::write(&path, version(0)).unwrap();
    let storage = FileStorage::new(&path);
    let (mut file, mut recent, mut daily) = (0, None, None);
    let mut state = 7_u64;
    for round in 0..kills {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "worker", "--nocapture"])
            .env("CIPHER_BACKUP_WORKER", &root)
            .env("CIPHER_BACKUP_SEED", (round + 1).to_string())
            .env("CIPHER_BACKUP_DAY", (round * 4).to_string())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(5 + next(&mut state) % 45));
        // Gone already only if it failed.
        assert!(
            child.try_wait().unwrap().is_none(),
            "round {round}: the worker stopped by itself"
        );
        child.kill().unwrap();
        child.wait().unwrap();

        let now = number_of(&path);
        assert!(now >= file, "round {round}: the file went back");
        file = now;
        let listed = storage.backups(&backups).unwrap();
        let of = |kind| {
            listed
                .iter()
                .find(|backup| backup.kind == kind)
                .map(|backup| number_of(&backup.path))
        };
        let (new_recent, new_daily) = (of(BackupKind::Recent), of(BackupKind::Daily));
        assert!(
            new_recent >= recent,
            "round {round}: {recent:?} {new_recent:?}"
        );
        assert!(new_daily >= daily, "round {round}: {daily:?} {new_daily:?}");
        assert!(new_recent.is_none_or(|number| number <= file));
        if let (Some(recent), Some(daily)) = (new_recent, new_daily) {
            assert!(daily < recent, "round {round}: {daily} {recent}");
        }
        (recent, daily) = (new_recent, new_daily);
    }
    assert!(recent.is_some() && daily.is_some(), "{recent:?} {daily:?}");
    // The next save that is let finish leaves the two and nothing else.
    DAY.store(kills * 4 + 10, Relaxed);
    storage.arm_backup(&backups, stamp);
    let was = Sha256::digest(version(file)).into();
    storage.replace(&version(file + 1), Some(&was)).unwrap();
    let own: Vec<_> = fs::read_dir(&backups).unwrap().collect();
    assert_eq!(own.len(), 1);
    let own = own[0].as_ref().unwrap().path();
    assert_eq!(fs::read_dir(own).unwrap().count(), 2);
    fs::remove_dir_all(root).unwrap();
}
