// SPDX-License-Identifier: GPL-3.0-only
//! Two devices that save by themselves, as the application does by default,
//! have to come to rest: a file that is written without end is uploaded without
//! end.

use cipher_core::{Credentials, FileStorage, Safe, Session, Status, Uuid};

fn unlock(path: &std::path::Path) -> Session<FileStorage> {
    let mut session = Session::new(FileStorage::new(path));
    session.unlock(Credentials::password("pw")).expect("opens");
    session
}

/// What the watch timer does. Returns whether the file was written.
fn tick(session: &mut Session<FileStorage>) -> bool {
    session.refresh();
    session.is_dirty() && session.save().status == Status::Written
}

#[test]
fn two_devices_that_save_by_themselves_come_to_rest() {
    let directory = std::env::temp_dir().join(format!("cipher-quiet-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("safe.kdbx");
    let new = Safe::create(Default::default()).unwrap();
    let mut safe = new.unlock_with(Credentials::password("pw")).unwrap();
    let root = safe.root_uuid().unwrap();
    let ids: Vec<Uuid> = (0..3)
        .map(|n| safe.add_entry(root, &format!("e{n}"), "", "").unwrap())
        .collect();
    Session::create(FileStorage::new(&path), safe, true).unwrap();
    let (mut one, mut two) = (unlock(&path), unlock(&path));

    type Change = fn(&mut Safe, &[Uuid]);
    let changes: [(Change, Change); 4] = [
        (|_, _| {}, |_, _| {}),
        (
            |safe, ids| safe.set_name(ids[0], "x").map(drop).unwrap(),
            |_, _| {},
        ),
        (
            |safe, ids| safe.set_name(ids[0], "y").map(drop).unwrap(),
            |safe, ids| safe.set_name(ids[0], "z").map(drop).unwrap(),
        ),
        (
            |safe, ids| safe.set_name(ids[1], "y").map(drop).unwrap(),
            |safe, ids| {
                safe.trash(ids[2]).unwrap();
            },
        ),
    ];
    for (round, (mine, theirs)) in changes.into_iter().enumerate() {
        // Entries are looked at on both, at different times.
        for (session, id) in [(&mut one, ids[1]), (&mut two, ids[0])] {
            std::thread::sleep(std::time::Duration::from_millis(1100));
            session.edit_quietly(|safe| safe.touch(id, false).is_ok());
        }
        one.edit(|safe| mine(safe, &ids));
        two.edit(|safe| theirs(safe, &ids));
        let mut writes = Vec::new();
        for _ in 0..8 {
            writes.push(tick(&mut one));
            writes.push(tick(&mut two));
        }
        println!("round {round}: {writes:?}");
        assert!(
            writes[4..].iter().all(|written| !written),
            "round {round} goes on: {writes:?}"
        );
        if round == 0 {
            assert!(!writes.contains(&true), "looking wrote the file");
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}
