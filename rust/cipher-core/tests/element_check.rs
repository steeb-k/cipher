// SPDX-License-Identifier: GPL-3.0-only
//! `tests/test_element.py` of the Python application, on the same database.

mod support;

use cipher_core::{Color, Credentials, Safe};
use support::*;

const DATABASE_PASSWORD: &str = "dYIhZjdqNiVcGLDr";

fn database() -> Safe {
    let file = include_bytes!("data/Test2Groups.kdbx");
    assert!(Safe::open(file, Credentials::password("wrong password")).is_err());
    Safe::open(file, Credentials::password(DATABASE_PASSWORD)).unwrap()
}

fn subgroups(safe: &Safe) -> Vec<cipher_core::Uuid> {
    safe.root_group()
        .unwrap()
        .subgroups()
        .map(|g| g.uuid().unwrap())
        .collect()
}

#[test]
fn test_add_group() {
    let mut safe = database();
    let top = root(&safe);
    let before = subgroups(&safe).len();
    let new = safe.add_group(top, "a new group", None, "").unwrap();
    assert_eq!(subgroups(&safe).len(), before + 1);
    let group = safe.group(new).unwrap();
    assert_eq!(group.notes(), "");
    assert_eq!(group.name(), "a new group");
    assert_eq!(safe.path_of(new).unwrap(), ["a new group"]);

    safe.set_name(new, "group renamed").unwrap();
    assert_eq!(safe.group(new).unwrap().name(), "group renamed");
    assert_eq!(safe.path_of(new).unwrap(), ["group renamed"]);

    let parent = subgroups(&safe)[0];
    assert_ne!(safe.parent_of(new), Some(parent));
    safe.move_to(new, parent).unwrap();
    assert_eq!(safe.parent_of(new), Some(parent));
    let name = safe.group(parent).unwrap().name();
    assert_eq!(safe.path_of(new).unwrap(), [name.as_str(), "group renamed"]);
}

#[test]
fn test_delete_group() {
    let mut safe = database();
    let top = root(&safe);
    let before = subgroups(&safe).len();
    assert!(before > 0);
    safe.delete(*subgroups(&safe).last().unwrap()).unwrap();
    assert_eq!(subgroups(&safe).len(), before - 1);
    let tmp = safe.add_group(top, "tmp", None, "").unwrap();
    assert_eq!(subgroups(&safe).len(), before);
    safe.delete(tmp).unwrap();
    assert_eq!(subgroups(&safe).len(), before - 1);
}

#[test]
fn test_add_entry() {
    let mut safe = database();
    let top = root(&safe);
    let count = |safe: &Safe| safe.root_group().unwrap().entries().count();
    let before = count(&safe);
    let new = safe
        .add_entry(top, "a new group", "username", "password")
        .unwrap();
    assert_eq!(count(&safe), before + 1);
    let added = safe.entry(new).unwrap();
    assert_eq!(*added.username().unwrap(), "username");
    assert_eq!(password(&added), "password");
    assert_eq!(title(&added), "a new group");
    assert!(added.notes().is_none());
    assert_eq!(safe.path_of(new).unwrap(), ["a new group"]);

    safe.set_name(new, "entry renamed").unwrap();
    assert_eq!(safe.path_of(new).unwrap(), ["entry renamed"]);

    assert_eq!(safe.entry(new).unwrap().icon(), Some(0));
    safe.set_icon(new, 42).unwrap();
    assert_eq!(safe.entry(new).unwrap().icon(), Some(42));

    assert_eq!(safe.entry(new).unwrap().color(), Color::None);
    safe.set_color(new, Color::Blue).unwrap();
    assert_eq!(safe.entry(new).unwrap().color(), Color::Blue);

    safe.duplicate_entry(new, "entry renamed - Clone").unwrap();
    assert_eq!(count(&safe), before + 2);

    let parent = subgroups(&safe)[0];
    safe.move_to(new, parent).unwrap();
    assert_eq!(safe.parent_of(new), Some(parent));
    let name = safe.group(parent).unwrap().name();
    assert_eq!(safe.path_of(new).unwrap(), [name.as_str(), "entry renamed"]);
}

#[test]
fn test_delete_entry() {
    let mut safe = database();
    let top = root(&safe);
    let count = |safe: &Safe| safe.root_group().unwrap().entries().count();
    let tmp = safe.add_entry(top, "first", "", "").unwrap();
    let before = count(&safe);
    safe.delete(tmp).unwrap();
    assert_eq!(count(&safe), before - 1);
    let tmp = safe.add_entry(top, "tmp", "", "").unwrap();
    assert_eq!(count(&safe), before);
    safe.delete(tmp).unwrap();
    assert_eq!(count(&safe), before - 1);
}
