// SPDX-License-Identifier: GPL-3.0-only
//! Safes made for the tests of searching, auditing and the browser.

#![allow(dead_code)]

use cipher_core::{Credentials, Kdf, NewSafeOptions, Safe, Uuid};

pub fn new_safe() -> Safe {
    Safe::create(NewSafeOptions {
        kdf: Kdf::Aes { rounds: 10 },
        ..NewSafeOptions::default()
    })
    .unwrap()
    .unlock_with(Credentials::password("p"))
    .unwrap()
}

pub fn root(safe: &Safe) -> Uuid {
    safe.root_uuid().unwrap()
}

pub fn entry(safe: &mut Safe, group: Uuid, title: &str, user: &str, url: &str) -> Uuid {
    let id = safe.add_entry(group, title, user, "secret").unwrap();
    safe.set_url(id, url).unwrap();
    id
}
