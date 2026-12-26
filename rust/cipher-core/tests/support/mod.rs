// SPDX-License-Identifier: GPL-3.0-only
//! Shared by the tests of the model and of merging.

#![allow(dead_code)]

use std::path::PathBuf;

use cipher_core::{
    Credentials, EntryRef, Kdf, KdfSeed, NewSafeOptions, OuterCipher, Safe, Time, TimeField, Uuid,
};

pub const PASSWORD: &str = "check";
pub const ICON: &[u8] = b"\x89PNG\r\n\x1a\nA\x89PNG\r\n\x1a\nA\x89PNG\r\n\x1a\nA";
pub const ICON_B: &[u8] = b"\x89PNG\r\n\x1a\nB\x89PNG\r\n\x1a\nB\x89PNG\r\n\x1a\nB";

pub fn cheap_kdf() -> Kdf {
    Kdf::Argon2 {
        id: false,
        memory: 1 << 20,
        iterations: 1,
        parallelism: 1,
        version: 0x13,
    }
}

pub fn credentials() -> Credentials {
    Credentials::password(PASSWORD)
}

/// A new safe with a key derivation that is quick.
pub fn new_safe() -> Safe {
    Safe::create(NewSafeOptions {
        kdf: cheap_kdf(),
        cipher: OuterCipher::ChaCha20,
        ..NewSafeOptions::default()
    })
    .unwrap()
    .unlock_with(credentials())
    .unwrap()
}

/// Write a safe out and read it back, as saving and reloading would. What is
/// written is verified the way the application has to before replacing a file.
pub fn reopen(safe: &mut Safe) -> Safe {
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    safe.verify_written(&file, &credentials()).unwrap();
    Safe::open(&file, credentials()).unwrap()
}

pub fn open(file: &[u8]) -> Safe {
    Safe::open(file, credentials()).unwrap()
}

pub fn root(safe: &Safe) -> Uuid {
    safe.root_uuid().unwrap()
}

pub fn title(entry: &EntryRef) -> String {
    entry.title().map(|t| t.to_string()).unwrap_or_default()
}

pub fn password(entry: &EntryRef) -> String {
    entry.password().map(|t| t.to_string()).unwrap_or_default()
}

pub fn titles(safe: &Safe) -> Vec<String> {
    let mut titles: Vec<String> = safe.entries().map(|e| title(&e)).collect();
    titles.sort();
    titles
}

pub fn entry(safe: &Safe, wanted: &str) -> Uuid {
    safe.entries()
        .find(|e| title(e) == wanted)
        .unwrap_or_else(|| panic!("no entry {wanted}"))
        .uuid()
        .unwrap()
}

pub fn group(safe: &Safe, wanted: &str) -> Option<Uuid> {
    safe.groups().find(|g| g.name() == wanted)?.uuid()
}

/// Make an entry or group look modified some seconds from now.
pub fn later(safe: &mut Safe, id: Uuid, seconds: i64) {
    safe.set_time(id, TimeField::Modified, Time::now().plus(seconds))
        .unwrap();
}

/// The data of an entry's attachments.
pub fn data(safe: &Safe, id: Uuid) -> Vec<Vec<u8>> {
    safe.entry(id)
        .unwrap()
        .attachments()
        .unwrap()
        .into_iter()
        .map(|a| a.data.to_vec())
        .collect()
}

pub fn history_passwords(safe: &Safe, id: Uuid) -> Vec<String> {
    safe.entry(id)
        .unwrap()
        .history()
        .map(|e| password(&e))
        .collect()
}

/// Where the checks by other programs look, if they were asked for.
pub fn out_dir() -> Option<PathBuf> {
    std::env::var_os("CIPHER_REWRITE_DIR").map(PathBuf::from)
}

/// Keep a written safe for `verify_independently.py` and
/// `check_model_outputs.py`, with what it has to show.
pub fn emit(safe: &mut Safe, name: &str) {
    emit_with(safe, name, PASSWORD);
}

/// [`emit`] for a safe whose password is another one.
pub fn emit_with(safe: &mut Safe, name: &str, password: &str) {
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    safe.verify_written(&file, &Credentials::password(password))
        .unwrap();
    emit_file(&file, name, password);
}

/// [`emit`] for a file that is written already.
pub fn emit_file(file: &[u8], name: &str, password: &str) {
    let Some(out) = out_dir() else {
        return;
    };
    let out = out.join("model").join(name);
    std::fs::create_dir_all(&out).unwrap();
    let path = out.join(format!("{name}.kdbx"));
    std::fs::write(&path, file).unwrap();
    let list = serde_json::json!([{
        "original": path, "rewritten": path, "password": password,
        "key_file": null, "seed_rotated": false,
    }]);
    std::fs::write(out.join("list.json"), list.to_string()).unwrap();
    let again = Safe::open(file, Credentials::password(password)).unwrap();
    let expected = serde_json::json!({
        "file": path,
        "password": password,
        "entries": titles(&again),
        "history": again
            .entries()
            .map(|e| (title(&e), e.history().count()))
            .collect::<Vec<_>>(),
    });
    std::fs::write(out.join("expected.json"), expected.to_string()).unwrap();
}

fn hex_digest(data: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The digests of a KDBX 3.1 pool in the order it is written.
pub fn positional_digests(safe: &Safe) -> Vec<String> {
    use base64::Engine as _;
    use std::io::Read as _;
    safe.document()
        .root
        .child("Meta")
        .and_then(|meta| meta.child("Binaries"))
        .into_iter()
        .flat_map(|binaries| binaries.children_named("Binary"))
        .map(|binary| {
            let mut data = base64::engine::general_purpose::STANDARD
                .decode(binary.bytes().as_slice())
                .unwrap();
            if binary.attribute("Compressed") == Some("True") && !data.is_empty() {
                let mut plain = Vec::new();
                flate2::read::GzDecoder::new(data.as_slice())
                    .read_to_end(&mut plain)
                    .unwrap();
                data = plain;
            }
            hex_digest(&data)
        })
        .collect()
}

/// The pool of attachments by number, as digests.
pub fn digests(safe: &Safe) -> std::collections::HashMap<String, String> {
    if safe.version().major >= 4 {
        return safe
            .container()
            .binaries()
            .enumerate()
            .map(|(number, data)| (number.to_string(), hex_digest(data)))
            .collect();
    }
    safe.document()
        .root
        .child("Meta")
        .and_then(|meta| meta.child("Binaries"))
        .into_iter()
        .flat_map(|binaries| binaries.children_named("Binary"))
        .filter_map(|binary| binary.attribute("ID").map(str::to_owned))
        .zip(positional_digests(safe))
        .collect()
}
