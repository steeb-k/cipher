// SPDX-License-Identifier: GPL-3.0-only
//! Shared by the tests that write safes back and compare.

// Not every test uses all of this.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cipher_core::kdbx::{field, Header, InnerField};
use cipher_core::xml::Document;
use cipher_core::{Credentials, KdfSeed, KeySource, Safe};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Default, Deserialize)]
pub struct Manifest {
    default_password: Option<String>,
    default_key_file: Option<PathBuf>,
    #[serde(default)]
    files: BTreeMap<String, ManifestEntry>,
}

#[derive(Default, Deserialize)]
struct ManifestEntry {
    password: Option<String>,
    key_file: Option<PathBuf>,
    #[serde(default)]
    no_password: bool,
    #[serde(default)]
    no_key_file: bool,
}

/// How to unlock one file.
#[derive(Clone)]
pub struct Unlock {
    pub password: Option<String>,
    pub key_file: Option<PathBuf>,
}

impl Unlock {
    pub fn credentials(&self) -> Credentials {
        let credentials = Credentials::new(self.password.clone());
        match &self.key_file {
            Some(path) => credentials.with_key(std::fs::read(path).unwrap(), KeySource::Fixed),
            None => credentials,
        }
    }
}

impl Manifest {
    pub fn load(path: &Path) -> Self {
        let mut manifest: Self =
            toml::from_str(&std::fs::read_to_string(path).unwrap()).expect("manifest");
        let base = path.parent().unwrap();
        let fix = |p: &mut Option<PathBuf>| {
            if let Some(p) = p {
                *p = base.join(&p);
            }
        };
        fix(&mut manifest.default_key_file);
        for entry in manifest.files.values_mut() {
            fix(&mut entry.key_file);
        }
        manifest
    }

    pub fn unlock(&self, file: &Path) -> Unlock {
        let name = file.file_name().unwrap().to_str().unwrap();
        let entry = self.files.get(name);
        let password = if entry.is_some_and(|e| e.no_password) {
            None
        } else {
            entry
                .and_then(|e| e.password.clone())
                .or_else(|| self.default_password.clone())
        };
        let default_key_file = match entry {
            Some(e) if e.no_key_file => None,
            _ => self.default_key_file.clone(),
        };
        Unlock {
            password,
            key_file: entry.and_then(|e| e.key_file.clone()).or(default_key_file),
        }
    }
}

/// The `.kdbx` files in `directory` and in the directories in it, each with
/// the manifest that is nearest: its own directory's, or the parent's.
pub fn safes(directory: &Path) -> Vec<(PathBuf, Unlock)> {
    let mut directories = vec![directory.to_owned()];
    let mut files = Vec::new();
    while let Some(current) = directories.pop() {
        for entry in std::fs::read_dir(&current).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|e| e == "kdbx") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
        .into_iter()
        .map(|file| {
            let own = file.parent().unwrap().join("manifest.toml");
            let manifest = if own.exists() {
                own
            } else {
                directory.join("manifest.toml")
            };
            let unlock = Manifest::load(&manifest).unlock(&file);
            (file, unlock)
        })
        .collect()
}

/// The test lab outside the repository, if this computer has it.
pub fn lab(directory: &str) -> Option<PathBuf> {
    let root = std::env::var_os("CIPHER_TESTLAB").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("cipher-testlab"),
        PathBuf::from,
    );
    let path = root.join(directory);
    if path.is_dir() {
        Some(path)
    } else {
        eprintln!("SKIPPED: {} is not here", path.display());
        None
    }
}

/// The document with the KDBX 3.1 header hash, which has to change, blanked.
fn without_header_hash(document: &Document) -> Document {
    let mut document = document.clone();
    if let Some(hash) = document
        .root
        .child_mut("Meta")
        .and_then(|meta| meta.child_mut("HeaderHash"))
    {
        hash.set_text("");
    }
    document
}

fn header_hash_is_right(safe: &Safe, file: &[u8]) -> Result<(), String> {
    if safe.version().major != 3 {
        return Ok(());
    }
    let stated = safe
        .document()
        .root
        .child("Meta")
        .and_then(|meta| meta.child("HeaderHash"))
        .and_then(|hash| hash.text());
    let Some(stated) = stated else {
        return Ok(());
    };
    let (_, length) = Header::parse(file).map_err(|e| e.to_string())?;
    if *stated == BASE64.encode(Sha256::digest(&file[..length])) {
        Ok(())
    } else {
        Err("Meta/HeaderHash is not the hash of the header".into())
    }
}

fn check(name: &str, ok: bool) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(name.to_owned())
    }
}

/// Compare what was opened before and after a save.
fn compare(before: &Safe, after: &Safe, seed: KdfSeed) -> Result<(), String> {
    check(
        "the tree changed",
        without_header_hash(before.document()) == without_header_hash(after.document()),
    )?;
    check("version", before.version() == after.version())?;
    check("cipher", before.cipher().ok() == after.cipher().ok())?;
    check("kdf", before.kdf().ok() == after.kdf().ok())?;
    check(
        "compression",
        before.compressed().ok() == after.compressed().ok(),
    )?;
    let same_seed = before.kdf_seed().ok() == after.kdf_seed().ok();
    check("kdf seed", same_seed == (seed == KdfSeed::Keep))?;

    let (old, new) = (&before.container().header, &after.container().header);
    let ids = |header: &Header| header.fields.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    check("header fields", ids(old) == ids(new))?;
    let drawn: &[u8] = &[
        field::MASTER_SEED,
        field::ENCRYPTION_IV,
        field::PROTECTED_STREAM_KEY,
        field::STREAM_START_BYTES,
    ];
    let rotated: &[u8] = &[field::TRANSFORM_SEED, field::KDF_PARAMETERS];
    for ((id, a), (_, b)) in old.fields.iter().zip(&new.fields) {
        let changes = drawn.contains(id)
            || (seed == KdfSeed::Rotate
                && rotated.contains(id)
                && (old.version.major == 3) == (*id == field::TRANSFORM_SEED));
        if changes {
            check(&format!("header field {id} was not drawn anew"), a != b)?;
            check(&format!("header field {id} length"), a.len() == b.len())?;
        } else {
            check(&format!("header field {id} changed"), a == b)?;
        }
    }

    let (old, new) = (&before.container().inner, &after.container().inner);
    check("inner fields", old.len() == new.len())?;
    for (a, b) in old.iter().zip(new) {
        if a.id == InnerField::STREAM_KEY {
            check("stream key kept", a.data != b.data)?;
        } else {
            check("an inner field changed", a == b)?;
        }
    }
    Ok(())
}

/// Open, save and reopen, once keeping the KDF seed and once rotating it.
/// Returns what was written, with the seed kept and then with it rotated.
pub fn round_trip(contents: &[u8], unlock: &Unlock) -> Result<[Vec<u8>; 2], String> {
    let open = |bytes: &[u8]| {
        Safe::open(bytes, unlock.credentials()).map_err(|error| format!("open: {error}"))
    };
    let before = open(contents)?;
    let mut files = [Vec::new(), Vec::new()];
    for (file, seed) in files.iter_mut().zip([KdfSeed::Keep, KdfSeed::Rotate]) {
        let mut safe = open(contents)?;
        let written = safe
            .serialize(seed)
            .map_err(|error| format!("save: {error}"))?;
        let after = open(&written)?;
        compare(&before, &after, seed).map_err(|e| format!("{seed:?}: {e}"))?;
        header_hash_is_right(&after, &written)?;
        // What is in memory has to describe the file just written.
        compare(&safe, &after, KdfSeed::Keep)
            .err()
            .filter(|e| e.contains("tree") || e == "kdf seed")
            .map_or(Ok(()), |e| Err(format!("in memory: {e}")))?;
        *file = written;
    }
    Ok(files)
}
