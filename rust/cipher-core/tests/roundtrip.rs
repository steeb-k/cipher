// SPDX-License-Identifier: GPL-3.0-only
//! Every safe that can be found is written back and has to stay the same.
//!
//! `tests/data/formats` is part of the repository; see its README. The corpus
//! and the probe files are in the test lab (`~/cipher-testlab`, or
//! `CIPHER_TESTLAB`) and are skipped where there is none.
//!
//! With `CIPHER_REWRITE_DIR` set, the rewritten safes and a list of them are
//! left there for `tests/cross_check.py`.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use cipher_core::{Kdf, KdfSeed, NewSafeOptions, OuterCipher, Safe};
use common::{lab, round_trip, safes, Manifest, Unlock};

fn formats() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/formats")
}

struct Run {
    failures: Vec<String>,
    total: usize,
    list: Vec<serde_json::Value>,
}

/// A line of the list that `tests/cross_check.py` reads.
fn listed(original: &Path, rewritten: &Path, unlock: &Unlock, rotated: bool) -> serde_json::Value {
    serde_json::json!({
        "original": original,
        "rewritten": rewritten,
        "password": unlock.password,
        "key_file": unlock.key_file,
        "seed_rotated": rotated,
    })
}

fn run(label: &str, files: Vec<(PathBuf, Unlock)>) -> Run {
    let out = std::env::var_os("CIPHER_REWRITE_DIR").map(|dir| PathBuf::from(dir).join(label));
    if let Some(out) = &out {
        std::fs::create_dir_all(out).unwrap();
    }
    let mut run = Run {
        failures: Vec::new(),
        total: files.len(),
        list: Vec::new(),
    };
    for (number, (file, unlock)) in files.into_iter().enumerate() {
        let contents = std::fs::read(&file).unwrap();
        match round_trip(&contents, &unlock) {
            Err(error) => run.failures.push(format!("{}: {error}", file.display())),
            Ok(written) => {
                if let Some(out) = &out {
                    let name = file.file_name().unwrap().to_str().unwrap();
                    for (seed, written) in ["kept", "rotated"].iter().zip(written) {
                        let rewritten = out.join(format!("{number:03}-{seed}-{name}"));
                        std::fs::write(&rewritten, written).unwrap();
                        let rotated = *seed == "rotated";
                        run.list.push(listed(&file, &rewritten, &unlock, rotated));
                    }
                }
            }
        }
    }
    if let Some(out) = &out {
        std::fs::write(
            out.join("list.json"),
            serde_json::to_vec_pretty(&run.list).unwrap(),
        )
        .unwrap();
    }
    eprintln!(
        "{label}: {} of {} round trip",
        run.total - run.failures.len(),
        run.total
    );
    run
}

#[test]
fn the_formats_in_the_repository_round_trip() {
    let files = safes(&formats());
    assert!(files.len() >= 10);
    let run = run("formats", files);
    assert!(run.failures.is_empty(), "{:#?}", run.failures);
}

#[test]
fn the_formats_in_the_repository_cover_what_is_supported() {
    let mut seen = BTreeSet::new();
    for (file, unlock) in safes(&formats()) {
        let safe = Safe::open(&std::fs::read(&file).unwrap(), unlock.credentials()).unwrap();
        let kdf = match safe.kdf().unwrap() {
            Kdf::Aes { .. } => "aes",
            Kdf::Argon2 { id: false, .. } => "argon2d",
            Kdf::Argon2 { id: true, .. } => "argon2id",
        };
        seen.insert(format!(
            "{} {:?}",
            safe.version().major,
            safe.cipher().unwrap()
        ));
        seen.insert(format!("{} {kdf}", safe.version().major));
        seen.insert(format!("gzip {}", safe.compressed().unwrap()));
    }
    for wanted in [
        "3 Aes256",
        "3 aes",
        "4 Aes256",
        "4 ChaCha20",
        "4 Twofish",
        "4 aes",
        "4 argon2d",
        "4 argon2id",
        "gzip true",
        "gzip false",
    ] {
        assert!(seen.contains(wanted), "no {wanted} among {seen:#?}");
    }
}

#[test]
fn the_corpus_round_trips() {
    let Some(corpus) = lab("spike/corpus") else {
        return;
    };
    let files = safes(&corpus);
    let run = run("corpus", files);
    assert!(run.failures.is_empty(), "{:#?}", run.failures);
}

/// Each of these has one unusual thing in its XML, and all of them are well
/// formed.
#[test]
fn the_probe_files_round_trip() {
    let Some(verify) = lab("spike/verify") else {
        return;
    };
    let manifest = Manifest::load(&verify.join("probe-manifest.toml"));
    let mut files = Vec::new();
    for directory in ["probe", "bad"] {
        for entry in std::fs::read_dir(verify.join(directory)).unwrap() {
            let file = entry.unwrap().path();
            if file.extension().is_some_and(|e| e == "kdbx") {
                let unlock = manifest.unlock(&file);
                files.push((file, unlock));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let run = run("probes", files);
    assert!(run.failures.is_empty(), "{:#?}", run.failures);
}

/// Safes made from nothing have no original; they are compared with
/// themselves, which shows that other programs can open them.
#[test]
fn new_safes_for_the_cross_check() {
    let Some(out) = std::env::var_os("CIPHER_REWRITE_DIR") else {
        return;
    };
    let out = PathBuf::from(out).join("new");
    std::fs::create_dir_all(&out).unwrap();
    let unlock = Unlock {
        password: Some("new".into()),
        key_file: None,
    };
    let argon2 = |id| Kdf::Argon2 {
        id,
        memory: 1 << 20,
        iterations: 2,
        parallelism: 2,
        version: 0x13,
    };
    let mut list = Vec::new();
    for cipher in [
        OuterCipher::Aes256,
        OuterCipher::ChaCha20,
        OuterCipher::Twofish,
    ] {
        for (kdf_name, kdf) in [
            ("argon2d", argon2(false)),
            ("argon2id", argon2(true)),
            ("aes", Kdf::Aes { rounds: 100 }),
        ] {
            let options = NewSafeOptions {
                cipher,
                kdf,
                ..NewSafeOptions::default()
            };
            let mut safe = Safe::create(options)
                .unwrap()
                .unlock_with(unlock.credentials())
                .unwrap();
            let file = out.join(format!("{cipher:?}-{kdf_name}.kdbx"));
            std::fs::write(&file, safe.serialize(KdfSeed::Keep).unwrap()).unwrap();
            list.push(listed(&file, &file, &unlock, false));
        }
    }
    std::fs::write(out.join("list.json"), serde_json::to_vec(&list).unwrap()).unwrap();
}
