// SPDX-License-Identifier: GPL-3.0-only
//! Safes written by pykeepass have to open here, with the same key bytes.
//!
//! The data comes from `tests/make_key_fixtures.py`.

use std::path::PathBuf;

use cipher_core::{
    inner_xml, kdf_seed, key_file_element, Credentials, Error, KdfSeed, KeySource, Safe,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

struct Fixture {
    name: String,
    contents: Vec<u8>,
    password: Option<String>,
    key: Option<Vec<u8>>,
    kdf_salt: String,
    version: u64,
}

impl Fixture {
    fn source(&self) -> KeySource {
        if self.name.contains("yubikey") {
            KeySource::ChallengeResponse
        } else {
            KeySource::Fixed
        }
    }

    fn credentials(&self) -> Credentials {
        self.with(self.password.clone(), self.key.clone())
    }

    fn with(&self, password: Option<String>, key: Option<Vec<u8>>) -> Credentials {
        let credentials = Credentials::new(password);
        match key {
            Some(key) => credentials.with_key(key, self.source()),
            None => credentials,
        }
    }
}

fn data() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/keys")
}

fn json(name: &str) -> Vec<Value> {
    serde_json::from_slice(&std::fs::read(data().join(name)).unwrap()).unwrap()
}

fn string(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn fixtures() -> Vec<Fixture> {
    json("manifest.json")
        .iter()
        .map(|item| Fixture {
            name: string(&item["name"]).unwrap(),
            contents: std::fs::read(data().join(string(&item["database"]).unwrap())).unwrap(),
            password: string(&item["password"]),
            key: string(&item["key"]).map(|key| std::fs::read(data().join(key)).unwrap()),
            kdf_salt: string(&item["kdf_salt"]).unwrap(),
            version: item["version"][0].as_u64().unwrap(),
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn has_entry(safe: &Safe) -> bool {
    safe.entries()
        .any(|entry| entry.title().is_some_and(|title| *title == "entry"))
}

fn assert_refused(fixture: &Fixture, credentials: Credentials, what: &str) {
    assert!(
        Safe::open(&fixture.contents, credentials).is_err(),
        "{}: opened with {what}",
        fixture.name
    );
}

fn assert_all_open(fixtures: impl Iterator<Item = Fixture>) {
    let failures: Vec<String> = fixtures
        .filter_map(
            |fixture| match Safe::open(&fixture.contents, fixture.credentials()) {
                Ok(safe) if has_entry(&safe) => None,
                Ok(_) => Some(format!("{}: entry missing", fixture.name)),
                Err(error) => Some(format!("{}: {error}", fixture.name)),
            },
        )
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn every_kdbx4_safe_opens() {
    assert_all_open(fixtures().into_iter().filter(|f| f.version == 4));
}

/// pykeepass writes dates in KDBX 3.1 as `2026-12-26T15:27:08.940374+00:00`.
#[test]
fn every_kdbx31_safe_opens() {
    assert_all_open(fixtures().into_iter().filter(|f| f.version == 3));
}

/// Decryption alone, without reading the XML.
#[test]
fn every_safe_decrypts() {
    for fixture in fixtures() {
        let xml = inner_xml(&fixture.contents, &fixture.credentials());
        assert!(xml.is_ok(), "{}: {:?}", fixture.name, xml.err());
    }
}

#[test]
fn wrong_keys_are_refused() {
    for fixture in fixtures() {
        let password = &fixture.password;
        let key = &fixture.key;

        let wrong = fixture.with(Some("wrong".into()), key.clone());
        assert_refused(&fixture, wrong, "a wrong password");

        let wrong = fixture.with(password.clone(), Some(b"not the key".to_vec()));
        assert_refused(&fixture, wrong, "a wrong key");

        // Losing the last byte stands for a wrong hardware answer. XML key
        // files are left out, where it is only the final newline.
        if let Some(key) = key
            .as_deref()
            .filter(|key| !(key.is_empty() || key.starts_with(b"<?xml") && key.ends_with(b"\n")))
        {
            let wrong = fixture.with(password.clone(), Some(key[..key.len() - 1].to_vec()));
            assert_refused(&fixture, wrong, "a shortened key");
        }
    }
}

#[test]
fn an_empty_password_differs_from_none() {
    for fixture in fixtures() {
        let password = match fixture.name.as_str() {
            "key-only-empty-password" => None,
            "key-only-no-password" => Some(String::new()),
            _ => continue,
        };
        let other = fixture.with(password, fixture.key.clone());
        assert_refused(&fixture, other, "the other kind of no password");
    }
}

#[test]
fn the_kdf_seed_is_read_without_credentials() {
    for fixture in fixtures() {
        let seed = kdf_seed(&fixture.contents).unwrap();
        assert_eq!(hex(&seed), fixture.kdf_salt, "{}", fixture.name);
    }
}

#[test]
fn a_damaged_header_is_an_error_not_a_panic() {
    let contents = &fixtures()[0].contents;
    let needed = (0..contents.len())
        .find(|&length| kdf_seed(&contents[..length]).is_ok())
        .unwrap();
    assert!(needed > 32);
    // Lengths and ids overwritten everywhere up to there.
    for at in 0..needed {
        for byte in [0, 1, 4, 11, 0x7f, 0xff] {
            let mut damaged = contents[..needed].to_vec();
            let end = (at + 4).min(needed);
            damaged[at..end].fill(byte);
            let _ = kdf_seed(&damaged);
        }
    }
    assert!(kdf_seed(b"not a database at all").is_err());
}

#[test]
fn key_bytes_are_read_as_pykeepass_reads_them() {
    let mut failures = Vec::new();
    for vector in json("vectors.json") {
        let input = unhex(vector["input"].as_str().unwrap());
        let ours = key_file_element(&input)
            .ok()
            .map(|element| hex(&Sha256::digest(element)));
        let theirs = string(&vector["composite"]);
        if ours != theirs {
            failures.push(format!(
                "{}: pykeepass {theirs:?}, here {ours:?}",
                vector["name"]
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Whether pykeepass 4.1.1 with libxml2 2.14.4 reads an XML key file or hashes
/// it, for XML declarations and encodings where `roxmltree` alone differs.
#[test]
fn xml_is_refused_where_libxml2_refuses_it() {
    let body =
        "<K><Meta><Version>1.0</Version></Meta><!-- \u{e9} --><Key><Data>QUJD</Data></Key></K>";
    let ascii = body.replace('\u{e9}', "e");
    let latin1: Vec<u8> = body.chars().map(|c| c as u8).collect();
    let utf16: Vec<u8> = format!("<?xml version=\"1.0\"?>{body}")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let with = |declaration: &str, body: &[u8]| [declaration.as_bytes(), body].concat();
    let encoding = |name: &str| format!("<?xml version=\"1.0\" encoding=\"{name}\"?>");

    let cases = [
        (true, with(&encoding("utf-8"), body.as_bytes())),
        (true, with(&encoding("us-ascii"), ascii.as_bytes())),
        (false, with(&encoding("us-ascii"), body.as_bytes())),
        (true, with(&encoding("iso-8859-1"), &latin1)),
        (false, with(&encoding("utf-8"), &latin1)),
        (false, with(&encoding("utf-16"), ascii.as_bytes())),
        (false, with(&encoding("bogus"), ascii.as_bytes())),
        (true, utf16),
        (true, with("<?xml\tversion='1.1' ?>", ascii.as_bytes())),
        (false, with("<?xml version=\"2.0\"?>", ascii.as_bytes())),
        (false, with("<?xml?>", ascii.as_bytes())),
        (
            false,
            with(
                "<?xml version=\"1.0\" standalone=\"maybe\"?>",
                ascii.as_bytes(),
            ),
        ),
        (false, with("<?XML version=\"1.0\"?>", ascii.as_bytes())),
    ];
    for (is_xml, input) in cases {
        let expected = if is_xml {
            b"ABC".to_vec()
        } else {
            Sha256::digest(&input).to_vec()
        };
        assert_eq!(
            key_file_element(&input).unwrap(),
            expected,
            "{}",
            String::from_utf8_lossy(&input)
        );
    }
}

/// The XML parser is recursive, and this used to end the whole process.
#[test]
fn deeply_nested_xml_does_not_overflow_the_stack() {
    let nested = |depth: usize| {
        format!(
            "<K><Meta><Version>1.0</Version></Meta>{}{}<Key><Data>QUJD</Data></Key></K>",
            "<a>".repeat(depth),
            "</a>".repeat(depth)
        )
    };
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            assert_eq!(key_file_element(nested(255).as_bytes()).unwrap(), b"ABC");
            // libxml2 allows 256 levels, so pykeepass hashes this one.
            let deeper = nested(256);
            assert_eq!(
                key_file_element(deeper.as_bytes()).unwrap(),
                Sha256::digest(&deeper).to_vec()
            );
            assert!(key_file_element(nested(100_000).as_bytes()).is_err());
            assert!(key_file_element("<a>".repeat(100_000).as_bytes()).is_err());
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn a_saved_safe_opens_with_the_same_key() {
    let out = std::env::var_os("CIPHER_SAVED_SAFES").map(PathBuf::from);
    for fixture in fixtures() {
        let mut safe = Safe::open(&fixture.contents, fixture.credentials()).unwrap();
        let saved = safe.serialize(KdfSeed::Keep).unwrap();
        let again = Safe::open(&saved, fixture.credentials()).unwrap();
        assert!(has_entry(&again), "{}", fixture.name);
        if let Some(out) = &out {
            std::fs::write(out.join(format!("{}.kdbx", fixture.name)), saved).unwrap();
        }
    }
}

/// The Python application saves a KDBX 3.1 safe as KDBX 3.1.
#[test]
fn a_kdbx31_safe_can_be_saved() {
    for fixture in fixtures().into_iter().filter(|f| f.version == 3) {
        let mut safe = Safe::open(&fixture.contents, fixture.credentials()).unwrap();
        let saved = safe.serialize(KdfSeed::Keep).unwrap();
        let again = Safe::open(&saved, fixture.credentials()).unwrap();
        assert_eq!(again.version().major, 3, "{}", fixture.name);
    }
}

/// The YubiKey's challenge is the KDF seed, and the key made from its answer is
/// reused for every save. A save that changes the seed therefore writes a safe
/// that the YubiKey can no longer open. pykeepass keeps the seed.
#[test]
fn saving_keeps_the_kdf_seed() {
    for fixture in fixtures() {
        let mut safe = Safe::open(&fixture.contents, fixture.credentials()).unwrap();
        let saved = safe.serialize(KdfSeed::Keep).unwrap();
        assert_eq!(hex(&kdf_seed(&saved).unwrap()), fixture.kdf_salt);
    }
}

#[test]
fn a_new_seed_is_refused_when_hardware_answers_to_it() {
    let mut refused = 0;
    for fixture in fixtures() {
        let mut safe = Safe::open(&fixture.contents, fixture.credentials()).unwrap();
        match safe.serialize(KdfSeed::Rotate) {
            Err(Error::SeedMustBeKept) => {
                assert_eq!(fixture.source(), KeySource::ChallengeResponse);
                refused += 1;
            }
            Ok(saved) => {
                assert_eq!(fixture.source(), KeySource::Fixed, "{}", fixture.name);
                assert_ne!(hex(&kdf_seed(&saved).unwrap()), fixture.kdf_salt);
                let again = Safe::open(&saved, fixture.credentials()).unwrap();
                assert!(has_entry(&again), "{}", fixture.name);
            }
            Err(error) => panic!("{}: {error}", fixture.name),
        }
    }
    assert!(refused >= 5);
}
