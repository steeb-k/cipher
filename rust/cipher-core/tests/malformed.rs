// SPDX-License-Identifier: GPL-3.0-only
//! Damaged and hostile input gives errors, never a panic or a hang.

mod common;

use std::path::Path;

use cipher_core::kdbx::{InnerStream, Limits};
use cipher_core::xml::Document;
use cipher_core::{kdf_seed, Safe};
use common::{safes, Unlock};

/// Low enough that a damaged KDF setting cannot make a test take long.
fn limits() -> Limits {
    Limits {
        max_payload: 16 << 20,
        max_argon2_memory: 2 << 20,
        max_argon2_iterations: 4,
        max_argon2_parallelism: 4,
        max_argon2_work: 8 << 20,
        max_aes_rounds: 10_000,
    }
}

/// A fixed sequence, so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// Small safes with a cheap KDF: 3.1, and 4 with each cipher.
fn small() -> Vec<(Vec<u8>, Unlock)> {
    let formats = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/formats");
    let names = [
        "test_db_with_keyfile_xml.kdbx",
        "test_db_kdbx41_features.kdbx",
        "test_db_kdbx4_with_password_argon2_chacha20.kdbx",
        "test_db_kdbx4_with_password_argon2id_twofish.kdbx",
    ];
    let found: Vec<_> = safes(&formats)
        .into_iter()
        .filter(|(file, _)| names.iter().any(|name| file.ends_with(name)))
        .map(|(file, unlock)| (std::fs::read(file).unwrap(), unlock))
        .collect();
    assert_eq!(found.len(), names.len());
    found
}

fn open(contents: &[u8], unlock: &Unlock) -> bool {
    let _ = kdf_seed(contents);
    Safe::open_with_limits(contents, unlock.credentials(), limits()).is_ok()
}

#[test]
fn a_file_cut_short_anywhere_is_an_error() {
    for (contents, unlock) in small() {
        assert!(open(&contents, &unlock));
        for length in 0..contents.len() {
            // The last bytes of a 3.1 file are the end marker and padding,
            // which can go without anything being lost.
            let harmless = contents[8 + 2] == 3 && length + 16 > contents.len();
            assert!(
                !open(&contents[..length], &unlock) || harmless,
                "opened at {length} of {}",
                contents.len()
            );
        }
    }
}

#[test]
fn changed_bytes_are_an_error_or_harmless() {
    let mut random = Random(0x5eed_1234_5678_9abc);
    for (contents, unlock) in small() {
        for _ in 0..1500 {
            let mut damaged = contents.clone();
            for _ in 0..1 + random.below(3) {
                // Half of them in the header, where the structure is.
                let span = if random.below(2) == 0 {
                    damaged.len().min(300)
                } else {
                    damaged.len()
                };
                let at = random.below(span);
                damaged[at] ^= 1 << random.below(8);
            }
            open(&damaged, &unlock);
        }
    }
}

#[test]
fn junk_is_an_error() {
    let unlock = &small()[0].1;
    let mut random = Random(7);
    for length in 0..600 {
        let junk: Vec<u8> = (0..length).map(|_| random.below(256) as u8).collect();
        assert!(!open(&junk, unlock));
        // With a good signature and version in front.
        for major in [3, 4] {
            let mut file = vec![
                0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, major, 0,
            ];
            file.extend_from_slice(&junk);
            assert!(!open(&file, unlock));
        }
    }
}

fn parse(xml: &[u8]) -> Result<Document, cipher_core::Error> {
    Document::parse(xml, &mut InnerStream::new(2, b"key")?)
}

/// The XML is behind the authentication, so damaged files do not reach it.
#[test]
fn damaged_xml_is_an_error_or_a_document() {
    let seed = br#"<?xml version="1.0"?><!DOCTYPE K><KeePassFile a="1 &amp; 2"><!-- c --><?p i?>
        <Root><Group><Entry><String><Key>Password</Key><Value Protected="True">c2VjcmV0</Value>
        </String></Entry></Group></Root><![CDATA[x]]>&#13;&lt;</KeePassFile>"#;
    assert!(parse(seed).is_ok());
    for length in 0..seed.len() {
        assert!(parse(&seed[..length]).is_err(), "{length}");
    }
    let mut random = Random(99);
    let pieces: &[&[u8]] = &[
        b"<",
        b">",
        b"&",
        b";",
        b"\"",
        b"'",
        b"=",
        b"/",
        b"?",
        b"!",
        b"[",
        b"]",
        b"-",
        b"<a>",
        b"</a>",
        b"&#0;",
        b"&#x110000;",
        b"<!--",
        b"<![CDATA[",
        b"<!DOCTYPE",
        b"<?xml",
        b"\r",
        b"\0",
        b"\xff",
        b" Protected=\"True\"",
    ];
    for _ in 0..30_000 {
        let mut damaged = seed.to_vec();
        for _ in 0..1 + random.below(4) {
            let at = random.below(damaged.len());
            let piece = pieces[random.below(pieces.len())];
            let take = random.below(3).min(damaged.len() - at);
            damaged.splice(at..at + take, piece.iter().copied());
        }
        // Whatever is read has to survive being written.
        if let Ok(document) = parse(&damaged) {
            let mut stream = InnerStream::new(2, b"key").unwrap();
            let written = document.serialize(&mut stream).unwrap();
            let again = parse(&written)
                .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&damaged)));
            assert_eq!(document, again, "{}", String::from_utf8_lossy(&damaged));
        }
    }
}

#[test]
fn deep_nesting_is_an_error_not_a_stack_overflow() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let nested = |depth: usize| "<a>".repeat(depth) + &"</a>".repeat(depth);
            let deepest = parse(nested(cipher_core::xml::MAX_DEPTH).as_bytes()).unwrap();
            let copy = deepest.clone();
            assert_eq!(copy, deepest);
            let mut stream = InnerStream::new(2, b"key").unwrap();
            copy.serialize(&mut stream).unwrap();
            assert!(parse(nested(100_000).as_bytes()).is_err());
            assert!(parse("<a>".repeat(100_000).as_bytes()).is_err());
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn limits_are_enforced() {
    for (contents, unlock) in small() {
        let tight = Limits {
            max_payload: 100,
            ..limits()
        };
        let error = Safe::open_with_limits(&contents, unlock.credentials(), tight).unwrap_err();
        assert!(matches!(error, cipher_core::Error::TooLarge(_)), "{error}");
        let tight = Limits {
            max_argon2_memory: 1024,
            max_aes_rounds: 1,
            ..limits()
        };
        let error = Safe::open_with_limits(&contents, unlock.credentials(), tight).unwrap_err();
        assert!(matches!(error, cipher_core::Error::TooLarge(_)), "{error}");
    }
}
