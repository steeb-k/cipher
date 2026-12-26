// SPDX-License-Identifier: GPL-3.0-only
//! What the tree keeps, and new safes.

use cipher_core::kdbx::InnerStream;
use cipher_core::xml::{Document, Node};
use cipher_core::{Credentials, Error, Kdf, KdfSeed, KeySource, NewSafeOptions, OuterCipher, Safe};

fn stream() -> InnerStream {
    InnerStream::new(3, b"a key").unwrap()
}

/// Parse plain XML, write it, and parse that again.
fn twice(xml: &str) -> (Document, Document) {
    // A stream of id 0 leaves protected values as they are.
    let mut none = InnerStream::new(0, b"").unwrap();
    let first = Document::parse(xml.as_bytes(), &mut none).unwrap();
    let written = first.serialize(&mut stream()).unwrap();
    let second = Document::parse(&written, &mut stream()).unwrap();
    (first, second)
}

#[test]
fn everything_is_kept() {
    let xml = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\r\n\
        <!DOCTYPE KeePassFile>\r\n<!-- before -->\r\n\
        <KeePassFile b=\"2\" a=\"&quot;1&#9;&#10;&#13; x\ty\">\r\n  \
        <Blank>   </Blank><Empty></Empty><Short/>\
        <Text>a&#13;&#10;b\r\nc\rd &amp; &lt;e&gt; &apos; &quot; ]]&gt; &#x1F511;</Text>\
        <![CDATA[<raw> & \r\n]]><!-- in --><?pi with content?>\
        <Unknown x:y=\"z\"><Deeper/>tail</Unknown>\
        <V Protected=\"True\">c2VjcmV0</V><V Protected=\"True\">  </V>\
        <V Protected=\"True\">not base64!</V>\
        <V Protected=\"True\">AAD/<!-- split -->/g==</V>\
        </KeePassFile>\r\n<!-- after -->";
    let (first, second) = twice(xml);
    assert_eq!(first, second);
    let root = &first.root;
    assert_eq!(root.attributes[0].0, "b");
    assert_eq!(root.attribute("a"), Some("\"1\t\n\r x y"));
    assert_eq!(root.child("Blank").unwrap().text().unwrap().as_str(), "   ");
    assert_eq!(
        root.child("Text").unwrap().text().unwrap().as_str(),
        "a\r\nb\nc\nd & <e> ' \" ]]> \u{1f511}"
    );
    assert!(root
        .children
        .iter()
        .any(|node| matches!(node, Node::CData(text) if text == "<raw> & \n")));
    let values: Vec<_> = root
        .children_named("V")
        .map(|v| v.bytes().to_vec())
        .collect();
    assert_eq!(values[0], b"secret");
    assert_eq!(values[1], b"  ");
    assert_eq!(values[2], b"not base64!");
    assert_eq!(values[3], [0, 0, 0xff, 0xfe]);
    assert!(first.byte_order_mark);
    assert!(!first.prolog.is_empty() && !first.epilog.is_empty());
}

#[test]
fn protected_values_use_the_stream_in_document_order() {
    let xml = r#"<R><A Protected="True">b25l</A><B><C Protected="True">dHdv</C></B>
        <D Protected="True"/><E Protected="True">dGhyZWU=</E></R>"#;
    let (document, _) = twice(xml);
    let written = document.serialize(&mut stream()).unwrap();
    let written = String::from_utf8(written.to_vec()).unwrap();
    assert!(!written.contains("b25l") && !written.contains("dHdv"));
    // One key stream over "one", "two", "three".
    let mut expected = *b"onetwothree";
    stream().apply(&mut expected).unwrap();
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    for part in [&expected[..3], &expected[3..6], &expected[6..]] {
        assert!(written.contains(&STANDARD.encode(part)), "{written}");
    }
}

#[test]
fn debug_output_holds_no_content() {
    let (document, _) =
        twice(r#"<R k="hidden-a"><A Protected="True">aGlkZGVuLWI=</A><!--hidden-c-->hidden-d</R>"#);
    let shown = format!("{document:?}");
    assert!(!shown.contains("hidden"), "{shown}");
    assert!(!shown.contains("104, 105"), "{shown}");
    let credentials =
        Credentials::password("hidden-e").with_key(b"hidden-f".to_vec(), KeySource::Fixed);
    let shown = format!("{credentials:?}");
    assert!(!shown.contains("hidden"), "{shown}");
}

fn cheap(cipher: OuterCipher, kdf: Kdf, compressed: bool) -> NewSafeOptions {
    NewSafeOptions {
        name: "New <safe> & co".into(),
        cipher,
        kdf,
        compressed,
    }
}

#[test]
fn a_new_safe_opens_again() {
    let argon2 = |id| Kdf::Argon2 {
        id,
        memory: 1 << 20,
        iterations: 1,
        parallelism: 2,
        version: 0x13,
    };
    for cipher in [
        OuterCipher::Aes256,
        OuterCipher::ChaCha20,
        OuterCipher::Twofish,
    ] {
        for kdf in [argon2(false), argon2(true), Kdf::Aes { rounds: 100 }] {
            for compressed in [true, false] {
                let options = cheap(cipher, kdf, compressed);
                let new = Safe::create(options.clone()).unwrap();
                let seed = new.kdf_seed().to_vec();
                let mut safe = new.unlock_with(Credentials::password("p")).unwrap();
                let file = safe.serialize(KdfSeed::Keep).unwrap();
                let again = Safe::open(&file, Credentials::password("p")).unwrap();
                assert_eq!(again.document(), safe.document());
                assert_eq!(again.kdf_seed().unwrap(), seed);
                assert_eq!(again.cipher().unwrap(), cipher);
                assert_eq!(again.kdf().unwrap(), kdf);
                assert_eq!(again.compressed().unwrap(), compressed);
                assert_eq!((again.version().major, again.version().minor), (4, 0));
            }
        }
    }
    let default = NewSafeOptions::default();
    let one = Safe::create(default.clone()).unwrap();
    let two = Safe::create(default).unwrap();
    assert_ne!(one.kdf_seed(), two.kdf_seed());
}

#[test]
fn a_new_safe_with_a_hardware_key_keeps_its_seed() {
    let options = cheap(OuterCipher::ChaCha20, Kdf::Aes { rounds: 100 }, true);
    let new = Safe::create(options).unwrap();
    // What a YubiKey would answer to the seed.
    let response = new.kdf_seed().iter().rev().copied().collect();
    let credentials = Credentials::new(None).with_key(response, KeySource::ChallengeResponse);
    let mut safe = new.unlock_with(credentials.clone()).unwrap();
    assert!(matches!(
        safe.serialize(KdfSeed::Rotate),
        Err(Error::SeedMustBeKept)
    ));
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    assert!(Safe::open(&file, credentials).is_ok());
}

/// What is written is UTF-8, whatever the file said about itself before.
#[test]
fn a_declared_encoding_becomes_utf8() {
    let (first, second) = twice("<?xml version=\"1.0\" encoding=\"us-ascii\"?><R>&#233;</R>");
    assert_eq!(first, second);
    assert_eq!(
        first.declaration.as_deref(),
        Some("xml version=\"1.0\" encoding=\"utf-8\"")
    );
}

/// KeePass, KeePassXC, KeePassDX and pykeepass all ignore the unused bits of the
/// last character. If they decrypt a value, it has to be decrypted here, or all
/// that follow come out as noise.
#[test]
fn odd_base64_does_not_put_the_stream_out_of_step() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let mut hidden = *b"onetwo!";
    stream().apply(&mut hidden).unwrap();
    let one = STANDARD.encode(&hidden[..1]);
    // The second character has four unused bits: set one of them.
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let last = digits.iter().position(|d| *d == one.as_bytes()[1]).unwrap();
    let odd = format!("{}{}==", &one[..1], char::from(digits[last | 1]));
    assert_ne!(one, odd);
    // KeePassXC and KeePassDX also do without the padding.
    for first in [&odd, odd.trim_end_matches('=')] {
        let xml = format!(
            r#"<R><A Protected="True">{first}</A><B Protected="True">{}</B></R>"#,
            STANDARD.encode(&hidden[1..])
        );
        let document = Document::parse(xml.as_bytes(), &mut stream()).unwrap();
        assert_eq!(*document.root.child("A").unwrap().bytes(), b"o");
        assert_eq!(*document.root.child("B").unwrap().bytes(), b"netwo!");
    }
}

/// The rule of KeePass and KeePassDX: every element that says so, wherever it
/// is. A protected attachment in KDBX 3.1 is in `Meta`, before all passwords.
#[test]
fn protected_elements_other_than_value_use_the_stream() {
    let (first, second) = twice(
        r#"<KeePassFile><Meta><Binaries><Binary ID="0" Protected="True">ZmlsZQ==</Binary>
        </Binaries><Unknown Protected="True">b2Rk</Unknown></Meta>
        <V Protected="False">b25l</V><V ProtectInMemory="True">dHdv</V>
        <V Protected="True">dGhyZWU=</V></KeePassFile>"#,
    );
    assert_eq!(first, second);
    let values: Vec<_> = second
        .root
        .children_named("V")
        .map(|v| v.bytes().to_vec())
        .collect();
    assert_eq!(values, [&b"b25l"[..], b"dHdv", b"three"]);
}
