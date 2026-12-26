// SPDX-License-Identifier: GPL-3.0-only
//! A safe held in memory: its container and its document.

use std::fmt;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

use crate::kdbx::{self, Container, Kdf, Limits, OuterCipher, Version};
use crate::xml::{Document, Element};
use crate::{Credentials, Error};

/// What a save does with the KDF seed. Everything else that is random in a
/// file is always drawn anew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfSeed {
    /// Keep it, as pykeepass does. Required when a YubiKey response is part of
    /// the key, since the seed is its challenge. No key derivation is run.
    Keep,
    /// Draw a new one and derive the key again, which takes as long as
    /// unlocking does.
    Rotate,
}

/// A safe held in memory.
pub struct Safe {
    pub(crate) container: Container,
    pub(crate) document: Document,
    pub(crate) credentials: Credentials,
    pub(crate) limits: Limits,
    /// Set while a [`Session`](crate::Session) lends the safe out.
    pub(crate) sealed: bool,
}

impl fmt::Debug for Safe {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Safe")
            .field("header", &self.container.header)
            .finish_non_exhaustive()
    }
}

fn header_hash(root: &Element) -> Option<&Element> {
    root.child("Meta")?.child("HeaderHash")
}

impl Safe {
    /// Open a safe from the bytes of its file.
    ///
    /// From bytes and not from a path, so that the size and time noted for
    /// the file describe exactly what was opened.
    pub fn open(contents: &[u8], credentials: Credentials) -> Result<Self, Error> {
        Self::open_with_limits(contents, credentials, Limits::default())
    }

    pub fn open_with_limits(
        contents: &[u8],
        credentials: Credentials,
        limits: Limits,
    ) -> Result<Self, Error> {
        let (container, xml) = kdbx::read(contents, &credentials, &limits)?;
        let document = Document::parse(&xml, &mut container.inner_stream()?)?;
        // KDBX 3.1 protects its header with nothing else. A changed inner stream
        // key would turn every protected value into noise without any error,
        // and the next save would make that permanent.
        if container.header.version.major == 3 {
            let stored = header_hash(&document.root).and_then(Element::text);
            if let Some(stored) = stored.filter(|stored| !stored.trim().is_empty()) {
                let actual = container.header_hash()?;
                if BASE64.decode(stored.trim()).ok().as_deref() != Some(&actual[..]) {
                    return Err(Error::Damaged("the header does not match its hash"));
                }
            }
        }
        if document.root.name != "KeePassFile" {
            return Err(Error::Xml {
                reason: "this is not a KeePass document",
                position: 0,
            });
        }
        let mut safe = Self {
            container,
            document,
            credentials,
            limits,
            sealed: false,
        };
        safe.renumber_stale_pool();
        Ok(safe)
    }

    /// The safe as the bytes of a KDBX file, in the version and with the
    /// cipher and KDF settings it was opened with.
    ///
    /// Fails with [`Error::SeedMustBeKept`] for `KdfSeed::Rotate` if a
    /// challenge-response is part of the key.
    pub fn serialize(&mut self, seed: KdfSeed) -> Result<Vec<u8>, Error> {
        let rotate = match seed {
            KdfSeed::Keep => None,
            KdfSeed::Rotate if self.credentials.uses_challenge_response() => {
                return Err(Error::SeedMustBeKept);
            }
            KdfSeed::Rotate => Some(self.credentials.composite()?),
        };
        let prepared = self.container.prepare(rotate.as_deref(), &self.limits)?;
        // In every version: KeePassDX puts one into KDBX 4 safes too, and it and
        // KeePass refuse a safe in which it is wrong.
        if header_hash(&self.document.root).is_some_and(|old| !old.children.is_empty()) {
            if let Some(element) = self
                .document
                .root
                .child_mut("Meta")
                .and_then(|meta| meta.child_mut("HeaderHash"))
            {
                element.set_text(BASE64.encode(prepared.header_hash()));
            }
        }
        self.document.join_texts();
        let xml = self.document.serialize(&mut prepared.inner_stream()?)?;
        // A tree can hold what XML cannot, such as plain text in an element
        // that is marked as protected, which would put the key stream out of
        // step for everything after it. Better no file than such a file.
        let again = Document::parse(&xml, &mut prepared.inner_stream()?);
        if !again.is_ok_and(|again| again == self.document) {
            return Err(Error::Unwritable);
        }
        let (out, container) = prepared.write(&xml)?;
        self.container = container;
        Ok(out)
    }

    /// A second copy, for changes that are only kept if they can be written.
    pub(crate) fn duplicate(&self) -> Safe {
        Safe {
            container: self.container.clone(),
            document: self.document.clone(),
            credentials: self.credentials.clone(),
            limits: self.limits,
            sealed: false,
        }
    }

    /// The whole XML tree.
    pub fn document(&self) -> &Document {
        &self.document
    }

    /// The tree for changes the typed API has no operation for. A tree that
    /// cannot be written as it is gets refused by [`Safe::serialize`].
    pub fn document_mut(&mut self) -> &mut Document {
        &mut self.document
    }

    /// How many protected strings are not text. Strings always are, so more than
    /// none means that the key stream went out of step: this safe was written
    /// by a program that protects its values by other rules. Do not save it, for
    /// that would make the noise permanent.
    pub fn unreadable_strings(&self) -> usize {
        fn count(element: &Element) -> usize {
            let own = element
                .children_named("Value")
                .filter(|value| {
                    element.name == "String" && value.is_protected() && value.text().is_none()
                })
                .count();
            own + element.elements().map(count).sum::<usize>()
        }
        count(&self.document.root)
    }

    /// The container: header fields and KDBX 4 attachments.
    pub fn container(&self) -> &Container {
        &self.container
    }

    pub fn version(&self) -> Version {
        self.container.header.version
    }

    pub fn cipher(&self) -> Result<OuterCipher, Error> {
        self.container.cipher()
    }

    pub fn compressed(&self) -> Result<bool, Error> {
        self.container.compressed()
    }

    pub fn kdf(&self) -> Result<Kdf, Error> {
        self.container.kdf()
    }

    /// The KDF seed of the file as opened or as last written.
    pub fn kdf_seed(&self) -> Result<Vec<u8>, Error> {
        self.container.kdf_seed()
    }

    /// Start a new, empty KDBX 4.0 safe with fresh seeds.
    ///
    /// In two steps, because a YubiKey has to be asked for its response to the
    /// new safe's KDF seed before the key is known: take
    /// [`NewSafe::kdf_seed`], then give the credentials to
    /// [`NewSafe::unlock_with`].
    pub fn create(options: NewSafeOptions) -> Result<NewSafe, Error> {
        Ok(NewSafe {
            seed: kdbx::random_seed()?,
            options,
        })
    }
}

/// Settings of a new safe. The defaults are those of the stock database the
/// Python application copies.
#[derive(Clone, Debug)]
pub struct NewSafeOptions {
    /// `Meta/DatabaseName`.
    pub name: String,
    pub cipher: OuterCipher,
    pub kdf: Kdf,
    pub compressed: bool,
}

impl Default for NewSafeOptions {
    fn default() -> Self {
        Self {
            name: String::new(),
            cipher: OuterCipher::ChaCha20,
            kdf: Kdf::Argon2 {
                id: false,
                memory: 64 << 20,
                iterations: 21,
                parallelism: 4,
                version: 0x13,
            },
            compressed: true,
        }
    }
}

/// A new safe that does not yet have a key.
pub struct NewSafe {
    options: NewSafeOptions,
    seed: Vec<u8>,
}

impl NewSafe {
    pub fn kdf_seed(&self) -> &[u8] {
        &self.seed
    }

    pub fn unlock_with(self, credentials: Credentials) -> Result<Safe, Error> {
        credentials.check_for_locking()?;
        let limits = Limits::default();
        let composite = credentials.composite()?;
        let container = Container::create(
            self.options.cipher,
            self.options.kdf,
            self.options.compressed,
            &composite,
            &self.seed,
            &limits,
        )?;
        Ok(Safe {
            container,
            document: crate::stock::document(&self.options.name)?,
            credentials,
            limits,
            sealed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::Node;

    fn element(name: &str, children: Vec<Element>) -> Element {
        Element::with_children(name, children)
    }

    fn leaf(name: &str, text: &str) -> Element {
        Element::leaf(name, text)
    }

    /// Text that does not compress well.
    fn noise(length: usize) -> String {
        let mut state = 1u64;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                char::from(b'a' + (state % 26) as u8)
            })
            .collect()
    }

    /// More than one block of the block stream, in both versions.
    #[test]
    fn a_large_safe_round_trips() {
        let kdbx31 = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/formats/keepass-rs/test_db_kdbx3_with_attachments.kdbx"
        ))
        .unwrap();
        let options = |compressed| NewSafeOptions {
            kdf: Kdf::Aes { rounds: 10 },
            compressed,
            ..NewSafeOptions::default()
        };
        let new = |compressed| {
            Safe::create(options(compressed))
                .unwrap()
                .unlock_with(Credentials::password("demopass"))
                .unwrap()
        };
        let old = Safe::open(&kdbx31, Credentials::password("demopass")).unwrap();
        for mut safe in [new(true), new(false), old] {
            let big = noise(3 << 20);
            let mut element = Element::new("Big");
            element.set_text(big.clone());
            safe.document.root.children.push(Node::Element(element));
            let file = safe.serialize(KdfSeed::Keep).unwrap();
            assert!(file.len() > 1 << 20);
            let again = Safe::open(&file, Credentials::password("demopass")).unwrap();
            assert_eq!(again.version(), safe.version());
            assert!(*again.document.root.child("Big").unwrap().text().unwrap() == big);
        }
    }

    /// Fields this program does not know are written back.
    #[test]
    fn unknown_header_fields_are_kept() {
        let mut safe = Safe::create(NewSafeOptions {
            kdf: Kdf::Aes { rounds: 10 },
            ..NewSafeOptions::default()
        })
        .unwrap()
        .unlock_with(Credentials::password("p"))
        .unwrap();
        let header = &mut safe.container.header;
        header.fields.insert(0, (200, b"outer".to_vec()));
        header.fields.insert(1, (12, b"public".to_vec()));
        header.version.minor = 7;
        safe.container.inner.insert(
            0,
            kdbx::InnerField {
                id: 99,
                data: b"inner".to_vec(),
            },
        );
        let mut parameters = safe.kdf().unwrap().dictionary(&[7; 32]);
        parameters.push(0x18, "X", b"custom");
        let parameters = parameters.to_bytes().unwrap();
        safe.container
            .header
            .set(kdbx::field::KDF_PARAMETERS, &parameters);
        // The seed changed under the cached key, so derive it again.
        let file = safe.serialize(KdfSeed::Rotate).unwrap();
        let again = Safe::open(&file, Credentials::password("p")).unwrap();
        assert_eq!(again.version().minor, 7);
        assert_eq!(again.container.header.get(200), Some(&b"outer"[..]));
        assert_eq!(again.container.header.get(12), Some(&b"public"[..]));
        assert!(again.container.inner == safe.container.inner);
        let written = again
            .container
            .header
            .get(kdbx::field::KDF_PARAMETERS)
            .unwrap();
        assert!(written.windows(6).any(|w| w == b"custom"));
    }

    fn new_safe() -> Safe {
        Safe::create(NewSafeOptions {
            kdf: Kdf::Aes { rounds: 10 },
            ..NewSafeOptions::default()
        })
        .unwrap()
        .unlock_with(Credentials::password("p"))
        .unwrap()
    }

    fn header_hash_is_right(file: &[u8], safe: &Safe) -> bool {
        use sha2::{Digest, Sha256};
        let (_, length) = kdbx::Header::parse(file).unwrap();
        let stored = header_hash(&safe.document.root).unwrap().text().unwrap();
        *stored == BASE64.encode(Sha256::digest(&file[..length]))
    }

    /// KeePassDX writes `HeaderHash` into KDBX 4 safes as well, and it and
    /// KeePass refuse a safe in which it is stale.
    #[test]
    fn the_header_hash_is_renewed_in_kdbx4_too() {
        let mut safe = new_safe();
        let meta = safe.document.root.child_mut("Meta").unwrap();
        meta.children
            .push(Node::Element(leaf("HeaderHash", "c3RhbGU=")));
        for seed in [KdfSeed::Keep, KdfSeed::Rotate] {
            let file = safe.serialize(seed).unwrap();
            let again = Safe::open(&file, Credentials::password("p")).unwrap();
            assert!(header_hash_is_right(&file, &again));
        }
    }

    /// Nothing else in KDBX 3.1 notices a changed inner stream key.
    #[test]
    fn a_changed_kdbx31_header_is_noticed() {
        let file = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/formats/keepass-rs/test_db_kdbx3_with_attachments.kdbx"
        ))
        .unwrap();
        let credentials = || Credentials::password("demopass");
        let mut safe = Safe::open(&file, credentials()).unwrap();
        let file = safe.serialize(KdfSeed::Keep).unwrap();
        assert!(header_hash_is_right(&file, &safe));
        let key = safe
            .container
            .header
            .get(kdbx::field::PROTECTED_STREAM_KEY)
            .unwrap();
        let at = file.windows(key.len()).position(|w| w == key).unwrap();
        let mut damaged = file.clone();
        damaged[at] ^= 1;
        assert!(matches!(
            Safe::open(&damaged, credentials()),
            Err(Error::Damaged(_))
        ));
    }

    /// Without its key, the inner stream would be the same in every file.
    #[test]
    fn an_inner_stream_without_a_key_is_an_error() {
        let mut safe = new_safe();
        safe.container
            .inner
            .retain(|field| field.id != kdbx::InnerField::STREAM_KEY);
        assert!(matches!(
            safe.serialize(KdfSeed::Keep),
            Err(Error::Header(_))
        ));
    }

    /// Plain text in a protected element would be taken for encrypted text by
    /// the next reader and put the stream out of step.
    #[test]
    fn a_tree_that_would_not_read_back_is_not_written() {
        let mut value = Element::new("Value");
        value.attributes.push(("Protected".into(), "True".into()));
        let mut good = value.clone();
        good.set_text("password");
        value.children = vec![Node::Text("password".into())];
        let mut hidden = Element::new("Value");
        hidden.children = good.children.clone();
        let mut nul = Element::new("Value");
        nul.children = vec![Node::Text("\0".into())];

        let mut safe = new_safe();
        for bad in [value, hidden, nul] {
            safe.document.root.children.push(Node::Element(bad));
            assert!(matches!(
                safe.serialize(KdfSeed::Keep),
                Err(Error::Unwritable)
            ));
            safe.document.root.children.pop();
        }
        safe.document.root.children.push(Node::Element(good));
        let file = safe.serialize(KdfSeed::Keep).unwrap();
        let again = Safe::open(&file, Credentials::password("p")).unwrap();
        let value = again.document.root.child("Value").unwrap();
        assert_eq!(value.text().unwrap().as_str(), "password");
    }

    /// What edits leave behind is not mistaken for damage.
    #[test]
    fn split_and_empty_texts_are_written() {
        let mut safe = new_safe();
        let mut parent = Element::new("Parent");
        parent.children = vec![
            Node::Text("\n ".into()),
            Node::Text("\n  ".into()),
            Node::Text(String::new()),
        ];
        let mut protected = Element::new("Empty");
        protected
            .attributes
            .push(("Protected".into(), "True".into()));
        protected.set_text("");
        let mut control = Element::new("Control");
        control.set_text("a\u{1}b\u{ffff}\0c");
        for element in [parent, protected, control] {
            safe.document.root.children.push(Node::Element(element));
        }
        let file = safe.serialize(KdfSeed::Keep).unwrap();
        let again = Safe::open(&file, Credentials::password("p")).unwrap();
        assert_eq!(again.document, safe.document);
        let control = again.document.root.child("Control").unwrap();
        assert_eq!(control.text().unwrap().as_str(), "abc");
    }

    #[test]
    fn noise_in_protected_strings_is_counted() {
        let mut safe = new_safe();
        let mut value = Element::new("Value");
        value.attributes.push(("Protected".into(), "True".into()));
        for (content, count) in [(&b"text"[..], 0), (b"\xff\xfe", 1)] {
            value.children = vec![Node::Protected(crate::xml::Protected::new(
                content.to_vec(),
            ))];
            let string = element("String", vec![value.clone()]);
            safe.document.root.children.push(Node::Element(string));
            assert_eq!(safe.unreadable_strings(), count);
        }
    }
}
