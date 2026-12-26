// SPDX-License-Identifier: GPL-3.0-only
//! The settings of the container: cipher, key derivation, compression,
//! credentials and format version.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::binaries::{for_each_ref, DANGLING};
use crate::kdbx::{field, random, InnerField, Kdf, OuterCipher, Version};
use crate::time::Time;
use crate::xml::Element;
use crate::{Credentials, Error, Safe};

/// Header fields that only KDBX 3.1 has.
const KDBX3_FIELDS: [u8; 5] = [
    field::TRANSFORM_SEED,
    field::TRANSFORM_ROUNDS,
    field::PROTECTED_STREAM_KEY,
    field::STREAM_START_BYTES,
    field::PROTECTED_STREAM_ID,
];

impl Safe {
    pub fn set_cipher(&mut self, cipher: OuterCipher) {
        self.container.header.set(field::CIPHER_ID, &cipher.id());
        self.meta_changed("SettingsChanged");
    }

    pub fn set_compressed(&mut self, compressed: bool) {
        self.container
            .header
            .set(field::COMPRESSION, &u32::from(compressed).to_le_bytes());
        self.meta_changed("SettingsChanged");
    }

    /// The KDF seed for new settings or credentials: the current one if a
    /// hardware response to it is part of the key, otherwise a new one.
    fn next_seed(&self, keep: bool) -> Result<Vec<u8>, Error> {
        if keep {
            self.kdf_seed()
        } else {
            Ok(random(32)?.to_vec())
        }
    }

    /// Change the key derivation. This runs it, which takes as long as
    /// unlocking will. KDBX 3.1 only has AES-KDF; see
    /// [`upgrade_to_kdbx4`](Self::upgrade_to_kdbx4) for the others.
    pub fn set_kdf(&mut self, kdf: Kdf) -> Result<(), Error> {
        let seed = self.next_seed(self.credentials.uses_challenge_response())?;
        let mut header = self.container.header.clone();
        if header.version.major == 3 {
            let Kdf::Aes { rounds } = kdf else {
                return Err(Error::NotAllowed("KDBX 3.1 only has AES-KDF"));
            };
            header.set(field::TRANSFORM_ROUNDS, &rounds.to_le_bytes());
            header.set(field::TRANSFORM_SEED, &seed);
        } else {
            let mut dictionary = kdf.dictionary(&seed);
            // Parameters this program does not know stay.
            let old = crate::kdbx::Dictionary::parse(header.require(field::KDF_PARAMETERS)?)?;
            let argon2 = matches!(kdf, Kdf::Argon2 { .. });
            for item in old.items {
                let known = [&b"$UUID"[..], b"R", b"S", b"I", b"M", b"P", b"V"]
                    .contains(&item.key.as_slice());
                // Argon2's secret and associated data are part of the key.
                let other_kdf = !argon2 && (item.key == b"K" || item.key == b"A");
                if !known && !other_kdf {
                    dictionary.items.push(item);
                }
            }
            header.set(field::KDF_PARAMETERS, &dictionary.to_bytes()?);
        }
        let composite = self.credentials.composite()?;
        self.container.rekey(header, &composite, &self.limits)?;
        self.meta_changed("SettingsChanged");
        Ok(())
    }

    /// Change what unlocks the safe. A new KDF seed is drawn, except with a
    /// hardware response, which the caller has to have computed for
    /// [`kdf_seed`](Self::kdf_seed). Refused if there is neither a password nor
    /// a key, if the key is empty, or inside
    /// [`Session::edit`](crate::Session::edit).
    pub fn set_credentials(&mut self, credentials: Credentials) -> Result<(), Error> {
        if self.sealed {
            return Err(Error::NotAllowed(
                "a session's credentials are changed by the session",
            ));
        }
        credentials.check_for_locking()?;
        let seed = self.next_seed(credentials.uses_challenge_response())?;
        let mut header = self.container.header.clone();
        if header.version.major == 3 {
            header.set(field::TRANSFORM_SEED, &seed);
        } else {
            let mut dictionary =
                crate::kdbx::Dictionary::parse(header.require(field::KDF_PARAMETERS)?)?;
            dictionary.set("S", &seed);
            header.set(field::KDF_PARAMETERS, &dictionary.to_bytes()?);
        }
        let composite = credentials.composite()?;
        self.container.rekey(header, &composite, &self.limits)?;
        self.credentials = credentials;
        self.meta_changed("MasterKeyChanged");
        Ok(())
    }

    /// Turn a KDBX 3.1 safe into KDBX 4.0: attachments move to the inner
    /// header, times change their encoding, the header hash goes and the key
    /// derivation becomes `kdf`. Nothing changes unless all of it can.
    pub fn upgrade_to_kdbx4(&mut self, kdf: Kdf) -> Result<(), Error> {
        if self.version().major != 3 {
            return Err(Error::NotAllowed("the safe is not KDBX 3.1"));
        }
        // A YubiKey's response is to the transform seed; keeping the seed
        // keeps the response.
        let seed = self.next_seed(self.credentials.uses_challenge_response())?;
        let pool = self.pool()?;

        let mut header = self.container.header.clone();
        header.version = Version { major: 4, minor: 0 };
        header
            .fields
            .retain(|(id, _)| !KDBX3_FIELDS.contains(id) && *id != field::KDF_PARAMETERS);
        let end = header
            .fields
            .iter()
            .position(|(id, _)| *id == field::END)
            .unwrap_or(header.fields.len());
        header.fields.insert(
            end,
            (field::KDF_PARAMETERS, kdf.dictionary(&seed).to_bytes()?),
        );
        let composite = self.credentials.composite()?;

        let mut inner = vec![
            InnerField {
                id: InnerField::STREAM_ID,
                data: 3u32.to_le_bytes().to_vec(),
            },
            InnerField {
                id: InnerField::STREAM_KEY,
                data: random(64)?.to_vec(),
            },
        ];
        let mut numbers = BTreeMap::new();
        for (index, (number, data)) in (0u64..).zip(&pool) {
            let mut flagged = Zeroizing::new(vec![1]);
            flagged.extend_from_slice(data);
            inner.push(InnerField {
                id: InnerField::BINARY,
                data: flagged.to_vec(),
            });
            numbers.insert(*number, index);
        }
        inner.push(InnerField {
            id: InnerField::END,
            data: Vec::new(),
        });

        // Fails only here, before anything has changed.
        self.container.rekey(header, &composite, &self.limits)?;
        self.container.inner = inner;

        for_each_ref(&mut self.document.root, &mut |reference| {
            if let Ok(number) = reference.parse::<u64>() {
                *reference = match numbers.get(&number) {
                    Some(new) => new.to_string(),
                    None => DANGLING.saturating_add(number).to_string(),
                };
            }
        });
        if let Some(meta) = self.document.root.child_mut("Meta") {
            meta.take_child("Binaries");
            meta.take_child("HeaderHash");
        }
        convert_times(&mut self.document.root, "");
        self.meta_changed("SettingsChanged");
        Ok(())
    }
}

/// Whether an element named `name` inside one named `parent` holds a time.
fn holds_a_time(parent: &str, name: &str) -> bool {
    match parent {
        "Times" => matches!(
            name,
            "CreationTime"
                | "LastModificationTime"
                | "LastAccessTime"
                | "ExpiryTime"
                | "LocationChanged"
        ),
        "DeletedObject" => name == "DeletionTime",
        "Meta" => matches!(
            name,
            "DatabaseNameChanged"
                | "DatabaseDescriptionChanged"
                | "DefaultUserNameChanged"
                | "MasterKeyChanged"
                | "RecycleBinChanged"
                | "EntryTemplatesGroupChanged"
                | "SettingsChanged"
        ),
        "Icon" | "Item" => name == "LastModificationTime",
        _ => false,
    }
}

/// Rewrite every readable time in the KDBX 4 encoding.
fn convert_times(element: &mut Element, parent: &str) {
    if holds_a_time(parent, &element.name) {
        if let Some(time) = element.text().and_then(|text| Time::parse(&text)) {
            element.set_text(time.encode(4));
        }
    }
    let name = element.name.clone();
    for child in element.elements_mut() {
        convert_times(child, &name);
    }
}
