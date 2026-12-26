// SPDX-License-Identifier: GPL-3.0-only
//! The KDBX 3.1 and 4.x container: everything around the XML.
//!
//! [`read`] takes a file apart. [`Safe::serialize`](crate::Safe::serialize)
//! puts it together again in the same version, with the same cipher and KDF
//! settings, and carries over the header fields and KDF parameters that are not
//! known here.
//!
//! Layout and quirks as handled by pykeepass, KeePassXC and the `keepass`
//! crate.

mod bytes;
mod crypto;
mod header;
mod kdf;
mod variant;

use std::fmt;

use hmac::Mac;
use zeroize::{Zeroize, Zeroizing};

pub(crate) use crypto::{gunzip, gzip, random};
pub use crypto::{InnerStream, OuterCipher};
pub use header::{field, kdf_seed, Header, Version};
pub use kdf::Kdf;
pub(crate) use variant::Dictionary;

use crate::{Credentials, Error};
use bytes::{integer, push_length, Input};

const BLOCK_SIZE: usize = 1 << 20;

/// How much a file may ask of this computer before it is refused.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Size of the payload after decompression, in bytes.
    pub max_payload: u64,
    /// In bytes.
    pub max_argon2_memory: u64,
    /// Iterations times lanes, since every lane is started anew each time.
    pub max_argon2_iterations: u64,
    pub max_argon2_parallelism: u32,
    /// Memory in bytes times iterations, which is what decides how long it
    /// takes: roughly 1 GiB per second.
    pub max_argon2_work: u64,
    pub max_aes_rounds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_payload: 1 << 30,
            max_argon2_memory: 4 << 30,
            max_argon2_iterations: 1 << 20,
            max_argon2_parallelism: 512,
            max_argon2_work: 256 << 30,
            // About a minute; one second is some 20 million.
            max_aes_rounds: 1 << 30,
        }
    }
}

/// A field of the KDBX 4 inner header, which is inside the encryption.
#[derive(Clone, PartialEq, Eq)]
pub struct InnerField {
    pub id: u8,
    pub data: Vec<u8>,
}

impl InnerField {
    pub const END: u8 = 0;
    pub const STREAM_ID: u8 = 1;
    pub const STREAM_KEY: u8 = 2;
    /// A flags byte, then the content of an attachment.
    pub const BINARY: u8 = 3;
}

impl Drop for InnerField {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl fmt::Debug for InnerField {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "InnerField {{ id: {}, {} bytes }}",
            self.id,
            self.data.len()
        )
    }
}

/// A decrypted file.
#[derive(Clone)]
pub struct Container {
    pub header: Header,
    /// The KDBX 4 inner header, end marker included. Empty for KDBX 3.1.
    pub inner: Vec<InnerField>,
    /// The result of the key derivation, kept for saving with the same seed.
    transformed: Zeroizing<[u8; 32]>,
}

struct Keys {
    master: Zeroizing<[u8; 32]>,
    hmac_base: Zeroizing<[u8; 64]>,
}

impl Keys {
    fn new(master_seed: &[u8], transformed: &[u8; 32]) -> Self {
        Self {
            master: Zeroizing::new(crypto::sha256(&[master_seed, transformed])),
            hmac_base: crypto::sha512(&[master_seed, transformed, &[1]]),
        }
    }

    /// The HMAC key of a payload block; `u64::MAX` is that of the header.
    fn block(&self, index: u64) -> Zeroizing<[u8; 64]> {
        crypto::sha512(&[&index.to_le_bytes(), &*self.hmac_base])
    }
}

/// Decrypt a file. Returns it with the XML, in which protected values are
/// still hidden by the inner stream.
pub fn read(
    contents: &[u8],
    credentials: &Credentials,
    limits: &Limits,
) -> Result<(Container, Zeroizing<Vec<u8>>), Error> {
    let (header, header_length) = Header::parse(contents)?;
    let header_bytes = contents.get(..header_length).unwrap_or_default();
    let mut input = Input::new(contents.get(header_length..).unwrap_or_default());

    let cipher = OuterCipher::from_id(header.require(field::CIPHER_ID)?)?;
    let compressed = header::compressed(&header)?;
    let master_seed = header.require(field::MASTER_SEED)?;
    let iv = header.require(field::ENCRYPTION_IV)?;

    if header.version.major == 4 {
        // Checked before the slow key derivation, so that damage shows first.
        if input.take(32)? != crypto::sha256(&[header_bytes]) {
            return Err(Error::Damaged("the header does not match its hash"));
        }
    }

    let composite = credentials.composite()?;
    let transformed = kdf::transform(&header, &composite, limits)?;
    let keys = Keys::new(master_seed, &transformed);

    let (inner, xml) = if header.version.major == 4 {
        let tag = input.take(32)?;
        if crypto::hmac(&keys.block(u64::MAX), &[header_bytes])?
            .verify_slice(tag)
            .is_err()
        {
            return Err(Error::WrongKey);
        }
        let mut payload = Vec::new();
        for index in 0u64.. {
            let tag = input.take(32)?;
            let size = input.array::<4>()?;
            let block = input.take(u32::from_le_bytes(size) as usize)?;
            let mac = crypto::hmac(&keys.block(index), &[&index.to_le_bytes(), &size, block])?;
            if mac.verify_slice(tag).is_err() {
                return Err(Error::Damaged("a block does not match its HMAC"));
            }
            if block.is_empty() {
                break;
            }
            payload.extend_from_slice(block);
        }
        let mut plain = cipher.decrypt(&keys.master, iv, &payload, true)?;
        if compressed {
            plain = crypto::gunzip(&plain, limits.max_payload)?;
        } else if plain.len() as u64 > limits.max_payload {
            return Err(Error::TooLarge("payload size"));
        }
        split_inner_header(&plain)?
    } else {
        let start = header.require(field::STREAM_START_BYTES)?;
        // The blocks are hashed, so the padding does not need checking.
        let plain = cipher
            .decrypt(&keys.master, iv, input.rest(), false)
            .map_err(|error| match error {
                Error::Damaged(_) => Error::Damaged("the encrypted data is cut short"),
                other => other,
            })?;
        let mut body = Input::new(&plain);
        if start.is_empty() || body.take(start.len()).ok() != Some(start) {
            return Err(Error::WrongKey);
        }
        let mut payload = Zeroizing::new(Vec::new());
        for index in 0u32.. {
            if body.u32()? != index {
                return Err(Error::Damaged("a block is out of order"));
            }
            let hash = body.take(32)?;
            let block = body.sized()?;
            if block.is_empty() {
                if hash != [0; 32] {
                    return Err(Error::Damaged("a block does not match its hash"));
                }
                break;
            }
            if hash != crypto::sha256(&[block]) {
                return Err(Error::Damaged("a block does not match its hash"));
            }
            payload.extend_from_slice(block);
        }
        if compressed {
            payload = crypto::gunzip(&payload, limits.max_payload)?;
        } else if payload.len() as u64 > limits.max_payload {
            return Err(Error::TooLarge("payload size"));
        }
        (Vec::new(), payload)
    };

    let container = Container {
        header,
        inner,
        transformed,
    };
    Ok((container, xml))
}

/// More inner header fields than there can be attachments in any real safe.
const MAX_INNER_FIELDS: usize = 1 << 20;

fn split_inner_header(plain: &[u8]) -> Result<(Vec<InnerField>, Zeroizing<Vec<u8>>), Error> {
    let mut input = Input::new(plain);
    let mut fields = Vec::new();
    loop {
        let id = input.u8()?;
        let data = input.sized()?.to_vec();
        fields.push(InnerField { id, data });
        if id == InnerField::END {
            break;
        }
        if fields.len() >= MAX_INNER_FIELDS {
            return Err(Error::TooLarge("number of attachments"));
        }
    }
    Ok((fields, Zeroizing::new(input.rest().to_vec())))
}

fn inner_stream(header: &Header, inner: &[InnerField]) -> Result<InnerStream, Error> {
    let value = |id| {
        inner
            .iter()
            .rev()
            .find(|field| field.id == id)
            .map(|field| field.data.as_slice())
    };
    let (id, key) = if header.version.major == 3 {
        (
            header.require(field::PROTECTED_STREAM_ID)?,
            header.get(field::PROTECTED_STREAM_KEY),
        )
    } else {
        (
            value(InnerField::STREAM_ID)
                .ok_or(Error::Header("the inner stream is not described"))?,
            value(InnerField::STREAM_KEY),
        )
    };
    let id = integer(id)?;
    // Without a key the stream would be the same for every file.
    if id != InnerStream::NONE && key.is_none_or(<[u8]>::is_empty) {
        return Err(Error::Header("the inner stream has no key"));
    }
    InnerStream::new(id, key.unwrap_or_default())
}

/// What a new file takes over from the old one, and what is new.
pub(crate) struct Prepared {
    header: Header,
    inner: Vec<InnerField>,
    transformed: Zeroizing<[u8; 32]>,
    header_bytes: Vec<u8>,
}

impl Container {
    pub fn cipher(&self) -> Result<OuterCipher, Error> {
        OuterCipher::from_id(self.header.require(field::CIPHER_ID)?)
    }

    pub fn compressed(&self) -> Result<bool, Error> {
        header::compressed(&self.header)
    }

    pub fn kdf(&self) -> Result<Kdf, Error> {
        Kdf::of(&self.header)
    }

    pub fn kdf_seed(&self) -> Result<Vec<u8>, Error> {
        kdf_seed(&self.header.to_bytes()?)
    }

    /// The SHA-256 of the header, which `Meta/HeaderHash` repeats.
    pub(crate) fn header_hash(&self) -> Result<[u8; 32], Error> {
        Ok(crypto::sha256(&[&self.header.to_bytes()?]))
    }

    /// Take a new header together with the key its derivation gives.
    pub(crate) fn rekey(
        &mut self,
        header: Header,
        composite: &[u8; 32],
        limits: &Limits,
    ) -> Result<(), Error> {
        self.transformed = kdf::transform(&header, composite, limits)?;
        self.header = header;
        Ok(())
    }

    /// The stream that hides the protected values of this file's XML.
    pub fn inner_stream(&self) -> Result<InnerStream, Error> {
        inner_stream(&self.header, &self.inner)
    }

    /// The KDBX 4 attachments in order, without their flags byte.
    pub fn binaries(&self) -> impl Iterator<Item = &[u8]> {
        self.inner
            .iter()
            .filter(|field| field.id == InnerField::BINARY)
            .map(|field| field.data.get(1..).unwrap_or_default())
    }

    /// A container for a new KDBX 4.0 file.
    pub(crate) fn create(
        cipher: OuterCipher,
        kdf: Kdf,
        compressed: bool,
        composite: &[u8; 32],
        seed: &[u8],
        limits: &Limits,
    ) -> Result<Self, Error> {
        let header = new_header(cipher, kdf, compressed, seed)?;
        let transformed = kdf::transform(&header, composite, limits)?;
        let inner = vec![
            InnerField {
                id: InnerField::STREAM_ID,
                data: 3u32.to_le_bytes().to_vec(),
            },
            InnerField {
                id: InnerField::STREAM_KEY,
                data: crypto::random(64)?.to_vec(),
            },
            InnerField {
                id: InnerField::END,
                data: Vec::new(),
            },
        ];
        Ok(Self {
            header,
            inner,
            transformed,
        })
    }

    /// Draw the seeds for the next file. With `rotate`, a new KDF seed is
    /// drawn and the key derived again from the composite key.
    pub(crate) fn prepare(
        &self,
        rotate: Option<&[u8; 32]>,
        limits: &Limits,
    ) -> Result<Prepared, Error> {
        let mut header = self.header.clone();
        let mut inner = self.inner.clone();
        let cipher = self.cipher()?;

        let fresh = |old: Option<&[u8]>, least: usize| {
            crypto::random(old.map_or(least, <[u8]>::len).max(least))
        };
        let master = fresh(header.get(field::MASTER_SEED), 32)?;
        header.set(field::MASTER_SEED, &master);
        header.set(field::ENCRYPTION_IV, &crypto::random(cipher.iv_length())?);

        if header.version.major == 3 {
            let key = fresh(header.get(field::PROTECTED_STREAM_KEY), 32)?;
            header.set(field::PROTECTED_STREAM_KEY, &key);
            // The length of this one is fixed by how it is read back.
            let length = header.require(field::STREAM_START_BYTES)?.len();
            header.set(field::STREAM_START_BYTES, &crypto::random(length)?);
        } else {
            for field in &mut inner {
                if field.id == InnerField::STREAM_KEY {
                    let key = crypto::random(field.data.len().max(32))?;
                    field.data.zeroize();
                    field.data = key.to_vec();
                }
            }
        }

        let mut transformed = self.transformed.clone();
        if let Some(composite) = rotate {
            if header.version.major == 3 {
                let seed = fresh(header.get(field::TRANSFORM_SEED), 32)?;
                header.set(field::TRANSFORM_SEED, &seed);
            } else {
                let mut dictionary =
                    variant::Dictionary::parse(header.require(field::KDF_PARAMETERS)?)?;
                let seed = fresh(dictionary.get("S"), 32)?;
                dictionary.set("S", &seed);
                header.set(field::KDF_PARAMETERS, &dictionary.to_bytes()?);
            }
            transformed = kdf::transform(&header, composite, limits)?;
        }

        let header_bytes = header.to_bytes()?;
        Ok(Prepared {
            header,
            inner,
            transformed,
            header_bytes,
        })
    }
}

impl Prepared {
    /// What `Meta/HeaderHash` of the new file has to say, if it has one.
    pub(crate) fn header_hash(&self) -> [u8; 32] {
        crypto::sha256(&[&self.header_bytes])
    }

    pub(crate) fn inner_stream(&self) -> Result<InnerStream, Error> {
        inner_stream(&self.header, &self.inner)
    }

    /// Encrypt the XML into a file. Returns it with the container that
    /// describes it.
    pub(crate) fn write(self, xml: &[u8]) -> Result<(Vec<u8>, Container), Error> {
        let Self {
            header,
            inner,
            transformed,
            header_bytes,
        } = self;
        let cipher = OuterCipher::from_id(header.require(field::CIPHER_ID)?)?;
        let compressed = header::compressed(&header)?;
        let iv = header.require(field::ENCRYPTION_IV)?;
        let keys = Keys::new(header.require(field::MASTER_SEED)?, &transformed);
        let mut out = header_bytes.clone();

        if header.version.major == 4 {
            let mut plain = Zeroizing::new(Vec::new());
            for field in &inner {
                plain.push(field.id);
                push_length(&mut plain, field.data.len())?;
                plain.extend_from_slice(&field.data);
            }
            plain.extend_from_slice(xml);
            if compressed {
                plain = crypto::gzip(&plain)?;
            }
            let encrypted = cipher.encrypt(&keys.master, iv, &plain)?;

            out.extend_from_slice(&crypto::sha256(&[&header_bytes]));
            let mac = crypto::hmac(&keys.block(u64::MAX), &[&header_bytes])?;
            out.extend_from_slice(&mac.finalize().into_bytes());
            let blocks = encrypted.chunks(BLOCK_SIZE).chain([&[][..]]);
            for (index, block) in (0u64..).zip(blocks) {
                let mut size = Vec::new();
                push_length(&mut size, block.len())?;
                let parts = [&index.to_le_bytes()[..], &size, block];
                let mac = crypto::hmac(&keys.block(index), &parts)?;
                out.extend_from_slice(&mac.finalize().into_bytes());
                out.extend_from_slice(&size);
                out.extend_from_slice(block);
            }
        } else {
            let payload = if compressed {
                crypto::gzip(xml)?
            } else {
                Zeroizing::new(xml.to_vec())
            };
            let mut plain = Zeroizing::new(header.require(field::STREAM_START_BYTES)?.to_vec());
            let mut index = 0u32;
            for block in payload.chunks(BLOCK_SIZE) {
                plain.extend_from_slice(&index.to_le_bytes());
                plain.extend_from_slice(&crypto::sha256(&[block]));
                push_length(&mut plain, block.len())?;
                plain.extend_from_slice(block);
                index = index.wrapping_add(1);
            }
            plain.extend_from_slice(&index.to_le_bytes());
            plain.extend_from_slice(&[0; 32]);
            push_length(&mut plain, 0)?;
            out.extend_from_slice(&cipher.encrypt(&keys.master, iv, &plain)?);
        }

        let container = Container {
            header,
            inner,
            transformed,
        };
        Ok((out, container))
    }
}

fn new_header(
    cipher: OuterCipher,
    kdf: Kdf,
    compressed: bool,
    seed: &[u8],
) -> Result<Header, Error> {
    let fields = vec![
        (field::CIPHER_ID, cipher.id().to_vec()),
        (
            field::COMPRESSION,
            u32::from(compressed).to_le_bytes().to_vec(),
        ),
        (field::MASTER_SEED, crypto::random(32)?.to_vec()),
        (
            field::ENCRYPTION_IV,
            crypto::random(cipher.iv_length())?.to_vec(),
        ),
        (field::KDF_PARAMETERS, kdf.dictionary(seed).to_bytes()?),
        (field::END, b"\r\n\r\n".to_vec()),
    ];
    Ok(Header {
        version: Version { major: 4, minor: 0 },
        fields,
    })
}

/// A KDF seed for a new safe.
pub(crate) fn random_seed() -> Result<Vec<u8>, Error> {
    Ok(crypto::random(32)?.to_vec())
}

pub(crate) fn random_uuid() -> Result<Zeroizing<Vec<u8>>, Error> {
    crypto::random(16)
}

/// The decrypted XML inside a KDBX file, as it is stored: protected values are
/// still hidden.
pub fn inner_xml(contents: &[u8], credentials: &Credentials) -> Result<Vec<u8>, Error> {
    let (_, xml) = read(contents, credentials, &Limits::default())?;
    Ok(xml.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// These are behind the authentication, so damaged files do not reach them.
    #[test]
    fn damaged_structures_are_errors_not_panics() {
        let mut inner = Vec::new();
        for (id, data) in [(1u8, &[3, 0, 0, 0][..]), (3, b"\0file"), (0, b"")] {
            inner.push(id);
            push_length(&mut inner, data.len()).unwrap();
            inner.extend_from_slice(data);
        }
        let dictionary = Kdf::Aes { rounds: 1 }
            .dictionary(&[1; 32])
            .to_bytes()
            .unwrap();
        for seed in [&inner, &dictionary] {
            for length in 0..seed.len() {
                let _ = split_inner_header(&seed[..length]);
                let _ = variant::Dictionary::parse(&seed[..length]);
            }
            for at in 0..seed.len() {
                for byte in [0, 1, 4, 0x7f, 0xff] {
                    let mut damaged = seed.clone();
                    let end = (at + 4).min(damaged.len());
                    damaged[at..end].fill(byte);
                    let _ = split_inner_header(&damaged);
                    let _ = variant::Dictionary::parse(&damaged);
                }
            }
        }
    }

    #[test]
    fn a_repeated_seed_is_the_one_that_is_used() {
        let mut header =
            new_header(OuterCipher::Aes256, Kdf::Aes { rounds: 1 }, true, &[1; 32]).unwrap();
        let second = Kdf::Aes { rounds: 1 }.dictionary(&[2; 32]);
        header
            .fields
            .insert(5, (field::KDF_PARAMETERS, second.to_bytes().unwrap()));
        assert_eq!(kdf_seed(&header.to_bytes().unwrap()).unwrap(), [2; 32]);
    }

    /// Settings that would take hours are refused before anything is run.
    #[test]
    fn expensive_settings_are_refused_at_once() {
        let argon2 = |memory, iterations, parallelism| Kdf::Argon2 {
            id: false,
            memory,
            iterations,
            parallelism,
            version: 0x13,
        };
        for kdf in [
            argon2(4 << 30, 1 << 20, 1),
            argon2(1 << 30, 1000, 4),
            argon2(1 << 23, 1 << 13, 512),
            argon2(u64::MAX, u64::MAX, 1),
            Kdf::Aes { rounds: 1 << 40 },
        ] {
            let header = new_header(OuterCipher::Aes256, kdf, true, &[1; 32]).unwrap();
            assert!(matches!(
                kdf::transform(&header, &[0; 32], &Limits::default()),
                Err(Error::TooLarge(_))
            ));
        }
    }
}
