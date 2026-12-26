// SPDX-License-Identifier: GPL-3.0-only
//! Hashes, the outer ciphers, the inner stream and compression.

use std::io::{Read, Write};

use aes::Aes256;
use chacha20::ChaCha20;
use cipher::{
    block_padding::{NoPadding, Pkcs7},
    BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher,
};
use hmac::{Hmac, Mac};
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use twofish::Twofish;
use zeroize::Zeroizing;

use crate::Error;

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

pub(crate) fn sha512(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut hash = Sha512::new();
    for part in parts {
        hash.update(part);
    }
    Zeroizing::new(hash.finalize().into())
}

/// The HMAC-SHA-256 of the parts, not yet taken.
pub(crate) fn hmac(key: &[u8; 64], parts: &[&[u8]]) -> Result<Hmac<Sha256>, Error> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| Error::Damaged("bad HMAC key"))?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac)
}

/// The cipher around the whole payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OuterCipher {
    Aes256,
    ChaCha20,
    Twofish,
}

const AES256_ID: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CHACHA20_ID: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const TWOFISH_ID: [u8; 16] = [
    0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c,
];

impl OuterCipher {
    pub(crate) fn from_id(id: &[u8]) -> Result<Self, Error> {
        match <[u8; 16]>::try_from(id) {
            Ok(AES256_ID) => Ok(Self::Aes256),
            Ok(CHACHA20_ID) => Ok(Self::ChaCha20),
            Ok(TWOFISH_ID) => Ok(Self::Twofish),
            _ => Err(Error::Unsupported("an unknown cipher")),
        }
    }

    pub(crate) fn id(self) -> [u8; 16] {
        match self {
            Self::Aes256 => AES256_ID,
            Self::ChaCha20 => CHACHA20_ID,
            Self::Twofish => TWOFISH_ID,
        }
    }

    pub(crate) fn iv_length(self) -> usize {
        match self {
            Self::ChaCha20 => 12,
            Self::Aes256 | Self::Twofish => 16,
        }
    }

    /// Decrypt. With `padded`, the PKCS#7 padding of the block ciphers is
    /// checked and removed; without, it is left on the end.
    pub(crate) fn decrypt(
        self,
        key: &[u8; 32],
        iv: &[u8],
        data: &[u8],
        padded: bool,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let bad = |_| Error::Header("the encryption IV has the wrong length");
        macro_rules! cbc {
            ($cipher:ty) => {{
                let decryptor = cbc::Decryptor::<$cipher>::new_from_slices(key, iv).map_err(bad)?;
                let unpad = |_| Error::Damaged("decryption failed");
                if padded {
                    decryptor.decrypt_padded_vec::<Pkcs7>(data).map_err(unpad)?
                } else {
                    decryptor
                        .decrypt_padded_vec::<NoPadding>(data)
                        .map_err(unpad)?
                }
            }};
        }
        Ok(Zeroizing::new(match self {
            Self::Aes256 => cbc!(Aes256),
            Self::Twofish => cbc!(Twofish),
            Self::ChaCha20 => {
                let mut out = data.to_vec();
                ChaCha20::new_from_slices(key, iv)
                    .map_err(bad)?
                    .try_apply_keystream(&mut out)
                    .map_err(|_| Error::TooLarge("more data than ChaCha20 can take"))?;
                out
            }
        }))
    }

    pub(crate) fn encrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
        let bad = |_| Error::Header("the encryption IV has the wrong length");
        Ok(match self {
            Self::Aes256 => cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(bad)?
                .encrypt_padded_vec::<Pkcs7>(data),
            Self::Twofish => cbc::Encryptor::<Twofish>::new_from_slices(key, iv)
                .map_err(bad)?
                .encrypt_padded_vec::<Pkcs7>(data),
            Self::ChaCha20 => {
                let mut out = data.to_vec();
                ChaCha20::new_from_slices(key, iv)
                    .map_err(bad)?
                    .try_apply_keystream(&mut out)
                    .map_err(|_| Error::TooLarge("more data than ChaCha20 can take"))?;
                out
            }
        })
    }
}

/// The key stream that hides protected values inside the XML. Its bytes are
/// used up in document order, so values have to be given in that order.
pub struct InnerStream(Stream);

enum Stream {
    None,
    Salsa20(Box<Salsa20>),
    ChaCha20(Box<ChaCha20>),
}

impl InnerStream {
    /// The id of the stream that hides nothing.
    pub const NONE: u64 = 0;

    pub fn new(id: u64, key: &[u8]) -> Result<Self, Error> {
        let bad = |_| Error::Header("bad inner stream key");
        Ok(Self(match id {
            Self::NONE => Stream::None,
            2 => {
                let key = Zeroizing::new(sha256(&[key]));
                let nonce = [0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a];
                let cipher = Salsa20::new_from_slices(&*key, &nonce).map_err(bad)?;
                Stream::Salsa20(Box::new(cipher))
            }
            3 => {
                let key = sha512(&[key]);
                let cipher = ChaCha20::new_from_slices(&key[..32], &key[32..44]).map_err(bad)?;
                Stream::ChaCha20(Box::new(cipher))
            }
            _ => return Err(Error::Unsupported("an unknown inner stream cipher")),
        }))
    }

    /// Encrypt or decrypt the next value.
    pub fn apply(&mut self, data: &mut [u8]) -> Result<(), Error> {
        let done = match &mut self.0 {
            Stream::None => Ok(()),
            Stream::Salsa20(cipher) => cipher.try_apply_keystream(data),
            Stream::ChaCha20(cipher) => cipher.try_apply_keystream(data),
        };
        done.map_err(|_| Error::TooLarge("more protected data than the stream can take"))
    }
}

/// Decompress gzip data, stopping at `limit` bytes.
pub(crate) fn gunzip(data: &[u8], limit: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::GzDecoder::new(data)
        .take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| Error::Damaged("the compressed data cannot be read"))?;
    if out.len() as u64 > limit {
        return Err(Error::TooLarge("decompressed size"));
    }
    Ok(out)
}

pub(crate) fn gzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let failed = |_| Error::Damaged("compression failed");
    encoder.write_all(data).map_err(failed)?;
    Ok(Zeroizing::new(encoder.finish().map_err(failed)?))
}

/// Fresh random bytes.
pub(crate) fn random(length: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(vec![0; length]);
    getrandom::fill(&mut out).map_err(|_| Error::Random)?;
    Ok(out)
}
