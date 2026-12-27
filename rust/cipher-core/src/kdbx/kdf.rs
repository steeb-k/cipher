// SPDX-License-Identifier: GPL-3.0-only
//! Key derivation: AES-KDF, Argon2d and Argon2id.

use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::bytes::integer;
use super::header::{field, Header};
use super::variant::Dictionary;
use super::Limits;
use crate::Error;

const AES_KDF: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
/// A second name for AES-KDF, which KeePassXC knows. KeePass and pykeepass
/// only know the first one, so that is what new safes use.
const AES_KDF_KEEPASSXC: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

/// Which key derivation function a safe uses, and how hard it works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kdf {
    Aes {
        rounds: u64,
    },
    Argon2 {
        /// Argon2id rather than Argon2d.
        id: bool,
        /// In bytes.
        memory: u64,
        iterations: u64,
        parallelism: u32,
        /// 0x10 or 0x13.
        version: u32,
    },
}

/// The KDF settings together with their seed and the optional secrets.
struct Parameters {
    kdf: Kdf,
    seed: Vec<u8>,
    secret: Vec<u8>,
    associated: Vec<u8>,
}

fn parameters(header: &Header) -> Result<Parameters, Error> {
    if header.version.major == 3 {
        return Ok(Parameters {
            kdf: Kdf::Aes {
                rounds: integer(header.require(field::TRANSFORM_ROUNDS)?)?,
            },
            seed: header.require(field::TRANSFORM_SEED)?.to_vec(),
            secret: Vec::new(),
            associated: Vec::new(),
        });
    }
    let dictionary = Dictionary::parse(header.require(field::KDF_PARAMETERS)?)?;
    let get = |key| {
        dictionary
            .get(key)
            .ok_or(Error::Header("a KDF parameter is missing"))
    };
    let number = |key| integer(get(key)?);
    let uuid = get("$UUID")?;
    let kdf = if uuid == AES_KDF || uuid == AES_KDF_KEEPASSXC {
        Kdf::Aes {
            rounds: number("R")?,
        }
    } else if uuid == ARGON2D || uuid == ARGON2ID {
        Kdf::Argon2 {
            id: uuid == ARGON2ID,
            memory: number("M")?,
            iterations: number("I")?,
            parallelism: u32::try_from(number("P")?)
                .map_err(|_| Error::TooLarge("Argon2 parallelism"))?,
            version: u32::try_from(number("V")?)
                .map_err(|_| Error::Unsupported("an unknown Argon2 version"))?,
        }
    } else {
        return Err(Error::Unsupported("an unknown key derivation function"));
    };
    Ok(Parameters {
        kdf,
        seed: get("S")?.to_vec(),
        secret: dictionary.get("K").unwrap_or_default().to_vec(),
        associated: dictionary.get("A").unwrap_or_default().to_vec(),
    })
}

impl Kdf {
    /// The settings in a header.
    pub(crate) fn of(header: &Header) -> Result<Self, Error> {
        Ok(parameters(header)?.kdf)
    }

    /// The KDBX 4 parameters for these settings.
    pub(crate) fn dictionary(&self, seed: &[u8]) -> Dictionary {
        let mut out = Dictionary::new();
        match *self {
            Self::Aes { rounds } => {
                out.push(Dictionary::BYTES, "$UUID", &AES_KDF);
                out.push(Dictionary::UINT64, "R", &rounds.to_le_bytes());
                out.push(Dictionary::BYTES, "S", seed);
            }
            Self::Argon2 {
                id,
                memory,
                iterations,
                parallelism,
                version,
            } => {
                let uuid = if id { ARGON2ID } else { ARGON2D };
                out.push(Dictionary::BYTES, "$UUID", &uuid);
                out.push(Dictionary::UINT64, "I", &iterations.to_le_bytes());
                out.push(Dictionary::UINT64, "M", &memory.to_le_bytes());
                out.push(Dictionary::UINT32, "P", &parallelism.to_le_bytes());
                out.push(Dictionary::BYTES, "S", seed);
                out.push(Dictionary::UINT32, "V", &version.to_le_bytes());
            }
        }
        out
    }
}

fn aes_kdf(key: &[u8; 32], seed: &[u8], rounds: u64) -> Result<Zeroizing<[u8; 32]>, Error> {
    let aes = Aes256::new_from_slice(seed)
        .map_err(|_| Error::Header("the AES-KDF seed is not 32 bytes"))?;
    let mut blocks = [cipher::Block::<Aes256>::default(); 2];
    for (block, half) in blocks.iter_mut().zip(key.as_chunks::<16>().0) {
        block.copy_from_slice(half);
    }
    for _ in 0..rounds {
        // Both halves at once, so that the processor can overlap them.
        aes.encrypt_blocks(&mut blocks);
    }
    let mut hash = Sha256::new();
    for block in &mut blocks {
        hash.update(&block[..]);
        block.as_mut_slice().zeroize();
    }
    Ok(Zeroizing::new(hash.finalize().into()))
}

/// Run the header's key derivation on the composite key.
pub(crate) fn transform(
    header: &Header,
    composite: &[u8; 32],
    limits: &Limits,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let parameters = parameters(header)?;
    match parameters.kdf {
        Kdf::Aes { rounds } => {
            if rounds > limits.max_aes_rounds {
                return Err(Error::TooLarge("AES-KDF rounds"));
            }
            aes_kdf(composite, &parameters.seed, rounds)
        }
        Kdf::Argon2 {
            id,
            memory,
            iterations,
            parallelism,
            version,
        } => {
            if memory > limits.max_argon2_memory {
                return Err(Error::TooLarge("Argon2 memory"));
            }
            if memory.saturating_mul(iterations) > limits.max_argon2_work {
                return Err(Error::TooLarge("Argon2 memory times iterations"));
            }
            if iterations.saturating_mul(parallelism.into()) > limits.max_argon2_iterations {
                return Err(Error::TooLarge("Argon2 iterations"));
            }
            if parallelism > limits.max_argon2_parallelism {
                return Err(Error::TooLarge("Argon2 parallelism"));
            }
            let invalid = |_| Error::Header("the Argon2 settings are not valid");
            let config = argon2::Config {
                variant: if id {
                    argon2::Variant::Argon2id
                } else {
                    argon2::Variant::Argon2d
                },
                version: match version {
                    0x10 => argon2::Version::Version10,
                    0x13 => argon2::Version::Version13,
                    _ => return Err(Error::Unsupported("an unknown Argon2 version")),
                },
                mem_cost: u32::try_from(memory / 1024)
                    .map_err(|_| Error::TooLarge("Argon2 memory"))?,
                time_cost: u32::try_from(iterations)
                    .map_err(|_| Error::TooLarge("Argon2 iterations"))?,
                lanes: parallelism,
                thread_mode: argon2::ThreadMode::Parallel,
                secret: &parameters.secret,
                ad: &parameters.associated,
                hash_length: 32,
            };
            // Argon2 aborts the program if it cannot have the memory; ask first.
            usize::try_from(memory)
                .ok()
                .and_then(|size| Vec::<u8>::new().try_reserve_exact(size).ok())
                .ok_or(Error::TooLarge("Argon2 memory, more than there is"))?;
            let hash = Zeroizing::new(
                argon2::hash_raw(composite, &parameters.seed, &config).map_err(invalid)?,
            );
            let hash: [u8; 32] = hash
                .as_slice()
                .try_into()
                .map_err(|_| Error::Header("the Argon2 settings are not valid"))?;
            Ok(Zeroizing::new(hash))
        }
    }
}
