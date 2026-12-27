// SPDX-License-Identifier: GPL-3.0-only
//! NaCl's `crypto_box` (X25519, XSalsa20 and Poly1305), as libsodium and
//! TweetNaCl have it: a 16 byte tag followed by the ciphertext. A thin layer
//! over the `crypto_box` crate, checked against PyNaCl.

use crypto_box::{aead::Aead, PublicKey, SalsaBox};
use curve25519_dalek::{montgomery::MontgomeryPoint, traits::IsIdentity};
use zeroize::Zeroizing;

use crate::Error;

pub const KEY_LENGTH: usize = 32;
pub const NONCE_LENGTH: usize = 24;

/// An X25519 secret key, wiped when dropped.
pub struct SecretKey(crypto_box::SecretKey);

impl SecretKey {
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0; KEY_LENGTH]);
        getrandom::fill(&mut *bytes).map_err(|_| Error::Random)?;
        Ok(Self::from_bytes(*bytes))
    }

    pub fn from_bytes(bytes: [u8; KEY_LENGTH]) -> Self {
        Self(crypto_box::SecretKey::from_bytes(bytes))
    }

    pub fn public_key(&self) -> [u8; KEY_LENGTH] {
        self.0.public_key().to_bytes()
    }
}

/// What two sides share after exchanging public keys.
pub struct NaclBox(SalsaBox);

impl NaclBox {
    /// `None` for a public key that leads to no secret, which libsodium
    /// refuses too and the crate does not.
    pub fn new(secret: &SecretKey, peer: &[u8; KEY_LENGTH]) -> Option<Self> {
        // Every clamped scalar takes a point of small order to the identity.
        if MontgomeryPoint(*peer)
            .mul_clamped([0; KEY_LENGTH])
            .is_identity()
        {
            return None;
        }
        Some(Self(SalsaBox::new(
            &PublicKey::from_bytes(*peer),
            &secret.0,
        )))
    }

    pub fn seal(&self, nonce: &[u8; NONCE_LENGTH], message: &[u8]) -> Vec<u8> {
        // It fails only for a message larger than memory.
        self.0
            .encrypt(nonce.into(), message)
            .expect("a message that fits in memory")
    }

    /// `None` if the message was not sealed with this key and nonce.
    pub fn open(&self, nonce: &[u8; NONCE_LENGTH], boxed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.0.decrypt(nonce.into(), boxed).ok().map(Zeroizing::new)
    }
}

/// The nonce of the reply: little-endian, as `sodium_increment` counts.
pub fn increment_nonce(nonce: &[u8; NONCE_LENGTH]) -> [u8; NONCE_LENGTH] {
    let mut out = *nonce;
    for byte in &mut out {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    out
}
