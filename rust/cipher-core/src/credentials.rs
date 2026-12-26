// SPDX-License-Identifier: GPL-3.0-only
//! What unlocks a safe.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{key_file_element, Error};

/// Where the bytes that stand in for a key file came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// They are the same whatever the safe's KDF seed is: a key file, a smart
    /// card signature, or both.
    Fixed,
    /// A hardware response to the safe's KDF seed (YubiKey) is part of them.
    /// The seed then has to be kept when saving.
    ChallengeResponse,
}

/// What unlocks a safe: a password, the bytes of a key file, or both.
///
/// Cipher's key providers (key file, YubiKey, smart card) hand over one
/// combined run of bytes, which goes where a key file would. It is read by the
/// rules of pykeepass (see [`key_file_element`]), and an empty run counts as
/// none, as in the Python application.
///
/// An empty password is not the same as no password: the application passes
/// `Some("")` when the password field is left empty.
#[derive(Clone, Default)]
pub struct Credentials {
    password: Option<Zeroizing<String>>,
    key: Option<Zeroizing<Vec<u8>>>,
    challenge_response: bool,
}

impl Credentials {
    /// A password and nothing else.
    pub fn password(password: impl Into<String>) -> Self {
        Self::new(Some(password.into()))
    }

    /// A password or none; add key bytes with [`Credentials::with_key`].
    pub fn new(password: Option<String>) -> Self {
        Self {
            password: password.map(Zeroizing::new),
            key: None,
            challenge_response: false,
        }
    }

    /// Add the bytes of the key providers. Say where they came from: it
    /// decides whether the safe may be saved with a new KDF seed.
    #[must_use]
    pub fn with_key(mut self, bytes: Vec<u8>, source: KeySource) -> Self {
        self.key = Some(Zeroizing::new(bytes));
        self.challenge_response = source == KeySource::ChallengeResponse;
        self
    }

    /// Whether a hardware response to the KDF seed is part of the key.
    pub fn uses_challenge_response(&self) -> bool {
        self.challenge_response
    }

    /// Whether a safe may be given these. Opening takes any, since such safes
    /// exist, but a safe must not end up without a lock because a key provider
    /// came back with nothing.
    pub(crate) fn check_for_locking(&self) -> Result<(), Error> {
        if self.key.as_ref().is_some_and(|key| key.is_empty()) {
            return Err(Error::NotAllowed("the key is empty"));
        }
        if self.password.is_none() && self.key.is_none() {
            return Err(Error::NotAllowed("there is neither a password nor a key"));
        }
        Ok(())
    }

    /// `SHA-256(SHA-256(password) || key file element)`.
    pub(crate) fn composite(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut hash = Sha256::new();
        if let Some(password) = &self.password {
            let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(password.as_bytes())));
            hash.update(*digest);
        }
        if let Some(bytes) = self.key.as_deref().filter(|bytes| !bytes.is_empty()) {
            hash.update(Zeroizing::new(key_file_element(bytes)?));
        }
        Ok(Zeroizing::new(hash.finalize().into()))
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("password", &self.password.as_ref().map(|_| "..."))
            .field("key", &self.key.as_ref().map(|_| "..."))
            .field("challenge_response", &self.challenge_response)
            .finish()
    }
}
