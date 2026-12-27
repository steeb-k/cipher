// SPDX-License-Identifier: GPL-3.0-only
//! What a safe is unlocked with: the password and one part for each key
//! provider in use, so that each can be kept, replaced or removed on its own,
//! and a hardware key can be asked again.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use cipher_core::{Credentials, KeySource};
use zeroize::Zeroizing;

use super::otp::{self, TokenError, YubiKeys, RESPONSE_SIZE};

/// Told `true` before the key is asked, which may wait for a touch, and
/// `false` afterward. Called on the thread that asks.
pub type Waiting = Arc<dyn Fn(bool) + Send + Sync>;

type Response = Zeroizing<[u8; RESPONSE_SIZE]>;

/// Answers kept per key. A safe has one seed, and each of its recovery copies
/// may have another.
const KEPT_ANSWERS: usize = 16;

/// One slot of one YubiKey, and its answers so far.
pub struct TokenKey {
    keys: Arc<dyn YubiKeys>,
    pub serial: u32,
    pub slot: u8,
    /// Challenges and their answers, the oldest first.
    cache: Mutex<Vec<(Vec<u8>, Response)>>,
    waiting: Option<Waiting>,
}

impl TokenKey {
    pub fn new(
        keys: Arc<dyn YubiKeys>,
        serial: u32,
        slot: u8,
        waiting: Option<Waiting>,
    ) -> Arc<Self> {
        Arc::new(Self {
            keys,
            serial,
            slot,
            cache: Mutex::default(),
            waiting,
        })
    }

    fn ask(&self, challenge: &[u8]) -> Result<Response, TokenError> {
        if let Some(waiting) = &self.waiting {
            waiting(true);
        }
        let mut response = None;
        let result = self.keys.with_device(self.serial, &mut |device| {
            response = Some(otp::challenge_response(device, self.slot, challenge)?);
            Ok(())
        });
        if let Some(waiting) = &self.waiting {
            waiting(false);
        }
        result?;
        response.ok_or(TokenError::NotConnected)
    }

    fn remember(&self, challenge: &[u8], response: &Response) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.retain(|(known, _)| known != challenge);
        if cache.len() >= KEPT_ANSWERS {
            cache.remove(0);
        }
        cache.push((challenge.to_vec(), response.clone()));
    }

    /// The answer to `challenge` if it was asked before.
    fn known(&self, challenge: &[u8]) -> Option<Response> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(known, _)| known == challenge)
            .map(|(_, response)| response.clone())
    }

    /// The answer to `challenge`, from memory if it was asked before.
    pub fn response(&self, challenge: &[u8]) -> Result<Response, TokenError> {
        if let Some(response) = self.known(challenge) {
            return Ok(response);
        }
        let response = self.ask(challenge)?;
        self.remember(challenge, &response);
        Ok(response)
    }

    /// Ask twice and compare, before something is written that only this key
    /// will open.
    pub fn verified_response(&self, challenge: &[u8]) -> Result<Response, TokenError> {
        let first = self.ask(challenge)?;
        let second = self.ask(challenge)?;
        if first != second {
            return Err(TokenError::Inconsistent);
        }
        self.remember(challenge, &first);
        Ok(first)
    }
}

impl fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenKey")
            .field("serial", &self.serial)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

/// A password and the parts the key providers give.
#[derive(Clone, Debug, Default)]
pub struct Key {
    /// `None` is not the same as an empty one: other programs make safes that
    /// have a key file and no password at all.
    pub password: Option<Zeroizing<String>>,
    /// The bytes of the key file.
    pub file: Option<Zeroizing<Vec<u8>>>,
    /// The smart card's signature, which does not depend on the safe.
    pub card: Option<Zeroizing<Vec<u8>>>,
    pub token: Option<Arc<TokenKey>>,
}

impl Key {
    pub fn password(password: &str) -> Self {
        Self {
            password: Some(Zeroizing::new(password.to_owned())),
            ..Self::default()
        }
    }

    /// Whether anything besides the password is needed.
    pub fn has_parts(&self) -> bool {
        self.token.is_some()
            || [&self.file, &self.card]
                .into_iter()
                .flatten()
                .any(|bytes| !bytes.is_empty())
    }

    pub(crate) fn password_text(&self) -> &str {
        self.password
            .as_ref()
            .map_or("", |password| password.as_str())
    }

    /// The parts joined in the order of the Python application's providers:
    /// key file, smart card, YubiKey. `response` answers for the YubiKey.
    fn composition(&self, response: Option<&Response>) -> Zeroizing<Vec<u8>> {
        let parts = [
            self.file.as_deref().map(Vec::as_slice),
            self.card.as_deref().map(Vec::as_slice),
            response.map(|response| response.as_slice()),
        ];
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            parts.iter().flatten().map(|part| part.len()).sum(),
        ));
        for part in parts.into_iter().flatten() {
            bytes.extend_from_slice(part);
        }
        bytes
    }

    fn with_composition(&self, response: Option<&Response>) -> Credentials {
        // As the Python application gives them to pykeepass: the password
        // field's text, empty or not, and the key only if there are bytes.
        let credentials = Credentials::new(self.password.as_ref().map(|text| text.to_string()));
        let bytes = self.composition(response);
        if bytes.is_empty() {
            return credentials;
        }
        let source = if response.is_some() {
            KeySource::ChallengeResponse
        } else {
            KeySource::Fixed
        };
        credentials.with_key(bytes.to_vec(), source)
    }

    /// What opens the safe whose KDF seed is `seed`. The YubiKey is asked
    /// unless it has answered this seed already.
    pub fn credentials(&self, seed: &[u8]) -> Result<Credentials, TokenError> {
        let response = self
            .token
            .as_ref()
            .map(|token| token.response(seed))
            .transpose()?;
        Ok(self.with_composition(response.as_ref()))
    }

    /// The same for giving the open safe, whose KDF seed is `seed`, a key in
    /// which the YubiKey stays: the answer that opened the safe is good, and
    /// without it the YubiKey is asked twice.
    pub fn kept_credentials(&self, seed: &[u8]) -> Result<Credentials, TokenError> {
        match &self.token {
            Some(token) if token.known(seed).is_none() => self.verified_credentials(seed),
            _ => self.credentials(seed),
        }
    }

    /// The same for locking a safe: the YubiKey is asked twice.
    pub fn verified_credentials(&self, seed: &[u8]) -> Result<Credentials, TokenError> {
        let response = self
            .token
            .as_ref()
            .map(|token| token.verified_response(seed))
            .transpose()?;
        Ok(self.with_composition(response.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::sim::{Fault, SimKey, SimKeys};

    /// The answer that opened the safe is as good as two. Without it, an
    /// unsteady key is found out.
    #[test]
    fn a_key_that_stays_is_asked_twice_unless_its_answer_is_known() {
        let device = SimKey::new(7, Some(b"one"), None);
        let keys = Arc::new(SimKeys(vec![device.clone()]));
        let key = Key {
            token: Some(TokenKey::new(keys, 7, 1, None)),
            ..Key::password("pw")
        };
        device.set_fault(Fault::Unsteady);
        assert!(matches!(
            key.kept_credentials(&[1; 32]),
            Err(TokenError::Inconsistent)
        ));
        device.set_fault(Fault::None);
        key.credentials(&[1; 32]).unwrap();
        device.set_connected(false);
        assert!(key.kept_credentials(&[1; 32]).is_ok());
        assert!(key.kept_credentials(&[2; 32]).is_err());
    }
}
