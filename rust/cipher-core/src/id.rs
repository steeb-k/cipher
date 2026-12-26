// SPDX-License-Identifier: GPL-3.0-only
//! The identifier of an entry, group or icon.

use std::fmt;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

use crate::kdbx::random_uuid;
use crate::Error;

/// A KeePass UUID. It stays the same across saves, reloads and merges, so a
/// user interface can hold on to it where it could not hold on to a place in
/// the tree.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uuid(pub [u8; 16]);

impl Uuid {
    pub const NIL: Self = Self([0; 16]);

    /// From the base64 of a `UUID` element.
    pub fn decode(text: &str) -> Option<Self> {
        let bytes = BASE64.decode(text.trim()).ok()?;
        bytes.try_into().ok().map(Self)
    }

    /// As the file writes it.
    pub fn encode(&self) -> String {
        BASE64.encode(self.0)
    }

    /// A new random (version 4) UUID.
    pub fn random() -> Result<Self, Error> {
        let mut bytes: [u8; 16] = random_uuid()?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Random)?;
        bytes[6] = bytes[6] & 0x0f | 0x40;
        bytes[8] = bytes[8] & 0x3f | 0x80;
        Ok(Self(bytes))
    }

    /// Thirty-two capital hexadecimal digits, as field references have it.
    pub fn hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    /// From hexadecimal digits, with or without hyphens.
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits: Vec<u8> = text
            .chars()
            .filter(|&c| c != '-')
            .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
            .collect::<Option<_>>()?;
        if digits.len() != 32 {
            return None;
        }
        let mut bytes = [0; 16];
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks(2)) {
            *byte = pair.iter().fold(0, |value, digit| value * 16 + digit);
        }
        Some(Self(bytes))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let hex = self.hex().to_lowercase();
        write!(
            f,
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
