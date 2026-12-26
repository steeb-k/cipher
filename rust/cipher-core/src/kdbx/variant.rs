// SPDX-License-Identifier: GPL-3.0-only
//! The KDBX 4 "variant dictionary", which holds the KDF parameters.

use super::bytes::{push_length, Input};
use crate::Error;

#[derive(Clone)]
pub(crate) struct Item {
    pub kind: u8,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Every item in order, known or not, so that it can be written back.
#[derive(Clone)]
pub(crate) struct Dictionary {
    version: u16,
    pub items: Vec<Item>,
    /// Whatever follows the end marker.
    trailing: Vec<u8>,
}

impl Dictionary {
    pub const UINT32: u8 = 0x04;
    pub const UINT64: u8 = 0x05;
    pub const BYTES: u8 = 0x42;

    pub fn new() -> Self {
        Self {
            version: 0x0100,
            items: Vec::new(),
            trailing: Vec::new(),
        }
    }

    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut input = Input::new(data);
        let version = input.u16()?;
        // The high byte is the version that may not be read by older programs.
        if version >> 8 > 1 {
            return Err(Error::Unsupported("a newer kind of KDF parameters"));
        }
        let mut items = Vec::new();
        loop {
            let kind = input.u8()?;
            if kind == 0 {
                break;
            }
            let key = input.sized()?.to_vec();
            let value = input.sized()?.to_vec();
            items.push(Item { kind, key, value });
            if items.len() > 1024 {
                return Err(Error::Header("too many KDF parameters"));
            }
        }
        Ok(Self {
            version,
            items,
            trailing: input.rest().to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.version.to_le_bytes().to_vec();
        for item in &self.items {
            out.push(item.kind);
            push_length(&mut out, item.key.len())?;
            out.extend_from_slice(&item.key);
            push_length(&mut out, item.value.len())?;
            out.extend_from_slice(&item.value);
        }
        out.push(0);
        out.extend_from_slice(&self.trailing);
        Ok(out)
    }

    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.items
            .iter()
            .rev()
            .find(|item| item.key == key.as_bytes())
            .map(|item| item.value.as_slice())
    }

    pub fn push(&mut self, kind: u8, key: &str, value: &[u8]) {
        self.items.push(Item {
            kind,
            key: key.as_bytes().to_vec(),
            value: value.to_vec(),
        });
    }

    pub fn set(&mut self, key: &str, value: &[u8]) {
        for item in &mut self.items {
            if item.key == key.as_bytes() {
                item.value = value.to_vec();
            }
        }
    }
}
