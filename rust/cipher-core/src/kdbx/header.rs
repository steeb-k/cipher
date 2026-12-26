// SPDX-License-Identifier: GPL-3.0-only
//! The unencrypted outer header, kept field by field as it was read.

use super::bytes::{integer, push_length, Input};
use super::variant::Dictionary;
use crate::Error;

const SIGNATURE: [u8; 8] = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];

/// Ids of the outer header fields.
pub mod field {
    pub const END: u8 = 0;
    pub const COMMENT: u8 = 1;
    pub const CIPHER_ID: u8 = 2;
    pub const COMPRESSION: u8 = 3;
    pub const MASTER_SEED: u8 = 4;
    pub const TRANSFORM_SEED: u8 = 5;
    pub const TRANSFORM_ROUNDS: u8 = 6;
    pub const ENCRYPTION_IV: u8 = 7;
    pub const PROTECTED_STREAM_KEY: u8 = 8;
    pub const STREAM_START_BYTES: u8 = 9;
    pub const PROTECTED_STREAM_ID: u8 = 10;
    pub const KDF_PARAMETERS: u8 = 11;
    pub const PUBLIC_CUSTOM_DATA: u8 = 12;
}

/// The KDBX format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
}

/// The version and the header fields, in the order of the file. Fields that
/// this program does not know are here too and are written back.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    pub version: Version,
    pub fields: Vec<(u8, Vec<u8>)>,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        // KDBX 3.1 keeps the key of the inner stream here.
        let ids: Vec<u8> = self.fields.iter().map(|(id, _)| *id).collect();
        f.debug_struct("Header")
            .field("version", &self.version)
            .field("field_ids", &ids)
            .finish()
    }
}

fn read_version(input: &mut Input) -> Result<Version, Error> {
    if input.take(8).ok() != Some(&SIGNATURE) {
        return Err(Error::Header("not a KeePass database"));
    }
    let minor = input.u16()?;
    let major = input.u16()?;
    if major != 3 && major != 4 {
        return Err(Error::UnsupportedVersion(major, minor));
    }
    Ok(Version { major, minor })
}

fn read_field<'a>(input: &mut Input<'a>, version: Version) -> Result<(u8, &'a [u8]), Error> {
    let id = input.u8()?;
    let value = if version.major == 3 {
        let length = input.u16()?;
        input.take(usize::from(length))?
    } else {
        input.sized()?
    };
    Ok((id, value))
}

/// More fields than any program writes.
const MAX_FIELDS: usize = 1024;

impl Header {
    /// The header at the start of `contents`, and how many bytes it takes up.
    pub fn parse(contents: &[u8]) -> Result<(Self, usize), Error> {
        let mut input = Input::new(contents);
        let version = read_version(&mut input)?;
        let mut fields = Vec::new();
        loop {
            let (id, value) = read_field(&mut input, version)?;
            fields.push((id, value.to_vec()));
            if id == field::END {
                break;
            }
            if fields.len() >= MAX_FIELDS {
                return Err(Error::Header("too many fields"));
            }
        }
        Ok((Self { version, fields }, input.position()))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = SIGNATURE.to_vec();
        out.extend_from_slice(&self.version.minor.to_le_bytes());
        out.extend_from_slice(&self.version.major.to_le_bytes());
        for (id, value) in &self.fields {
            out.push(*id);
            if self.version.major == 3 {
                let length = u16::try_from(value.len())
                    .map_err(|_| Error::TooLarge("a header field over 64 KiB"))?;
                out.extend_from_slice(&length.to_le_bytes());
            } else {
                push_length(&mut out, value.len())?;
            }
            out.extend_from_slice(value);
        }
        Ok(out)
    }

    /// The value of a field. The last one counts if it is repeated.
    pub fn get(&self, id: u8) -> Option<&[u8]> {
        self.fields
            .iter()
            .rev()
            .find(|(other, _)| *other == id)
            .map(|(_, value)| value.as_slice())
    }

    pub(crate) fn require(&self, id: u8) -> Result<&[u8], Error> {
        self.get(id).ok_or(Error::Header("a field is missing"))
    }

    pub(crate) fn set(&mut self, id: u8, value: &[u8]) {
        for (other, old) in &mut self.fields {
            if *other == id {
                *old = value.to_vec();
            }
        }
    }
}

const NO_SEED: Error = Error::Header("the header has no key derivation seed");

/// The key derivation seed (KDBX 4) or transform seed (KDBX 3.1) of a safe,
/// read without the credentials: a YubiKey needs it as its challenge. This is
/// what `PyKeePass.database_salt` returns.
pub fn kdf_seed(contents: &[u8]) -> Result<Vec<u8>, Error> {
    let mut input = Input::new(contents);
    let version = read_version(&mut input)?;
    let wanted = if version.major == 3 {
        field::TRANSFORM_SEED
    } else {
        field::KDF_PARAMETERS
    };
    // The last one counts if it is repeated, as it does for the derivation.
    let mut found = None;
    loop {
        let (id, value) = read_field(&mut input, version)?;
        if id == wanted {
            found = Some(value);
        }
        if id == field::END {
            break;
        }
    }
    let value = found.ok_or(NO_SEED)?;
    if version.major == 3 {
        return Ok(value.to_vec());
    }
    Dictionary::parse(value)?
        .get("S")
        .map(<[u8]>::to_vec)
        .ok_or(NO_SEED)
}

/// Whether the payload is gzipped.
pub(crate) fn compressed(header: &Header) -> Result<bool, Error> {
    match integer(header.require(field::COMPRESSION)?)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Unsupported("an unknown compression")),
    }
}
