// SPDX-License-Identifier: GPL-3.0-only

/// Why a safe could not be read or written.
///
/// No variant carries anything taken from inside a safe.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("could not use the key file: {0}")]
    BadKeyFile(&'static str),
    #[error("could not read the safe's header: {0}")]
    Header(&'static str),
    #[error("unsupported KDBX version {0}.{1}")]
    UnsupportedVersion(u16, u16),
    #[error("the safe uses {0}, which is not supported")]
    Unsupported(&'static str),
    #[error("wrong password or key file")]
    WrongKey,
    #[error("the safe is damaged: {0}")]
    Damaged(&'static str),
    #[error("the safe's XML cannot be read: {reason} (near byte {position})")]
    Xml { reason: &'static str, position: u64 },
    #[error("the safe asks for more than the limit allows: {0}")]
    TooLarge(&'static str),
    #[error("the key includes a hardware response to the KDF seed, so the seed cannot be changed")]
    SeedMustBeKept,
    #[error("the safe would not read back as it is, so it was not written")]
    Unwritable,
    #[error("there is no such entry, group or item")]
    NotFound,
    #[error("that cannot be done: {0}")]
    NotAllowed(&'static str),
    #[error("what was written does not read back as it should: {0}")]
    NotVerified(&'static str),
    #[error("could not get random numbers from the system")]
    Random,
}
