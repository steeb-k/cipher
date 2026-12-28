// SPDX-License-Identifier: GPL-3.0-only
//! Why something did not work, in the user's words. What the system or a
//! library says is passed on as it is.

use cipher_core::{OpenError, ProblemKind};
use gettextrs::gettext;

use crate::provider::card::CardError;
use crate::provider::otp::TokenError;

/// `message` with `cause` in the place of `{cause}`.
fn with(message: String, cause: &str) -> String {
    message.replace("{cause}", cause)
}

pub fn open(error: &OpenError) -> String {
    match error {
        OpenError::WrongCredentials => gettext("the password or key is wrong"),
        OpenError::BadKeyFile(_) => gettext("the keyfile cannot be used"),
        OpenError::Damaged(_) => gettext("the file is damaged or is not a safe"),
        OpenError::Unsupported(_) => gettext("Cipher cannot read this kind of file"),
        OpenError::NotFound => gettext("the file is not there"),
        OpenError::Io(_, text) => text.clone(),
        other => other.to_string(),
    }
}

pub fn problem(kind: &ProblemKind) -> String {
    match kind {
        ProblemKind::Unreadable(error) => open(error),
        ProblemKind::Unmergeable(text) if text == cipher_core::ANOTHER_SAFE => {
            gettext("it is another safe")
        }
        ProblemKind::Unmergeable(_) => gettext("the two cannot be merged"),
        ProblemKind::SeedChanged => gettext("the safe was changed elsewhere"),
        ProblemKind::Missing => gettext("the file is not there"),
        ProblemKind::ReadFailed(_, text)
        | ProblemKind::WriteFailed(_, text)
        | ProblemKind::Unsaveable(text) => text.clone(),
        ProblemKind::Unverified(_) => gettext("what was written could not be confirmed"),
        ProblemKind::KeepsChanging => gettext("the file keeps being changed by another program"),
    }
}

fn token_cause(error: &TokenError) -> String {
    match error {
        TokenError::NotConnected => gettext("it is not connected"),
        TokenError::Timeout => gettext("it did not answer in time"),
        TokenError::BadResponse => gettext("its answer was damaged"),
        TokenError::BadSlot => gettext("it has no such slot"),
        TokenError::Inconsistent => gettext("it gave two different answers"),
        TokenError::Usb(text) => with(gettext("USB error: {cause}"), text),
    }
}

/// The YubiKey did not give its part of the key.
pub fn token(error: &TokenError) -> String {
    with(
        gettext("The YubiKey could not make the key: {cause}"),
        &token_cause(error),
    )
}

/// The smart card did not give its part of the key.
pub fn card(error: &CardError) -> String {
    let cause = match error {
        CardError::NoCard => gettext("no smartcard is present"),
        CardError::NeedsPin => gettext("it is locked"),
        CardError::BadPin(_) => gettext("the passphrase was not accepted"),
        CardError::PinBlocked => gettext("it is blocked after too many wrong passphrases"),
        CardError::Ambiguous => gettext("two certificates on it have the chosen name"),
        CardError::NoSuchKey => gettext("the chosen certificate is not on it"),
        CardError::Failed(text) => text.clone(),
    };
    with(
        gettext("The smartcard could not make the key: {cause}"),
        &cause,
    )
}
