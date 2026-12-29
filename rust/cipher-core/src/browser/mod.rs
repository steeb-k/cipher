// SPDX-License-Identifier: GPL-3.0-only
//! Browser integration: the KeePassXC-Browser protocol as Cipher Bridge
//! speaks it, independent of how the messages travel. See `docs/browser.md`.
//!
//! An [`Integration`] is browser integration switched on. Each client gets a
//! [`Connection`], which takes one JSON message and gives back the reply. What
//! needs a user interface, and the safe itself, are behind [`BrowserHost`].

mod crypto;
mod framing;
mod matching;
mod protocol;
mod store;

pub use crypto::{increment_nonce, NaclBox, SecretKey, KEY_LENGTH, NONCE_LENGTH};
pub use framing::{native_frame, FramingError, NativeFramer, SocketFramer, MAX_MESSAGE};
pub use matching::url_matches;
pub use protocol::{
    BrowserHost, Config, Connection, ErrorCode, Handled, Integration, PairingOutcome,
    PairingRequest, PendingPairing, SaveError, Signal, FEATURES, MAX_WAITING_PAIRINGS,
    PROTOCOL_VERSION,
};
pub use store::{pairing_label, shown_pairing_name, Pairing, PAIRING_PREFIX};
