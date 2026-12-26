// SPDX-License-Identifier: GPL-3.0-only
//! Cipher's safe handling, with no user interface in it.
//!
//! Everything that reads, changes, merges and writes a KeePass database lives
//! here, so that the same code can sit under the GTK application on Linux and
//! under native applications on other platforms.
//!
//! - [`kdbx`] reads and writes the encrypted container (KDBX 3.1 and 4.x).
//! - [`xml`] is the document inside it, kept as a complete tree, so that what
//!   this program does not understand is written back as it was.
//! - [`Safe`] puts the two together, reads and edits the tree through typed
//!   views and operations, and merges ([`merge`]).
//! - [`Session`] keeps one unlocked safe in step with a file that other
//!   devices also change, through a [`Storage`].
//!
//! See `docs/storage.md`, `docs/model.md`, `docs/merge.md` and `docs/sync.md`.

mod binaries;
mod credentials;
mod edit;
mod error;
mod id;
pub mod kdbx;
mod key_file;
mod merge;
mod model;
mod otp;
mod safe;
mod session;
mod settings;
mod stock;
mod storage;
mod time;
mod verify;
pub mod xml;

pub use credentials::{Credentials, KeySource};
pub use edit::{TimeField, Trashed};
pub use error::Error;
pub use id::Uuid;
pub use kdbx::{inner_xml, kdf_seed, Kdf, Limits, OuterCipher, Version};
pub use key_file::key_file_element;
pub use merge::{adopt_merged, merge, Adopted, MergeError, MergeResult};
pub use model::{Attachment, Color, EntryRef, GroupRef, COLOR_KEY, OTP_KEY, RESERVED_KEYS};
pub use safe::{KdfSeed, NewSafe, NewSafeOptions, Safe};
pub use session::{
    ChangeError, CreateError, ExitOutcome, ExternalChanges, OpenError, Problem, ProblemKind,
    Report, Session, Status, Unlocked,
};
pub use storage::{CopyKind, Digest, FileStorage, ReplaceError, Signature, Storage};
pub use time::Time;
