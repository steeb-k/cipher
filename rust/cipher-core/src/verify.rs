// SPDX-License-Identifier: GPL-3.0-only
//! Checking a written file before it replaces the user's.

use crate::{Credentials, Error, Safe};

impl Safe {
    /// Open the bytes [`serialize`](Self::serialize) just returned, as the
    /// user will, and compare what is in them with what is in memory. A caller
    /// must not replace the file on disk with anything this refuses.
    pub fn verify_written(&self, written: &[u8], credentials: &Credentials) -> Result<(), Error> {
        let again = Safe::open_with_limits(written, credentials.clone(), self.limits)?;
        if again.unreadable_strings() != 0 {
            return Err(Error::NotVerified("protected values are not text"));
        }
        if again.document != self.document {
            return Err(Error::NotVerified("the content differs"));
        }
        if again.container.inner != self.container.inner {
            return Err(Error::NotVerified("the attachments differ"));
        }
        let same = again.version() == self.version()
            && again.cipher().ok() == self.cipher().ok()
            && again.kdf().ok() == self.kdf().ok()
            && again.compressed().ok() == self.compressed().ok()
            && again.kdf_seed().ok() == self.kdf_seed().ok();
        if !same {
            return Err(Error::NotVerified("the settings differ"));
        }
        Ok(())
    }
}
