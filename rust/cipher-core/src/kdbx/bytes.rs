// SPDX-License-Identifier: GPL-3.0-only
//! Reading little endian data with every length checked.

use crate::Error;

pub(crate) struct Input<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    /// How many bytes have been read.
    pub fn position(&self) -> usize {
        self.position
    }

    pub fn rest(&self) -> &'a [u8] {
        self.data.get(self.position..).unwrap_or_default()
    }

    pub fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let taken = self
            .position
            .checked_add(length)
            .and_then(|end| self.data.get(self.position..end))
            .ok_or(Error::Damaged("it is cut short"))?;
        self.position += length;
        Ok(taken)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?
            .try_into()
            .map_err(|_| Error::Damaged("it is cut short"))
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// A 32 bit length, then that many bytes.
    pub fn sized(&mut self) -> Result<&'a [u8], Error> {
        let length = self.u32()?;
        let length = usize::try_from(length).map_err(|_| Error::Damaged("it is cut short"))?;
        self.take(length)
    }
}

/// An integer stored in four or eight bytes.
pub(crate) fn integer(value: &[u8]) -> Result<u64, Error> {
    if let Ok(four) = <[u8; 4]>::try_from(value) {
        Ok(u64::from(u32::from_le_bytes(four)))
    } else if let Ok(eight) = <[u8; 8]>::try_from(value) {
        Ok(u64::from_le_bytes(eight))
    } else {
        Err(Error::Header("a number has the wrong size"))
    }
}

/// Append a 32 bit length, little endian.
pub(crate) fn push_length(out: &mut Vec<u8>, length: usize) -> Result<(), Error> {
    let length = u32::try_from(length).map_err(|_| Error::TooLarge("a field over 4 GiB"))?;
    out.extend_from_slice(&length.to_le_bytes());
    Ok(())
}
