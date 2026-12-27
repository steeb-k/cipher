// SPDX-License-Identifier: GPL-3.0-only
//! The two framings between the extension and the application. On the socket
//! JSON objects follow one another with nothing between them; between the
//! browser and the proxy each message has its length before it, in the
//! machine's byte order.

use serde::de::IgnoredAny;

/// The largest message, as Firefox has it for those from the extension.
pub const MAX_MESSAGE: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    #[error("a message is larger than the limit")]
    TooLarge,
    #[error("what was received is not a stream of JSON objects")]
    NotJson,
}

/// How deep a message may go, as `serde_json` has it.
const MAX_DEPTH: usize = 127;

/// Splits the bytes of the socket into messages. After an error the connection
/// is of no more use.
#[derive(Default)]
pub struct SocketFramer {
    /// The start of a message whose end has not come yet.
    buffer: Vec<u8>,
    /// What closes the objects and arrays that are open.
    open: Vec<u8>,
    in_string: bool,
    escaped: bool,
}

impl SocketFramer {
    /// Every byte is looked at once, however the message is cut up.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, FramingError> {
        let mut messages = Vec::new();
        for &byte in bytes {
            if self.open.is_empty() {
                match byte {
                    b'{' => {}
                    _ if byte.is_ascii_whitespace() => continue,
                    _ => return Err(FramingError::NotJson),
                }
            }
            if self.buffer.len() == MAX_MESSAGE {
                return Err(FramingError::TooLarge);
            }
            self.buffer.push(byte);
            if self.in_string {
                match byte {
                    _ if self.escaped => self.escaped = false,
                    b'\\' => self.escaped = true,
                    b'"' => self.in_string = false,
                    _ => {}
                }
                continue;
            }
            match byte {
                b'"' => self.in_string = true,
                b'{' | b'[' if self.open.len() == MAX_DEPTH => return Err(FramingError::NotJson),
                b'{' => self.open.push(b'}'),
                b'[' => self.open.push(b']'),
                b'}' | b']' if self.open.pop() != Some(byte) => return Err(FramingError::NotJson),
                _ => {}
            }
            if self.open.is_empty() {
                let message = std::mem::take(&mut self.buffer);
                if serde_json::from_slice::<IgnoredAny>(&message).is_err() {
                    return Err(FramingError::NotJson);
                }
                messages.push(message);
            }
        }
        Ok(messages)
    }
}

/// Splits what the browser writes to a native messaging host into messages.
#[derive(Default)]
pub struct NativeFramer {
    buffer: Vec<u8>,
}

impl NativeFramer {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, FramingError> {
        self.buffer.extend_from_slice(bytes);
        let mut messages = Vec::new();
        let mut done = 0;
        while let Some(header) = self.buffer[done..].first_chunk::<4>() {
            let length = u32::from_ne_bytes(*header) as usize;
            if length > MAX_MESSAGE {
                return Err(FramingError::TooLarge);
            }
            let Some(message) = self.buffer.get(done + 4..done + 4 + length) else {
                break;
            };
            messages.push(message.to_vec());
            done += 4 + length;
        }
        self.buffer.drain(..done);
        Ok(messages)
    }
}

/// A message as the browser expects it from a native messaging host.
pub fn native_frame(message: &[u8]) -> Result<Vec<u8>, FramingError> {
    if message.len() > MAX_MESSAGE {
        return Err(FramingError::TooLarge);
    }
    let length = u32::try_from(message.len()).map_err(|_| FramingError::TooLarge)?;
    let mut out = length.to_ne_bytes().to_vec();
    out.extend_from_slice(message);
    Ok(out)
}
