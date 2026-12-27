// SPDX-License-Identifier: GPL-3.0-only
//! A simulated YubiKey for tests: it takes the feature reports a real one
//! takes, checks their framing and CRC, and answers with the same HMAC-SHA1.
//! It is never used unless a test installs it.

use std::sync::{Arc, Mutex, PoisonError};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use super::otp::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Nothing is wrong.
    None,
    /// The response has a byte changed on the way, which the CRC shows.
    Corrupt,
    /// The key never answers.
    Silent,
    /// The response is intact but another one each time.
    Unsteady,
}

#[derive(Debug)]
struct State {
    connected: bool,
    fault: Fault,
    /// Challenges answered.
    answered: u32,
    /// After this many more answers the key is pulled out.
    remaining: Option<u32>,
}

/// One simulated key, shared so that a test can unplug it.
#[derive(Clone, Debug)]
pub struct SimKey {
    serial: u32,
    secrets: [Option<Vec<u8>>; 2],
    state: Arc<Mutex<State>>,
}

impl SimKey {
    pub fn new(serial: u32, slot1: Option<&[u8]>, slot2: Option<&[u8]>) -> Self {
        Self {
            serial,
            secrets: [slot1.map(<[u8]>::to_vec), slot2.map(<[u8]>::to_vec)],
            state: Arc::new(Mutex::new(State {
                connected: true,
                fault: Fault::None,
                answered: 0,
                remaining: None,
            })),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_connected(&self, connected: bool) {
        let mut state = self.state();
        state.connected = connected;
        state.remaining = None;
    }

    pub fn set_fault(&self, fault: Fault) {
        self.state().fault = fault;
    }

    /// Answer `count` more challenges, then be gone.
    pub fn unplug_after(&self, count: u32) {
        self.state().remaining = Some(count);
    }

    pub fn answered(&self) -> u32 {
        self.state().answered
    }
}

/// The keys a test has plugged in.
#[derive(Debug, Default)]
pub struct SimKeys(pub Vec<SimKey>);

impl YubiKeys for SimKeys {
    fn list(&self) -> Vec<TokenInfo> {
        self.0
            .iter()
            .filter(|key| key.state().connected)
            .map(|key| {
                let slots = (1u8..=2)
                    .filter(|slot| key.secrets[usize::from(slot - 1)].is_some())
                    .collect();
                TokenInfo {
                    description: "YubiKey 5".into(),
                    serial: key.serial,
                    slots,
                }
            })
            .collect()
    }

    fn with_device(
        &self,
        serial: u32,
        use_device: &mut dyn FnMut(&mut dyn OtpDevice) -> Result<(), TokenError>,
    ) -> Result<(), TokenError> {
        let key = self
            .0
            .iter()
            .find(|key| key.serial == serial && key.state().connected)
            .ok_or(TokenError::NotConnected)?;
        use_device(&mut SimDevice::new(key.clone()))
    }
}

/// The device side of one opening.
pub struct SimDevice {
    key: SimKey,
    frame: [u8; FRAME_SIZE],
    response: Vec<[u8; REPORT_SIZE]>,
}

impl SimDevice {
    pub fn new(key: SimKey) -> Self {
        Self {
            key,
            frame: [0; FRAME_SIZE],
            response: Vec::new(),
        }
    }

    fn run(&mut self) {
        let frame = std::mem::replace(&mut self.frame, [0; FRAME_SIZE]);
        let payload = &frame[..PAYLOAD_SIZE];
        let command = frame[PAYLOAD_SIZE];
        let sent = u16::from_le_bytes([frame[PAYLOAD_SIZE + 1], frame[PAYLOAD_SIZE + 2]]);
        if sent != crc16(payload) {
            return;
        }
        let mut state = self.key.state();
        if state.fault == Fault::Silent {
            return;
        }
        let mut data = match command {
            SLOT_DEVICE_SERIAL => self.key.serial.to_be_bytes().to_vec(),
            SLOT_CHAL_HMAC1 | SLOT_CHAL_HMAC2 => {
                let slot = usize::from(command == SLOT_CHAL_HMAC2);
                let Some(secret) = &self.key.secrets[slot] else {
                    return;
                };
                state.answered += 1;
                let mut mac =
                    <Hmac<Sha1>>::new_from_slice(secret).expect("HMAC takes any key length");
                // A key in variable mode leaves off the padding: the last
                // byte and all equal to it before.
                let pad = payload[PAYLOAD_SIZE - 1];
                let end = payload.iter().rposition(|&b| b != pad).map_or(0, |i| i + 1);
                mac.update(&payload[..end]);
                let mut out = mac.finalize().into_bytes().to_vec();
                if state.fault == Fault::Unsteady {
                    out[0] ^= state.answered as u8;
                }
                out
            }
            _ => return,
        };
        let crc = !crc16(&data);
        data.extend_from_slice(&crc.to_le_bytes());
        if state.fault == Fault::Corrupt {
            data[1] ^= 0x10;
        }
        self.response = data
            .chunks(DATA_SIZE)
            .enumerate()
            .map(|(n, chunk)| {
                let mut report = [0; REPORT_SIZE];
                report[..chunk.len()].copy_from_slice(chunk);
                report[DATA_SIZE] = RESP_PENDING_FLAG | n as u8;
                report
            })
            .collect();
        // The end: pending with sequence 0.
        let mut last = [0; REPORT_SIZE];
        last[DATA_SIZE] = RESP_PENDING_FLAG;
        self.response.push(last);
        if command != SLOT_DEVICE_SERIAL {
            if let Some(remaining) = &mut state.remaining {
                *remaining = remaining.saturating_sub(1);
            }
        }
    }
}

impl OtpDevice for SimDevice {
    fn get_report(&mut self) -> Result<[u8; REPORT_SIZE], TokenError> {
        if !self.key.state().connected {
            return Err(TokenError::NotConnected);
        }
        if !self.response.is_empty() {
            return Ok(self.response.remove(0));
        }
        // The status: firmware 5.4.3 and which slots are configured.
        let mut touch = 0;
        for (secret, bit) in self.key.secrets.iter().zip([CONFIG1_VALID, CONFIG2_VALID]) {
            if secret.is_some() {
                touch |= bit;
            }
        }
        Ok([0, 5, 4, 3, 1, touch, 0, 0])
    }

    fn set_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), TokenError> {
        if !self.key.state().connected {
            return Err(TokenError::NotConnected);
        }
        if *report == RESET_REPORT {
            self.response.clear();
            let mut state = self.key.state();
            if state.remaining == Some(0) {
                state.connected = false;
                state.remaining = None;
            }
            return Ok(());
        }
        let flags = report[DATA_SIZE];
        let sequence = usize::from(flags & 0x1f);
        if flags & SLOT_WRITE_FLAG == 0 || sequence >= FRAME_SIZE / DATA_SIZE {
            return Ok(());
        }
        if sequence == 0 {
            self.frame = [0; FRAME_SIZE];
        }
        self.frame[sequence * DATA_SIZE..][..DATA_SIZE].copy_from_slice(&report[..DATA_SIZE]);
        if sequence == FRAME_SIZE / DATA_SIZE - 1 {
            self.run();
        }
        Ok(())
    }
}
