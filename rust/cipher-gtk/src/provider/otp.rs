// SPDX-License-Identifier: GPL-3.0-only
//! The OTP interface of a YubiKey, as far as `python-yubico` 1.3 uses it for
//! the application: status, serial number and HMAC-SHA1 challenge-response.
//! Everything travels in 8-byte HID feature reports, so that one trait,
//! [`OtpDevice`], separates this from the USB access (`usb.rs`) and from the
//! simulated key of the tests (`sim.rs`).

use std::fmt;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

pub const REPORT_SIZE: usize = 8;
/// Data bytes of a report; the eighth is flags and sequence number.
pub const DATA_SIZE: usize = 7;
pub const PAYLOAD_SIZE: usize = 64;
/// Payload, command, CRC and three bytes of filler.
pub const FRAME_SIZE: usize = 70;
pub const RESPONSE_SIZE: usize = 20;

/// The device waits for a touch.
pub const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
pub const RESP_PENDING_FLAG: u8 = 0x40;
/// Set by the host on what it writes, cleared by the device when taken.
pub const SLOT_WRITE_FLAG: u8 = 0x80;
const SEQUENCE_MASK: u8 = 0x1f;
/// The report that ends the reading of a response.
pub const RESET_REPORT: [u8; REPORT_SIZE] = [0, 0, 0, 0, 0, 0, 0, 0x8f];

pub const SLOT_DEVICE_SERIAL: u8 = 0x10;
pub const SLOT_CHAL_HMAC1: u8 = 0x30;
pub const SLOT_CHAL_HMAC2: u8 = 0x38;

/// Bits of the status' touch level that say a slot is configured.
pub const CONFIG1_VALID: u8 = 0x01;
pub const CONFIG2_VALID: u8 = 0x02;

const CRC_OK_RESIDUAL: u16 = 0xf0b8;
const WAIT: Duration = Duration::from_secs(2);
const TOUCH_WAIT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("the YubiKey is not connected")]
    NotConnected,
    #[error("the YubiKey did not answer in time")]
    Timeout,
    #[error("the answer of the YubiKey was damaged")]
    BadResponse,
    #[error("the slot is not one a YubiKey has")]
    BadSlot,
    #[error("two answers of the YubiKey to one challenge differ")]
    Inconsistent,
    #[error("USB error: {0}")]
    Usb(String),
}

/// One open OTP interface.
pub trait OtpDevice {
    fn get_report(&mut self) -> Result<[u8; REPORT_SIZE], TokenError>;
    fn set_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), TokenError>;
}

/// A connected key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenInfo {
    pub description: String,
    pub serial: u32,
    /// The slots that are configured.
    pub slots: Vec<u8>,
}

/// The keys that can be reached.
pub trait YubiKeys: Send + Sync + fmt::Debug {
    /// Every connected key that says who it is.
    fn list(&self) -> Vec<TokenInfo>;
    /// Run `use_device` on the key with this serial number.
    fn with_device(
        &self,
        serial: u32,
        use_device: &mut dyn FnMut(&mut dyn OtpDevice) -> Result<(), TokenError>,
    ) -> Result<(), TokenError>;
}

/// No key is ever there.
#[derive(Debug)]
pub struct NoKeys;

impl YubiKeys for NoKeys {
    fn list(&self) -> Vec<TokenInfo> {
        Vec::new()
    }

    fn with_device(
        &self,
        _serial: u32,
        _use_device: &mut dyn FnMut(&mut dyn OtpDevice) -> Result<(), TokenError>,
    ) -> Result<(), TokenError> {
        Err(TokenError::NotConnected)
    }
}

/// ISO 13239, as `yubico_util.crc16`.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            let low = crc & 1;
            crc >>= 1;
            if low != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// Whether `data`, which ends in the complemented CRC of the rest, is intact.
fn crc_holds(data: &[u8]) -> bool {
    crc16(data) == CRC_OK_RESIDUAL
}

/// The reports that carry `command` and `payload`. Ones that are all zero are
/// left out, except the first and the last.
pub fn frame_reports(command: u8, payload: &[u8; PAYLOAD_SIZE]) -> Vec<[u8; REPORT_SIZE]> {
    let mut frame = Zeroizing::new([0u8; FRAME_SIZE]);
    frame[..PAYLOAD_SIZE].copy_from_slice(payload);
    frame[PAYLOAD_SIZE] = command;
    frame[PAYLOAD_SIZE + 1..PAYLOAD_SIZE + 3].copy_from_slice(&crc16(payload).to_le_bytes());
    let parts = FRAME_SIZE / DATA_SIZE;
    frame
        .as_chunks::<DATA_SIZE>()
        .0
        .iter()
        .enumerate()
        .filter(|(n, chunk)| *n == 0 || *n == parts - 1 || chunk.iter().any(|&b| b != 0))
        .map(|(n, chunk)| {
            let mut report = [0u8; REPORT_SIZE];
            report[..DATA_SIZE].copy_from_slice(chunk);
            report[DATA_SIZE] = SLOT_WRITE_FLAG | n as u8;
            report
        })
        .collect()
}

/// A challenge as `python-yubico` sends it in HMAC mode with `variable` set:
/// padded to 64 bytes with a byte that differs from its last one.
pub fn pad_challenge(challenge: &[u8]) -> Option<[u8; PAYLOAD_SIZE]> {
    if challenge.len() > PAYLOAD_SIZE {
        return None;
    }
    let pad = if challenge.last() == Some(&0) {
        0xff
    } else {
        0
    };
    let mut payload = [pad; PAYLOAD_SIZE];
    payload[..challenge.len()].copy_from_slice(challenge);
    Some(payload)
}

/// What the status report says.
#[derive(Clone, Copy, Debug)]
pub struct DeviceStatus {
    pub version: (u8, u8, u8),
    pub touch_level: u8,
}

impl DeviceStatus {
    pub fn slots(&self) -> Vec<u8> {
        // Firmware before 2.2 has no challenge-response.
        if self.version < (2, 2, 0) {
            return Vec::new();
        }
        [(1, CONFIG1_VALID), (2, CONFIG2_VALID)]
            .into_iter()
            .filter(|(_, bit)| self.touch_level & bit != 0)
            .map(|(slot, _)| slot)
            .collect()
    }
}

pub fn status(device: &mut dyn OtpDevice) -> Result<DeviceStatus, TokenError> {
    let report = device.get_report()?;
    Ok(DeviceStatus {
        version: (report[1], report[2], report[3]),
        touch_level: report[5],
    })
}

/// Read until the flags satisfy `done`. A key that asks for a touch is given
/// longer.
fn wait_for(
    device: &mut dyn OtpDevice,
    done: impl Fn(u8) -> bool,
) -> Result<[u8; REPORT_SIZE], TokenError> {
    let start = Instant::now();
    let mut limit = WAIT;
    let mut pause = Duration::from_millis(1);
    loop {
        let report = device.get_report()?;
        let flags = report[DATA_SIZE];
        if done(flags) {
            return Ok(report);
        }
        if flags & RESP_TIMEOUT_WAIT_FLAG != 0 {
            limit = TOUCH_WAIT;
        }
        if start.elapsed() > limit {
            return Err(TokenError::Timeout);
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(100));
    }
}

fn send(
    device: &mut dyn OtpDevice,
    command: u8,
    payload: &[u8; PAYLOAD_SIZE],
) -> Result<(), TokenError> {
    for report in frame_reports(command, payload) {
        wait_for(device, |flags| flags & SLOT_WRITE_FLAG == 0)?;
        device.set_report(&report)?;
    }
    Ok(())
}

/// The data of the pending response, after which reading is reset.
fn receive(device: &mut dyn OtpDevice) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let first = wait_for(device, |flags| flags & RESP_PENDING_FLAG != 0)?;
    let mut data = Zeroizing::new(first[..DATA_SIZE].to_vec());
    // Bounded, whatever the device says.
    for _ in 0..16 {
        let report = device.get_report()?;
        let flags = report[DATA_SIZE];
        if flags & RESP_PENDING_FLAG == 0 || flags & SEQUENCE_MASK == 0 {
            break;
        }
        data.extend_from_slice(&report[..DATA_SIZE]);
    }
    device.set_report(&RESET_REPORT)?;
    wait_for(device, |flags| flags & SLOT_WRITE_FLAG == 0)?;
    Ok(data)
}

fn request(
    device: &mut dyn OtpDevice,
    command: u8,
    payload: &[u8; PAYLOAD_SIZE],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    let result = send(device, command, payload).and_then(|()| receive(device));
    if result.is_err() {
        // Leave the key ready for the next request.
        let _ = device.set_report(&RESET_REPORT);
    }
    let data = result?;
    match data.get(..length + 2) {
        Some(checked) if crc_holds(checked) => Ok(Zeroizing::new(data[..length].to_vec())),
        _ => Err(TokenError::BadResponse),
    }
}

pub fn serial(device: &mut dyn OtpDevice) -> Result<u32, TokenError> {
    let data = request(device, SLOT_DEVICE_SERIAL, &[0; PAYLOAD_SIZE], 4)?;
    let bytes: [u8; 4] = data[..].try_into().map_err(|_| TokenError::BadResponse)?;
    Ok(u32::from_be_bytes(bytes))
}

/// HMAC-SHA1 of the padded challenge with the secret of `slot`.
pub fn challenge_response(
    device: &mut dyn OtpDevice,
    slot: u8,
    challenge: &[u8],
) -> Result<Zeroizing<[u8; RESPONSE_SIZE]>, TokenError> {
    let command = match slot {
        1 => SLOT_CHAL_HMAC1,
        2 => SLOT_CHAL_HMAC2,
        _ => return Err(TokenError::BadSlot),
    };
    let payload = pad_challenge(challenge).ok_or(TokenError::BadResponse)?;
    let data = request(device, command, &payload, RESPONSE_SIZE)?;
    let response: [u8; RESPONSE_SIZE] = data[..].try_into().map_err(|_| TokenError::BadResponse)?;
    // Not an HMAC of anything; a key must never be made from it.
    if response == [0; RESPONSE_SIZE] {
        return Err(TokenError::BadResponse);
    }
    Ok(Zeroizing::new(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::sim::{Fault, SimKey, SimKeys};
    use hmac::{Hmac, KeyInit, Mac};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Recorded from `yubikey_frame.YubiKeyFrame` of python-yubico, as shipped
    /// in Cipher's Flatpak, for the HMAC command of slot 2.
    #[test]
    fn frames_match_python_yubico() {
        let counting: Vec<u8> = (1..=32).collect();
        let zeros = [0u8; 32];
        let mut inside = [0u8; 32];
        (inside[0], inside[31]) = (1, 2);
        let cases = [
            (&counting[..], "010203040506078008090a0b0c0d0e810f10111213141582161718191a1b1c831d1e1f2000000084003868b700000089"),
            (&zeros[..], "000000000000008000000000ffffff84ffffffffffffff85ffffffffffffff86ffffffffffffff87ffffffffffffff88ff384a7600000089"),
            (&inside[..], "010000000000008000000002000000840038804900000089"),
        ];
        for (challenge, expected) in cases {
            let payload = pad_challenge(challenge).unwrap();
            let reports = frame_reports(0x38, &payload);
            assert_eq!(hex(&reports.concat()), expected);
        }
        assert!(pad_challenge(&[0; 65]).is_none());
    }

    fn ask(keys: &SimKeys, slot: u8, challenge: &[u8]) -> Result<Vec<u8>, TokenError> {
        let mut response = None;
        keys.with_device(7, &mut |device| {
            response = Some(challenge_response(device, slot, challenge)?.to_vec());
            Ok(())
        })?;
        Ok(response.unwrap())
    }

    #[test]
    fn answers_and_refuses_through_the_reports() {
        let key = SimKey::new(7, Some(b"one"), None);
        let keys = SimKeys(vec![key.clone()]);
        assert_eq!(keys.list()[0].slots, [1]);
        let challenge = [5u8; 32];
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(b"one").unwrap();
        mac.update(&challenge);
        assert_eq!(
            ask(&keys, 1, &challenge).unwrap(),
            mac.finalize().into_bytes().to_vec()
        );
        assert!(ask(&keys, 2, &challenge).is_err(), "an empty slot");
        assert!(ask(&keys, 3, &challenge).is_err(), "no such slot");
        for fault in [Fault::Corrupt, Fault::Silent] {
            key.set_fault(fault);
            assert!(ask(&keys, 1, &challenge).is_err(), "{fault:?}");
        }
        key.set_fault(Fault::None);
        key.set_connected(false);
        assert_eq!(ask(&keys, 1, &challenge), Err(TokenError::NotConnected));
    }

    /// A device that has only a recording to go by.
    struct Recording {
        writes: Vec<String>,
        reads: Vec<[u8; REPORT_SIZE]>,
        /// The write that the recorded answer follows.
        answered_at: usize,
        written: Vec<String>,
    }

    impl OtpDevice for Recording {
        fn get_report(&mut self) -> Result<[u8; REPORT_SIZE], TokenError> {
            let answering = self.written.len() == self.answered_at && !self.reads.is_empty();
            Ok(if answering {
                self.reads.remove(0)
            } else {
                [0, 5, 4, 3, 1, 3, 0, 0]
            })
        }

        fn set_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), TokenError> {
            self.written.push(hex(report));
            let so_far = self.written.len();
            assert_eq!(Some(&self.written[..]), self.writes.get(..so_far));
            Ok(())
        }
    }

    /// All zeros carry a CRC that holds, if the device says so.
    #[test]
    fn nothing_but_zeros_is_no_answer() {
        let mut answer = [0u8; 3 * DATA_SIZE + 7];
        let crc = !crc16(&answer[..RESPONSE_SIZE]);
        answer[RESPONSE_SIZE..RESPONSE_SIZE + 2].copy_from_slice(&crc.to_le_bytes());
        assert!(crc_holds(&answer[..RESPONSE_SIZE + 2]));
        let mut reads: Vec<[u8; REPORT_SIZE]> = answer
            .as_chunks::<DATA_SIZE>()
            .0
            .iter()
            .enumerate()
            .map(|(at, data)| {
                let mut report = [0; REPORT_SIZE];
                report[..DATA_SIZE].copy_from_slice(data);
                report[DATA_SIZE] = RESP_PENDING_FLAG | at as u8;
                report
            })
            .collect();
        reads.push([0; REPORT_SIZE]);
        let payload = pad_challenge(&[5; 32]).unwrap();
        let mut writes: Vec<String> = frame_reports(SLOT_CHAL_HMAC1, &payload)
            .iter()
            .map(|report| hex(report))
            .collect();
        let answered_at = writes.len();
        writes.push(hex(&RESET_REPORT));
        let mut device = Recording {
            writes,
            reads,
            answered_at,
            written: Vec::new(),
        };
        assert_eq!(
            challenge_response(&mut device, 1, &[5; 32]).unwrap_err(),
            TokenError::BadResponse
        );
        assert_eq!(device.written.len(), answered_at + 1, "not read to its end");
    }

    /// Whole exchanges of python-yubico with a device that was not written
    /// here; see `tests/data/generate_yubico_transcripts.py`.
    #[test]
    fn talks_as_python_yubico_does() {
        let unhex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect()
        };
        let recorded: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../tests/data/yubico_transcripts.json")).unwrap();
        assert_eq!(recorded.len(), 21);
        for exchange in recorded {
            let list = |name: &str| -> Vec<String> {
                let list = exchange[name].as_array().unwrap();
                list.iter().map(|v| v.as_str().unwrap().into()).collect()
            };
            let writes = list("writes");
            let mut device = Recording {
                answered_at: writes.len() - 1,
                reads: list("reads")
                    .iter()
                    .map(|report| unhex(report).try_into().unwrap())
                    .collect(),
                writes,
                written: Vec::new(),
            };
            if let Some(expected) = exchange["serial"].as_u64() {
                assert_eq!(u64::from(serial(&mut device).unwrap()), expected);
            } else {
                let slot = exchange["slot"].as_u64().unwrap() as u8;
                let challenge = unhex(exchange["challenge"].as_str().unwrap());
                let response = challenge_response(&mut device, slot, &challenge).unwrap();
                assert_eq!(hex(&*response), exchange["response"].as_str().unwrap());
            }
            assert_eq!(device.written, device.writes);
        }
    }
}
