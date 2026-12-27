// SPDX-License-Identifier: GPL-3.0-only
//! The real keys, over USB as `python-yubico` talks to them: HID feature
//! reports as control transfers on interface 0, with the kernel's keyboard
//! driver detached for as long as the key is used. The same device permissions
//! as for the Python application are needed.
//!
//! Untested on hardware. Only this file touches USB.

use std::time::Duration;

use nusb::transfer::{ControlIn, ControlOut, ControlType, Recipient};
use nusb::MaybeFuture;

use super::otp::*;

const YUBICO_VENDOR: u16 = 0x1050;
const HID_GET_REPORT: u8 = 0x01;
const HID_SET_REPORT: u8 = 0x09;
/// Report type "feature", report number 0.
const FEATURE_REPORT: u16 = 0x0300;
const TIMEOUT: Duration = Duration::from_secs(2);
/// As the Python application looks for no more.
const MAX_KEYS: usize = 4;

/// What a product is called, if it has the OTP interface.
fn description(product: u16, firmware: u8) -> Option<&'static str> {
    Some(match product {
        0x0010 => "YubiKey (or YubiKey NANO)",
        0x0110 | 0x0111 | 0x0114 | 0x0116 => "YubiKey NEO",
        0x0401 | 0x0403 | 0x0405 | 0x0407 if firmware >= 5 => "YubiKey 5",
        0x0401 | 0x0403 | 0x0405 | 0x0407 => "YubiKey 4",
        0x0410 => "YubiKey Plus",
        _ => return None,
    })
}

struct UsbDevice {
    device: nusb::Device,
    interface: Option<nusb::Interface>,
}

impl UsbDevice {
    fn open(info: &nusb::DeviceInfo) -> Result<Self, TokenError> {
        let failed = |error: nusb::Error| TokenError::Usb(error.to_string());
        let device = info.open().wait().map_err(failed)?;
        let interface = device
            .detach_and_claim_interface(0)
            .wait()
            .map_err(failed)?;
        Ok(Self {
            device,
            interface: Some(interface),
        })
    }

    fn interface(&self) -> Result<&nusb::Interface, TokenError> {
        self.interface.as_ref().ok_or(TokenError::NotConnected)
    }
}

impl Drop for UsbDevice {
    fn drop(&mut self) {
        // Released first, or the kernel's driver cannot come back.
        self.interface = None;
        if let Err(error) = self.device.attach_kernel_driver(0) {
            log::debug!("Could not give the YubiKey back to the kernel: {error}");
        }
    }
}

impl OtpDevice for UsbDevice {
    fn get_report(&mut self) -> Result<[u8; REPORT_SIZE], TokenError> {
        let data = self
            .interface()?
            .control_in(
                ControlIn {
                    control_type: ControlType::Class,
                    recipient: Recipient::Interface,
                    request: HID_GET_REPORT,
                    value: FEATURE_REPORT,
                    index: 0,
                    length: REPORT_SIZE as u16,
                },
                TIMEOUT,
            )
            .wait()
            .map_err(|error| TokenError::Usb(error.to_string()))?;
        data.try_into()
            .map_err(|_| TokenError::Usb("a short report".into()))
    }

    fn set_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), TokenError> {
        self.interface()?
            .control_out(
                ControlOut {
                    control_type: ControlType::Class,
                    recipient: Recipient::Interface,
                    request: HID_SET_REPORT,
                    value: FEATURE_REPORT,
                    index: 0,
                    data: report,
                },
                TIMEOUT,
            )
            .wait()
            .map_err(|error| TokenError::Usb(error.to_string()))
    }
}

#[derive(Debug)]
pub struct UsbKeys;

impl UsbKeys {
    fn devices() -> Vec<nusb::DeviceInfo> {
        match nusb::list_devices().wait() {
            Ok(devices) => devices
                .filter(|info| {
                    info.vendor_id() == YUBICO_VENDOR && description(info.product_id(), 0).is_some()
                })
                .take(MAX_KEYS)
                .collect(),
            Err(error) => {
                log::warn!("Could not list USB devices: {error}");
                Vec::new()
            }
        }
    }
}

impl YubiKeys for UsbKeys {
    fn list(&self) -> Vec<TokenInfo> {
        Self::devices()
            .iter()
            .filter_map(|info| {
                let read = UsbDevice::open(info).and_then(|mut device| {
                    let status = status(&mut device)?;
                    Ok((status, serial(&mut device)?))
                });
                match read {
                    Ok((status, serial)) => Some(TokenInfo {
                        description: description(info.product_id(), status.version.0)?.into(),
                        serial,
                        slots: status.slots(),
                    }),
                    Err(error) => {
                        log::warn!("Could not read a YubiKey: {error}");
                        None
                    }
                }
            })
            .collect()
    }

    fn with_device(
        &self,
        wanted: u32,
        use_device: &mut dyn FnMut(&mut dyn OtpDevice) -> Result<(), TokenError>,
    ) -> Result<(), TokenError> {
        let mut last = TokenError::NotConnected;
        for info in Self::devices() {
            let mut device = match UsbDevice::open(&info) {
                Ok(device) => device,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
            if serial(&mut device).ok() == Some(wanted) {
                return use_device(&mut device);
            }
        }
        Err(last)
    }
}
