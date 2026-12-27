// SPDX-License-Identifier: GPL-3.0-only
//! One-time password codes: TOTP, HOTP and Steam, from an entry's `otp` field.
//! The clock is always given by the caller. See `docs/otp.md`.

use std::fmt;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::model::{EntryRef, OTP_KEY};
use crate::otp::{quote, unquote, SCHEME};
use crate::{Safe, Uuid};

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
const STEAM_DIGITS: u32 = 5;
const DEFAULT_PERIOD: u64 = 30;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    /// As an `otpauth://` URI names it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpKind {
    /// RFC 6238, with a period in seconds.
    Totp { period: u64 },
    /// RFC 4226, at this counter.
    Hotp { counter: u64 },
    /// Steam Guard: a TOTP written in Steam's alphabet.
    Steam { period: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    #[error("there is no one-time password")]
    Empty,
    #[error("the secret is not valid base32")]
    BadSecret,
    #[error("the address is not an otpauth:// address of a supported type")]
    BadUri,
    #[error("the one-time password uses an unsupported setting: {0}")]
    Unsupported(&'static str),
}

/// A one-time password generator.
#[derive(Clone)]
pub struct Otp {
    /// Base32, as it was written.
    secret: Zeroizing<String>,
    key: Zeroizing<Vec<u8>>,
    pub algorithm: OtpAlgorithm,
    pub digits: u32,
    pub kind: OtpKind,
    pub issuer: Option<String>,
    pub account: String,
}

impl fmt::Debug for Otp {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Otp")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// What sites put between the letters of a secret to make it readable.
fn is_filler(c: char) -> bool {
    c.is_ascii_whitespace() || c == '-'
}

/// RFC 4648 base32, in either case, with or without padding.
fn base32(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = text.trim_end_matches('=');
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8));
    let (mut buffer, mut bits, mut count) = (0u32, 0u32, 0usize);
    for c in text.chars() {
        let value = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => u32::from(c) - u32::from('A'),
            c @ '2'..='7' => u32::from(c) - u32::from('2') + 26,
            _ => return None,
        };
        buffer = (buffer << 5 | value) & 0xffff;
        bits += 5;
        count += 1;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    // No number of bytes encodes to these lengths.
    if matches!(count % 8, 1 | 3 | 6) || out.is_empty() {
        return None;
    }
    Some(out)
}

fn to_base32(key: &[u8]) -> String {
    let bit = |at: usize| key.get(at / 8).map_or(0, |byte| byte >> (7 - at % 8) & 1);
    (0..(key.len() * 8).div_ceil(5))
        .map(|group| (0..5).fold(0, |value, at| value << 1 | bit(group * 5 + at)))
        .map(|value| char::from(BASE32[usize::from(value)]))
        .collect()
}

macro_rules! hmac_of {
    ($hash:ty, $key:expr, $message:expr) => {{
        // HMAC takes a key of any length.
        let mut mac = Hmac::<$hash>::new_from_slice($key).expect("any key length");
        mac.update($message);
        Zeroizing::new(mac.finalize().into_bytes().to_vec())
    }};
}

/// Reads a field of an entry; `None` if it is not there or empty.
type Field<'a> = &'a dyn Fn(&str) -> Option<Zeroizing<String>>;

/// `application/x-www-form-urlencoded`, as a query has it.
fn form_decode(text: &str) -> Zeroizing<String> {
    unquote(&Zeroizing::new(text.replace('+', " ")))
}

impl Otp {
    /// A TOTP with the usual settings, from a base32 secret.
    pub fn new(secret: &str) -> Result<Self, OtpError> {
        let secret: Zeroizing<String> =
            Zeroizing::new(secret.chars().filter(|&c| !is_filler(c)).collect());
        if secret.is_empty() {
            return Err(OtpError::Empty);
        }
        let key = base32(&secret).ok_or(OtpError::BadSecret)?;
        Ok(Self {
            secret,
            key,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            kind: OtpKind::Totp {
                period: DEFAULT_PERIOD,
            },
            issuer: None,
            account: "Secret".into(),
        })
    }

    fn algorithm(name: &str) -> Result<OtpAlgorithm, OtpError> {
        let name: String = name.chars().filter(|&c| c != '-').collect();
        let name = name.to_ascii_uppercase();
        match name.strip_prefix("HMAC").unwrap_or(&name) {
            "SHA1" => Ok(OtpAlgorithm::Sha1),
            "SHA256" => Ok(OtpAlgorithm::Sha256),
            "SHA512" => Ok(OtpAlgorithm::Sha512),
            _ => Err(OtpError::Unsupported("algorithm")),
        }
    }

    fn set_digits(&mut self, text: &str) -> Result<(), OtpError> {
        self.digits = text
            .trim()
            .parse()
            .ok()
            .filter(|digits| (1..=10).contains(digits))
            .ok_or(OtpError::Unsupported("digits"))?;
        Ok(())
    }

    fn period_of(text: &str) -> Result<u64, OtpError> {
        text.trim()
            .parse()
            .ok()
            .filter(|&period| period > 0)
            .ok_or(OtpError::Unsupported("period"))
    }

    /// The `otp` field as the KeeOTP plugin writes it: `key=...&step=30&size=6`.
    fn parse_keeotp(field: &str) -> Result<Self, OtpError> {
        let value = |wanted: &str| {
            field.split('&').find_map(|pair| {
                let (name, value) = pair.split_once('=')?;
                (name.eq_ignore_ascii_case(wanted) && !value.is_empty()).then(|| form_decode(value))
            })
        };
        // Other kinds and encodings are its successor's, and rare.
        if value("type").is_some_and(|kind| !kind.eq_ignore_ascii_case("totp")) {
            return Err(OtpError::Unsupported("type"));
        }
        if value("encoding").is_some_and(|name| !name.eq_ignore_ascii_case("base32")) {
            return Err(OtpError::Unsupported("encoding"));
        }
        let mut otp = Self::new(&value("key").unwrap_or_default())?;
        if let Some(step) = value("step") {
            otp.kind = OtpKind::Totp {
                period: Self::period_of(&step)?,
            };
        }
        if let Some(size) = value("size") {
            otp.set_digits(&size)?;
        }
        if let Some(mode) = value("otpHashMode") {
            otp.algorithm = Self::algorithm(&mode)?;
        }
        Ok(otp)
    }

    /// KeePassXC's older attributes, which KeeTrayTOTP has too: the secret, and
    /// `30;6`, or `30;S` for Steam.
    fn from_seed(seed: &str, settings: &str) -> Result<Self, OtpError> {
        let mut otp = Self::new(seed)?;
        let mut parts = settings.split(';');
        let (Some(period), Some(digits)) = (parts.next(), parts.next()) else {
            return Ok(otp);
        };
        let period = Self::period_of(period)?;
        if digits.trim().eq_ignore_ascii_case("s") {
            otp.kind = OtpKind::Steam { period };
            otp.digits = STEAM_DIGITS;
        } else {
            otp.kind = OtpKind::Totp { period };
            otp.set_digits(digits)?;
        }
        Ok(otp)
    }

    /// From KeePass 2's attributes, `TimeOtp-Secret-Base32` and so on.
    fn from_keepass(field: Field<'_>) -> Option<Result<Self, OtpError>> {
        let bad = OtpError::BadSecret;
        let otp = if let Some(secret) = field("TimeOtp-Secret-Base32") {
            Self::new(&secret)
        } else if let Some(secret) = field("TimeOtp-Secret-Hex") {
            let digits: Zeroizing<Vec<u8>> =
                Zeroizing::new(secret.bytes().filter(|&b| !is_filler(b.into())).collect());
            digits
                .chunks(2)
                .map(|pair| {
                    let text = std::str::from_utf8(pair).ok().filter(|t| t.len() == 2)?;
                    u8::from_str_radix(text, 16).ok()
                })
                .collect::<Option<Vec<u8>>>()
                .ok_or(bad)
                .and_then(|key| Self::from_key(&Zeroizing::new(key)))
        } else if let Some(secret) = field("TimeOtp-Secret-Base64") {
            BASE64
                .decode(secret.trim())
                .map_err(|_| bad)
                .and_then(|key| Self::from_key(&Zeroizing::new(key)))
        } else {
            Self::from_key(field("TimeOtp-Secret")?.as_bytes())
        };
        Some(otp.and_then(|mut otp| {
            if let Some(length) = field("TimeOtp-Length") {
                otp.set_digits(&length)?;
            }
            if let Some(period) = field("TimeOtp-Period") {
                otp.kind = OtpKind::Totp {
                    period: Self::period_of(&period)?,
                };
            }
            if let Some(algorithm) = field("TimeOtp-Algorithm") {
                otp.algorithm = Self::algorithm(&algorithm)?;
            }
            Ok(otp)
        }))
    }

    fn from_key(key: &[u8]) -> Result<Self, OtpError> {
        Self::new(&Zeroizing::new(to_base32(key)))
    }

    /// The generator of an entry with these fields, wherever it is kept. What
    /// Cipher writes comes first.
    fn from_fields(field: Field<'_>) -> Option<Result<Self, OtpError>> {
        if let Some(otp) = field(OTP_KEY) {
            return Some(Self::parse(&otp));
        }
        if let Some(seed) = field("TOTP Seed") {
            let settings = field("TOTP Settings").unwrap_or_default();
            return Some(Self::from_seed(&seed, &settings));
        }
        Self::from_keepass(field)
    }

    /// Read an `otp` field: an `otpauth://` URI, a bare base32 secret, or what
    /// KeeOTP writes.
    pub fn parse(field: &str) -> Result<Self, OtpError> {
        if field.is_empty() {
            return Err(OtpError::Empty);
        }
        let Some(rest) = field
            .get(..SCHEME.len())
            .filter(|start| start.eq_ignore_ascii_case(SCHEME))
            .map(|_| &field[SCHEME.len()..])
        else {
            return match field.contains("key=") {
                true => Self::parse_keeotp(field),
                false => Self::new(field),
            };
        };
        let (path, query) = rest.split_once('?').ok_or(OtpError::BadUri)?;
        let (kind, label) = path.split_once('/').unwrap_or((path, ""));

        let mut secret = Zeroizing::new(String::new());
        let (mut algorithm, mut digits) = (OtpAlgorithm::Sha1, None);
        let (mut period, mut counter) = (DEFAULT_PERIOD, 0);
        let (mut steam, mut issuer) = (false, None);
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = form_decode(value);
            if value.is_empty() {
                continue;
            }
            match name {
                // The first, which is the one that editing changes.
                "secret" if secret.is_empty() => secret = value,
                "issuer" => issuer = Some(value.to_string()),
                "algorithm" => algorithm = Self::algorithm(&value)?,
                "digits" => digits = Some(value),
                "period" => period = Self::period_of(&value)?,
                "counter" => {
                    counter = value
                        .parse()
                        .map_err(|_| OtpError::Unsupported("counter"))?;
                }
                "encoder" => steam = value.as_str() == "steam",
                // `image` and what other programs add changes no code.
                _ => {}
            }
        }

        let mut otp = Self::new(&secret)?;
        let label = unquote(label);
        match label.split_once(':') {
            Some((first, account)) => {
                otp.issuer = issuer.or_else(|| Some(first.to_owned()));
                account.trim_start().clone_into(&mut otp.account);
            }
            None => {
                otp.issuer = issuer;
                label.as_str().clone_into(&mut otp.account);
            }
        }
        otp.algorithm = algorithm;
        if steam {
            otp.kind = OtpKind::Steam { period };
            otp.digits = STEAM_DIGITS;
            return Ok(otp);
        }
        otp.kind = match kind.to_ascii_lowercase().as_str() {
            "totp" => OtpKind::Totp { period },
            "hotp" => OtpKind::Hotp { counter },
            _ => return Err(OtpError::BadUri),
        };
        if let Some(digits) = digits {
            otp.set_digits(&digits)?;
        }
        Ok(otp)
    }

    /// The secret in base32, as it was written.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    fn truncated(&self, counter: u64) -> u32 {
        let message = counter.to_be_bytes();
        let hash = match self.algorithm {
            OtpAlgorithm::Sha1 => hmac_of!(Sha1, &self.key, &message),
            OtpAlgorithm::Sha256 => hmac_of!(Sha256, &self.key, &message),
            OtpAlgorithm::Sha512 => hmac_of!(Sha512, &self.key, &message),
        };
        let offset = usize::from(hash[hash.len() - 1] & 0x0f);
        let mut four = [0; 4];
        four.copy_from_slice(&hash[offset..offset + 4]);
        u32::from_be_bytes(four) & 0x7fff_ffff
    }

    fn format(&self, counter: u64) -> Zeroizing<String> {
        let mut value = self.truncated(counter);
        Zeroizing::new(match self.kind {
            OtpKind::Steam { .. } => {
                let base = STEAM_ALPHABET.len() as u32;
                (0..STEAM_DIGITS)
                    .map(|_| {
                        let c = STEAM_ALPHABET[(value % base) as usize];
                        value /= base;
                        char::from(c)
                    })
                    .collect()
            }
            _ => {
                let width = self.digits as usize;
                let modulus = 10u64.saturating_pow(self.digits);
                format!("{:0width$}", u64::from(value) % modulus)
            }
        })
    }

    /// The code at `unix_time`, in seconds. An HOTP does not go by the time:
    /// it gives the code at its counter.
    pub fn code(&self, unix_time: u64) -> Zeroizing<String> {
        self.format(match self.kind {
            OtpKind::Totp { period } | OtpKind::Steam { period } => unix_time / period.max(1),
            OtpKind::Hotp { counter } => counter,
        })
    }

    /// The period in seconds; `None` for an HOTP.
    pub fn period(&self) -> Option<u64> {
        match self.kind {
            OtpKind::Totp { period } | OtpKind::Steam { period } => Some(period),
            OtpKind::Hotp { .. } => None,
        }
    }

    /// For how many more seconds [`code`](Self::code) is the same, from 1 to
    /// the period; `None` for an HOTP.
    pub fn remaining(&self, unix_time: u64) -> Option<u64> {
        self.period()
            .map(|period| period.max(1) - unix_time % period.max(1))
    }

    /// The `otpauth://` URI, in the order pyotp writes it, with the parameters
    /// that differ from the defaults.
    pub fn to_uri(&self) -> Zeroizing<String> {
        let kind = match self.kind {
            OtpKind::Hotp { .. } => "hotp",
            _ => "totp",
        };
        let mut label = quote(&self.account, "/");
        if let Some(issuer) = &self.issuer {
            label = format!("{}:{label}", quote(issuer, "/"));
        }
        let secret = Zeroizing::new(quote(&self.secret, ""));
        let mut uri = Zeroizing::new(format!("otpauth://{kind}/{label}?secret={}", *secret));
        if let Some(issuer) = &self.issuer {
            uri.push_str(&format!("&issuer={}", quote(issuer, "")));
        }
        if let OtpKind::Hotp { counter } = self.kind {
            uri.push_str(&format!("&counter={counter}"));
        }
        if self.algorithm != OtpAlgorithm::Sha1 {
            uri.push_str(&format!("&algorithm={}", self.algorithm.name()));
        }
        if self.digits != 6 {
            uri.push_str(&format!("&digits={}", self.digits));
        }
        if let Some(period) = self.period().filter(|&period| period != DEFAULT_PERIOD) {
            uri.push_str(&format!("&period={period}"));
        }
        if matches!(self.kind, OtpKind::Steam { .. }) {
            uri.push_str("&encoder=steam");
        }
        uri
    }
}

impl EntryRef<'_> {
    /// The generator of the entry's one-time password, from the `otp` field or
    /// the attributes other programs use; `None` if it has none, an error if it
    /// cannot be understood. [`Safe::one_time_password`] resolves references.
    pub fn one_time_password(&self) -> Option<Result<Otp, OtpError>> {
        Otp::from_fields(&|key| self.field(key).filter(|value| !value.is_empty()))
    }
}

impl Safe {
    /// As [`EntryRef::one_time_password`], with field references resolved.
    pub fn one_time_password(&self, id: Uuid) -> Option<Result<Otp, OtpError>> {
        let entry = self.entry(id)?;
        Otp::from_fields(&|key| {
            let value = entry.field(key).filter(|value| !value.is_empty())?;
            Some(self.resolve(&value))
        })
    }

    /// The code of an entry at `unix_time`, and for how many more seconds it
    /// lasts.
    pub fn otp_code(&self, id: Uuid, unix_time: u64) -> Option<(Zeroizing<String>, Option<u64>)> {
        let otp = self.one_time_password(id)?.ok()?;
        Some((otp.code(unix_time), otp.remaining(unix_time)))
    }
}
