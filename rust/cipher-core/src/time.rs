// SPDX-License-Identifier: GPL-3.0-only
//! Times as KeePass stores them: base64 of the seconds since the year 1 in
//! KDBX 4, ISO 8601 in KDBX 3.1.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

/// Seconds from the start of the year 1 to that of 1970.
const UNIX_OFFSET: i64 = 62_135_596_800;
/// The last second of the year 9999, beyond which no program reads.
const MAX_SECONDS: i64 = 315_537_897_599;

/// A moment in UTC, in the proleptic Gregorian calendar, years 1 to 9999.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Time {
    /// Seconds since 0001-01-01T00:00:00Z.
    seconds: i64,
    nanos: u32,
}

impl Time {
    /// The earliest there is. What an unset or unreadable time counts as.
    pub const EPOCH: Self = Self {
        seconds: 0,
        nanos: 0,
    };

    /// The current time, in whole seconds.
    pub fn now() -> Self {
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        Self::from_unix(i64::try_from(unix).unwrap_or(0))
    }

    /// From seconds since 1970, kept within the years 1 to 9999.
    pub fn from_unix(seconds: i64) -> Self {
        Self {
            seconds: seconds.saturating_add(UNIX_OFFSET).clamp(0, MAX_SECONDS),
            nanos: 0,
        }
    }

    /// Seconds since 1970, without the fraction.
    pub fn unix(&self) -> i64 {
        self.seconds - UNIX_OFFSET
    }

    /// This many seconds later, or earlier if negative.
    #[must_use]
    pub fn plus(&self, seconds: i64) -> Self {
        Self {
            seconds: self.seconds.saturating_add(seconds).clamp(0, MAX_SECONDS),
            nanos: self.nanos,
        }
    }

    /// Read either encoding, whatever the version of the file. ISO 8601 may
    /// have a fraction, an offset or no zone at all (taken as UTC).
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.contains(':') {
            return Self::parse_iso(text);
        }
        let bytes: [u8; 8] = BASE64.decode(text).ok()?.try_into().ok()?;
        let seconds = i64::try_from(u64::from_le_bytes(bytes)).ok()?;
        (seconds <= MAX_SECONDS).then_some(Self { seconds, nanos: 0 })
    }

    fn parse_iso(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let number = |from: usize, length: usize| -> Option<i64> {
            let part = bytes.get(from..from + length)?;
            part.iter().try_fold(0, |value, &byte| {
                byte.is_ascii_digit()
                    .then(|| value * 10 + i64::from(byte - b'0'))
            })
        };
        let is = |at: usize, wanted: &[u8]| bytes.get(at).is_some_and(|b| wanted.contains(b));
        if !(is(4, b"-") && is(7, b"-") && is(10, b"T t") && is(13, b":") && is(16, b":")) {
            return None;
        }
        let (year, month, day) = (number(0, 4)?, number(5, 2)?, number(8, 2)?);
        let (hour, minute, second) = (number(11, 2)?, number(14, 2)?, number(17, 2)?);
        if year < 1
            || !(1..=12).contains(&month)
            || day < 1
            || day > month_length(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }
        let mut at = 19;
        let mut nanos = 0;
        if is(at, b".,") {
            at += 1;
            let mut scale = 100_000_000;
            let start = at;
            while let Some(digit) = bytes.get(at).filter(|b| b.is_ascii_digit()) {
                nanos += u32::from(digit - b'0') * scale;
                scale /= 10;
                at += 1;
            }
            if at == start {
                return None;
            }
        }
        let offset = match bytes.get(at) {
            None => 0,
            Some(b'Z' | b'z') if at + 1 == bytes.len() => 0,
            Some(&sign @ (b'+' | b'-')) => {
                let hours = number(at + 1, 2)?;
                let minutes = match bytes.len() - at {
                    3 => 0,
                    5 => number(at + 3, 2)?,
                    6 if is(at + 3, b":") => number(at + 4, 2)?,
                    _ => return None,
                };
                let offset = hours * 3600 + minutes * 60;
                if sign == b'-' {
                    -offset
                } else {
                    offset
                }
            }
            _ => return None,
        };
        let days =
            days_before_year(year) + (1..month).map(|m| month_length(year, m)).sum::<i64>() + day
                - 1;
        let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
        (0..=MAX_SECONDS)
            .contains(&seconds)
            .then_some(Self { seconds, nanos })
    }

    /// Year, month, day, hour, minute and second.
    pub fn civil(&self) -> (i64, i64, i64, i64, i64, i64) {
        let days = self.seconds / 86_400;
        let rest = self.seconds % 86_400;
        // An estimate that is never too high, then walked forward.
        let mut year = days / 366 + 1;
        while days_before_year(year + 1) <= days {
            year += 1;
        }
        let mut day = days - days_before_year(year);
        let mut month = 1;
        while day >= month_length(year, month) {
            day -= month_length(year, month);
            month += 1;
        }
        (
            year,
            month,
            day + 1,
            rest / 3600,
            rest % 3600 / 60,
            rest % 60,
        )
    }

    /// As a file of this major version writes it, in whole seconds.
    pub fn encode(&self, major: u16) -> String {
        if major >= 4 {
            BASE64.encode(self.seconds.to_le_bytes())
        } else {
            let (year, month, day, hour, minute, second) = self.civil();
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
        }
    }
}

impl fmt::Debug for Time {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.encode(3))
    }
}

fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn month_length(year: i64, month: i64) -> i64 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_before_year(year: i64) -> i64 {
    let past = year - 1;
    past * 365 + past / 4 - past / 100 + past / 400
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_encodings_are_read_and_written() {
        let time = Time::parse("2024-02-29T23:59:58Z").unwrap();
        assert_eq!(time.encode(3), "2024-02-29T23:59:58Z");
        assert_eq!(Time::parse(&time.encode(4)), Some(time));
        assert_eq!(time.unix(), 1_709_251_198);
        for same in [
            "2024-02-29T23:59:58",
            "2024-02-29T23:59:58+00:00",
            "2024-03-01T01:59:58+02:00",
            "2024-02-29T18:29:58-0530",
            " 2024-02-29 23:59:58Z ",
        ] {
            assert_eq!(Time::parse(same), Some(time), "{same}");
        }
        let fraction = Time::parse("2024-02-29T23:59:58.5Z").unwrap();
        assert!(fraction > time && fraction < time.plus(1));
        assert_eq!(Time::parse("0001-01-01T00:00:00Z"), Some(Time::EPOCH));
        assert_eq!(
            Time::parse("9999-12-31T23:59:59Z").map(|t| t.encode(3)),
            Some("9999-12-31T23:59:59Z".into())
        );
        for bad in [
            "",
            "yesterday",
            "2023-02-29T00:00:00Z",
            "2024-01-01T00:00:00+",
            "2024-01-01T00:00:00.Z",
            "0001-01-01T00:00:00+01:00",
            "//////////8=",
            "AAAA",
        ] {
            assert_eq!(Time::parse(bad), None, "{bad}");
        }
    }
}
