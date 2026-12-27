// SPDX-License-Identifier: GPL-3.0-only
//! The one-time password field, with the URIs that pyotp reads and writes.
//! Codes are computed in `code.rs`.

use zeroize::Zeroizing;

/// Percent-encode everything but letters, digits, `_.-~` and `also`.
pub(crate) fn quote(text: &str, also: &str) -> String {
    text.bytes()
        .map(|byte| {
            let c = char::from(byte);
            if c.is_ascii_alphanumeric() || "_.-~".contains(c) || also.contains(c) {
                c.to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

pub(crate) fn unquote(text: &str) -> Zeroizing<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |offset: usize| {
            bytes
                .get(at + offset)
                .and_then(|&b| char::from(b).to_digit(16))
        };
        match (bytes[at], hex(1), hex(2)) {
            (b'%', Some(high), Some(low)) => {
                out.push(u8::try_from(high * 16 + low).unwrap_or(b'?'));
                at += 3;
            }
            (byte, _, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

pub(crate) const SCHEME: &str = "otpauth://";

/// Where the value of the `secret` parameter is in a URI.
fn secret_range(uri: &str) -> Option<std::ops::Range<usize>> {
    let mut at = uri.find('?')? + 1;
    for pair in uri[at..].split('&') {
        if let Some(value) = pair.strip_prefix("secret=") {
            let start = at + "secret=".len();
            return Some(start..start + value.len());
        }
        at += pair.len() + 1;
    }
    None
}

/// The secret in an `otpauth://` URI, or the text itself if it is not one.
pub(crate) fn secret(field: &str) -> Option<Zeroizing<String>> {
    if field.is_empty() {
        return None;
    }
    if !field.starts_with(SCHEME) {
        return Some(Zeroizing::new(field.to_owned()));
    }
    let secret = unquote(&field[secret_range(field)?]);
    (!secret.is_empty()).then_some(secret)
}

/// A URI for a new secret, as pyotp's `TOTP(secret, issuer=..)` writes it.
fn new_uri(secret: &str, issuer: Option<&str>) -> String {
    let secret = quote(secret, "");
    match issuer {
        Some(issuer) => format!(
            "{SCHEME}totp/{}:Secret?secret={secret}&issuer={}",
            quote(issuer, "/"),
            quote(issuer, "")
        ),
        None => format!("{SCHEME}totp/Secret?secret={secret}"),
    }
}

/// What the field has to hold for the user to have this secret, or `None` if
/// it can stay as it is. `name` is the entry's title, the issuer of a new URI.
pub(crate) fn updated(field: &str, entered: &str, name: &str) -> Option<Zeroizing<String>> {
    // Some sites show the secret in groups.
    let entered = Zeroizing::new(entered.replace(' ', ""));
    if entered.is_empty() {
        return (!field.is_empty()).then(Zeroizing::default);
    }
    match secret(field) {
        Some(old) if *old == *entered => None,
        // Only the secret changes: digits, period and anything else stay.
        Some(_) if field.starts_with(SCHEME) => {
            let range = secret_range(field)?;
            let mut uri = Zeroizing::new(field.to_owned());
            uri.replace_range(range, &quote(&entered, ""));
            Some(uri)
        }
        Some(_) => Some(Zeroizing::new(new_uri(&entered, None))),
        None => Some(Zeroizing::new(new_uri(&entered, Some(name)))),
    }
}
