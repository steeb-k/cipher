// SPDX-License-Identifier: GPL-3.0-only
//! What a run of key file bytes contributes to a safe's key.
//!
//! Cipher's safes were written with pykeepass, so this follows
//! `compute_key_composite` in pykeepass 4.1.1 (`kdbx_parsing/common.py`) and
//! not the `keepass` crate, whose own rules differ. The important case is an XML
//! key file followed by the bytes of a YubiKey or smart card: that is not well
//! formed XML, so all of it is hashed, while the crate would stop at the end of
//! the XML and drop the hardware factor. See `docs/composition-key.md`.

use sha2::{Digest, Sha256};

use crate::Error;

/// How deep libxml2 lets elements be nested.
const MAX_DEPTH: usize = 256;

/// Far more than any key file has. Nested this deep, parsing needs under 256 KiB
/// of stack in a release build and under 2 MiB in a debug build.
const MAX_NODES: u32 = 300;

/// The bytes that stand for a key file in the composite key.
///
/// Usually 32 bytes, but an XML key file of version 1.0 may hold any number.
/// Fails where pykeepass fails, since no safe can have been made from such a key.
pub fn key_file_element(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if let Some(element) = xml_element(bytes)? {
        return Ok(element);
    }
    if bytes.len() == 32 {
        return Ok(bytes.to_vec());
    }
    if bytes.len() == 64 {
        if bytes.iter().all(u8::is_ascii_hexdigit) {
            return Ok(from_hex(bytes).expect("checked to be hex digits"));
        }
        // pykeepass asks Python whether this is a number in base 16, which also
        // allows spaces, a sign, "0x" and underscores, then fails to decode it.
        if is_python_hex_number(bytes) {
            return Err(Error::BadKeyFile(
                "64 bytes that are only partly hexadecimal",
            ));
        }
    }
    Ok(Sha256::digest(bytes).to_vec())
}

/// The element of an XML key file, or `None` if pykeepass would treat these
/// bytes as a plain file.
fn xml_element(bytes: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let Some(text) = xml_text(bytes) else {
        return Ok(None);
    };
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        // The parser calls itself for every level of nesting, so without a limit
        // a file of nothing but opening tags overflows the stack.
        nodes_limit: MAX_NODES,
    };
    let document = match roxmltree::Document::parse_with_options(&text, options) {
        Ok(document) => document,
        Err(roxmltree::Error::NodesLimitReached) => {
            return Err(Error::BadKeyFile("the XML is too large for a key file"));
        }
        Err(_) => return Ok(None),
    };
    if !document.descendants().all(|node| libxml2_accepts(&node)) {
        return Ok(None);
    }

    // The name of the root element is not checked.
    let root = document.root_element();
    let Some(version) = find(root, "Meta", "Version").and_then(|node| node.text()) else {
        return Ok(None);
    };
    let data = find(root, "Key", "Data");

    if version.starts_with("1.0") {
        let Some(data) = data else {
            return Ok(None);
        };
        let Some(text) = data.text() else {
            return Err(Error::BadKeyFile("the XML key file has no key data"));
        };
        python_b64decode(text)
            .map(Some)
            .ok_or(Error::BadKeyFile("the key data is not base64"))
    } else if version.starts_with("2.0") {
        let Some((data, text)) = data.and_then(|data| Some((data, data.text()?))) else {
            return Ok(None);
        };
        let key = from_hex_spaced(text.trim())
            .ok_or(Error::BadKeyFile("the key data is not hexadecimal"))?;
        let hash = data
            .attribute("Hash")
            .and_then(from_hex_spaced)
            .ok_or(Error::BadKeyFile("the key data has no readable hash"))?;
        if hash != Sha256::digest(&key)[..4] {
            return Err(Error::BadKeyFile("the key data does not match its hash"));
        }
        Ok(Some(key))
    } else {
        Ok(None)
    }
}

/// Rules that libxml2 enforces and `roxmltree` does not.
fn libxml2_accepts(node: &roxmltree::Node) -> bool {
    if let Some(pi) = node.pi() {
        let target = pi.target;
        let source = &node.document().input_text()[node.range()];
        let rest = source
            .strip_prefix("<?")
            .and_then(|source| source.strip_prefix(target))
            .unwrap_or_default();
        return !target.contains(':')
            && !target.eq_ignore_ascii_case("xml")
            && (rest.starts_with("?>") || rest.starts_with([' ', '\t', '\r', '\n']));
    }
    !node.is_element() || node.ancestors().filter(|node| node.is_element()).count() <= MAX_DEPTH
}

/// The bytes as text, if an XML parser could read them.
///
/// UTF-8, UTF-16, and the single-byte encodings. libxml2 also reads a few others;
/// no key file program writes those. The XML declaration is checked and left out,
/// since `roxmltree` neither checks it nor reads every correct one.
fn xml_text(bytes: &[u8]) -> Option<String> {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        if !rest.len().is_multiple_of(2) {
            return None;
        }
        let units: Vec<u16> = rest.chunks(2).map(|c| unit([c[0], c[1]])).collect();
        String::from_utf16(&units).ok()
    };
    let (text, marked) = match bytes {
        [0xff, 0xfe, rest @ ..] => (utf16(rest, u16::from_le_bytes)?, true),
        [0xfe, 0xff, rest @ ..] => (utf16(rest, u16::from_be_bytes)?, true),
        [b'<', 0, b'?', 0, ..] => (utf16(bytes, u16::from_le_bytes)?, true),
        [0, b'<', 0, b'?', ..] => (utf16(bytes, u16::from_be_bytes)?, true),
        [0xef, 0xbb, 0xbf, rest @ ..] => (std::str::from_utf8(rest).ok()?.to_owned(), true),
        // Whatever the encoding turns out to be, the declaration is ASCII.
        _ => (bytes.iter().copied().map(char::from).collect(), false),
    };
    // An XML declaration has to come first; libxml2 refuses it after a space.
    let trimmed = text.trim_start();
    if trimmed.len() != text.len() && trimmed.starts_with("<?xml") {
        return None;
    }

    let (encoding, start) = read_declaration(&text)?;
    // `roxmltree` skips a byte order mark here, and libxml2 refuses it.
    if text[start..].starts_with('\u{feff}')
        || (!marked && bytes[start..].starts_with(b"\xef\xbb\xbf"))
    {
        return None;
    }
    let encoding = encoding.unwrap_or("utf-8").to_ascii_lowercase();
    match encoding.as_str() {
        // How the bytes start decides, whatever the declaration says.
        _ if marked => Some(text[start..].to_owned()),
        // The declaration is ASCII, so it is as long in bytes as in characters.
        "utf-8" | "utf8" => std::str::from_utf8(&bytes[start..]).ok().map(str::to_owned),
        "us-ascii" | "ascii" => bytes.is_ascii().then(|| text[start..].to_owned()),
        // Read as ISO 8859-1. The others differ from it only outside ASCII, and
        // such a character can only be in a comment or in a part that is not read.
        name if ["iso-8859-", "windows-125", "latin1", "koi8-"]
            .iter()
            .any(|known| name.starts_with(known)) =>
        {
            Some(text[start..].to_owned())
        }
        _ => None,
    }
}

/// The encoding named in the XML declaration, if any, and where the text after
/// the declaration starts. `None` if the declaration is malformed.
fn read_declaration(text: &str) -> Option<(Option<&str>, usize)> {
    const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    let Some(rest) = text
        .strip_prefix("<?xml")
        .filter(|rest| rest.starts_with(SPACE))
    else {
        return Some((None, 0));
    };

    let (minor, mut rest) = attribute(rest, "version")?;
    if !minor
        .strip_prefix("1.")?
        .bytes()
        .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let mut encoding = None;
    if let Some((name, after)) = attribute(rest, "encoding") {
        if !name.starts_with(|c: char| c.is_ascii_alphabetic())
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return None;
        }
        (encoding, rest) = (Some(name), after);
    }
    if let Some((value, after)) = attribute(rest, "standalone") {
        if !matches!(value, "yes" | "no") {
            return None;
        }
        rest = after;
    }
    let rest = rest.trim_start_matches(SPACE).strip_prefix("?>")?;
    return Some((encoding, text.len() - rest.len()));

    /// The value in ` name="value"`, and what follows it.
    fn attribute<'a>(text: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
        let text = text.strip_prefix(SPACE)?.trim_start_matches(SPACE);
        let text = text.strip_prefix(name)?.trim_start_matches(SPACE);
        let text = text.strip_prefix('=')?.trim_start_matches(SPACE);
        let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        text[1..].split_once(quote)
    }
}

/// The first `parent/child` under `root`, as lxml's `find` does it.
fn find<'a, 'input>(
    root: roxmltree::Node<'a, 'input>,
    parent: &str,
    child: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    let named = |node: &roxmltree::Node, name: &str| {
        node.is_element() && node.tag_name().namespace().is_none() && node.tag_name().name() == name
    };
    root.children()
        .filter(|node| named(node, parent))
        .flat_map(|node| node.children())
        .find(|node| named(node, child))
}

/// Python's `base64.b64decode` (3.13), which skips characters outside the
/// alphabet and only checks the padding at the end.
fn python_b64decode(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    let mut out = Vec::new();
    let (mut position, mut left, mut pads) = (0, 0u8, 0);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pads += 1;
                continue;
            }
            _ => continue,
        };
        pads = 0;
        match position {
            0 => left = value,
            1 => {
                out.push((left << 2) | (value >> 4));
                left = value & 0x0f;
            }
            2 => {
                out.push((left << 4) | (value >> 2));
                left = value & 0x03;
            }
            _ => out.push((left << 6) | value),
        }
        position = (position + 1) % 4;
    }
    (position == 0 || (position >= 2 && position + pads >= 4)).then_some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

fn from_hex(pairs: &[u8]) -> Option<Vec<u8>> {
    if !pairs.len().is_multiple_of(2) {
        return None;
    }
    pairs
        .chunks(2)
        .map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?))
        .collect()
}

/// Python's `bytes.fromhex`: white space may separate pairs, not split them.
fn from_hex_spaced(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for run in text.split(|c: char| c.is_ascii_whitespace() || c == '\x0b') {
        out.extend(from_hex(run.as_bytes())?);
    }
    Some(out)
}

/// Whether Python's `int(bytes, 16)` accepts these bytes.
fn is_python_hex_number(bytes: &[u8]) -> bool {
    let space = |c: &u8| c.is_ascii_whitespace() || *c == 0x0b;
    let Some(start) = bytes.iter().position(|c| !space(c)) else {
        return false;
    };
    let end = bytes.iter().rposition(|c| !space(c)).unwrap_or(start);
    let mut digits = &bytes[start..=end];
    if let [b'+' | b'-', rest @ ..] = digits {
        digits = rest;
    }
    if let [b'0', b'x' | b'X', rest @ ..] = digits {
        digits = rest.strip_prefix(b"_").unwrap_or(rest);
    }
    !digits.is_empty()
        && digits
            .split(|&c| c == b'_')
            .all(|run| !run.is_empty() && run.iter().all(u8::is_ascii_hexdigit))
}
