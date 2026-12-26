// SPDX-License-Identifier: GPL-3.0-only
//! What is in a KDBX file, for comparing.
//!
//! The container is taken apart by `cipher_core::kdbx`. What is measured is
//! the XML exactly as stored, with the protected values decrypted here by a
//! second XML reader, so that the comparison does not depend on the tree that
//! `cipher-core` builds and writes.
//!
//! So this tool can be trusted for what happens to the XML and the attachments,
//! and not for the container: a mistake that `cipher-core` makes in the same way
//! when it reads and when it writes does not show here. For that there is
//! `cipher-core/tests/verify_independently.py`, which uses none of its code, and
//! `cross_check.py` beside it, which asks other programs.

use std::collections::BTreeMap;
use std::io::Read;

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use cipher_core::kdbx::{self, field, InnerField, InnerStream, Kdf, Limits};
use cipher_core::{kdf_seed, Credentials};
use sha2::{Digest, Sha256};

/// Header settings of a file, by name, for showing before and after.
pub type Header = BTreeMap<String, String>;

pub struct Attachment {
    pub data: Vec<u8>,
    pub memory_protected: bool,
}

pub struct Decoded {
    pub header: Header,
    /// The XML with protected values replaced by their plain text.
    pub xml: String,
    /// KDBX 4 inner header attachments, in order.
    pub attachments: Vec<Attachment>,
}

fn digest(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .context("gzip")?;
    Ok(out)
}

/// Escape text for XML, keeping carriage returns through a reparse.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\r', "&#13;")
}

fn xml_safe(text: &str) -> bool {
    text.chars().all(|c| {
        matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{fffe}' && c != '\u{ffff}')
    })
}

/// Replace the content of every `Protected="True"` element with its plain
/// text, in document order, which is the order of the key stream. Binary or
/// otherwise unprintable content is left in base64 and marked as such.
fn unprotect(xml: &str, stream: &mut InnerStream) -> Result<String> {
    let doc = roxmltree::Document::parse(xml)?;
    let mut out = String::with_capacity(xml.len());
    let mut copied = 0;
    for node in doc.descendants().filter(|n| n.is_element()) {
        let protected = node
            .attribute("Protected")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
        if !protected {
            continue;
        }
        let Some(text) = node.first_child() else {
            continue;
        };
        let encoded: String = node
            .text()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let mut bytes = B64
            .decode(encoded)
            .context("protected value is not base64")?;
        stream.apply(&mut bytes)?;

        let range = text.range();
        out.push_str(&xml[copied..range.start]);
        match std::str::from_utf8(&bytes) {
            // Binaries are bytes: keep them in base64.
            Ok(s) if xml_safe(s) && node.tag_name().name() != "Binary" => out.push_str(&escape(s)),
            _ => {
                if node.tag_name().name() != "Binary" {
                    out.push_str("base64:");
                }
                out.push_str(&B64.encode(&bytes));
            }
        }
        copied = range.end;
    }
    out.push_str(&xml[copied..]);
    Ok(out)
}

pub fn decode(data: &[u8], credentials: &Credentials) -> Result<Decoded> {
    let (container, xml_bytes) = kdbx::read(data, credentials, &Limits::default())?;
    let version = container.header.version;

    let mut header = Header::new();
    header.insert(
        "version".into(),
        format!("KDBX {}.{}", version.major, version.minor),
    );
    header.insert("cipher".into(), format!("{:?}", container.cipher()?));
    header.insert(
        "compression".into(),
        if container.compressed()? {
            "gzip"
        } else {
            "none"
        }
        .into(),
    );
    header.insert(
        "kdf".into(),
        match container.kdf()? {
            Kdf::Aes { rounds } => format!("AES-KDF, rounds {rounds}"),
            Kdf::Argon2 {
                id,
                memory,
                iterations,
                parallelism,
                version,
            } => format!(
                "Argon2{} v{version:#x}, memory {memory} B, iterations {iterations}, parallelism {parallelism}",
                if id { "id" } else { "d" }
            ),
        },
    );
    header.insert(
        "kdf seed".into(),
        format!("sha256 {}", digest(&kdf_seed(data)?)),
    );

    // The other fields, leaving out what is drawn anew by every save and what
    // is shown above.
    let shown: &[u8] = &[
        field::END,
        field::CIPHER_ID,
        field::COMPRESSION,
        field::MASTER_SEED,
        field::TRANSFORM_SEED,
        field::TRANSFORM_ROUNDS,
        field::ENCRYPTION_IV,
        field::PROTECTED_STREAM_KEY,
        field::STREAM_START_BYTES,
    ];
    for (id, value) in &container.header.fields {
        if !shown.contains(id) {
            header.insert(
                format!("outer header field {id}"),
                format!("sha256 {}", digest(value)),
            );
        }
    }
    // The KDF parameters hold the seed, which is shown by itself.
    header.remove(&format!("outer header field {}", field::KDF_PARAMETERS));

    let mut attachments = Vec::new();
    for inner in &container.inner {
        match inner.id {
            InnerField::END | InnerField::STREAM_ID | InnerField::STREAM_KEY => {}
            InnerField::BINARY => attachments.push(Attachment {
                data: inner.data.get(1..).unwrap_or_default().to_vec(),
                memory_protected: inner.data.first().is_some_and(|flags| flags & 1 == 1),
            }),
            other => {
                header.insert(
                    format!("inner header field {other}"),
                    hex::encode(&inner.data),
                );
            }
        }
    }

    let text = std::str::from_utf8(&xml_bytes).context("XML is not UTF-8")?;
    let xml = unprotect(
        text.trim_start_matches('\u{feff}'),
        &mut container.inner_stream()?,
    )?;
    Ok(Decoded {
        header,
        xml,
        attachments,
    })
}

/// The bytes of a `Meta/Binaries/Binary` element's content.
pub fn pool_binary(text: &str, compressed: bool) -> Result<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let data = B64.decode(compact)?;
    if compressed && !data.is_empty() {
        gunzip(&data)
    } else {
        Ok(data)
    }
}
