// SPDX-License-Identifier: GPL-3.0-only
//! A website's icon for an entry: which addresses to ask, and what to make of
//! the image. Asked from the site itself and nowhere else. The requests are
//! made by the caller's [`IconFetcher`]. See `docs/favicon.md`.

use std::io::Cursor;

use image::{imageops::FilterType, ImageFormat, ImageReader, Limits};
use url::Url;

/// Longest side of a stored icon, in pixels.
pub const ICON_SIZE: u32 = 128;
/// How much of a page is read to find its `<head>`.
pub const MAX_PAGE_BYTES: usize = 512 * 1024;
/// An image larger than this is not a favicon.
pub const MAX_ICON_BYTES: usize = 2 * 1024 * 1024;
/// The largest side an image may declare before it is decoded.
const MAX_SOURCE_SIDE: u32 = 4096;
const MAX_DECODE_MEMORY: u64 = 96 * 1024 * 1024;
/// The size an undeclared icon is taken to have when candidates are ordered.
const ASSUMED_SIZE: u64 = 48;
const MAX_CANDIDATES: usize = 16;
const ICON_RELS: [&str; 4] = [
    "icon",
    "shortcut icon",
    "apple-touch-icon",
    "apple-touch-icon-precomposed",
];

/// What a fetch brought.
pub struct Fetched {
    /// Where it came from after redirects.
    pub url: String,
    pub status: u16,
    pub body: Vec<u8>,
}

/// Whoever makes the requests.
pub trait IconFetcher {
    /// `GET` an address, following redirects, reading no more than `limit`
    /// bytes. `None` if there is no answer.
    fn get(&mut self, url: &str, limit: usize) -> Option<Fetched>;
}

/// Whether an address is of this machine or the local network, going by its
/// spelling alone.
pub fn is_local_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            name == "localhost"
                || [".localhost", ".local", ".home.arpa"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
        }
        Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Some(url::Host::Ipv6(ip)) => {
            let first = ip.segments()[0];
            // Unique local and link local.
            ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
        None => false,
    }
}

/// The page to ask for the icon of an entry's URL: the root of its host over
/// `https`, or over `http` for an `http` address of the local network. `None`
/// for what is not a web address.
pub fn site_page(entry_url: &str) -> Option<String> {
    let text = entry_url.trim();
    let text = text.strip_prefix("//").unwrap_or(text);
    let (parsed, plain) = if text.contains("://") {
        let parsed = Url::parse(text).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        let plain = parsed.scheme() == "http";
        (parsed, plain)
    } else {
        (Url::parse(&format!("https://{text}")).ok()?, false)
    };
    let host = parsed.host_str().filter(|host| !host.is_empty())?;
    if plain && is_local_host(&parsed) {
        return Some(match parsed.port() {
            Some(port) => format!("http://{host}:{port}/"),
            None => format!("http://{host}/"),
        });
    }
    // The port of a plain address is not one that speaks TLS.
    Some(match parsed.port().filter(|_| !plain) {
        Some(port) => format!("https://{host}:{port}/"),
        None => format!("https://{host}/"),
    })
}

/// The name an icon is stored under.
pub fn icon_name(entry_url: &str) -> Option<String> {
    Url::parse(&site_page(entry_url)?)
        .ok()?
        .host_str()
        .map(str::to_owned)
}

/// The character references that turn up in addresses.
fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.bytes().take(11).position(|b| b == b';');
        let decoded = end.and_then(|end| {
            let c = match &rest[1..end] {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                name => {
                    let number = name.strip_prefix('#')?;
                    let code = match number.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => number.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, end + 1))
        });
        match decoded {
            Some((c, length)) => {
                out.push(c);
                rest = &rest[length..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

struct Tag {
    name: String,
    end: bool,
    attributes: Vec<(String, String)>,
}

/// The next tag of a page from `*at` on; comments and the contents of
/// `script` and `style` are passed over.
fn next_tag(html: &str, at: &mut usize) -> Option<Tag> {
    loop {
        let start = *at + html.get(*at..)?.find('<')?;
        let rest = &html[start..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            *at = start + 4 + comment.find("-->")? + 3;
            continue;
        }
        let mut chars = rest[1..].chars().peekable();
        let mut used = 1;
        let end = chars.peek() == Some(&'/');
        if end {
            chars.next();
            used += 1;
        }
        let mut name = String::new();
        while let Some(c) = chars.next_if(|c| c.is_ascii_alphanumeric()) {
            used += 1;
            name.push(c.to_ascii_lowercase());
        }
        if name.is_empty() {
            *at = start + 1;
            continue;
        }
        let bytes = rest.as_bytes();
        let space = |b: u8| b.is_ascii_whitespace() || b == b'/';
        let mut i = used;
        let mut attributes = Vec::new();
        loop {
            while i < bytes.len() && space(bytes[i]) {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] == b'>' {
                break;
            }
            let key_start = i;
            i += 1;
            while i < bytes.len() && !space(bytes[i]) && !matches!(bytes[i], b'=' | b'>') {
                i += 1;
            }
            let key = rest[key_start..i].to_ascii_lowercase();
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let mut value = String::new();
            if bytes.get(i) == Some(&b'=') {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if let Some(&quote @ (b'"' | b'\'')) = bytes.get(i) {
                    i += 1;
                    let from = i;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    value = unescape(&rest[from..i]);
                    i = (i + 1).min(bytes.len());
                } else {
                    let from = i;
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    value = unescape(&rest[from..i]);
                }
            }
            attributes.push((key, value));
        }
        *at = start + (i + 1).min(bytes.len());
        if !end && matches!(name.as_str(), "script" | "style") {
            let close = format!("</{name}");
            let after = &html.as_bytes()[*at..];
            *at += after
                .windows(close.len())
                .position(|w| w.eq_ignore_ascii_case(close.as_bytes()))
                .unwrap_or(after.len());
        }
        return Some(Tag {
            name,
            end,
            attributes,
        });
    }
}

/// The largest side a `sizes` attribute declares, or 0.
fn declared_size(sizes: &str) -> u64 {
    sizes
        .to_ascii_lowercase()
        .split_whitespace()
        .filter_map(|token| token.split_once('x'))
        .filter_map(|(w, h)| Some(w.parse::<u64>().ok()?.max(h.parse().ok()?)))
        .max()
        .unwrap_or(0)
}

/// The addresses of the icons a page declares, the largest first, and then
/// `/favicon.ico`. Only web addresses.
pub fn icon_candidates(html: &str, page_url: &str) -> Vec<String> {
    let Ok(page) = Url::parse(page_url) else {
        return Vec::new();
    };
    let mut links: Vec<(String, u64)> = Vec::new();
    let mut at = 0;
    while let Some(tag) = next_tag(html, &mut at) {
        if (tag.name == "body" && !tag.end) || (tag.name == "head" && tag.end) {
            break;
        }
        if tag.name != "link" || tag.end {
            continue;
        }
        let attribute = |name: &str| {
            tag.attributes
                .iter()
                .find(|(key, _)| key == name)
                .map_or("", |(_, value)| value.as_str())
        };
        let rel = attribute("rel")
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let href = attribute("href").trim();
        if ICON_RELS.contains(&rel.as_str()) && !href.is_empty() && !href.starts_with("data:") {
            links.push((href.to_owned(), declared_size(attribute("sizes"))));
        }
    }
    links.sort_by_key(|&(_, size)| std::cmp::Reverse(if size == 0 { ASSUMED_SIZE } else { size }));

    let web = |url: Url| matches!(url.scheme(), "http" | "https").then(|| url.to_string());
    let mut candidates: Vec<String> = Vec::new();
    let hrefs = links.iter().map(|(href, _)| href.as_str());
    for href in hrefs.take(MAX_CANDIDATES).chain(["/favicon.ico"]) {
        if let Some(url) = page.join(href).ok().and_then(web) {
            if !candidates.contains(&url) {
                candidates.push(url);
            }
        }
    }
    candidates
}

/// Decode a PNG, ICO, GIF, JPEG, BMP or WebP image and write it as a PNG no
/// larger than [`ICON_SIZE`], which every KDBX reader shows. `None` for
/// anything else, SVG included.
pub fn normalize_icon(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > MAX_ICON_BYTES {
        return None;
    }
    let mut reader = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .ok()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SOURCE_SIDE);
    limits.max_image_height = Some(MAX_SOURCE_SIDE);
    limits.max_alloc = Some(MAX_DECODE_MEMORY);
    reader.limits(limits);
    let mut picture = reader.decode().ok()?;
    let (width, height) = (picture.width(), picture.height());
    let longest = width.max(height);
    if longest > ICON_SIZE {
        let side = |length: u32| ((length * ICON_SIZE + longest / 2) / longest).max(1);
        picture = picture.resize_exact(side(width), side(height), FilterType::Triangle);
    }
    let mut out = Cursor::new(Vec::new());
    picture
        .into_rgba8()
        .write_to(&mut out, ImageFormat::Png)
        .ok()?;
    Some(out.into_inner())
}

/// The icon of the site an entry's URL points at, as PNG; `None` if none
/// loads.
pub fn fetch_icon(entry_url: &str, fetcher: &mut dyn IconFetcher) -> Option<Vec<u8>> {
    let mut page_url = site_page(entry_url)?;
    let root_icon = format!("{page_url}favicon.ico");
    let mut candidates = Vec::new();
    if let Some(page) = fetcher.get(&page_url, MAX_PAGE_BYTES) {
        // Where the page really lives, which relative links go by.
        page_url = page.url;
        let body = &page.body[..page.body.len().min(MAX_PAGE_BYTES)];
        candidates = icon_candidates(&String::from_utf8_lossy(body), &page_url);
    }
    let landed = Url::parse(&page_url)
        .and_then(|url| url.join("/favicon.ico"))
        .map(String::from)
        .ok();
    for fallback in landed.into_iter().chain([root_icon]) {
        if !candidates.contains(&fallback) {
            candidates.push(fallback);
        }
    }
    candidates.iter().find_map(|candidate| {
        let fetched = fetcher.get(candidate, MAX_ICON_BYTES)?;
        (fetched.status == 200)
            .then(|| normalize_icon(&fetched.body))
            .flatten()
    })
}
