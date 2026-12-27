// SPDX-License-Identifier: GPL-3.0-only

mod features_support;

use std::collections::BTreeMap;
use std::io::Cursor;

use cipher_core::{
    fetch_icon, generate_password, icon_candidates, icon_name, normalize_icon, password_strength,
    site_page, AuditOptions, BreachError, BreachHash, BreachSource, Fetched, GeneratorSettings,
    IconFetcher, Safe, Strength, MAX_ICON_BYTES,
};
use features_support::{entry, new_safe, root};
use image::{ImageFormat, RgbaImage};

const STRONG: &str = "xK9#vQ2m!pL7zR4w";

#[test]
fn weak_reused_and_unique_passwords() {
    let mut safe = new_safe();
    let top = root(&safe);
    let add = |safe: &mut Safe, password: &str| {
        let id = entry(safe, top, "t", "u", "");
        safe.set_password(id, password).unwrap();
        id
    };
    let weak = add(&mut safe, "password");
    let weak_again = add(&mut safe, "password");
    let strong = add(&mut safe, STRONG);
    // Refers to the strong one: neither weak nor a reuse.
    add(&mut safe, &Safe::reference(strong, 'P'));
    add(&mut safe, "");
    let trashed = add(&mut safe, "password");
    safe.trash(trashed).unwrap();

    let audit = safe.audit(AuditOptions::default());
    assert_eq!(
        audit.weak,
        [(weak, Strength::Insecure), (weak_again, Strength::Insecure)]
    );
    assert_eq!(audit.reused, [vec![weak, weak_again]]);
    assert_eq!(audit.unique, 1);
    let all = safe.audit(AuditOptions {
        include_recycled: true,
    });
    assert_eq!(all.reused, [vec![weak, weak_again, trashed]]);

    // Two groups, in the order of the file.
    let other = [add(&mut safe, STRONG), add(&mut safe, STRONG)];
    let audit = safe.audit(AuditOptions::default());
    assert_eq!(
        audit.reused,
        [vec![weak, weak_again], vec![strong, other[0], other[1]]]
    );
    assert_eq!(audit.unique, 0);

    assert_eq!(password_strength(""), Strength::Insecure);
    assert_eq!(password_strength("zebra77"), Strength::Weak);
    assert_eq!(password_strength(STRONG), Strength::Good);
}

#[test]
fn a_hash_is_split_and_looked_up_in_its_range() {
    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    let hash = BreachHash::of("password");
    assert_eq!(hash.prefix(), "5BAA6");
    let range = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\
                 1e4c9b93f3f0682250b6cf8331b7ee68fd8:3861493\r\n";
    assert_eq!(hash.count_in(range), Ok(3_861_493));
    assert_eq!(
        hash.count_in("0018A45C4D1DEF81644B54AB7F969B88D65:1"),
        Ok(0)
    );
    assert_eq!(
        hash.count_in("1E4C9B93F3F0682250B6CF8331B7EE68FD8:0"),
        Ok(0)
    );
    for bad in ["<html>", "1E4C9:1", "1E4C9B93F3F0682250B6CF8331B7EE68FD8:x"] {
        assert!(hash.count_in(bad).is_err(), "{bad}");
    }
}

struct Ranges {
    asked: Vec<String>,
    answers: BTreeMap<String, String>,
    fail: bool,
}

impl BreachSource for Ranges {
    type Error = &'static str;

    fn range(&mut self, prefix: &str) -> Result<String, Self::Error> {
        self.asked.push(prefix.to_owned());
        if self.fail {
            return Err("offline");
        }
        Ok(self.answers.get(prefix).cloned().unwrap_or_default())
    }
}

#[test]
fn only_prefixes_are_sent_and_each_once() {
    let mut safe = new_safe();
    let top = root(&safe);
    let a = entry(&mut safe, top, "a", "", "");
    let b = entry(&mut safe, top, "b", "", "");
    safe.set_password(a, "password").unwrap();
    safe.set_password(b, "password").unwrap();
    let check = safe.breach_check(AuditOptions::default());
    let mut source = Ranges {
        asked: Vec::new(),
        answers: [(
            "5BAA6".to_owned(),
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:7".to_owned(),
        )]
        .into(),
        fail: false,
    };
    assert_eq!(check.run(&mut source).unwrap(), [(a, 7), (b, 7)]);
    assert_eq!(source.asked, ["5BAA6"]);
    source.fail = true;
    assert!(matches!(
        check.run(&mut source),
        Err(BreachError::Source("offline"))
    ));
}

#[test]
fn generated_passwords_have_every_chosen_kind() {
    let all = GeneratorSettings {
        length: 4,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
    };
    for _ in 0..200 {
        let password = generate_password(&all).unwrap();
        assert_eq!(password.len(), 4);
        assert!(password.chars().any(|c| c.is_ascii_uppercase()));
        assert!(password.chars().any(|c| c.is_ascii_lowercase()));
        assert!(password.chars().any(|c| c.is_ascii_digit()));
        assert!(password.chars().any(|c| c.is_ascii_punctuation()));
    }
    // Longer than the number of kinds, where one attempt often lacks one.
    let longer = GeneratorSettings { length: 5, ..all };
    for _ in 0..200 {
        let password = generate_password(&longer).unwrap();
        assert!(password.chars().any(|c| c.is_ascii_digit()));
        assert!(password.chars().any(|c| c.is_ascii_uppercase()));
    }
    // Impossible to satisfy, and no kind at all.
    let short = GeneratorSettings { length: 1, ..all };
    assert_eq!(generate_password(&short).unwrap().len(), 1);
    let none = GeneratorSettings {
        length: 32,
        uppercase: false,
        lowercase: false,
        numbers: false,
        symbols: false,
    };
    assert_eq!(generate_password(&none).unwrap().len(), 32);
    let usual = generate_password(&GeneratorSettings::default()).unwrap();
    assert_eq!(usual.len(), 16);
    assert!(usual.chars().all(|c| c.is_ascii_alphabetic()));
}

#[test]
fn the_page_asked_is_the_https_root_of_the_host() {
    for (url, page) in [
        ("example.com/login", Some("https://example.com/")),
        ("//example.com", Some("https://example.com/")),
        ("http://Example.com:8080/x?q", Some("https://example.com/")),
        // Plain only for the local network, where there is often nothing else.
        ("http://127.0.0.1:8080/x?q", Some("http://127.0.0.1:8080/")),
        (
            "http://user:pw@192.168.1.1/admin",
            Some("http://192.168.1.1/"),
        ),
        ("http://nas.local/", Some("http://nas.local/")),
        ("http://[::1]:81/", Some("http://[::1]:81/")),
        ("http://[fd00::1]/", Some("http://[fd00::1]/")),
        ("http://8.8.8.8:8080/", Some("https://8.8.8.8/")),
        ("127.0.0.1:8080", Some("https://127.0.0.1:8080/")),
        (
            "https://example.com:8443/x",
            Some("https://example.com:8443/"),
        ),
        ("https://user:pw@example.com/", Some("https://example.com/")),
        ("ftp://example.com/", None),
        ("androidapp://com.example", None),
        ("", None),
    ] {
        assert_eq!(site_page(url).as_deref(), page, "{url}");
    }
    assert_eq!(
        icon_name("https://Example.com:8443/x").as_deref(),
        Some("example.com")
    );
}

#[test]
fn declared_icons_come_largest_first() {
    let html = r#"<!DOCTYPE html><html><HEAD>
        <!-- <link rel="icon" href="/comment.png"> -->
        <script>document.write('<link rel="icon" href="/script.png">')</script>
        <link rel="stylesheet" href="/style.css">
        <link rel="icon" sizes="16x16" href="/small.png">
        <link rel=icon href=plain.png>
        <link href='/big.png?a=1&amp;b=2' sizes="32x32 180x180" rel="Apple-Touch-Icon">
        <link rel="shortcut  icon" href="//cdn.example.net/s.ico"/>
        <link rel="icon" href="data:image/png;base64,AAAA">
        <link rel="icon" href="javascript:alert(1)">
        </head><body><link rel="icon" href="/body.png"></body>"#;
    assert_eq!(
        icon_candidates(html, "https://example.com/a/b"),
        [
            "https://example.com/big.png?a=1&b=2",
            "https://example.com/a/plain.png",
            "https://cdn.example.net/s.ico",
            "https://example.com/small.png",
            "https://example.com/favicon.ico",
        ]
    );
    // Ways of writing a tag, on which Python's html.parser agrees.
    for (html, icon) in [
        ("<link rel=icon href=c.ico>", "a/c.ico"),
        ("<LINK\nREL = 'Shortcut  Icon'\nhref = \"/x.png\" />", "x.png"),
        ("<link / crossorigin rel=icon title='<b>' href='/x>y.png'/>", "x%3Ey.png"),
        ("<link rel=icon href=\"i&quot;&#x2F;j.png\">", "a/i%22/j.png"),
        ("< <3 é </ head><br/><link rel=icon href=/x.png>", "x.png"),
        ("<!-- <link rel=icon href=/no.png> --><link rel=icon href=/x.png>", "x.png"),
        ("<Script a='>'>'<link rel=icon href=/no.png>'</SCRIPT><link href=/x.png rel=icon>", "x.png"),
        ("<style></style><link sizes='16x16 48X64' rel=icon href=/x.png><link rel=icon href=/y.png>", "x.png"),
        // The first of two attributes counts, as in a browser.
        ("<link rel=icon href=/x.png href=/y.png>", "x.png"),
    ] {
        let found = icon_candidates(html, "https://example.com/a/b");
        assert_eq!(found[0], format!("https://example.com/{icon}"), "{html}");
    }
    for html in [
        "</head><link rel=icon href=/x.png>",
        "<body><link rel=icon href=/x.png>",
    ] {
        let found = icon_candidates(html, "https://example.com/a/b");
        assert_eq!(found, ["https://example.com/favicon.ico"], "{html}");
    }
    // Broken pages end the search and nothing else.
    for html in [
        "<",
        "<!--",
        "<link rel=\"icon",
        "<link rel=icon href=",
        "<é <link é='",
        "<script>",
    ] {
        assert!(!icon_candidates(html, "https://example.com/").is_empty());
    }
}

fn picture(width: u32, height: u32, format: ImageFormat) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    let image = RgbaImage::from_pixel(width, height, image::Rgba([10, 20, 30, 255]));
    let image = image::DynamicImage::ImageRgba8(image);
    let image = match format {
        ImageFormat::Jpeg => image::DynamicImage::ImageRgb8(image.into_rgb8()),
        _ => image,
    };
    image.write_to(&mut out, format).unwrap();
    out.into_inner()
}

fn size(png: &[u8]) -> (u32, u32) {
    let image = image::load_from_memory_with_format(png, ImageFormat::Png).unwrap();
    (image.width(), image.height())
}

#[test]
fn images_become_small_pngs() {
    for format in [
        ImageFormat::Png,
        ImageFormat::Ico,
        ImageFormat::Gif,
        ImageFormat::Jpeg,
        ImageFormat::Bmp,
        ImageFormat::WebP,
    ] {
        let png = normalize_icon(&picture(32, 32, format)).unwrap();
        assert_eq!(size(&png), (32, 32), "{format:?}");
    }
    assert_eq!(
        size(&normalize_icon(&picture(512, 256, ImageFormat::Png)).unwrap()),
        (128, 64)
    );
    assert_eq!(
        size(&normalize_icon(&picture(2000, 1, ImageFormat::Png)).unwrap()),
        (128, 1)
    );
    assert_eq!(
        size(&normalize_icon(&picture(300, 200, ImageFormat::Png)).unwrap()),
        (128, 85)
    );
    assert!(normalize_icon(&picture(5000, 1, ImageFormat::Png)).is_none());
    let mut long = picture(32, 32, ImageFormat::Png);
    long.resize(MAX_ICON_BYTES + 1, 0);
    assert!(normalize_icon(&long).is_none());
    assert!(normalize_icon(b"<svg xmlns='http://www.w3.org/2000/svg'/>").is_none());
    assert!(normalize_icon(b"<html>not found</html>").is_none());
    assert!(normalize_icon(&vec![0; MAX_ICON_BYTES + 1]).is_none());
}

#[derive(Default)]
struct Web {
    pages: BTreeMap<String, (u16, Vec<u8>)>,
    asked: Vec<String>,
}

impl IconFetcher for Web {
    fn get(&mut self, url: &str, _limit: usize) -> Option<Fetched> {
        self.asked.push(url.to_owned());
        let (status, body) = self.pages.get(url)?.clone();
        Some(Fetched {
            url: url.to_owned(),
            status,
            body,
        })
    }
}

#[test]
fn the_first_candidate_that_is_an_image_wins() {
    let mut web = Web::default();
    web.pages.insert(
        "https://example.com/".into(),
        (
            200,
            br#"<link rel="icon" href="/missing.png"><link rel="icon" href="/text.png">"#.to_vec(),
        ),
    );
    web.pages.insert(
        "https://example.com/missing.png".into(),
        (404, picture(8, 8, ImageFormat::Png)),
    );
    web.pages
        .insert("https://example.com/text.png".into(), (200, b"no".to_vec()));
    web.pages.insert(
        "https://example.com/favicon.ico".into(),
        (200, picture(16, 16, ImageFormat::Ico)),
    );
    let icon = fetch_icon("http://example.com/login", &mut web).unwrap();
    assert_eq!(size(&icon), (16, 16));
    assert!(web
        .asked
        .iter()
        .all(|url| url.starts_with("https://example.com/")));

    // No page at all: the root icon is still tried.
    let mut bare = Web::default();
    assert!(fetch_icon("example.org", &mut bare).is_none());
    assert_eq!(
        bare.asked,
        ["https://example.org/", "https://example.org/favicon.ico"]
    );
    assert!(fetch_icon("cmd://x", &mut bare).is_none());
}
