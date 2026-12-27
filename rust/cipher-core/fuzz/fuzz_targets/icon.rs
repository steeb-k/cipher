// SPDX-License-Identifier: GPL-3.0-only
//! A site's answers for its icon: the page and the image.
#![no_main]

use cipher_core::{icon_candidates, normalize_icon, site_page, ICON_SIZE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(png) = normalize_icon(data) {
        assert!(png.starts_with(b"\x89PNG"));
        // The width and height in the header of the PNG.
        for at in [16, 20] {
            let side = u32::from_be_bytes(png[at..at + 4].try_into().unwrap());
            assert!((1..=ICON_SIZE).contains(&side));
        }
    }
    let text = String::from_utf8_lossy(data);
    for url in icon_candidates(&text, "https://example.com/a/") {
        assert!(url.starts_with("http"));
    }
    let _ = site_page(&text);
});
