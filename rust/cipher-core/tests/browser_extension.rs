// SPDX-License-Identifier: GPL-3.0-only
//! The extension's own `client.js` and `keepass.js`, run in Node against the
//! handler. Ignored by default, since it needs Node and a checkout of the
//! extension, taken from `CIPHER_BRIDGE_DIR` or from beside this repository:
//!
//! `cargo test -p cipher-core --test browser_extension -- --ignored`

mod browser_support;
mod features_support;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use browser_support::{block_on, integration, Host};
use features_support::{entry, new_safe, root};

#[test]
#[ignore = "needs Node and the extension's sources"]
fn the_extension_works_with_the_handler() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let extension = std::env::var_os("CIPHER_BRIDGE_DIR").map_or_else(
        || {
            // The directory was renamed; either name is taken.
            let checkout = manifest.join("../../../cipher-browser");
            let renamed = checkout.join("cipher-bridge");
            if renamed.is_dir() {
                renamed
            } else {
                checkout.join("keepassxc-browser")
            }
        },
        PathBuf::from,
    );
    let mut safe = new_safe();
    let top = root(&safe);
    let id = entry(&mut safe, top, "Example", "alice", "https://example.com");
    safe.set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();
    let mut host = Host::new(safe);
    let integration = integration();
    let mut connection = integration.connect();

    let mut child = Command::new("node")
        .arg(manifest.join("tests/browser_extension.js"))
        .arg(extension)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut done = false;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        if line == r#"{"done":true}"# {
            done = true;
            break;
        }
        let reply = block_on(connection.handle(&mut host, line.as_bytes())).unwrap();
        input.write_all(&reply).unwrap();
        writeln!(input).unwrap();
    }
    assert!(child.wait().unwrap().success() && done);
    assert_eq!(host.locks, 1);
}
