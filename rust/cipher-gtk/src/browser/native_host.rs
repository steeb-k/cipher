// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/browser/native_host.py`: the manifests that tell a browser which
//! program to start for the extension, written while browser integration is on.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const HOST_NAME: &str = "io.github.steeb_k.cipher_bridge";
pub const EXTENSION_ID: &str = "cipher-bridge@steeb-k.github.io";
/// Derived from the key in Cipher Bridge's Chromium manifest.
pub const CHROMIUM_ORIGIN: &str = "chrome-extension://lgagepfankgfhilohiffgajjgckgleih/";
pub const PROXY_NAME: &str = "cipher-proxy";

/// A directory a browser reads host manifests from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub directory: PathBuf,
    /// The browser allows a host by origin, as Chromium does.
    pub chromium: bool,
    /// Create the directory even if the browser's own is not there.
    pub create: bool,
}

/// Where a registration goes and what it names.
#[derive(Clone, Debug)]
pub struct Installation {
    pub targets: Vec<Target>,
    pub proxy: PathBuf,
    pub flatpak_id: Option<String>,
}

pub fn default_targets(home: &Path) -> Vec<Target> {
    let target = |directory: PathBuf, chromium, create| Target {
        directory,
        chromium,
        create,
    };
    // Spelled out: inside a Flatpak the config directory is the sandbox's own.
    let config = home.join(".config");
    let mut targets = vec![
        target(home.join(".mozilla/native-messaging-hosts"), false, true),
        target(home.join(".librewolf/native-messaging-hosts"), false, false),
    ];
    targets.extend(
        [
            "chromium",
            "google-chrome",
            "BraveSoftware/Brave-Browser",
            "vivaldi",
            "microsoft-edge",
        ]
        .map(|browser| {
            target(
                config.join(browser).join("NativeMessagingHosts"),
                true,
                false,
            )
        }),
    );
    targets
}

fn manifest_path(target: &Target) -> PathBuf {
    target.directory.join(format!("{HOST_NAME}.json"))
}

fn launcher_path(target: &Target) -> PathBuf {
    target.directory.join(format!("{HOST_NAME}.sh"))
}

/// Byte for byte what `json.dumps(..., indent=4)` makes, so that the two
/// applications do not take turns rewriting it.
fn manifest(program: &Path, chromium: bool) -> String {
    let (allowed, by) = if chromium {
        ("allowed_origins", CHROMIUM_ORIGIN)
    } else {
        ("allowed_extensions", EXTENSION_ID)
    };
    let path = json_string(&program.to_string_lossy());
    format!(
        r#"{{
    "name": "{HOST_NAME}",
    "description": "Cipher Bridge native messaging host",
    "path": {path},
    "type": "stdio",
    "{allowed}": [
        "{by}"
    ]
}}
"#
    )
}

/// A JSON string in ASCII, as Python writes them.
fn json_string(text: &str) -> String {
    let mut out = String::new();
    for c in serde_json::Value::from(text).to_string().chars() {
        if c.is_ascii() && c != '\u{7f}' {
            out.push(c);
        } else {
            let mut units = [0; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Starts the proxy inside the sandbox, which the browser cannot see into.
fn launcher(flatpak_id: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # Written by Cipher while browser integration is on. Starts the native\n\
         # messaging host inside Cipher's Flatpak sandbox, where it can reach the\n\
         # running application.\n\
         exec flatpak run --command={PROXY_NAME} {flatpak_id} \"$@\"\n"
    )
}

fn write_if_changed(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    if !fs::read_to_string(path).is_ok_and(|old| old == content) {
        fs::write(path, content)?;
    }
    if fs::metadata(path)?.permissions().mode() & 0o777 != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn usable(target: &Target) -> io::Result<bool> {
    if target.directory.is_dir() {
        return Ok(true);
    }
    if !target.create && !target.directory.parent().is_some_and(Path::is_dir) {
        return Ok(false);
    }
    fs::create_dir_all(&target.directory)?;
    Ok(true)
}

impl Installation {
    /// Write the manifest for each browser; returns those written. A browser
    /// that cannot be registered is logged and skipped.
    pub fn register(&self) -> Vec<PathBuf> {
        let mut written = Vec::new();
        for target in &self.targets {
            let result = usable(target).and_then(|usable| {
                if !usable {
                    return Ok(false);
                }
                let program = match &self.flatpak_id {
                    Some(id) => {
                        let path = launcher_path(target);
                        write_if_changed(&path, &launcher(id), 0o755)?;
                        path
                    }
                    None => self.proxy.clone(),
                };
                let content = manifest(&program, target.chromium);
                write_if_changed(&manifest_path(target), &content, 0o644)?;
                Ok(true)
            });
            match result {
                Ok(true) => written.push(manifest_path(target)),
                Ok(false) => {}
                Err(error) => log::warn!(
                    "Could not register the browser host in {}: {error}",
                    target.directory.display()
                ),
            }
        }
        written
    }

    /// Remove what [`register`](Self::register) would have written. A manifest
    /// that names another program belongs to another copy of Cipher and stays.
    pub fn unregister(&self) {
        for target in &self.targets {
            let program = match &self.flatpak_id {
                Some(_) => launcher_path(target),
                None => self.proxy.clone(),
            };
            let path = manifest_path(target);
            let ours = fs::read_to_string(&path)
                .ok()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                .is_some_and(|found| {
                    found.get("path").and_then(|p| p.as_str())
                        == Some(program.to_string_lossy().as_ref())
                });
            if !ours {
                continue;
            }
            let removed = fs::remove_file(&path).and_then(|()| {
                if self.flatpak_id.is_some() {
                    fs::remove_file(launcher_path(target))
                } else {
                    Ok(())
                }
            });
            if let Err(error) = removed {
                if error.kind() != io::ErrorKind::NotFound {
                    log::warn!(
                        "Could not remove the browser host from {}: {error}",
                        target.directory.display()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn finish_args(manifest: &str) -> Vec<String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../flatpak")
            .join(manifest);
        let found: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        found["finish-args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap().to_owned())
            .collect()
    }

    /// The release manifest lets the sandbox write where this module registers,
    /// as the Python application's does, and grants nothing else beyond what
    /// the development one does.
    #[test]
    fn the_release_flatpak_can_register_and_no_more() {
        let devel = finish_args("io.github.steeb_k.Cipher.Devel.rust.json");
        let release = finish_args("io.github.steeb_k.Cipher.rust.json");
        let python = finish_args("io.github.steeb_k.Cipher.json");
        let mut registering: Vec<String> = default_targets(Path::new("~"))
            .iter()
            .map(|target| format!("--filesystem={}:create", target.directory.display()))
            .collect();
        registering.sort();
        let filesystems = |args: &[String]| {
            let mut found: Vec<String> = args
                .iter()
                .filter(|arg| arg.starts_with("--filesystem="))
                .cloned()
                .collect();
            found.sort();
            found
        };
        assert_eq!(filesystems(&release), registering);
        assert_eq!(filesystems(&python), registering);
        assert_eq!(filesystems(&devel), Vec::<String>::new());
        let rest: Vec<String> = release
            .into_iter()
            .filter(|arg| !arg.starts_with("--filesystem="))
            .collect();
        assert_eq!(rest, devel);
    }
}
