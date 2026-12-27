// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/const.py.in`, filled in by `build.rs`.

pub const APP_ID: &str = env!("APP_ID");
pub const VERSION: &str = env!("CIPHER_VERSION");
pub const PROFILE: &str = env!("CIPHER_PROFILE");
pub const NAME: &str = "Cipher";
pub const GETTEXT_PACKAGE: &str = "secrets";
pub const LOCALEDIR: &str = env!("CIPHER_LOCALEDIR");
/// Where the schema is compiled: by `build.rs`, for running out of the build
/// tree, or under the prefix of an installed build.
pub const SCHEMA_DIR: &str = env!("CIPHER_SCHEMA_DIR");
pub const RESOURCE_BASE_PATH: &str = "/org/gnome/World/Secrets";

/// `const.IS_DEVEL`.
pub fn is_devel() -> bool {
    PROFILE == "Devel"
}

/// `const.NAME + const.SUFFIX`.
pub fn application_name() -> String {
    let suffix = if is_devel() { " (Devel)" } else { "" };
    format!("{NAME}{suffix}")
}
