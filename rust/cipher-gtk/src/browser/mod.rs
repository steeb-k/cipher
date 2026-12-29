// SPDX-License-Identifier: GPL-3.0-only
//! Browser integration around `cipher_core::browser`: the socket server, what
//! it asks of the application, and the registration with browsers. Mirrors
//! `gsecrets/browser/`.

pub mod host;
pub mod naming;
pub mod native_host;
pub mod server;
pub mod service;
