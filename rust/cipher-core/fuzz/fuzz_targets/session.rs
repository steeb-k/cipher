// SPDX-License-Identifier: GPL-3.0-only
//! Two sessions on one storage that fails, and other programs that write,
//! damage and remove the file. The model and what has to hold are in
//! `tests/session_model/mod.rs`; every two bytes are one step.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/session_model/mod.rs"]
mod session_model;

fuzz_target!(|data: &[u8]| session_model::run(data));
