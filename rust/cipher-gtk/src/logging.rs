// SPDX-License-Identifier: GPL-3.0-only
//! `logging.basicConfig` as `do_handle_local_options` calls it.

use gtk::glib;
use log::{Level, LevelFilter, Metadata, Record};

struct Logger;

static LOGGER: Logger = Logger;

impl log::Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let time = glib::DateTime::now_local()
            .and_then(|now| now.format("%d-%m-%y %H:%M:%S"))
            .map(String::from)
            .unwrap_or_default();
        let level = match record.level() {
            Level::Warn => "WARNING",
            level => level.as_str(),
        };
        eprintln!("{time} | {level} | {}", record.args());
    }

    fn flush(&self) {}
}

pub fn init(debug: bool) {
    // Fails only when a logger is already installed, which is this one.
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(if debug {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    });
}
