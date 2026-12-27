// SPDX-License-Identifier: GPL-3.0-only
//! Steers `tests/fakes/services.py`, which plays fprintd, logind and the rest on
//! the private bus.

use std::process::{Child, Command};

use gtk::gio::prelude::*;
use gtk::{gio, glib};

use super::{spin, wait_until};

const NAME: &str = "io.github.cipher.Test";

pub struct Fakes {
    bus: gio::DBusConnection,
    child: Child,
}

impl Fakes {
    pub fn start() -> Self {
        let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).expect("no bus");
        let child = Command::new("python3")
            .arg("-I")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fakes/services.py"
            ))
            .spawn()
            .expect("cannot run python3");
        let fakes = Self { bus, child };
        wait_until("the fake services", || fakes.has_owner(NAME));
        fakes
    }

    pub fn has_owner(&self, name: &str) -> bool {
        self.bus
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                Some(&(name,).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                5000,
                gio::Cancellable::NONE,
            )
            .ok()
            .and_then(|reply| reply.get::<(bool,)>())
            .is_some_and(|(owned,)| owned)
    }

    fn call(&self, method: &str, parameters: Option<&glib::Variant>) -> glib::Variant {
        self.bus
            .call_sync(
                Some(NAME),
                "/Test",
                NAME,
                method,
                parameters,
                None,
                gio::DBusCallFlags::NONE,
                10000,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|err| panic!("{method}: {err}"))
    }

    pub fn serve(&self, service: &str) {
        self.call("Start", Some(&(service,).to_variant()));
        spin(100);
    }

    pub fn stop(&self, service: &str) {
        self.call("Stop", Some(&(service,).to_variant()));
        spin(100);
    }

    /// How `method` answers: ok, hang, die, denied, garbage and so on, with
    /// `-once` for one time only.
    pub fn mode(&self, method: &str, mode: &str) {
        self.call("Mode", Some(&(method, mode).to_variant()));
    }

    pub fn finger(&self, result: &str, done: bool) {
        self.call("Status", Some(&(result, done).to_variant()));
    }

    pub fn emit(&self, what: &str, value: bool) {
        self.call("Emit", Some(&(what, value).to_variant()));
    }

    pub fn calls(&self) -> Vec<String> {
        self.call("Calls", None)
            .child_value(0)
            .get()
            .expect("strings")
    }

    pub fn count(&self, call: &str) -> usize {
        self.calls()
            .iter()
            .filter(|c| c.split(' ').next() == Some(call))
            .count()
    }

    pub fn inhibitors(&self) -> u32 {
        self.call("Inhibitors", None)
            .child_value(0)
            .get()
            .expect("a number")
    }

    pub fn reset(&self) {
        self.call("Reset", None);
        spin(100);
    }
}

impl Drop for Fakes {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
