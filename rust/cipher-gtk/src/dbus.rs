// SPDX-License-Identifier: GPL-3.0-only
//! The buses. Where the system bus is comes from `DBUS_SYSTEM_BUS_ADDRESS`, as
//! everything that uses GIO has it.

use gtk::{gio, glib};

/// The system bus. In a test session only the private bus that stands in for it
/// will do: better no connection than the real logind and fprintd.
pub async fn system() -> Result<gio::DBusConnection, glib::Error> {
    if std::env::var_os("CIPHER_HEADLESS").is_some() {
        let system = std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS");
        if system.is_none() || system != std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
            return Err(glib::Error::new(
                gio::IOErrorEnum::PermissionDenied,
                "a test session without a private system bus",
            ));
        }
    }
    gio::bus_get_future(gio::BusType::System).await
}
