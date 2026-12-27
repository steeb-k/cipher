// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/sleep_lock.py`: lock every open safe before the system suspends,
//! and keep the fingerprint reader out of the way of it. Also the screen saver,
//! which Python leaves to GTK: GTK 4.24 only hears of a screen lock from the
//! desktop portal, so outside a sandbox nothing locked.
//!
//! The inactivity timer runs on a clock that stands still while the machine is
//! suspended, and locking with the screen depends on something else locking it,
//! so logind's `PrepareForSleep` is watched for. One delay inhibitor gives the
//! saves, and the release of the reader, the time they need. It is held while
//! locking on suspend is wanted or the reader is claimed, and never blocks.

use std::cell::{Cell, RefCell};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use adw::prelude::*;
use gtk::{gio, glib};

use crate::widgets::window::Window;
use crate::{config_manager, fingerprint};

const LOGIN1_BUS: &str = "org.freedesktop.login1";
const LOGIN1_PATH: &str = "/org/freedesktop/login1";
const LOGIN1_MANAGER: &str = "org.freedesktop.login1.Manager";
const DBUS_TIMEOUT: i32 = 2000;
/// GNOME and most others: the name, its object and its interface.
const SCREEN_SAVERS: [(&str, &str); 2] = [
    ("org.gnome.ScreenSaver", "/org/gnome/ScreenSaver"),
    (
        "org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver",
    ),
];
/// Stays under logind's `InhibitDelayMaxSec`, five seconds by default, past
/// which the machine suspends regardless.
const SAVE_WAIT: Duration = Duration::from_secs(4);
const POLL: Duration = Duration::from_millis(50);

thread_local! {
    static CONNECTION: RefCell<Option<gio::DBusConnection>> = const { RefCell::new(None) };
    static SUBSCRIPTION: RefCell<Option<gio::SignalSubscription>> = const { RefCell::new(None) };
    static INHIBITOR: RefCell<Option<OwnedFd>> = const { RefCell::new(None) };
    static TAKING: Cell<bool> = const { Cell::new(false) };
    static SUSPENDING: Cell<bool> = const { Cell::new(false) };
    static SUSPENDS: Cell<u64> = const { Cell::new(0) };
    static LOCKS: Cell<u64> = const { Cell::new(0) };
    static STARTED: Cell<bool> = const { Cell::new(false) };
    static SCREEN_LOCKED: Cell<bool> = const { Cell::new(false) };
    static SCREEN_SUBSCRIPTIONS: RefCell<Vec<gio::SignalSubscription>> =
        const { RefCell::new(Vec::new()) };
}

/// Whether the machine is on its way down.
pub fn is_suspending() -> bool {
    SUSPENDING.get()
}

/// How often every safe was to be locked, for a suspend or a locked screen: to
/// tell that it happened while one was being opened.
pub fn locks() -> u64 {
    LOCKS.get()
}

/// Whether a screen saver said that the screen is locked.
pub fn is_screen_locked() -> bool {
    SCREEN_LOCKED.get()
}

/// The screen savers are on the session bus.
fn watch_screen_savers() {
    let Some(connection) = gio::Application::default().and_then(|app| app.dbus_connection()) else {
        return;
    };
    let subscriptions = SCREEN_SAVERS
        .map(|(name, path)| {
            connection.subscribe_to_signal(
                Some(name),
                Some(name),
                Some("ActiveChanged"),
                Some(path),
                None,
                gio::DBusSignalFlags::NONE,
                |signal| {
                    if let Some((active,)) = signal.parameters.get::<(bool,)>() {
                        on_screen_saver(active);
                    }
                },
            )
        })
        .into();
    SCREEN_SUBSCRIPTIONS.set(subscriptions);
}

/// Also called for what GTK hears from the desktop portal.
pub(crate) fn on_screen_saver(active: bool) {
    SCREEN_LOCKED.set(active);
    if active && config_manager::get_lock_on_session_lock() {
        LOCKS.set(LOCKS.get() + 1);
        for window in windows() {
            if let Some(database) = window.unlocked_database() {
                if database.is_live() {
                    database.lock_for_inactivity();
                }
            }
        }
    }
    fingerprint::kick();
}

/// Watch for suspend. Without logind nothing happens: a safe that does not lock
/// on suspend is a great deal better than one that will not open.
pub fn start() {
    if STARTED.replace(true) {
        return;
    }
    watch_screen_savers();
    glib::spawn_future_local(async {
        let connection = match crate::dbus::system().await {
            Ok(connection) => connection,
            Err(err) => {
                log::warn!("Could not watch for suspend: {err}");
                return;
            }
        };
        if !STARTED.get() {
            return;
        }
        // Only the owner of logind's name is listened to.
        let subscription = connection.subscribe_to_signal(
            Some(LOGIN1_BUS),
            Some(LOGIN1_MANAGER),
            Some("PrepareForSleep"),
            Some(LOGIN1_PATH),
            None,
            gio::DBusSignalFlags::NONE,
            |signal| {
                if let Some((going,)) = signal.parameters.get::<(bool,)>() {
                    on_prepare_for_sleep(going);
                }
            },
        );
        SUBSCRIPTION.set(Some(subscription));
        CONNECTION.set(Some(connection));
        sync_inhibitor();
    });
}

/// Stop watching. Synchronous, for the shutdown of the application.
pub fn stop() {
    STARTED.set(false);
    SUBSCRIPTION.set(None);
    SCREEN_SUBSCRIPTIONS.take();
    SCREEN_LOCKED.set(false);
    CONNECTION.set(None);
    INHIBITOR.set(None);
    SUSPENDING.set(false);
}

/// Whether logind is being held up at this moment.
pub fn is_inhibiting() -> bool {
    INHIBITOR.with_borrow(Option::is_some)
}

fn wanted() -> bool {
    config_manager::get_lock_on_suspend() || fingerprint::is_in_use()
}

/// Hold the inhibitor while there is a reason to, and not otherwise. While
/// suspending it is left to what is waiting for the saves.
pub fn sync_inhibitor() {
    if SUSPENDING.get() {
        return;
    }
    if !wanted() {
        INHIBITOR.set(None);
        return;
    }
    let Some(connection) = CONNECTION.with_borrow(Clone::clone) else {
        return;
    };
    if is_inhibiting() || TAKING.replace(true) {
        return;
    }
    glib::spawn_future_local(async move {
        // Delay, never block.
        let what = ("sleep", "Cipher", "Locking the open safe", "delay").to_variant();
        let reply = connection
            .call_with_unix_fd_list_future(
                Some(LOGIN1_BUS),
                LOGIN1_PATH,
                LOGIN1_MANAGER,
                "Inhibit",
                Some(&what),
                Some(glib::VariantTy::new("(h)").expect("a type")),
                gio::DBusCallFlags::NONE,
                DBUS_TIMEOUT,
                None::<&gio::UnixFDList>,
            )
            .await;
        TAKING.set(false);
        let fd = match reply {
            Ok((reply, Some(fds))) => reply
                .try_child_value(0)
                .and_then(|handle| handle.get::<glib::variant::Handle>())
                .and_then(|handle| fds.get(handle.0).ok()),
            Ok(_) => None,
            Err(err) => {
                // The safes still lock; only their saves then race the suspend.
                log::debug!("Could not take the sleep inhibitor: {err}");
                None
            }
        };
        // Dropped, and so closed, if it came too late.
        if !SUSPENDING.get() && wanted() && STARTED.get() {
            INHIBITOR.set(fd);
        }
    });
}

fn windows() -> Vec<Window> {
    gio::Application::default()
        .and_downcast::<adw::Application>()
        .map(|app| crate::application::windows(&app))
        .unwrap_or_default()
}

fn on_prepare_for_sleep(going: bool) {
    SUSPENDING.set(going);
    if !going {
        sync_inhibitor();
        fingerprint::kick();
        return;
    }
    SUSPENDS.set(SUSPENDS.get() + 1);
    if config_manager::get_lock_on_suspend() {
        LOCKS.set(LOCKS.get() + 1);
        let mut locked = 0;
        for window in windows() {
            if let Some(safe) = window.unlocked_safe().filter(|safe| !safe.is_locked()) {
                safe.lock();
                locked += 1;
            }
        }
        if locked > 0 {
            log::info!("Locked {locked} safe(s) before suspend");
        }
    }
    // Not wanted anymore while suspending.
    fingerprint::sync();

    let suspend = SUSPENDS.get();
    let deadline = Instant::now() + SAVE_WAIT;
    glib::spawn_future_local(async move {
        let pending = || {
            fingerprint::is_in_use()
                || windows().iter().any(|window| {
                    window
                        .unlocked_safe()
                        .and_then(|safe| safe.session())
                        .is_some_and(|session| session.is_busy())
                })
        };
        while pending() && Instant::now() < deadline {
            glib::timeout_future(POLL).await;
        }
        if pending() {
            log::warn!("Suspending with a save still unfinished");
        }
        // Not if the machine has been back since.
        if SUSPENDING.get() && SUSPENDS.get() == suspend {
            INHIBITOR.set(None);
        }
    });
}
