// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/fingerprint_verifier.py`: the fingerprint reader, through fprintd.
//!
//! fprintd gives the reader to one client at a time, and a claim belongs to the
//! D-Bus connection, that is, to the process. So there is one state here and one
//! task that brings it in line with what is wanted: the reader is claimed only
//! while the unlock page of the active window asks for it, and claiming and
//! releasing never overlap.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use gtk::{gio, glib};

use crate::unlock_database::UnlockDatabase;
use crate::widgets::window::{View, Window};

pub const BUS_NAME: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const MANAGER: &str = "net.reactivated.Fprint.Manager";
const DEVICE: &str = "net.reactivated.Fprint.Device";
/// For what fprintd answers from memory, after it has been started.
const QUERY_TIMEOUT: i32 = 5000;
/// Claiming opens the USB device, and starting arms it; neither is quick just
/// after a resume.
const DEVICE_TIMEOUT: i32 = 15000;

/// What the reader is held for.
struct Claim {
    path: String,
    owner: glib::WeakRef<UnlockDatabase>,
    /// Set while a verification is running and has yet to report. Results that
    /// arrive otherwise answer nothing: fprintd reports one that was
    /// interrupted as a wrong finger.
    verification: Option<gio::SignalSubscription>,
}

thread_local! {
    static CONNECTION: RefCell<Option<gio::DBusConnection>> = const { RefCell::new(None) };
    static WATCH: RefCell<Option<gio::WatcherId>> = const { RefCell::new(None) };
    static CLAIM: RefCell<Option<Claim>> = const { RefCell::new(None) };
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    /// A page the reader failed, left alone until something changes for it.
    static STALLED: RefCell<glib::WeakRef<UnlockDatabase>> = RefCell::default();
    static DEVICE_TIMEOUT_MS: Cell<i32> = const { Cell::new(DEVICE_TIMEOUT) };
}

/// For the tests of a reader that does not answer.
pub fn set_device_timeout(milliseconds: i32) {
    DEVICE_TIMEOUT_MS.set(milliseconds);
}

pub fn is_claimed() -> bool {
    CLAIM.with_borrow(Option::is_some)
}

/// The reader is claimed, or a call to claim it or to give it back is under
/// way. Until that is over fprintd may have the device open.
pub fn is_in_use() -> bool {
    RUNNING.get() || is_claimed()
}

/// A verification is running.
pub fn is_verifying() -> bool {
    CLAIM.with_borrow(|claim| claim.as_ref().is_some_and(|c| c.verification.is_some()))
}

/// The page that may have the reader now: the one of the active window.
fn target() -> Option<UnlockDatabase> {
    let app = gio::Application::default().and_downcast::<adw::Application>()?;
    let stalled = STALLED.with_borrow(glib::WeakRef::upgrade);
    crate::application::windows(&app)
        .iter()
        .filter(|window| window.view() == View::UnlockDatabase)
        .filter_map(Window::unlock_page)
        .find(|page| page.fingerprint_wanted() && stalled.as_ref() != Some(page))
}

/// Something changed for a page: try again where the reader failed before.
pub fn kick() {
    STALLED.with_borrow(|stalled| stalled.set(None));
    sync();
}

/// Bring the reader in line with whether it is wanted.
pub fn sync() {
    if RUNNING.replace(true) {
        return;
    }
    glib::spawn_future_local(async {
        reconcile().await;
        RUNNING.set(false);
        crate::sleep::sync_inhibitor();
    });
}

async fn reconcile() {
    loop {
        let wanted = target();
        let held = CLAIM.with_borrow(|claim| {
            claim
                .as_ref()
                .map(|c| (c.owner.upgrade(), c.verification.is_some()))
        });
        match (held, wanted) {
            (Some((owner, true)), Some(page)) if owner.as_ref() == Some(&page) => return,
            (Some((owner, _)), _) => {
                if let Some(page) = owner {
                    page.show_fingerprint_reader(false);
                }
                release().await;
            }
            (None, None) => return,
            (None, Some(page)) => {
                if let Err(err) = start(&page).await {
                    log::debug!("Could not use the fingerprint reader: {err}");
                    release().await;
                    STALLED.with_borrow(|stalled| stalled.set(Some(&page)));
                    page.on_fingerprint_unavailable();
                }
            }
        }
    }
}

async fn connection() -> Result<gio::DBusConnection, glib::Error> {
    if let Some(connection) = CONNECTION.with_borrow(Clone::clone) {
        return Ok(connection);
    }
    let connection = crate::dbus::system().await?;
    let watch = gio::bus_watch_name_on_connection(
        &connection,
        BUS_NAME,
        gio::BusNameWatcherFlags::NONE,
        |_, _, _| {},
        // With fprintd gone the claim is gone.
        |_, _| {
            if let Some(claim) = CLAIM.take() {
                log::debug!("fprintd went away");
                if let Some(page) = claim.owner.upgrade() {
                    page.show_fingerprint_reader(false);
                }
                crate::sleep::sync_inhibitor();
            }
        },
    );
    WATCH.set(Some(watch));
    CONNECTION.set(Some(connection.clone()));
    Ok(connection)
}

async fn call(
    connection: &gio::DBusConnection,
    path: &str,
    interface: &str,
    method: &str,
    parameters: Option<&glib::Variant>,
    reply: &str,
    timeout: i32,
) -> Result<glib::Variant, glib::Error> {
    connection
        .call_future(
            Some(BUS_NAME),
            path,
            interface,
            method,
            parameters,
            Some(glib::VariantTy::new(reply).expect("a type")),
            // fprintd is started on demand, and leaves when idle.
            gio::DBusCallFlags::NONE,
            timeout,
        )
        .await
}

async fn claim_device(connection: &gio::DBusConnection, path: &str) -> Result<(), glib::Error> {
    let user = ("",).to_variant();
    let claim = || {
        call(
            connection,
            path,
            DEVICE,
            "Claim",
            Some(&user),
            "()",
            DEVICE_TIMEOUT_MS.get(),
        )
    };
    let Err(err) = claim().await else {
        return Ok(());
    };
    let text = err.message();
    if err.matches(gio::IOErrorEnum::TimedOut) {
        // fprintd goes on and may well open the device for us after all.
        drop_claim(connection, path).await;
        return Err(err);
    }
    // One error name for two things. "Already claimed" is our own claim that
    // nobody released; "in use by another user" is not ours to take.
    if !text.contains("AlreadyInUse") || text.contains("another user") {
        return Err(err);
    }
    log::debug!("Device already claimed by this process; reclaiming");
    drop_claim(connection, path).await;
    claim().await.map(|_| ())
}

async fn drop_claim(connection: &gio::DBusConnection, path: &str) {
    let timeout = DEVICE_TIMEOUT_MS.get();
    if let Err(err) = call(connection, path, DEVICE, "Release", None, "()", timeout).await {
        log::debug!("Could not release the fingerprint device: {err}");
    }
}

/// Claim the reader for `page` and start a verification.
async fn start(page: &UnlockDatabase) -> Result<(), glib::Error> {
    let connection = connection().await?;
    let reply = call(
        &connection,
        MANAGER_PATH,
        MANAGER,
        "GetDefaultDevice",
        None,
        "(o)",
        QUERY_TIMEOUT,
    )
    .await?;
    let path = reply.child_value(0).str().unwrap_or_default().to_owned();
    claim_device(&connection, &path).await?;
    CLAIM.set(Some(Claim {
        path: path.clone(),
        owner: page.downgrade(),
        verification: None,
    }));
    crate::sleep::sync_inhibitor();
    // Looked at again: claiming takes a while.
    if target().as_ref() != Some(page) {
        return Ok(());
    }
    // Before the call, as a result may arrive ahead of its reply.
    let subscription = connection.subscribe_to_signal(
        Some(BUS_NAME),
        Some(DEVICE),
        Some("VerifyStatus"),
        Some(&path),
        None,
        gio::DBusSignalFlags::NONE,
        |signal| {
            if let Some((result, done)) = signal.parameters.get::<(String, bool)>() {
                on_status(&result, done);
            }
        },
    );
    CLAIM.with_borrow_mut(|claim| {
        if let Some(claim) = claim {
            claim.verification = Some(subscription);
        }
    });
    let finger = ("any",).to_variant();
    call(
        &connection,
        &path,
        DEVICE,
        "VerifyStart",
        Some(&finger),
        "()",
        DEVICE_TIMEOUT_MS.get(),
    )
    .await?;
    if is_verifying() {
        page.show_fingerprint_reader(true);
    }
    Ok(())
}

/// Stop what is running and give the reader back.
async fn release() {
    let Some(claim) = CLAIM.take() else {
        return;
    };
    let Some(connection) = CONNECTION.with_borrow(Clone::clone) else {
        return;
    };
    // Unsubscribed first: stopping reports a wrong finger.
    drop(claim.verification);
    let timeout = DEVICE_TIMEOUT_MS.get();
    // There may be nothing left to stop.
    if let Err(err) = call(
        &connection,
        &claim.path,
        DEVICE,
        "VerifyStop",
        None,
        "()",
        timeout,
    )
    .await
    {
        log::debug!("Could not stop verification: {err}");
    }
    drop_claim(&connection, &claim.path).await;
}

/// The retry results of fprintd.
const RETRIES: [&str; 4] = [
    "verify-retry-scan",
    "verify-swipe-too-short",
    "verify-finger-not-centered",
    "verify-remove-and-retry",
];

fn on_status(result: &str, done: bool) {
    let owner = CLAIM.with_borrow_mut(|claim| {
        let claim = claim.as_mut()?;
        claim.verification.as_ref()?;
        if done {
            claim.verification = None;
        }
        claim.owner.upgrade()
    });
    let Some(page) = owner else {
        return;
    };
    if !done {
        if RETRIES.contains(&result) {
            page.on_fingerprint_retry();
        }
        return;
    }
    match result {
        // The reader may still be on its way back from a page that is no longer
        // in front, or a screen that has been locked.
        "verify-match" if page.fingerprint_wanted() => page.on_fingerprint_match(),
        "verify-match" => log::debug!("A finger matched after it was asked for"),
        "verify-no-match" => page.on_fingerprint_no_match(),
        // Only a wrong finger is an attempt by the user. The rest, such as
        // verify-disconnected, means the device went away.
        _ => {
            log::debug!("Fingerprint verification ended with {result}");
            STALLED.with_borrow(|stalled| stalled.set(Some(&page)));
        }
    }
    sync();
}
