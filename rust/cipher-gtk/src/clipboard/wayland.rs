// SPDX-License-Identifier: GPL-3.0-only
//! Offers a secret on a Wayland clipboard ourselves.
//!
//! GTK offers the hint for clipboard managers but does not answer when one asks
//! for its value, as `gdk_intern_mime_type` refuses a type without a slash.
//! KDE's Klipper compares the value, so it recorded every password. This shares
//! the connection of GTK, for only the client with the focus may copy.

use std::cell::RefCell;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use gdk_wayland::prelude::*;
use gtk::{gdk, glib};
use wayland_client::protocol::{
    wl_data_device, wl_data_device_manager, wl_data_offer, wl_data_source, wl_keyboard, wl_pointer,
    wl_registry, wl_seat, wl_touch,
};
use wayland_client::{
    delegate_noop, event_created_child, Connection, Dispatch, EventQueue, Proxy, QueueHandle, WEnum,
};
use zeroize::Zeroizing;

const HINT: &str = "x-kde-passwordManagerHint";
const TEXT: [&str; 2] = ["text/plain;charset=utf-8", "text/plain"];

type Secret = Arc<Zeroizing<String>>;

thread_local! {
    static CLIPBOARD: RefCell<Option<Clipboard>> = const { RefCell::new(None) };
}

struct Clipboard {
    queue: EventQueue<State>,
    state: State,
}

#[derive(Default)]
struct State {
    manager: Option<wl_data_device_manager::WlDataDeviceManager>,
    seat: Option<wl_seat::WlSeat>,
    keyboard: Option<wl_keyboard::WlKeyboard>,
    pointer: Option<wl_pointer::WlPointer>,
    touch: Option<wl_touch::WlTouch>,
    /// Which a compositor wants to see: of the last key, pressed or released,
    /// button pressed or touch. As GTK does, for a compositor refuses one that
    /// is older than that of the last copy.
    serial: Option<u32>,
    /// What we have on the clipboard.
    offered: Option<(wl_data_source::WlDataSource, wl_data_device::WlDataDevice)>,
    /// Whether the clipboard changed since we last asked.
    changed: bool,
}

impl State {
    fn withdraw(&mut self) {
        if let Some((source, device)) = self.offered.take() {
            source.destroy();
            if device.version() >= 2 {
                device.release();
            }
        }
    }
}

/// Follow the keys and buttons from here on.
pub fn start() {
    let Some(display) = gdk::Display::default().and_downcast::<gdk_wayland::WaylandDisplay>()
    else {
        return;
    };
    let Some(wl_display) = display.wl_display() else {
        return;
    };
    let Some(backend) = wl_display.backend().upgrade() else {
        return;
    };
    let connection = Connection::from_backend(backend);
    let mut queue = connection.new_event_queue();
    wl_display.get_registry(&queue.handle(), ());
    let mut state = State::default();
    // The second is for what the seat has.
    for _ in 0..2 {
        if let Err(err) = queue.roundtrip(&mut state) {
            log::warn!("No clipboard of our own: {err}");
            return;
        }
    }
    let fd = connection.as_fd().as_raw_fd();
    CLIPBOARD.set(Some(Clipboard { queue, state }));
    // GTK reads the events of all queues before anything is dispatched.
    glib_unix::unix_fd_add_local(fd, glib::IOCondition::IN, |_, _| {
        dispatch();
        glib::ControlFlow::Continue
    });
}

/// Whether something of ours is on the clipboard.
fn dispatch() -> bool {
    CLIPBOARD.with_borrow_mut(|clipboard| {
        let Some(Clipboard { queue, state }) = clipboard else {
            return false;
        };
        if let Err(err) = queue
            .dispatch_pending(state)
            .and_then(|_| Ok(queue.flush()?))
        {
            log::warn!("The clipboard: {err}");
        }
        state.offered.is_some()
    })
}

/// Whether the text is on the clipboard now. If not, GTK is to copy it.
pub fn copy(text: &str) -> bool {
    dispatch();
    let copied = CLIPBOARD.with_borrow_mut(|clipboard| {
        let Clipboard { queue, state } = clipboard.as_mut()?;
        let handle = queue.handle();
        let serial = state.serial?;
        let (manager, seat) = (state.manager.clone()?, state.seat.clone()?);

        let secret: Secret = Arc::new(Zeroizing::new(text.to_owned()));
        let source = manager.create_data_source(&handle, secret);
        for mime_type in TEXT {
            source.offer(mime_type.to_owned());
        }
        source.offer(HINT.to_owned());
        // Only for as long as it is needed: a device also hears of drags.
        let device = manager.get_data_device(&seat, &handle, ());
        queue.roundtrip(state).ok()?;

        let before = state.offered.replace((source.clone(), device.clone()));
        let first = before.is_none();
        state.changed = false;
        device.set_selection(Some(&source), serial);
        let answer = queue.roundtrip(state);
        // Only now, or the clipboard would be empty in between.
        if let Some(before) = before {
            let ours = state.offered.replace(before);
            state.withdraw();
            state.offered = ours;
        }
        // A compositor that refuses says so, or nothing at all.
        if answer.is_err() || !state.changed || state.offered.is_none() {
            state.withdraw();
            let _ = queue.flush();
            return None;
        }
        Some(first)
    });
    // With one still there its timer goes on.
    if copied == Some(true) {
        // Drawing may read events as well, and then nothing wakes us.
        glib::timeout_add_local(Duration::from_millis(100), || {
            if dispatch() {
                glib::ControlFlow::Continue
            } else {
                glib::ControlFlow::Break
            }
        });
    }
    copied.is_some()
}

/// Empty the clipboard if it still holds what we put there.
pub fn clear() {
    dispatch();
    CLIPBOARD.with_borrow_mut(|clipboard| {
        if let Some(Clipboard { queue, state }) = clipboard {
            state.withdraw();
            let _ = queue.flush();
        }
    });
}

/// Another program asks. It may be slow, or us.
fn send(value: Secret, hint: bool, fd: OwnedFd) {
    std::thread::spawn(move || {
        let value = if hint { "secret" } else { value.as_str() };
        if let Err(err) = std::fs::File::from(fd).write_all(value.as_bytes()) {
            log::debug!("Not pasted: {err}");
        }
    });
}

impl Dispatch<wl_registry::WlRegistry, ()> for State {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        else {
            return;
        };
        if interface == "wl_seat" && state.seat.is_none() {
            state.seat = Some(registry.bind(name, version.min(5), handle, ()));
        } else if interface == "wl_data_device_manager" && state.manager.is_none() {
            state.manager = Some(registry.bind(name, version.min(3), handle, ()));
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for State {
    fn event(
        state: &mut Self,
        seat: &wl_seat::WlSeat,
        event: wl_seat::Event,
        _: &(),
        _: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(has),
        } = event
        else {
            return;
        };
        if !has.contains(wl_seat::Capability::Keyboard) {
            state.keyboard = None;
        } else if state.keyboard.is_none() {
            state.keyboard = Some(seat.get_keyboard(handle, ()));
        }
        if !has.contains(wl_seat::Capability::Pointer) {
            state.pointer = None;
        } else if state.pointer.is_none() {
            state.pointer = Some(seat.get_pointer(handle, ()));
        }
        if !has.contains(wl_seat::Capability::Touch) {
            state.touch = None;
        } else if state.touch.is_none() {
            state.touch = Some(seat.get_touch(handle, ()));
        }
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for State {
    fn event(
        state: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        event: wl_keyboard::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_keyboard::Event::Key { serial, .. } = event {
            state.serial = Some(serial);
        }
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for State {
    fn event(
        state: &mut Self,
        _: &wl_pointer::WlPointer,
        event: wl_pointer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_pointer::Event::Button {
            serial,
            state: WEnum::Value(wl_pointer::ButtonState::Pressed),
            ..
        } = event
        {
            state.serial = Some(serial);
        }
    }
}

impl Dispatch<wl_touch::WlTouch, ()> for State {
    fn event(
        state: &mut Self,
        _: &wl_touch::WlTouch,
        event: wl_touch::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_touch::Event::Down { serial, .. } = event {
            state.serial = Some(serial);
        }
    }
}

impl Dispatch<wl_data_source::WlDataSource, Secret> for State {
    fn event(
        state: &mut Self,
        source: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        secret: &Secret,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_data_source::Event::Send { mime_type, fd } => {
                send(secret.clone(), mime_type == HINT, fd);
            }
            // Something else was copied.
            wl_data_source::Event::Cancelled
                if state
                    .offered
                    .as_ref()
                    .is_some_and(|(ours, _)| ours == source) =>
            {
                state.withdraw();
            }
            _ => (),
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for State {
    fn event(
        state: &mut Self,
        _: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        // The offer of a drag is left alone: to destroy it may end the drag,
        // which is GTK's.
        if let wl_data_device::Event::Selection { id: Some(offer) } = event {
            state.changed = true;
            offer.destroy();
        }
    }

    event_created_child!(State, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

delegate_noop!(State: ignore wl_data_device_manager::WlDataDeviceManager);
delegate_noop!(State: ignore wl_data_offer::WlDataOffer);
