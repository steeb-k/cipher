// SPDX-License-Identifier: GPL-3.0-only
//! The main loop's side of browser integration: switching it on and off,
//! keeping the server told of the open safes and their state, and the
//! questions to the user.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use adw::prelude::*;
use cipher_core::browser::{PairingRequest, Signal};
use cipher_core::GeneratorSettings;
use gettextrs::gettext;
use gtk::{gio, glib};

use super::host::Frontend;
use super::native_host::{self, Installation};
use super::server::{self, Answer, Server};
use crate::config;
use crate::config_manager;
use crate::safe::{SafeHandle, SafeSession};
use crate::widgets::window::Window;

pub const PAIRING_DIALOG: &str = "browser-pairing";
/// How long a connection waits for the main loop to take up a lock.
const LOCK_WAIT: Duration = Duration::from_secs(2);

/// What the connection threads read.
#[derive(Default)]
struct State {
    safes: Vec<SafeHandle>,
    icon_color: String,
    generator: GeneratorSettings,
}

#[derive(Default)]
struct Shared(Mutex<State>);

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Running {
    server: Server,
    shared: Arc<Shared>,
    /// The unlocked safe that is served, as last told to the clients.
    served: RefCell<Option<SafeHandle>>,
}

thread_local! {
    static RUNNING: RefCell<Option<Running>> = const { RefCell::new(None) };
    static DIALOGS: RefCell<BTreeMap<u64, adw::AlertDialog>> =
        const { RefCell::new(BTreeMap::new()) };
    static WATCHED: RefCell<Vec<glib::WeakRef<SafeSession>>> = const { RefCell::new(Vec::new()) };
    /// Why the server is not running although the setting asks for it.
    static FAILURE: RefCell<Option<String>> = const { RefCell::new(None) };
    static INSTALLATION: RefCell<Option<Option<Installation>>> = const { RefCell::new(None) };
}

fn application() -> Option<adw::Application> {
    gio::Application::default().and_downcast()
}

fn flatpak_id() -> Option<String> {
    std::path::Path::new("/.flatpak-info")
        .exists()
        .then(|| std::env::var("FLATPAK_ID").unwrap_or_else(|_| config::APP_ID.to_owned()))
}

/// Where this installation registers itself. `None` for a development build,
/// whose socket the proxy does not look for, and in the test session.
fn default_installation() -> Option<Installation> {
    if config::is_devel() || std::env::var_os("CIPHER_HEADLESS").is_some() {
        return None;
    }
    let beside = std::env::current_exe()
        .ok()?
        .parent()?
        .join(native_host::PROXY_NAME);
    if !beside.exists() {
        log::warn!(
            "Not registering with browsers: {} is missing",
            beside.display()
        );
        return None;
    }
    Some(Installation {
        targets: native_host::default_targets(&glib::home_dir()),
        proxy: beside,
        flatpak_id: flatpak_id(),
    })
}

/// For tests, which register in scratch directories only.
pub fn set_installation(installation: Option<Installation>) {
    INSTALLATION.with(|i| i.replace(Some(installation)));
}

fn installation() -> Option<Installation> {
    INSTALLATION.with(|i| {
        i.borrow_mut()
            .get_or_insert_with(default_installation)
            .clone()
    })
}

/// Where the server listens while integration is on.
pub fn socket_path() -> PathBuf {
    server::socket_path(config::APP_ID, flatpak_id().as_deref())
}

pub fn is_running() -> bool {
    RUNNING.with(|r| r.borrow().is_some())
}

/// Why browsers are not served although the setting asks for it, to be shown.
pub fn failure() -> Option<String> {
    FAILURE.with_borrow(Clone::clone)
}

/// Follow the setting: at startup and whenever it changes.
pub fn apply_setting() {
    if config_manager::get_browser_integration() {
        start();
        if let Some(installation) = installation() {
            installation.register();
        }
    } else {
        stop();
        if let Some(installation) = installation() {
            installation.unregister();
        }
    }
}

fn start() {
    if is_running() {
        return;
    }
    let shared = Arc::new(Shared::default());
    let server = match Server::start(&socket_path(), config::VERSION, shared.clone()) {
        Ok(server) => server,
        Err(error) => {
            log::error!("Could not start the browser server: {error}");
            let message = if error.kind() == std::io::ErrorKind::AddrInUse {
                gettext(
                    "Another instance of Cipher is already serving browsers. Quit it, then switch this on again.",
                )
            } else {
                gettext("Browser integration could not be started. Switch this on to try again.")
            };
            FAILURE.set(Some(message));
            return;
        }
    };
    FAILURE.set(None);
    RUNNING.with(|r| {
        r.replace(Some(Running {
            server,
            shared,
            served: RefCell::default(),
        }))
    });
    settings_changed();
    refresh();
    // What is unlocked already is no news.
}

/// Cut every client off and stop listening.
pub fn stop() {
    FAILURE.set(None);
    let running = RUNNING.with(RefCell::take);
    drop(running);
    let dialogs = DIALOGS.with(RefCell::take);
    for dialog in dialogs.into_values() {
        dialog.force_close();
    }
}

/// The settings that browsers are told of or that serve them.
pub fn settings_changed() {
    RUNNING.with(|running| {
        let running = running.borrow();
        let Some(running) = running.as_ref() else {
            return;
        };
        let color = config_manager::get_icon_color().to_string();
        let changed = {
            let mut state = running.shared.state();
            state.generator = GeneratorSettings {
                length: config_manager::get_generator_length() as usize,
                uppercase: config_manager::get_generator_use_uppercase(),
                lowercase: config_manager::get_generator_use_lowercase(),
                numbers: config_manager::get_generator_use_numbers(),
                symbols: config_manager::get_generator_use_symbols(),
            };
            let changed = !state.icon_color.is_empty() && state.icon_color != color;
            state.icon_color.clone_from(&color);
            changed
        };
        if changed {
            running.server.broadcast(&Signal::IconColor(color));
        }
    });
}

fn open_safes(app: &adw::Application) -> Vec<SafeSession> {
    crate::application::windows(app)
        .iter()
        .filter_map(Window::unlocked_safe)
        .filter_map(|safe| safe.session())
        .collect()
}

/// Look at which safes there are and which one is served: the unlocked one in
/// the window used last, as KeePassXC serves the database it shows. Called
/// whenever that may have changed.
pub fn refresh() {
    if !is_running() {
        return;
    }
    let Some(app) = application() else {
        return;
    };
    let safes = open_safes(&app);
    for session in &safes {
        watch(session);
    }
    let served = safes
        .iter()
        .find(|session| !session.is_locked())
        .map(SafeSession::handle);
    RUNNING.with(|running| {
        let running = running.borrow();
        let Some(running) = running.as_ref() else {
            return;
        };
        running.shared.state().safes = safes.iter().map(SafeSession::handle).collect();
        let before = running.served.replace(served.clone());
        let signal = match (&before, &served) {
            (None, None) => return,
            (Some(before), Some(now)) if before.is(now) => return,
            // Also when it is another safe now: the extension then looks which
            // one that is, and whether it is paired with it.
            (_, Some(_)) => Signal::DatabaseUnlocked,
            (Some(_), None) => Signal::DatabaseLocked,
        };
        running.server.broadcast(&signal);
    });
}

fn watch(session: &SafeSession) {
    let new = WATCHED.with(|watched| {
        let mut watched = watched.borrow_mut();
        watched.retain(|weak| weak.upgrade().is_some());
        let new = !watched
            .iter()
            .any(|weak| weak.upgrade().as_ref() == Some(session));
        if new {
            watched.push(session.downgrade());
        }
        new
    });
    if new {
        session.connect_notify_local(Some("locked"), |_, _| refresh());
    }
}

/// Runs `job` on the main loop. Unlike `MainContext::invoke`, never on the
/// calling thread, which that does while no loop is running.
fn on_main_loop(job: impl FnOnce() + Send + 'static) {
    glib::timeout_add_once(Duration::ZERO, job);
}

/// The window that a safe is open in.
fn window_of(app: &adw::Application, handle: &SafeHandle) -> Option<Window> {
    crate::application::windows(app).into_iter().find(|window| {
        window
            .unlocked_safe()
            .and_then(|safe| safe.session())
            .is_some_and(|session| session.handle().is(handle))
    })
}

fn show_pairing(number: u64, safe: &SafeHandle, request: &PairingRequest, answer: Answer) {
    // Switched off or closed since it was asked for: dropping the answer says
    // no.
    let Some(window) = is_running()
        .then(application)
        .flatten()
        .and_then(|app| window_of(&app, safe))
    else {
        return;
    };
    let suggested = if request.suggested_name == "Browser" {
        gettext("Browser")
    } else {
        request.suggested_name.clone()
    };
    let entry = adw::EntryRow::builder().title(gettext("Name")).build();
    entry.set_text(&suggested);
    let list = gtk::ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    list.add_css_class("boxed-list");
    list.append(&entry);
    let dialog = adw::AlertDialog::new(
        Some(&gettext("Allow Browser Access?")),
        Some(&gettext(
            "A browser extension is asking to read passwords from this safe. Only allow this if you started the request yourself.",
        )),
    );
    dialog.set_widget_name(PAIRING_DIALOG);
    dialog.set_extra_child(Some(&list));
    dialog.add_response("deny", &gettext("Deny"));
    dialog.add_response("allow", &gettext("Allow"));
    dialog.set_response_appearance("allow", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("deny"));
    dialog.set_close_response("deny");

    // Taken by whichever comes first; dropped unused, it says no.
    let answer = Rc::new(RefCell::new(Some(answer)));
    let given = answer.clone();
    dialog.connect_response(None, move |_, response| {
        if let Some(answer) = given.borrow_mut().take() {
            let name = entry.text().trim().to_owned();
            answer.give((response == "allow" && !name.is_empty()).then_some(name));
        }
    });
    dialog.connect_closed(move |_| {
        // A button closes the dialog before it says which it was, so give
        // that a moment before taking the closing for an answer.
        let answer = answer.clone();
        glib::idle_add_local_once(move || drop(answer.borrow_mut().take()));
        DIALOGS.with(|d| d.borrow_mut().remove(&number));
    });
    DIALOGS.with(|d| d.borrow_mut().insert(number, dialog.clone()));
    // The request comes from another application.
    window.present();
    dialog.present(Some(&window));
}

impl Frontend for Shared {
    fn safes(&self) -> Vec<SafeHandle> {
        self.state().safes.clone()
    }

    fn request_unlock(&self) {
        on_main_loop(|| {
            let Some(app) = application() else {
                return;
            };
            // Neither chooses a safe nor fills anything in: the user does.
            match app
                .active_window()
                .or_else(|| app.windows().first().cloned())
            {
                Some(window) => window.present(),
                None => app.activate(),
            }
            log::info!("A browser asked to unlock");
        });
    }

    fn lock(&self, safe: &SafeHandle) {
        let handle = safe.clone();
        let (done, wait) = mpsc::channel();
        on_main_loop(move || {
            if let Some(app) = application() {
                let safe = window_of(&app, &handle).and_then(|window| window.unlocked_safe());
                if let Some(safe) = safe.filter(|safe| !safe.is_locked()) {
                    safe.lock();
                }
            }
            let _ = done.send(());
        });
        // Bounded: a main loop that waits for a safe's thread must not stop
        // this one for good.
        let _ = wait.recv_timeout(LOCK_WAIT);
    }

    fn icon_color(&self) -> String {
        self.state().icon_color.clone()
    }

    fn generator_settings(&self) -> GeneratorSettings {
        self.state().generator
    }

    fn ask_pairing(&self, number: u64, safe: &SafeHandle, request: PairingRequest, answer: Answer) {
        let safe = safe.clone();
        on_main_loop(move || show_pairing(number, &safe, &request, answer));
    }

    fn withdraw_pairing(&self, number: u64) {
        on_main_loop(move || {
            let dialog = DIALOGS.with(|d| d.borrow_mut().remove(&number));
            if let Some(dialog) = dialog {
                dialog.force_close();
            }
        });
    }
}
