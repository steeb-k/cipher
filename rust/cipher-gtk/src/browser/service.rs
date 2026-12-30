// SPDX-License-Identifier: GPL-3.0-only
//! The main loop's side of browser integration: switching it on and off,
//! keeping the server told of the open safes and their state, and the
//! questions to the user.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use adw::prelude::*;
use cipher_core::browser::{PairingRequest, Signal};
use cipher_core::GeneratorSettings;
use gettextrs::gettext;
use gtk::{gio, glib};

use super::host::Frontend;
use super::naming;
use super::native_host::{self, Installation};
use super::server::{self, Answer, Server};
use crate::config;
use crate::config_manager;
use crate::safe::{SafeHandle, SafeSession};
use crate::widgets::window::Window;

pub const PAIRING_DIALOG: &str = "browser-pairing";
/// How long a connection waits for the main loop to take up a lock.
const LOCK_WAIT: Duration = Duration::from_secs(2);
/// How long Connect is off once a question comes up or its window gets the
/// focus. Any program can have one come up under the pointer or in the middle
/// of a word, and a click or key meant for something else must not answer it.
const CONNECT_DELAY: Duration = Duration::from_millis(1000);
/// This many questions that ended without a yes within [`REFUSED_WITHIN`], and
/// the user is left alone for a while. By reconnecting, a program could
/// otherwise ask until they give in.
const MAX_REFUSED: usize = 3;
const REFUSED_WITHIN: Duration = Duration::from_secs(600);
const QUIET_TIME: Duration = Duration::from_secs(600);
/// While requests are refused, the user is told of one at most this often.
const NOTICE_EVERY: Duration = Duration::from_secs(5);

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

/// A browser whose question has not been put to the user yet.
struct Waiting {
    number: u64,
    safe: SafeHandle,
    request: PairingRequest,
    answer: Answer,
}

/// The question whose dialog is up.
struct Shown {
    number: u64,
    safe: SafeHandle,
    dialog: adw::AlertDialog,
}

#[derive(Default)]
struct Questions {
    waiting: VecDeque<Waiting>,
    shown: Option<Shown>,
    /// When the latest ones ended without a yes.
    refused: VecDeque<Instant>,
    /// Until when nothing is asked.
    quiet_until: Option<Instant>,
    /// When the user was last told that requests are refused.
    noticed: Option<Instant>,
}

thread_local! {
    static RUNNING: RefCell<Option<Running>> = const { RefCell::new(None) };
    static QUESTIONS: RefCell<Questions> = RefCell::default();
    static QUIET: Cell<Duration> = const { Cell::new(QUIET_TIME) };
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
    // What was waiting is dropped, which says no.
    let questions = QUESTIONS.with(RefCell::take);
    if let Some(shown) = questions.shown {
        shown.dialog.force_close();
    }
}

/// For tests, which do not wait ten minutes. Also forgets what was refused.
pub fn set_quiet_time(time: Option<Duration>) {
    QUIET.set(time.unwrap_or(QUIET_TIME));
    QUESTIONS.with_borrow_mut(|questions| {
        questions.refused.clear();
        questions.quiet_until = None;
        questions.noticed = None;
    });
}

/// Say no to whoever asks about one of the safes that `about` names: it is
/// locked, or its window is about to close, which an open dialog would prevent.
fn refuse_about(about: impl Fn(&SafeHandle) -> bool) {
    let (refused, dialog) = QUESTIONS.with_borrow_mut(|questions| {
        let (refused, waiting): (Vec<_>, _) = std::mem::take(&mut questions.waiting)
            .into_iter()
            .partition(|waiting| about(&waiting.safe));
        questions.waiting = waiting.into();
        let shown = questions.shown.as_ref();
        let dialog = shown.filter(|shown| about(&shown.safe));
        (refused, dialog.map(|shown| shown.dialog.clone()))
    });
    // Dropping them says no.
    drop(refused);
    if let Some(dialog) = dialog {
        dialog.force_close();
    }
}

/// The window of this safe is about to close.
pub fn refuse_questions(session: &SafeSession) {
    let handle = session.handle();
    refuse_about(|safe| safe.is(&handle));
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
    let unlocked: Vec<SafeHandle> = safes
        .iter()
        .filter(|session| !session.is_locked())
        .map(SafeSession::handle)
        .collect();
    refuse_about(|safe| !unlocked.iter().any(|open| open.is(safe)));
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

/// Whether `safe` is in this window, and unlocked.
fn is_open_in(window: &Window, safe: &SafeHandle) -> bool {
    window
        .unlocked_safe()
        .and_then(|safe| safe.session())
        .is_some_and(|session| session.handle().is(safe) && !session.is_locked())
}

/// The name a safe is known by to its user.
fn safe_name(window: &Window) -> Option<String> {
    let path = window.unlocked_safe()?.path();
    Some(cipher_core::browser::pairing_label(
        &path.file_stem()?.to_string_lossy(),
    ))
}

/// Put up the next question, if none is up.
fn show_next_question() {
    loop {
        let next = QUESTIONS.with_borrow_mut(|questions| {
            // One whose window went away without closing it counts no longer.
            let up = questions
                .shown
                .as_ref()
                .is_some_and(|shown| shown.dialog.root().is_some());
            if up {
                return None;
            }
            questions.shown = None;
            questions.waiting.pop_front()
        });
        let Some(waiting) = next else {
            return;
        };
        if show_pairing(waiting) {
            return;
        }
    }
}

/// Keep Connect off for [`CONNECT_DELAY`] from when the dialog comes up, and
/// again from each time its window gets the focus: a click that brings the
/// window forward may land on the button.
fn hold_connect_back(dialog: &adw::AlertDialog, window: &Window) {
    let pending = Rc::new(Cell::new(None::<glib::SourceId>));
    let weak = dialog.downgrade();
    let hold = move || {
        let Some(dialog) = weak.upgrade() else {
            return;
        };
        if let Some(id) = pending.take() {
            id.remove();
        }
        dialog.set_response_enabled("connect", false);
        let (weak, fired) = (dialog.downgrade(), pending.clone());
        pending.set(Some(glib::timeout_add_local_once(
            CONNECT_DELAY,
            move || {
                fired.take();
                if let Some(dialog) = weak.upgrade() {
                    dialog.set_response_enabled("connect", true);
                }
            },
        )));
    };
    dialog.set_response_enabled("connect", false);
    let mapped = hold.clone();
    dialog.connect_map(move |_| mapped());
    let handler = window.connect_is_active_notify(move |window| {
        if window.is_active() {
            hold();
        }
    });
    let handler = Cell::new(Some(handler));
    let window = window.downgrade();
    dialog.connect_closed(move |_| {
        if let (Some(window), Some(handler)) = (window.upgrade(), handler.take()) {
            window.disconnect(handler);
        }
    });
}

/// A question ended without a yes. After too many of them, whoever still waits
/// is refused, and so is whoever asks in the time that follows.
fn count_refusal(window: &Window) {
    let now = Instant::now();
    let refused = QUESTIONS.with_borrow_mut(|questions| {
        questions.refused.push_back(now);
        questions
            .refused
            .retain(|then| now.duration_since(*then) < REFUSED_WITHIN);
        if questions.refused.len() < MAX_REFUSED {
            return None;
        }
        questions.refused.clear();
        questions.quiet_until = Some(now + QUIET.get());
        Some(std::mem::take(&mut questions.waiting))
    });
    if let Some(refused) = refused {
        log::warn!("Too many requests to pair a browser; refusing them for a while");
        for waiting in refused {
            waiting.answer.refuse_for_now();
        }
        tell_of_refusing(window);
    }
}

fn tell_of_refusing(window: &Window) {
    QUESTIONS.with_borrow_mut(|questions| questions.noticed = Some(Instant::now()));
    window.send_notification(&gettext(
        "Too many requests to connect a browser. New ones are refused for a while. Try again later.",
    ));
}

/// Turn a request away while the user is left alone, and say so, though not
/// for every one of a flood. The window is not brought forward.
fn turn_away(waiting: Waiting) {
    log::info!("Refused to pair a browser without asking");
    let due = QUESTIONS.with_borrow(|questions| {
        questions
            .noticed
            .is_none_or(|then| then.elapsed() >= NOTICE_EVERY)
    });
    if let Some(window) = application()
        .filter(|_| due)
        .and_then(|app| window_of(&app, &waiting.safe))
    {
        tell_of_refusing(&window);
    }
    waiting.answer.refuse_for_now();
}

/// `false` if there is nothing to ask anymore: browsers are not served, or the
/// safe is not unlocked. Dropping the answer then says no.
fn show_pairing(waiting: Waiting) -> bool {
    let Waiting {
        number,
        safe,
        request,
        answer,
    } = waiting;
    let Some(window) = is_running()
        .then(application)
        .flatten()
        .and_then(|app| window_of(&app, &safe))
    else {
        return false;
    };
    let Some(safe_name) = safe_name(&window).filter(|_| is_open_in(&window, &safe)) else {
        return false;
    };
    let body = match &request.browser {
        // Translators: {browser} is a name such as "Firefox", {safe} that of
        // the safe.
        Some(browser) => gettext(
            "{browser} wants to connect to the safe “{safe}”. It will be able to read passwords from it. Only connect if you started this yourself.",
        )
        .replace("{browser}", browser),
        None => gettext(
            "A browser wants to connect to the safe “{safe}”. It will be able to read passwords from it. Only connect if you started this yourself.",
        ),
    }
    // Last, since a file may be named anything.
    .replace("{safe}", &safe_name);
    let dialog = adw::AlertDialog::new(Some(&gettext("Connect Browser?")), Some(&body));
    dialog.set_widget_name(PAIRING_DIALOG);
    dialog.add_response("cancel", &gettext("_Cancel"));
    dialog.add_response("connect", &gettext("Connect"));
    dialog.set_response_appearance("connect", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    hold_connect_back(&dialog, &window);

    // Taken by whichever comes first; dropped unused, it says no.
    let answer = Rc::new(RefCell::new(Some(answer)));
    let given = answer.clone();
    let browser = request.browser.clone();
    let accepted = Rc::new(Cell::new(false));
    let accept = accepted.clone();
    dialog.connect_response(None, move |_, response| {
        if let Some(answer) = given.borrow_mut().take() {
            accept.set(response == "connect");
            answer.give((response == "connect").then(|| naming::name_for(browser.as_deref())));
        }
    });
    let (weak, asked) = (window.downgrade(), safe.clone());
    dialog.connect_closed(move |_| {
        // A button closes the dialog before it says which it was, so give
        // that a moment before taking the closing for an answer.
        let (answer, accepted) = (answer.clone(), accepted.clone());
        let (weak, asked) = (weak.clone(), asked.clone());
        glib::idle_add_local_once(move || {
            drop(answer.borrow_mut().take());
            let was_shown = QUESTIONS.with_borrow_mut(|questions| {
                if accepted.get() {
                    questions.refused.clear();
                }
                let shown = &mut questions.shown;
                shown.take_if(|shown| shown.number == number).is_some()
            });
            if !was_shown {
                return;
            }
            // Not one that ended because the safe was locked or its window
            // closed. One whose browser went away does count.
            let window = weak.upgrade().filter(|window| is_open_in(window, &asked));
            if let Some(window) = window.filter(|_| !accepted.get()) {
                count_refusal(&window);
            }
            show_next_question();
        });
    });
    QUESTIONS.with_borrow_mut(|questions| {
        questions.shown = Some(Shown {
            number,
            safe,
            dialog: dialog.clone(),
        });
    });
    // The request comes from another application.
    window.present();
    dialog.present(Some(&window));
    true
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
        on_main_loop(move || {
            let waiting = Waiting {
                number,
                safe,
                request,
                answer,
            };
            let refused = QUESTIONS.with_borrow_mut(|questions| {
                if questions
                    .quiet_until
                    .is_some_and(|end| Instant::now() < end)
                {
                    return Some(waiting);
                }
                questions.waiting.push_back(waiting);
                None
            });
            if let Some(refused) = refused {
                turn_away(refused);
                return;
            }
            show_next_question();
        });
    }

    fn withdraw_pairing(&self, number: u64) {
        on_main_loop(move || {
            let dialog = QUESTIONS.with_borrow_mut(|questions| {
                questions.waiting.retain(|waiting| waiting.number != number);
                questions
                    .shown
                    .as_ref()
                    .filter(|shown| shown.number == number)
                    .map(|shown| shown.dialog.clone())
            });
            // Closing it brings up the next one.
            if let Some(dialog) = dialog {
                dialog.force_close();
            }
        });
    }
}
