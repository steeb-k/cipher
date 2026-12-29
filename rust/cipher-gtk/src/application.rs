// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/application.py`.

use std::cell::Cell;
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::browser::service;
use crate::config;
use crate::config_manager;
use crate::password_generator_dialog::PasswordGeneratorDialog;
use crate::safe::SafeSession;
use crate::widgets::window::Window;
use crate::{autostart, fingerprint, sleep, tray};

/// The accelerators of `Application.add_global_accelerators`. `app.shortcuts`
/// and its accelerator come from libadwaita.
pub const ACCELERATORS: &[(&str, &str)] = &[
    ("app.quit", "<Control>q"),
    ("app.new-window", "<Control><Shift>n"),
    ("win.settings", "<Control>comma"),
    ("win.open_database('')", "<Control>o"),
    ("win.new_database", "<Control>n"),
    ("win.db.save", "<Control>s"),
    ("win.db.search", "<Control>f"),
    ("win.db.lock", "<Control>l"),
    ("win.db.add_entry", "<Control>e"),
    ("win.db.add_group", "<Control>p"),
    ("win.go_back", "Escape"),
    ("window.close", "<Control>w"),
];

/// The application with everything connected, ready to `run`. The resources
/// must be registered and `i18n::init` called before.
pub fn build(extra_flags: gio::ApplicationFlags) -> adw::Application {
    glib::set_application_name(&config::application_name());

    let app = adw::Application::builder()
        .application_id(config::APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_OPEN | extra_flags)
        .resource_base_path(config::RESOURCE_BASE_PATH)
        .register_session(true)
        .build();

    app.add_main_option(
        "debug",
        glib::Char::from(b'd'),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        &gettext("Enable debug logging"),
        None,
    );

    app.connect_handle_local_options(|_, options| {
        crate::logging::init(config::is_devel() || options.contains("debug"));
        ControlFlow::Continue(())
    });
    app.connect_startup(startup);
    app.connect_activate(activate);
    app.connect_open(|app, files, _| open(app, files));
    app.connect_shutdown(shutdown);
    app
}

/// `do_startup`.
fn startup(app: &adw::Application) {
    crate::ensure_types();
    gtk::Window::set_default_icon_name(config::APP_ID);

    crate::clipboard::start();
    setup_actions(app);
    for (action, accel) in ACCELERATORS {
        app.set_accels_for_action(action, &[accel]);
    }

    // A request to stop is how a session ending reaches a background
    // application.
    for signum in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        on_unix_signal(signum, || {
            if let Some(app) = gio::Application::default().and_downcast::<adw::Application>() {
                log::info!("Asked to stop; saving first");
                save_then_quit(&app);
            }
        });
    }

    connect_settings();
    tray::apply_setting();
    sleep::start();
    autostart::apply_at_startup();
    app.connect_screensaver_active_notify(|app| {
        sleep::on_screen_saver(app.is_screensaver_active());
    });

    app.connect_window_removed(|_, _| {
        service::refresh();
        tray::refresh();
    });
    // Browsers are served from the window used last.
    app.connect_active_window_notify(|_| service::refresh());
    // Only when on: an installed Cipher that is switched off leaves the
    // browsers alone.
    if config_manager::get_browser_integration() {
        service::apply_setting();
    }
}

/// `GLib.unix_signal_add(GLib.PRIORITY_HIGH, signum, ...)`, which glib-rs does
/// not wrap. The handler runs once, on the default main context.
fn on_unix_signal(signum: i32, handler: fn()) {
    use glib::ffi::{gboolean, gpointer, GDestroyNotify, GSourceFunc, G_PRIORITY_HIGH};

    extern "C" {
        fn g_unix_signal_add_full(
            priority: std::ffi::c_int,
            signum: std::ffi::c_int,
            handler: GSourceFunc,
            data: gpointer,
            notify: GDestroyNotify,
        ) -> std::ffi::c_uint;
    }

    unsafe extern "C" fn trampoline(data: gpointer) -> gboolean {
        // SAFETY: `data` is the `fn()` passed below.
        let handler: fn() = unsafe { std::mem::transmute::<gpointer, fn()>(data) };
        handler();
        glib::ffi::G_SOURCE_REMOVE
    }

    // SAFETY: the callback matches GSourceFunc, and the data is a function
    // pointer, which lives forever.
    unsafe {
        g_unix_signal_add_full(
            G_PRIORITY_HIGH,
            signum,
            Some(trampoline),
            handler as gpointer,
            None,
        );
    }
}

/// The settings that the running application follows. The connections live as
/// long as the thread's settings object, that is, as long as the application.
fn connect_settings() {
    let settings = config_manager::settings();

    settings.connect_changed(Some(config_manager::BROWSER_INTEGRATION), |_, _| {
        service::apply_setting();
    });

    settings.connect_changed(Some(config_manager::RUN_IN_BACKGROUND), |_, _| {
        tray::apply_setting();
    });
    settings.connect_changed(Some(config_manager::ICON_COLOR), |_, _| {
        tray::repaint();
    });
    for key in [
        config_manager::QUICK_UNLOCK,
        config_manager::FINGERPRINT_QUICK_UNLOCK,
    ] {
        settings.connect_changed(Some(key), |_, _| follow_quick_unlock());
    }

    // What connected browsers are told of, or are served with.
    for key in [
        config_manager::ICON_COLOR,
        config_manager::GENERATOR_LENGTH,
        config_manager::GENERATOR_USE_UPPERCASE,
        config_manager::GENERATOR_USE_LOWERCASE,
        config_manager::GENERATOR_USE_NUMBERS,
        config_manager::GENERATOR_USE_SYMBOLS,
    ] {
        settings.connect_changed(Some(key), |_, _| service::settings_changed());
        settings.value(key);
    }

    settings.connect_changed(Some(config_manager::LOCK_ON_SUSPEND), |_, _| {
        sleep::sync_inhibitor();
    });
    settings.connect_changed(Some(config_manager::AUTOSTART), |_, _| {
        autostart::apply_setting();
    });
    // GSettings reports changes only for keys that have been read.
    config_manager::get_browser_integration();
    config_manager::get_run_in_background();
    config_manager::get_lock_on_suspend();
    config_manager::get_autostart();
    config_manager::get_icon_color();
    config_manager::get_quick_unlock();
    config_manager::get_fingerprint_quick_unlock();
}

/// Kept keys go when no way of using them is left, and the unlock pages follow.
fn follow_quick_unlock() {
    let Some(app) = gio::Application::default().and_downcast::<adw::Application>() else {
        return;
    };
    for window in windows(&app) {
        if let Some(session) = window.unlocked_safe().and_then(|safe| safe.session()) {
            session.forget_if_useless();
        }
        if let Some(page) = window.unlock_page() {
            page.offer_quick_ways();
        }
    }
    fingerprint::kick();
}

fn setup_actions(app: &adw::Application) {
    let quit = gio::ActionEntry::builder("quit")
        .activate(|app: &adw::Application, _, _| {
            for window in windows(app) {
                // Not close(): with running in the background enabled that
                // would be taken as a request to hide.
                window.close_for_quit();
            }
        })
        .build();
    // An application action: the generator needs no safe.
    let generator = gio::ActionEntry::builder("password_generator")
        .activate(|app: &adw::Application, _, _| {
            if let Some(window) = app.active_window() {
                PasswordGeneratorDialog::default().present(Some(&window));
            }
        })
        .build();
    let new_window_action = gio::ActionEntry::builder("new-window")
        .activate(|app: &adw::Application, _, _| {
            let window = new_window(app);
            window.invoke_initial_screen();
            window.present();
        })
        .build();
    app.add_action_entries([quit, generator, new_window_action]);
}

/// The application's windows of ours.
pub fn windows(app: &impl IsA<gtk::Application>) -> Vec<Window> {
    app.windows()
        .into_iter()
        .filter_map(|window| window.downcast().ok())
        .collect()
}

/// A new window in a group of its own, so that its modal windows do not make
/// other windows insensitive.
pub fn new_window(app: &impl IsA<gtk::Application>) -> Window {
    let group = gtk::WindowGroup::new();
    let window = Window::new(app);
    group.add_window(&window);
    window
}

/// Whether some window has the safe at `path` unlocked or locked.
pub fn is_safe_open(app: &impl IsA<gtk::Application>, path: &Path) -> bool {
    window_with_safe(app, path, None).is_some()
}

/// The window, other than `except`, that has the safe at `path` unlocked or
/// locked.
pub fn window_with_safe(
    app: &impl IsA<gtk::Application>,
    path: &Path,
    except: Option<&Window>,
) -> Option<Window> {
    windows(app).into_iter().find(|window| {
        Some(window) != except
            && window
                .unlocked_safe()
                .is_some_and(|safe| crate::safe::same_file(&safe.path(), path))
    })
}

/// The same, or else one that is asking for that safe's password.
pub fn window_holding(
    app: &impl IsA<gtk::Application>,
    path: &Path,
    except: Option<&Window>,
) -> Option<Window> {
    window_with_safe(app, path, except).or_else(|| {
        windows(app)
            .into_iter()
            .find(|window| Some(window) != except && window.is_asking_for(path))
    })
}

/// A save of this safe went ahead without its backup: say so, once.
pub fn warn_of_missing_backup(session: &SafeSession) {
    let Some(app) = gio::Application::default().and_downcast::<adw::Application>() else {
        return;
    };
    let window = windows(&app).into_iter().find(|window| {
        window
            .unlocked_safe()
            .and_then(|safe| safe.session())
            .as_ref()
            == Some(session)
    });
    let Some(window) = window else {
        return;
    };
    let toast = window.show_notification(&gettext(
        "The safe was saved, but no backup of it could be made first",
    ));
    toast.set_timeout(15);
    if !session.is_locked() {
        toast.set_button_label(Some(&gettext("Save a _Copy…")));
        toast.set_action_name(Some("win.db.save_copy"));
    }
}

fn save_before_exit(app: &adw::Application) {
    for window in windows(app) {
        if let Some(safe) = window.unlocked_safe() {
            safe.save_before_exit();
        }
    }
}

/// Saves every safe without blocking the main loop, then quits.
fn save_then_quit(app: &adw::Application) {
    let safes: Vec<_> = windows(app)
        .iter()
        .filter_map(Window::unlocked_safe)
        .collect();
    if safes.is_empty() {
        app.quit();
        return;
    }
    let hold = app.hold();
    let remaining = Rc::new(Cell::new(safes.len()));
    let hold = Rc::new(Cell::new(Some(hold)));
    for safe in safes {
        let (app, remaining, hold) = (app.clone(), remaining.clone(), hold.clone());
        safe.save_before_exit_then(Box::new(move || {
            remaining.set(remaining.get() - 1);
            if remaining.get() == 0 {
                drop(hold.take());
                app.quit();
            }
        }));
    }
}

fn shutdown(app: &adw::Application) {
    // First, so that no browser changes a safe after it was saved. What one is
    // changing already comes before that in the queue of the safe's thread.
    service::stop();
    crate::clipboard::clear_at_exit();
    // Whatever is still unsaved by now has no other chance.
    save_before_exit(app);
    tray::stop();
    sleep::stop();
}

/// `do_activate`.
fn activate(app: &adw::Application) {
    if let Some(window) = app.active_window() {
        window.present();
        return;
    }

    let window = new_window(app);
    window.invoke_initial_screen();

    // Only the first activation reaches this point. Without running in the
    // background there would be nothing to bring the window back with.
    if config_manager::get_start_minimized() && config_manager::get_run_in_background() {
        log::debug!("Starting minimized to the tray");
        if !tray::has_host() {
            show_unless_a_tray_comes(&window, TRAY_WAIT);
        }
        return;
    }

    window.present();
}

/// At the start of a session the panel may come after the application.
const TRAY_WAIT: u32 = 10;

/// Shows a window that was to wait in the tray, if after `seconds` there is no
/// tray for it to wait in.
fn show_unless_a_tray_comes(window: &Window, seconds: u32) {
    let weak = window.downgrade();
    let mut left = seconds;
    glib::timeout_add_seconds_local(1, move || {
        let Some(window) = weak.upgrade().filter(|window| !window.is_visible()) else {
            return glib::ControlFlow::Break;
        };
        if tray::has_host() {
            return glib::ControlFlow::Break;
        }
        left -= 1;
        if left > 0 {
            return glib::ControlFlow::Continue;
        }
        log::info!("No system tray to wait in; showing the window");
        window.present();
        glib::ControlFlow::Break
    });
}

/// The tray went away, perhaps only to start again. A window that was hidden
/// in it could not be brought back.
pub fn on_tray_gone() {
    let Some(app) = gio::Application::default().and_downcast::<adw::Application>() else {
        return;
    };
    for window in windows(&app) {
        if !window.is_visible() {
            show_unless_a_tray_comes(&window, TRAY_WAIT);
        }
    }
}

/// Without running in the background there is no icon anymore to bring a hidden
/// window back with.
pub fn show_hidden_windows() {
    let Some(app) = gio::Application::default().and_downcast::<adw::Application>() else {
        return;
    };
    for window in windows(&app) {
        if !window.is_visible() {
            window.present();
        }
    }
}

/// `do_open`.
fn open(app: &adw::Application, files: &[gio::File]) {
    for file in files {
        let Some(path) = file.path() else {
            log::error!("Error: {} has no path", file.uri());
            continue;
        };
        // As in Python, a missing file still gets its unlock page, which says
        // so and works once the file is back.
        if !file.query_exists(gio::Cancellable::NONE) {
            log::error!("Error: File {} does not exist", path.display());
        }

        if let Some(window) = window_holding(app, &path, None) {
            window.show_safe();
        } else {
            let window = new_window(app);
            window.present();
            window.start_database_opening_routine(&path);
        }
    }
}
