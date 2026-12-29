// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/window.py`.

use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::config;
use crate::config_manager;
use crate::create_database::CreateDatabase;
use crate::recent_manager::RecentManager;
use crate::safe::UnlockedSafe;
use crate::save_dialog::SaveDialog;
use crate::settings_dialog::SettingsDialog;
use crate::unlock_database::UnlockDatabase;
use crate::unlocked_database::UnlockedDatabase;

/// `Window.View`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum View {
    #[default]
    Welcome,
    UnlockDatabase,
    UnlockedDatabase,
    CreateDatabase,
}

/// The `win.db.*` and element actions, all handled by the unlocked safe.
const DATABASE_ACTIONS: &[&str] = &[
    "db.save",
    "db.save_dirty",
    "db.save_copy",
    "db.merge",
    "db.lock",
    "db.add_entry",
    "db.add_group",
    "db.settings",
    "db.download_icons",
    "db.undo_delete",
    "db.undo_attribute_delete",
    "element.delete",
    "entry.duplicate",
    "entry.references",
    "element.properties",
];

mod imp {
    use std::cell::{Cell, RefCell};

    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/window.ui")]
    pub struct Window {
        #[template_child]
        pub _create_database_bin: TemplateChild<adw::Bin>,
        #[template_child]
        pub _main_view: TemplateChild<gtk::Stack>,
        #[template_child]
        pub toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub _unlock_database_bin: TemplateChild<adw::Bin>,
        #[template_child]
        pub unlocked_db_bin: TemplateChild<adw::Bin>,

        pub view: Cell<View>,
        pub safe: RefCell<Option<Rc<dyn UnlockedSafe>>>,
        /// Set while a deliberate quit is under way, so that closing is not
        /// taken as a request to hide.
        pub notifications: std::cell::RefCell<Vec<String>>,
        pub quitting: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Window {
        const NAME: &'static str = "Window";
        type Type = super::Window;
        type ParentType = adw::ApplicationWindow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
            klass.install_action("win.new_database", None, |window, name, _| {
                crate::record_call(window, name);
                // The self-check builds windows outside of an application.
                if window.application().is_some() {
                    window.choose_new_database();
                }
            });
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl Window {
        #[template_callback]
        fn on_back_button_pressed(
            gesture: &gtk::GestureClick,
            _n_press: i32,
            _x: f64,
            _y: f64,
            page: &super::Window,
        ) {
            crate::record_call(page, "on_back_button_pressed");
            gesture.set_state(gtk::EventSequenceState::Claimed);
            if let Some(action) = page.lookup_action("go_back") {
                action.activate(None);
            }
        }
    }

    impl ObjectImpl for Window {}

    impl WidgetImpl for Window {
        fn unrealize(&self) {
            if let Some(safe) = self.obj().unlocked_safe() {
                safe.cleanup();
            }
            self.parent_unrealize();
        }
    }

    impl WindowImpl for Window {
        fn close_request(&self) -> glib::Propagation {
            if self.obj().handle_close_request() {
                glib::Propagation::Stop
            } else {
                self.parent_close_request()
            }
        }

        fn enable_debugging(&self, toggle: bool) -> bool {
            if !config::is_devel() {
                log::warn!("The inspector is not enabled in non-development builds");
                return false;
            }
            self.parent_enable_debugging(toggle)
        }
    }

    impl ApplicationWindowImpl for Window {}
    impl AdwApplicationWindowImpl for Window {}
}

glib::wrapper! {
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// The chooser of `win.open_database`.
pub fn open_dialog() -> gtk::FileDialog {
    let keepass = gtk::FileFilter::new();
    keepass.add_mime_type("application/x-keepass2");
    keepass.add_pattern("*.kdbx");
    // TRANSLATORS Safe as in strongbox.
    keepass.set_name(Some(&format!("KeePass 3.1/4 {}", gettext("Safe"))));

    let any = gtk::FileFilter::new();
    any.add_mime_type("application/octet-stream");
    any.set_name(Some(&gettext("Any file type")));

    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&keepass);
    filters.append(&any);

    gtk::FileDialog::builder()
        .title(gettext("Select Safe"))
        .filters(&filters)
        .build()
}

/// The chooser of `win.new_database`.
pub fn create_dialog() -> gtk::FileDialog {
    let filter = gtk::FileFilter::new();
    // TRANSLATORS Safe as in strongbox.
    filter.set_name(Some(&format!("KeePass 3.1/4 {}", gettext("Safe"))));
    filter.add_mime_type("application/x-keepass2");

    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&filter);

    gtk::FileDialog::builder()
        // NOTE: Filechooser title for creating a new keepass safe kdbx file
        .title(gettext("Create Safe"))
        .filters(&filters)
        .accept_label(gettext("_Create"))
        // NOTE: Safe as in strongbox
        .initial_name(format!("{}.kdbx", gettext("Safe")))
        .build()
}

fn about_dialog() -> adw::AboutDialog {
    let about = adw::AboutDialog::from_appdata(
        &format!(
            "{}/{}.metainfo.xml",
            config::RESOURCE_BASE_PATH,
            config::APP_ID
        ),
        Some(config::VERSION),
    );
    about.set_developers(&["steeb-k https://github.com/steeb-k"]);
    about.set_designers(&["Christopher Davis", "Tobias Bernard"]);
    // Cipher is a fork of GNOME Secrets, whose authors are credited as such.
    about.add_credit_section(
        Some(&gettext("GNOME Secrets, which Cipher is based on")),
        &[
            "Falk Alexander Seidl <fseidl@gnome.org>",
            "Uta Lemke",
            "David Heidelberg",
            "Jean Felder",
            "Maximiliano Sandoval <msandova@gnome.org>",
            "Sebastian Spaeth",
            "Christopher Davis",
            "Jan-Michael Brummer",
        ],
    );
    about.set_copyright("© 2026 steeb-k\n© 2018-2024 Falk Alexander Seidl, et al.");
    // TRANSLATORS Add your name to the translator credits list
    about.set_translator_credits(&gettext("translator-credits"));
    about
}

fn dialog_failed(err: &glib::Error, what: &str) {
    if !err.matches(gtk::DialogError::Dismissed) {
        log::error!("{what}: {err}");
    }
}

impl Window {
    pub fn new(app: &impl IsA<gtk::Application>) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", app.upcast_ref::<gtk::Application>())
            .build();
        // TODO `Providers(self)`: the key providers and their banner messages.
        window.assemble_window();
        window.setup_actions();
        if config::is_devel() {
            config_manager::set_development_backup_mode(true);
        }
        window
    }

    fn assemble_window(&self) {
        let (width, height) = config_manager::get_window_size();
        self.set_default_size(width, height);
        if config::is_devel() {
            self.add_css_class("devel");
        }
    }

    pub fn view(&self) -> View {
        self.imp().view.get()
    }

    pub fn set_view(&self, view: View) {
        self.imp().view.set(view);
        let name = match view {
            View::Welcome => "welcome",
            View::UnlockDatabase => "unlock_database",
            View::UnlockedDatabase => "unlocked",
            View::CreateDatabase => "create_database",
        };
        self.imp()._main_view.set_visible_child_name(name);
        if view == View::UnlockedDatabase {
            self.minimize_after_unlock();
        }
    }

    /// The name of the stack page on screen.
    pub fn visible_page(&self) -> Option<glib::GString> {
        self.imp()._main_view.visible_child_name()
    }

    pub fn unlocked_safe(&self) -> Option<Rc<dyn UnlockedSafe>> {
        self.imp().safe.borrow().clone()
    }

    /// `unlocked_db`. The only place that changes it, so this is where the
    /// browser integration's `notify::unlocked-db` belongs.
    pub fn set_unlocked_safe(&self, safe: Option<Rc<dyn UnlockedSafe>>) {
        self.imp().safe.replace(safe);
        crate::browser::service::refresh();
        crate::tray::refresh();
    }

    /// What was shown with `send_notification`, the latest last.
    pub fn notifications(&self) -> Vec<String> {
        self.imp().notifications.borrow().clone()
    }

    pub(crate) fn record_notification(&self, notification: &str) {
        let mut sent = self.imp().notifications.borrow_mut();
        if sent.len() >= 16 {
            sent.remove(0);
        }
        sent.push(notification.to_owned());
    }

    pub fn send_notification(&self, notification: &str) {
        self.show_notification(notification);
    }

    /// The same, handing back the toast, to take it down again.
    pub fn show_notification(&self, notification: &str) -> adw::Toast {
        let toast = self.new_toast(notification);
        self.imp().toast_overlay.add_toast(toast.clone());
        toast
    }

    fn new_toast(&self, notification: &str) -> adw::Toast {
        self.record_notification(notification);
        let toast = adw::Toast::new(notification);
        // Paths and error messages are not markup.
        toast.set_use_markup(false);
        toast
    }

    pub fn unlock_page(&self) -> Option<UnlockDatabase> {
        self.imp()._unlock_database_bin.child().and_downcast()
    }

    pub fn create_page(&self) -> Option<CreateDatabase> {
        self.imp()._create_database_bin.child().and_downcast()
    }

    pub fn set_create_page(&self, page: &CreateDatabase) {
        self.imp()._create_database_bin.set_child(Some(page));
        self.set_default_widget(Some(&*page.imp().create_button));
    }

    pub fn show_banner(&self, label: &str) {
        match self.view() {
            View::UnlockDatabase => {
                if let Some(page) = self.unlock_page() {
                    page.show_banner(label);
                }
            }
            View::CreateDatabase => {
                if let Some(page) = self.create_page() {
                    page.show_banner(label);
                }
            }
            _ => {}
        }
    }

    pub fn close_banner(&self) {
        match self.view() {
            View::UnlockDatabase => {
                if let Some(page) = self.unlock_page() {
                    page.close_banner();
                }
            }
            View::CreateDatabase => {
                if let Some(page) = self.create_page() {
                    page.close_banner();
                }
            }
            _ => {}
        }
    }

    /// A toast with a button that leads on. Not by action name and target: the
    /// toast's button takes the name first, which GTK warns about.
    pub fn notify_with_button(
        &self,
        message: &str,
        label: &str,
        clicked: impl Fn(&Window) + 'static,
    ) {
        let toast = self.new_toast(message);
        // Not to wait behind others: the button is wanted now. The overlay looks
        // at this only when it is given the toast.
        toast.set_priority(adw::ToastPriority::High);
        toast.set_button_label(Some(label));
        let weak = self.downgrade();
        toast.connect_button_clicked(move |_| {
            if let Some(window) = weak.upgrade() {
                clicked(&window);
            }
        });
        self.imp().toast_overlay.add_toast(toast);
    }

    /// The chooser gave something that is no file of this system.
    fn say_no_path(&self, choose_again: fn(&Window)) {
        self.notify_with_button(
            &gettext("File does not have a valid path"),
            &gettext("_Choose Another"),
            choose_again,
        );
    }

    /// Whether this window shows the unlock page of the safe at `path`.
    pub fn is_asking_for(&self, path: &Path) -> bool {
        self.view() == View::UnlockDatabase
            && self
                .unlock_page()
                .and_then(|page| page.file()?.path())
                .is_some_and(|asked| crate::safe::same_file(&asked, path))
    }

    /// Brings this window, with the safe it holds, to the front.
    pub fn show_safe(&self) {
        self.present();
        if self.view() == View::UnlockDatabase {
            if let Some(page) = self.unlock_page() {
                page.grab_entry_focus();
            }
        }
    }

    /// Reopens the last safe if so configured, else shows the welcome page.
    pub fn invoke_initial_screen(&self) {
        if config_manager::get_first_start_screen() {
            let uri = config_manager::get_last_opened_database();
            let recent = RecentManager::new()
                .items()
                .iter()
                .any(|f| f.uri() == uri.as_str());
            // Whether or not the file can be found right now: a synced folder
            // or a removable drive is often not there yet at session start.
            if !uri.is_empty() && recent {
                // Not in a second window, which could not unlock it.
                let elsewhere = |path: &Path| {
                    self.application().is_some_and(|app| {
                        crate::application::window_holding(&app, path, Some(self)).is_some()
                    })
                };
                if let Some(path) = gio::File::for_uri(&uri)
                    .path()
                    .filter(|path| !elsewhere(path))
                {
                    log::debug!("Opening last opened database: {}", path.display());
                    self.start_database_opening_routine(&path);
                    return;
                }
            }
        }
        self.set_view(View::Welcome);
    }

    fn choose_database(&self) {
        let window = self.clone();
        open_dialog().open(Some(self), gio::Cancellable::NONE, move |result| {
            window.on_open_chooser_response(result);
        });
    }

    fn on_open_chooser_response(&self, result: Result<gio::File, glib::Error>) {
        match result {
            Err(err) => dialog_failed(&err, "Could not open file"),
            Ok(file) => match file.path() {
                Some(path) => {
                    log::debug!("File selected: {}", path.display());
                    self.open_database_in_window(&path);
                }
                None => {
                    log::error!("File does not have a path, is in a virtual file system?");
                    self.say_no_path(Window::choose_database);
                }
            },
        }
    }

    fn open_in_new_window(&self, path: &Path) {
        if let Some(app) = self.application() {
            let window = crate::application::new_window(&app);
            window.start_database_opening_routine(path);
            window.present();
        }
    }

    /// `_open_database_in_window`: a window with a safe keeps it unless that
    /// loses nothing.
    pub fn open_database_in_window(&self, path: &Path) {
        // Open somewhere else: that is where to go. Unless it is open here, and
        // the other is only a page asking for it.
        let here = self
            .unlocked_safe()
            .is_some_and(|safe| crate::safe::same_file(&safe.path(), path));
        if let Some(other) = self
            .application()
            .filter(|_| !here)
            .and_then(|app| crate::application::window_holding(&app, path, Some(self)))
        {
            other.show_safe();
            return;
        }
        let Some(safe) = self.unlocked_safe() else {
            if self.is_asking_for(path) {
                self.show_safe();
            } else {
                self.start_database_opening_routine(path);
            }
            return;
        };
        if safe.is_locked() && safe.is_busy() {
            // Whether locking could save everything is not known yet.
            let (window, path) = (self.clone(), path.to_owned());
            safe.when_idle(Box::new(move || window.open_database_in_window(&path)));
            return;
        }
        let is_current = crate::safe::same_file(&safe.path(), path);

        if safe.is_locked() {
            if safe.is_dirty() && !is_current {
                self.open_in_new_window(path);
            } else if is_current {
                self.set_view(View::UnlockDatabase);
                self.show_safe();
            } else {
                if config_manager::get_save_automatically() {
                    safe.auto_save();
                }
                safe.dispose();
                self.set_unlocked_safe(None);
                self.start_database_opening_routine(path);
            }
        } else if !is_current {
            self.open_in_new_window(path);
        } else {
            self.show_safe();
        }
    }

    /// Shows the unlock page for the safe at `path`.
    pub fn start_database_opening_routine(&self, path: &Path) {
        let file = gio::File::for_path(path);
        let page = UnlockDatabase::new(self, &file);
        self.imp()._unlock_database_bin.set_child(Some(&page));
        self.set_view(View::UnlockDatabase);
        page.grab_entry_focus();
    }

    fn choose_new_database(&self) {
        let window = self.clone();
        create_dialog().save(Some(self), gio::Cancellable::NONE, move |result| {
            window.on_create_chooser_response(result);
        });
    }

    fn on_create_chooser_response(&self, result: Result<gio::File, glib::Error>) {
        let file = match result {
            Ok(file) => file,
            Err(err) => return dialog_failed(&err, "Could not save file"),
        };
        match file.path() {
            Some(path) => self.create_database_in_window(&path),
            // Python fails with a traceback here.
            None => self.say_no_path(Window::choose_new_database),
        }
    }

    /// The window choice of `_on_create_filechooser_response`.
    pub fn create_database_in_window(&self, path: &Path) {
        let Some(app) = self.application() else {
            return;
        };
        if crate::application::is_safe_open(&app, path) {
            let open = path.to_owned();
            self.notify_with_button(
                &gettext(
                    "Cannot create a Safe over an open one. Choose another name, or close that Safe first.",
                ),
                &gettext("_Show Safe"),
                move |window| window.open_database_in_window(&open),
            );
            return;
        }
        let Some(safe) = self.unlocked_safe() else {
            self.create_new_database(path);
            return;
        };
        if safe.is_locked() && safe.is_busy() {
            let (window, path) = (self.clone(), path.to_owned());
            safe.when_idle(Box::new(move || window.create_database_in_window(&path)));
            return;
        }

        // A locked safe that is dirty holds what could not be saved, and saving
        // again takes unlocking it. Python drops it here.
        if safe.is_locked() && !safe.is_dirty() {
            safe.dispose();
            self.set_unlocked_safe(None);
            self.create_new_database(path);
        } else {
            let window = crate::application::new_window(&app);
            window.create_new_database(path);
            window.present();
        }
    }

    /// Shows the page that makes a new safe at `path`. Python copies a stock
    /// database with a publicly known password there first.
    pub fn create_new_database(&self, path: &Path) {
        if !path.parent().is_some_and(Path::is_dir) {
            log::error!("No directory for {}", path.display());
            self.invoke_initial_screen();
            self.notify_with_button(
                &gettext("Could not create new Safe: that folder is not there"),
                &gettext("_Choose Another"),
                Window::choose_new_database,
            );
            return;
        }
        let page = CreateDatabase::new(path);
        self.set_create_page(&page);
        self.set_view(View::CreateDatabase);
        // Showing the page moves the focus to the second row.
        page.imp().password_row.grab_focus();
    }

    /// The view of the safe this window has unlocked.
    pub fn unlocked_database(&self) -> Option<UnlockedDatabase> {
        self.imp().unlocked_db_bin.child().and_downcast()
    }

    fn save_window_size(&self) {
        let (width, height) = (self.width(), self.height());
        if width <= 0 || height <= 0 {
            // Hidden: its size was saved when it was hidden. Python stores the
            // zeros, and the next window opens as small as it can be.
            return;
        }
        log::debug!("Saving window geometry: ({width}, {height})");
        config_manager::set_window_size(width, height);
    }

    /// Closes for real, even when running in the background is enabled.
    pub fn close_for_quit(&self) {
        self.refuse_browsers();
        // A window with a dialog open answers close() by closing the dialog
        // and nothing else.
        for _attempt in 0..8 {
            let Some(dialog) = self.visible_dialog() else {
                break;
            };
            dialog.force_close();
        }
        self.imp().quitting.set(true);
        if self.is_realized() {
            self.close();
        } else if !self.handle_close_request() {
            // GTK ignores close() on a window that was never shown, as after
            // starting minimized. Python cannot be quit from the tray then.
            self.destroy();
        }
    }

    /// Ends the questions about browsers that ask for this window's safe. More
    /// may be waiting than the one that is shown, and each would come up in turn
    /// and take the place of closing.
    fn refuse_browsers(&self) {
        if let Some(session) = self.unlocked_safe().and_then(|safe| safe.session()) {
            crate::browser::service::refuse_questions(&session);
        }
    }

    /// Closes a window with unsaved changes, discarding them.
    pub fn force_close(&self) {
        if let Some(safe) = self.unlocked_safe() {
            safe.mark_clean();
        }
        self.close_for_quit();
    }

    /// `do_close_request`; true keeps the window.
    fn handle_close_request(&self) -> bool {
        let quitting = self.imp().quitting.get();
        // Without a tray to come back from, closing is closing.
        if !quitting && crate::tray::can_hide() {
            // Hide rather than close, so a browser extension keeps being
            // served. Nothing needs saving: the process stays.
            self.save_window_size();
            self.set_visible(false);
            log::debug!("Window hidden; still running in the background");
            return true;
        }

        if let Some(safe) = self.unlocked_safe() {
            if safe.is_locked() && safe.is_busy() {
                // Still being saved by locking. What there is to say about it
                // is known afterward.
                self.imp().quitting.set(false);
                let window = self.clone();
                safe.when_idle(Box::new(move || {
                    window.imp().quitting.set(quitting);
                    window.close();
                }));
                return true;
            }
        }

        if !self.unlocked_safe().is_some_and(|safe| safe.is_dirty()) {
            self.save_window_size();
            return false;
        }

        // Not closing yet, and perhaps not at all. Left set, a later press of
        // the close button would quit an application meant to stay.
        self.imp().quitting.set(false);

        // What there is to ask cannot be asked in a hidden window.
        let locked = self.unlocked_safe().is_some_and(|safe| safe.is_locked());
        if (locked || !config_manager::get_save_automatically()) && !self.is_visible() {
            self.present();
        }

        let safe = self.unlocked_safe();
        if let Some(safe) = safe.filter(|safe| safe.is_locked()) {
            // Locked and holding what could not be saved: there is nothing to
            // save with until it is unlocked.
            safe.present_unsaved_dialog(true);
        } else if config_manager::get_save_automatically() {
            self.save_and_close(quitting, false);
        } else if self.visible_dialog().is_none() {
            SaveDialog::new(self, quitting).present(Some(self));
        }
        true
    }

    /// Saves what is unsaved, then closes; says why if it cannot be saved.
    pub fn save_and_close(&self, quitting: bool, asked: bool) {
        self.save_and_close_attempt(quitting, asked, 3);
    }

    fn save_and_close_attempt(&self, quitting: bool, asked: bool, attempts: u32) {
        let Some(safe) = self.unlocked_safe() else {
            self.imp().quitting.set(quitting);
            self.close();
            return;
        };
        let window = self.clone();
        let saved_safe = safe.clone();
        safe.save(
            asked,
            Box::new(move |saved| {
                if saved {
                    // GTK ignores close() from within close-request, so this must
                    // not depend on the save finishing later.
                    glib::idle_add_local_once(move || {
                        // One may have asked while the safe was being saved.
                        window.refuse_browsers();
                        window.imp().quitting.set(quitting);
                        window.close();
                    });
                } else if !saved_safe.has_problem() && attempts > 1 {
                    // Something was changed while the save was being written.
                    window.save_and_close_attempt(quitting, asked, attempts - 1);
                } else {
                    if !window.is_visible() {
                        window.present();
                    }
                    saved_safe.present_unsaved_dialog(true);
                }
            }),
        );
    }

    fn add_simple_action(
        &self,
        name: &str,
        parameter_type: Option<&glib::VariantTy>,
        activate: impl Fn(&Self, &gio::SimpleAction, Option<&glib::Variant>) + 'static,
    ) -> gio::SimpleAction {
        let action = gio::SimpleAction::new(name, parameter_type);
        let weak = self.downgrade();
        action.connect_activate(move |action, param| {
            if let Some(window) = weak.upgrade() {
                activate(&window, action, param);
            }
        });
        self.add_action(&action);
        action
    }

    fn setup_actions(&self) {
        self.add_action(&config_manager::settings().create_action(config_manager::SORT_ORDER));

        self.add_simple_action(
            "db.selection",
            Some(glib::VariantTy::STRING),
            Self::execute_database_action,
        );

        self.add_simple_action("about", None, |window, _, _| {
            about_dialog().present(Some(window));
        });

        self.add_simple_action("settings", None, |window, _, _| {
            if window.visible_dialog().is_none() {
                let dialog = SettingsDialog::default();
                dialog.show_paired_browsers(window.unlocked_safe().and_then(|safe| safe.session()));
                dialog.present(Some(window));
            }
        });

        let go_back = self.add_simple_action("go_back", None, |window, _, _| window.go_back());
        // Disabled under a dialog, so as not to consume its Escape.
        self.connect_visible_dialog_notify(move |window| {
            go_back.set_enabled(window.visible_dialog().is_none());
        });

        self.add_simple_action(
            "open_database",
            Some(glib::VariantTy::STRING),
            |window, _, param| match param.and_then(glib::Variant::str) {
                Some(path) if !path.is_empty() => {
                    window.open_database_in_window(Path::new(path));
                }
                _ => window.choose_database(),
            },
        );

        // `db.save_dirty` differs from `db.save` in starting out disabled: the
        // main menu uses it to tell whether there is anything to save. The
        // unlocked safe enables it while it is dirty.
        for name in DATABASE_ACTIONS {
            let action = self.add_simple_action(name, None, Self::execute_database_action);
            if *name == "db.save_dirty" {
                action.set_enabled(false);
            }
        }
    }

    fn execute_database_action(&self, action: &gio::SimpleAction, param: Option<&glib::Variant>) {
        let Some(safe) = self.unlocked_safe() else {
            return;
        };
        safe.start_lock_timer();
        let name = action.name();
        // TODO Actions should be disabled instead.
        if name == "db.lock" {
            safe.lock();
        } else if !safe.is_locked() {
            safe.activate(&name, param);
        }
    }

    fn go_back(&self) {
        if self.view() == View::CreateDatabase {
            if let Some(page) = self.create_page() {
                page.go_back();
            }
        } else if let Some(safe) = self.unlocked_safe() {
            if !safe.is_locked() {
                safe.go_back();
            }
        }
    }

    /// Hides the window on unlocking, when configured to. Gated on running in
    /// the background, without which there would be no way to get it back.
    fn minimize_after_unlock(&self) {
        if !config_manager::get_minimize_after_unlock() {
            return;
        }
        if !crate::tray::can_hide() {
            log::debug!("Not minimizing after unlock: there is no tray to come back from");
            return;
        }
        // Deferred so that the stack finishes switching first.
        let window = self.clone();
        glib::idle_add_local_once(move || {
            window.save_window_size();
            window.set_visible(false);
            log::debug!("Window hidden after unlock");
        });
    }
}
