// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/provider/file_provider.py`: the key file row of the unlock page,
//! the create page and the safe settings, and the bytes of the file chosen in
//! it.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};
use zeroize::Zeroizing;

use crate::config_manager;
use crate::safe::KeyChange;

/// The provider's name in the saved configuration, as in Python.
pub const CONFIG_NAME: &str = "FileProvider";

/// Bytes of a generated key file.
const KEYFILE_BYTES: usize = 128;

#[derive(Default)]
struct Selection {
    chosen: Option<(PathBuf, Zeroizing<Vec<u8>>)>,
    /// A file was chosen and is being read.
    loading: bool,
    /// The safe has a key already, and what is to become of it if no file is
    /// chosen.
    current: Option<Current>,
    /// Counts choices, so that a file read late does not undo a later one.
    generation: u64,
}

#[derive(Clone, Copy, PartialEq)]
enum Current {
    Kept,
    Removed,
}

struct Parts {
    row: adw::ActionRow,
    clear: gtk::Button,
    empty_subtitle: &'static str,
    selection: RefCell<Selection>,
}

/// One key file row and what is chosen in it.
#[derive(Clone)]
pub struct KeyfileRow(Rc<Parts>);

fn flat_button(icon: &str, tooltip: &str) -> gtk::Button {
    let button = gtk::Button::builder()
        .icon_name(icon)
        .tooltip_text(gettext(tooltip))
        .valign(gtk::Align::Center)
        .build();
    // Not `css_classes`, which would drop the `image-button` class.
    button.add_css_class("flat");
    button
}

fn key_file_filters() -> gio::ListStore {
    let filter = gtk::FileFilter::new();
    filter.add_mime_type("application/octet-stream");
    filter.add_mime_type("application/x-keepass2");
    filter.add_mime_type("text/plain");
    filter.add_mime_type("application/x-iwork-keynote-sffkey");
    filter.set_name(Some(&gettext("Keyfile")));
    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&filter);
    filters
}

fn window_of(widget: &impl IsA<gtk::Widget>) -> Option<gtk::Window> {
    widget.root().and_downcast()
}

fn report(err: &glib::Error, what: &str) {
    if !err.matches(gtk::DialogError::Dismissed) {
        log::error!("{what}: {err}");
    }
}

/// Writes a new key file that only its owner can read.
fn generate(path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut bytes = Zeroizing::new(vec![0u8; KEYFILE_BYTES]);
    getrandom::fill(&mut bytes).map_err(|err| std::io::Error::other(err.to_string()))?;
    // Written aside and renamed, so that replacing an older one is complete or
    // not at all.
    let partial = path.with_extension("partial");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&partial)?;
    let written = file
        .write_all(&bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&partial, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    written
}

impl KeyfileRow {
    fn new(empty_subtitle: &'static str, first: gtk::Button) -> Self {
        let row = adw::ActionRow::builder()
            .title(gettext("Keyfile"))
            .subtitle(gettext(empty_subtitle))
            .use_markup(false)
            .build();
        row.add_suffix(&first);
        let clear = flat_button("edit-delete-symbolic", "Clear Keyfile");
        clear.set_visible(false);
        row.add_suffix(&clear);
        let this = Self(Rc::new(Parts {
            row,
            clear: clear.clone(),
            empty_subtitle,
            selection: RefCell::default(),
        }));
        let weak = Rc::downgrade(&this.0);
        clear.connect_clicked(move |_| {
            if let Some(parts) = weak.upgrade() {
                KeyfileRow(parts).on_clear();
            }
        });
        this
    }

    /// The unlock page's row, with the key file last used for `safe` chosen if
    /// it is still there.
    pub fn for_unlocking(safe: Option<&Path>) -> Self {
        let open = flat_button("folder-open-symbolic", "Select Keyfile");
        let this = Self::new("Select keyfile", open.clone());
        let weak = Rc::downgrade(&this.0);
        open.connect_clicked(move |button| {
            let dialog = gtk::FileDialog::builder()
                .title(gettext("Select Keyfile"))
                .filters(&key_file_filters())
                .build();
            let weak = weak.clone();
            dialog.open(
                window_of(button).as_ref(),
                gio::Cancellable::NONE,
                move |result| match result {
                    Ok(file) => {
                        if let (Some(parts), Some(path)) = (weak.upgrade(), file.path()) {
                            KeyfileRow(parts).select(&path);
                        }
                    }
                    Err(err) => report(&err, "Could not open file"),
                },
            );
        });
        let remembered = safe
            .and_then(|safe| config_manager::get_provider_config(safe, CONFIG_NAME))
            .and_then(|config| Some(PathBuf::from(config.get("url")?.as_str()?)));
        if let Some(path) = remembered.filter(|path| path.exists()) {
            this.select(&path);
        }
        this
    }

    /// The row of the create page and of the safe settings.
    pub fn for_creating() -> Self {
        let new = flat_button("document-new-symbolic", "Generate Keyfile");
        let this = Self::new("Use a file to increase security", new.clone());
        let weak = Rc::downgrade(&this.0);
        new.connect_clicked(move |button| {
            let dialog = gtk::FileDialog::builder()
                .title(gettext("Generate Keyfile"))
                .accept_label(gettext("_Generate"))
                .initial_name(gettext("Keyfile"))
                .filters(&key_file_filters())
                .build();
            let weak = weak.clone();
            dialog.save(
                window_of(button).as_ref(),
                gio::Cancellable::NONE,
                move |result| match result {
                    Ok(file) => {
                        if let (Some(parts), Some(path)) = (weak.upgrade(), file.path()) {
                            KeyfileRow(parts).generate_at(&path);
                        }
                    }
                    Err(err) => report(&err, "Could not save file"),
                },
            );
        });
        this
    }

    pub fn widget(&self) -> &adw::ActionRow {
        &self.0.row
    }

    /// Says whether the safe being changed has a key besides its password. It is
    /// kept unless the user removes or replaces it.
    pub fn set_current(&self, has_key: bool) {
        self.clear();
        self.0.selection.borrow_mut().current = has_key.then_some(Current::Kept);
        self.update();
    }

    /// What the row asks for in the safe settings.
    pub fn change(&self) -> KeyChange<Zeroizing<Vec<u8>>> {
        let selection = self.0.selection.borrow();
        match (&selection.chosen, selection.current) {
            (Some((_, bytes)), _) => KeyChange::Set(bytes.clone()),
            (None, Some(Current::Removed)) => KeyChange::Remove,
            (None, _) => KeyChange::Keep,
        }
    }

    pub fn has_current(&self) -> bool {
        self.0.selection.borrow().current.is_some()
    }

    /// Waits for a file that is being read. False if it could not be: going on
    /// would leave out a key that the user chose.
    pub async fn settled(&self) -> bool {
        if !self.0.selection.borrow().loading {
            return true;
        }
        while self.0.selection.borrow().loading {
            glib::timeout_future(std::time::Duration::from_millis(20)).await;
        }
        self.0.selection.borrow().chosen.is_some()
    }

    fn update(&self) {
        let selection = self.0.selection.borrow();
        let clear = &self.0.clear;
        let name = selection.chosen.as_ref().map(|(path, _)| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        });
        let (subtitle, icon, tooltip) = match (name, selection.current) {
            (Some(name), _) => (name, "edit-delete-symbolic", "Clear Keyfile"),
            (None, None) => (
                gettext(self.0.empty_subtitle),
                "edit-delete-symbolic",
                "Clear Keyfile",
            ),
            // Not in the Python application, which drops the key silently.
            (None, Some(Current::Kept)) => (
                gettext("In use, and kept unless you replace or remove it"),
                "edit-delete-symbolic",
                "Remove Keyfile",
            ),
            (None, Some(Current::Removed)) => (
                gettext("Will be removed when you apply the changes"),
                "edit-undo-symbolic",
                "Keep Keyfile",
            ),
        };
        self.0.row.set_subtitle(&subtitle);
        self.0.row.set_sensitive(!selection.loading);
        clear.set_icon_name(icon);
        clear.set_tooltip_text(Some(&gettext(tooltip)));
        clear.set_visible(selection.chosen.is_some() || selection.current.is_some());
    }

    /// The button beside the row.
    fn on_clear(&self) {
        let next = {
            let selection = self.0.selection.borrow();
            match (&selection.chosen, selection.current) {
                (None, Some(Current::Kept)) => Some(Current::Removed),
                (_, Some(_)) => Some(Current::Kept),
                (_, None) => None,
            }
        };
        self.clear();
        self.0.selection.borrow_mut().current = next;
        self.update();
    }

    /// The bytes of the chosen file.
    pub fn key(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.0
            .selection
            .borrow()
            .chosen
            .as_ref()
            .map(|chosen| chosen.1.clone())
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.0
            .selection
            .borrow()
            .chosen
            .as_ref()
            .map(|chosen| chosen.0.clone())
    }

    pub fn clear(&self) {
        {
            let mut selection = self.0.selection.borrow_mut();
            selection.chosen = None;
            selection.loading = false;
            selection.generation += 1;
        }
        self.update();
    }

    /// Makes a new key file at `path` and chooses it.
    pub fn generate_at(&self, path: &Path) {
        match generate(path) {
            Ok(()) => self.select(path),
            Err(err) => {
                log::error!("Could not create keyfile: {err}");
                if let Some(window) =
                    window_of(&self.0.row).and_downcast::<crate::widgets::window::Window>()
                {
                    window.send_notification(&gettext("Could not create keyfile"));
                }
            }
        }
    }

    /// Chooses the file at `path`. The row is insensitive while it is read.
    pub fn select(&self, path: &Path) {
        let generation = {
            let mut selection = self.0.selection.borrow_mut();
            selection.chosen = None;
            selection.loading = true;
            selection.generation += 1;
            selection.generation
        };
        self.update();
        let file = gio::File::for_path(path);
        let path = path.to_owned();
        let this = self.clone();
        glib::spawn_future_local(async move {
            let bytes = file.load_bytes_future().await;
            if this.0.selection.borrow().generation != generation {
                return;
            }
            match bytes {
                Ok((bytes, _)) => {
                    {
                        let mut selection = this.0.selection.borrow_mut();
                        selection.chosen = Some((path, Zeroizing::new(bytes.to_vec())));
                        selection.loading = false;
                    }
                    this.update();
                }
                Err(err) => {
                    log::error!("Could not set keyfile hash: {err}");
                    this.clear();
                    if let Some(window) =
                        window_of(&this.0.row).and_downcast::<crate::widgets::window::Window>()
                    {
                        window.send_notification(&gettext("Could not load keyfile"));
                    }
                }
            }
        });
    }
}
