// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/provider/pkcs11_provider.py`: the smart card row of the unlock
//! page, the create page and the safe settings. The card is only spoken to on
//! other threads.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};
use zeroize::Zeroizing;

use super::card::{self, CardError};
use crate::config_manager;
use crate::safe::KeyChange;

/// The provider's name in the saved configuration, as in Python.
pub const CONFIG_NAME: &str = "Pkcs11Provider";

#[derive(Default)]
struct State {
    labels: Vec<String>,
    /// Entries before the certificates.
    offset: u32,
    /// The safe has a smart card part already.
    has_current: bool,
    /// The certificate this safe was opened with last.
    preferred: Option<String>,
    scanning: bool,
}

struct Parts {
    row: adw::ComboRow,
    stack: gtk::Stack,
    button: gtk::Button,
    subtitle: &'static str,
    /// What is signed is to lock a safe and not to open one.
    locking: bool,
    state: RefCell<State>,
    filling: Cell<bool>,
}

#[derive(Clone)]
pub struct SmartCardRow(Rc<Parts>);

/// How long a module may take before it is given up for hanging. A card is
/// slow, and a PIN may have to be confirmed on the reader.
const PATIENCE: Duration = Duration::from_secs(30);

/// Runs `job` on another thread. A module that hangs keeps that thread, but
/// not the page that waits for it.
async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, CardError> + Send + 'static,
) -> Result<T, CardError> {
    glib::future_with_timeout(patience(), gio::spawn_blocking(job))
        .await
        .unwrap_or_else(|_| {
            Ok(Err(CardError::Failed(
                "the smart card does not answer".into(),
            )))
        })
        .unwrap_or_else(|_| Err(CardError::Failed("the smart card thread failed".into())))
}

thread_local! {
    static SHORT_PATIENCE: Cell<Option<Duration>> = const { Cell::new(None) };
}

fn patience() -> Duration {
    SHORT_PATIENCE.with(Cell::get).unwrap_or(PATIENCE)
}

/// For tests, which do not want to wait as long.
pub fn set_patience(patience: Option<Duration>) {
    SHORT_PATIENCE.with(|short| short.set(patience));
}

impl SmartCardRow {
    fn new(subtitle: &'static str, locking: bool) -> Self {
        let row = adw::ComboRow::builder()
            .title(gettext("Smartcard"))
            .subtitle(gettext(subtitle))
            .use_markup(false)
            .build();
        let button = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .tooltip_text(gettext("Refresh Certificate List"))
            .valign(gtk::Align::Center)
            .build();
        button.add_css_class("flat");
        // The stack swaps the button for a spinner while the card is scanned.
        let stack = gtk::Stack::new();
        stack.add_named(&button, Some("button"));
        stack.add_named(&adw::Spinner::new(), Some("spinner"));
        stack.set_visible_child(&button);
        row.add_suffix(&stack);
        let this = Self(Rc::new(Parts {
            row,
            stack,
            button: button.clone(),
            subtitle,
            locking,
            state: RefCell::default(),
            filling: Cell::new(false),
        }));
        this.fill();
        let weak = Rc::downgrade(&this.0);
        button.connect_clicked(move |_| {
            if let Some(parts) = weak.upgrade() {
                SmartCardRow(parts).refresh();
            }
        });
        this
    }

    /// The unlock page's row, which remembers the certificate of `safe`.
    pub fn for_unlocking(safe: Option<&Path>) -> Self {
        let this = Self::new("Select certificate", false);
        let preferred = safe
            .and_then(|safe| config_manager::get_provider_config(safe, CONFIG_NAME))
            .and_then(|config| Some(config.get("label")?.as_str()?.to_owned()));
        if let Some(label) = preferred {
            this.0
                .row
                .set_subtitle(&gettext("Last used: {label}").replace("{label}", &label));
            this.0.state.borrow_mut().preferred = Some(label);
            this.look_quietly();
        } else if card::loaded() {
            this.look_quietly();
        }
        this
    }

    /// The row of the create page and of the safe settings.
    pub fn for_creating() -> Self {
        let this = Self::new("Use a smartcard", true);
        if card::loaded() {
            this.look_quietly();
        }
        this
    }

    pub fn widget(&self) -> &adw::ComboRow {
        &self.0.row
    }

    /// Says whether the safe being changed uses a smart card.
    pub fn set_current(&self, has_card: bool) {
        self.0.state.borrow_mut().has_current = has_card;
        self.fill();
        self.0.row.set_selected(0);
    }

    fn fill(&self) {
        let parts = &self.0;
        let selected = self.selected_label();
        let model = gtk::StringList::new(&[]);
        let preselect;
        {
            let mut state = parts.state.borrow_mut();
            if state.has_current {
                // Not in the Python application, which drops the card unless
                // it is chosen again.
                model.append(&gettext("Keep the Smartcard in Use"));
                model.append(&gettext("Remove the Smartcard"));
                state.offset = 2;
            } else {
                model.append(&gettext("No Smartcard"));
                state.offset = 1;
            }
            for label in &state.labels {
                model.append(label);
            }
            // What was chosen stays chosen; else, when unlocking, what this
            // safe was opened with last.
            preselect = selected
                .or_else(|| state.preferred.clone())
                .and_then(|label| state.labels.iter().position(|l| *l == label))
                .map(|position| state.offset + position as u32);
        }
        parts.filling.set(true);
        parts.row.set_model(Some(&model));
        parts.row.set_selected(preselect.unwrap_or(0));
        parts.filling.set(false);
    }

    /// The certificate chosen.
    pub fn selected_label(&self) -> Option<String> {
        let selected = self.0.row.selected();
        let state = self.0.state.borrow();
        if state.offset == 0 || selected == gtk::INVALID_LIST_POSITION {
            return None;
        }
        let index = selected.checked_sub(state.offset)?;
        state.labels.get(index as usize).cloned()
    }

    fn set_scanning(&self, scanning: bool) {
        self.0.state.borrow_mut().scanning = scanning;
        let child: gtk::Widget = if scanning {
            match self.0.stack.child_by_name("spinner") {
                Some(spinner) => spinner,
                None => return,
            }
        } else {
            self.0.button.clone().upcast()
        };
        self.0.stack.set_visible_child(&child);
    }

    fn set_labels(&self, labels: Vec<String>) {
        let empty = labels.is_empty();
        self.0.state.borrow_mut().labels = labels;
        self.fill();
        if empty {
            self.0.row.set_subtitle(&gettext("No RSA Certificate"));
        } else if self.selected_label().is_some() {
            self.0.row.set_subtitle(&gettext(self.0.subtitle));
        }
    }

    /// Lists the certificates if that needs neither a PIN nor a dialog.
    fn look_quietly(&self) {
        let this = self.clone();
        self.set_scanning(true);
        glib::spawn_future_local(async move {
            let found = blocking(card::scan).await;
            this.set_scanning(false);
            if let Ok(labels) = found {
                this.set_labels(labels);
            }
        });
    }

    /// The refresh button.
    pub fn refresh(&self) {
        if self.0.state.borrow().scanning {
            return;
        }
        let this = self.clone();
        self.set_scanning(true);
        glib::spawn_future_local(async move {
            let found = blocking(card::scan).await;
            this.set_scanning(false);
            match found {
                Ok(labels) => this.set_labels(labels),
                Err(CardError::NeedsPin) => this.ask_pin(),
                Err(err) => {
                    log::warn!("Could not read a smart card: {err}");
                    let dialog = adw::AlertDialog::new(
                        Some(&gettext("No smartcard present")),
                        Some(&gettext("Please insert smartcard and retry.")),
                    );
                    dialog.add_response("ok", &gettext("_OK"));
                    dialog.add_response("retry", &gettext("_Retry"));
                    dialog.set_response_appearance("retry", adw::ResponseAppearance::Suggested);
                    dialog.set_default_response(Some("retry"));
                    let again = this.clone();
                    dialog.connect_response(Some("retry"), move |_, _| again.refresh());
                    dialog.present(Some(&this.0.row));
                }
            }
        });
    }

    fn ask_pin(&self) {
        let (list, entry) = super::rows::password_list(&gettext("Passphrase"));
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Unlock")),
            Some(&gettext("Unlock your smartcard")),
        );
        dialog.add_response("cancel", &gettext("_Cancel"));
        dialog.add_response("unlock", &gettext("_Unlock"));
        dialog.set_default_response(Some("unlock"));
        dialog.set_close_response("cancel");
        dialog.set_extra_child(Some(&list));
        dialog.set_focus(Some(&entry));
        let this = self.clone();
        dialog.connect_response(None, move |_, response| {
            let pin = Zeroizing::new(entry.text().to_string());
            entry.set_text("");
            if response == "unlock" {
                this.login(pin);
            }
        });
        dialog.present(Some(&self.0.row));
    }

    fn login(&self, pin: Zeroizing<String>) {
        let this = self.clone();
        self.set_scanning(true);
        glib::spawn_future_local(async move {
            let found = blocking(move || card::login(pin)).await;
            this.set_scanning(false);
            match found {
                Ok(labels) => this.set_labels(labels),
                Err(err) => {
                    log::warn!("Could not log in to the smart card: {err}");
                    let message = match err {
                        CardError::PinBlocked => {
                            gettext("The smartcard is blocked after too many wrong passphrases")
                        }
                        _ => gettext("Failed to unlock Smartcard"),
                    };
                    super::rows::notify(&this.0.row, &message);
                }
            }
        });
    }

    /// Waits for a scan that is under way.
    pub async fn settled(&self) {
        while self.0.state.borrow().scanning {
            glib::timeout_future(Duration::from_millis(20)).await;
        }
    }

    /// The signature of the chosen certificate; `None` if none is chosen.
    pub async fn signature(&self) -> Result<Option<Zeroizing<Vec<u8>>>, CardError> {
        self.settled().await;
        let Some(label) = self.selected_label() else {
            return Ok(None);
        };
        let sign = if self.0.locking {
            card::sign_to_lock
        } else {
            card::sign
        };
        blocking(move || sign(&label)).await.map(Some)
    }

    /// What the row asks for in the safe settings.
    pub async fn change(&self) -> Result<KeyChange<Zeroizing<Vec<u8>>>, CardError> {
        if let Some(signature) = self.signature().await? {
            return Ok(KeyChange::Set(signature));
        }
        let remove = self.0.state.borrow().has_current && self.0.row.selected() == 1;
        Ok(if remove {
            KeyChange::Remove
        } else {
            KeyChange::Keep
        })
    }

    pub fn clear(&self) {
        self.0.row.set_selected(0);
    }
}
