// SPDX-License-Identifier: GPL-3.0-only
//! The requests of the protocol and their replies.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::{json, Map, Value};

use super::crypto::{increment_nonce, NaclBox, SecretKey, KEY_LENGTH, NONCE_LENGTH};
use super::matching::url_matches;
use super::store::pairing_label;
use crate::model::{has_reference, EntryRef, GroupRef};
use crate::{generate_password, GeneratorSettings, OtpKind, Safe, Uuid};

/// The level of the protocol that is implemented. The extension reads it from
/// `version` and switches features on by it, so it is not Cipher's version.
pub const PROTOCOL_VERSION: &str = "2.7.0";

/// The requests that are answered, sent in the handshake.
pub const FEATURES: [&str; 11] = [
    "change-public-keys",
    "get-databasehash",
    "associate",
    "test-associate",
    "get-logins",
    "set-login",
    "get-totp",
    "get-database-groups",
    "create-new-group",
    "generate-password",
    "lock-database",
];

/// What a browser may call itself in the question to the user. Any program can
/// ask, and one that chose its own words could pass for a part of Cipher or for
/// another computer ("Firefox on my-phone").
const BROWSER_NAMES: [&str; 21] = [
    "Basilisk",
    "Brave",
    "Chrome",
    "Chromium",
    "Edge",
    "Firefox",
    "Firefox Developer Edition",
    "Firefox Nightly",
    "Floorp",
    "GNU IceCat",
    "IceCat",
    "Iceweasel",
    "LibreWolf",
    "Mullvad Browser",
    "Opera",
    "Pale Moon",
    "Tor Browser",
    "Vivaldi",
    "Waterfox",
    "Zen",
    "Zen Browser",
];
/// How many browsers can be waiting for the user's answer.
pub const MAX_WAITING_PAIRINGS: usize = 4;
/// Attributes with this start hold further URLs, as KeePassXC and
/// Keepass2Android have it.
const EXTRA_URL_PREFIX: &str = "KP2A_URL";
/// The shortest time between two requests to unlock.
const UNLOCK_INTERVAL: Duration = Duration::from_secs(3);
const MAX_CLIENTS: usize = 32;
const MAX_GROUP_DEPTH: usize = 32;
/// How deep the listed tree goes. Every level is two in JSON, whose readers
/// commonly stop at 128.
const MAX_TREE_DEPTH: usize = 60;

/// The protocol's error codes, as the extension knows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    Unknown = 0,
    DatabaseNotOpened = 1,
    ClientPublicKeyNotReceived = 3,
    CannotDecryptMessage = 4,
    ActionCancelledOrDenied = 6,
    AssociationFailed = 8,
    EncryptionKeyUnrecognized = 10,
    IncorrectAction = 12,
    EmptyMessageReceived = 13,
    NoUrlProvided = 14,
    NoLoginsFound = 15,
    CannotCreateNewGroup = 17,
    NoValidUuidProvided = 18,
}

impl ErrorCode {
    pub fn message(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown error",
            Self::DatabaseNotOpened => "Database not opened",
            Self::ClientPublicKeyNotReceived => "Client public key not received",
            Self::CannotDecryptMessage => "Cannot decrypt message",
            Self::ActionCancelledOrDenied => "Action cancelled or denied",
            Self::AssociationFailed => "Cipher association failed, try again",
            Self::EncryptionKeyUnrecognized => "Encryption key is not recognized",
            Self::IncorrectAction => "Incorrect action",
            Self::EmptyMessageReceived => "Empty message received",
            Self::NoUrlProvided => "No URL provided",
            Self::NoLoginsFound => "No logins found",
            Self::CannotCreateNewGroup => "Cannot create new group",
            Self::NoValidUuidProvided => "No valid UUID provided",
        }
    }
}

struct Failure {
    code: ErrorCode,
    message: &'static str,
    /// Cipher's own, for a browser that knows of it.
    reason: Option<&'static str>,
}

impl From<ErrorCode> for Failure {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            message: code.message(),
            reason: None,
        }
    }
}

fn failure(code: ErrorCode, message: &'static str) -> Failure {
    Failure {
        code,
        message,
        reason: None,
    }
}

/// A pairing that was turned away without asking the user. The code is that of
/// a refusal; the `reason`, which KeePassXC's clients ignore, says that it is
/// only for now.
fn not_now() -> Failure {
    Failure {
        reason: Some("too-many-requests"),
        ..ErrorCode::ActionCancelledOrDenied.into()
    }
}

/// Why a change was not made or kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SaveError {
    #[error("the safe is locked")]
    Locked,
    #[error("the change could not be saved")]
    NotSaved,
}

impl From<SaveError> for Failure {
    fn from(error: SaveError) -> Self {
        match error {
            SaveError::Locked => ErrorCode::DatabaseNotOpened.into(),
            SaveError::NotSaved => failure(ErrorCode::Unknown, "Cipher could not save the safe"),
        }
    }
}

/// A browser asking to be paired.
#[derive(Clone)]
pub struct PairingRequest {
    /// What the browser says it is, such as `Firefox`, if that is one that is
    /// known. Any program can say so.
    pub browser: Option<String>,
    /// The browser's identification key, in base64. Not for a log: whoever
    /// shows it is taken for that browser.
    pub key: String,
}

impl fmt::Debug for PairingRequest {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("PairingRequest")
            .field("browser", &self.browser)
            .finish_non_exhaustive()
    }
}

/// How a pairing was stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingOutcome {
    /// The name the application gave.
    pub requested: String,
    /// What it is stored as, which is what the browser is told.
    pub stored: String,
}

/// What the application provides: the safe, and whatever needs the user.
pub trait BrowserHost {
    /// Call `read` with the unlocked safe. `false` if there is none.
    fn with_safe(&mut self, read: &mut dyn FnMut(&Safe)) -> bool;

    /// Call `change` with the unlocked safe and, if it returns `true`, save
    /// it. If it returns `false` nothing was changed.
    ///
    /// The browser is told that nothing was stored when this is an error, so
    /// the safe has to be as it was before then, or the change would be saved
    /// later after all. [`Session::edit_and_save`](crate::Session::edit_and_save)
    /// sees to that.
    fn change_safe(&mut self, change: &mut dyn FnMut(&mut Safe) -> bool) -> Result<(), SaveError>;

    /// Ask the user whether this browser may have access. `None` if not, else
    /// the name to show it by, which is made unique here. Up to
    /// [`MAX_WAITING_PAIRINGS`] may be asked about at once, one per client;
    /// the user is to be shown one at a time, and each needs its own yes. The
    /// future is dropped if the client goes away, and the question should go
    /// with it.
    fn approve_pairing(&mut self, request: &PairingRequest)
        -> impl Future<Output = Option<String>>;

    /// A browser was paired.
    fn paired(&mut self, _outcome: &PairingOutcome) {}

    /// Bring up the unlock prompt. Must not wait for the unlock.
    fn request_unlock(&mut self);

    /// Lock the safe; harmless if it is locked.
    fn lock(&mut self);

    /// The toolbar icon color chosen in the settings.
    fn icon_color(&mut self) -> String;

    fn generator_settings(&mut self) -> GeneratorSettings {
        GeneratorSettings::default()
    }

    /// Get the site's icon for an entry, without holding up the reply.
    fn fetch_favicon(&mut self, _entry: Uuid, _url: &str) {}

    fn unix_time(&mut self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs())
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Cipher's own version.
    pub app_version: String,
}

/// Something that happened, to be told to every client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signal {
    DatabaseLocked,
    DatabaseUnlocked,
    IconColor(String),
}

type Closer = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Shared {
    off: bool,
    next: u64,
    closers: BTreeMap<u64, Closer>,
    last_unlock: Option<Instant>,
    /// The connections that the user is being asked about.
    asking: BTreeSet<u64>,
}

/// While it lives its connection asks nothing more, and it takes one of the
/// places. Dropped with the request, also when that is given up halfway.
struct Question(Arc<Mutex<Shared>>, u64);

impl Drop for Question {
    fn drop(&mut self) {
        lock_shared(&self.0).asking.remove(&self.1);
    }
}

/// Browser integration, switched on until [`turn_off`](Self::turn_off).
#[derive(Clone)]
pub struct Integration {
    config: Arc<Config>,
    shared: Arc<Mutex<Shared>>,
}

fn lock_shared(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Integration {
    pub fn new(config: Config) -> Self {
        Self {
            config: Arc::new(config),
            shared: Arc::default(),
        }
    }

    /// A new client.
    pub fn connect(&self) -> Connection {
        let mut shared = lock_shared(&self.shared);
        shared.next += 1;
        Connection {
            integration: self.clone(),
            id: shared.next,
            clients: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn is_on(&self) -> bool {
        !lock_shared(&self.shared).off
    }

    /// Switch integration off for good: no connection answers or signals
    /// anything from now on, and each one's closer is run.
    pub fn turn_off(&self) {
        let closers = {
            let mut shared = lock_shared(&self.shared);
            shared.off = true;
            std::mem::take(&mut shared.closers)
        };
        for closer in closers.into_values() {
            closer();
        }
    }

    /// `None` if this connection is already waiting or too many are: any
    /// local program can come this far, and should not be able to pile up
    /// questions.
    fn ask(&self, connection: u64) -> Option<Question> {
        let mut shared = lock_shared(&self.shared);
        if shared.asking.len() >= MAX_WAITING_PAIRINGS || !shared.asking.insert(connection) {
            return None;
        }
        Some(Question(self.shared.clone(), connection))
    }

    fn may_ask_to_unlock(&self) -> bool {
        let mut shared = lock_shared(&self.shared);
        let now = Instant::now();
        if shared
            .last_unlock
            .is_some_and(|last| now.duration_since(last) < UNLOCK_INTERVAL)
        {
            return false;
        }
        shared.last_unlock = Some(now);
        true
    }
}

/// What [`Connection::start`] came to.
pub enum Handled {
    /// The reply, or `None` to close the connection.
    Reply(Option<Vec<u8>>),
    /// The user has to be asked, with [`PendingPairing::request`], and the
    /// answer given to [`Connection::finish`].
    AskPairing(PendingPairing),
}

/// A pairing that the user has not answered yet. While it lives its
/// connection asks for no other.
pub struct PendingPairing {
    request: PairingRequest,
    question: Question,
    /// The safe that was asked about.
    hash: String,
    client_id: String,
    nonce: [u8; NONCE_LENGTH],
    trigger_unlock: bool,
}

impl PendingPairing {
    pub fn request(&self) -> &PairingRequest {
        &self.request
    }
}

enum Dispatched {
    Reply(Vec<u8>),
    Ask(PendingPairing),
}

/// A client that has exchanged keys.
struct Client {
    sealed: NaclBox,
    /// The pairings, by name and key, this client has shown it holds.
    proven: BTreeSet<(String, String)>,
}

/// The state of one client connection.
pub struct Connection {
    integration: Integration,
    id: u64,
    clients: BTreeMap<String, Client>,
    order: VecDeque<String>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let closer = lock_shared(&self.integration.shared)
            .closers
            .remove(&self.id);
        drop(closer);
    }
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// The extension sends flags as the string `"true"`.
fn flag(object: &Map<String, Value>, key: &str) -> bool {
    matches!(object.get(key), Some(Value::Bool(true)))
        || text(object, key).is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

fn bytes<const N: usize>(base64: &str) -> Option<[u8; N]> {
    BASE64.decode(base64).ok()?.try_into().ok()
}

/// `browserName` of an association request, which Cipher Bridge adds and
/// KeePassXC ignores: one of [`BROWSER_NAMES`], spelled as there.
fn browser_name(payload: &Map<String, Value>) -> Option<String> {
    let name = text(payload, "browserName")?.trim();
    BROWSER_NAMES
        .iter()
        .find(|known| known.eq_ignore_ascii_case(name))
        .map(|&known| known.to_owned())
}

fn id_text(id: Uuid) -> String {
    id.hex().to_ascii_lowercase()
}

fn error_reply(action: &str, failure: &Failure) -> Vec<u8> {
    // The code as a string, as KeePassXC sends it: the extension takes a
    // number 0 to mean that there is no error, and never finishes the request.
    let mut reply = json!({
        "action": action,
        "error": failure.message,
        "errorCode": (failure.code as u8).to_string(),
    });
    if let Some(reason) = failure.reason {
        reply["reason"] = reason.into();
    }
    reply.to_string().into_bytes()
}

fn read<T>(
    host: &mut impl BrowserHost,
    read: impl FnOnce(&Safe) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let mut read = Some(read);
    let mut result = None;
    host.with_safe(&mut |safe| {
        if let Some(read) = read.take() {
            result = Some(read(safe));
        }
    });
    result.unwrap_or_else(|| Err(ErrorCode::DatabaseNotOpened.into()))
}

/// Change the safe and save it. A change that fails halfway leaves nothing
/// behind, and none is begun once integration is off.
fn change<T>(
    integration: &Integration,
    host: &mut impl BrowserHost,
    change: impl FnOnce(&mut Safe) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let mut change = Some(change);
    let mut result = None;
    let saved = host.change_safe(&mut |safe| {
        let Some(change) = change.take() else {
            return false;
        };
        // Held on to, so that `turn_off` on another thread returns either
        // before the change is looked at or after it was made.
        let shared = lock_shared(&integration.shared);
        if shared.off {
            result = Some(Err(ErrorCode::ActionCancelledOrDenied.into()));
            return false;
        }
        let before = safe.document().clone();
        let changed = change(safe);
        drop(shared);
        let keep = changed.is_ok();
        if !keep {
            *safe.document_mut() = before;
        }
        result = Some(changed);
        keep
    });
    match result {
        Some(Err(failure)) => Err(failure),
        Some(Ok(value)) => {
            saved?;
            Ok(value)
        }
        None => Err(ErrorCode::DatabaseNotOpened.into()),
    }
}

fn hash_of(safe: &Safe) -> Result<String, Failure> {
    safe.browser_hash()
        .ok_or_else(|| ErrorCode::DatabaseNotOpened.into())
}

fn recycled(safe: &Safe, id: Uuid) -> bool {
    safe.recycle_bin()
        .is_some_and(|bin| safe.is_inside(id, bin))
}

fn entry_urls(safe: &Safe, entry: EntryRef<'_>) -> Vec<String> {
    let extra = entry
        .attribute_keys()
        .into_iter()
        .filter(|key| key.starts_with(EXTRA_URL_PREFIX))
        .filter_map(|key| entry.field(&key));
    entry
        .url()
        .into_iter()
        .chain(extra)
        .filter(|url| !url.is_empty())
        .map(|url| safe.resolve(&url).to_string())
        .collect()
}

/// The one-time password to fill in now. Not for an HOTP, whose counter
/// would have to be moved on.
fn current_totp(safe: &Safe, id: Uuid, now: u64) -> Option<String> {
    let otp = safe.one_time_password(id)?.ok()?;
    (!matches!(otp.kind, OtpKind::Hotp { .. })).then(|| otp.code(now).to_string())
}

fn login_of(safe: &Safe, entry: EntryRef<'_>, now: u64) -> Option<Value> {
    let id = entry.uuid()?;
    let resolved = |key: &str| safe.resolve(&entry.field(key).unwrap_or_default());
    let group = safe
        .parent_of(id)
        .and_then(|group| safe.group(group))
        .map(|group| group.name())
        .unwrap_or_default();
    Some(json!({
        "login": resolved("UserName").as_str(),
        "name": resolved("Title").as_str(),
        "password": resolved("Password").as_str(),
        "uuid": id_text(id),
        "group": group,
        // Also how the extension learns that there is a one-time password.
        "totp": current_totp(safe, id, now).unwrap_or_default(),
    }))
}

fn describe_group(group: GroupRef<'_>, bin: Option<Uuid>, depth: usize) -> Option<Value> {
    let id = group.uuid()?;
    let children: Vec<Value> = group
        .subgroups()
        .filter(|child| child.uuid() != bin && depth < MAX_TREE_DEPTH)
        .filter_map(|child| describe_group(child, bin, depth + 1))
        .collect();
    Some(json!({"name": group.name(), "uuid": id_text(id), "children": children}))
}

struct NewLogin<'a> {
    url: &'a str,
    login: &'a str,
    password: &'a str,
    uuid: Option<&'a str>,
    group: Option<&'a str>,
}

enum Stored {
    Changed(Uuid),
    Made(Uuid),
    /// There is a live entry with exactly this already.
    There,
}

/// Whether an entry was there once: it is in the recycle bin, or on record as
/// deleted for good.
fn was_deleted(safe: &Safe, id: Uuid) -> bool {
    match safe.entry(id) {
        Some(_) => recycled(safe, id),
        None => safe.deleted_ids().any(|deleted| deleted == id),
    }
}

fn store_login(safe: &mut Safe, new: &NewLogin<'_>) -> Result<Stored, Failure> {
    let unknown = || failure(ErrorCode::Unknown, "Cipher could not store the login");
    // A page chooses what is in its form. If it could have a reference stored,
    // filling the login in later would hand it the password of another entry.
    let harmless = |value: &str| match has_reference(value) {
        true => Err(failure(
            ErrorCode::ActionCancelledOrDenied,
            "Cipher does not store field references from a browser",
        )),
        false => Ok(()),
    };
    let updated = new
        .uuid
        .map(|uuid| Uuid::from_hex(uuid).ok_or(ErrorCode::NoValidUuidProvided))
        .transpose()?
        // Deleted since it was offered. The deleted entry is left as it is, and
        // the login is stored as a new one: refused, the password that the site
        // has just been given would be lost. KeePassXC does the same.
        .filter(|&id| !was_deleted(safe, id));
    if let Some(id) = updated {
        // Never heard of, as if it were from another safe.
        safe.entry(id).ok_or(ErrorCode::NoValidUuidProvided)?;
        let differs =
            |key: &str, value: &str| safe.resolved_field(id, key).is_none_or(|old| *old != value);
        // A field that refers to another entry stays a reference unless what
        // it stands for changes.
        let login = differs("UserName", new.login);
        let password = differs("Password", new.password);
        if login {
            harmless(new.login)?;
        }
        if password {
            harmless(new.password)?;
        }
        if login || password {
            safe.save_history(id).map_err(|_| unknown())?;
        }
        if login {
            safe.set_username(id, new.login).map_err(|_| unknown())?;
        }
        if password {
            safe.set_password(id, new.password).map_err(|_| unknown())?;
        }
        return Ok(Stored::Changed(id));
    }

    for value in [new.url, new.login, new.password] {
        harmless(value)?;
    }
    let group = new
        .group
        .and_then(Uuid::from_hex)
        .filter(|&id| safe.group(id).is_some() && !recycled(safe, id))
        .or_else(|| safe.root_uuid())
        .ok_or_else(unknown)?;
    let title = url::Url::parse(new.url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| new.url.to_owned());
    let login = if new.login.is_empty() {
        safe.default_username()
    } else {
        new.login.to_owned()
    };
    // The same login sent again makes no second entry.
    let same = |entry: EntryRef<'_>| {
        let is = |key: &str, value: &str| entry.field(key).unwrap_or_default().as_str() == value;
        is("Title", &title)
            && is("UserName", &login)
            && is("Password", new.password)
            && is("URL", new.url)
    };
    if safe
        .group(group)
        .is_some_and(|group| group.entries().any(same))
    {
        return Ok(Stored::There);
    }
    let id = safe
        .add_entry(group, &title, &login, new.password)
        .map_err(|_| unknown())?;
    safe.set_url(id, new.url).map_err(|_| unknown())?;
    Ok(Stored::Made(id))
}

/// The group at a slash-separated path below the root, with the missing levels
/// made. Returns its name and UUID.
fn make_group(safe: &mut Safe, path: &str) -> Result<(String, Uuid), Failure> {
    let refused = || Failure::from(ErrorCode::CannotCreateNewGroup);
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.trim().is_empty())
        .collect();
    if parts.is_empty() || parts.len() > MAX_GROUP_DEPTH {
        return Err(refused());
    }
    let mut at = safe.root_uuid().ok_or_else(refused)?;
    let bin = safe.recycle_bin();
    let mut name = String::new();
    for part in parts {
        let existing = safe.group(at).and_then(|group| {
            group
                .subgroups()
                .find(|child| child.name() == part)
                .and_then(|child| child.uuid())
        });
        at = match existing {
            // What exists is found before anything is made, so refusing here
            // leaves no half of a path behind.
            Some(child) if Some(child) == bin => return Err(refused()),
            Some(child) => child,
            None => safe.add_group(at, part, None, "").map_err(|_| refused())?,
        };
        name = safe
            .group(at)
            .map(|group| group.name())
            .ok_or_else(refused)?;
    }
    Ok((name, at))
}

impl Connection {
    /// Have `closer` run when integration is switched off, to cut the
    /// transport. Run at once if it already is.
    pub fn on_close(&mut self, closer: impl FnOnce() + Send + 'static) {
        let mut shared = lock_shared(&self.integration.shared);
        if shared.off {
            drop(shared);
            closer();
        } else {
            let old = shared.closers.insert(self.id, Box::new(closer));
            drop(shared);
            drop(old);
        }
    }

    /// Whether this client has ever exchanged keys, which every request that
    /// does anything needs.
    pub fn has_exchanged_keys(&self) -> bool {
        !self.clients.is_empty()
    }

    /// The message for a signal; `None` once integration is off.
    pub fn signal(&self, signal: &Signal) -> Option<Vec<u8>> {
        let value = match signal {
            Signal::DatabaseLocked => json!({"action": "database-locked"}),
            Signal::DatabaseUnlocked => json!({"action": "database-unlocked"}),
            Signal::IconColor(color) => json!({"action": "icon-color", "value": color}),
        };
        self.integration
            .is_on()
            .then(|| value.to_string().into_bytes())
    }

    /// Answer one message. `None` if integration is off, and the connection is
    /// to be closed without a reply.
    pub async fn handle(&mut self, host: &mut impl BrowserHost, message: &[u8]) -> Option<Vec<u8>> {
        match self.start(host, message) {
            Handled::Reply(reply) => reply,
            Handled::AskPairing(pairing) => {
                let name = host.approve_pairing(pairing.request()).await;
                self.finish(host, pairing, name)
            }
        }
    }

    /// The first half of [`handle`](Self::handle), which never waits for the
    /// user. A pairing is handed back to be asked about, so that the connection
    /// goes on answering other messages meanwhile; give the answer to
    /// [`finish`](Self::finish). Dropping it instead withdraws the question.
    pub fn start(&mut self, host: &mut impl BrowserHost, message: &[u8]) -> Handled {
        if !self.integration.is_on() {
            return Handled::Reply(None);
        }
        let Ok(Value::Object(request)) = serde_json::from_slice(message) else {
            let reply = error_reply("", &ErrorCode::IncorrectAction.into());
            return Handled::Reply(Some(reply));
        };
        let action = text(&request, "action").unwrap_or_default().to_owned();
        let reply = match self.dispatch(host, &action, &request) {
            Ok(Dispatched::Reply(reply)) => reply,
            Ok(Dispatched::Ask(pairing)) => return Handled::AskPairing(pairing),
            Err(failure) => self.failed(host, &action, flag(&request, "triggerUnlock"), &failure),
        };
        Handled::Reply(Some(reply))
    }

    /// The second half: what the user said to a pairing, the name or `None`.
    /// `None` if integration was switched off meanwhile.
    pub fn finish(
        &mut self,
        host: &mut impl BrowserHost,
        pairing: PendingPairing,
        name: Option<String>,
    ) -> Option<Vec<u8>> {
        if !self.integration.is_on() {
            return None;
        }
        let trigger = pairing.trigger_unlock;
        let reply = self
            .paired(host, pairing, name)
            .unwrap_or_else(|failure| self.failed(host, "associate", trigger, &failure));
        // It may have been switched off while saving.
        self.integration.is_on().then_some(reply)
    }

    /// [`finish`](Self::finish) for a question that the application will not
    /// put to the user because it was asked too often. The browser is told that
    /// this is only for now.
    pub fn refuse_for_now(&mut self, pairing: PendingPairing) -> Option<Vec<u8>> {
        // Frees its place among the waiting ones.
        drop(pairing);
        self.integration
            .is_on()
            .then(|| error_reply("associate", &not_now()))
    }

    fn failed(
        &self,
        host: &mut impl BrowserHost,
        action: &str,
        trigger_unlock: bool,
        failure: &Failure,
    ) -> Vec<u8> {
        // Asked by the user, against a locked safe.
        if failure.code == ErrorCode::DatabaseNotOpened
            && action != "lock-database"
            && trigger_unlock
            && self.integration.is_on()
            && self.integration.may_ask_to_unlock()
        {
            host.request_unlock();
        }
        error_reply(action, failure)
    }

    fn seal(
        &self,
        action: &str,
        client_id: &str,
        nonce: &[u8; NONCE_LENGTH],
        mut result: Value,
    ) -> Result<Vec<u8>, Failure> {
        let reply_nonce = increment_nonce(nonce);
        let reply_text = BASE64.encode(reply_nonce);
        if let Value::Object(result) = &mut result {
            result.insert("success".into(), "true".into());
            result.insert("version".into(), PROTOCOL_VERSION.into());
            result.insert("nonce".into(), reply_text.clone().into());
        }
        let plain = zeroize::Zeroizing::new(result.to_string());
        let client = self
            .clients
            .get(client_id)
            .ok_or(ErrorCode::ClientPublicKeyNotReceived)?;
        Ok(json!({
            "action": action,
            "message": BASE64.encode(client.sealed.seal(&reply_nonce, plain.as_bytes())),
            "nonce": reply_text,
        })
        .to_string()
        .into_bytes())
    }

    fn dispatch(
        &mut self,
        host: &mut impl BrowserHost,
        action: &str,
        request: &Map<String, Value>,
    ) -> Result<Dispatched, Failure> {
        if action.is_empty() {
            return Err(ErrorCode::IncorrectAction.into());
        }
        if action == "change-public-keys" {
            return self.exchange_keys(host, request).map(Dispatched::Reply);
        }
        let client_id = text(request, "clientID").ok_or(ErrorCode::IncorrectAction)?;
        let (Some(sealed), Some(nonce)) = (text(request, "message"), text(request, "nonce")) else {
            return Err(ErrorCode::EmptyMessageReceived.into());
        };
        let client = self
            .clients
            .get(client_id)
            .ok_or(ErrorCode::ClientPublicKeyNotReceived)?;
        let nonce: [u8; NONCE_LENGTH] = bytes(nonce).ok_or(ErrorCode::CannotDecryptMessage)?;
        let payload = BASE64
            .decode(sealed)
            .ok()
            .and_then(|sealed| client.sealed.open(&nonce, &sealed))
            .and_then(|plain| serde_json::from_slice::<Map<String, Value>>(&plain).ok())
            .ok_or(ErrorCode::CannotDecryptMessage)?;

        let result = match action {
            "get-databasehash" => {
                let hash = read(host, hash_of)?;
                json!({
                    "action": "hash",
                    "hash": hash,
                    "cipherVersion": self.integration.config.app_version,
                })
            }
            "associate" => {
                let mut pairing = self.ask_pairing(host, &payload)?;
                pairing.client_id = client_id.to_owned();
                pairing.nonce = nonce;
                pairing.trigger_unlock = flag(request, "triggerUnlock");
                return Ok(Dispatched::Ask(pairing));
            }
            "test-associate" => self.test_associate(host, client_id, &payload)?,
            "get-logins" => Self::get_logins(host, &payload)?,
            "set-login" => self.set_login(host, client_id, &payload)?,
            "get-totp" => self.get_totp(host, client_id, &payload)?,
            "get-database-groups" => self.get_groups(host, client_id)?,
            "create-new-group" => self.create_group(host, client_id, &payload)?,
            "generate-password" => self.generate(host, client_id)?,
            // Not tied to a pairing: the extension sends no proof here, and
            // locking only takes access away.
            "lock-database" => {
                host.lock();
                // The protocol's answer to a lock: by now it is not open.
                return Err(ErrorCode::DatabaseNotOpened.into());
            }
            _ => return Err(ErrorCode::IncorrectAction.into()),
        };

        self.seal(action, client_id, &nonce, result)
            .map(Dispatched::Reply)
    }

    /// The only exchange that is not encrypted.
    fn exchange_keys(
        &mut self,
        host: &mut impl BrowserHost,
        request: &Map<String, Value>,
    ) -> Result<Vec<u8>, Failure> {
        let missing = || Failure::from(ErrorCode::ClientPublicKeyNotReceived);
        let client_id = text(request, "clientID").ok_or_else(missing)?;
        let peer: [u8; KEY_LENGTH] = text(request, "publicKey")
            .and_then(bytes)
            .ok_or_else(missing)?;
        let nonce: [u8; NONCE_LENGTH] =
            text(request, "nonce").and_then(bytes).ok_or_else(missing)?;
        // A new key of our own each time, so no old secret comes back.
        let secret = SecretKey::generate().map_err(|_| ErrorCode::Unknown)?;
        let sealed = NaclBox::new(&secret, &peer).ok_or_else(missing)?;

        self.order.retain(|id| id != client_id);
        self.order.push_back(client_id.to_owned());
        if self.order.len() > MAX_CLIENTS {
            if let Some(oldest) = self.order.pop_front() {
                self.clients.remove(&oldest);
            }
        }
        let client = Client {
            sealed,
            proven: BTreeSet::new(),
        };
        self.clients.insert(client_id.to_owned(), client);

        Ok(json!({
            "action": "change-public-keys",
            "version": PROTOCOL_VERSION,
            "publicKey": BASE64.encode(secret.public_key()),
            // The documentation leaves this out; the extension checks it.
            "nonce": BASE64.encode(increment_nonce(&nonce)),
            "success": "true",
            // Cipher's additions, which others ignore.
            "iconColor": host.icon_color(),
            "cipherVersion": self.integration.config.app_version,
            "protocolVersion": PROTOCOL_VERSION,
            "features": FEATURES,
        })
        .to_string()
        .into_bytes())
    }

    fn prove(&mut self, client_id: &str, name: &str, key: &str) {
        if let Some(client) = self.clients.get_mut(client_id) {
            client.proven.insert((name.to_owned(), key.to_owned()));
        }
    }

    /// Whether this client has shown that it holds a pairing that the safe
    /// still has; with `name`, that one. A revoked pairing no longer counts,
    /// nor one of another safe.
    fn require_proven(
        &self,
        safe: &Safe,
        client_id: &str,
        name: Option<&str>,
    ) -> Result<(), Failure> {
        let holds = self.clients.get(client_id).is_some_and(|client| {
            client.proven.iter().any(|(proven, key)| {
                name.is_none_or(|name| name == proven)
                    && safe.browser_pairing(proven).as_ref() == Some(key)
            })
        });
        holds
            .then_some(())
            .ok_or_else(|| ErrorCode::AssociationFailed.into())
    }

    fn ask_pairing(
        &mut self,
        host: &mut impl BrowserHost,
        payload: &Map<String, Value>,
    ) -> Result<PendingPairing, Failure> {
        let key = text(payload, "idKey")
            .filter(|key| bytes::<KEY_LENGTH>(key).is_some())
            .ok_or(ErrorCode::AssociationFailed)?
            .to_owned();
        let hash = read(host, hash_of)?;
        let question = self.integration.ask(self.id).ok_or_else(not_now)?;
        Ok(PendingPairing {
            request: PairingRequest {
                browser: browser_name(payload),
                key,
            },
            question,
            hash,
            client_id: String::new(),
            nonce: [0; NONCE_LENGTH],
            trigger_unlock: false,
        })
    }

    fn paired(
        &mut self,
        host: &mut impl BrowserHost,
        pairing: PendingPairing,
        name: Option<String>,
    ) -> Result<Vec<u8>, Failure> {
        let PendingPairing {
            request,
            question,
            hash,
            client_id,
            nonce,
            trigger_unlock: _,
        } = pairing;
        drop(question);
        let key = request.key;
        let requested = name
            .map(|name| pairing_label(&name))
            .filter(|name| !name.is_empty())
            .ok_or(ErrorCode::ActionCancelledOrDenied)?;
        let stored = change(&self.integration, host, |safe| {
            // Another safe may have been opened while the user was asked.
            if hash_of(safe)? != hash {
                return Err(ErrorCode::DatabaseNotOpened.into());
            }
            Ok(safe.add_generated_browser_pairing(&requested, &key))
        })?;
        self.prove(&client_id, &stored, &key);
        let outcome = PairingOutcome {
            requested,
            stored: stored.clone(),
        };
        host.paired(&outcome);
        self.seal(
            "associate",
            &client_id,
            &nonce,
            json!({"hash": hash, "id": stored}),
        )
    }

    fn test_associate(
        &mut self,
        host: &mut impl BrowserHost,
        client_id: &str,
        payload: &Map<String, Value>,
    ) -> Result<Value, Failure> {
        let (hash, name, key) = read(host, |safe| {
            let (Some(name), Some(key)) = (text(payload, "id"), text(payload, "key")) else {
                return Err(ErrorCode::AssociationFailed.into());
            };
            if safe.browser_pairing(name).as_deref() != Some(key) {
                return Err(ErrorCode::AssociationFailed.into());
            }
            Ok((hash_of(safe)?, name.to_owned(), key.to_owned()))
        })?;
        self.prove(client_id, &name, &key);
        Ok(json!({"hash": hash, "id": name}))
    }

    fn get_logins(
        host: &mut impl BrowserHost,
        payload: &Map<String, Value>,
    ) -> Result<Value, Failure> {
        let now = host.unix_time();
        read(host, |safe| {
            let url = text(payload, "url").ok_or(ErrorCode::NoUrlProvided)?;
            let keys = payload
                .get("keys")
                .and_then(Value::as_array)
                .filter(|keys| !keys.is_empty())
                .ok_or(ErrorCode::AssociationFailed)?;
            let pairings = safe.browser_pairings();
            let known = keys.iter().filter_map(Value::as_object).any(|item| {
                pairings.iter().any(|pairing| {
                    text(item, "id") == Some(&pairing.name)
                        && text(item, "key") == Some(&pairing.key)
                })
            });
            if !known {
                return Err(ErrorCode::EncryptionKeyUnrecognized.into());
            }
            let recycled = safe.recycled_ids();
            let entries: Vec<Value> = safe
                .entries()
                .filter(|&entry| {
                    entry_urls(safe, entry)
                        .iter()
                        .any(|entry_url| url_matches(entry_url, url))
                })
                .filter(|entry| entry.uuid().is_some_and(|id| !recycled.contains(&id)))
                .filter_map(|entry| login_of(safe, entry, now))
                .collect();
            if entries.is_empty() {
                return Err(ErrorCode::NoLoginsFound.into());
            }
            Ok(json!({
                "count": entries.len().to_string(),
                "entries": entries,
                "hash": hash_of(safe)?,
            }))
        })
    }

    fn set_login(
        &mut self,
        host: &mut impl BrowserHost,
        client_id: &str,
        payload: &Map<String, Value>,
    ) -> Result<Value, Failure> {
        // Checked before anything is opened for writing.
        read(host, |safe| {
            let name = text(payload, "id").ok_or(ErrorCode::AssociationFailed)?;
            self.require_proven(safe, client_id, Some(name))
        })?;
        let url = text(payload, "url").ok_or(ErrorCode::NoUrlProvided)?;
        // A blank password would look saved and take the place of a real one.
        let password = text(payload, "password").ok_or_else(|| {
            failure(
                ErrorCode::ActionCancelledOrDenied,
                "Cipher does not store an empty password",
            )
        })?;
        let new = NewLogin {
            url,
            password,
            login: text(payload, "login").unwrap_or_default(),
            uuid: text(payload, "uuid"),
            group: text(payload, "groupUuid"),
        };
        let (stored, hash, wants_icon) = change(&self.integration, host, |safe| {
            let stored = store_login(safe, &new)?;
            // Only for an entry without one: never replace the user's choice.
            let wants_icon = match stored {
                Stored::Changed(id) | Stored::Made(id) => safe
                    .entry(id)
                    .filter(|entry| entry.custom_icon().is_none())
                    .map(|_| id),
                Stored::There => None,
            };
            Ok((stored, hash_of(safe)?, wants_icon))
        })?;
        if let Some(id) = wants_icon.filter(|_| flag(payload, "downloadFavicon")) {
            host.fetch_favicon(id, url);
        }
        // `error` has to be there and empty; the extension reads success from it.
        let mut reply = json!({"count": null, "entries": null, "error": "", "hash": hash});
        if new.uuid.is_some() && !matches!(stored, Stored::Changed(_)) {
            // Cipher's own: what was to be updated has been deleted.
            reply["savedAsNew"] = "true".into();
        }
        Ok(reply)
    }

    fn get_totp(
        &self,
        host: &mut impl BrowserHost,
        client_id: &str,
        payload: &Map<String, Value>,
    ) -> Result<Value, Failure> {
        let now = host.unix_time();
        read(host, |safe| {
            self.require_proven(safe, client_id, None)?;
            let id = text(payload, "uuid")
                .and_then(Uuid::from_hex)
                .filter(|&id| !recycled(safe, id))
                .ok_or(ErrorCode::NoValidUuidProvided)?;
            safe.entry(id).ok_or(ErrorCode::NoValidUuidProvided)?;
            let totp = current_totp(safe, id, now).ok_or_else(|| {
                failure(
                    ErrorCode::NoValidUuidProvided,
                    "The entry has no usable one-time password",
                )
            })?;
            Ok(json!({"totp": totp}))
        })
    }

    fn get_groups(&self, host: &mut impl BrowserHost, client_id: &str) -> Result<Value, Failure> {
        read(host, |safe| {
            self.require_proven(safe, client_id, None)?;
            let tree = safe
                .root_group()
                .and_then(|root| describe_group(root, safe.recycle_bin(), 0));
            // Nested twice: the extension reads `.groups` of `groups`.
            Ok(json!({
                "groups": {"groups": tree.into_iter().collect::<Vec<_>>()},
                "defaultGroup": "",
                "defaultGroupAlwaysAllow": false,
            }))
        })
    }

    fn create_group(
        &self,
        host: &mut impl BrowserHost,
        client_id: &str,
        payload: &Map<String, Value>,
    ) -> Result<Value, Failure> {
        read(host, |safe| self.require_proven(safe, client_id, None))?;
        let path = text(payload, "groupName")
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .ok_or(ErrorCode::CannotCreateNewGroup)?;
        let (name, id) = change(&self.integration, host, |safe| make_group(safe, path))?;
        Ok(json!({"name": name, "uuid": id_text(id)}))
    }

    /// Needs no open safe, as it reads nothing from one.
    fn generate(&self, host: &mut impl BrowserHost, client_id: &str) -> Result<Value, Failure> {
        let proven = self
            .clients
            .get(client_id)
            .is_some_and(|client| !client.proven.is_empty());
        if !proven {
            return Err(ErrorCode::AssociationFailed.into());
        }
        let mut revoked = None;
        host.with_safe(&mut |safe| {
            revoked = self.require_proven(safe, client_id, None).err();
        });
        if let Some(failure) = revoked {
            return Err(failure);
        }
        let password = generate_password(&host.generator_settings())
            .ok()
            .filter(|password| !password.is_empty())
            .ok_or_else(|| failure(ErrorCode::Unknown, "The generator returned nothing"))?;
        Ok(json!({"password": password.as_str()}))
    }
}
