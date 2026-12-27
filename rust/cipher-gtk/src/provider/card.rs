// SPDX-License-Identifier: GPL-3.0-only
//! Smart cards through PKCS#11, as `gsecrets/provider/pkcs11_provider.py` uses
//! them: the first slot with a token, the RSA private keys that can sign, and
//! the signature over one fixed text. Everything here blocks, so it is called
//! on threads of its own.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::types::AuthPin;
use zeroize::Zeroizing;

/// From KeePass-Smart-Certificate-Key-Provider; changing it would change every
/// key.
pub const SIGNED_TEXT: &str =
    "Data text for KeePass Password Safe Plugin - {F3EF424C-7517-4D58-A3FB-C1FB458FDDB6}!";

/// Overrides the module, for tests.
pub const MODULE_VARIABLE: &str = "CIPHER_PKCS11_LIB";

/// The PKCS#11 module: OpenSC's, unless the build or the environment names
/// another.
pub fn module_path() -> PathBuf {
    std::env::var_os(MODULE_VARIABLE).map_or_else(
        || PathBuf::from(option_env!("PKCS11_LIB").unwrap_or("/usr/lib/opensc-pkcs11.so")),
        PathBuf::from,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CardError {
    #[error("no smart card is present")]
    NoCard,
    #[error("the smart card is locked")]
    NeedsPin,
    #[error("the PIN was not accepted: {0}")]
    BadPin(String),
    /// Another try would not help, whatever is entered.
    #[error("the PIN is blocked")]
    PinBlocked,
    /// Two keys have the name, and there is no telling which one comes first
    /// the next time.
    #[error("more than one key on the card has this name")]
    Ambiguous,
    #[error("the certificate is not on the card")]
    NoSuchKey,
    #[error("smart card error: {0}")]
    Failed(String),
}

impl From<Error> for CardError {
    fn from(error: Error) -> Self {
        Self::Failed(error.to_string())
    }
}

struct Card {
    module: PathBuf,
    context: Pkcs11,
    /// Kept open, which keeps the login.
    session: Option<Session>,
}

static CARD: Mutex<Option<Card>> = Mutex::new(None);

/// How long to wait for a call into the module that another thread is in.
const BUSY_WAIT: Duration = Duration::from_secs(10);

/// A module can hang, and then keeps the card for good.
fn lock() -> Result<MutexGuard<'static, Option<Card>>, CardError> {
    let start = Instant::now();
    loop {
        match CARD.try_lock() {
            Ok(card) => return Ok(card),
            Err(TryLockError::Poisoned(card)) => return Ok(PoisonError::into_inner(card)),
            Err(TryLockError::WouldBlock) if start.elapsed() > BUSY_WAIT => {
                return Err(CardError::Failed("the smart card is busy".into()));
            }
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn load(module: &Path) -> Result<Card, CardError> {
    let context = Pkcs11::new(module)?;
    context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
    Ok(Card {
        module: module.to_owned(),
        context,
        session: None,
    })
}

/// The session on the card that is in now.
fn session(card: &mut Option<Card>) -> Result<&Session, CardError> {
    let module = module_path();
    if card.as_ref().is_none_or(|card| card.module != module) {
        // Dropped first: a module can be initialized only once.
        *card = None;
        *card = Some(load(&module)?);
    }
    let card = card.as_mut().ok_or(CardError::NoCard)?;
    let slot = card
        .context
        .get_slots_with_token()?
        .first()
        .copied()
        .ok_or(CardError::NoCard)?;
    let alive = card.session.as_ref().is_some_and(|session| {
        session
            .get_session_info()
            .is_ok_and(|info| info.slot_id() == slot)
    });
    if !alive {
        card.session = None;
        card.session = Some(card.context.open_rw_session(slot)?);
    }
    card.session.as_ref().ok_or(CardError::NoCard)
}

fn logged_in(session: &Session) -> Result<bool, CardError> {
    Ok(matches!(
        session.get_session_info()?.session_state(),
        SessionState::RwUser | SessionState::RoUser
    ))
}

/// What a key has to be to be listed, and to be signed with.
fn signing_key() -> Vec<Attribute> {
    vec![
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(KeyType::RSA),
        Attribute::Sign(true),
    ]
}

fn labels(session: &Session) -> Result<Vec<String>, CardError> {
    let keys = session.find_objects(&signing_key())?;
    let mut labels = Vec::new();
    for key in keys {
        for attribute in session.get_attributes(key, &[AttributeType::Label])? {
            if let Attribute::Label(label) = attribute {
                labels.push(String::from_utf8_lossy(&label).into_owned());
            }
        }
    }
    Ok(labels)
}

/// The keys of the card that is in, or [`CardError::NeedsPin`].
pub fn scan() -> Result<Vec<String>, CardError> {
    let mut card = lock()?;
    let session = session(&mut card)?;
    if !logged_in(session)? {
        return Err(CardError::NeedsPin);
    }
    labels(session)
}

/// Log in and list the keys. Each call is one try of those the card allows, so
/// it is made only for a PIN that was just typed.
pub fn login(pin: Zeroizing<String>) -> Result<Vec<String>, CardError> {
    // Counts as a wrong one with some cards, and cannot be right.
    if pin.is_empty() {
        return Err(CardError::BadPin("it is empty".into()));
    }
    let mut card = lock()?;
    let session = session(&mut card)?;
    match session.login(UserType::User, Some(&AuthPin::new(pin.as_str().into()))) {
        Ok(()) | Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => labels(session),
        Err(Error::Pkcs11(RvError::PinLocked, _)) => Err(CardError::PinBlocked),
        Err(error) => Err(CardError::BadPin(error.to_string())),
    }
}

/// The signature over [`SIGNED_TEXT`] with the key called `label`, to open a
/// safe with.
pub fn sign(label: &str) -> Result<Zeroizing<Vec<u8>>, CardError> {
    sign_with(label, false)
}

/// The same for a safe that is to be locked with it. Refuses what may be
/// another signature the next time.
pub fn sign_to_lock(label: &str) -> Result<Zeroizing<Vec<u8>>, CardError> {
    let first = sign_with(label, true)?;
    if sign_with(label, true)? != first {
        return Err(CardError::Failed("two signatures differ".into()));
    }
    Ok(first)
}

fn sign_with(label: &str, only_one: bool) -> Result<Zeroizing<Vec<u8>>, CardError> {
    let mut card = lock()?;
    let session = session(&mut card)?;
    if !logged_in(session)? {
        return Err(CardError::NeedsPin);
    }
    let mut wanted = signing_key();
    wanted.push(Attribute::Label(label.as_bytes().to_vec()));
    let keys = session.find_objects(&wanted)?;
    if only_one && keys.len() > 1 {
        return Err(CardError::Ambiguous);
    }
    let key = keys.first().copied().ok_or(CardError::NoSuchKey)?;
    let signature = session.sign(&Mechanism::Sha1RsaPkcs, key, SIGNED_TEXT.as_bytes())?;
    if signature.is_empty() {
        return Err(CardError::Failed("an empty signature".into()));
    }
    Ok(Zeroizing::new(signature))
}

/// Forget the module and the login.
pub fn close() {
    if let Ok(mut card) = lock() {
        *card = None;
    }
}

/// Whether a module has been loaded, so that looking again costs no surprise.
pub fn loaded() -> bool {
    CARD.try_lock().is_ok_and(|card| card.is_some())
}
