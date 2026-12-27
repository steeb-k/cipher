// SPDX-License-Identifier: GPL-3.0-only
//! A PKCS#11 module for tests, with one token whose RSA keys are PEM files in
//! the directory that `CIPHER_TEST_TOKEN` names:
//!
//! - `<label>.pem`: a PKCS#8 private key, listed as `<label>`; what follows a
//!   `#` is left off, so that two keys can have one label,
//! - `pin`: the PIN,
//! - `tries`: made here, how often a wrong PIN was given. The third blocks it,
//! - `removed`: while this file exists no token is in the slot,
//! - `hang`: while this file exists no call that uses the token returns,
//! - `unsteady`: while this file exists no two signatures are the same.
//!
//! It implements what Cipher and `PyKCS11` call to list keys and sign with
//! `CKM_SHA1_RSA_PKCS`, and nothing else. It is not secure in any way.

#![allow(non_snake_case, clippy::missing_safety_doc)]

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cryptoki_sys::*;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use sha1::Sha1;

const SLOT: CK_SLOT_ID = 7;
const SESSION: CK_SESSION_HANDLE = 1;

#[derive(Default)]
struct State {
    initialized: bool,
    logged_in: bool,
    found: Vec<CK_OBJECT_HANDLE>,
    signing: Option<CK_OBJECT_HANDLE>,
}

static STATE: Mutex<State> = Mutex::new(State {
    initialized: false,
    logged_in: false,
    found: Vec::new(),
    signing: None,
});

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn directory() -> Option<PathBuf> {
    std::env::var_os("CIPHER_TEST_TOKEN").map(PathBuf::from)
}

fn present() -> bool {
    directory().is_some_and(|d| d.is_dir() && !d.join("removed").exists())
}

/// The names of the key files, in order; object `n + 1` is the `n`th.
fn names() -> Vec<String> {
    let Some(entries) = directory().and_then(|d| std::fs::read_dir(d).ok()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.strip_suffix(".pem").map(str::to_owned)
        })
        .collect();
    names.sort();
    names
}

fn name_of(object: CK_OBJECT_HANDLE) -> Option<String> {
    names().into_iter().nth((object as usize).checked_sub(1)?)
}

/// The value of an attribute of a private key.
fn attribute(object: CK_OBJECT_HANDLE, kind: CK_ATTRIBUTE_TYPE) -> Option<Vec<u8>> {
    let name = name_of(object)?;
    let label = name.split('#').next().unwrap_or_default().to_owned();
    Some(match kind {
        CKA_CLASS => CKO_PRIVATE_KEY.to_ne_bytes().to_vec(),
        CKA_KEY_TYPE => CKK_RSA.to_ne_bytes().to_vec(),
        CKA_LABEL => label.into_bytes(),
        CKA_ID => name.into_bytes(),
        CKA_SIGN => vec![1],
        _ => return None,
    })
}

unsafe fn slice<'a, T>(pointer: *const T, length: CK_ULONG) -> &'a [T] {
    if pointer.is_null() || length == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(pointer, length as usize)
    }
}

/// The two-call convention: the length alone, or the data if it fits.
unsafe fn give<T: Copy>(values: &[T], out: *mut T, length: *mut CK_ULONG) -> CK_RV {
    if length.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let room = *length as usize;
    *length = values.len() as CK_ULONG;
    if out.is_null() {
        return CKR_OK;
    }
    if room < values.len() {
        return CKR_BUFFER_TOO_SMALL;
    }
    std::ptr::copy_nonoverlapping(values.as_ptr(), out, values.len());
    CKR_OK
}

fn has(file: &str) -> bool {
    directory().is_some_and(|d| d.join(file).exists())
}

fn check(session: CK_SESSION_HANDLE) -> Result<(), CK_RV> {
    while has("hang") {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if session != SESSION {
        Err(CKR_SESSION_HANDLE_INVALID)
    } else if !present() {
        Err(CKR_DEVICE_REMOVED)
    } else {
        Ok(())
    }
}

unsafe extern "C" fn initialize(_args: *mut std::ffi::c_void) -> CK_RV {
    let mut state = state();
    if state.initialized {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }
    state.initialized = true;
    CKR_OK
}

unsafe extern "C" fn finalize(_reserved: *mut std::ffi::c_void) -> CK_RV {
    *state() = State::default();
    CKR_OK
}

unsafe extern "C" fn get_info(info: *mut CK_INFO) -> CK_RV {
    std::ptr::write_bytes(info, 0, 1);
    (*info).cryptokiVersion = CK_VERSION {
        major: 2,
        minor: 40,
    };
    CKR_OK
}

unsafe extern "C" fn get_slot_list(
    token_present: CK_BBOOL,
    slots: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
    if token_present != 0 && !present() {
        state().logged_in = false;
        return give(&[], slots, count);
    }
    give(&[SLOT], slots, count)
}

unsafe extern "C" fn open_session(
    slot: CK_SLOT_ID,
    _flags: CK_FLAGS,
    _application: *mut std::ffi::c_void,
    _notify: CK_NOTIFY,
    session: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    if slot != SLOT {
        return CKR_SLOT_ID_INVALID;
    }
    if !present() {
        return CKR_TOKEN_NOT_PRESENT;
    }
    *session = SESSION;
    CKR_OK
}

unsafe extern "C" fn close_session(_session: CK_SESSION_HANDLE) -> CK_RV {
    CKR_OK
}

unsafe extern "C" fn get_session_info(
    session: CK_SESSION_HANDLE,
    info: *mut CK_SESSION_INFO,
) -> CK_RV {
    if let Err(error) = check(session) {
        return error;
    }
    std::ptr::write_bytes(info, 0, 1);
    (*info).slotID = SLOT;
    (*info).flags = CKF_RW_SESSION | CKF_SERIAL_SESSION;
    (*info).state = if state().logged_in {
        CKS_RW_USER_FUNCTIONS
    } else {
        CKS_RW_PUBLIC_SESSION
    };
    CKR_OK
}

unsafe extern "C" fn login(
    session: CK_SESSION_HANDLE,
    _user: CK_USER_TYPE,
    pin: *mut CK_UTF8CHAR,
    length: CK_ULONG,
) -> CK_RV {
    if let Err(error) = check(session) {
        return error;
    }
    let mut state = state();
    if state.logged_in {
        return CKR_USER_ALREADY_LOGGED_IN;
    }
    let expected = directory()
        .and_then(|d| std::fs::read_to_string(d.join("pin")).ok())
        .unwrap_or_default();
    let tries = directory().unwrap_or_default().join("tries");
    let wrong = std::fs::read(&tries).map_or(0, |tries| tries.len());
    if wrong >= 3 {
        return CKR_PIN_LOCKED;
    }
    if slice(pin, length) != expected.trim_end().as_bytes() {
        let _ = std::fs::write(&tries, vec![b'x'; wrong + 1]);
        return CKR_PIN_INCORRECT;
    }
    let _ = std::fs::remove_file(&tries);
    state.logged_in = true;
    CKR_OK
}

unsafe extern "C" fn logout(_session: CK_SESSION_HANDLE) -> CK_RV {
    state().logged_in = false;
    CKR_OK
}

unsafe extern "C" fn find_objects_init(
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if let Err(error) = check(session) {
        return error;
    }
    let wanted = slice(template, count);
    let logged_in = state().logged_in;
    // Private keys show only after logging in, as on a card.
    let found = (1..=names().len() as CK_OBJECT_HANDLE)
        .filter(|_| logged_in)
        .filter(|&object| {
            wanted.iter().all(|want| {
                attribute(object, want.type_)
                    .is_some_and(|value| value == slice(want.pValue.cast::<u8>(), want.ulValueLen))
            })
        })
        .collect();
    state().found = found;
    CKR_OK
}

unsafe extern "C" fn find_objects(
    _session: CK_SESSION_HANDLE,
    objects: *mut CK_OBJECT_HANDLE,
    max: CK_ULONG,
    count: *mut CK_ULONG,
) -> CK_RV {
    let mut state = state();
    let take = state.found.len().min(max as usize);
    for (n, object) in state.found.drain(..take).enumerate() {
        *objects.add(n) = object;
    }
    *count = take as CK_ULONG;
    CKR_OK
}

unsafe extern "C" fn find_objects_final(_session: CK_SESSION_HANDLE) -> CK_RV {
    CKR_OK
}

unsafe extern "C" fn get_attribute_value(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if let Err(error) = check(session) {
        return error;
    }
    let mut result = CKR_OK;
    for n in 0..count as usize {
        let entry = &mut *template.add(n);
        match attribute(object, entry.type_) {
            Some(value) => {
                let status = give(&value, entry.pValue.cast::<u8>(), &mut entry.ulValueLen);
                if status != CKR_OK {
                    result = status;
                }
            }
            None => {
                entry.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                result = CKR_ATTRIBUTE_TYPE_INVALID;
            }
        }
    }
    result
}

unsafe extern "C" fn sign_init(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    if let Err(error) = check(session) {
        return error;
    }
    if !state().logged_in {
        return CKR_USER_NOT_LOGGED_IN;
    }
    if (*mechanism).mechanism != CKM_SHA1_RSA_PKCS {
        return CKR_MECHANISM_INVALID;
    }
    if name_of(key).is_none() {
        return CKR_KEY_HANDLE_INVALID;
    }
    state().signing = Some(key);
    CKR_OK
}

fn signature(key: CK_OBJECT_HANDLE, data: &[u8]) -> Option<Vec<u8>> {
    let path = directory()?.join(format!("{}.pem", name_of(key)?));
    let pem = std::fs::read_to_string(path).ok()?;
    let key = RsaPrivateKey::from_pkcs8_pem(&pem).ok()?;
    Some(SigningKey::<Sha1>::new(key).try_sign(data).ok()?.to_vec())
}

unsafe extern "C" fn sign(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_length: CK_ULONG,
    out: *mut CK_BYTE,
    out_length: *mut CK_ULONG,
) -> CK_RV {
    if let Err(error) = check(session) {
        return error;
    }
    let Some(key) = state().signing else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let Some(mut signed) = signature(key, slice(data, data_length)) else {
        return CKR_FUNCTION_FAILED;
    };
    if has("unsteady") && !out.is_null() {
        static SIGNED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
        signed[0] ^= SIGNED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let status = give(&signed, out, out_length);
    // The operation goes on only if the length was asked for.
    if status == CKR_OK && !out.is_null() {
        state().signing = None;
    }
    status
}

#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    static LIST: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let address = *LIST.get_or_init(|| {
        // All functions absent, which is what null pointers are.
        let mut functions: CK_FUNCTION_LIST = std::mem::zeroed();
        functions.version = CK_VERSION {
            major: 2,
            minor: 40,
        };
        functions.C_Initialize = Some(initialize);
        functions.C_Finalize = Some(finalize);
        functions.C_GetInfo = Some(get_info);
        functions.C_GetFunctionList = Some(C_GetFunctionList);
        functions.C_GetSlotList = Some(get_slot_list);
        functions.C_OpenSession = Some(open_session);
        functions.C_CloseSession = Some(close_session);
        functions.C_GetSessionInfo = Some(get_session_info);
        functions.C_Login = Some(login);
        functions.C_Logout = Some(logout);
        functions.C_FindObjectsInit = Some(find_objects_init);
        functions.C_FindObjects = Some(find_objects);
        functions.C_FindObjectsFinal = Some(find_objects_final);
        functions.C_GetAttributeValue = Some(get_attribute_value);
        functions.C_SignInit = Some(sign_init);
        functions.C_Sign = Some(sign);
        Box::into_raw(Box::new(functions)) as usize
    });
    *list = address as *mut CK_FUNCTION_LIST;
    CKR_OK
}
