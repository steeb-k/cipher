// SPDX-License-Identifier: GPL-3.0-only
//! The extension's side of the protocol, with the messages shaped as
//! `background/client.js` and `keepass.js` of Cipher Bridge shape them, and a
//! host standing in for the application.

#![allow(dead_code)]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cipher_core::browser::{
    increment_nonce, BrowserHost, Config, Connection, Integration, NaclBox, PairingOutcome,
    PairingRequest, SaveError, SecretKey,
};
use cipher_core::{Safe, Uuid};
use serde_json::{json, Value};

pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

/// What the user does when asked.
pub enum Answer {
    Accept,
    Name(&'static str),
    Deny,
    /// Turns integration off while the question is open, then accepts.
    TurnOffThenAccept(Integration),
    /// Another safe is opened while the question is open.
    SwitchSafeThenAccept(Box<Safe>),
}

pub struct Host {
    pub safe: Option<Safe>,
    pub answer: Answer,
    pub asked: Vec<String>,
    pub paired: Vec<PairingOutcome>,
    pub unlock_requests: usize,
    pub locks: usize,
    pub saves: usize,
    pub fail_save: bool,
    pub favicons: Vec<(Uuid, String)>,
    pub now: u64,
}

impl Host {
    pub fn new(safe: Safe) -> Self {
        Self {
            safe: Some(safe),
            answer: Answer::Accept,
            asked: Vec::new(),
            paired: Vec::new(),
            unlock_requests: 0,
            locks: 0,
            saves: 0,
            fail_save: false,
            favicons: Vec::new(),
            now: 59,
        }
    }

    pub fn safe(&self) -> &Safe {
        self.safe.as_ref().unwrap()
    }

    pub fn safe_mut(&mut self) -> &mut Safe {
        self.safe.as_mut().unwrap()
    }
}

impl BrowserHost for Host {
    fn with_safe(&mut self, read: &mut dyn FnMut(&Safe)) -> bool {
        self.safe.as_ref().map(read).is_some()
    }

    fn change_safe(&mut self, change: &mut dyn FnMut(&mut Safe) -> bool) -> Result<(), SaveError> {
        let safe = self.safe.as_mut().ok_or(SaveError::Locked)?;
        let before = safe.document().clone();
        if !change(safe) {
            assert!(*safe.document() == before, "a failed change left something");
            return Ok(());
        }
        if self.fail_save {
            *safe.document_mut() = before;
            return Err(SaveError::NotSaved);
        }
        self.saves += 1;
        Ok(())
    }

    async fn approve_pairing(&mut self, request: &PairingRequest) -> Option<String> {
        let name = request.browser.clone().unwrap_or_else(|| "Browser".into());
        self.asked.push(name.clone());
        match std::mem::replace(&mut self.answer, Answer::Accept) {
            Answer::Accept => Some(name),
            Answer::Name(name) => {
                self.answer = Answer::Name(name);
                Some(name.to_owned())
            }
            Answer::Deny => {
                self.answer = Answer::Deny;
                None
            }
            Answer::TurnOffThenAccept(integration) => {
                integration.turn_off();
                Some(name)
            }
            Answer::SwitchSafeThenAccept(other) => {
                self.safe = Some(*other);
                Some(name)
            }
        }
    }

    fn paired(&mut self, outcome: &PairingOutcome) {
        self.paired.push(outcome.clone());
    }

    fn request_unlock(&mut self) {
        self.unlock_requests += 1;
    }

    fn lock(&mut self) {
        self.locks += 1;
        self.safe = None;
    }

    fn icon_color(&mut self) -> String {
        "pink".into()
    }

    fn fetch_favicon(&mut self, entry: Uuid, url: &str) {
        self.favicons.push((entry, url.to_owned()));
    }

    fn unix_time(&mut self) -> u64 {
        self.now
    }
}

pub fn integration() -> Integration {
    Integration::new(Config {
        app_version: "9.8.7".into(),
    })
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

/// The part of a pairing's name that is shown.
pub fn shown(name: impl AsRef<str>) -> String {
    cipher_core::browser::shown_pairing_name(name.as_ref())
}

/// The `errorCode` of an error reply.
pub fn code(reply: &Result<Value, Value>) -> u32 {
    let error = reply.as_ref().expect_err("an error");
    let code = &error["errorCode"];
    // A string, never the number the extension takes for success.
    let code = code.as_str().expect("errorCode is a string");
    assert!(!error["error"].as_str().unwrap().is_empty());
    assert!(error.get("nonce").is_none());
    code.parse().unwrap()
}

/// One browser on one connection.
pub struct Client {
    pub connection: Connection,
    pub client_id: String,
    secret: SecretKey,
    sealed: Option<NaclBox>,
    /// The identification key given at pairing.
    pub id_key: String,
    pub id: String,
}

impl Client {
    pub fn new(integration: &Integration) -> Self {
        Self {
            connection: integration.connect(),
            client_id: BASE64.encode(random::<24>()),
            secret: SecretKey::from_bytes(random()),
            sealed: None,
            id_key: BASE64.encode(SecretKey::from_bytes(random()).public_key()),
            id: String::new(),
        }
    }

    pub fn raw(&mut self, host: &mut Host, message: &Value) -> Option<Value> {
        let reply = block_on(self.connection.handle(host, message.to_string().as_bytes()))?;
        Some(serde_json::from_slice(&reply).unwrap())
    }

    pub fn exchange_keys(&mut self, host: &mut Host) -> Value {
        let (message, nonce) = self.handshake();
        let reply = self.raw(host, &message).unwrap();
        self.accept_keys(&reply, &nonce);
        reply
    }

    /// `change-public-keys`, for a caller that carries the messages itself.
    pub fn handshake(&self) -> (Value, [u8; 24]) {
        let nonce = random::<24>();
        let message = json!({
            "action": "change-public-keys",
            "publicKey": BASE64.encode(self.secret.public_key()),
            "nonce": BASE64.encode(nonce),
            "clientID": self.client_id,
        });
        (message, nonce)
    }

    pub fn accept_keys(&mut self, reply: &Value, nonce: &[u8; 24]) {
        assert_eq!(reply["success"], "true");
        assert_eq!(reply["nonce"], BASE64.encode(increment_nonce(nonce)));
        let key: [u8; 32] = BASE64
            .decode(reply["publicKey"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        self.sealed = NaclBox::new(&self.secret, &key);
    }

    /// The outer message of a request.
    pub fn envelope(&self, action: &str, payload: &Value) -> (Value, [u8; 24]) {
        let nonce = random::<24>();
        let sealed = self
            .sealed
            .as_ref()
            .unwrap()
            .seal(&nonce, payload.to_string().as_bytes());
        let envelope = json!({
            "action": action,
            "message": BASE64.encode(sealed),
            "nonce": BASE64.encode(nonce),
            "clientID": self.client_id,
        });
        (envelope, nonce)
    }

    /// The decrypted reply, or the error envelope.
    pub fn request_with(
        &mut self,
        host: &mut Host,
        action: &str,
        mut payload: Value,
        trigger_unlock: bool,
    ) -> Result<Value, Value> {
        payload["action"] = action.into();
        let (mut envelope, nonce) = self.envelope(action, &payload);
        if trigger_unlock {
            envelope["triggerUnlock"] = "true".into();
        }
        let reply = self.raw(host, &envelope).expect("a reply");
        self.open_reply(action, &reply, &nonce)
    }

    /// The decrypted reply to the request sent with `nonce`, or the error
    /// envelope.
    pub fn open_reply(
        &self,
        action: &str,
        reply: &Value,
        nonce: &[u8; 24],
    ) -> Result<Value, Value> {
        assert_eq!(reply["action"], action);
        let Some(message) = reply["message"].as_str() else {
            return Err(reply.clone());
        };
        let expected = increment_nonce(nonce);
        assert_eq!(reply["nonce"], BASE64.encode(expected));
        let plain = self
            .sealed
            .as_ref()
            .unwrap()
            .open(&expected, &BASE64.decode(message).unwrap())
            .unwrap();
        let result: Value = serde_json::from_slice(&plain).unwrap();
        // What `verifyResponse()` looks at.
        assert_eq!(result["success"], "true");
        assert_eq!(result["nonce"], BASE64.encode(expected));
        assert_eq!(result["version"], "2.7.0");
        Ok(result)
    }

    pub fn request(
        &mut self,
        host: &mut Host,
        action: &str,
        payload: Value,
    ) -> Result<Value, Value> {
        self.request_with(host, action, payload, false)
    }

    pub fn association(&self) -> Value {
        json!({
            "key": BASE64.encode(self.secret.public_key()),
            "idKey": self.id_key,
        })
    }

    pub fn associate(&mut self, host: &mut Host) -> Result<Value, Value> {
        let payload = self.association();
        let reply = self.request(host, "associate", payload);
        if let Ok(reply) = &reply {
            self.id = reply["id"].as_str().unwrap().to_owned();
        }
        reply
    }

    pub fn test_associate(&mut self, host: &mut Host) -> Result<Value, Value> {
        let payload = json!({"id": self.id, "key": self.id_key});
        self.request(host, "test-associate", payload)
    }

    /// Keys exchanged and paired.
    pub fn paired(integration: &Integration, host: &mut Host) -> Self {
        let mut client = Self::new(integration);
        client.exchange_keys(host);
        client.associate(host).unwrap();
        client
    }

    pub fn logins(&mut self, host: &mut Host, url: &str) -> Result<Value, Value> {
        let payload = json!({
            "id": self.id,
            "url": url,
            "submitUrl": url,
            "keys": [{"id": self.id, "key": self.id_key}],
        });
        self.request(host, "get-logins", payload)
    }

    /// The titles of the logins offered for a page.
    pub fn offered(&mut self, host: &mut Host, url: &str) -> Vec<String> {
        match self.logins(host, url) {
            Ok(reply) => reply["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["name"].as_str().unwrap().to_owned())
                .collect(),
            Err(error) => {
                assert_eq!(error["errorCode"], "15", "{error}");
                Vec::new()
            }
        }
    }

    /// As `updateCredentials()` sends it.
    pub fn set_login(
        &mut self,
        host: &mut Host,
        url: &str,
        login: &str,
        password: &str,
        extra: Value,
    ) -> Result<Value, Value> {
        let mut payload = json!({
            "id": self.id,
            "login": login,
            "password": password,
            "url": url,
            "submitUrl": url,
        });
        for (key, value) in extra.as_object().into_iter().flatten() {
            payload[key] = value.clone();
        }
        self.request(host, "set-login", payload)
    }
}
