// SPDX-License-Identifier: GPL-3.0-only
//! The handler with a [`Session`] behind it, as an application has it: what a
//! browser changes is in the file afterward.

mod browser_support;
mod features_support;

use browser_support::{block_on, integration};
use cipher_core::browser::{
    increment_nonce, BrowserHost, NaclBox, PairingRequest, SaveError, SecretKey,
};
use cipher_core::{Credentials, FileStorage, Safe, Session, Status};
use features_support::new_safe;
use serde_json::{json, Value};

struct App(Session<FileStorage>);

impl BrowserHost for App {
    fn with_safe(&mut self, read: &mut dyn FnMut(&Safe)) -> bool {
        self.0.safe().map(read).is_some()
    }

    fn change_safe(&mut self, change: &mut dyn FnMut(&mut Safe) -> bool) -> Result<(), SaveError> {
        match self.0.edit_and_save(change).status {
            Status::Written | Status::Unchanged => Ok(()),
            Status::Locked => Err(SaveError::Locked),
            Status::Failed(_) => Err(SaveError::NotSaved),
        }
    }

    async fn approve_pairing(&mut self, request: &PairingRequest) -> Option<String> {
        Some(request.browser.clone().unwrap_or_else(|| "Browser".into()))
    }

    fn request_unlock(&mut self) {}

    fn lock(&mut self) {
        self.0.lock();
    }

    fn icon_color(&mut self) -> String {
        "pink".into()
    }
}

#[test]
fn a_pairing_and_a_login_reach_the_file() {
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("browser-session-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("safe.kdbx");
    let session = Session::create(FileStorage::new(&path), new_safe(), true).unwrap();
    let mut app = App(session);

    let integration = integration();
    let mut connection = integration.connect();
    let mut send = |app: &mut App, message: Value| -> Value {
        let reply = block_on(connection.handle(app, message.to_string().as_bytes())).unwrap();
        serde_json::from_slice(&reply).unwrap()
    };
    let secret = SecretKey::from_bytes([7; 32]);
    let reply = send(
        &mut app,
        json!({"action": "change-public-keys", "clientID": "c",
               "publicKey": base64(&secret.public_key()), "nonce": base64(&[0; 24])}),
    );
    let theirs = unbase64(&reply["publicKey"]).try_into().unwrap();
    let sealed = NaclBox::new(&secret, &theirs).unwrap();
    let mut number = 1;
    let mut request = |app: &mut App, payload: Value| -> Value {
        number += 2;
        let nonce = [number; 24];
        let message = base64(&sealed.seal(&nonce, payload.to_string().as_bytes()));
        let reply = send(
            app,
            json!({"action": payload["action"], "clientID": "c",
                   "message": message, "nonce": base64(&nonce)}),
        );
        let plain = sealed
            .open(&increment_nonce(&nonce), &unbase64(&reply["message"]))
            .unwrap();
        serde_json::from_slice(&plain).unwrap()
    };
    let id_key = base64(&SecretKey::from_bytes([9; 32]).public_key());
    let paired = request(&mut app, json!({"action": "associate", "idKey": id_key}));
    let id = paired["id"].as_str().unwrap().to_owned();
    assert_eq!(cipher_core::browser::shown_pairing_name(&id), "Browser");
    let stored = request(
        &mut app,
        json!({"action": "set-login", "id": id, "url": "https://example.com/",
               "login": "alice", "password": "pw"}),
    );
    assert_eq!(stored["success"], "true");
    assert!(!app.0.is_dirty());

    let again = Safe::open(&std::fs::read(&path).unwrap(), Credentials::password("p")).unwrap();
    assert_eq!(again.browser_pairing(&id), Some(id_key));
    let entry = again.entries().next().unwrap();
    assert_eq!(entry.username().unwrap().as_str(), "alice");
    assert_eq!(entry.url().unwrap().as_str(), "https://example.com/");
    std::fs::remove_dir_all(directory).unwrap();
}

fn base64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(bytes)
}

fn unbase64(value: &Value) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}
