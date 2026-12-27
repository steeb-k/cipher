// SPDX-License-Identifier: GPL-3.0-only
//! The browser protocol as a hostile local program reaches it: raw messages,
//! well-sealed requests with anything in them, locking, failing saves and
//! revoked pairings in any order. See `tests/browser_support/mod.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::{json, Map, Value};

#[path = "../../tests/browser_support/mod.rs"]
mod browser_support;

use browser_support::{block_on, integration, Answer, Client, Host};
use cipher_core::browser::{url_matches, SocketFramer, FEATURES};
use cipher_core::{Credentials, Kdf, KdfSeed, NewSafeOptions, Safe};

const SECRET: &str = "topsecret";
const KEYS: [&str; 16] = [
    "id",
    "key",
    "idKey",
    "url",
    "submitUrl",
    "login",
    "password",
    "uuid",
    "group",
    "groupUuid",
    "groupName",
    "keys",
    "downloadFavicon",
    "triggerUnlock",
    "action",
    "x",
];

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    fn take(&mut self) -> &'a [u8] {
        let length = usize::from(self.byte()).min(self.0.len());
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        taken
    }

    fn text(&mut self) -> String {
        String::from_utf8_lossy(self.take()).into_owned()
    }
}

fn payload(input: &mut Input<'_>, known: &[String]) -> Value {
    let mut object = Map::new();
    for _ in 0..input.byte() % 8 {
        let key = KEYS[usize::from(input.byte()) % KEYS.len()];
        let kind = input.byte();
        let value = match kind % 8 {
            0 => Value::Null,
            1 => json!(kind),
            2 => serde_json::from_slice(input.take()).unwrap_or_default(),
            3 | 4 => known[usize::from(input.byte()) % known.len()]
                .clone()
                .into(),
            _ => input.text().into(),
        };
        object.insert(key.into(), value);
    }
    Value::Object(object)
}

fuzz_target!(|data: &[u8]| {
    let _ = SocketFramer::default().push(data);
    let mut input = Input(data);
    let kdf = Kdf::Aes { rounds: 1 };
    let options = NewSafeOptions {
        kdf,
        ..Default::default()
    };
    let credentials = Credentials::password("p");
    let mut safe = Safe::create(options)
        .and_then(|new| new.unlock_with(credentials.clone()))
        .unwrap();
    let top = safe.root_uuid().unwrap();
    let id = safe.add_entry(top, "Example", "alice", SECRET).unwrap();
    safe.set_url(id, "https://example.com").unwrap();
    safe.set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();

    let mut host = Host::new(safe);
    let integration = integration();
    let mut honest = Client::paired(&integration, &mut host);
    let mut rogue = Client::new(&integration);
    rogue.exchange_keys(&mut host);
    host.answer = Answer::Deny;
    let hex = id.hex().to_lowercase();
    // Everything but the honest client's key.
    let known = [
        honest.id.clone(),
        rogue.id_key.clone(),
        hex.clone(),
        "https://example.com/".to_owned(),
        "true".to_owned(),
        top.hex().to_lowercase(),
    ];
    let mut with_key = known.to_vec();
    with_key.push(honest.id_key.clone());

    while !input.0.is_empty() {
        let before = host.safe.as_ref().map(|safe| safe.document().clone());
        let op = input.byte();
        let action = FEATURES[usize::from(input.byte()) % FEATURES.len()];
        let ok = match op % 8 {
            0 => {
                let message = input.take();
                let reply = block_on(rogue.connection.handle(&mut host, message)).unwrap();
                assert!(serde_json::from_slice::<Value>(&reply).is_ok());
                false
            }
            1 | 2 if action != "change-public-keys" => {
                let payload = payload(&mut input, &known);
                let reply = rogue.request_with(&mut host, action, payload, op & 64 != 0);
                let (Ok(text) | Err(text)) = &reply;
                assert!(!text.to_string().contains(SECRET));
                assert!(reply.is_err() || action == "get-databasehash");
                false
            }
            3..=5 if action != "change-public-keys" => {
                let mut payload = payload(&mut input, &with_key);
                if op & 32 != 0 {
                    payload["id"] = honest.id.clone().into();
                    payload["keys"] = json!([{"id": honest.id, "key": honest.id_key}]);
                }
                honest
                    .request_with(&mut host, action, payload, op & 64 != 0)
                    .is_ok()
            }
            6 => {
                host.fail_save = !host.fail_save;
                false
            }
            _ => {
                let _ = url_matches(&input.text(), &input.text());
                continue;
            }
        };
        // What was reported as a failure is not there.
        if !ok {
            if let (Some(before), Some(safe)) = (&before, &host.safe) {
                assert!(before == safe.document());
            }
        }
    }
    if let Some(safe) = &mut host.safe {
        let bytes = safe.serialize(KdfSeed::Keep).unwrap();
        let again = Safe::open(&bytes, credentials).unwrap();
        assert!(again.document() == safe.document());
    }
});
