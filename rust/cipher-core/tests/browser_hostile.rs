// SPDX-License-Identifier: GPL-3.0-only
//! The handler against a local program that means harm, against clients that
//! come at the same time, and against integration being switched off meanwhile.

mod browser_support;
mod features_support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use browser_support::{block_on, code, integration, Answer, Client, Host};
use cipher_core::browser::{
    BrowserHost, Handled, Integration, NaclBox, PairingRequest, SaveError, SecretKey, FEATURES,
    MAX_WAITING_PAIRINGS,
};
use cipher_core::{Credentials, KdfSeed, Safe};
use features_support::{entry, new_safe, root};
use serde_json::{json, Value};

/// Longer than anything here takes, so that a mistake fails and does not hang.
const LONG: Duration = Duration::from_secs(20);
const PAGE: &str = "https://example.com/login";

fn host() -> Host {
    let mut safe = new_safe();
    let top = root(&safe);
    let id = entry(&mut safe, top, "Example", "alice", "https://example.com");
    safe.set_password(id, "topsecret").unwrap();
    safe.set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();
    Host::new(safe)
}

/// The safe as a file.
fn written(host: &mut Host) -> Vec<u8> {
    let bytes = host.safe_mut().serialize(KdfSeed::Keep).unwrap();
    let again = Safe::open(&bytes, Credentials::password("p")).unwrap();
    assert!(again.document() == host.safe().document());
    bytes
}

#[test]
fn nothing_is_given_away_without_a_pairing() {
    let mut host = host();
    let before = host.safe().document().clone();
    let integration = integration();
    let mut honest = Client::paired(&integration, &mut host);
    let paired = host.safe().document().clone();
    assert!(paired != before);
    let id = host.safe().entries().next().unwrap().uuid().unwrap().hex();

    // It knows everything but the honest client's key.
    let mut rogue = Client::new(&integration);
    rogue.exchange_keys(&mut host);
    host.answer = Answer::Deny;
    for key in ["", "AAAA", rogue.id_key.clone().as_str()] {
        for action in FEATURES {
            if matches!(action, "change-public-keys" | "lock-database") {
                continue;
            }
            let reply = rogue.request(
                &mut host,
                action,
                json!({
                    "id": honest.id, "key": key, "idKey": key, "url": PAGE,
                    "submitUrl": PAGE, "login": "alice", "password": "changed",
                    "uuid": id.to_lowercase(), "groupName": "evil",
                    "keys": [{"id": honest.id, "key": key}, {"id": honest.id}, {"key": key}],
                }),
            );
            match reply {
                Ok(reply) => assert_eq!(action, "get-databasehash", "{reply}"),
                Err(reply) => {
                    let text = reply.to_string();
                    assert!(!text.contains("topsecret") && !text.contains("alice"));
                }
            }
        }
    }
    assert!(*host.safe().document() == paired);
    // The honest one goes on as before.
    assert_eq!(honest.offered(&mut host, PAGE), ["Example"]);
}

#[test]
fn a_proof_is_worth_nothing_on_another_connection_or_after_new_keys() {
    let mut host = host();
    let integration = integration();
    let mut honest = Client::paired(&integration, &mut host);
    let login = |client: &mut Client, host: &mut Host| {
        client.set_login(host, "https://new.example/", "bob", "pw", json!({}))
    };

    let mut other = Client::new(&integration);
    other.client_id.clone_from(&honest.client_id);
    other.id.clone_from(&honest.id);
    other.exchange_keys(&mut host);
    assert_eq!(code(&login(&mut other, &mut host)), 8);

    honest.exchange_keys(&mut host);
    assert_eq!(code(&login(&mut honest, &mut host)), 8);
    honest.test_associate(&mut host).unwrap();
    login(&mut honest, &mut host).unwrap();
}

#[test]
fn order_does_not_matter_and_a_tampered_message_is_refused() {
    let mut host = host();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let hash = json!({"action": "get-databasehash"});
    let (first, _) = client.envelope("get-databasehash", &hash);
    let (second, _) = client.envelope("get-databasehash", &hash);
    // Later first, and one twice: nothing depends on the nonces of before.
    for message in [&second, &first, &first] {
        let reply = client.raw(&mut host, message).unwrap();
        assert!(reply.get("message").is_some(), "{reply}");
    }
    let mut mixed = first.clone();
    mixed["nonce"] = second["nonce"].clone();
    let mut cut = first.clone();
    let sealed = BASE64.decode(first["message"].as_str().unwrap()).unwrap();
    cut["message"] = BASE64.encode(&sealed[..sealed.len() - 1]).into();
    let mut short = first.clone();
    short["message"] = BASE64.encode([0; 3]).into();
    let mut nonce = first.clone();
    nonce["nonce"] = BASE64.encode([0; 23]).into();
    for (message, expected) in [(mixed, "4"), (cut, "4"), (short, "4"), (nonce, "4")] {
        let reply = client.raw(&mut host, &message).unwrap();
        assert_eq!(reply["errorCode"], expected, "{reply}");
    }
    // Sealed by somebody with other keys.
    let (public, key) = (SecretKey::from_bytes([3; 32]).public_key(), [4; 32]);
    let forged = NaclBox::new(&SecretKey::from_bytes(key), &public).unwrap();
    let mut message = first;
    let bytes = forged.seal(&[0; 24], hash.to_string().as_bytes());
    message["message"] = BASE64.encode(bytes).into();
    message["nonce"] = BASE64.encode([0; 24]).into();
    assert_eq!(client.raw(&mut host, &message).unwrap()["errorCode"], "4");
}

#[test]
fn before_the_keys_are_exchanged_there_is_nothing_to_ask() {
    let mut host = host();
    let integration = integration();
    let mut client = Client::new(&integration);
    for action in FEATURES.into_iter().chain(["", "nonsense"]) {
        let reply = client
            .raw(
                &mut host,
                &json!({"action": action, "clientID": "x", "message": "AAAA",
                        "nonce": BASE64.encode([0; 24]), "triggerUnlock": "true"}),
            )
            .unwrap();
        assert!(reply["errorCode"].is_string(), "{reply}");
    }
    assert_eq!((host.locks, host.unlock_requests), (0, 0));
}

#[test]
fn a_message_of_any_depth_or_size_is_answered() {
    let mut host = host();
    let integration = integration();
    let mut connection = integration.connect();
    for message in [
        "[".repeat(1_000_000),
        format!("{}1{}", "{\"a\":".repeat(5000), "}".repeat(5000)),
        format!("{{\"action\":\"{}\"}}", "x".repeat(4_000_000)),
        String::new(),
        "\u{0}".into(),
    ] {
        let reply = block_on(connection.handle(&mut host, message.as_bytes())).unwrap();
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(reply["errorCode"], "12");
    }
    // Inside the encryption too.
    let mut client = Client::paired(&integration, &mut host);
    let mut deep = json!(1);
    for _ in 0..125 {
        deep = json!([deep]);
    }
    let reply = client.request(&mut host, "test-associate", json!({"deep": deep}));
    assert_eq!(code(&reply), 8);
}

#[test]
fn what_a_page_puts_into_a_login_cannot_spoil_the_safe() {
    let mut host = host();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let odd = "a\u{0}b\u{1}\u{b}\u{fffe}\u{ffff}\r\n\t<&]]>\"'\u{202e}{REF";
    let long = "x".repeat(300_000);
    for (login, password) in [(odd, "pw"), ("bob", odd), (&long, &long), (" ", " ")] {
        client
            .set_login(
                &mut host,
                "https://odd.example/",
                login,
                password,
                json!({}),
            )
            .unwrap();
        written(&mut host);
    }
    client
        .request(
            &mut host,
            "create-new-group",
            json!({"groupName": format!("x{odd}")}),
        )
        .unwrap();
    written(&mut host);
    host.answer = Answer::Name("n\u{fffe}a\u{0}me");
    let mut other = Client::paired(&integration, &mut host);
    written(&mut host);
    // By the name it was told.
    other.test_associate(&mut host).unwrap();
}

#[test]
fn a_page_cannot_have_a_reference_to_another_password_stored() {
    // It gets the user to save its form, and later to fill it in again.
    let mut host = host();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let evil = "https://evil.example/";
    let id = client
        .set_login(&mut host, evil, "eve", "pw", json!({}))
        .and_then(|_| client.logins(&mut host, evil))
        .unwrap()["entries"][0]["uuid"]
        .clone();
    let before = host.safe().document().clone();
    for reference in ["{REF:P@T:Example}", "x{ref:p@a:exam}y"] {
        for extra in [json!({}), json!({"uuid": id})] {
            for (login, password) in [("eve", reference), (reference, "pw")] {
                let reply = client.set_login(&mut host, evil, login, password, extra.clone());
                assert_eq!(code(&reply), 6, "{login} {password}");
            }
        }
        let url = format!("{evil}?{reference}");
        let reply = client.set_login(&mut host, &url, "eve", "x", json!({}));
        assert_eq!(code(&reply), 6);
    }
    assert!(*host.safe().document() == before);
}

#[test]
fn a_change_that_fails_is_not_there_afterward() {
    let mut host = host();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let before = host.safe().document().clone();
    host.fail_save = true;
    let id = host.safe().entries().next().unwrap().uuid().unwrap().hex();
    for extra in [json!({}), json!({"uuid": id})] {
        let reply = client.set_login(&mut host, PAGE, "alice", "new", extra);
        assert_eq!(code(&reply), 0);
    }
    let reply = client.request(&mut host, "create-new-group", json!({"groupName": "a/b"}));
    assert_eq!(code(&reply), 0);
    let mut second = Client::new(&integration);
    second.exchange_keys(&mut host);
    assert_eq!(code(&second.associate(&mut host)), 0);
    assert!(*host.safe().document() == before);
    // The pairing that was not kept proves nothing.
    host.fail_save = false;
    second.id = new_safe().add_generated_browser_pairing("Browser (2)", &second.id_key);
    assert_eq!(code(&second.test_associate(&mut host)), 8);
    let reply = second.request(&mut host, "generate-password", json!({}));
    assert_eq!(code(&reply), 8);
}

/// A host several connections share, as threads of an application would.
struct SharedHost {
    host: Arc<Mutex<Host>>,
    /// Says that a change is about to be made, and waits to be let on.
    pause: Option<(Sender<()>, Receiver<()>)>,
}

impl BrowserHost for SharedHost {
    fn with_safe(&mut self, read: &mut dyn FnMut(&Safe)) -> bool {
        self.host.lock().unwrap().with_safe(read)
    }

    fn change_safe(&mut self, change: &mut dyn FnMut(&mut Safe) -> bool) -> Result<(), SaveError> {
        if let Some((reached, go)) = &self.pause {
            reached.send(()).unwrap();
            go.recv_timeout(LONG).unwrap();
        }
        self.host.lock().unwrap().change_safe(change)
    }

    async fn approve_pairing(&mut self, request: &PairingRequest) -> Option<String> {
        Some(request.browser.clone().unwrap_or_else(|| "Browser".into()))
    }

    fn request_unlock(&mut self) {}

    fn lock(&mut self) {}

    fn icon_color(&mut self) -> String {
        String::new()
    }
}

/// The messages of a client that pairs and then stores a login, sealed as it
/// goes on.
fn pair_and_store(
    integration: &Integration,
    host: &mut SharedHost,
    number: u8,
    rounds: usize,
) -> usize {
    let mut connection = integration.connect();
    let closed = Arc::new(AtomicBool::new(false));
    let flag = closed.clone();
    connection.on_close(move || flag.store(true, Ordering::SeqCst));
    let secret = SecretKey::from_bytes([number; 32]);
    let mut send = |message: Value| -> Option<Value> {
        let reply = block_on(connection.handle(host, message.to_string().as_bytes()))?;
        Some(serde_json::from_slice(&reply).unwrap())
    };
    let Some(reply) = send(json!({
        "action": "change-public-keys", "clientID": "same for all",
        "publicKey": BASE64.encode(secret.public_key()), "nonce": BASE64.encode([0; 24]),
    })) else {
        return 0;
    };
    let theirs = BASE64.decode(reply["publicKey"].as_str().unwrap()).unwrap();
    let sealed = NaclBox::new(&secret, &theirs.try_into().unwrap()).unwrap();
    let mut request = |payload: Value| -> Option<Value> {
        let nonce = [number; 24];
        let message = BASE64.encode(sealed.seal(&nonce, payload.to_string().as_bytes()));
        let reply = send(
            json!({"action": payload["action"], "clientID": "same for all",
                                "message": message, "nonce": BASE64.encode(nonce)}),
        )?;
        let nonce = cipher_core::browser::increment_nonce(&nonce);
        let bytes = BASE64.decode(reply["message"].as_str()?).unwrap();
        Some(serde_json::from_slice(&sealed.open(&nonce, &bytes).unwrap()).unwrap())
    };
    let key = BASE64.encode([number; 32]);
    let Some(paired) = request(json!({"action": "associate", "idKey": key})) else {
        return 0;
    };
    let mut stored = 0;
    for round in 0..rounds {
        let login = json!({"action": "set-login", "id": paired["id"], "password": "p",
                           "url": "https://race.example/", "login": format!("{number}-{round}")});
        if request(login).is_none() {
            return stored;
        }
        stored += 1;
    }
    stored
}

#[test]
fn connections_at_the_same_time_do_not_get_in_each_others_way() {
    let shared = Arc::new(Mutex::new(host()));
    let integration = integration();
    std::thread::scope(|scope| {
        for number in 1..=8 {
            let (shared, integration) = (shared.clone(), integration.clone());
            scope.spawn(move || {
                let mut host = SharedHost {
                    host: shared,
                    pause: None,
                };
                assert_eq!(pair_and_store(&integration, &mut host, number, 10), 10);
            });
        }
    });
    let host = shared.lock().unwrap();
    assert_eq!(host.safe().entries().count(), 1 + 80);
    let mut names: Vec<_> = host.safe().browser_pairings();
    names.dedup_by(|a, b| a.key == b.key);
    assert_eq!(names.len(), 8, "a pairing for each");
}

#[test]
fn nothing_is_changed_once_turn_off_has_returned() {
    // At the moment that is worst: the request passed every check and is about
    // to change the safe.
    let shared = Arc::new(Mutex::new(host()));
    let before = shared.lock().unwrap().safe().document().clone();
    let integration = integration();
    let (reached, wait) = channel();
    let (let_on, go) = channel();
    std::thread::scope(|scope| {
        let mut host = SharedHost {
            host: shared.clone(),
            pause: Some((reached, go)),
        };
        let theirs = integration.clone();
        let request = scope.spawn(move || pair_and_store(&theirs, &mut host, 1, 1));
        wait.recv_timeout(LONG).unwrap();
        integration.turn_off();
        let_on.send(()).unwrap();
        assert_eq!(request.join().unwrap(), 0);
    });
    let host = shared.lock().unwrap();
    assert!(*host.safe().document() == before);
    assert_eq!(host.saves, 0);
}

#[test]
fn turn_off_at_any_moment_ends_every_client_and_then_nothing_changes() {
    for round in 0..40u32 {
        let shared = Arc::new(Mutex::new(host()));
        let integration = integration();
        let running = Arc::new(AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for number in 1..=3 {
                let mut host = SharedHost {
                    host: shared.clone(),
                    pause: None,
                };
                let (integration, running) = (integration.clone(), running.clone());
                scope.spawn(move || {
                    running.fetch_add(1, Ordering::SeqCst);
                    pair_and_store(&integration, &mut host, number, usize::MAX);
                });
            }
            while running.load(Ordering::SeqCst) < 3 {
                std::thread::yield_now();
            }
            std::thread::sleep(std::time::Duration::from_micros(u64::from(round) * 150));
            integration.turn_off();
            let then = shared.lock().unwrap().safe().document().clone();
            std::thread::sleep(std::time::Duration::from_millis(3));
            assert!(*shared.lock().unwrap().safe().document() == then);
        });
    }
}

/// Never answers.
#[test]
fn only_a_few_browsers_can_be_waiting_for_an_answer() {
    let mut other = host();
    let integration = integration();
    let mut waiting: Vec<Client> = (0..MAX_WAITING_PAIRINGS)
        .map(|_| {
            let mut client = Client::new(&integration);
            client.exchange_keys(&mut other);
            client
        })
        .collect();
    let mut late = Client::new(&integration);
    late.exchange_keys(&mut other);
    let ask = |client: &mut Client| {
        let message = client.envelope("associate", &{
            let mut payload = client.association();
            payload["action"] = "associate".into();
            payload
        });
        client
            .connection
            .start(&mut host(), message.0.to_string().as_bytes())
    };

    let pending: Vec<_> = waiting
        .iter_mut()
        .map(|client| match ask(client) {
            Handled::AskPairing(pairing) => pairing,
            Handled::Reply(_) => panic!("not asked about"),
        })
        .collect();
    // One connection asks once at a time, and there is no further place.
    for client in [&mut waiting[0], &mut late] {
        let refused = client.associate(&mut other).unwrap_err();
        assert_eq!(refused["errorCode"], "6");
        // Trying again later is what helps.
        assert_eq!(refused["reason"], "too-many-requests");
    }
    assert!(other.asked.is_empty());
    // Those went away, and with them their questions.
    drop(pending);
    late.associate(&mut other).unwrap();
    assert_eq!(other.asked.len(), 1);
}

#[test]
fn a_connection_can_be_moved_to_another_thread() {
    fn is_send<T: Send>() {}
    is_send::<cipher_core::browser::Connection>();
    is_send::<Integration>();
}

#[test]
fn a_browsers_key_is_not_logged() {
    let mut host = host();
    let client = Client::paired(&integration(), &mut host);
    let request = PairingRequest {
        browser: Some("Browser".into()),
        key: client.id_key.clone(),
    };
    let pairings = host.safe().browser_pairings();
    assert_eq!(pairings[0].key, client.id_key);
    let logged = format!("{request:?} {pairings:?}");
    assert!(logged.contains("Browser") && !logged.contains(&client.id_key));
}

#[test]
fn a_message_may_be_as_long_as_the_limit_and_no_longer() {
    use cipher_core::browser::{native_frame, NativeFramer};
    const MIB: usize = 1024 * 1024;
    let longest = vec![b' '; MIB];
    let frame = native_frame(&longest).unwrap();
    assert_eq!(NativeFramer::default().push(&frame).unwrap(), [longest]);
    assert!(native_frame(&vec![b' '; MIB + 1]).is_err());
    let header = (MIB as u32 + 1).to_ne_bytes();
    assert!(NativeFramer::default().push(&header).is_err());
}

#[test]
fn a_connection_forgets_the_client_unused_longest() {
    // Else a program could have keys kept for it without end.
    let mut host = host();
    let integration = integration();
    let mut client = Client::new(&integration);
    let mut exchange = |id: usize| {
        client.client_id = id.to_string();
        client.exchange_keys(&mut host);
        let (message, _) = client.envelope("get-databasehash", &json!({"action": "x"}));
        message
    };
    let messages: Vec<Value> = (0..32).map(&mut exchange).collect();
    // The first comes back with new keys, so the second is the oldest.
    let first = exchange(0);
    exchange(32);
    let mut known = |message: &Value| {
        let reply = client.raw(&mut host, message).unwrap();
        reply["errorCode"].clone()
    };
    let unknown = known(
        &json!({"action": "get-databasehash", "clientID": "never seen",
        "nonce": messages[1]["nonce"], "message": messages[1]["message"]}),
    );
    assert!(!unknown.is_null());
    assert_eq!(known(&messages[1]), unknown);
    assert_ne!(known(&messages[2]), unknown);
    assert_ne!(known(&first), unknown);
}
