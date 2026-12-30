// SPDX-License-Identifier: GPL-3.0-only
//! Browser integration, driven as the extension drives it.

mod browser_support;
mod features_support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use browser_support::{block_on, code, integration, random, shown, Answer, Client, Host};
use cipher_core::browser::{Handled, Pairing, Signal, FEATURES, PAIRING_PREFIX};
use cipher_core::xml::Element;
use cipher_core::{merge, Credentials, KdfSeed, Safe, Time, Uuid};
use features_support::{entry, new_safe, root};
use serde_json::{json, Value};

const PAGE: &str = "https://example.com/login";

/// A safe with one login for [`PAGE`].
fn one_login() -> (Host, Uuid) {
    let mut safe = new_safe();
    let top = root(&safe);
    let id = entry(&mut safe, top, "Example", "alice", "https://example.com");
    (Host::new(safe), id)
}

fn hex(id: Uuid) -> String {
    id.hex().to_lowercase()
}

fn history(host: &Host, id: Uuid) -> usize {
    host.safe().entry(id).unwrap().history().count()
}

#[test]
fn the_handshake_says_what_the_extension_needs_and_who_cipher_is() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::new(&integration);
    let reply = client.exchange_keys(&mut host);
    assert_eq!(reply["action"], "change-public-keys");
    assert_eq!(reply["version"], "2.7.0");
    assert_eq!(reply["protocolVersion"], "2.7.0");
    assert_eq!(reply["cipherVersion"], "9.8.7");
    assert_eq!(reply["iconColor"], "pink");
    assert_eq!(reply["features"], json!(FEATURES));
}

#[test]
fn pairing_and_the_database_hash() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::new(&integration);
    client.exchange_keys(&mut host);
    let hash = client
        .request(&mut host, "get-databasehash", json!({"connectedKeys": []}))
        .unwrap();
    assert_eq!(hash["action"], "hash");
    assert_eq!(hash["hash"], host.safe().browser_hash().unwrap());
    assert_eq!(hash["cipherVersion"], "9.8.7");

    let reply = client.associate(&mut host).unwrap();
    let id = reply["id"].as_str().unwrap();
    assert_eq!(shown(id), "Browser");
    assert_eq!(reply["hash"], hash["hash"]);
    assert_eq!(host.saves, 1);
    assert_eq!(
        host.safe().custom_data(),
        [(format!("Cipher_Browser_{id}"), client.id_key.clone())]
    );
    let again = client.test_associate(&mut host).unwrap();
    assert_eq!(again["id"], id);
}

/// What Python wrote: the items have no time, and the hash is over the root
/// UUID in lowercase hex.
#[test]
fn a_pairing_made_by_the_python_application_works() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::new(&integration);
    client.id = "My \"Firefox\"".into();
    let key = format!("Cipher_Browser_{}", client.id);
    host.safe_mut().set_custom_data(&key, &client.id_key);
    client.exchange_keys(&mut host);
    client.test_associate(&mut host).unwrap();
    assert_eq!(client.offered(&mut host, PAGE), ["Example"]);

    use sha2::{Digest, Sha256};
    let uuid = hex(host.safe().root_uuid().unwrap());
    let expected: String = Sha256::digest(uuid.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(host.safe().browser_hash().unwrap(), expected);
}

#[test]
fn a_second_browser_does_not_replace_the_first() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut first = Client::paired(&integration, &mut host);
    let mut second = Client::paired(&integration, &mut host);
    assert_eq!(host.asked, ["Browser", "Browser"]);
    assert_eq!(shown(&second.id), "Browser (2)");
    first.test_associate(&mut host).unwrap();
    second.test_associate(&mut host).unwrap();

    // The application gives a name that is taken.
    host.answer = Answer::Name("  Browser  ");
    let third = Client::paired(&integration, &mut host);
    assert_eq!(shown(&third.id), "Browser (3)");
    let outcome = host.paired.last().unwrap();
    assert_eq!(
        (outcome.requested.as_str(), &outcome.stored),
        ("Browser", &third.id)
    );

    // The same browser again keeps its name.
    host.answer = Answer::Name("Browser");
    let before = first.id.clone();
    first.associate(&mut host).unwrap();
    assert_eq!(first.id, before);
    assert_eq!(host.safe().browser_pairings().len(), 3);
}

#[test]
fn a_revoked_pairing_is_refused_even_on_an_open_connection() {
    let (mut host, id) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    assert_eq!(client.offered(&mut host, PAGE), ["Example"]);
    let copy = {
        let file = host.safe_mut().serialize(KdfSeed::Keep).unwrap();
        Safe::open(&file, Credentials::password("p")).unwrap()
    };

    assert!(host.safe_mut().revoke_browser_pairing(&client.id));
    assert!(!host.safe_mut().revoke_browser_pairing(&client.id));
    assert!(host.safe().browser_pairings().is_empty());
    assert_eq!(code(&client.logins(&mut host, PAGE)), 10);
    assert_eq!(code(&client.test_associate(&mut host)), 8);
    // What it had proven before counts no longer.
    for (action, payload) in [
        ("get-totp", json!({"uuid": hex(id)})),
        ("get-database-groups", json!({})),
        ("create-new-group", json!({"groupName": "x"})),
        ("generate-password", json!({})),
    ] {
        assert_eq!(
            code(&client.request(&mut host, action, payload)),
            8,
            "{action}"
        );
    }
    assert_eq!(
        code(&client.set_login(&mut host, PAGE, "a", "b", json!({}))),
        8
    );

    // Merging with a copy from before does not bring it back, either way.
    let mut older = copy;
    merge(host.safe_mut(), &older).unwrap();
    assert!(host.safe().browser_pairings().is_empty());
    merge(&mut older, host.safe()).unwrap();
    assert!(older.browser_pairings().is_empty());

    // And the name is free again.
    let again = Client::paired(&integration, &mut host);
    assert_eq!(shown(&again.id), "Browser");
    assert_eq!(
        host.safe().browser_pairings(),
        [Pairing {
            name: again.id.clone(),
            label: String::new(),
            key: again.id_key.clone()
        }]
    );
    merge(&mut older, host.safe()).unwrap();
    assert_eq!(older.browser_pairing(&again.id), Some(again.id_key));
}

#[test]
fn a_pairing_of_one_safe_counts_for_no_other() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    // The same name, with another browser's key.
    let mut other = new_safe();
    other.add_browser_pairing(&client.id, "c29tZWJvZHkgZWxzZQ==");
    host.safe = Some(other);
    assert_eq!(
        code(&client.request(&mut host, "get-database-groups", json!({}))),
        8
    );
}

#[test]
fn what_needs_a_pairing_is_refused_without_one() {
    let (mut host, id) = one_login();
    let integration = integration();
    let mut client = Client::new(&integration);
    client.exchange_keys(&mut host);
    client.id = "Browser".into();
    for (action, payload) in [
        ("get-totp", json!({"uuid": hex(id)})),
        ("get-database-groups", json!({})),
        ("create-new-group", json!({"groupName": "x"})),
        ("generate-password", json!({})),
        (
            "set-login",
            json!({"id": "Browser", "url": PAGE, "password": "x"}),
        ),
    ] {
        assert_eq!(
            code(&client.request(&mut host, action, payload)),
            8,
            "{action}"
        );
    }
    let keys = |keys: Value| json!({"url": PAGE, "keys": keys});
    assert_eq!(
        code(&client.request(&mut host, "get-logins", keys(json!([])))),
        8
    );
    let wrong = json!([{"id": "Browser", "key": "bm8="}]);
    assert_eq!(
        code(&client.request(&mut host, "get-logins", keys(wrong))),
        10
    );
    assert_eq!(host.saves, 0);
}

#[test]
fn a_denied_or_malformed_pairing_stores_nothing() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::new(&integration);
    client.exchange_keys(&mut host);
    host.answer = Answer::Deny;
    assert_eq!(code(&client.associate(&mut host)), 6);
    host.answer = Answer::Name("   ");
    assert_eq!(code(&client.associate(&mut host)), 6);
    for key in [json!(""), json!("c2hvcnQ="), json!(5)] {
        let reply = client.request(&mut host, "associate", json!({"idKey": key}));
        assert_eq!(code(&reply), 8);
    }
    let mut other = new_safe();
    let third = root(&other);
    entry(&mut other, third, "x", "y", "");
    host.answer = Answer::SwitchSafeThenAccept(Box::new(other));
    assert_eq!(code(&client.associate(&mut host)), 1);
    assert!(host.safe().custom_data().is_empty());
}

#[test]
fn logins_are_sent_as_the_extension_reads_them() {
    let (mut host, id) = one_login();
    host.safe_mut().set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let reply = client.logins(&mut host, PAGE).unwrap();
    assert_eq!(reply["count"], "1");
    assert_eq!(reply["hash"], host.safe().browser_hash().unwrap());
    assert_eq!(
        reply["entries"],
        json!([{
            "login": "alice",
            "name": "Example",
            "password": "secret",
            "uuid": hex(id),
            "group": "Root",
            "totp": "996554",
        }])
    );
    let totp = client
        .request(&mut host, "get-totp", json!({"uuid": hex(id)}))
        .unwrap();
    assert_eq!(totp["totp"], "996554");
}

#[test]
fn references_are_filled_with_what_they_stand_for() {
    let (mut host, id) = one_login();
    let safe = host.safe_mut();
    let top = root(safe);
    let other = safe
        .add_entry(
            top,
            "Alias",
            &Safe::reference(id, 'U'),
            &Safe::reference(id, 'P'),
        )
        .unwrap();
    safe.set_url(other, "https://alias.example").unwrap();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let reply = client.logins(&mut host, "https://alias.example/").unwrap();
    assert_eq!(reply["entries"][0]["login"], "alice");
    assert_eq!(reply["entries"][0]["password"], "secret");

    // Sent back unchanged, the references stay.
    client
        .set_login(
            &mut host,
            "https://alias.example/",
            "alice",
            "secret",
            json!({"uuid": hex(other)}),
        )
        .unwrap();
    let password = host.safe().entry(other).unwrap().password().unwrap();
    assert_eq!(*password, Safe::reference(id, 'P'));
    assert_eq!(history(&host, other), 0);
}

#[test]
fn further_urls_are_read() {
    let (mut host, id) = one_login();
    let safe = host.safe_mut();
    safe.set_attribute(id, "KP2A_URL", "https://second.example", false)
        .unwrap();
    safe.set_attribute(id, "KP2A_URL_1", "third.example", false)
        .unwrap();
    safe.set_attribute(id, "Other", "https://fourth.example", false)
        .unwrap();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    for url in ["https://second.example/", "https://a.third.example/"] {
        assert_eq!(client.offered(&mut host, url), ["Example"], "{url}");
    }
    assert!(client
        .offered(&mut host, "https://fourth.example/")
        .is_empty());
}

#[test]
fn nothing_in_the_recycle_bin_is_offered_or_written() {
    let (mut host, id) = one_login();
    host.safe_mut().set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();
    let top = root(host.safe());
    let inner = host.safe_mut().add_group(top, "inner", None, "").unwrap();
    let middle = host
        .safe_mut()
        .add_group(inner, "middle", None, "")
        .unwrap();
    let deep = host.safe_mut().add_group(middle, "deep", None, "").unwrap();
    let nested = entry(
        host.safe_mut(),
        deep,
        "Nested",
        "bob",
        "https://example.com",
    );
    host.safe_mut().trash(id).unwrap();
    host.safe_mut().trash(inner).unwrap();
    let bin = host.safe().recycle_bin().unwrap();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);

    assert!(client.offered(&mut host, PAGE).is_empty());
    // Also for a server that asks for the login itself.
    let keys = json!([{"id": client.id, "key": client.id_key}]);
    let basic = json!({"url": PAGE, "submitUrl": PAGE, "httpAuth": "true", "keys": keys});
    assert_eq!(code(&client.request(&mut host, "get-logins", basic)), 15);
    host.safe_mut().set_otp(nested, "JBSWY3DPEHPK3PXP").unwrap();
    for id in [id, nested] {
        let totp = client.request(&mut host, "get-totp", json!({"uuid": hex(id)}));
        assert_eq!(code(&totp), 18);
    }
    let groups = client
        .request(&mut host, "get-database-groups", json!({}))
        .unwrap();
    assert_eq!(
        groups["groups"],
        json!({"groups": [{"name": "Root", "uuid": hex(top), "children": []}]})
    );
    // Saving into the bin, or a group inside it, goes to the root group.
    for group in [bin, inner] {
        let url = format!("https://{}.example/", hex(group));
        client
            .set_login(
                &mut host,
                &url,
                "u",
                "p",
                json!({"groupUuid": hex(group), "group": "x"}),
            )
            .unwrap();
    }
    assert_eq!(host.safe().group(top).unwrap().entries().count(), 2);
    let name = host.safe().group(bin).unwrap().name();
    for path in [name.clone(), format!("{name}/new")] {
        let reply = client.request(&mut host, "create-new-group", json!({"groupName": path}));
        assert_eq!(code(&reply), 17, "{path}");
    }
    assert_eq!(host.safe().group(bin).unwrap().subgroups().count(), 1);
}

#[test]
fn an_update_keeps_the_old_version() {
    let (mut host, id) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    client.test_associate(&mut host).unwrap();
    let reply = client
        .set_login(&mut host, PAGE, "alice", "new", json!({"uuid": hex(id)}))
        .unwrap();
    assert_eq!(
        (&reply["error"], &reply["count"]),
        (&json!(""), &Value::Null)
    );
    let entry = host.safe().entry(id).unwrap();
    assert_eq!(entry.password().unwrap().as_str(), "new");
    assert_eq!(history(&host, id), 1);
    let old = entry.history().next().unwrap();
    assert_eq!(old.password().unwrap().as_str(), "secret");
    assert_eq!(entry.url().unwrap().as_str(), "https://example.com");

    // Nothing changed, nothing recorded.
    client
        .set_login(&mut host, PAGE, "alice", "new", json!({"uuid": hex(id)}))
        .unwrap();
    assert_eq!(history(&host, id), 1);
}

#[test]
fn a_new_login_is_stored_once_whatever_is_in_its_name() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let top = root(host.safe());
    let url = "https://new.example/signup";
    for user in ["a\"b", "a'b\"c", "<x> & ]]> {REF", "ünï"] {
        for _ in 0..2 {
            client
                .set_login(&mut host, url, user, "p\"w", json!({}))
                .unwrap();
        }
    }
    let group = host.safe().group(top).unwrap();
    assert_eq!(group.entries().count(), 5);
    // A second password for the same name is a second entry.
    client
        .set_login(&mut host, url, "a\"b", "other", json!({}))
        .unwrap();
    assert_eq!(host.safe().group(top).unwrap().entries().count(), 6);

    let reply = client.logins(&mut host, url).unwrap();
    assert_eq!(reply["entries"][0]["login"], "a\"b");
    assert_eq!(reply["entries"][0]["name"], "new.example");

    // What was written reads back.
    let file = host.safe_mut().serialize(KdfSeed::Keep).unwrap();
    Safe::open(&file, Credentials::password("p")).unwrap();
}

#[test]
fn favicons_are_asked_for_only_where_wanted() {
    let (mut host, id) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    client
        .set_login(&mut host, "https://a.example/", "u", "p", json!({}))
        .unwrap();
    client
        .set_login(
            &mut host,
            "https://b.example/",
            "u",
            "p",
            json!({"downloadFavicon": "true"}),
        )
        .unwrap();
    assert_eq!(host.favicons.len(), 1);
    assert_eq!(host.favicons[0].1, "https://b.example/");
    host.safe_mut().set_custom_icon(id, b"png", None).unwrap();
    client
        .set_login(
            &mut host,
            PAGE,
            "u",
            "p",
            json!({"uuid": hex(id), "downloadFavicon": "true"}),
        )
        .unwrap();
    assert_eq!(host.favicons.len(), 1);
}

#[test]
fn groups_are_listed_nested_twice_and_made_by_path() {
    let (mut host, _) = one_login();
    let top = root(host.safe());
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let reply = client
        .request(
            &mut host,
            "create-new-group",
            json!({"groupName": " Web/Shops "}),
        )
        .unwrap();
    assert_eq!(reply["name"], "Shops");
    let shops = reply["uuid"].as_str().unwrap().to_owned();
    let again = client
        .request(
            &mut host,
            "create-new-group",
            json!({"groupName": "Web/Shops"}),
        )
        .unwrap();
    assert_eq!(again["uuid"], shops.as_str());

    let groups = client
        .request(&mut host, "get-database-groups", json!({}))
        .unwrap();
    let web = &groups["groups"]["groups"][0]["children"][0];
    assert_eq!(web["name"], "Web");
    assert_eq!(web["children"][0]["uuid"], shops.as_str());
    assert_eq!(groups["defaultGroup"], "");
    assert_eq!(groups["defaultGroupAlwaysAllow"], false);

    client
        .set_login(
            &mut host,
            "https://s.example/",
            "u",
            "p",
            json!({"groupUuid": shops}),
        )
        .unwrap();
    let reply = client.logins(&mut host, "https://s.example/").unwrap();
    assert_eq!(reply["entries"][0]["group"], "Shops");
    client
        .set_login(
            &mut host,
            "https://t.example/",
            "u",
            "p",
            json!({"groupUuid": "00"}),
        )
        .unwrap();
    assert_eq!(host.safe().group(top).unwrap().entries().count(), 2);

    for path in ["", "  ", "///", &"a/".repeat(40)] {
        let reply = client.request(&mut host, "create-new-group", json!({"groupName": path}));
        assert_eq!(code(&reply), 17, "{path}");
    }
}

#[test]
fn a_very_deep_tree_is_still_readable() {
    let (mut host, _) = one_login();
    let mut at = root(host.safe());
    for _ in 0..80 {
        at = host.safe_mut().add_group(at, "d", None, "").unwrap();
    }
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    // `request` parses the reply, with serde_json's limit on nesting.
    client
        .request(&mut host, "get-database-groups", json!({}))
        .unwrap();
}

#[test]
fn passwords_are_generated_even_when_the_safe_is_locked() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let reply = client
        .request(&mut host, "generate-password", json!({}))
        .unwrap();
    assert_eq!(reply["password"].as_str().unwrap().len(), 16);
    host.safe = None;
    client
        .request(&mut host, "generate-password", json!({}))
        .unwrap();
}

#[test]
fn every_failure_has_a_real_code() {
    let (mut host, id) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);

    let reply = client.set_login(&mut host, PAGE, "a", "", json!({"uuid": hex(id)}));
    assert_eq!(code(&reply), 6);
    assert_eq!(history(&host, id), 0);
    let reply = client.set_login(&mut host, "", "a", "b", json!({}));
    assert_eq!(code(&reply), 14);
    let reply = client.set_login(&mut host, PAGE, "a", "b", json!({"uuid": "nonsense"}));
    assert_eq!(code(&reply), 18);
    let reply = client.request(&mut host, "get-totp", json!({"uuid": hex(id)}));
    assert_eq!(code(&reply), 18);
    assert_eq!(
        code(&client.request(&mut host, "get-logins", json!({}))),
        14
    );
    assert_eq!(
        code(&client.request(&mut host, "request-autotype", json!({}))),
        12
    );
    assert_eq!(
        code(&client.request(&mut host, "passkeys-get", json!({}))),
        12
    );

    // A save that fails is not reported as success.
    host.fail_save = true;
    let reply = client.set_login(&mut host, PAGE, "z", "z", json!({}));
    assert_eq!(code(&reply), 0);
    assert_eq!(reply.unwrap_err()["errorCode"], json!("0"));

    let raw = |client: &mut Client, host: &mut Host, message: Value| {
        Err::<Value, _>(client.raw(host, &message).unwrap())
    };
    let id_of = client.client_id.clone();
    for (message, expected) in [
        (json!([]), 12),
        (json!({}), 12),
        (json!({"action": "get-logins"}), 12),
        (json!({"action": "get-logins", "clientID": id_of}), 13),
        (
            json!({"action": "get-logins", "clientID": "x", "message": "a", "nonce": "a"}),
            3,
        ),
        (
            json!({"action": "get-logins", "clientID": id_of, "message": "a", "nonce": "a"}),
            4,
        ),
        (json!({"action": "change-public-keys", "clientID": "x"}), 3),
    ] {
        assert_eq!(
            code(&raw(&mut client, &mut host, message.clone())),
            expected,
            "{message}"
        );
    }
    // Encrypted for another key.
    let mut stranger = Client::new(&integration);
    stranger.client_id = client.client_id.clone();
    stranger.exchange_keys(&mut host);
    let (envelope, _) = stranger.envelope("get-databasehash", &json!({}));
    assert_eq!(code(&raw(&mut client, &mut host, envelope)), 4);
    let reply = block_on(client.connection.handle(&mut host, b"{not json"));
    assert!(reply.is_some());
}

#[test]
fn a_locked_safe_and_the_unlock_request() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let reply = client.request(&mut host, "lock-database", json!({}));
    assert_eq!(code(&reply), 1);
    assert_eq!(host.locks, 1);
    assert_eq!(host.unlock_requests, 0);

    for action in ["get-databasehash", "get-logins"] {
        assert_eq!(code(&client.request(&mut host, action, json!({}))), 1);
    }
    assert_eq!(host.unlock_requests, 0);
    let reply = client.request_with(&mut host, "get-databasehash", json!({}), true);
    assert_eq!(code(&reply), 1);
    assert_eq!(host.unlock_requests, 1);
    // Not again at once, from this client or another.
    let mut other = Client::new(&integration);
    other.exchange_keys(&mut host);
    for client in [&mut client, &mut other] {
        let reply = client.request_with(&mut host, "get-databasehash", json!({}), true);
        assert_eq!(code(&reply), 1);
    }
    assert_eq!(host.unlock_requests, 1);
}

#[test]
fn switching_integration_off_cuts_off_connected_clients() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let closed = Arc::new(AtomicUsize::new(0));
    let count = closed.clone();
    client.connection.on_close(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let mut gone = integration.connect();
    gone.on_close(|| panic!("a closed connection is forgotten"));
    drop(gone);
    assert!(client.connection.signal(&Signal::DatabaseLocked).is_some());

    integration.turn_off();
    assert!(!integration.is_on());
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    let (envelope, _) = client.envelope("get-logins", &json!({}));
    assert!(client.raw(&mut host, &envelope).is_none());
    assert!(client
        .connection
        .signal(&Signal::DatabaseUnlocked)
        .is_none());
    let count = closed.clone();
    integration.connect().on_close(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(closed.load(Ordering::SeqCst), 2);
}

#[test]
fn switching_off_while_the_user_is_asked_pairs_nothing() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::new(&integration);
    client.exchange_keys(&mut host);
    host.answer = Answer::TurnOffThenAccept(integration.clone());
    let (envelope, _) = client.envelope("associate", &json!({"idKey": client.id_key.clone()}));
    assert!(client.raw(&mut host, &envelope).is_none());
    assert!(host.safe().browser_pairings().is_empty());
}

#[test]
fn signals() {
    let integration = integration();
    let connection = integration.connect();
    let read =
        |signal| -> Value { serde_json::from_slice(&connection.signal(&signal).unwrap()).unwrap() };
    assert_eq!(
        read(Signal::DatabaseLocked),
        json!({"action": "database-locked"})
    );
    assert_eq!(
        read(Signal::DatabaseUnlocked),
        json!({"action": "database-unlocked"})
    );
    assert_eq!(
        read(Signal::IconColor("blue".into())),
        json!({"action": "icon-color", "value": "blue"})
    );
}

#[test]
fn garbage_is_answered_and_nothing_breaks() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    for message in [
        &b""[..],
        b"\xff\xfe",
        b"null",
        deep.as_bytes(),
        &random::<64>(),
    ] {
        assert!(block_on(client.connection.handle(&mut host, message)).is_some());
    }
    for payload in [
        json!({"keys": 5, "url": []}),
        json!({"keys": [1, "a", {}], "url": PAGE}),
    ] {
        assert!(client.request(&mut host, "get-logins", payload).is_err());
    }
}

#[test]
fn which_pages_an_entry_is_offered_to() {
    use cipher_core::browser::url_matches;
    for (entry, page, expected) in [
        ("https://example.com", "https://example.com/a", true),
        ("https://example.com", "https://www.example.com/", true),
        ("https://example.com", "http://example.com/", false),
        ("https://example.com", "https://example.com:8443/", true),
        ("https://example.com", "https://example.com:443/", true),
        (
            "https://example.com:8443",
            "https://example.com:8443/",
            true,
        ),
        ("https://example.com:8443", "https://example.com/", false),
        ("http://example.com", "http://example.com/", true),
        ("http://example.com", "https://example.com/", true),
        ("http://example.com:8080", "http://example.com:8080/", true),
        ("http://example.com:8080", "https://example.com:8080/", true),
        ("http://example.com:8080", "http://example.com/", false),
        ("example.com", "https://example.com/", true),
        ("example.com/path", "https://EXAMPLE.com./", true),
        ("example.com", "http://example.com/", false),
        ("example.com", "https://example.com:8443/", true),
        ("example.com:8443", "https://example.com:8443/", true),
        ("example.com:8443", "http://example.com:8443/", false),
        ("example.com:80", "http://example.com/", true),
        ("example.com:443", "https://example.com/", true),
        ("www.example.com", "https://example.com/", true),
        ("www.example.com", "https://a.www.example.com/", true),
        ("www.example.com", "https://mail.example.com/", false),
        ("accounts.example.com", "https://example.com/", false),
        ("example.com", "https://notexample.com/", false),
        ("example.com", "https://example.com.evil.test/", false),
        ("com", "https://example.com/", false),
        // Below a public suffix every name is somebody else's.
        ("co.uk", "https://bbc.co.uk/", false),
        ("www.co.uk", "https://co.uk/", false),
        ("bbc.co.uk", "https://www.bbc.co.uk/", true),
        ("github.io", "https://evil.github.io/", false),
        ("github.io", "https://github.io/", true),
        ("me.github.io", "https://evil.github.io/", false),
        ("me.github.io", "https://a.me.github.io/", true),
        ("公司.cn", "https://x.xn--55qx5d.cn/", false),
        ("nas.home.arpa", "http://a.nas.home.arpa/", true),
        ("https://example.com.", "https://example.com/", true),
        (
            "https://example.com",
            "https://example.com@evil.test/",
            false,
        ),
        ("//example.com", "https://example.com/", true),
        ("192.168.1.1", "http://192.168.1.1/", true),
        ("192.168.1.1", "https://192.168.1.1/", true),
        ("8.8.8.8", "http://8.8.8.8/", false),
        ("168.1.1", "http://192.168.1.1/", false),
        ("localhost:8080", "http://localhost:8080/", true),
        ("localhost:8080", "http://localhost:3000/", false),
        ("localhost", "http://localhost/", true),
        ("localhost", "http://localhost:3000/", true),
        ("router.lan:8080", "http://router.lan/", false),
        ("1.1", "http://192.168.1.1/", false),
        ("router.lan", "http://router.lan/", true),
        ("nas", "http://nas/", true),
        ("[::1]:8000", "http://[::1]:8000/", true),
        // Without a scheme, plain http only where nothing leaves the network.
        ("[::1]", "http://[::1]/", true),
        ("[fd12::1]", "http://[fd12::1]/", true),
        ("[fe80::1]", "http://[fe80::1]/", true),
        ("[fec0::1]", "http://[fec0::1]/", false),
        ("[2001:db8::1]", "http://[2001:db8::1]/", false),
        ("[2001:db8::1]", "https://[2001:db8::1]/", true),
        ("bücher.example", "https://xn--bcher-kva.example/", true),
        ("https://user:pw@example.com/", "https://example.com/", true),
        ("androidapp://example.com", "https://example.com/", false),
        ("cmd://example.com", "https://example.com/", false),
        ("", "https://example.com/", false),
        ("example.com", "example.com", false),
        ("example.com", "", false),
        ("https://exa mple.com", "https://example.com/", false),
    ] {
        assert_eq!(url_matches(entry, page), expected, "{entry} at {page}");
    }
}

/// Two copies of one safe, as two devices have them.
fn copies(safe: &mut Safe) -> (Safe, Safe) {
    let bytes = safe.serialize(KdfSeed::Keep).unwrap();
    let open = || Safe::open(&bytes, Credentials::password("p")).unwrap();
    (open(), open())
}

fn at_time(safe: &mut Safe, name: &str, time: Time) {
    let key = format!("{PAIRING_PREFIX}{name}");
    let major = safe.version().major;
    let data = safe.document_mut().root.child_mut("Meta").unwrap();
    let data = data.child_mut("CustomData").unwrap();
    let text = |item: &Element, name| item.child(name).and_then(Element::text);
    for item in data.elements_mut() {
        if text(item, "Key").is_some_and(|found| *found == key) {
            let when = item.child_mut("LastModificationTime").unwrap();
            when.set_text(time.encode(major));
        }
    }
}

/// Merged in both directions, which has to come to the same.
fn merged(a: &mut Safe, b: &mut Safe) -> Vec<Pairing> {
    merge(a, b).unwrap();
    merge(b, a).unwrap();
    assert_eq!(a.browser_pairings(), b.browser_pairings());
    a.browser_pairings()
}

#[test]
fn of_two_browsers_paired_apart_under_one_name_the_later_stays() {
    let early = Time::from_unix(1_700_000_000);
    let (mut a, mut b) = copies(&mut one_login().0.safe.unwrap());
    a.add_browser_pairing("Browser", "a2V5IGE=");
    b.add_browser_pairing("Browser", "a2V5IGI=");
    at_time(&mut a, "Browser", early);
    let left = merged(&mut a, &mut b);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].key, "a2V5IGI=");
    // The other is told so, and pairs again next to it.
    assert_eq!(a.add_browser_pairing("Browser", "a2V5IGE="), "Browser (2)");
    assert_eq!(merged(&mut a, &mut b).len(), 2);
}

#[test]
fn a_revoked_pairing_does_not_come_back_with_an_old_copy() {
    let early = Time::from_unix(1_700_000_000);
    let mut safe = one_login().0.safe.unwrap();
    safe.add_browser_pairing("Browser", "b2xk");
    at_time(&mut safe, "Browser", early);
    let (mut a, mut old) = copies(&mut safe);
    let (_, mut older) = copies(&mut safe);
    a.revoke_browser_pairing("Browser");
    assert!(merged(&mut a, &mut old).is_empty());
    // Not even when the name was given to another browser since.
    a.add_browser_pairing("Browser", "bmV3");
    let left = merged(&mut a, &mut older);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].key, "bmV3");
    // And not through a clock that is behind.
    let ahead = Time::now().plus(86_400);
    at_time(&mut a, "Browser", ahead);
    let (mut a, mut b) = copies(&mut a);
    a.revoke_browser_pairing("Browser");
    assert!(merged(&mut a, &mut b).is_empty());
}

#[test]
fn revoking_one_of_several_pairings_dates_that_one() {
    let early = Time::from_unix(1_700_000_000);
    let mut safe = one_login().0.safe.unwrap();
    for name in ["First", "Second", "Third"] {
        safe.add_browser_pairing(name, "a2V5");
        at_time(&mut safe, name, early);
    }
    let (mut a, mut b) = copies(&mut safe);
    a.revoke_browser_pairing("First");
    let left = merged(&mut b, &mut a);
    let names: Vec<&str> = left.iter().map(|pairing| pairing.name.as_str()).collect();
    assert_eq!(names, ["Second", "Third"]);
}

/// Two devices that are not in touch pair the same browser on machines of the
/// same name at the same moment, and then sync (issue #12).
#[test]
fn browsers_paired_apart_by_generated_names_both_stay() {
    let visible = "Firefox on localhost, 2026-12-29";
    let moment = Time::from_unix(1_700_000_000);
    let (mut a, mut b) = copies(&mut one_login().0.safe.unwrap());
    let first = a.add_generated_browser_pairing(visible, "a2V5IGE=");
    let second = b.add_generated_browser_pairing(visible, "a2V5IGI=");
    assert_ne!(first, second);
    assert_eq!(
        (shown(&first), shown(&second)),
        (visible.into(), visible.into())
    );
    at_time(&mut a, &first, moment);
    at_time(&mut b, &second, moment);
    let left = merged(&mut a, &mut b);
    assert_eq!(left.len(), 2);
    for (name, key) in [(first, "a2V5IGE="), (second, "a2V5IGI=")] {
        assert_eq!(a.browser_pairing(&name).as_deref(), Some(key));
        assert_eq!(b.browser_pairing(&name).as_deref(), Some(key));
    }
    // A third one, paired where both are known, is told apart by number.
    let third = a.add_generated_browser_pairing(visible, "a2V5IGM=");
    assert_eq!(shown(&third), format!("{visible} (2)"));
}

#[test]
fn only_generated_names_are_shortened() {
    for name in ["Laptop #1a2b3c", "My \"Firefox\"", "Browser (2)", ""] {
        assert_eq!(shown(name), name);
    }
    assert_eq!(shown("Zen\u{2063} #1a2b3c"), "Zen");
    assert_eq!(shown("Zen\u{2063} #1a2b3c (2)"), "Zen (2)");
    // Not what is generated, so left alone.
    for name in [
        "Zen\u{2063}",
        "Zen\u{2063} #12",
        "Zen\u{2063} #\u{e9}\u{e9}\u{e9}",
    ] {
        assert_eq!(shown(name), name);
    }
}

#[test]
fn a_renamed_pairing_still_works_and_keeps_its_label_through_a_merge() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let (_, mut older) = copies(host.safe_mut());
    let id = client.id.clone();
    let named = |safe: &Safe| safe.browser_pairings()[0].shown_name();

    assert!(host
        .safe_mut()
        .rename_browser_pairing(&id, "  Work\n\u{202e}laptop "));
    assert_eq!(named(host.safe()), "Worklaptop");
    assert!(!host.safe_mut().rename_browser_pairing("nobody", "x"));
    assert_eq!(client.test_associate(&mut host).unwrap()["id"], id.as_str());
    assert_eq!(client.offered(&mut host, PAGE), ["Example"]);
    merge(&mut older, host.safe()).unwrap();
    assert_eq!(named(&older), "Worklaptop");

    // A label is taken into account when a name is generated.
    let other = host
        .safe_mut()
        .add_generated_browser_pairing("Worklaptop", "a2V5IGE=");
    assert_eq!(shown(other), "Worklaptop (2)");

    // Emptied, the name is back.
    assert!(host.safe_mut().rename_browser_pairing(&id, ""));
    assert!(host.safe().browser_pairings()[0].label.is_empty());
    merge(&mut older, host.safe()).unwrap();
    assert!(older.browser_pairings().iter().all(|p| p.label.is_empty()));

    // Revoking takes the label too, and a name used again has none.
    host.safe_mut().add_browser_pairing("Old", "b2xk");
    host.safe_mut().rename_browser_pairing("Old", "Mine");
    host.safe_mut().revoke_browser_pairing("Old");
    host.safe_mut().add_browser_pairing("Old", "bmV3");
    assert_eq!(host.safe().browser_pairing("Old").as_deref(), Some("bmV3"));
    assert!(host
        .safe()
        .browser_pairings()
        .iter()
        .all(|p| p.label.is_empty()));
}

#[test]
fn only_the_name_of_a_known_browser_is_taken() {
    let (mut host, _) = one_login();
    let integration = integration();
    for (sent, asked) in [
        (json!("Firefox"), "Firefox"),
        (json!(" LibreWolf "), "LibreWolf"),
        (json!("chromium"), "Chromium"),
        (json!("Zen Browser"), "Zen Browser"),
        // Plain words, and still not for a program to put to the user.
        (json!("Cipher"), "Browser"),
        (json!("System"), "Browser"),
        (json!("Firefox on bank-laptop"), "Browser"),
        (json!("Firefox."), "Browser"),
        (json!("Your administrator"), "Browser"),
        (json!("F.......................".to_owned()), "Browser"),
        (json!("Fire\nfox"), "Browser"),
        (json!("Fire\u{202e}fox"), "Browser"),
        (json!("<b>Firefox</b>"), "Browser"),
        (json!("{safe}"), "Browser"),
        (json!("Bank \u{201c}Passwords\u{201d}"), "Browser"),
        (json!("1Password"), "Browser"),
        (json!(""), "Browser"),
        (json!(7), "Browser"),
    ] {
        let mut client = Client::new(&integration);
        client.exchange_keys(&mut host);
        let mut payload = client.association();
        payload["browserName"] = sent;
        host.answer = Answer::Deny;
        let _ = client.request(&mut host, "associate", payload);
        assert_eq!(host.asked.pop().unwrap(), asked);
    }
}

/// Two devices rename one pairing, or one renames it while the other revokes
/// it. Both come to the same, and what was revoked stays so without its label.
#[test]
fn renaming_apart_comes_together() {
    let early = Time::from_unix(1_700_000_000);
    let label_time = |safe: &mut Safe, name: &str, time: Time| {
        let data = safe.document_mut().root.child_mut("Meta").unwrap();
        let data = data.child_mut("CustomData").unwrap();
        let key = format!("Cipher_BrowserLabel_{name}");
        for item in data.elements_mut() {
            if item
                .child("Key")
                .and_then(Element::text)
                .is_some_and(|found| *found == key)
            {
                let when = item.child_mut("LastModificationTime").unwrap();
                when.set_text(time.encode(4));
            }
        }
    };
    let mut start = one_login().0.safe.unwrap();
    // As Python and older versions made them: a name of the user's, no time.
    start.set_custom_data("Cipher_Browser_Firefox #1a2b3c", "a2V5IGE=");
    let id = "Firefox #1a2b3c";
    let (mut a, mut b) = copies(&mut start);
    assert!(a.rename_browser_pairing(id, "Mine"));
    assert!(b.rename_browser_pairing(id, "Yours"));
    label_time(&mut a, id, early);
    let left = merged(&mut a, &mut b);
    assert_eq!(
        (left[0].name.as_str(), left[0].shown_name()),
        (id, "Yours".into())
    );
    assert_eq!(left[0].key, "a2V5IGE=");

    // Taken away here, renamed there afterwards.
    assert!(a.revoke_browser_pairing(id));
    assert!(b.rename_browser_pairing(id, "Late"));
    label_time(&mut b, id, Time::now().plus(60));
    assert!(merged(&mut a, &mut b).is_empty());
    assert!(!a.rename_browser_pairing(id, "Ghost"));
    // Paired again under that name, it is not called what the old one was.
    assert_eq!(a.add_browser_pairing(id, "a2V5IGI="), id);
    let left = merged(&mut a, &mut b);
    assert_eq!((left.len(), left[0].shown_name()), (1, id.to_owned()));
    assert!(b.browser_pairings()[0].label.is_empty());
}

#[test]
fn a_label_is_one_short_line() {
    let mut safe = one_login().0.safe.unwrap();
    let id = safe.add_generated_browser_pairing("Firefox", "a2V5IGE=");
    let mut labeled = |label: &str| {
        assert!(safe.rename_browser_pairing(&id, label));
        let (safe, _) = copies(&mut safe);
        let pairing = safe.browser_pairings().remove(0);
        assert_eq!(pairing.name, id);
        pairing.shown_name()
    };
    assert_eq!(labeled("<b>&amp;</b> \"x\""), "<b>&amp;</b> \"x\"");
    assert_eq!(labeled("a\nb\u{0}\u{202e}c\u{2063}"), "abc");
    assert_eq!(
        labeled(&"\u{1f511}".repeat(10_000)),
        "\u{1f511}".repeat(100)
    );
    // Nothing that could be seen: the name again.
    for blank in ["   ", "", "\n\t", "\u{200b}\u{200d}", "\u{a0}\u{2063}"] {
        assert_eq!(labeled(blank), "Firefox", "{blank:?}");
    }
}

/// The same browser and safe again is one pairing, whatever the day and the
/// computer are called by then.
#[test]
fn a_browser_paired_again_keeps_its_pairing() {
    let mut safe = one_login().0.safe.unwrap();
    let first = safe.add_generated_browser_pairing("Firefox on a, 2026-12-29", "a2V5IGE=");
    assert_eq!(
        safe.add_generated_browser_pairing("Firefox on b, 2027-01-02", "a2V5IGE="),
        first
    );
    assert_eq!(safe.browser_pairings().len(), 1);
    // Revoked, it is a new one.
    safe.revoke_browser_pairing(&first);
    let again = safe.add_generated_browser_pairing("Firefox on a, 2026-12-29", "a2V5IGE=");
    assert_eq!(shown(&again), "Firefox on a, 2026-12-29");
    assert_eq!(safe.browser_pairings().len(), 1);
}

#[test]
fn a_deleted_login_counts_as_none_and_is_saved_anew() {
    let (mut host, _) = one_login();
    let top = root(host.safe());
    // Two groups down inside the bin, and the only one for its site.
    let outer = host.safe_mut().add_group(top, "outer", None, "").unwrap();
    let inner = host.safe_mut().add_group(outer, "inner", None, "").unwrap();
    let deep = entry(
        host.safe_mut(),
        inner,
        "deep.example",
        "bob",
        "https://deep.example/",
    );
    host.safe_mut().set_otp(deep, "JBSWY3DPEHPK3PXP").unwrap();
    host.safe_mut().trash(outer).unwrap();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);

    let none = client.logins(&mut host, "https://deep.example/");
    assert_eq!(none.unwrap_err()["errorCode"], "15", "no logins found");
    let totp = client.request(&mut host, "get-totp", json!({"uuid": hex(deep)}));
    assert_eq!(code(&totp), 18);
    // Saving what the deleted entry holds makes a live one and leaves it be.
    client
        .set_login(
            &mut host,
            "https://deep.example/",
            "bob",
            "secret",
            json!({}),
        )
        .unwrap();
    assert_eq!(
        client.offered(&mut host, "https://deep.example/"),
        ["deep.example"]
    );
    let entries = client.logins(&mut host, "https://deep.example/").unwrap();
    assert_ne!(entries["entries"][0]["uuid"], hex(deep));
    assert_eq!(history(&host, deep), 0);
    // Not implemented, so there is no listing that could hold deleted entries.
    let listing = client.request(&mut host, "get-database-entries", json!({}));
    assert_eq!(code(&listing), 12);
}

/// The browser still offers what was deleted a moment ago, and the user updates
/// it with the password that the site has just been given.
#[test]
fn an_update_of_a_login_deleted_meanwhile_is_saved_as_a_new_one() {
    let (mut host, id) = one_login();
    let top = root(host.safe());
    let outer = host.safe_mut().add_group(top, "outer", None, "").unwrap();
    let inner = host.safe_mut().add_group(outer, "inner", None, "").unwrap();
    let nested = entry(host.safe_mut(), inner, "Nested", "bob", PAGE);
    let erased = entry(host.safe_mut(), top, "Erased", "carol", PAGE);
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    assert_eq!(client.offered(&mut host, PAGE).len(), 3);
    host.safe_mut().trash(id).unwrap();
    host.safe_mut().trash(outer).unwrap();
    host.safe_mut().delete(erased).unwrap();

    for (gone, user) in [(id, "alice"), (nested, "bob"), (erased, "carol")] {
        let extra = json!({"uuid": hex(gone)});
        let reply = client
            .set_login(&mut host, PAGE, user, "changed", extra.clone())
            .unwrap();
        assert_eq!(reply["error"], "", "what the extension takes for success");
        assert_eq!(reply["savedAsNew"], "true");
        // Sent again, it makes no second one.
        client
            .set_login(&mut host, PAGE, user, "changed", extra)
            .unwrap();
    }
    let reply = client.logins(&mut host, PAGE).unwrap();
    let entries = reply["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    for entry in entries {
        assert_eq!(entry["password"], "changed");
        assert_eq!(entry["group"], "Root");
        assert!(![id, nested, erased]
            .map(hex)
            .contains(&entry["uuid"].as_str().unwrap().into()));
    }
    // What was deleted stays as it was, where it was.
    for gone in [id, nested] {
        assert_eq!(
            *host.safe().entry(gone).unwrap().password().unwrap(),
            "secret"
        );
        assert_eq!(history(&host, gone), 0);
    }
    assert!(host.safe().entry(erased).is_none());
    assert_eq!(host.safe().parent_of(id), host.safe().recycle_bin());

    // One that this safe never had is not made up, and neither is a reference
    // stored by this way.
    let reply = client.set_login(&mut host, PAGE, "a", "b", json!({"uuid": "ab".repeat(16)}));
    assert_eq!(code(&reply), 18);
    let reference = Safe::reference(nested, 'P');
    let reply = client.set_login(&mut host, PAGE, "a", &reference, json!({"uuid": hex(id)}));
    assert_eq!(code(&reply), 6);
    // An ordinary update does not say it.
    let live = entries[0]["uuid"].clone();
    let reply = client
        .set_login(&mut host, PAGE, "alice", "again", json!({"uuid": live}))
        .unwrap();
    assert!(reply.get("savedAsNew").is_none());
}

/// A live entry may take its password from a deleted one. It is the live one
/// that is offered, and it would not work without.
#[test]
fn a_reference_into_the_recycle_bin_is_resolved() {
    let (mut host, id) = one_login();
    let top = root(host.safe());
    let live = entry(host.safe_mut(), top, "Live", "bob", PAGE);
    host.safe_mut()
        .set_password(live, &Safe::reference(id, 'P'))
        .unwrap();
    host.safe_mut().trash(id).unwrap();
    let integration = integration();
    let mut client = Client::paired(&integration, &mut host);
    let reply = client.logins(&mut host, PAGE).unwrap();
    assert_eq!(reply["entries"].as_array().unwrap().len(), 1);
    assert_eq!(reply["entries"][0]["uuid"], hex(live));
    assert_eq!(reply["entries"][0]["password"], "secret");
}

#[test]
fn a_question_that_is_not_asked_says_that_it_is_only_for_now() {
    let (mut host, _) = one_login();
    let integration = integration();
    let mut client = Client::new(&integration);
    client.exchange_keys(&mut host);
    let (message, _) = client.envelope("associate", &client.association());
    let message = message.to_string();
    let mut ask = |client: &mut Client| match client.connection.start(&mut host, message.as_bytes())
    {
        Handled::AskPairing(pairing) => pairing,
        Handled::Reply(reply) => panic!("{reply:?}"),
    };
    let pairing = ask(&mut client);
    let reply = client.connection.refuse_for_now(pairing).unwrap();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(
        reply,
        json!({
            "action": "associate",
            "error": "Action cancelled or denied",
            "errorCode": "6",
            "reason": "too-many-requests",
        })
    );
    // Its place among the waiting questions is free again.
    let pairing = ask(&mut client);
    // A plain no does not say it.
    let reply = client.connection.finish(&mut host, pairing, None).unwrap();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert!(reply.get("reason").is_none(), "{reply}");
    assert!(host.safe().custom_data().is_empty());
}
