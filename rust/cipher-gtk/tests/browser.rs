// SPDX-License-Identifier: GPL-3.0-only
//! Browser integration against the running application: its socket, its
//! questions, the registration (into scratch directories only), and the
//! extension's own code in Node through the proxy. Runs itself under
//! `headless.sh`, with the same rules as `shell.rs`.

mod common;

#[path = "../../cipher-core/tests/browser_support/mod.rs"]
mod browser_support;

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use adw::prelude::*;
use browser_support::{integration, Client};
use cipher_core::browser::{native_frame, NativeFramer, SocketFramer};
use cipher_core::Credentials;
use cipher_gtk::browser::native_host::{self, Installation, Target};
use cipher_gtk::browser::{server, service};
use cipher_gtk::config_manager as settings;
use cipher_gtk::safe::{KeyChange, KeyChanges};
use cipher_gtk::settings_dialog::{SettingsDialog, PAIRED_BROWSERS};
use cipher_gtk::widgets::window::{View, Window};
use common::*;
use serde_json::{json, Value};

const TESTS: &[Test] = &[
    ("registration", registration),
    ("registration_is_the_one_of_python", registration_in_python),
    ("two_safes", two_safes),
    (
        "a_revocation_that_is_not_saved_is_no_revocation",
        revoke_unsaved,
    ),
    ("too_many_and_too_slow_clients", many_clients),
    ("pairing_and_requests", pairing_and_requests),
    ("clients_that_never_send_keys_are_dropped", idle_clients),
    ("the_icon_of_a_saved_login", saved_login_icon),
    ("a_question_ends_with_its_browser", question_and_disconnect),
    ("a_pairing_that_is_not_saved_is_refused", pairing_not_saved),
    ("switching_off_cuts_everyone", switching_off),
    ("the_safe_changes_under_a_browser", meanwhile),
    ("what_must_not_be_written_is_refused", refused_to_write),
    ("another_instance_keeps_its_socket", second_instance),
    ("bad_clients_are_dropped", bad_clients),
    ("new_safes_differ", new_safes_differ),
    ("paired_browsers_are_listed_and_revoked", revoke),
    ("the_extension_through_the_proxy", extension),
    // Last, since the application has ended after it.
    ("quitting_with_a_browser_at_work", quitting),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

const URL: &str = "https://example.com/login";

fn a_safe(directory: &str) -> PathBuf {
    safe_in(directory, |safe, root| {
        let id = safe.add_entry(root, "Example", "alice", "secret").unwrap();
        safe.set_url(id, "https://example.com").unwrap();
        safe.set_otp(id, "JBSWY3DPEHPK3PXP").unwrap();
    })
}

/// Where this test registers: nowhere a browser looks.
fn installation() -> Installation {
    let base = scratch("browsers");
    std::fs::create_dir_all(base.join("present")).unwrap();
    let target = |name: &str, chromium, create| Target {
        directory: base.join(name),
        chromium,
        create,
    };
    Installation {
        targets: vec![
            target("mozilla/native-messaging-hosts", false, true),
            target("present/NativeMessagingHosts", true, false),
            target("absent/NativeMessagingHosts", true, false),
        ],
        proxy: proxy_path(),
        flatpak_id: None,
    }
}

fn proxy_path() -> PathBuf {
    built(native_host::PROXY_NAME)
}

/// Integration on, until the settings are reset.
fn switch_on() {
    service::set_installation(Some(installation()));
    settings::set_browser_integration(true);
    wait_until("the server", service::is_running);
}

/// A browser talking to the socket, while the application's loop runs.
struct Browser {
    stream: UnixStream,
    framer: SocketFramer,
    received: Vec<Value>,
    client: Client,
    closed: bool,
}

impl Browser {
    fn connect() -> Self {
        let stream = UnixStream::connect(service::socket_path()).expect("connect");
        stream.set_nonblocking(true).unwrap();
        Self {
            stream,
            framer: SocketFramer::default(),
            received: Vec::new(),
            client: Client::new(&integration()),
            closed: false,
        }
    }

    fn with_keys() -> Self {
        let mut browser = Self::connect();
        let (message, nonce) = browser.client.handshake();
        browser.send(&message);
        let reply = browser.receive("change-public-keys");
        browser.client.accept_keys(&reply, &nonce);
        browser
    }

    fn send(&mut self, message: &Value) {
        self.stream
            .write_all(message.to_string().as_bytes())
            .expect("send");
    }

    fn read(&mut self) {
        let mut buffer = [0; 65536];
        loop {
            match self.stream.read(&mut buffer) {
                Ok(0) => self.closed = true,
                Ok(length) => {
                    for message in self.framer.push(&buffer[..length]).expect("framing") {
                        self.received
                            .push(serde_json::from_slice(&message).unwrap());
                    }
                    continue;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(_) => self.closed = true,
            }
            return;
        }
    }

    /// The next message with this action.
    #[track_caller]
    fn receive(&mut self, action: &str) -> Value {
        let start = Instant::now();
        loop {
            self.read();
            if let Some(at) = self.received.iter().position(|m| m["action"] == action) {
                return self.received.remove(at);
            }
            assert!(!self.closed, "closed while waiting for {action}");
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "no {action}: {:?}",
                self.received
            );
            spin(10);
        }
    }

    fn wait_closed(&mut self) {
        wait_until("the connection to close", || {
            self.read();
            self.closed
        });
    }

    fn start(&mut self, action: &str, mut payload: Value) -> [u8; 24] {
        payload["action"] = action.into();
        let (envelope, nonce) = self.client.envelope(action, &payload);
        self.send(&envelope);
        nonce
    }

    #[track_caller]
    fn finish(&mut self, action: &str, nonce: [u8; 24]) -> Result<Value, Value> {
        let reply = self.receive(action);
        self.client.open_reply(action, &reply, &nonce)
    }

    #[track_caller]
    fn request(&mut self, action: &str, payload: Value) -> Result<Value, Value> {
        let nonce = self.start(action, payload);
        self.finish(action, nonce)
    }

    fn ask_to_pair(&mut self) -> [u8; 24] {
        let payload = self.client.association();
        self.start("associate", payload)
    }

    /// Ask, and have the user allow it.
    fn pair(&mut self, window: &Window) -> String {
        let nonce = self.ask_to_pair();
        question(window);
        respond(window, "allow");
        let reply = self.finish("associate", nonce).expect("paired");
        reply["id"].as_str().unwrap().to_owned()
    }

    fn logins(&mut self, id: &str) -> Result<Value, Value> {
        let key = self.client.id_key.clone();
        self.request(
            "get-logins",
            json!({"id": id, "url": URL, "submitUrl": URL, "keys": [{"id": id, "key": key}]}),
        )
    }
}

#[track_caller]
fn question(window: &Window) -> adw::AlertDialog {
    wait_until("the question", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() == service::PAIRING_DIALOG)
    });
    dialog(window)
}

fn no_question(window: &Window) {
    wait_until("the question to close", || {
        window
            .visible_dialog()
            .is_none_or(|dialog| dialog.widget_name() != service::PAIRING_DIALOG)
    });
}

fn pairings(path: &Path) -> Vec<String> {
    read_file(path, |safe| {
        safe.browser_pairings()
            .into_iter()
            .map(|pairing| pairing.name)
            .collect()
    })
}

fn registration(_app: &adw::Application) {
    let installation = installation();
    let base = scratch("browsers");
    let manifests = [
        base.join("mozilla/native-messaging-hosts"),
        base.join("present/NativeMessagingHosts"),
    ]
    .map(|d| d.join("io.github.steeb_k.cipher_bridge.json"));
    switch_on();
    assert!(proxy_path().exists(), "build cipher-proxy first");
    let read = |path: &Path| -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).expect("manifest")).unwrap()
    };
    let firefox = read(&manifests[0]);
    assert_eq!(firefox["path"], proxy_path().to_str().unwrap());
    assert_eq!(
        firefox["allowed_extensions"],
        json!(["cipher-bridge@steeb-k.github.io"])
    );
    assert_eq!(
        read(&manifests[1])["allowed_origins"],
        json!(["chrome-extension://lgagepfankgfhilohiffgajjgckgleih/"])
    );
    assert!(!base.join("absent").exists(), "made a browser's directory");

    settings::set_browser_integration(false);
    wait_until("the end", || !service::is_running());
    assert!(manifests.iter().all(|path| !path.exists()));

    // In a Flatpak the browser starts a script outside the sandbox.
    let flatpak = Installation {
        flatpak_id: Some("io.github.steeb_k.Cipher".into()),
        ..installation.clone()
    };
    flatpak.register();
    let script = read(&manifests[0])["path"].as_str().unwrap().to_owned();
    assert_eq!(
        std::fs::metadata(&script).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(std::fs::read_to_string(&script)
        .unwrap()
        .ends_with("exec flatpak run --command=cipher-proxy io.github.steeb_k.Cipher \"$@\"\n"));
    // Another copy of Cipher leaves it alone.
    installation.unregister();
    assert!(manifests[0].exists());
    flatpak.unregister();
    assert!(!manifests[0].exists() && !Path::new(&script).exists());
}

/// What `gsecrets/browser/native_host.py` writes into the same directories.
fn registration_in_python(_app: &adw::Application) {
    const SCRIPT: &str = "
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('native_host', sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules['native_host'] = module
spec.loader.exec_module(module)
module.register(module.default_targets(Path(sys.argv[2])), Path(sys.argv[3]), sys.argv[4] or None)
";
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../gsecrets/browser/native_host.py");
    // With what JSON has to escape.
    let proxy = "/opt/a \"b\" \\ caf\u{e9} \u{1f511}/cipher-proxy";
    for flatpak_id in [None, Some("io.github.steeb_k.Cipher")] {
        // The same path both times, since the manifests name it.
        let home = scratch("home-of-browsers");
        let make = |write: &dyn Fn()| {
            let _ = std::fs::remove_dir_all(&home);
            for browser in ["BraveSoftware/Brave-Browser", "chromium", "vivaldi"] {
                std::fs::create_dir_all(home.join(".config").join(browser)).unwrap();
            }
            std::fs::create_dir_all(home.join(".librewolf")).unwrap();
            write();
            files_in(&home)
        };
        let ours = make(&|| {
            Installation {
                targets: native_host::default_targets(&home),
                proxy: proxy.into(),
                flatpak_id: flatpak_id.map(str::to_owned),
            }
            .register();
        });
        let theirs = make(&|| {
            let status = Command::new("python3")
                .args(["-B", "-c", SCRIPT])
                .arg(&source)
                .arg(&home)
                .arg(proxy)
                .arg(flatpak_id.unwrap_or_default())
                .status()
                .expect("python3");
            assert!(status.success());
        });
        let expected = if flatpak_id.is_some() { 10 } else { 5 };
        assert_eq!(theirs.len(), expected);
        assert_eq!(ours, theirs);
    }
}

/// Every file below a directory: its path, mode and contents.
fn files_in(directory: &Path) -> Vec<(PathBuf, u32, String)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_in(&path));
        } else {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            let contents = std::fs::read_to_string(&path).unwrap();
            found.push((path, mode, contents));
        }
    }
    found.sort();
    found
}

/// The headless session has no keyboard and so no focus. A window that is added
/// counts as the one used last, like one that is given the focus.
fn bring_forward(app: &adw::Application, window: &Window) {
    app.remove_window(window);
    app.add_window(window);
    assert_eq!(app.active_window().as_ref(), Some(window.upcast_ref()));
}

/// Browsers are served from the safe in the window used last, are told when
/// that is another one, and are asked about over its window.
fn two_safes(app: &adw::Application) {
    let (path_a, path_b) = (a_safe("first"), a_safe("second"));
    switch_on();
    let hash = |path: &Path| read_file(path, |safe| safe.browser_hash().unwrap());
    let (hash_a, hash_b) = (hash(&path_a), hash(&path_b));
    let (window_a, _database_a) = open(app, &path_a);
    let mut browser = Browser::with_keys();
    let id = browser.pair(&window_a);
    let served = |browser: &mut Browser| {
        browser.request("get-databasehash", json!({})).unwrap()["hash"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(served(&mut browser), hash_a);

    let (window_b, _database_b) = open(app, &path_b);
    browser.receive("database-unlocked");
    assert_eq!(served(&mut browser), hash_b);
    // Paired with the first one, which says nothing about the second.
    assert_eq!(browser.logins(&id).unwrap_err()["errorCode"], "10");
    let key = browser.client.id_key.clone();
    let test = browser.request("test-associate", json!({"id": id, "key": key}));
    assert!(test.is_err());

    // Asked about the second; meanwhile the first becomes the one in use.
    let nonce = browser.ask_to_pair();
    question(&window_b);
    assert!(window_a.visible_dialog().is_none());
    bring_forward(app, &window_a);
    browser.receive("database-unlocked");
    assert_eq!(served(&mut browser), hash_a);
    respond(&window_b, "allow");
    let reply = browser.finish("associate", nonce).expect("paired");
    assert_eq!(reply["hash"], hash_b.as_str());
    assert_eq!(pairings(&path_a).len(), 1);
    assert_eq!(pairings(&path_b).len(), 1);

    // The browser locks the one it is served from. The other takes over.
    browser.received.clear();
    let nonce = browser.start("lock-database", json!({}));
    let _ = browser.finish("lock-database", nonce);
    wait_until("the lock", || window_a.view() == View::UnlockDatabase);
    assert_eq!(window_b.view(), View::UnlockedDatabase);
    browser.receive("database-unlocked");
    assert_eq!(served(&mut browser), hash_b);
    activate(&window_b, "win.db.lock");
    browser.receive("database-locked");
}

/// The browser must not look revoked while it still is let in.
fn revoke_unsaved(app: &adw::Application) {
    let path = a_safe("revoke-unsaved");
    switch_on();
    let (window, _database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let id = browser.pair(&window);
    let (settings, list) = settings_list(&window);
    list.set_expanded(true);
    spin(300);
    let directory = path.parent().unwrap().to_owned();
    let revoke = button_tip(&list, "Revoke Access");
    set_mode(&directory, 0o500);
    revoke.emit_clicked();
    wait_until("the refusal", || revoke.is_sensitive());
    set_mode(&directory, 0o700);
    assert!(revoke.is_ancestor(&list), "gone from the list");
    assert!(
        browser.logins(&id).is_ok(),
        "let in as long as it is listed"
    );
    assert_eq!(pairings(&path).len(), 1);
    // And again, now that it can be written.
    revoke.emit_clicked();
    wait_until("the revocation", || pairings(&path).is_empty());
    assert!(browser.logins(&id).is_err());
    settings.force_close();
}

/// Whatever a browser was told is saved is in the file when the application
/// has ended, and nothing is half done.
fn quitting(app: &adw::Application) {
    let path = a_safe("quitting");
    switch_on();
    let (window, _database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let id = browser.pair(&window);
    let mut nonces = Vec::new();
    for n in 0..8 {
        let login = format!("user {n}");
        nonces.push(browser.start(
            "set-login",
            json!({"id": id, "login": login, "password": "pw", "url": URL, "submitUrl": URL}),
        ));
    }
    spin(20);
    app.emit_by_name::<()>("shutdown", &[]);
    browser.wait_closed();
    let mut saved = 0;
    let mut replies = std::mem::take(&mut browser.received);
    replies.retain(|reply| reply["action"] == "set-login");
    for (reply, nonce) in replies.iter().zip(&nonces) {
        saved += usize::from(browser.client.open_reply("set-login", reply, nonce).is_ok());
    }
    let there = entry_titles(&path).len() - 1;
    assert!(there >= saved, "{there} of {saved}");
}

fn many_clients(app: &adw::Application) {
    let path = a_safe("many");
    switch_on();
    let (_window, _database) = open(app, &path);
    let connect = || UnixStream::connect(service::socket_path()).unwrap();
    let ended = |stream: &UnixStream| {
        stream.set_nonblocking(true).unwrap();
        let mut stream = stream;
        match stream.read(&mut [0; 16]) {
            Ok(length) => length == 0,
            Err(error) => error.kind() != ErrorKind::WouldBlock,
        }
    };
    let mut idle: Vec<UnixStream> = (0..31).map(|_| connect()).collect();
    // One of them says a message a byte at a time, and one half of one.
    idle[0].write_all(br#"{"action": "chan"#).unwrap();
    let mut last = Browser::with_keys();
    let refused = connect();
    wait_until("the refusal of the 33rd", || ended(&refused));
    assert!(last.request("get-databasehash", json!({})).is_ok());
    let slow = json!({"action": "nothing"}).to_string();
    for byte in slow.bytes() {
        idle[1].write_all(&[byte]).unwrap();
        spin(2);
    }
    idle[1].set_nonblocking(true).unwrap();
    wait_until("an answer", || {
        idle[1].read(&mut [0; 1024]).is_ok_and(|n| n > 0)
    });
    // A message without end is cut off, and what it held with it.
    let mut endless = &idle[2];
    endless.write_all(b"{\"action\": \"").unwrap();
    endless.set_nonblocking(true).unwrap();
    let junk = [b'a'; 65536];
    let mut sent = 0;
    wait_until("the end of the endless one", || loop {
        match endless.write(&junk) {
            Ok(length) => sent += length,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
        assert!(sent < 64 << 20, "takes anything");
    });
    // Places are free again once they leave.
    drop(idle);
    wait_until("room", || {
        !ended(&connect()) && {
            spin(50);
            true
        }
    });
    Browser::with_keys();
}

fn pairing_and_requests(app: &adw::Application) {
    let path = a_safe("pair");
    switch_on();
    let socket = service::socket_path();
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&socket), 0o600);
    assert_eq!(mode(socket.parent().unwrap()), 0o700);
    assert_eq!(
        socket,
        server::socket_path(cipher_gtk::config::APP_ID, None),
        "where today's proxy looks"
    );

    let mut browser = Browser::with_keys();
    let refused = browser.request("get-databasehash", json!({}));
    assert_eq!(refused.unwrap_err()["errorCode"], "1", "no safe yet");

    let (window, database) = open(app, &path);
    let unlocked = browser.receive("database-unlocked");
    assert_eq!(unlocked["action"], "database-unlocked");
    let hash = browser.request("get-databasehash", json!({})).unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(hash, read_file(&path, |safe| safe.browser_hash().unwrap()));

    let nonce = browser.ask_to_pair();
    let asked = question(&window);
    shoot("pairing");
    // Status requests are answered while the user thinks.
    assert!(browser.request("get-databasehash", json!({})).is_ok());
    let key = browser.client.id_key.clone();
    let test = browser.request("test-associate", json!({"id": "Browser", "key": key}));
    assert!(test.is_err(), "not paired yet");
    // And nobody else gets a second question up.
    let mut other = Browser::with_keys();
    let second = other.ask_to_pair();
    let denied = other.finish("associate", second).unwrap_err();
    assert_eq!(denied["errorCode"], "6");
    assert_eq!(window.visible_dialog().unwrap(), asked);
    respond(&window, "allow");
    let id = browser.finish("associate", nonce).expect("paired")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(pairings(&path), [id.as_str()]);
    no_question(&window);

    let reply = browser.logins(&id).unwrap();
    assert_eq!(reply["entries"][0]["password"], "secret");
    browser
        .request(
            "set-login",
            json!({"id": id, "login": "bob", "password": "pw", "url": URL, "submitUrl": URL}),
        )
        .unwrap();
    settle(&database);
    assert_eq!(entry_titles(&path).len(), 2);
    assert!(listed(&database).len() == 2, "the list did not follow");

    // Denying.
    let nonce = other.ask_to_pair();
    question(&window);
    respond(&window, "deny");
    assert_eq!(
        other.finish("associate", nonce).unwrap_err()["errorCode"],
        "6"
    );

    // The browser locks; everyone is told.
    let nonce = browser.start("lock-database", json!({}));
    let _ = browser.finish("lock-database", nonce);
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    other.receive("database-locked");
    assert_eq!(browser.logins(&id).unwrap_err()["errorCode"], "1");

    // Unlocked again, the pairing still works on the same connection.
    let _database = unlock(&window, PASSWORD);
    other.receive("database-unlocked");
    assert!(browser.logins(&id).is_ok());
}

fn idle_clients(app: &adw::Application) {
    server::set_key_exchange_limit(Some(Duration::from_secs(1)));
    let path = a_safe("idle");
    switch_on();
    let (window, _database) = open(app, &path);
    let mut keyed = Browser::with_keys();
    let mut silent: Vec<Browser> = (0..30).map(|_| Browser::connect()).collect();
    let mut trickle = Browser::connect();
    trickle.stream.write_all(br#"{"action": "chan"#).unwrap();
    for client in &mut silent {
        client.wait_closed();
    }
    trickle.wait_closed();
    // Room for a real one, and the one with keys stayed, however quiet.
    Browser::with_keys();
    spin(1500);
    assert!(keyed.request("get-databasehash", json!({})).is_ok());
    // The user may take as long as they like to answer.
    let nonce = keyed.ask_to_pair();
    question(&window);
    spin(2500);
    respond(&window, "allow");
    keyed.finish("associate", nonce).expect("paired");
    // Saying things is not exchanging keys.
    let mut chatty = Browser::connect();
    let start = Instant::now();
    wait_until("the end of the chatty one", || {
        let _ = chatty
            .stream
            .write_all(br#"{"action": "get-databasehash"}"#);
        chatty.read();
        spin(100);
        chatty.closed
    });
    assert!(start.elapsed() < Duration::from_secs(10));
    server::set_key_exchange_limit(None);
}

fn saved_login_icon(app: &adw::Application) {
    let site = common::server::Server::start(common::server::site);
    let path = a_safe("icon");
    switch_on();
    let (window, database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let id = browser.pair(&window);
    let mut save = |login: &str, url: &str, icon: &str| {
        browser
            .request(
                "set-login",
                json!({"id": id, "login": login, "password": "pw", "url": url,
                       "submitUrl": url, "downloadFavicon": icon}),
            )
            .expect("saved");
    };
    let icons = || {
        read_file(&path, |safe| {
            safe.entries()
                .filter(|entry| entry.custom_icon().is_some())
                .count()
        })
    };
    // Not asked for, not fetched.
    save("carol", &site.url("/c"), "false");
    spin(800);
    assert!(site.paths().is_empty());
    save("dave", &site.url("/d"), "true");
    wait_until("the icon in the file", || icons() == 1);
    assert_eq!(site.paths(), ["/", "/moved", "/icon.png"]);
    settle(&database);
    wait_until("the icon in the view", || {
        database
            .snapshot()
            .entries()
            .any(|item| item.custom_icon.is_some())
    });
    // A site that is not there changes nothing.
    save("erin", "http://127.0.0.1:1/", "true");
    spin(1000);
    assert_eq!(icons(), 1);
}

fn question_and_disconnect(app: &adw::Application) {
    let path = a_safe("gone");
    switch_on();
    let (window, _database) = open(app, &path);

    let mut browser = Browser::with_keys();
    browser.ask_to_pair();
    question(&window);
    drop(browser);
    no_question(&window);
    assert!(pairings(&path).is_empty());

    // The next one can be asked.
    let mut next = Browser::with_keys();
    next.pair(&window);
    assert_eq!(pairings(&path).len(), 1);
}

fn pairing_not_saved(app: &adw::Application) {
    let path = a_safe("unsaved");
    switch_on();
    let (window, database) = open(app, &path);
    let mut browser = Browser::with_keys();

    // Locked while the question was open.
    let nonce = browser.ask_to_pair();
    question(&window);
    drop(database.session().lock());
    wait_until("the lock", || database.session().is_locked());
    respond(&window, "allow");
    assert!(browser.finish("associate", nonce).is_err());
    assert!(pairings(&path).is_empty());
    reset(app);

    let path = a_safe("unwritable");
    switch_on();
    let (window, database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let directory = path.parent().unwrap().to_owned();
    set_mode(&directory, 0o500);
    let nonce = browser.ask_to_pair();
    question(&window);
    respond(&window, "allow");
    let reply = browser.finish("associate", nonce);
    set_mode(&directory, 0o700);
    assert!(reply.is_err(), "{reply:?}");
    // Nor is it saved later after all.
    save(&window, &database);
    assert!(pairings(&path).is_empty());
}

/// Locked, given another password, and merged with an outside change, with a
/// question open or a browser paired.
fn meanwhile(app: &adw::Application) {
    let path = a_safe("meanwhile");
    switch_on();
    let (window, database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let id = browser.pair(&window);

    settings::set_icon_color("green");
    assert_eq!(browser.receive("icon-color")["value"], "green");

    // Locked while the question is open: nothing is paired, whatever is
    // answered.
    let mut asking = Browser::with_keys();
    let nonce = asking.ask_to_pair();
    let question = question(&window);
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    browser.receive("database-locked");
    if window.visible_dialog().is_some() {
        question.emit_by_name::<()>("response", &[&"allow"]);
        question.force_close();
    }
    assert!(asking.finish("associate", nonce).is_err());
    assert_eq!(pairings(&path), std::slice::from_ref(&id));
    assert_eq!(browser.logins(&id).unwrap_err()["errorCode"], "1");

    // Asking to unlock shows the window and gives nothing away.
    let key = browser.client.id_key.clone();
    let payload = json!({"id": id, "url": URL, "keys": [{"id": id, "key": key}],
        "action": "get-logins"});
    let (mut envelope, nonce) = browser.client.envelope("get-logins", &payload);
    envelope["triggerUnlock"] = "true".into();
    browser.send(&envelope);
    assert_eq!(
        browser.finish("get-logins", nonce).unwrap_err()["errorCode"],
        "1"
    );
    spin(100);
    assert_eq!(window.view(), View::UnlockDatabase);
    drop(database);
    let database = unlock(&window, PASSWORD);
    browser.receive("database-unlocked");

    // The pairing goes into the file under the new password.
    let session = database.session();
    let nonce = asking.ask_to_pair();
    self::question(&window);
    let changed = run(session.change_credentials(KeyChanges {
        password: KeyChange::Set("new".to_owned().into()),
        ..Default::default()
    }));
    assert!(matches!(changed, Some(Ok(()))), "{changed:?}");
    assert!(browser.logins(&id).is_ok());
    respond(&window, "allow");
    let reply = asking.finish("associate", nonce).expect("paired");
    let second = reply["id"].as_str().unwrap().to_owned();
    let names = |password: &str| -> Vec<String> {
        let session = open_file(&path, Credentials::password(password)).expect("opens");
        let pairings = session.safe().unwrap().browser_pairings();
        pairings.into_iter().map(|pairing| pairing.name).collect()
    };
    assert_eq!(names("new").len(), 2);

    // Revoked on another device. The list follows, and so does the server.
    let (settings, list) = settings_list(&window);
    list.set_expanded(true);
    let mut elsewhere = open_file(&path, Credentials::password("new")).unwrap();
    elsewhere
        .edit(|safe| assert!(safe.revoke_browser_pairing(&id)))
        .unwrap();
    assert_eq!(
        elsewhere.save().status,
        cipher_core::Status::Written,
        "the other device"
    );
    drop(elsewhere);
    let listed = || labels(&list);
    assert!(listed().contains(&id) && listed().contains(&second));
    wait_until("the merge", || {
        run(session.read(|safe| safe.browser_pairings().len())) == Some(1)
    });
    assert_eq!(browser.logins(&id).unwrap_err()["errorCode"], "10");
    assert!(asking.logins(&second).is_ok());
    wait_until("the list", || !listed().contains(&id));
    assert!(listed().contains(&second));
    settings.force_close();
}

/// A pairing needs a name, and what the user gave up is not written because a
/// browser asks for something.
fn refused_to_write(app: &adw::Application) {
    let path = a_safe("refused");
    switch_on();
    let (window, database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let nonce = browser.ask_to_pair();
    let asked = question(&window);
    all::<adw::EntryRow>(&asked)[0].set_text("  ");
    respond(&window, "allow");
    assert!(browser.finish("associate", nonce).is_err());
    assert!(pairings(&path).is_empty());
    no_question(&window);

    let id = browser.pair(&window);
    let before = std::fs::read(&path).unwrap();
    database.session().discard_on_exit();
    let login = json!({"id": id, "login": "late", "password": "pw", "url": URL, "submitUrl": URL});
    assert!(browser.request("set-login", login).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// The socket of an instance that is running stays with it.
fn second_instance(app: &adw::Application) {
    // On by default, so this instance is serving already: the other one is to
    // have come first.
    settings::set_browser_integration(false);
    wait_until("the end", || !service::is_running());
    let socket = service::socket_path();
    let directory = socket.parent().unwrap();
    std::fs::create_dir_all(directory).unwrap();
    set_mode(directory, 0o777);
    let _ = std::fs::remove_file(&socket);
    let other = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    service::set_installation(Some(installation()));
    settings::set_browser_integration(true);
    spin(200);
    assert!(!service::is_running());
    // The switch does not claim otherwise, and says why.
    let window = open_window(app);
    activate(&window, "win.settings");
    let dialog: SettingsDialog = dialog(&window);
    spin(300);
    let switch = all::<adw::SwitchRow>(&dialog)
        .into_iter()
        .find(|row| row.action_name().as_deref() == Some("settings.browser-integration"))
        .expect("the switch");
    assert!(!switch.is_active());
    assert_eq!(
        switch.subtitle().as_deref(),
        Some("Another instance of Cipher is already serving browsers. Quit it, then switch this on again.")
    );
    dialog.force_close();
    settings::set_browser_integration(false);
    assert!(UnixStream::connect(&socket).is_ok());
    // Once that one has crashed, its socket is no obstacle.
    drop(other);
    switch_on();
    // And only this user gets at the new one, whatever was there.
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(directory), mode(&socket)), (0o700, 0o600));
    drop(Browser::with_keys());
    // Another one took the place meanwhile: it is not this one's to remove.
    std::fs::remove_file(&socket).unwrap();
    let _other = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    settings::set_browser_integration(false);
    wait_until("the end", || !service::is_running());
    assert!(UnixStream::connect(&socket).is_ok());
    std::fs::remove_file(&socket).unwrap();
}

fn switching_off(app: &adw::Application) {
    let path = a_safe("off");
    switch_on();
    let (window, _database) = open(app, &path);
    let socket = service::socket_path();
    let mut paired = Browser::with_keys();
    let id = paired.pair(&window);
    let mut asking = Browser::with_keys();
    asking.ask_to_pair();
    question(&window);
    let manifest = scratch("browsers/mozilla/native-messaging-hosts")
        .join("io.github.steeb_k.cipher_bridge.json");
    assert!(manifest.exists());

    settings::set_browser_integration(false);
    paired.wait_closed();
    asking.wait_closed();
    no_question(&window);
    assert!(!socket.exists() && !manifest.exists());
    assert!(UnixStream::connect(&socket).is_err());
    assert_eq!(pairings(&path), [id]);

    switch_on();
    assert!(Browser::with_keys()
        .request("get-databasehash", json!({}))
        .is_ok());
}

fn bad_clients(_app: &adw::Application) {
    switch_on();
    // Bytes that no message begins with.
    let mut garbled = Browser::connect();
    garbled.stream.write_all(b"}}}} nonsense").unwrap();
    garbled.wait_closed();

    // Never reads its replies.
    let deaf = UnixStream::connect(service::socket_path()).unwrap();
    deaf.set_nonblocking(true).unwrap();
    let (message, _) = Client::new(&integration()).handshake();
    let message = message.to_string();
    let start = Instant::now();
    let mut deaf = deaf;
    loop {
        match deaf.write(message.as_bytes()) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => spin(20),
            Err(_) => break,
        }
        assert!(start.elapsed() < Duration::from_secs(60), "still connected");
    }
    // Others are served all along.
    assert!(Browser::with_keys().stream.peer_addr().is_ok());
}

fn new_safes_differ(app: &adw::Application) {
    let mut hashes = Vec::new();
    for name in ["one.kdbx", "two.kdbx"] {
        let path = scratch(name);
        let window = open_window(app);
        window.create_database_in_window(&path);
        wait_until("the create page", || window.view() == View::CreateDatabase);
        let page = window.create_page().unwrap();
        let rows = all::<adw::PasswordEntryRow>(&page);
        rows[0].set_text(PASSWORD);
        rows[1].set_text(PASSWORD);
        button(&page, "C_reate").emit_clicked();
        wait_until("the safe", || button(&page, "_Open Safe").is_mapped());
        hashes.push(
            open_file(&path, Credentials::password(PASSWORD))
                .unwrap()
                .safe()
                .unwrap()
                .browser_hash()
                .unwrap(),
        );
        reset(app);
    }
    assert_ne!(hashes[0], hashes[1]);
}

fn settings_list(window: &Window) -> (SettingsDialog, adw::ExpanderRow) {
    activate(window, "win.settings");
    let settings: SettingsDialog = dialog(window);
    spin(500);
    let list = all::<adw::ExpanderRow>(&settings)
        .into_iter()
        .find(|row| row.widget_name() == PAIRED_BROWSERS)
        .expect("no list");
    (settings, list)
}

fn revoke(app: &adw::Application) {
    let path = a_safe("revoke");
    switch_on();
    let window = open_window(app);
    let (settings, list) = settings_list(&window);
    assert!(!list.is_sensitive(), "nothing is unlocked");
    settings.force_close();
    reset(app);

    switch_on();
    let (window, _database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let id = browser.pair(&window);
    let (settings, list) = settings_list(&window);
    list.set_expanded(true);
    spin(300);
    shoot("paired-browsers");
    button_tip(&list, "Revoke Access").emit_clicked();
    wait_until("the revocation", || pairings(&path).is_empty());
    wait_until("the list", || {
        list.subtitle() == "No browser is paired with this safe"
    });
    assert_eq!(browser.logins(&id).unwrap_err()["errorCode"], "10");
    settings.force_close();
}

/// The extension's `client.js` and `keepass.js` in Node, with the proxy between
/// them and the application, as between a browser and the application.
fn extension(app: &adw::Application) {
    let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cipher-core");
    let extension = std::env::var_os("CIPHER_BRIDGE_DIR").map_or_else(
        || {
            let checkout = core.join("../../../cipher-browser");
            let renamed = checkout.join("cipher-bridge");
            if renamed.is_dir() {
                renamed
            } else {
                checkout.join("keepassxc-browser")
            }
        },
        PathBuf::from,
    );
    if !extension.is_dir() || Command::new("node").arg("--version").output().is_err() {
        println!("    skipped: needs Node and the extension's sources");
        return;
    }
    let path = a_safe("extension");
    switch_on();
    settings::set_generator_length(16);
    let (window, database) = open(app, &path);

    let mut proxy = Command::new(proxy_path())
        .env("CIPHER_BROWSER_SOCKET", service::socket_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the proxy");
    let mut node = Command::new("node")
        .arg(core.join("tests/browser_extension.js"))
        .arg(extension)
        .arg("live")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node");

    let mut to_proxy = proxy.stdin.take().unwrap();
    let from_node = node.stdout.take().unwrap();
    let requests = std::thread::spawn(move || {
        for line in BufReader::new(from_node).lines() {
            let line = line.unwrap();
            if line == r#"{"done":true}"# {
                return (true, to_proxy);
            }
            let frame = native_frame(line.as_bytes()).unwrap();
            to_proxy.write_all(&frame).unwrap();
            to_proxy.flush().unwrap();
        }
        (false, to_proxy)
    });
    let mut to_node = node.stdin.take().unwrap();
    let mut from_proxy = proxy.stdout.take().unwrap();
    let replies = std::thread::spawn(move || {
        let mut framer = NativeFramer::default();
        let mut buffer = [0; 4096];
        while let Ok(length @ 1..) = from_proxy.read(&mut buffer) {
            for message in framer.push(&buffer[..length]).unwrap() {
                // Node may have finished.
                let _ = to_node.write_all(&message).and_then(|()| writeln!(to_node));
            }
        }
    });

    question(&window);
    respond(&window, "allow");
    wait_until("the extension to finish", || requests.is_finished());
    let (done, to_proxy) = requests.join().unwrap();
    assert!(done, "the extension's script failed");
    assert!(node.wait().unwrap().success());
    // Its last request locked the safe.
    wait_until("the lock", || database.session().is_locked());
    assert_eq!(entry_titles(&path).len(), 2);

    // The application ends the connection; the proxy goes with it, although
    // the browser's side stays open.
    settings::set_browser_integration(false);
    wait_until("the proxy to end", || proxy.try_wait().unwrap().is_some());
    replies.join().unwrap();
    drop(to_proxy);
}
