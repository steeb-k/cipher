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
use cipher_core::browser::{
    native_frame, shown_pairing_name, NativeFramer, SocketFramer, MAX_WAITING_PAIRINGS,
};
use cipher_core::Credentials;
use cipher_gtk::browser::native_host::{self, Installation, Target};
use cipher_gtk::browser::{naming, server, service};
use cipher_gtk::config_manager as settings;
use cipher_gtk::safe::{KeyChange, KeyChanges};
use cipher_gtk::settings_dialog::{SettingsDialog, PAIRED_BROWSERS, RENAME_DIALOG};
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
    (
        "several_browsers_at_once_are_asked_about_in_turn",
        several_at_once,
    ),
    (
        "no_key_or_click_under_way_answers_a_question",
        not_answered_by_accident,
    ),
    ("a_program_that_keeps_asking_is_refused", nagging),
    (
        "the_user_is_told_of_refusals_now_and_then",
        told_of_refusals,
    ),
    (
        "a_question_names_its_safe_as_it_is",
        question_of_an_odd_safe,
    ),
    ("a_question_over_other_dialogs", question_over_dialogs),
    ("a_question_to_a_hidden_window", question_when_hidden),
    ("closing_with_questions_waiting", closing_with_questions),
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
    ("the_extension_over_time", extension_over_time),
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
    service::set_quiet_time(None);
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
        respond(window, "connect");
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
    respond(&window_b, "connect");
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
    let mut other = Browser::with_keys();
    let body = asked.body();
    let stem = path.file_stem().unwrap().to_str().unwrap();
    assert!(
        body.starts_with(&format!("A browser wants to connect to the safe “{stem}”.")),
        "{body}"
    );
    respond(&window, "connect");
    let id = browser.finish("associate", nonce).expect("paired")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(pairings(&path), [id.as_str()]);
    assert_eq!(shown_pairing_name(&id), naming::name_for(None));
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
    respond(&window, "cancel");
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

/// Each is asked about by itself and needs its own yes; more than a few are
/// turned away.
fn several_at_once(app: &adw::Application) {
    let path = a_safe("several");
    switch_on();
    let (window, _database) = open(app, &path);
    let mut browsers: Vec<Browser> = (0..MAX_WAITING_PAIRINGS)
        .map(|_| Browser::with_keys())
        .collect();
    let nonces: Vec<[u8; 24]> = browsers.iter_mut().map(Browser::ask_to_pair).collect();
    let first = question(&window);
    assert!(!first.is_response_enabled("connect"));
    let mut late = Browser::with_keys();
    let nonce = late.ask_to_pair();
    assert_eq!(
        late.finish("associate", nonce).unwrap_err()["errorCode"],
        "6"
    );
    assert_eq!(window.visible_dialog().unwrap(), first);

    // Connections are read on threads of their own, so which came first is
    // for them to say.
    let answered = |browsers: &mut Vec<Browser>| {
        let mut replies = Vec::new();
        for (at, browser) in browsers.iter_mut().enumerate() {
            browser.read();
            if browser.received.iter().any(|m| m["action"] == "associate") {
                replies.push(at);
            }
        }
        replies
    };
    respond(&window, "connect");
    wait_until("the first answer", || !answered(&mut browsers).is_empty());
    // Read as soon as it is there: on a busy machine the delay may be over by
    // the time that anything else has been done.
    let held = std::cell::Cell::new(false);
    wait_until("the next question", || {
        window
            .visible_dialog()
            .and_downcast::<adw::AlertDialog>()
            .filter(|dialog| *dialog != first && dialog.widget_name() == service::PAIRING_DIALOG)
            .inspect(|dialog| held.set(!dialog.is_response_enabled("connect")))
            .is_some()
    });
    let second = question(&window);
    // Not at once, where the last button was.
    assert!(held.get());
    spin(1500);
    assert!(second.is_response_enabled("connect"));
    assert_eq!(answered(&mut browsers).len(), 1, "answered unasked");
    assert_eq!(pairings(&path).len(), 1);

    // Closing it, as Escape does, says no to that one only.
    second.close();
    wait_until("the refusal", || answered(&mut browsers).len() == 2);
    wait_until("the third question", || {
        window
            .visible_dialog()
            .and_downcast::<adw::AlertDialog>()
            .is_some_and(|dialog| {
                dialog != second && dialog.widget_name() == service::PAIRING_DIALOG
            })
    });
    spin(1500);
    respond(&window, "connect");
    wait_until("the third answer", || answered(&mut browsers).len() == 3);

    // The one that still waits goes away, and its question with it.
    let waiting = (0..browsers.len())
        .find(|at| !answered(&mut browsers).contains(at))
        .unwrap();
    drop(browsers.remove(waiting));
    no_question(&window);
    let mut replies = Vec::new();
    for (at, browser) in browsers.iter_mut().enumerate() {
        let nonce = nonces[at + usize::from(at >= waiting)];
        replies.push(browser.finish("associate", nonce));
    }
    assert_eq!(replies.iter().filter(|reply| reply.is_ok()).count(), 2);
    let names = pairings(&path);
    let mut shown: Vec<String> = names.iter().map(|name| shown_pairing_name(name)).collect();
    shown.sort();
    let name = naming::name_for(None);
    assert_eq!(shown, [name.clone(), format!("{name} (2)")]);

    // Locking with some waiting asks about none of them afterwards.
    let (mut one, mut two) = (Browser::with_keys(), Browser::with_keys());
    let nonce_one = one.ask_to_pair();
    let asked = question(&window);
    let nonce_two = two.ask_to_pair();
    spin(200);
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    if window.visible_dialog().is_some() {
        asked.close();
    }
    let ended = |browser: &mut Browser| {
        browser.read();
        browser.received.iter().any(|m| m["action"] == "associate")
    };
    wait_until("both refusals", || ended(&mut one) && ended(&mut two));
    assert!(one.finish("associate", nonce_one).is_err());
    assert!(two.finish("associate", nonce_two).is_err());
    assert!(window.visible_dialog().is_none());
    assert_eq!(pairings(&path), names);
}

fn associated(browser: &mut Browser) -> bool {
    browser.read();
    browser.received.iter().any(|m| m["action"] == "associate")
}

/// The question comes up while the user is typing or clicking: whatever arrives
/// in the first second is not a yes, by keyboard least of all. Neither is the
/// click that brings the window forward later.
fn not_answered_by_accident(app: &adw::Application) {
    let path = a_safe("accident");
    switch_on();
    let (window, _database) = open(app, &path);
    for keys in [
        &["-k", "space"][..],
        &["-k", "Return"],
        &["-k", "Tab", "-k", "space"],
        &["-k", "Tab", "-k", "Return"],
        &["-M", "shift", "-k", "Tab", "-m", "shift", "-k", "space"],
        &["-k", "Right", "-k", "Return"],
        &["-M", "alt", "-k", "c", "-m", "alt"],
        &["-M", "alt", "-k", "o", "-m", "alt"],
        &["pass word y\tC\n"],
    ] {
        service::set_quiet_time(None);
        let mut browser = Browser::with_keys();
        let nonce = browser.ask_to_pair();
        let asked = question(&window);
        assert!(!asked.is_response_enabled("connect"));
        keyboard(keys);
        if window.visible_dialog().is_some() {
            asked.close();
        }
        assert!(browser.finish("associate", nonce).is_err(), "{keys:?}");
        no_question(&window);
    }
    // Enter is no at any time.
    service::set_quiet_time(None);
    let mut browser = Browser::with_keys();
    let nonce = browser.ask_to_pair();
    let asked = question(&window);
    wait_until("the button", || asked.is_response_enabled("connect"));
    // The focus comes back to the window: held back again.
    let held = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = held.clone();
    let handler = window.connect_is_active_notify(move |window| {
        if window.is_active() && !asked.is_response_enabled("connect") {
            count.set(count.get() + 1);
        }
    });
    keyboard(&["-s", "1500", "-k", "Return"]);
    window.disconnect(handler);
    assert!(held.get() > 0, "a click that focuses the window counts");
    assert!(browser.finish("associate", nonce).is_err());
    assert!(pairings(&path).is_empty());

    // Whoever means it can, also without a mouse.
    let nonce = browser.ask_to_pair();
    question(&window);
    keyboard(&["-s", "1800", "-k", "Tab", "-s", "100", "-k", "space"]);
    browser.finish("associate", nonce).expect("paired");
}

/// Refused, a program asks again at once, on the same connection or a new one,
/// or goes away and comes back.
fn nagging(app: &adw::Application) {
    let path = a_safe("nagging");
    switch_on();
    service::set_quiet_time(Some(Duration::from_secs(3)));
    let (window, _database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let nonce = browser.ask_to_pair();
    question(&window);
    respond(&window, "cancel");
    assert!(browser.finish("associate", nonce).is_err());
    let mut gone = Browser::with_keys();
    gone.ask_to_pair();
    let withdrawn = question(&window);
    let mut waiting = Browser::with_keys();
    let waits = waiting.ask_to_pair();
    spin(200);
    drop(gone);
    wait_until("the next question", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| &dialog != withdrawn.upcast_ref::<adw::Dialog>())
    });
    question(&window);
    let mut behind = Browser::with_keys();
    let behind_waits = behind.ask_to_pair();
    spin(200);
    assert!(!toasted(&window, QUIET));
    respond(&window, "cancel");
    // A plain no, though it is the one too many.
    let refused = waiting.finish("associate", waits).unwrap_err();
    assert!(refused.get("reason").is_none(), "{refused}");
    // That was the third, so the one behind it is not asked about anymore.
    let refused = behind.finish("associate", behind_waits).unwrap_err();
    assert_eq!(refused["reason"], "too-many-requests");
    assert!(toasted(&window, QUIET));
    for _ in 0..20 {
        let mut again = Browser::with_keys();
        let nonce = again.ask_to_pair();
        let refused = again.finish("associate", nonce).unwrap_err();
        assert_eq!(refused["errorCode"], "6");
        assert_eq!(refused["reason"], "too-many-requests");
        assert!(window.visible_dialog().is_none(), "asked all the same");
    }
    // No notice for each of a flood.
    assert_eq!(times_told(&window), 1);
    // It does not last.
    spin(3000);
    let id = browser.pair(&window);
    // And who is paired was never kept out.
    assert!(browser.logins(&id).is_ok());
    // A yes makes the count start over.
    for _ in 0..2 {
        let mut other = Browser::with_keys();
        let nonce = other.ask_to_pair();
        question(&window);
        respond(&window, "cancel");
        assert!(other.finish("associate", nonce).is_err());
    }
    Browser::with_keys().pair(&window);
    let mut other = Browser::with_keys();
    let nonce = other.ask_to_pair();
    question(&window);
    respond(&window, "cancel");
    assert!(other.finish("associate", nonce).is_err());
    Browser::with_keys().pair(&window);
    // Switching off and on forgives.
    service::set_quiet_time(None);
}

const QUIET: &str =
    "Too many requests to connect a browser. New ones are refused for a while. Try again later.";

fn times_told(window: &Window) -> usize {
    let sent = window.notifications();
    sent.iter().filter(|sent| *sent == QUIET).count()
}

/// While requests are refused the user hears of them, but not of every one.
fn told_of_refusals(app: &adw::Application) {
    let path = a_safe("told");
    switch_on();
    service::set_quiet_time(Some(Duration::from_secs(60)));
    let (window, _database) = open(app, &path);
    for _ in 0..3 {
        let mut browser = Browser::with_keys();
        let nonce = browser.ask_to_pair();
        question(&window);
        respond(&window, "cancel");
        assert!(browser.finish("associate", nonce).is_err());
    }
    wait_until("the notice", || times_told(&window) == 1);
    let ask = || {
        let mut browser = Browser::with_keys();
        let nonce = browser.ask_to_pair();
        let refused = browser.finish("associate", nonce).unwrap_err();
        assert_eq!(refused["reason"], "too-many-requests");
    };
    ask();
    assert_eq!(times_told(&window), 1, "told a moment ago");
    spin(5200);
    ask();
    assert_eq!(times_told(&window), 2);
    ask();
    assert_eq!(times_told(&window), 2);

    // In the tray: the window stays there, and what was said meanwhile does not
    // pile up in front of what is said when it is back.
    window.set_visible(false);
    for told in 3..=5 {
        spin(5200);
        ask();
        assert_eq!(times_told(&window), told);
        assert!(!window.is_visible(), "brought forward");
    }
    window.present();
    window.send_notification("Something else");
    let start = std::time::Instant::now();
    let shown = |text: &str| labels(&window).iter().any(|label| label == text);
    wait_until("the last notice", || shown(QUIET));
    wait_until("what comes after it", || shown("Something else"));
    assert!(start.elapsed() < Duration::from_secs(9), "they piled up");
    service::set_quiet_time(None);
}

/// A file may be named anything.
fn question_of_an_odd_safe(app: &adw::Application) {
    let plain = a_safe("odd");
    let long = "x".repeat(200);
    for (name, shown) in [
        ("<b>Bank<b> &amp; {browser}", "<b>Bank<b> &amp; {browser}"),
        ("new\nline \u{202e}back", "newline back"),
        ("a.b", "a.b"),
        (long.as_str(), &long[..100]),
    ] {
        let path = plain.with_file_name(format!("{name}.kdbx"));
        std::fs::copy(&plain, &path).unwrap();
        switch_on();
        let (window, _database) = open(app, &path);
        let mut browser = Browser::with_keys();
        let mut payload = browser.client.association();
        payload["browserName"] = "Firefox".into();
        let nonce = browser.start("associate", payload);
        let asked = question(&window);
        let body = asked.body();
        assert!(!asked.is_body_use_markup() && !asked.is_heading_use_markup());
        assert!(
            body.starts_with(&format!(
                "Firefox wants to connect to the safe “{shown}”. It will"
            )),
            "{body}"
        );
        assert!(labels(&asked).iter().any(|label| *label == body));
        respond(&window, "connect");
        browser.finish("associate", nonce).expect("paired");
        assert_eq!(pairings(&path).len(), 1);

        // A label is shown as it is too.
        let (settings, list) = settings_list(&window);
        list.set_expanded(true);
        spin(300);
        for label in ["<b>Mine</b> &amp;", "  ", "a\nb\u{202e}c", &long] {
            rename(&window, &list, label);
        }
        let shown = &long[..100];
        wait_until("the label", || labels(&list).iter().any(|l| l == shown));
        rename(&window, &list, "<b>Mine</b> &amp;");
        wait_until("the label", || {
            labels(&list).iter().any(|l| l == "<b>Mine</b> &amp;")
        });
        let titles: Vec<gtk::Label> = all(&list);
        let title = titles.iter().find(|l| l.label() == "<b>Mine</b> &amp;");
        assert!(!title.unwrap().uses_markup());
        settings.force_close();
        reset(app);
    }
}

fn rename(window: &Window, list: &adw::ExpanderRow, to: &str) {
    button_tip(list, "Rename").emit_clicked();
    wait_until("the question", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.widget_name() == RENAME_DIALOG)
    });
    let question: adw::AlertDialog = dialog(window);
    all::<adw::EntryRow>(&question)[0].set_text(to);
    respond(window, "rename");
}

/// It comes up over whatever dialog is open and leaves that as it was.
fn question_over_dialogs(app: &adw::Application) {
    let path = a_safe("over");
    switch_on();
    settings::set_save_automatically(false);
    let (window, database) = open(app, &path);
    let settings = settings_of(&window);
    let mut browser = Browser::with_keys();
    let id = browser.pair(&window);
    assert_eq!(window.visible_dialog(), Some(settings.clone().upcast()));
    settings.force_close();
    assert!(browser.logins(&id).is_ok());

    // Over the question whether to save. The answer to one is not taken for
    // one to the other.
    let example = item(&database, "Example").id;
    database.apply(move |safe| safe.set_username(example, "bob"));
    settle(&database);
    window.close();
    wait_until("the question to save", || window.visible_dialog().is_some());
    let save = window.visible_dialog().unwrap();
    let mut other = Browser::with_keys();
    let nonce = other.ask_to_pair();
    question(&window);
    respond(&window, "cancel");
    assert!(other.finish("associate", nonce).is_err());
    assert_eq!(window.visible_dialog(), Some(save.clone()));
    assert!(window.is_visible());
    save.force_close();
    assert_eq!(pairings(&path), [id]);
}

/// A window in the tray is brought back with the question; nobody is paired
/// out of sight.
fn question_when_hidden(app: &adw::Application) {
    let path = a_safe("hidden");
    switch_on();
    let (window, _database) = open(app, &path);
    window.set_visible(false);
    spin(200);
    let mut browser = Browser::with_keys();
    let nonce = browser.ask_to_pair();
    let asked = question(&window);
    assert!(window.is_visible() && !asked.is_response_enabled("connect"));
    // Hidden again, with the question still open.
    window.set_visible(false);
    spin(2500);
    assert!(!associated(&mut browser));
    assert!(pairings(&path).is_empty());
    window.present();
    spin(200);
    assert!(!asked.is_response_enabled("connect"), "came back enabled");
    respond(&window, "connect");
    browser.finish("associate", nonce).expect("paired");
}

/// More questions come up behind the first; none of them may take the place of
/// closing, nor leave its browser waiting for good.
fn closing_with_questions(app: &adw::Application) {
    let path = a_safe("closing");
    switch_on();
    settings::set_run_in_background(false);
    let (window, database) = open(app, &path);
    let mut browsers: Vec<Browser> = (0..MAX_WAITING_PAIRINGS)
        .map(|_| Browser::with_keys())
        .collect();
    let nonces: Vec<_> = browsers.iter_mut().map(Browser::ask_to_pair).collect();
    question(&window);
    spin(200);
    let example = item(&database, "Example").id;
    database.apply(move |safe| safe.set_username(example, "bob"));
    let weak = window.downgrade();
    window.close_for_quit();
    // Some more while the safe is being saved.
    let mut late = Browser::with_keys();
    late.ask_to_pair();
    drop((window, database));
    wait_until("the window to close", || {
        weak.upgrade().is_none_or(|window| !window.is_visible())
    });
    for (browser, nonce) in browsers.iter_mut().zip(nonces) {
        assert!(browser.finish("associate", nonce).is_err());
    }
    wait_until("the last refusal", || associated(&mut late));
    assert!(pairings(&path).is_empty());
    assert_eq!(
        read_file(&path, |safe| safe
            .entry(example)
            .unwrap()
            .username()
            .map(|name| name.to_string())),
        Some("bob".to_owned())
    );

    // Destroyed under the question, without closing it.
    let (window, _database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let nonce = browser.ask_to_pair();
    question(&window);
    window.destroy();
    drop((window, _database));
    assert!(browser.finish("associate", nonce).is_err());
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
    respond(&window, "connect");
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
    // The question goes with it: it could no longer be answered.
    no_question(&window);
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
    respond(&window, "connect");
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
        question.emit_by_name::<()>("response", &[&"connect"]);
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
    respond(&window, "connect");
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
    let (first, other) = (shown_pairing_name(&id), shown_pairing_name(&second));
    assert!(listed().contains(&first) && listed().contains(&other));
    wait_until("the merge", || {
        run(session.read(|safe| safe.browser_pairings().len())) == Some(1)
    });
    assert_eq!(browser.logins(&id).unwrap_err()["errorCode"], "10");
    assert!(asking.logins(&second).is_ok());
    wait_until("the list", || !listed().contains(&first));
    assert!(listed().contains(&other));
    settings.force_close();
}

/// Closing the question is a no, and what the user gave up is not written
/// because a browser asks for something.
fn refused_to_write(app: &adw::Application) {
    let path = a_safe("refused");
    switch_on();
    let (window, database) = open(app, &path);
    let mut browser = Browser::with_keys();
    let nonce = browser.ask_to_pair();
    let asked = question(&window);
    assert!(
        all::<adw::EntryRow>(&asked).is_empty(),
        "nothing to fill in"
    );
    assert_eq!(asked.default_response().as_deref(), Some("cancel"));
    asked.close();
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
    let name = shown_pairing_name(&id);
    assert!(labels(&list).contains(&name));
    let rename = |to: &str| rename(&window, &list, to);
    rename("Work laptop");
    wait_until("the label", || {
        labels(&list).contains(&"Work laptop".to_owned())
    });
    // The browser knows the pairing as before.
    assert_eq!(pairings(&path), [id.as_str()]);
    let key = browser.client.id_key.clone();
    assert!(browser
        .request("test-associate", json!({"id": id, "key": key}))
        .is_ok());
    assert!(browser.logins(&id).is_ok());
    rename("");
    wait_until("the name", || labels(&list).contains(&name));
    button_tip(&list, "Revoke Access").emit_clicked();
    wait_until("the revocation", || pairings(&path).is_empty());
    wait_until("the list", || {
        list.subtitle() == "No browser is paired with this safe"
    });
    assert_eq!(browser.logins(&id).unwrap_err()["errorCode"], "10");
    settings.force_close();
}

/// The sources of the extension, if this machine has them and Node.
fn extension_sources() -> Option<PathBuf> {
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
        return None;
    }
    Some(extension)
}

/// The extension's `client.js` and `keepass.js` in Node, with the proxy between
/// them and the application, as between a browser and the application.
struct Bridge {
    proxy: std::process::Child,
    node: std::process::Child,
    to_node: std::sync::Arc<std::sync::Mutex<std::process::ChildStdin>>,
    /// Ends with whether the script did, and what keeps the proxy's input open.
    requests: std::thread::JoinHandle<(bool, std::process::ChildStdin)>,
    replies: std::thread::JoinHandle<()>,
    steps: std::sync::mpsc::Receiver<String>,
}

impl Bridge {
    fn start(extension: &Path, mode: &str) -> Self {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../cipher-core/tests/browser_extension.js");
        let mut proxy = Command::new(proxy_path())
            .env("CIPHER_BROWSER_SOCKET", service::socket_path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the proxy");
        let mut node = Command::new("node")
            .arg(script)
            .arg(extension)
            .arg(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("node");
        let mut to_proxy = proxy.stdin.take().unwrap();
        let from_node = node.stdout.take().unwrap();
        let (step, steps) = std::sync::mpsc::channel();
        let requests = std::thread::spawn(move || {
            for line in BufReader::new(from_node).lines() {
                let line = line.unwrap();
                if line == r#"{"done":true}"# {
                    return (true, to_proxy);
                }
                if line.starts_with(r#"{"step""#) {
                    let line: Value = serde_json::from_str(&line).unwrap();
                    let _ = step.send(line["step"].as_str().unwrap().to_owned());
                    continue;
                }
                let frame = native_frame(line.as_bytes()).unwrap();
                to_proxy.write_all(&frame).unwrap();
                to_proxy.flush().unwrap();
            }
            (false, to_proxy)
        });
        let to_node = std::sync::Arc::new(std::sync::Mutex::new(node.stdin.take().unwrap()));
        let writer = to_node.clone();
        let mut from_proxy = proxy.stdout.take().unwrap();
        let replies = std::thread::spawn(move || {
            let mut framer = NativeFramer::default();
            let mut buffer = [0; 4096];
            while let Ok(length @ 1..) = from_proxy.read(&mut buffer) {
                for message in framer.push(&buffer[..length]).unwrap() {
                    let mut to_node = writer.lock().unwrap();
                    // Node may have finished.
                    let _ = to_node.write_all(&message).and_then(|()| writeln!(to_node));
                }
            }
        });
        Self {
            proxy,
            node,
            to_node,
            requests,
            replies,
            steps,
        }
    }

    /// Do what the script waits for.
    #[track_caller]
    fn step(&self, name: &str, act: impl FnOnce()) {
        let mut asked = None;
        wait_until(name, || {
            assert!(
                !self.requests.is_finished(),
                "the script ended before {name}"
            );
            asked = self.steps.try_recv().ok();
            asked.is_some()
        });
        assert_eq!(asked.as_deref(), Some(name));
        act();
        writeln!(self.to_node.lock().unwrap(), "{}", json!({"step": name})).unwrap();
    }

    /// Wait for the end of the script. The application ends the connection
    /// then, and the proxy goes with it, although the browser's side stays
    /// open.
    fn finish(self) {
        let Self {
            mut proxy,
            mut node,
            requests,
            replies,
            ..
        } = self;
        wait_until("the extension to finish", || requests.is_finished());
        let (done, to_proxy) = requests.join().unwrap();
        assert!(done, "the extension's script failed");
        assert!(node.wait().unwrap().success());
        settings::set_browser_integration(false);
        wait_until("the proxy to end", || proxy.try_wait().unwrap().is_some());
        replies.join().unwrap();
        drop(to_proxy);
    }
}

/// What this extension calls itself; an older Cipher Bridge does not say.
fn says_firefox(extension: &Path) -> Option<&'static str> {
    std::fs::read_to_string(extension.join("background/keepass.js"))
        .unwrap()
        .contains("browserName")
        .then_some("Firefox")
}

fn extension(app: &adw::Application) {
    let Some(extension) = extension_sources() else {
        return;
    };
    let path = a_safe("extension");
    switch_on();
    settings::set_generator_length(16);
    let (window, database) = open(app, &path);
    let bridge = Bridge::start(&extension, "live");

    let browser = says_firefox(&extension);
    let body = question(&window).body();
    assert!(body.starts_with(browser.unwrap_or("A browser")), "{body}");
    respond(&window, "connect");
    // Its last request locks the safe.
    wait_until("the lock", || database.session().is_locked());
    let paired = pairings(&path);
    assert_eq!(paired.len(), 1);
    assert_eq!(shown_pairing_name(&paired[0]), naming::name_for(browser));
    println!(
        "    the extension at {}, browser {browser:?}",
        extension.display()
    );
    assert_eq!(entry_titles(&path).len(), 2);
    bridge.finish();
}

fn extension_over_time(app: &adw::Application) {
    let Some(extension) = extension_sources() else {
        return;
    };
    let path = a_safe("life");
    let second = safe_in("life-second", |safe, root| {
        let id = safe
            .add_entry(root, "Second", "carol", "of the second")
            .unwrap();
        safe.set_url(id, "https://example.com").unwrap();
    });
    switch_on();
    let (window, _locked) = open(app, &path);
    let bridge = Bridge::start(&extension, "life");
    question(&window);
    respond(&window, "connect");
    bridge.step("lock", || {
        activate(&window, "win.db.lock");
        wait_until("the lock", || window.view() == View::UnlockDatabase);
    });
    let mut database = None;
    bridge.step("unlock", || database = Some(unlock(&window, PASSWORD)));
    let database = database.unwrap();
    bridge.step("rename", || {
        let (settings, list) = settings_list(&window);
        list.set_expanded(true);
        spin(300);
        rename(&window, &list, "Mine");
        wait_until("the label", || labels(&list).contains(&"Mine".to_owned()));
        settings.force_close();
    });
    let mut deleted = None;
    bridge.step("delete bob", || {
        let bob = database.snapshot();
        let bob = bob.entries().find(|entry| entry.username == "bob");
        let id = bob.expect("what was saved").id;
        database.apply(move |safe| safe.trash(id));
        settle(&database);
        deleted = Some(id);
    });
    let mut other = None;
    bridge.step("second safe", || other = Some(open(app, &second)));
    let (other, _second) = other.unwrap();
    let body = question(&other).body();
    assert!(
        window.visible_dialog().is_none(),
        "asked about the wrong one"
    );
    assert!(body.contains("the safe “safe”"), "{body}");
    respond(&other, "connect");
    bridge.step("first safe", || bring_forward(app, &window));
    assert_eq!((pairings(&path).len(), pairings(&second).len()), (1, 1));
    bridge.step("revoke", || {
        let (settings, list) = settings_list(&window);
        list.set_expanded(true);
        spin(300);
        button_tip(&list, "Revoke Access").emit_clicked();
        wait_until("the revocation", || pairings(&path).is_empty());
        settings.force_close();
    });
    question(&window);
    respond(&window, "connect");
    let revoke = || {
        let (settings, list) = settings_list(&window);
        list.set_expanded(true);
        spin(300);
        button_tip(&list, "Revoke Access").emit_clicked();
        wait_until("the revocation", || pairings(&path).is_empty());
        settings.force_close();
    };
    bridge.step("refuse", || {
        revoke();
        service::set_quiet_time(Some(Duration::from_secs(600)));
        for _ in 0..3 {
            let mut other = Browser::with_keys();
            let nonce = other.ask_to_pair();
            question(&window);
            respond(&window, "cancel");
            assert!(other.finish("associate", nonce).is_err());
        }
        wait_until("the notice", || toasted(&window, QUIET));
    });
    bridge.step("ask again", || service::set_quiet_time(None));
    question(&window);
    respond(&window, "connect");
    bridge.finish();
    assert_eq!((pairings(&path).len(), pairings(&second).len()), (1, 1));
    let deleted = deleted.unwrap();
    read_file(&path, |safe| {
        assert_eq!(safe.parent_of(deleted), safe.recycle_bin());
    });
    // The label went with the pairing it was for.
    let shown = read_file(&path, |safe| safe.browser_pairings()[0].shown_name());
    assert_eq!(shown, naming::name_for(says_firefox(&extension)));
}
