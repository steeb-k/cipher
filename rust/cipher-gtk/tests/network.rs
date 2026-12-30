// SPDX-License-Identifier: GPL-3.0-only
//! Website icons and the breach check, against a server of the test's own on
//! 127.0.0.1. Nothing else can be reached from a test session. Runs itself
//! under `headless.sh`, with the same rules as `shell.rs`.

mod common;

use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Duration;

use adw::prelude::*;
use cipher_gtk::widgets::database_settings_dialog::DatabaseSettingsDialog;
use cipher_gtk::widgets::window::{View, Window};
use cipher_gtk::{net, unlocked_database::UnlockedDatabase};
use common::server::{png, site, Reply, Server};
use common::*;

const TESTS: &[Test] = &[
    ("icon_of_one_entry", one_icon),
    ("icons_that_cannot_be_had", bad_icons),
    ("icons_from_a_hostile_server", hostile_icons),
    ("icons_from_where_nobody_may_send_us", sent_elsewhere),
    ("icon_for_an_address_with_a_password", address_with_password),
    ("icon_for_an_address_that_changed", address_changed),
    ("icon_over_tls", tls_icon),
    ("icons_of_every_entry", all_icons),
    ("lock_while_an_icon_is_fetched", lock_midway),
    ("breach_check", breach_check),
    ("breach_check_that_fails", breach_failures),
    ("breach_answers_read_with_care", breach_answers),
    ("a_test_reaches_no_other_machine", no_other_machine),
    ("lock_during_the_breach_check", breach_lock),
];

fn main() -> ExitCode {
    common::main(TESTS)
}

fn with_entries(
    app: &adw::Application,
    name: &str,
    urls: &[(&str, String)],
) -> (Window, UnlockedDatabase) {
    let path = safe_in(name, |safe, root| {
        for (title, url) in urls {
            let id = safe.add_entry(root, title, "me", "hunter2").unwrap();
            safe.set_url(id, url).unwrap();
        }
    });
    open(app, &path)
}

fn download(database: &UnlockedDatabase, title: &str) {
    let page = open_page(database, item(database, title).id);
    WidgetExt::activate_action(&page, "entry.download_icon", None).expect("the action");
}

fn icon_of(database: &UnlockedDatabase, title: &str) -> Option<cipher_core::Uuid> {
    item(database, title).custom_icon
}

fn one_icon(app: &adw::Application) {
    let server = Server::start(site);
    let (window, database) = with_entries(
        app,
        "one-icon",
        &[("Site", server.url("/login?user=secret-name"))],
    );
    download(&database, "Site");
    wait_until("the icon", || icon_of(&database, "Site").is_some());
    settle(&database);
    assert_eq!(server.paths(), ["/", "/moved", "/icon.png"]);
    // The host and nothing else of the entry, and no cookie comes back.
    for request in server.requests() {
        let lower = request.to_lowercase();
        assert!(!lower.contains("secret-name"), "{request}");
        assert!(!lower.contains("cookie"), "{request}");
        assert!(!lower.contains("referer"), "{request}");
        assert!(!lower.contains("authorization"), "{request}");
    }
    assert!(!toasted(&window, "No icon found for 127.0.0.1"));
}

fn bad_icons(app: &adw::Application) {
    net::set_timeout(Some(Duration::from_millis(700)));
    let server = Server::start(site);
    let (window, database) = with_entries(
        app,
        "bad-icons",
        &[
            ("Site", server.url("/")),
            ("Down", "http://127.0.0.1:1/".to_owned()),
            ("Far", "https://example.com/".to_owned()),
        ],
    );
    let failed = |host: &str| format!("No icon found for {host}");
    let attempt = |title: &str, host: &str| {
        let before = window.notifications().len();
        download(&database, title);
        wait_until("the refusal", || {
            window.notifications()[before..].contains(&failed(host))
        });
        settle(&database);
        assert_eq!(icon_of(&database, title), None);
    };
    attempt("Down", "127.0.0.1");
    // A test session asks nothing of the network.
    attempt("Far", "example.com");

    server.set(|_| Reply::Body(200, b"this is no image".to_vec()));
    attempt("Site", "127.0.0.1");
    server.set(|_| Reply::Body(500, png()));
    attempt("Site", "127.0.0.1");
    // Longer than any icon may be.
    server.set(|path| {
        let mut huge = png();
        huge.truncate(40);
        huge.resize(8 << 20, 0);
        match path {
            "/" => Reply::Body(200, vec![b' '; 4 << 20]),
            _ => Reply::Body(200, huge),
        }
    });
    attempt("Site", "127.0.0.1");
    server.set(|_| Reply::Redirect("/again".into()));
    attempt("Site", "127.0.0.1");
    assert!(server.paths().len() <= 12, "{:?}", server.paths());
    // Sent away from the local network over plain http.
    server.set(|_| Reply::Redirect("http://example.com/icon.png".into()));
    attempt("Site", "127.0.0.1");
    server.set(|_| Reply::Drop);
    attempt("Site", "127.0.0.1");
    server.set(|_| Reply::Stall(Duration::from_secs(3)));
    attempt("Site", "127.0.0.1");
    net::set_timeout(None);
}

type Handler = Box<dyn Fn(&str) -> Reply + Send>;

/// Asks a server that answers with `handler` for an icon and expects none, soon.
/// Good for 15 calls: the window does not remember more notifications.
fn refusals<'a>(app: &adw::Application, server: &'a Server) -> impl Fn(&str, Handler) + 'a {
    let (window, database) = with_entries(app, "hostile", &[("Site", server.url("/"))]);
    move |what, handler| {
        let before = window.notifications().len();
        server.set(handler);
        let start = std::time::Instant::now();
        download(&database, "Site");
        wait_until(what, || window.notifications().len() > before);
        // The page and /favicon.ico, each up to its limit.
        assert!(
            start.elapsed() < Duration::from_millis(3500),
            "{what}: {:?}",
            start.elapsed()
        );
        settle(&database);
        assert_eq!(icon_of(&database, "Site"), None, "{what}");
    }
}

/// The user can wait for the time limit, but not forever, and gets no icon.
fn hostile_icons(app: &adw::Application) {
    net::set_timeout(Some(Duration::from_millis(900)));
    let server = Server::start(site);
    let refused = refusals(app, &server);
    let head = |rest: &str| format!("HTTP/1.1 200 OK\r\n{rest}").into_bytes();
    let slow = head("Content-Length: 100000\r\n\r\n");
    let drip = Duration::from_millis(100);
    refused(
        "a body that drips",
        Box::new(move |_| Reply::Endless(slow.clone(), vec![b'x'], drip)),
    );
    refused(
        "a head that drips",
        Box::new(move |_| Reply::Endless(head(""), b"X-A: b\r\n".to_vec(), drip)),
    );
    let endless = head("Transfer-Encoding: chunked\r\n\r\n");
    let mut chunk = b"10000\r\n".to_vec();
    chunk.extend(vec![b'x'; 0x10000]);
    chunk.extend(b"\r\n");
    refused(
        "a body without an end",
        Box::new(move |_| Reply::Endless(endless.clone(), chunk.clone(), Duration::ZERO)),
    );
    let many = "X-Filler: 0123456789012345678901234567890123456789\r\n".repeat(20_000);
    let large = head(&many);
    refused(
        "a head without an end",
        Box::new(move |_| Reply::Raw(large.clone())),
    );
    // Compression is not asked for and not undone, so there is no bomb.
    let packed = head("Content-Encoding: gzip\r\nContent-Length: 4\r\n\r\n\x1f\x08\x08\x00");
    refused(
        "a compressed body",
        Box::new(move |_| Reply::Raw(packed.clone())),
    );
    assert!(server
        .requests()
        .iter()
        .all(|request| !request.to_lowercase().contains("gzip")));

    net::set_timeout(None);
}

/// Where a page or a redirect may not send us.
fn sent_elsewhere(app: &adw::Application) {
    let server = Server::start(site);
    let refused = refusals(app, &server);
    let other = Server::start(site);
    for target in [
        "file:///etc/passwd".to_owned(),
        "data:image/png;base64,AAAA".to_owned(),
        "gopher://127.0.0.1/".to_owned(),
        "http://example.com/favicon.ico".to_owned(),
        format!("http://user:pw@127.0.0.1:{}/icon.png", other.port),
        "http://[".to_owned(),
        "\u{1f600}".to_owned(),
    ] {
        let to = target.clone();
        refused(&target, Box::new(move |_| Reply::Redirect(to.clone())));
        let page = format!("<link rel=icon href='{target}'>");
        refused(
            &target,
            Box::new(move |path| match path {
                "/" => Reply::Body(200, page.clone().into_bytes()),
                _ => Reply::Body(404, Vec::new()),
            }),
        );
    }
    assert!(other.requests().is_empty(), "{:?}", other.requests());
}

/// What an address holds besides the host stays here.
fn address_with_password(app: &adw::Application) {
    let server = Server::start(site);
    let url = format!(
        "http://alice:s3cr3t@127.0.0.1:{}/reset?token=t0ken#frag",
        server.port
    );
    let (_window, database) = with_entries(app, "userinfo", &[("Site", url)]);
    download(&database, "Site");
    wait_until("the icon", || icon_of(&database, "Site").is_some());
    for request in server.requests() {
        let lower = request.to_lowercase();
        // Neither as it is, nor as the header made of it ("alice:s3cr3t").
        for private in [
            "alice",
            "s3cr3t",
            "ywxpy2u6",
            "authorization",
            "t0ken",
            "reset",
            "frag",
        ] {
            assert!(!lower.contains(private), "{private}: {request}");
        }
    }
}

/// The icon of the old site is not for the new one.
fn address_changed(app: &adw::Application) {
    let slowly = |path: &str| {
        std::thread::sleep(Duration::from_millis(300));
        site(path)
    };
    let server = Server::start(slowly);
    let (window, database) = with_entries(app, "changed", &[("Site", server.url("/"))]);
    let id = item(&database, "Site").id;
    let change = |url: String| {
        drop(database.session().edit(move |safe| safe.set_url(id, &url)));
    };
    let done = || {
        wait_until("the requests", || server.paths().len() == 3);
        spin(900);
        settle(&database);
    };
    activate(&window, "win.db.download_icons");
    change("https://example.com/".into());
    done();
    assert_eq!(icon_of(&database, "Site"), None);
    change(server.url("/"));
    settle(&database);
    server.set(slowly);
    download(&database, "Site");
    change("https://example.com/".into());
    done();
    assert_eq!(icon_of(&database, "Site"), None);
    // Another page of the same site is no other site.
    change(server.url("/"));
    settle(&database);
    server.set(slowly);
    activate(&window, "win.db.download_icons");
    change(server.url("/login"));
    done();
    assert!(icon_of(&database, "Site").is_some());
}

/// `openssl s_server`, stopped when the test is over.
struct TlsServer(Child);

impl Drop for TlsServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The certificate is checked against the system's authorities, which
/// `SSL_CERT_FILE` stands in for here.
fn tls_icon(app: &adw::Application) {
    let directory = scratch("tls");
    std::fs::create_dir_all(&directory).unwrap();
    let openssl = |arguments: &str| {
        let done = Command::new("openssl")
            .args(arguments.split(' '))
            .current_dir(&directory)
            .stderr(Stdio::null())
            .status()
            .expect("cannot run openssl");
        assert!(done.success(), "openssl {arguments}");
    };
    openssl(
        "req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=TestCA -keyout ca.key -out ca.pem",
    );
    std::fs::write(
        directory.join("leaf.ext"),
        "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n\
         basicConstraints=CA:FALSE\n",
    )
    .unwrap();
    openssl("req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout leaf.key -out leaf.csr");
    openssl("x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out leaf.pem");
    std::fs::write(directory.join("favicon.ico"), png()).unwrap();
    // Signed by the same authority, and good for nothing.
    std::fs::write(
        directory.join("other.ext"),
        "subjectAltName=IP:127.0.0.2,DNS:localhost\nbasicConstraints=CA:FALSE\n",
    )
    .unwrap();
    openssl("x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile other.ext -out other.pem");
    openssl("x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -not_before 20200101000000Z -not_after 20200201000000Z -extfile leaf.ext -out expired.pem");
    openssl("x509 -req -in leaf.csr -signkey leaf.key -days 2 -extfile leaf.ext -out self.pem");
    let serve = |certificate: &str| {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let server = TlsServer(
            Command::new("openssl")
                .args(["s_server", "-quiet", "-WWW", "-key", "leaf.key"])
                .args(["-cert", certificate])
                .args(["-accept", &format!("127.0.0.1:{port}")])
                .current_dir(&directory)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("cannot run openssl"),
        );
        wait_until("the server", || {
            TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        (server, port)
    };
    let (_server, port) = serve("leaf.pem");
    let bad = ["other.pem", "expired.pem", "self.pem"].map(|name| (name, serve(name)));

    let mut urls = vec![("Site", format!("https://127.0.0.1:{port}/"))];
    for (name, (_, port)) in &bad {
        urls.push((name, format!("https://127.0.0.1:{port}/")));
    }
    let (window, database) = with_entries(app, "tls-icon", &urls);
    // An authority nobody knows.
    download(&database, "Site");
    wait_until("the refusal", || {
        toasted(&window, "No icon found for 127.0.0.1")
    });
    assert_eq!(icon_of(&database, "Site"), None);

    std::env::set_var("SSL_CERT_FILE", directory.join("ca.pem"));
    download(&database, "Site");
    wait_until("the icon", || icon_of(&database, "Site").is_some());
    for (name, _) in &bad {
        let before = window.notifications().len();
        download(&database, name);
        wait_until(name, || window.notifications().len() > before);
        assert_eq!(icon_of(&database, name), None, "{name}");
    }
    std::env::remove_var("SSL_CERT_FILE");
}

fn all_icons(app: &adw::Application) {
    let server = Server::start(site);
    let path = safe_in("all-icons", |safe, root| {
        for (title, url) in [
            ("One", server.url("/a")),
            ("Two", server.url("/b")),
            ("None", "http://127.0.0.1:1/".to_owned()),
            ("Bare", String::new()),
            ("Thrown away", server.url("/c")),
        ] {
            let id = safe.add_entry(root, title, "me", "hunter2").unwrap();
            safe.set_url(id, &url).unwrap();
            if title == "Thrown away" {
                safe.trash(id).unwrap();
            }
        }
    });
    cipher_gtk::config_manager::set_save_automatically(true);
    let (window, database) = open(app, &path);
    activate(&window, "win.db.download_icons");
    wait_until("the report", || {
        toasted(&window, "Downloaded 2 icons (1 site had none)")
    });
    settle(&database);
    assert!(toasted(&window, "Downloading icons for 3 entries\u{2026}"));
    assert!(icon_of(&database, "One").is_some());
    assert_eq!(icon_of(&database, "One"), icon_of(&database, "Two"));
    assert_eq!(icon_of(&database, "Thrown away"), None);
    // The site was asked once for both.
    assert_eq!(server.paths(), ["/", "/moved", "/icon.png"]);
    // Saved by itself.
    wait_until("the file", || {
        read_file(&path, |safe| {
            safe.entries()
                .filter(|entry| entry.custom_icon().is_some())
                .count()
                == 2
        })
    });

    activate(&window, "win.db.download_icons");
    wait_until("the second report", || toasted(&window, "No icons found"));
}

fn lock_midway(app: &adw::Application) {
    let server = Server::start(|path| {
        std::thread::sleep(Duration::from_millis(600));
        site(path)
    });
    let (window, database) = with_entries(app, "lock-icons", &[("Site", server.url("/"))]);
    activate(&window, "win.db.download_icons");
    wait_until("the request", || !server.paths().is_empty());
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    spin(2500);
    // Canceled: the second request was never made.
    assert_eq!(server.paths(), ["/"]);
    let database_again = unlock(&window, PASSWORD);
    assert_eq!(icon_of(&database_again, "Site"), None);
    drop(database);

    download(&database_again, "Site");
    spin(200);
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    spin(2500);
    let database = unlock(&window, PASSWORD);
    assert_eq!(icon_of(&database, "Site"), None);
}

// The breach check

/// The SHA-1 of "hunter2", in the two parts the service works with.
const PREFIX: &str = "F3BBB";
const SUFFIX: &str = "D66A63D4BF1747940578EC3D0103530E21D";

fn leaked(path: &str) -> Reply {
    let mut body = "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n".to_owned();
    if path.ends_with(PREFIX) {
        body += &format!("{SUFFIX}:17\r\n");
    }
    Reply::Body(200, body.into_bytes())
}

fn breach_dialog(window: &Window) -> DatabaseSettingsDialog {
    activate(window, "win.db.settings");
    dialog(window)
}

fn check(settings: &DatabaseSettingsDialog) {
    button_tip(settings, "Help").emit_clicked();
}

fn titles(settings: &DatabaseSettingsDialog) -> Vec<String> {
    // Those of the breach group: the dialog lists weak passwords too.
    let group = all::<adw::PreferencesGroup>(settings)
        .into_iter()
        .find(|group| group.title() == "Check passwords for online breaches")
        .expect("the group");
    all::<adw::ActionRow>(&group)
        .iter()
        .map(|row| row.title().into())
        .collect()
}

fn breach_check(app: &adw::Application) {
    let server = Server::start(leaked);
    net::set_breach_url(Some(server.url("/range/")));
    let path = safe_in("breach", |safe, root| {
        safe.add_entry(root, "Leaked", "someone", "hunter2")
            .unwrap();
        safe.add_entry(root, "Fine", "me", "Zk9#vq2!Lm4@xT7&pW1^")
            .unwrap();
        // No longer in use, so neither asked about nor reported.
        for password in ["hunter2", "another one"] {
            let gone = safe.add_entry(root, "Deleted", "", password).unwrap();
            safe.trash(gone).unwrap();
        }
    });
    let (window, _database) = open(app, &path);
    let settings = breach_dialog(&window);
    spin(500);
    assert!(server.requests().is_empty(), "asked before being told to");
    check(&settings);
    wait_until("the result", || {
        titles(&settings).contains(&"Leaked".into())
    });
    assert!(!titles(&settings).contains(&"Fine".into()));
    assert!(!titles(&settings).contains(&"Deleted".into()));
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        let line = request.lines().next().unwrap();
        let path = line.split(' ').nth(1).unwrap();
        let prefix = path.strip_prefix("/range/").expect("the path");
        assert!(
            prefix.len() == 5 && prefix.chars().all(|c| c.is_ascii_hexdigit()),
            "{line}"
        );
        let lower = request.to_lowercase();
        assert!(lower.contains("add-padding: true"), "{request}");
        for secret in [
            "hunter2",
            "someone",
            "leaked",
            &SUFFIX.to_lowercase(),
            "cookie",
        ] {
            assert!(!lower.contains(secret), "{request}");
        }
    }

    // Nothing leaked.
    server.set(|_| Reply::Body(200, b"0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n".to_vec()));
    settings.close();
    spin(600);
    let settings = breach_dialog(&window);
    check(&settings);
    wait_until("the result", || {
        titles(&settings).contains(&"No records found".into())
    });
    net::set_breach_url(None);
}

const FAILED: &str = "Could not check for breaches";

fn breach_failures(app: &adw::Application) {
    net::set_timeout(Some(Duration::from_millis(700)));
    let server = Server::start(leaked);
    let path = safe_in("breach-fails", one_entry);
    let (window, database) = open(app, &path);
    let settings = breach_dialog(&window);
    let fails = |what: &str| {
        check(&settings);
        spin(50);
        wait_until(what, || titles(&settings).contains(&FAILED.into()));
        assert!(
            !titles(&settings).contains(&"No records found".into()),
            "{what}"
        );
        assert!(!titles(&settings).contains(&"Mail".into()), "{what}");
    };
    // No network.
    net::set_breach_url(Some("http://127.0.0.1:1/range/".to_owned()));
    fails("down");
    // A test session asks nothing of the real service.
    net::set_breach_url(None);
    fails("the real one");
    net::set_breach_url(Some(server.url("/range/")));
    server.set(|_| Reply::Body(503, b"busy".to_vec()));
    fails("an error");
    server.set(|_| Reply::Body(200, b"<html>sign in to the network</html>".to_vec()));
    fails("garbage");
    server.set(|_| Reply::Body(200, Vec::new()));
    fails("nothing");
    server.set(|_| {
        let line = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n";
        Reply::Body(200, line.repeat(100_000).into_bytes())
    });
    fails("too much");
    server.set(|_| Reply::Redirect("/elsewhere".into()));
    fails("sent elsewhere");
    assert_eq!(server.paths().len(), 1);
    server.set(|_| Reply::Drop);
    fails("hung up");
    server.set(|_| Reply::Stall(Duration::from_secs(3)));
    fails("too slow");
    // The application is still here, and the check can be run again.
    server.set(leaked);
    check(&settings);
    wait_until("the result", || titles(&settings).contains(&"Mail".into()));
    assert!(!titles(&settings).contains(&FAILED.into()));
    assert_eq!(window.view(), View::UnlockedDatabase);

    // Closing the dialog or the safe in the middle is harmless.
    server.set(|path| {
        std::thread::sleep(Duration::from_millis(300));
        leaked(path)
    });
    settings.close();
    spin(600);
    let settings = breach_dialog(&window);
    check(&settings);
    spin(100);
    activate(&window, "win.db.lock");
    wait_until("the lock", || window.view() == View::UnlockDatabase);
    spin(1500);
    drop(database);
    net::set_breach_url(None);
    net::set_timeout(None);
}

fn breach_answers(app: &adw::Application) {
    let server = Server::start(leaked);
    net::set_breach_url(Some(server.url("/range/")));
    let path = safe_in("breach-answers", one_entry);
    let (window, _database) = open(app, &path);
    let padding = "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n";
    let lower = SUFFIX.to_lowercase();
    // The rest of a list that was cut off could have been the password's line.
    // Lines of 43 bytes, so that the limit falls between two of them.
    let long = "0018A45C4D1DEF81644B54AB7F969B88D65:00000\r\n".repeat(60_000);
    for (what, answer, expected) in [
        ("in small letters", format!("{padding}{lower}:3\n"), "Mail"),
        (
            "only padding",
            format!("{padding}{SUFFIX}:0\r\n"),
            "No records found",
        ),
        // One line does not take back what another says.
        ("twice", format!("{SUFFIX}:5\r\n{SUFFIX}:0\r\n"), "Mail"),
        (
            "the largest count",
            format!("{SUFFIX}:{}\r\n", u64::MAX),
            "Mail",
        ),
        (
            "too large a count",
            format!("{SUFFIX}:99999999999999999999\r\n"),
            FAILED,
        ),
        ("a negative count", format!("{SUFFIX}:-1\r\n"), FAILED),
        ("no count", format!("{SUFFIX}\r\n"), FAILED),
        ("a cut line", format!("{SUFFIX}:5\r\n0018A45C4D"), FAILED),
        ("not text", format!("{SUFFIX}:5\r\n\u{fffd}\u{0}"), FAILED),
        ("too long", long, FAILED),
        ("an error page", padding.into(), FAILED),
    ] {
        let status = if what == "an error page" { 503 } else { 200 };
        server.set(move |_| Reply::Body(status, answer.clone().into_bytes()));
        let settings = breach_dialog(&window);
        check(&settings);
        wait_until(what, || {
            let titles = titles(&settings);
            ["Mail", "No records found", FAILED].map(|t| titles.contains(&t.into())) != [false; 3]
        });
        assert!(
            titles(&settings).contains(&expected.into()),
            "{what}: {:?}",
            titles(&settings)
        );
        settings.close();
        spin(600);
    }
    net::set_breach_url(None);
}

/// Nothing more is asked, and nothing is shown for a safe that is locked.
fn breach_lock(app: &adw::Application) {
    let server = Server::start(|path| {
        std::thread::sleep(Duration::from_millis(400));
        leaked(path)
    });
    net::set_breach_url(Some(server.url("/range/")));
    let path = safe_in("breach-lock", |safe, root| {
        for n in 0..10 {
            let password = format!("number {n}");
            safe.add_entry(root, "Many", "me", &password).unwrap();
        }
    });
    for close in [false, true] {
        let (window, _database) = open(app, &path);
        let settings = breach_dialog(&window);
        let before = server.requests().len();
        check(&settings);
        wait_until("the first request", || server.requests().len() > before);
        if close {
            settings.close();
        } else {
            activate(&window, "win.db.lock");
            wait_until("the lock", || window.view() == View::UnlockDatabase);
        }
        let asked = server.requests().len();
        spin(2000);
        // One may have been on its way.
        assert!(
            server.requests().len() <= asked + 1,
            "went on asking: {asked} then {}",
            server.requests().len()
        );
        assert!(!titles(&settings).contains(&"Many".into()));
        assert!(window.visible_dialog().is_none());
        window.destroy();
        spin(200);
    }
    net::set_breach_url(None);
}

/// What keeps these tests off the internet. A proxy would see an attempt.
fn no_other_machine(app: &adw::Application) {
    let server = Server::start(|_| Reply::Drop);
    std::env::set_var("ALL_PROXY", server.url("/"));
    let (_window, database) =
        with_entries(app, "elsewhere", &[("Site", "https://example.com/".into())]);
    download(&database, "Site");
    settle(&database);
    spin(1000);
    std::env::remove_var("ALL_PROXY");
    assert_eq!(icon_of(&database, "Site"), None);
    assert!(server.requests().is_empty(), "{:?}", server.requests());
}
