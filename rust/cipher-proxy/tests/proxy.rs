// SPDX-License-Identifier: GPL-3.0-only
//! The proxy between a stand-in browser and a stand-in application.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cipher_core::browser::{native_frame, NativeFramer};

struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("cipher-proxy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn proxy(runtime: &Directory) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cipher-proxy"));
    command
        .env_remove("CIPHER_BROWSER_SOCKET")
        .env("XDG_RUNTIME_DIR", &runtime.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn listen(runtime: &Directory, parts: &[&str]) -> UnixListener {
    let mut directory = runtime.0.clone();
    directory.extend(parts);
    std::fs::create_dir_all(&directory).unwrap();
    UnixListener::bind(directory.join("BrowserServer")).unwrap()
}

fn exit_code(child: &mut Child) -> i32 {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code().unwrap();
        }
        if start.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            panic!("the proxy did not end");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn messages(bytes: &[u8]) -> Vec<String> {
    NativeFramer::default()
        .push(bytes)
        .unwrap()
        .into_iter()
        .map(|m| String::from_utf8(m).unwrap())
        .collect()
}

#[test]
fn moves_messages_in_pieces_and_ends_when_the_application_does() {
    for parts in [
        &["io.github.steeb_k.Cipher"][..],
        &["app", "io.github.steeb_k.Cipher"],
    ] {
        let runtime = Directory::new(&format!("pieces-{}", parts.len()));
        let listener = listen(&runtime, parts);
        let mut child = proxy(&runtime).spawn().unwrap();
        let (mut application, _) = listener.accept().unwrap();

        let mut input = child.stdin.take().unwrap();
        let sent = native_frame(br#"{"action":"a"}"#).unwrap();
        for byte in sent {
            input.write_all(&[byte]).unwrap();
            input.flush().unwrap();
        }
        let mut got = [0; 14];
        application.read_exact(&mut got).unwrap();
        assert_eq!(&got, br#"{"action":"a"}"#);

        // Two replies in one write, the second cut in two.
        application.write_all(br#"{"n":1}{"n""#).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        application.write_all(br#":2}"#).unwrap();
        // The browser's side stays open: only the application goes.
        drop(application);
        assert_eq!(exit_code(&mut child), 0);
        let mut output = Vec::new();
        child.stdout.unwrap().read_to_end(&mut output).unwrap();
        assert_eq!(messages(&output), [r#"{"n":1}"#, r#"{"n":2}"#]);
        drop(input);
    }
}

#[test]
fn ends_when_the_browser_does() {
    let runtime = Directory::new("browser");
    let listener = listen(&runtime, &["io.github.steeb_k.Cipher"]);
    let mut child = proxy(&runtime).spawn().unwrap();
    let (mut application, _) = listener.accept().unwrap();
    drop(child.stdin.take());
    assert_eq!(exit_code(&mut child), 0);
    let mut rest = Vec::new();
    application.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
}

/// The browser goes away without having read what was sent to it.
#[test]
fn ends_when_the_browser_does_not_read() {
    let runtime = Directory::new("deaf");
    let listener = listen(&runtime, &["io.github.steeb_k.Cipher"]);
    let mut child = proxy(&runtime).spawn().unwrap();
    let (mut application, _) = listener.accept().unwrap();
    let unread = child.stdout.take();
    let message = format!(r#"{{"filler":"{}"}}"#, "x".repeat(1024 * 1024 - 13));
    assert_eq!(message.len(), 1024 * 1024);
    application.write_all(message.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(child.try_wait().unwrap().is_none());
    drop(child.stdin.take());
    assert_eq!(exit_code(&mut child), 0);
    drop(unread);
}

/// Messages of the largest size and many small ones, cut anywhere.
#[test]
fn carries_everything_both_ways_however_it_is_cut() {
    let runtime = Directory::new("cut");
    let listener = listen(&runtime, &["io.github.steeb_k.Cipher"]);
    let mut child = proxy(&runtime).spawn().unwrap();
    let (mut application, _) = listener.accept().unwrap();
    let mut sent: Vec<String> = (0..300)
        .map(|n| format!(r#"{{"n":{n},"text":"}}{{\"\\ é{}"}}"#, "y".repeat(n * 7)))
        .collect();
    sent.push(format!(
        r#"{{"filler":"{}"}}"#,
        "x".repeat(1024 * 1024 - 13)
    ));
    let to_application: Vec<u8> = sent
        .iter()
        .flat_map(|message| native_frame(message.as_bytes()).unwrap())
        .collect();
    let bare = sent.concat();

    let cut = |mut out: Box<dyn Write + Send>, bytes: Vec<u8>, mut size: usize| {
        std::thread::spawn(move || {
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                size = size * 31 % 5003 + 1;
                let (piece, later) = rest.split_at(size.min(rest.len()));
                out.write_all(piece).unwrap();
                out.flush().unwrap();
                rest = later;
            }
            out
        })
    };
    let input = cut(Box::new(child.stdin.take().unwrap()), to_application, 17);
    let mut output = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        output.read_to_end(&mut all).unwrap();
        all
    });
    let mut got = vec![0; bare.len()];
    application.read_exact(&mut got).unwrap();
    assert!(got == bare.as_bytes());
    let input = input.join().unwrap();
    let writer = application.try_clone().unwrap();
    drop(cut(Box::new(writer), bare.into_bytes(), 23).join().unwrap());
    drop(application);
    assert_eq!(exit_code(&mut child), 0);
    assert!(messages(&reader.join().unwrap()) == sent);
    drop(input);
}

#[test]
fn refuses_a_message_over_a_mebibyte() {
    let runtime = Directory::new("large");
    let listener = listen(&runtime, &["io.github.steeb_k.Cipher"]);
    let mut child = proxy(&runtime).spawn().unwrap();
    let (mut application, _) = listener.accept().unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(&(1024u32 * 1024 + 1).to_ne_bytes())
        .unwrap();
    assert_eq!(exit_code(&mut child), 1);
    let mut rest = Vec::new();
    application.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
}

#[test]
fn says_that_cipher_is_not_running() {
    let runtime = Directory::new("absent");
    let output = proxy(&runtime).stdin(Stdio::null()).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let replies = messages(&output.stdout);
    let reply: serde_json::Value = serde_json::from_str(&replies[0]).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(reply["errorCode"], 5);
}
