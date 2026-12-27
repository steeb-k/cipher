// SPDX-License-Identifier: GPL-3.0-only
//! The native messaging host a browser starts for the extension
//! (`tools/cipher-proxy`). The browser speaks native messaging on stdin and
//! stdout, Cipher's socket bare JSON objects; this program moves messages
//! between the two without looking into them, and ends as soon as either side
//! does.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use cipher_core::browser::{native_frame, NativeFramer, SocketFramer};

const APP_ID: &str = "io.github.steeb_k.Cipher";
const SOCKET_NAME: &str = "BrowserServer";
/// Names the socket to use instead, for tests and development builds.
const SOCKET_VARIABLE: &str = "CIPHER_BROWSER_SOCKET";

/// Where Cipher may be listening: a host install first, then the directory
/// that Flatpak shares between the sandbox and the host.
fn socket_paths() -> Vec<PathBuf> {
    if let Some(path) = std::env::var_os(SOCKET_VARIABLE) {
        return vec![path.into()];
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|dir| !dir.is_empty())
        .map_or_else(
            || {
                use std::os::unix::fs::MetadataExt;
                let uid = std::fs::metadata("/proc/self").map_or(0, |m| m.uid());
                PathBuf::from(format!("/run/user/{uid}"))
            },
            PathBuf::from,
        );
    vec![
        runtime.join(APP_ID).join(SOCKET_NAME),
        runtime.join("app").join(APP_ID).join(SOCKET_NAME),
    ]
}

/// Stdout carries the channel to the browser, so logging goes to stderr.
fn log(message: &str) {
    let _ = writeln!(io::stderr(), "cipher-proxy: {message}");
}

fn connect() -> Result<UnixStream, io::Error> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for path in socket_paths() {
        match UnixStream::connect(&path) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                log(&format!("cannot connect to {}: {error}", path.display()));
                last = error;
            }
        }
    }
    Err(last)
}

/// Stdout, held while a message is written so that ending does not cut one in
/// half.
type Output = Arc<Mutex<io::Stdout>>;

fn write_to_browser(output: &Output, message: &[u8]) -> io::Result<()> {
    let frame = native_frame(message).map_err(io::Error::other)?;
    let output = output.lock().unwrap_or_else(PoisonError::into_inner);
    let mut output = output.lock();
    output.write_all(&frame)?;
    output.flush()
}

/// A message that is being written is given this long to be read.
const LAST_MESSAGE: Duration = Duration::from_secs(2);

fn end(output: &Output, code: i32) -> ! {
    let start = Instant::now();
    // A browser that stopped reading must not keep this process around.
    while matches!(output.try_lock(), Err(TryLockError::WouldBlock))
        && start.elapsed() < LAST_MESSAGE
    {
        thread::sleep(Duration::from_millis(5));
    }
    std::process::exit(code);
}

fn browser_to_socket(mut socket: UnixStream) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut framer = NativeFramer::default();
    let mut buffer = [0; 16384];
    loop {
        let length = match input.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        for message in framer.push(&buffer[..length]).map_err(io::Error::other)? {
            socket.write_all(&message)?;
        }
    }
}

fn socket_to_browser(mut socket: UnixStream, output: &Output) -> io::Result<()> {
    let mut framer = SocketFramer::default();
    let mut buffer = [0; 16384];
    loop {
        let length = match socket.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        for message in framer.push(&buffer[..length]).map_err(io::Error::other)? {
            write_to_browser(output, &message)?;
        }
    }
}

fn main() -> ExitCode {
    let output = Output::new(Mutex::new(io::stdout()));
    let connected = connect().and_then(|socket| Ok((socket.try_clone()?, socket)));
    let (reading, writing) = match connected {
        Ok(sockets) => sockets,
        Err(error) => {
            // Said in band, with the protocol's "not connected" code, so that
            // the extension can show it.
            let reason = error.to_string().replace(['\\', '"'], " ");
            let message = format!(
                "{{\"action\":\"\",\"error\":\"Cipher is not running: {reason}\",\"errorCode\":5}}"
            );
            if let Err(error) = write_to_browser(&output, message.as_bytes()) {
                log(&error.to_string());
            }
            return ExitCode::FAILURE;
        }
    };
    let replies = output.clone();
    thread::spawn(move || {
        // Cipher closed the connection or quit.
        let result = socket_to_browser(reading, &replies);
        if let Err(error) = &result {
            log(&format!("from Cipher: {error}"));
        }
        end(&replies, i32::from(result.is_err()));
    });
    // The browser closed its side.
    let result = browser_to_socket(writing);
    if let Err(error) = &result {
        log(&format!("from the browser: {error}"));
    }
    end(&output, i32::from(result.is_err()));
}
