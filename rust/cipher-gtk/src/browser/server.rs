// SPDX-License-Identifier: GPL-3.0-only
//! The Unix socket the browser proxy connects to, as
//! `gsecrets/browser/server.py` has it: JSON objects written back to back. One
//! thread per client, so that neither a slow client nor a question to the user
//! holds up another, and requests run on the thread of the safe they are about.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use cipher_core::browser::{
    Config, Connection, Handled, Integration, PairingRequest, PendingPairing, Signal, SocketFramer,
};

use super::host::{self, Frontend};
use crate::safe::SafeHandle;

pub const SOCKET_NAME: &str = "BrowserServer";
/// A client that does not take its replies for this long is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 32;
/// A client that has not exchanged keys by then is dropped, so that idle ones
/// cannot keep the browsers out.
const KEY_EXCHANGE_LIMIT: Duration = Duration::from_secs(60);
static EXCHANGE_LIMIT_MS: AtomicU64 = AtomicU64::new(0);

/// For tests, which do not wait a minute. Holds for connections made afterward.
pub fn set_key_exchange_limit(limit: Option<Duration>) {
    let ms = limit.map_or(0, |limit| limit.as_millis() as u64);
    EXCHANGE_LIMIT_MS.store(ms, Ordering::SeqCst);
}

fn key_exchange_limit() -> Duration {
    match EXCHANGE_LIMIT_MS.load(Ordering::SeqCst) {
        0 => KEY_EXCHANGE_LIMIT,
        ms => Duration::from_millis(ms),
    }
}
/// Chunks read from a client and not yet handled.
const READ_AHEAD: usize = 4;

/// What became of a question about a pairing.
enum Verdict {
    /// The name to pair under, or `None` for no.
    Said(Option<String>),
    /// Not asked, since there were too many.
    NotNow,
}

/// Gives the user's answer to a pairing to the connection that asked. Dropped
/// without one, the answer is no.
pub struct Answer(Option<Box<dyn FnOnce(Verdict) + Send>>);

impl Answer {
    pub fn give(mut self, name: Option<String>) {
        if let Some(send) = self.0.take() {
            send(Verdict::Said(name));
        }
    }

    /// No, and the browser is told that this is only for now.
    pub fn refuse_for_now(mut self) {
        if let Some(send) = self.0.take() {
            send(Verdict::NotNow);
        }
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        if let Some(send) = self.0.take() {
            send(Verdict::Said(None));
        }
    }
}

enum Event {
    Data(Vec<u8>),
    Answer(u64, Verdict),
    Signal(Signal),
    Closed,
}

type Clients = Arc<Mutex<BTreeMap<u64, mpsc::Sender<Event>>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `socket_directory`: the runtime directory, or under Flatpak the one that is
/// shared with the host.
pub fn socket_path(application_id: &str, flatpak_id: Option<&str>) -> PathBuf {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from(format!("/run/user/{uid}")), PathBuf::from);
    match flatpak_id {
        Some(id) => runtime.join("app").join(id),
        None => runtime.join(application_id),
    }
    .join(SOCKET_NAME)
}

/// Who is on the other end, or `None` if that cannot be told.
fn peer(stream: &UnixStream) -> Option<libc::uid_t> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the buffer and its length describe `credentials`.
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(credentials).cast(),
            &mut length,
        )
    };
    (got == 0).then_some(credentials.uid)
}

fn may_connect(peer: Option<libc::uid_t>) -> bool {
    // SAFETY: getuid cannot fail.
    peer == Some(unsafe { libc::getuid() })
}

/// The directory of the socket, which only its owner may enter.
fn prepare(path: &Path) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("the socket has no directory"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let metadata = fs::symlink_metadata(directory)?;
    // SAFETY: getuid cannot fail.
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::getuid() } {
        return Err(io::Error::other("the socket's directory is not ours"));
    }
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    // A socket left by an earlier run is in the way; one that answers belongs
    // to another instance and stays.
    match fs::symlink_metadata(path) {
        Ok(old) if old.file_type().is_socket() => {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another instance is listening",
                ));
            }
            fs::remove_file(path)
        }
        Ok(_) => Err(io::Error::other("something that is no socket is there")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Browser integration while it is switched on.
pub struct Server {
    path: PathBuf,
    /// Device and inode, so that only this server's socket is removed.
    identity: (u64, u64),
    integration: Integration,
    listener: Arc<UnixListener>,
    clients: Clients,
    accept: Option<thread::JoinHandle<()>>,
}

impl Server {
    pub fn start(path: &Path, version: &str, frontend: Arc<dyn Frontend>) -> io::Result<Self> {
        prepare(path)?;
        let listener = Arc::new(UnixListener::bind(path)?);
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let metadata = fs::symlink_metadata(path)?;
        let integration = Integration::new(Config {
            app_version: version.to_owned(),
        });
        let clients = Clients::default();
        let accept = {
            let (listener, integration, clients) =
                (listener.clone(), integration.clone(), clients.clone());
            thread::Builder::new()
                .name("browser".into())
                .spawn(move || accept(&listener, &integration, &clients, &frontend))?
        };
        log::info!("Browser server listening on {}", path.display());
        Ok(Self {
            path: path.to_owned(),
            identity: (metadata.dev(), metadata.ino()),
            integration,
            listener,
            clients,
            accept: Some(accept),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Tell every client. Does not wait for any.
    pub fn broadcast(&self, signal: &Signal) {
        for client in lock(&self.clients).values() {
            let _ = client.send(Event::Signal(signal.clone()));
        }
    }
}

impl Drop for Server {
    /// Cuts off every client, and stops listening.
    fn drop(&mut self) {
        self.integration.turn_off();
        // SAFETY: the descriptor is that of the listener, which is alive. This
        // wakes the thread that waits in accept.
        unsafe { libc::shutdown(self.listener.as_raw_fd(), libc::SHUT_RDWR) };
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|now| (now.dev(), now.ino()) == self.identity);
        if ours {
            let _ = fs::remove_file(&self.path);
        }
        log::info!("Browser server closed");
    }
}

fn accept(
    listener: &UnixListener,
    integration: &Integration,
    clients: &Clients,
    frontend: &Arc<dyn Frontend>,
) {
    let mut next = 0u64;
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if !integration.is_on() => {
                log::debug!("No longer accepting browsers: {error}");
                return;
            }
            Err(error) => {
                log::warn!("Could not accept a browser connection: {error}");
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if !integration.is_on() {
            return;
        }
        if !may_connect(peer(&stream)) {
            log::warn!("Refused a browser connection of another user");
            continue;
        }
        if lock(clients).len() >= MAX_CONNECTIONS {
            log::warn!("Refused a browser connection: too many");
            continue;
        }
        next += 1;
        let id = next;
        let (events, received) = mpsc::channel();
        lock(clients).insert(id, events.clone());
        let client = Client {
            connection: Arc::new(Mutex::new(integration.connect())),
            frontend: frontend.clone(),
            events,
            pairing: None,
        };
        let registry = clients.clone();
        let started = thread::Builder::new()
            .name("browser-client".into())
            .spawn(move || {
                client.serve(stream, &received);
                lock(&registry).remove(&id);
            });
        if let Err(error) = started {
            log::warn!("Could not serve a browser connection: {error}");
            lock(clients).remove(&id);
        }
    }
}

struct Client {
    connection: Arc<Mutex<Connection>>,
    frontend: Arc<dyn Frontend>,
    events: mpsc::Sender<Event>,
    /// The question that is open for this client.
    pairing: Option<Question>,
}

struct Question {
    number: u64,
    /// The safe the user was asked about.
    safe: SafeHandle,
    pairing: PendingPairing,
}

impl Client {
    fn serve(mut self, mut stream: UnixStream, received: &mpsc::Receiver<Event>) {
        let (Ok(mut input), Ok(cut)) = (stream.try_clone(), stream.try_clone()) else {
            return;
        };
        if stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_err() {
            return;
        }
        {
            let events = self.events.clone();
            lock(&self.connection).on_close(move || {
                let _ = cut.shutdown(std::net::Shutdown::Both);
                let _ = events.send(Event::Closed);
            });
        }
        // Reading on a thread of its own notices that the client is gone while
        // the user is being asked.
        let (credit, handled) = mpsc::sync_channel(READ_AHEAD);
        let events = self.events.clone();
        let reader = thread::Builder::new()
            .name("browser-read".into())
            .spawn(move || {
                let mut buffer = [0; 16384];
                loop {
                    match input.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(length) => {
                            if credit.send(()).is_err()
                                || events.send(Event::Data(buffer[..length].to_vec())).is_err()
                            {
                                return;
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = events.send(Event::Closed);
            });
        if reader.is_err() {
            return;
        }

        let mut framer = SocketFramer::default();
        let deadline = Instant::now() + key_exchange_limit();
        'serve: loop {
            let event = if lock(&self.connection).has_exchanged_keys() {
                received.recv().ok()
            } else {
                // Also for one that keeps talking without ever doing so.
                match deadline.checked_duration_since(Instant::now()) {
                    Some(left) => received.recv_timeout(left).ok(),
                    None => None,
                }
            };
            let Some(event) = event else {
                log::debug!("Dropping a browser connection that exchanged no keys");
                break;
            };
            match event {
                Event::Data(bytes) => {
                    let _ = handled.recv();
                    let messages = match framer.push(&bytes) {
                        Ok(messages) => messages,
                        Err(error) => {
                            log::warn!("Dropping a browser connection: {error}");
                            break;
                        }
                    };
                    for message in messages {
                        match self.handle(message) {
                            Some(reply) if send(&mut stream, reply.as_deref()) => {}
                            _ => break 'serve,
                        }
                    }
                }
                Event::Answer(number, verdict) => {
                    let Some(asked) = self.pairing.take_if(|asked| asked.number == number) else {
                        continue;
                    };
                    let reply = match verdict {
                        Verdict::Said(name) => host::finish(
                            &self.connection,
                            &self.frontend,
                            asked.safe,
                            asked.pairing,
                            name,
                        ),
                        // Needs no safe.
                        Verdict::NotNow => lock(&self.connection).refuse_for_now(asked.pairing),
                    };
                    if !send(&mut stream, reply.as_deref()) || reply.is_none() {
                        break;
                    }
                }
                Event::Signal(signal) => {
                    let message = lock(&self.connection).signal(&signal);
                    if !send(&mut stream, message.as_deref()) {
                        break;
                    }
                }
                Event::Closed => break,
            }
        }
        // Wakes the reader, and tells the client.
        let _ = stream.shutdown(std::net::Shutdown::Both);
        if let Some(asked) = self.pairing.take() {
            self.frontend.withdraw_pairing(asked.number);
        }
    }

    /// `None` to close the connection; `Some(None)` if the reply comes later.
    fn handle(&mut self, message: Vec<u8>) -> Option<Option<Vec<u8>>> {
        match host::start(&self.connection, &self.frontend, message)? {
            (Handled::Reply(reply), _) => reply.map(Some),
            // There is no pairing without a safe.
            (Handled::AskPairing(_), None) => None,
            (Handled::AskPairing(pairing), Some(safe)) => {
                let request: PairingRequest = pairing.request().clone();
                let number = host::question_number();
                let events = self.events.clone();
                let answer = Answer(Some(Box::new(move |verdict| {
                    let _ = events.send(Event::Answer(number, verdict));
                })));
                // The connection has one question at a time, so none is open here.
                self.pairing = Some(Question {
                    number,
                    safe: safe.clone(),
                    pairing,
                });
                self.frontend.ask_pairing(number, &safe, request, answer);
                Some(None)
            }
        }
    }
}

/// False if the client is to be dropped.
fn send(stream: &mut UnixStream, message: Option<&[u8]>) -> bool {
    let Some(message) = message else {
        return true;
    };
    match stream.write_all(message) {
        Ok(()) => true,
        Err(error) => {
            log::debug!("Dropping a browser connection that does not read: {error}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_only_its_own_user() {
        // SAFETY: getuid cannot fail.
        let own = unsafe { libc::getuid() };
        let (one, _other) = UnixStream::pair().unwrap();
        assert_eq!(peer(&one), Some(own));
        assert!(may_connect(peer(&one)));
        assert!(!may_connect(None));
        assert!(!may_connect(Some(own + 1)));
        assert!(!may_connect(Some(0)) || own == 0);
    }

    #[test]
    fn takes_only_a_socket_of_its_own_that_nobody_answers_on() {
        let base = std::env::temp_dir().join(format!("cipher-socket-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let path = base.join("dir").join(SOCKET_NAME);
        prepare(&path).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        assert_eq!(prepare(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(listener);
        assert!(path.exists(), "left behind, as by a crash");
        prepare(&path).unwrap();
        assert!(!path.exists());
        fs::write(&path, b"a file").unwrap();
        assert!(prepare(&path).is_err());
        assert!(path.exists());
        // Someone else's to swap, so refused though all is well behind it.
        fs::remove_file(&path).unwrap();
        prepare(&path).unwrap();
        std::os::unix::fs::symlink(base.join("dir"), base.join("link")).unwrap();
        assert!(prepare(&base.join("link").join(SOCKET_NAME)).is_err());
        fs::remove_dir_all(&base).unwrap();
    }
}
