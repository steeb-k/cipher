// SPDX-License-Identifier: GPL-3.0-only
//! Two sessions, other programs and a storage that fails, all driven by the
//! bytes of one input. After every step, each password that was said to be safe
//! has to be somewhere: in the file, in a copy, or in a session's memory.
//!
//! Shared by `tests/session_faults.rs` and the fuzz target `session`. Uses
//! nothing of the other tests' support, so that the two can check each other.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex};

use cipher_core::{
    CopyKind, Credentials, Digest, ExitOutcome, Kdf, KdfSeed, NewSafeOptions, OpenError,
    OuterCipher, ProblemKind, ReplaceError, Report, Safe, Session, Signature, Status, Storage,
};

type Words = BTreeSet<String>;

const PASSWORDS: [&str; 2] = ["p", "q"];

fn key(which: usize) -> Credentials {
    Credentials::password(PASSWORDS[which])
}

/// What goes wrong with the next operation on the storage.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Fault {
    #[default]
    None,
    /// The file cannot be read.
    Read,
    /// The file cannot be replaced.
    Replace,
    /// Neither the file nor a copy can be written.
    Full,
    /// Replaced, but maybe not for good.
    Unconfirmed,
    /// Another program writes before the last check.
    Before,
    /// After the last check.
    Window,
    /// The same, leaving half a file.
    WindowHalf,
    /// The same, with a new password.
    WindowPassword,
    /// Right after the file was replaced.
    After,
    /// The file is damaged right after it was replaced.
    Garbled,
}

const FAULTS: [Fault; 16] = [
    Fault::None,
    Fault::None,
    Fault::None,
    Fault::None,
    Fault::None,
    Fault::None,
    Fault::Read,
    Fault::Replace,
    Fault::Full,
    Fault::Unconfirmed,
    Fault::Before,
    Fault::Window,
    Fault::WindowHalf,
    Fault::WindowPassword,
    Fault::After,
    Fault::Garbled,
];

#[derive(Default)]
struct State {
    file: Option<Vec<u8>>,
    /// Counts the changes of the file. Its signature, unless that is coarse.
    version: u64,
    coarse: bool,
    copies: BTreeMap<String, Vec<u8>>,
    names: u64,
    words: u64,
    replaced: u64,
    fault: Fault,
    /// What other programs wrote.
    foreign: Words,
    /// What was in a file that was destroyed in this step. If it was nowhere
    /// else, nobody can be blamed.
    destroyed: Words,
    /// What was destroyed earlier and has only been in memory since, because no
    /// session has looked at the file. It goes with a process that is killed,
    /// and with a session that is locked when it only read the safe and the file
    /// has another password by then: see "Limits" in `docs/sync.md`.
    at_risk: Words,
}

impl State {
    fn put(&mut self, contents: Option<Vec<u8>>) {
        self.file = contents;
        self.version += 1;
    }

    fn word(&mut self) -> String {
        self.words += 1;
        format!("w{}", self.words)
    }

    fn new_copy(&mut self, kind: CopyKind, contents: Vec<u8>) -> String {
        self.names += 1;
        let name = format!("{kind:?} {}", self.names);
        self.copies.insert(name.clone(), contents);
        name
    }

    /// Another program reads the file, changes it and writes it.
    fn written_elsewhere(&mut self, password: Option<usize>) {
        let Some(mut safe) = self.file.as_deref().and_then(open_any) else {
            return;
        };
        let word = self.word();
        add(&mut safe, &word);
        if let Some(which) = password {
            safe.set_credentials(key(which)).unwrap();
        }
        let bytes = safe.serialize(KdfSeed::Rotate).unwrap();
        self.put(Some(bytes));
        self.foreign.insert(word);
    }

    /// Give up the file, and with it what is nowhere else.
    fn destroy(&mut self, contents: Option<Vec<u8>>) {
        let words = words_of(self.file.as_deref());
        self.destroyed.extend(words);
        self.put(contents);
    }
}

fn open_any(bytes: &[u8]) -> Option<Safe> {
    (0..PASSWORDS.len()).find_map(|which| Safe::open(bytes, key(which)).ok())
}

fn words_in(safe: &Safe) -> Words {
    safe.entries()
        .flat_map(|entry| {
            let mut all: Vec<String> = entry
                .history()
                .filter_map(|old| old.password().map(|p| p.to_string()))
                .collect();
            all.extend(entry.password().map(|p| p.to_string()));
            all
        })
        .collect()
}

fn words_of(bytes: Option<&[u8]>) -> Words {
    bytes
        .and_then(open_any)
        .map(|safe| words_in(&safe))
        .unwrap_or_default()
}

fn add(safe: &mut Safe, word: &str) {
    let root = safe.root_uuid().unwrap();
    safe.add_entry(root, "entry", "user", word).unwrap();
}

#[derive(Clone, Default)]
struct Memory(Arc<Mutex<State>>);

fn failure() -> io::Error {
    io::Error::new(io::ErrorKind::StorageFull, "injected")
}

impl Memory {
    fn with<T>(&self, act: impl FnOnce(&mut State) -> T) -> T {
        act(&mut self.0.lock().unwrap())
    }
}

impl Storage for Memory {
    fn read(&self) -> io::Result<Vec<u8>> {
        self.with(|state| {
            if state.fault == Fault::Read {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            state
                .file
                .clone()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        })
    }

    fn signature(&self) -> io::Result<Signature> {
        self.with(|state| {
            let version = if state.coarse { 0 } else { state.version };
            match state.file {
                Some(_) => Ok(Signature::new(version.to_le_bytes())),
                None => Err(io::ErrorKind::NotFound.into()),
            }
        })
    }

    fn replace(&self, contents: &[u8], expected: Option<&Digest>) -> Result<(), ReplaceError> {
        use sha2::Digest as _;
        self.with(|state| {
            let hash = |file: &Option<Vec<u8>>| -> Option<Digest> {
                file.as_ref()
                    .map(|bytes| sha2::Sha256::digest(bytes).into())
            };
            let fault = std::mem::take(&mut state.fault);
            match fault {
                Fault::Read | Fault::Replace | Fault::Full => {
                    state.fault = fault;
                    return Err(ReplaceError::Io(failure()));
                }
                Fault::Before => state.written_elsewhere(None),
                _ => {}
            }
            if hash(&state.file) != expected.copied() {
                return Err(ReplaceError::Changed);
            }
            match fault {
                Fault::Window => state.written_elsewhere(None),
                Fault::WindowPassword => state.written_elsewhere(Some(1)),
                Fault::WindowHalf => {
                    let half = state.file.as_ref().map(|f| f[..f.len() / 2].to_vec());
                    state.destroy(half);
                }
                _ => {}
            }
            let displaced = (hash(&state.file) != expected.copied())
                .then(|| state.file.take())
                .flatten();
            state.put(Some(contents.to_vec()));
            state.replaced += 1;
            if let Some(displaced) = displaced {
                let name = state.new_copy(CopyKind::Recovery, displaced);
                return Err(ReplaceError::Displaced(name));
            }
            match fault {
                Fault::Unconfirmed => return Err(ReplaceError::Unconfirmed(failure())),
                Fault::After => state.written_elsewhere(None),
                Fault::Garbled => state.destroy(Some(contents[..contents.len() / 2].to_vec())),
                _ => {}
            }
            Ok(())
        })
    }

    fn write_copy(
        &self,
        kind: CopyKind,
        contents: &[u8],
        replacing: Option<&str>,
    ) -> io::Result<String> {
        self.with(|state| {
            if state.fault == Fault::Full {
                return Err(failure());
            }
            Ok(match replacing {
                Some(name) => {
                    state.copies.insert(name.to_owned(), contents.to_vec());
                    name.to_owned()
                }
                None => state.new_copy(kind, contents.to_vec()),
            })
        })
    }

    fn copies(&self, kind: CopyKind) -> io::Result<Vec<String>> {
        let start = format!("{kind:?} ");
        self.with(|state| {
            let names = state.copies.keys().filter(|name| name.starts_with(&start));
            Ok(names.cloned().collect())
        })
    }

    fn read_copy(&self, name: &str) -> io::Result<Vec<u8>> {
        self.with(|state| {
            let copy = state.copies.get(name).cloned();
            copy.ok_or_else(|| io::ErrorKind::NotFound.into())
        })
    }

    fn remove_copy(&self, name: &str) -> io::Result<()> {
        self.with(|state| {
            let copy = state.copies.remove(name);
            copy.map(drop).ok_or_else(|| io::ErrorKind::NotFound.into())
        })
    }
}

struct User {
    session: Session<Memory>,
    /// Entered and not said to be safe yet.
    pending: Words,
    /// What a locked session had to keep in memory.
    held: Words,
    /// Whether this session has written the file.
    wrote: bool,
}

impl User {
    fn new(storage: &Memory) -> Self {
        Self {
            session: Session::new(storage.clone()),
            pending: Words::new(),
            held: Words::new(),
            wrote: false,
        }
    }

    fn memory(&self) -> Words {
        match self.session.safe() {
            Some(safe) => words_in(safe),
            None => self.held.clone(),
        }
    }

    fn unlock(&mut self) -> bool {
        if !self.session.is_locked() {
            return true;
        }
        if (0..PASSWORDS.len()).any(|which| self.session.unlock(key(which)).is_ok()) {
            self.wrote &= !self.held.is_empty();
            let memory = self.memory();
            assert!(self.held.is_subset(&memory), "a lock lost something");
            self.held.clear();
            return true;
        }
        false
    }
}

/// What was said to be safe is, unless a fault destroyed the file it was in.
fn check(state: &mut State, users: &[User], safe: &mut Words, forgotten: bool, step: &str) {
    let mut stored = words_of(state.file.as_deref());
    for copy in state.copies.values() {
        stored.extend(words_of(Some(copy)));
    }
    let mut found = stored.clone();
    for user in users {
        let memory = user.memory();
        let missing: Vec<_> = user.pending.difference(&memory).collect();
        assert!(missing.is_empty(), "{step}: memory lost {missing:?}");
        found.extend(memory);
    }
    let excused = |word: &String| {
        state.destroyed.contains(word) || (forgotten && state.at_risk.contains(word))
    };
    safe.retain(|word| found.contains(word) || !excused(word));
    let lost: Vec<_> = safe.difference(&found).collect();
    assert!(lost.is_empty(), "{step}: lost {lost:?}");
    let destroyed = std::mem::take(&mut state.destroyed);
    state.at_risk.extend(destroyed);
    state.at_risk.retain(|word| !stored.contains(word));
}

pub fn run(input: &[u8]) {
    let storage = Memory::default();
    let mut new = Safe::create(NewSafeOptions {
        kdf: Kdf::Aes { rounds: 1 },
        compressed: false,
        ..NewSafeOptions::default()
    })
    .unwrap()
    .unlock_with(key(0))
    .unwrap();
    new.set_history_limits(None, None);
    drop(Session::create(storage.clone(), new, false).unwrap());

    let mut users = [User::new(&storage), User::new(&storage)];
    let mut safe = Words::new();
    let mut old: Vec<Vec<u8>> = Vec::new();
    for (number, step) in input.as_chunks::<2>().0.iter().take(60).enumerate() {
        let [what, how] = [step[0], step[1]];
        let who = usize::from(what >> 7);
        let fault = FAULTS[usize::from(how % 16)];
        let action = what % 32;
        let name = format!("step {number}: user {who} action {action} {fault:?} {how}");
        let user = &mut users[who];
        let writes = matches!(action, 4..=8 | 11..=17);
        storage.with(|state| state.fault = if writes { fault } else { Fault::None });

        let replaced = storage.with(|state| state.replaced);
        let mut forgotten = action == 28;
        let mut report: Option<Report> = None;
        let mut set_aside = false;
        match action {
            // Other programs.
            20 => storage.with(|state| state.written_elsewhere(None)),
            21 => storage.with(|state| state.written_elsewhere(Some(usize::from(how & 1)))),
            22 => storage.with(|state| {
                let half = state.file.as_ref().map(|f| f[..f.len() / 2].to_vec());
                state.destroy(half);
            }),
            23 => storage.with(|state| state.destroy(None)),
            24 => old.extend(storage.with(|state| state.file.clone())),
            25 | 26 if !old.is_empty() => {
                let version = old[usize::from(how) % old.len()].clone();
                storage.with(|state| state.destroy(Some(version)));
            }
            27 => storage.with(|state| state.coarse = how & 1 == 0),
            // The process is killed.
            28 => users[who] = User::new(&storage),
            19 => {
                let locked = user.session.is_locked();
                let names = user.session.recovery_copies().unwrap();
                if locked && !names.is_empty() {
                    let name = &names[usize::from(how) % names.len()];
                    let _ = user.session.unlock_from_copy(name, key(0));
                }
            }
            _ if !user.unlock() => {}
            0..=3 | 29..=31 => {
                let word = storage.with(State::word);
                user.session
                    .edit(|safe| {
                        let entries: Vec<_> = safe.entries().filter_map(|e| e.uuid()).collect();
                        if how & 1 == 0 && !entries.is_empty() {
                            let id = entries[usize::from(how) % entries.len()];
                            safe.save_history(id).unwrap();
                            safe.set_password(id, &word).unwrap();
                        } else {
                            add(safe, &word);
                        }
                        if how > 250 {
                            safe.set_cipher(OuterCipher::Aes256);
                        }
                    })
                    .unwrap();
                user.pending.insert(word);
            }
            4..=8 => report = Some(user.session.save()),
            9 => report = Some(user.session.poll()),
            10 => report = Some(user.session.refresh()),
            11 => report = Some(user.session.overwrite()),
            12 => {
                let before = user.memory();
                let done = user.session.discard_local_changes();
                if !matches!(done.status, Status::Failed(_)) {
                    // Kept as a copy, which `check` looks at.
                    safe.append(&mut user.pending);
                    let copies = storage.with(|s| s.copies.values().cloned().collect::<Vec<_>>());
                    let mut kept = user.memory();
                    kept.extend(copies.iter().flat_map(|copy| words_of(Some(copy))));
                    assert!(before.is_subset(&kept), "{name}: given up and not kept");
                }
            }
            13 | 14 => {
                let before = user.memory();
                let outcome = user.session.lock();
                set_aside = matches!(outcome, Some(ExitOutcome::SetAside(_)));
                forgotten = !user.wrote
                    && matches!(
                        user.session.problem().map(|problem| &problem.kind),
                        Some(ProblemKind::Unreadable(OpenError::WrongCredentials))
                    );
                if user.session.is_dirty() {
                    user.held = before;
                } else {
                    // Forgotten, so it has to be somewhere.
                    set_aside = true;
                }
            }
            15 => {
                let outcome = user.session.save_before_exit();
                set_aside = matches!(outcome, Some(ExitOutcome::SetAside(_)));
            }
            16 | 17 => {
                let _ = user
                    .session
                    .change_credentials(key(usize::from(how >> 4 & 1)), None);
            }
            _ => {
                if let Ok(Report { status, .. }) =
                    user.session.reopen_with(key(usize::from(how & 1)))
                {
                    assert_ne!(status, Status::Locked);
                }
            }
        }
        storage.with(|state| state.fault = Fault::None);

        let user = &mut users[who];
        user.wrote |= action < 20 && storage.with(|state| state.replaced) != replaced;
        if let Some(Report {
            status: Status::Failed(problem),
            ..
        }) = &report
        {
            assert!(!user.session.is_locked());
            set_aside |= problem.recovery.is_some();
            assert_eq!(user.session.problem(), Some(problem), "{name}");
        }
        let locked = user.session.is_locked();
        if set_aside || (!locked && !user.session.is_dirty()) {
            safe.append(&mut user.pending);
        }
        if std::env::var_os("CIPHER_SESSION_TRACE").is_some() {
            let shown = |bytes: &Vec<u8>| words_of(Some(bytes));
            storage.with(|state| {
                eprintln!(
                    "{name}\n  report {report:?}\n  file {:?}",
                    state.file.as_ref().map(shown)
                );
                eprintln!(
                    "  copies {:?}",
                    state
                        .copies
                        .iter()
                        .map(|(n, c)| (n, shown(c)))
                        .collect::<Vec<_>>()
                );
            });
            for user in &users {
                let session = &user.session;
                eprintln!(
                    "  locked {} dirty {} memory {:?} pending {:?} problem {:?}",
                    session.is_locked(),
                    session.is_dirty(),
                    user.memory(),
                    user.pending,
                    session.problem().map(|problem| &problem.kind),
                );
            }
        }
        storage.with(|state| {
            safe.append(&mut state.foreign);
            check(state, &users, &mut safe, forgotten, &name);
        });
    }
}
