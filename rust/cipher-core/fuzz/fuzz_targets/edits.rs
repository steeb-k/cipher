// SPDX-License-Identifier: GPL-3.0-only
//! Random edits and merges on what opens, however odd it is. Nothing may
//! panic, what comes out has to be a file that can be opened and verified, and
//! merging the same safe again must change nothing.
//!
//! The first byte is the kind of file, as for `payload`. The second says how
//! many operations of four bytes follow, and the rest is the payload.
#![no_main]

mod container;

use cipher_core::xml::Element;
use cipher_core::{
    merge, Color, Credentials, Error, Kdf, KdfSeed, Limits, OuterCipher, Safe, Time, TimeField,
    Uuid,
};
use container::build;
use libfuzzer_sys::fuzz_target;

const WORDS: [&str; 8] = [
    "",
    "a",
    "\"'<&>",
    "Password",
    "\u{1}",
    " \r\n\t",
    "{REF:P@I:00000000000000000000000000000000}",
    "ü😀",
];

fn limits() -> Limits {
    Limits {
        max_payload: 4 << 20,
        ..Limits::default()
    }
}

fn credentials() -> Credentials {
    Credentials::password("p")
}

fn open(file: &[u8]) -> Result<Safe, Error> {
    Safe::open_with_limits(file, credentials(), limits())
}

fn check(safe: &mut Safe) {
    // Text that XML cannot hold is refused, and nothing else is.
    let unreadable = safe.unreadable_strings();
    match safe.serialize(KdfSeed::Keep) {
        Ok(file) => match safe.verify_written(&file, &credentials()) {
            Ok(()) => {}
            Err(_) if unreadable != 0 => {}
            Err(error) => panic!("written but refused: {error:?}"),
        },
        Err(Error::Unwritable) => {}
        Err(error) => panic!("cannot be written: {error:?}"),
    }
}

/// One operation. Errors are fine.
fn act(safe: &mut Safe, [what, first, second, value]: [u8; 4]) -> Result<(), Error> {
    let entries: Vec<Uuid> = safe.entries().filter_map(|e| e.uuid()).collect();
    let groups: Vec<Uuid> = safe.groups().filter_map(|g| g.uuid()).collect();
    let pick = |from: &[Uuid], by: u8| match from.len() {
        0 => Uuid::NIL,
        len => from[usize::from(by) % len],
    };
    let entry = pick(&entries, first);
    let group = pick(&groups, second);
    let any = if first & 128 == 0 {
        entry
    } else {
        pick(&groups, first)
    };
    let word = WORDS[usize::from(value) % WORDS.len()];
    let index = usize::from(value % 5);
    let time = Time::now().plus((i64::from(value) - 128) * 86400);
    match what % 40 {
        0 => drop(safe.set_name(any, word)?),
        1 => drop(safe.set_notes(any, word)?),
        2 => drop(safe.set_username(entry, word)?),
        3 => drop(safe.set_password(entry, word)?),
        4 => drop(safe.set_url(entry, word)?),
        5 => drop(safe.set_attribute(entry, word, word, second & 1 == 0)?),
        6 => drop(safe.remove_attribute(entry, word)?),
        7 => drop(safe.set_color(entry, Color::Blue)?),
        8 => safe.set_tags(entry, &[word.to_owned(), "tag".to_owned()])?,
        9 => drop(safe.set_otp_secret(entry, word)?),
        10 => drop(safe.set_otp(entry, word)?),
        11 => drop(safe.set_icon(any, value.into())?),
        12 => drop(safe.set_expires(any, value & 1 == 0)?),
        13 => safe.set_expiry_time(any, time)?,
        14 => drop(safe.set_custom_icon(any, &[value; 5], Some(word))?),
        15 => drop(safe.clear_custom_icon(any)?),
        16 | 17 => safe.add_attachment(entry, word, &[value % 4; 9])?,
        18 | 19 => safe.remove_attachment(entry, index)?,
        20 | 21 => safe.save_history(entry)?,
        22 => safe.delete_history(entry, index)?,
        23 => safe.restore_history(entry, index)?,
        24 => drop(safe.add_entry(group, word, word, word)?),
        25 => {
            let id = safe.add_provisional_entry(group)?;
            safe.discard(id)?;
        }
        26 => drop(safe.add_group(group, word, None, word)?),
        27 => drop(safe.duplicate_entry(entry, word)?),
        28 | 29 => drop(safe.move_to(any, group)?),
        30 => drop(safe.trash(any)?),
        31 | 32 => safe.delete(any)?,
        33 => safe.set_time(any, TimeField::Modified, time)?,
        34 => safe.set_time(any, TimeField::LocationChanged, time)?,
        35 => safe.set_history_limits(Some(u64::from(value % 4)), Some(u64::from(second) * 8)),
        36 => {
            safe.set_custom_data(word, word);
            safe.remove_custom_data(WORDS[usize::from(second) % WORDS.len()]);
            drop(safe.set_database_name(word));
            safe.remove_unreferenced_icons();
        }
        37 => {
            safe.set_cipher([OuterCipher::Aes256, OuterCipher::ChaCha20][usize::from(value & 1)]);
            safe.set_compressed(second & 1 == 0);
            safe.set_kdf(Kdf::Aes { rounds: 1 })?;
        }
        38 => safe.set_credentials(credentials())?,
        _ => safe.upgrade_to_kdbx4(Kdf::Aes { rounds: 1 })?,
    }
    Ok(())
}

/// Where two trees first differ.
fn difference(a: &Element, b: &Element) -> Option<String> {
    if a == b {
        return None;
    }
    let inside = a
        .elements()
        .zip(b.elements())
        .find_map(|(a, b)| difference(a, b));
    let count = |e: &Element| (e.elements().count(), e.text().map(|t| t.to_string()));
    let inside = inside.unwrap_or_else(|| format!(": {:?} and {:?}", count(a), count(b)));
    Some(format!("/{}{inside}", a.name))
}

fuzz_target!(|data: &[u8]| {
    let [kind, count, rest @ ..] = data else {
        return;
    };
    let count = usize::from(count % 32) * 4;
    if rest.len() < count {
        return;
    }
    let (operations, payload) = rest.split_at(count);
    let file = build(*kind, payload);
    let (Ok(mut ours), Ok(mut theirs)) = (open(&file), open(&file)) else {
        return;
    };
    for operation in operations.chunks_exact(4) {
        let operation: [u8; 4] = operation.try_into().unwrap();
        // The top bits say who acts, or that the two are merged.
        match operation[0] >> 6 {
            0 | 1 => drop(act(&mut ours, operation)),
            2 => drop(act(&mut theirs, operation)),
            _ => {
                if merge(&mut ours, &theirs).is_ok() {
                    std::mem::swap(&mut ours, &mut theirs);
                }
            }
        }
    }
    if merge(&mut ours, &theirs).is_ok() {
        let once = ours.document().clone();
        merge(&mut ours, &theirs).expect("merged once but not twice");
        if let Some(place) = difference(&once.root, &ours.document().root) {
            panic!("merging again changes something: {place}");
        }
    }
    check(&mut ours);
    check(&mut theirs);
});
