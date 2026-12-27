// SPDX-License-Identifier: GPL-3.0-only
//! Random passwords, with the application's generator settings.

use zeroize::Zeroizing;

use crate::Error;

const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const NUMBERS: &str = "0123456789";
const SYMBOLS: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const ATTEMPTS: usize = 10_000;
const MAX_LENGTH: usize = 4096;

/// The defaults are those of the application's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneratorSettings {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub symbols: bool,
}

impl Default for GeneratorSettings {
    fn default() -> Self {
        Self {
            length: 16,
            uppercase: true,
            lowercase: true,
            numbers: false,
            symbols: false,
        }
    }
}

/// A random index below `bound`, each as likely as the others.
fn below(bound: usize) -> Result<usize, Error> {
    let bound = u32::try_from(bound).map_err(|_| Error::Random)?;
    let limit = u32::MAX - u32::MAX % bound;
    loop {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
        let value = u32::from_le_bytes(bytes);
        if value < limit {
            return Ok((value % bound) as usize);
        }
    }
}

/// A password of the given length with at least one character of every chosen
/// kind, where the length allows that. With no kind chosen, all are.
pub fn generate_password(settings: &GeneratorSettings) -> Result<Zeroizing<String>, Error> {
    let chosen = [
        (settings.uppercase, UPPERCASE),
        (settings.lowercase, LOWERCASE),
        (settings.numbers, NUMBERS),
        (settings.symbols, SYMBOLS),
    ];
    let none = chosen.iter().all(|(on, _)| !on);
    let kinds: Vec<&str> = chosen
        .iter()
        .filter(|(on, _)| *on || none)
        .map(|(_, kind)| *kind)
        .collect();
    let alphabet: Vec<char> = kinds.iter().flat_map(|kind| kind.chars()).collect();
    let length = settings.length.min(MAX_LENGTH);
    // All are ASCII. Growing would leave pieces of it behind in memory.
    let mut password = Zeroizing::new(String::with_capacity(length));
    for _ in 0..ATTEMPTS {
        password.clear();
        for _ in 0..length {
            password.push(alphabet[below(alphabet.len())?]);
        }
        let complete = none
            || kinds
                .iter()
                .all(|kind| password.chars().any(|c| kind.contains(c)));
        // Too short to hold one of each: asking again cannot help.
        if complete || length < kinds.len() {
            break;
        }
    }
    Ok(password)
}
