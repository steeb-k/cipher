// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/password_generator.py`. No GTK types, so that it can move into the
//! core crate.

/// The requirements can be impossible to satisfy, such as four character
/// classes in one character, so the attempts are bounded.
const MAX_ATTEMPTS: usize = 10_000;

const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
/// Python's `string.punctuation`.
const PUNCTUATION: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// A uniformly random number below `n`, from the operating system.
///
/// # Panics
///
/// If `n` is zero, or the operating system has no randomness to give: there is
/// no safe way to go on.
pub(crate) fn random_below(n: usize) -> usize {
    assert!(n > 0, "empty range");
    let n = n as u64;
    // Values from the last, partial copy of the range would be biased.
    let limit = u64::MAX - u64::MAX % n;
    loop {
        let value = getrandom::u64().expect("no randomness from the operating system");
        if value < limit {
            return (value % n) as usize;
        }
    }
}

pub fn satisfies_requirements(
    password: &str,
    use_uppercase: bool,
    use_lowercase: bool,
    use_numbers: bool,
    use_symbols: bool,
) -> bool {
    (!use_uppercase || password.chars().any(char::is_uppercase))
        && (!use_lowercase || password.chars().any(char::is_lowercase))
        && (!use_numbers || password.chars().any(char::is_numeric))
        && (!use_symbols || password.chars().any(|c| !c.is_alphanumeric()))
}

/// A password of `length` characters with at least one of each requested class,
/// where that is possible. With no class requested, all of them are used.
pub fn generate(
    length: usize,
    use_uppercase: bool,
    use_lowercase: bool,
    use_numbers: bool,
    use_symbols: bool,
) -> String {
    let classes = [
        (use_uppercase, UPPERCASE),
        (use_lowercase, LOWERCASE),
        (use_numbers, DIGITS),
        (use_symbols, PUNCTUATION),
    ];
    let none = !classes.iter().any(|(wanted, _)| *wanted);
    let characters: Vec<char> = classes
        .iter()
        .filter(|(wanted, _)| *wanted || none)
        .flat_map(|(_, set)| set.chars())
        .collect();

    let mut password = String::new();
    for _ in 0..MAX_ATTEMPTS {
        password = (0..length)
            .map(|_| characters[random_below(characters.len())])
            .collect();
        if satisfies_requirements(
            &password,
            use_uppercase,
            use_lowercase,
            use_numbers,
            use_symbols,
        ) {
            break;
        }
    }
    password
}

/// Strength of a password between 0 and 4, higher being more secure.
pub fn strength(password: &str) -> u8 {
    if password.is_empty() {
        return 0;
    }
    u8::from(zxcvbn::zxcvbn(password, &[]).score())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `tests/test_password_generator.py`.
    #[test]
    fn requirements() {
        assert!(satisfies_requirements("A", true, false, false, false));
        assert!(satisfies_requirements("a", false, true, false, false));
        assert!(satisfies_requirements("1", false, false, true, false));
        assert!(satisfies_requirements("%", false, false, false, true));
        assert!(satisfies_requirements("%aA1", true, true, true, true));

        assert!(!satisfies_requirements("a1%", true, false, false, false));
        assert!(!satisfies_requirements("A1%", false, true, false, false));
        assert!(!satisfies_requirements("aA%", false, false, true, false));
        assert!(!satisfies_requirements("aA1", false, false, false, true));
    }

    #[test]
    fn every_combination_of_options() {
        for mask in 0..16u8 {
            let [upper, lower, numbers, symbols] = [0, 1, 2, 3].map(|bit| mask & (1 << bit) != 0);
            for _ in 0..50 {
                let password = generate(12, upper, lower, numbers, symbols);
                assert_eq!(password.chars().count(), 12);
                assert!(satisfies_requirements(
                    &password, upper, lower, numbers, symbols
                ));
                if mask != 0 {
                    assert!(password.chars().all(|c| {
                        (upper && c.is_ascii_uppercase())
                            || (lower && c.is_ascii_lowercase())
                            || (numbers && c.is_ascii_digit())
                            || (symbols && c.is_ascii_punctuation())
                    }));
                }
            }
        }
    }

    #[test]
    fn impossible_requirements_still_return() {
        assert_eq!(generate(1, true, true, true, true).len(), 1);
        assert_eq!(generate(0, true, false, false, false), "");
    }

    #[test]
    fn random_below_covers_the_range() {
        let mut seen = [false; 7];
        for _ in 0..1000 {
            seen[random_below(7)] = true;
        }
        assert!(seen.iter().all(|seen| *seen));
    }
}
