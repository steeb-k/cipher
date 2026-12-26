// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/passphrase_generator.py`. No GTK types: the caller supplies the
//! word list, `data/crypto/eff_large_wordlist.txt`.

use crate::password_generator::random_below;

/// `num_words` words of `word_list` joined by `separator`.
pub fn generate(word_list: &str, num_words: usize, separator: &str) -> String {
    // Python also picks the empty string after the last newline.
    let words: Vec<&str> = word_list.lines().filter(|word| !word.is_empty()).collect();
    if words.is_empty() {
        return String::new();
    }
    let chosen: Vec<&str> = (0..num_words)
        .map(|_| words[random_below(words.len())])
        .collect();
    chosen.join(separator)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = include_str!("../../../data/crypto/eff_large_wordlist.txt");

    #[test]
    fn words_come_from_the_list() {
        for count in [1, 3, 8, 99] {
            let passphrase = generate(LIST, count, " ");
            let words: Vec<&str> = passphrase.split(' ').collect();
            assert_eq!(words.len(), count);
            assert!(words.iter().all(|w| LIST.lines().any(|l| l == *w)));
        }
    }

    #[test]
    fn never_an_empty_word() {
        assert!((0..2000).all(|_| !generate("a\n", 1, "-").is_empty()));
    }

    #[test]
    fn empty_separator_and_list() {
        assert_eq!(generate("a\n", 3, ""), "aaa");
        assert_eq!(generate("", 3, "-"), "");
    }
}
