// SPDX-License-Identifier: GPL-3.0-only
//! The name a browser is paired under, so that nobody has to think of one:
//! what it is, the computer it is on and the day. Two devices may still make
//! the same one; `cipher_core` adds what tells them apart.

use gettextrs::gettext;
use gtk::glib;

/// The longest name of a computer that is shown.
const MAX_COMPUTER: usize = 32;

/// The part of a host name to show, if it says anything. In a Flatpak it is
/// the host's too: the sandbox shares its host name. Only what a host name is
/// made of: the network may give one, and letters written from right to left
/// would turn the question around.
pub fn computer_name(host: &str) -> Option<String> {
    let label = host.split('.').next().unwrap_or_default();
    let name: String = label
        .chars()
        .filter(|&c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(MAX_COMPUTER)
        .collect();
    let name = name.trim_matches('-');
    (!name.is_empty() && !name.eq_ignore_ascii_case("localhost")).then(|| name.to_owned())
}

/// `browser` and `computer` hold no braces, so neither is taken for a
/// placeholder.
pub fn pairing_name(browser: Option<&str>, computer: Option<&str>, date: &str) -> String {
    let browser = browser.map_or_else(|| gettext("Browser"), str::to_owned);
    let pattern = match computer {
        // Translators: the name a browser is paired under, such as
        // "Firefox on my-laptop, 2026-12-29".
        Some(_) => gettext("{browser} on {computer}, {date}"),
        // Translators: the same, where the computer has no name.
        None => gettext("{browser}, {date}"),
    };
    pattern
        .replace("{date}", date)
        .replace("{computer}", computer.unwrap_or_default())
        .replace("{browser}", &browser)
}

/// The name for a browser that is paired now, on this computer.
pub fn name_for(browser: Option<&str>) -> String {
    let date = glib::DateTime::now_local()
        .and_then(|now| now.format("%Y-%m-%d"))
        .map(String::from)
        .unwrap_or_default();
    pairing_name(browser, computer_name(&glib::host_name()).as_deref(), &date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_where_and_when() {
        assert_eq!(
            pairing_name(Some("Firefox"), Some("steeb-laptop"), "2026-12-29"),
            "Firefox on steeb-laptop, 2026-12-29"
        );
        assert_eq!(
            pairing_name(None, None, "2026-12-29"),
            "Browser, 2026-12-29"
        );
    }

    #[test]
    fn takes_only_a_name_that_says_something() {
        for (host, shown) in [
            ("laptop.home.arpa", Some("laptop")),
            ("fedora", Some("fedora")),
            ("localhost", None),
            ("localhost.localdomain", None),
            ("", None),
            ("-", None),
            ("a\n{date} b", Some("adateb")),
            ("\u{202e}pot\u{200b}pal", Some("potpal")),
            ("\u{5de}\u{5d7}\u{5e9}\u{5d1}", None),
            ("caf\u{e9}", Some("caf")),
        ] {
            assert_eq!(computer_name(host).as_deref(), shown, "{host}");
        }
        assert_eq!(computer_name(&"x".repeat(80)).unwrap().len(), MAX_COMPUTER);
    }
}
