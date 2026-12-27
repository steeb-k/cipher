// SPDX-License-Identifier: GPL-3.0-only
//! Which entries are offered to which page. The rules are in `docs/browser.md`.

use std::net::IpAddr;

use url::{Host, Url};

struct Address {
    /// `None` if the entry names none.
    scheme: Option<String>,
    host: String,
    /// Only a port that is not the scheme's usual one.
    port: Option<u16>,
    is_ip: bool,
}

fn address(text: &str) -> Option<Address> {
    let text = text.trim();
    let text = text.strip_prefix("//").unwrap_or(text);
    let written = text.contains("://");
    let url = if written {
        Url::parse(text).ok()?
    } else {
        Url::parse(&format!("https://{text}")).ok()?
    };
    let (host, is_ip) = match url.host()? {
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            (domain, false)
        }
        Host::Ipv4(ip) => (ip.to_string(), true),
        Host::Ipv6(ip) => (ip.to_string(), true),
    };
    if host.is_empty() {
        return None;
    }
    Some(Address {
        scheme: written.then(|| url.scheme().to_owned()),
        host,
        port: url.port(),
        is_ip,
    })
}

/// Names and addresses that do not leave the machine or the local network,
/// where `https` is rare.
fn is_local(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => {
                ip.is_loopback()
                    || ip.segments()[0] & 0xfe00 == 0xfc00
                    || ip.segments()[0] & 0xffc0 == 0xfe80
            }
        };
    }
    !host.contains('.')
        || [".localhost", ".local", ".lan", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
}

/// Whether anybody can have a name below this one, such as `com`, `co.uk` or
/// `github.io`, so that what is below it is not its own.
fn is_public_suffix(host: &str) -> bool {
    psl::suffix_str(host).is_none_or(|suffix| suffix == host)
}

fn host_matches(entry: &Address, page: &Address) -> bool {
    if page.host == entry.host {
        return true;
    }
    if entry.is_ip || page.is_ip {
        return false;
    }
    // A subdomain of the entry's host, on a dot boundary.
    let below = page
        .host
        .strip_suffix(&entry.host)
        .is_some_and(|rest| rest.ends_with('.'));
    if below {
        return !is_public_suffix(&entry.host);
    }
    // `www.example.com` is the same site as `example.com`, but says nothing
    // about its other subdomains.
    entry.host.strip_prefix("www.") == Some(&page.host) && !is_public_suffix(&page.host)
}

/// Whether an entry with this URL is offered to a page at `page_url`.
pub fn url_matches(entry_url: &str, page_url: &str) -> bool {
    let (Some(entry), Some(page)) = (address(entry_url), address(page_url)) else {
        return false;
    };
    let Some(page_scheme) = page.scheme.as_deref() else {
        return false;
    };
    let web = matches!(page_scheme, "http" | "https");
    let scheme = match entry.scheme.as_deref() {
        Some("https") => page_scheme == "https",
        // Going from http to https only protects the password better.
        Some("http") => web,
        Some(other) => page_scheme == other,
        None => {
            page_scheme == "https"
                || (page_scheme == "http" && (is_local(&page.host) || entry.port == Some(80)))
        }
    };
    // An entry that names no port is for the host, whatever the port: who has
    // one port of a host has the others, or on plain http can pretend to.
    let port = entry.port.is_none_or(|port| {
        let usual = match page_scheme {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        };
        // `page.port` is `None` on the usual port of the page's own scheme.
        page.port.or(usual) == Some(port)
    });
    scheme && port && host_matches(&entry, &page)
}
