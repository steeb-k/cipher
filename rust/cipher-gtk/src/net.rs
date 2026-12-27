// SPDX-License-Identifier: GPL-3.0-only
//! The only network requests Cipher makes: a site's icon, asked from the site,
//! and the breach ranges of Have I Been Pwned. The core says what to ask and
//! makes of the answers (`IconFetcher`, `BreachSource`); here are the requests,
//! with `ureq`: blocking, so never on the main loop, with no cookies, a time
//! limit, a size limit and nothing about the safe but the host that is asked.
//!
//! A test session reaches this machine and nothing else.

use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use cipher_core::{is_local_host, site_page, BreachSource, Fetched, IconFetcher, BREACH_RANGE_URL};
use ureq::config::Config;
use ureq::http::Uri;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use url::Url;

/// As the Python application, since some sites turn a bare client away.
const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) Cipher";
/// For one request, from resolving the name to the last byte.
const TIMEOUT: Duration = Duration::from_secs(10);
/// For all the requests for one icon together.
const ICON_DEADLINE: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 5;
/// A range with its padding is some tens of kilobytes.
const MAX_RANGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct Overrides {
    breach_url: Option<String>,
    timeout: Option<Duration>,
}

static OVERRIDES: Mutex<Option<Overrides>> = Mutex::new(None);

fn overrides<T>(with: impl FnOnce(&mut Overrides) -> T) -> T {
    let mut guard = OVERRIDES.lock().unwrap_or_else(PoisonError::into_inner);
    with(guard.get_or_insert_with(Overrides::default))
}

/// For tests, which run their own range service.
pub fn set_breach_url(url: Option<String>) {
    overrides(|o| o.breach_url = url);
}

/// For tests of servers that do not answer.
pub fn set_timeout(timeout: Option<Duration>) {
    overrides(|o| o.timeout = timeout);
}

/// Why nothing was fetched.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("this address may not be asked")]
    Refused,
    #[error("{0}")]
    Request(#[from] Box<ureq::Error>),
    #[error("{0}")]
    Read(#[from] std::io::Error),
    #[error("the server answered {0}")]
    Status(u16),
    #[error("the answer is too long")]
    TooLong,
}

fn this_machine(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Which addresses a host may turn out to have.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reach {
    Any,
    NotThisMachine,
    /// Neither this machine nor the local network.
    Public,
}

impl Reach {
    fn allows(self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::NotThisMachine => !is_this_machine(ip),
            Self::Public => is_public(ip),
        }
    }

    /// By the spelling of the address, for what is not resolved here.
    fn allows_host(self, url: &Url) -> bool {
        match url.host() {
            Some(url::Host::Ipv4(ip)) => self.allows(ip.into()),
            Some(url::Host::Ipv6(ip)) => self.allows(ip.into()),
            Some(url::Host::Domain(name)) => {
                let name = name.trim_end_matches('.');
                match self {
                    Self::Any => true,
                    Self::NotThisMachine => name != "localhost" && !name.ends_with(".localhost"),
                    // A name without a dot is only known next door.
                    Self::Public => !is_local_host(url) && name.contains('.'),
                }
            }
            None => false,
        }
    }
}

fn is_this_machine(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    // Linux takes 0.0.0.0 and :: for this machine.
    ip.is_loopback() || ip.is_unspecified()
}

fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a >= 224
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_documentation()
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let embedded = |high: u16, low: u16| {
                let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
                is_public(IpAddr::from([a, b, c, d]))
            };
            match s {
                // NAT64 and 6to4 lead to an IPv4 address.
                [0x64, 0xff9b, 0, 0, 0, 0, high, low] => embedded(high, low),
                [0x2002, high, low, ..] => embedded(high, low),
                [0x2001, 0xdb8, ..] => false,
                _ => s[0] & 0xe000 == 0x2000,
            }
        }
    }
}

/// Resolves names as usual and refuses those that lead where the request may
/// not go, so that a name of a public site cannot stand for the router. The
/// connection is made to the addresses that were looked at.
#[derive(Debug)]
struct Guard {
    host: String,
    reach: Reach,
    resolver: DefaultResolver,
}

impl Resolver for Guard {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = self.resolver.resolve(uri, config, timeout)?;
        // Another name can only be that of the proxy, which the user chose.
        let ours = config.proxy().is_none() || uri.host() == Some(self.host.as_str());
        if ours && !found.iter().all(|found| self.reach.allows(found.ip())) {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(found)
    }
}

/// One `GET`, without following anything.
fn request(
    url: &Url,
    reach: Reach,
    padding: bool,
    deadline: Option<Instant>,
) -> Result<ureq::http::Response<ureq::Body>, NetError> {
    if std::env::var_os("CIPHER_HEADLESS").is_some() && !this_machine(url) {
        return Err(NetError::Refused);
    }
    let mut timeout = overrides(|o| o.timeout).unwrap_or(TIMEOUT);
    if let Some(deadline) = deadline {
        timeout = timeout.min(deadline.saturating_duration_since(Instant::now()));
        if timeout.is_zero() {
            return Err(NetError::Refused);
        }
    }
    let mut config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .user_agent(USER_AGENT)
        .tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        );
    // Not through a proxy to what is next door.
    if is_local_host(url) {
        config = config.proxy(None);
    }
    let guard = Guard {
        host: url.host_str().unwrap_or_default().to_owned(),
        reach,
        resolver: DefaultResolver::default(),
    };
    let agent = ureq::Agent::with_parts(config.build(), DefaultConnector::default(), guard);
    let mut request = agent.get(url.as_str());
    if padding {
        request = request.header("Add-Padding", "true");
    }
    request
        .call()
        .map_err(|err| NetError::Request(Box::new(err)))
}

/// The requests for one icon.
pub struct IconRequests {
    /// The page that the entry's own address stands for.
    site: Option<Url>,
    deadline: Instant,
    cancel: Arc<AtomicBool>,
}

impl IconRequests {
    pub fn new(entry_url: &str, cancel: Arc<AtomicBool>) -> Self {
        Self {
            site: site_page(entry_url).and_then(|page| Url::parse(&page).ok()),
            deadline: Instant::now() + ICON_DEADLINE,
            cancel,
        }
    }

    /// Where a request for this entry may go. The entry's own host is the
    /// user's choice, wherever it is. Any other is named by a page or a
    /// redirect: a site of the internet may not send us to this machine or the
    /// local network, and a device there may not send us to this machine.
    fn reach(&self, url: &Url) -> Reach {
        let Some(site) = &self.site else {
            return Reach::Public;
        };
        let loopback = match site.host() {
            Some(url::Host::Ipv4(ip)) => is_this_machine(ip.into()),
            Some(url::Host::Ipv6(ip)) => is_this_machine(ip.into()),
            _ => !Reach::NotThisMachine.allows_host(site),
        };
        if site.host() == url.host() || loopback {
            Reach::Any
        } else if is_local_host(site) {
            Reach::NotThisMachine
        } else {
            Reach::Public
        }
    }

    /// `https`, and `http` only to the local network for an entry that says
    /// so. A user name or password is never sent.
    fn allowed(&self, url: &Url) -> bool {
        let plain = self.site.as_ref().is_some_and(|s| s.scheme() == "http");
        let scheme = match url.scheme() {
            "https" => true,
            "http" => plain && is_local_host(url),
            _ => false,
        };
        scheme
            && url.username().is_empty()
            && url.password().is_none()
            && self.reach(url).allows_host(url)
    }

    fn follow(&self, url: &str, limit: usize) -> Result<Fetched, NetError> {
        let mut url = Url::parse(url).map_err(|_| NetError::Refused)?;
        for _ in 0..=MAX_REDIRECTS {
            if self.cancel.load(Ordering::SeqCst) || !self.allowed(&url) {
                return Err(NetError::Refused);
            }
            let mut response = request(&url, self.reach(&url), false, Some(self.deadline))?;
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                url = response
                    .headers()
                    .get("location")
                    .and_then(|to| to.to_str().ok())
                    .and_then(|to| url.join(to).ok())
                    .ok_or(NetError::Status(status))?;
                continue;
            }
            // Cut off at the limit; a longer icon then does not decode.
            let mut body = Vec::new();
            response
                .body_mut()
                .as_reader()
                .take(limit as u64)
                .read_to_end(&mut body)?;
            return Ok(Fetched {
                url: url.into(),
                status,
                body,
            });
        }
        Err(NetError::Refused)
    }
}

impl IconFetcher for IconRequests {
    fn get(&mut self, url: &str, limit: usize) -> Option<Fetched> {
        // The address can hold what is private, so only the host is logged.
        let host = || {
            Url::parse(url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .unwrap_or_default()
        };
        self.follow(url, limit)
            .map_err(|err| log::debug!("No answer from {}: {}", host(), kind(&err)))
            .ok()
    }
}

/// What went wrong, without the address that `ureq` puts into its messages.
pub(crate) fn kind(error: &NetError) -> String {
    match error {
        NetError::Request(err) => match err.as_ref() {
            ureq::Error::Timeout(_) => "timed out".into(),
            ureq::Error::Io(err) => err.kind().to_string(),
            ureq::Error::HostNotFound => "host not found".into(),
            ureq::Error::ConnectionFailed => "connection failed".into(),
            _ => "the request failed".into(),
        },
        other => other.to_string(),
    }
}

/// The range service of Have I Been Pwned.
pub struct BreachRanges {
    cancel: Arc<AtomicBool>,
}

impl BreachRanges {
    pub fn new(cancel: Arc<AtomicBool>) -> Self {
        Self { cancel }
    }
}

impl BreachSource for BreachRanges {
    type Error = NetError;

    fn range(&mut self, prefix: &str) -> Result<String, NetError> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(NetError::Refused);
        }
        let base = overrides(|o| o.breach_url.clone()).unwrap_or_else(|| BREACH_RANGE_URL.into());
        let url = Url::parse(&format!("{base}{prefix}")).map_err(|_| NetError::Refused)?;
        if url.scheme() != "https" && !this_machine(&url) {
            return Err(NetError::Refused);
        }
        // With padding, so that the size of the answer says nothing.
        let mut response = request(&url, Reach::Any, true, None)?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(NetError::Status(status));
        }
        let mut body = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(MAX_RANGE_BYTES as u64 + 1)
            .read_to_end(&mut body)?;
        // Cut off it would say that passwords were never seen.
        if body.len() > MAX_RANGE_BYTES {
            return Err(NetError::TooLong);
        }
        let range = String::from_utf8_lossy(&body).into_owned();
        // No range is empty, and an empty one would clear every password.
        if range.trim().is_empty() {
            return Err(NetError::Status(status));
        }
        Ok(range)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(entry: &str, url: &str) -> bool {
        IconRequests::new(entry, Arc::default()).allowed(&Url::parse(url).unwrap())
    }

    #[test]
    fn only_https_and_local_addresses_that_asked_for_http() {
        assert!(allowed("example.com", "https://example.com/favicon.ico"));
        assert!(allowed("http://example.com", "https://example.com/"));
        assert!(!allowed("http://example.com", "http://example.com/"));
        // A site may not send us on to plain http, nor into the home network.
        assert!(!allowed("https://example.com", "http://192.168.1.1/"));
        assert!(allowed(
            "http://192.168.1.1/admin",
            "http://192.168.1.1/a.png"
        ));
        assert!(!allowed("https://192.168.1.1", "http://192.168.1.1/a.png"));
        assert!(!allowed("http://192.168.1.1", "http://example.com/"));
        assert!(!allowed("example.com", "file:///etc/passwd"));
        assert!(!allowed("example.com", "ftp://example.com/"));
        assert!(!allowed("example.com", "https://me:secret@example.com/"));
    }

    /// What a page or a redirect of a public site names may not be next door,
    /// over `https` either, however it is spelled.
    #[test]
    fn a_site_cannot_send_us_into_the_local_network() {
        for host in [
            "localhost",
            "app.localhost",
            "router",
            "nas.local",
            "127.0.0.1",
            "2130706433",
            "0x7f.1",
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "[::]",
            "[::1]",
            "[::ffff:192.168.1.1]",
            "[fd00::1]",
            "[fe80::1]",
            "[64:ff9b::c0a8:101]",
            "[2002:c0a8:101::1]",
        ] {
            for entry in ["example.com", "http://example.com", "https://8.8.8.8"] {
                assert!(!allowed(entry, &format!("https://{host}/")), "{host}");
                assert!(!allowed(entry, &format!("http://{host}/")), "{host}");
            }
        }
        assert!(allowed("example.com", "https://cdn.example.net/i.png"));
        assert!(allowed("example.com", "https://1.1.1.1/i.png"));
        assert!(allowed("example.com", "https://[2606:4700::1111]/i.png"));
        // The entry's own host is what the user wrote.
        assert!(allowed("https://router", "https://router/i.png"));
        assert!(allowed("https://10.0.0.1:8443", "https://10.0.0.1/i.png"));
        // A device of the network can name others, but not this machine.
        assert!(allowed("http://nas.local", "http://192.168.1.5:5000/"));
        assert!(!allowed("http://nas.local", "http://127.0.0.1:631/"));
        assert!(!allowed("http://nas.local", "http://localhost:631/"));
        assert!(!allowed("http://192.168.1.1", "https://[::1]/"));
        assert!(allowed("http://localhost:3000", "http://127.0.0.1:3001/"));
    }

    /// The same for a name that looks public and is not. "localhost" is the one
    /// name that resolves everywhere.
    #[test]
    fn a_name_that_leads_next_door_is_refused() {
        let resolve = |host: &str, reach, proxy: Option<&str>| {
            let proxy = proxy.map(|proxy| ureq::Proxy::new(proxy).unwrap());
            let config = ureq::Agent::config_builder().proxy(proxy).build();
            let guard = Guard {
                host: host.into(),
                reach,
                resolver: DefaultResolver::default(),
            };
            let timeout = NextTimeout {
                after: Duration::from_secs(5).into(),
                reason: ureq::Timeout::Resolve,
                ..NextTimeout::default()
            };
            let uri = Uri::from_static("https://localhost/");
            guard.resolve(&uri, &config, timeout).is_ok()
        };
        assert!(resolve("localhost", Reach::Any, None));
        assert!(!resolve("localhost", Reach::Public, None));
        assert!(!resolve("localhost", Reach::NotThisMachine, None));
        assert!(!resolve("elsewhere", Reach::Public, None));
        // The proxy on the way to the host that is asked may be next door.
        let proxy = Some("http://localhost:3128");
        assert!(resolve("example.com", Reach::Public, proxy));
        assert!(!resolve("localhost", Reach::Public, proxy));
    }

    /// Without the feature for it `ureq` passes a SOCKS proxy of the environment
    /// by, with no more than a line in the log, and panics at one it was given.
    #[test]
    fn a_socks_proxy_is_not_passed_by() {
        let proxy = ureq::Proxy::new("socks5://127.0.0.1:1").unwrap();
        let config = ureq::Agent::config_builder().proxy(Some(proxy)).build();
        let answer = ureq::Agent::from(config).get("http://127.0.0.1:2/").call();
        assert!(answer.is_err());
    }

    #[test]
    fn what_goes_wrong_is_said_without_the_address() {
        let url = "https://example.com/private-path";
        let error = NetError::Request(Box::new(ureq::Error::BadUri(url.into())));
        assert!(!kind(&error).contains("private"));
    }
}
