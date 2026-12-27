// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/favicon.py` and `icon_download.py`: fetching website icons off the
//! main loop, one or many.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use cipher_core::{fetch_icon, site_page};
use futures_channel::{mpsc, oneshot};

use crate::net::IconRequests;

/// Enough to hide one slow site behind the others, few enough that a safe with
/// hundreds of entries does not open hundreds of connections at once.
const WORKERS: usize = 4;

/// The icon of the site `url` points at, as PNG. Blocking.
pub fn fetch_blocking(url: &str, cancel: &Arc<AtomicBool>) -> Option<Vec<u8>> {
    fetch_icon(url, &mut IconRequests::new(url, cancel.clone()))
}

/// The same on a thread of its own.
pub fn fetch(url: String) -> oneshot::Receiver<Option<Vec<u8>>> {
    let (answer, result) = oneshot::channel();
    let spawned = thread::Builder::new()
        .name("favicon".into())
        .spawn(move || {
            let _ = answer.send(fetch_blocking(&url, &Arc::default()));
        });
    if let Err(err) = spawned {
        log::warn!("Could not fetch an icon: {err}");
    }
    result
}

/// Whether an entry whose address is now `url` is still to have the icon that
/// was fetched for `fetched`.
pub fn still_wanted(url: Option<&str>, fetched: &str) -> bool {
    let site = site_page(fetched);
    site.is_some() && url.and_then(site_page) == site
}

/// What one site gave the entries that name it.
pub struct SiteIcon<T> {
    /// One of the addresses that name the site.
    pub url: String,
    pub entries: Vec<T>,
    pub icon: Option<Vec<u8>>,
}

/// Fetch for many entries, each site once, a few at a time. The receiver ends
/// after the last site, or soon after `cancel` is set.
pub fn fetch_all<T: Send + 'static>(
    entries: Vec<(T, String)>,
    cancel: Arc<AtomicBool>,
) -> mpsc::UnboundedReceiver<SiteIcon<T>> {
    let mut sites: BTreeMap<String, (String, Vec<T>)> = BTreeMap::new();
    for (entry, url) in entries {
        // What is no web address is its own site, which has no icon.
        let site = site_page(&url).unwrap_or_else(|| url.clone());
        sites
            .entry(site)
            .or_insert_with(|| (url, Vec::new()))
            .1
            .push(entry);
    }
    let queue: VecDeque<_> = sites.into_values().collect();
    let workers = WORKERS.min(queue.len());
    let queue = Arc::new(Mutex::new(queue));
    let (results, received) = mpsc::unbounded();
    for _ in 0..workers {
        let (queue, results, cancel) = (queue.clone(), results.clone(), cancel.clone());
        let spawned = thread::Builder::new()
            .name("favicons".into())
            .spawn(move || {
                while !cancel.load(Ordering::SeqCst) {
                    let next = queue
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .pop_front();
                    let Some((url, entries)) = next else {
                        break;
                    };
                    let icon = fetch_blocking(&url, &cancel);
                    if results
                        .unbounded_send(SiteIcon { url, entries, icon })
                        .is_err()
                    {
                        break;
                    }
                }
            });
        if let Err(err) = spawned {
            log::warn!("Could not fetch icons: {err}");
        }
    }
    received
}
