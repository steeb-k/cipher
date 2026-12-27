// SPDX-License-Identifier: GPL-3.0-only
//! What is not ported yet and therefore is not offered. A setting whose
//! feature is missing is shown as off and cannot be switched, and what is
//! stored for it (shared with the Python application in a release build) is
//! left alone and not acted on.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::config_manager;

static BACKGROUND: AtomicBool = AtomicBool::new(false);

/// Running in the background needs the tray icon to come back from.
pub fn background() -> bool {
    BACKGROUND.load(Ordering::SeqCst)
}

/// For the tests of the window behavior that is ready for the tray.
pub fn set_background(available: bool) {
    BACKGROUND.store(available, Ordering::SeqCst);
}

/// The settings without their feature.
pub fn unavailable(key: &str) -> bool {
    match key {
        config_manager::AUTOSTART
        | config_manager::QUICK_UNLOCK
        | config_manager::FINGERPRINT_QUICK_UNLOCK
        | config_manager::LOCK_ON_SUSPEND => true,
        config_manager::RUN_IN_BACKGROUND
        | config_manager::START_MINIMIZED
        | config_manager::MINIMIZE_AFTER_UNLOCK => !background(),
        _ => false,
    }
}
