# Changelog

All notable changes to this project will be documented in this file.

## 0.9.1 - 2026-12-26
- Register the native messaging host with the browser whenever browser
  integration is on, and remove it when it is turned off: Firefox, LibreWolf,
  Chromium, Chrome, Brave, Vivaldi and Edge. The Flatpak shipped neither
  `cipher-proxy` nor a way to register it, so Cipher Bridge could not connect
  to a Cipher installed from apps.kznjk.com without a checkout of this
  repository
- Chromium and its relatives no longer need the extension's ID filled in by
  hand: Cipher Bridge now has a fixed one
- The Flatpak can write to those browsers' native messaging host directories,
  which is where it registers, and creates them when they are missing

## 0.9.0 - 2026-12-25
- Show the custom icons a database carries, as KeePassXC and KeePass store
  them, instead of falling back to the built-in icon
- Download a website's icon for an entry from the entry page, fetched from
  the site itself and never from a third-party favicon service
- Fetch the icon for logins the browser extension saves when its
  "download favicon" option is on
- "Download Website Icons" in the safe menu fetches icons for every entry
  that has a URL and none yet, a few sites at a time
- Point project metadata, links and credits at Cipher's own repository. GNOME
  Secrets and its authors are credited in the about dialog as the project
  Cipher is based on
- Build each tagged release as a Flatpak for x86_64 and aarch64 on GitHub and
  attach it to the release, where kznjk-flatpak picks it up and publishes it
  to apps.kznjk.com. Secrets' GitLab CI configuration, which GitHub never
  ran, is removed

## 13.0.1 - 2026-05-26
- Fix app version in meson.build

## 13.0 - 2026-05-26
- Allow reopening entries in mobile mode
- Fix crash when disconnecting fingerprint reader
- Add confirmation dialog when deleting attachments
- Minor performance improvements
- Updated translations

## 12.2 - 2025-12-23
- Fix regression where OTPs codes were not loaded from 12.1

## 12.1 - 2025-12-13
- Load Entry properties lazily
- Load Entry widgets in an add_idle with low priority
- Updated translations

## 12.0 - 2025-09-13
Use newer widgets from libadwaita 1.8 and update to the GNOME 49 SDK.
- Various bug fixes
- Improve performance when sorting and filtering entries
- Add Audit feature
- Updated translations

## 11.1.1 - 2025-04-13
Fixup ci release job

## 11.1 - 2025-04-13
Declare on meson that we depend on pygobject 3.52.
- Updated translations

## 11.0 - 2025-04-05
Use newer widgets from libadwaita 1.7. and update to the GNOME 48 SDK.
- Show real database path
- Update to pykeepass 4.1.1.post1
- Add quick unlock setting
- Add fingerprint reader support
- Improve sidebar's width
- Various bug fixes
- Updated translations

## 10.4 - 2024-12-26
Minor release.
- Fix crash when closing a dialog when the db is locked
- Fix crash when using zxcvbn-rs 0.2
- Various bug fixes

## 10.3 - 2024-11-11
Minor release.
- Do not allow multiple preferences dialogs simultaneously
- Fix crash when deleting trash bin

## 10.2 - 2024-10-17
Minor release.
- Correctly select element after creating it
- Prevents data corruption when saving on certain virtual file systems
- Prevents a crash when deleting elements in trash

## 10.1 - 2024-09-21
Minor release.

- Fixes crash while searching

## 10.0 - 2024-09-20
Use newer widgets from libadwaita 1.6 and update to the GNOME 47 Sdk.
- Add tag support
- Migrate from zxcvbn to zxcvbn-rs
- Various bug fixes
- Updated translations
