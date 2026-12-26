# Changelog

All notable changes to this project will be documented in this file.

## 0.9.2 - 2026-12-26
- Locking a safe no longer uses up the three fingerprint tries by itself.
  The unlock screen asked for the fingerprint reader twice as it appeared,
  the second request interrupted the first, and the reader reports an
  interrupted check the same way as a wrong finger. The screen said the
  maximum number of tries was reached before a finger had touched the reader
- A fingerprint accepted for another program, such as sudo or the screen
  lock, no longer unlocks the safe. The reader announces every result to
  every program, and Cipher went on listening after it had given the reader
  up. Only the result of a check Cipher itself started counts now
- The notice to unlock with the password goes away with the unlock screen
  instead of still showing when the window comes back and the fingerprint
  reader works again
- The fingerprint reader is left alone while the computer is going to sleep

## 0.9.1 - 2026-12-26
- A safe changed by another device no longer loses passwords. Cipher used to
  keep showing the copy it read when the safe was unlocked, and on the next
  save offered to write it over the file, which erased whatever the other
  device had added. Now a changed file is loaded as soon as it is noticed, on
  unlocking and on returning to the window, and when both sides changed the
  two are merged: an entry on one side only is kept, an entry changed on both
  keeps the later version and puts the other in its history, and deletions
  and moves carry over
- The same merge protects what a sync client sets aside. When the file is
  replaced by a version that lacks what was last saved here, as Nextcloud
  does when it makes a "conflicted copy", the missing entries are put back
- "Merge from File…" in the safe menu merges any other copy of the safe in,
  such as a conflicted copy
- Changes are saved about two seconds after they are made, where they used to
  wait up to thirty, and are saved when the application is told to stop, as
  it is when the session ends. Changes that cannot be written at that moment
  are set aside and merged back the next time the safe is unlocked
- The "Conflicts While Saving" dialog is gone. It appeared every thirty
  seconds even with nothing to save, piled up while the window was hidden,
  kept Quit from working, and offered overwriting as the way forward. When
  changes cannot be saved a banner says so, and a dialog is shown only on
  saving or quitting, once, with saving a copy as the suggested answer
- "Save a Copy…" in the safe menu writes the safe to another file, which is
  also the way out when its own file can no longer be written
- A change made while a save was being written is no longer marked as saved
  without having been
- Deleted and moved entries are recorded the way other KeePass applications
  expect, so that merging with their copy does not bring them back
- Cipher no longer forgets the last safe when its file cannot be found at
  startup, as with a synced folder or drive that is not ready yet. It opens
  on the unlock page, says the file is missing, and works once it is back
- Opening a new entry and leaving it empty no longer adds an entry to the safe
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
