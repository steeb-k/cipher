# cipher-gtk

Cipher's GTK application in Rust, on the existing templates (`data/gtk/*.ui`),
which are loaded unmodified with gtk4-rs and libadwaita-rs.

Safes are created, unlocked, browsed, edited, saved, locked and kept in step
with changes made elsewhere through `cipher-core`. Hardware keys, the tray and
the browser integration are not ported yet; see "Not ported".

## Build, run, test

```sh
cd rust
cargo build -p cipher-gtk
target/debug/cipher-gtk [--debug] [SAFE.kdbx...]
cargo test -p cipher-gtk
```

Building needs the GTK 4, libadwaita and GtkSourceView 5 development files,
`glib-compile-resources`, `glib-compile-schemas`, `msgfmt` and `xmllint`. Tests
also need `sway`, `dbus-run-session`, `python3` and the `en_US.UTF-8` locale.

The build compiles the GSettings schema and the translations of `po/` into its
output directory, and the binary uses them from there while they exist. Running
it in your session therefore reads and writes your real settings under
`io.github.steeb_k.Cipher.Devel`.

| Build variable | Effect |
| --- | --- |
| `CIPHER_PROFILE=default` | The release ID and no devel style, as Meson's `profile`. The default here is development. |
| `CIPHER_LOCALEDIR` | Where an installed build finds its translations. |

`cargo test` never touches the real desktop: `tests/shell.rs`,
`tests/safes.rs` and `tests/losses.rs` re-run themselves under `tests/headless.sh`, a private sway and
D-Bus session with a scratch home and in-memory settings. The same script runs
other things there:

```sh
cipher-gtk/tests/headless.sh target/debug/cipher-gtk --self-check
```

`tests/safes.rs` drives whole safes: create, unlock, edit, save, lock, merge,
conflicts, unwritable files and quitting. It takes a name filter. With
`CIPHER_SHOTS=DIR` it saves pictures of the main pages (needs `grim`), and with
`CIPHER_KEEP=DIR` some of the files it wrote, to check with another KeePass
implementation.

`tests/losses.rs` tries to lose something: edits that meet a save, a lock, a
merge, a quit or a panic, and keys that change in parts. Some of it needs a
variable and says "skipped" without:

| Variable | Test |
| --- | --- |
| `CIPHER_SAFES`, `CIPHER_KEEP` | One edit in every safe of a list, to compare with `kdbx-roundtrip --diff` |
| `CIPHER_FIXTURE`, `CIPHER_SHOTS` | Pictures of every page of one safe |
| `CIPHER_SMALL_DISK` | A disk that is full; a small tmpfs in `unshare -m` will do |
| `CIPHER_SLOW` | The real inactivity timer |

## What is ported

- **Application** (`application.py`): ID, flags, `--debug`, the `app.*` actions,
  all accelerators, single instance, opening files, start minimized, stop
  signals, the window groups.
- **Settings** (`config_manager.py`): a typed getter and setter for every key,
  and the key provider history, which lives in the `last-used-key-provider` key.
- **Translations**: the `secrets` domain, with Python's msgids.
- **Window** (`widgets/window.py`): the views, `win.*` actions, both file
  choosers, window size, toasts, banners, the About dialog, run in background,
  hide after unlock, closing and quitting, unsaved changes.
- **Recent files** and their menu on the header bars.
- **Unlock and create pages**: password, key file (choose, generate,
  remember), composite keys, every kind of unlock error.
- **Unlocked safe** (`unlocked_database.py`, `selection_manager.py`): group
  browser, sorting, search, selection mode, move, recycle bin and permanent
  delete, undo, new and provisional entries, duplicate, references, properties,
  auto-save, manual save, inactivity and screen-lock locking, outside changes,
  conflicts, recovery, save a copy, merge from file.
- **Entry and group pages**: every field, one-time passwords, attributes,
  attachments, icons, color, tags, expiry, notes window, history (view, copy,
  delete).
- **Safe settings**: name, description, default user, details, statistics,
  credential change, password audit.
- **Settings dialog**, including the icon color swatches.
- **Password and passphrase generators and strength**. `password_generator.rs`
  and `passphrase_generator.rs` have no GTK types and can move into the core.
  Strength uses `zxcvbn` 3.1.0, the crate inside the application's
  `zxcvbn-rs-py` 0.2.0; 324 recorded scores match.
  `tests/data/generate_strength_scores.py` records them again.

## The seam to the core

`src/safe/session.rs` has `SafeSession`, one per open safe. It owns a thread
that holds the `cipher_core::Session<FileStorage>`; key derivation, reading,
writing and merging happen there. The main loop sends it closures and gets each
answer once, as a future. It never holds a reference into the safe: views work
from `Snapshot` (plain data, without passwords) and fetch secrets when they show
or copy them.

- Properties `locked`, `dirty`, `busy` and `problem`, all with notify.
- Signal `changed` with the UUIDs added, changed and removed, and whether
  something came from the file.
- Signal `panicked` when a job panicked or the thread is gone. The thread
  survives a panic, because it holds the only copy of what is not saved, and a
  problem is shown until a save succeeds.
- `edit(closure)` makes the safe dirty at once.
- A new entry without anything entered is taken out for saves, merges and copies
  and put back afterward (`Worker::without_draft`).
- `change_credentials` takes what to keep, remove or set of each part of the key.
- `discard_on_exit` means what is unsaved is never written. A write that is
  already under way is not interrupted.

`UnlockedSafe` (`src/safe/mod.rs`) is what the window and the application ask of
an unlocked safe.

## Not ported

| Python | Where |
| --- | --- |
| Smart card and YubiKey providers (the modules exist, their rows are not shown) | `provider/` |
| Quick and fingerprint unlock | `unlock_database.rs` |
| Tray, autostart | `application.rs` |
| `sleep_lock.SleepLock` | `application.rs` |
| Browser socket server, proxy, host registration, passkeys | `application.rs` |
| Favicon downloads (the entry button and menu item are disabled) | `entry_page.rs` |
| Online password breach check (says it is not available) | `database_settings_dialog.rs` |
| Import, export, packaging | |

The settings for the tray, autostart, browser and suspend lock can be toggled
but have no effect yet. With run in background on, only starting Cipher again
brings a hidden window back.

## Differences from Python

Deliberate, where Python is wrong:

- The tray rows of the settings dialog are gray from the start while Cipher does
  not run in the background. In Python the row's action overrides the initial
  value of the `sensitive` binding, so they gray out only once that setting
  changes while the dialog is open.
- `AddListBox` removes the right rows when a model drops several at once. Python
  removes every other one.
- A passphrase never contains an empty word. Python's word list ends in a
  newline, so it can.
- Quitting closes every stacked dialog. Python stops after one, because
  `force_close()` returns `None`.
- A password score that arrives late does not replace a newer one.
- Quitting works after starting minimized. GTK ignores `close()` on a window that
  was never shown, so Python keeps running.
- Quitting while hidden keeps the window size. Python saves 0 by 0, and the next
  window opens as small as it can be. Such a saved size counts as the default.
- A new safe chosen on a location without a path shows a toast.
- No file is written for a new safe until a password was chosen. Python first
  writes the stock database, which anyone can open.
- An empty master password without a key file is refused in the safe settings.
- Changing the password keeps the key file, and choosing a key file keeps the
  password, unless the user says otherwise. Python replaces the whole key, so a
  new password silently drops the key file.
- Creating and unlocking wait for a key file that is still being read.
- A safe that has a key file and no password at all, which KeePassXC can make,
  opens with the password left empty.
- Copied text carries the hint that tells clipboard managers not to keep it.
- A page that is replaced after a merge keeps the focus, the cursor and what was
  typed meanwhile.
- Changes that were set aside on locking are announced, and so are ones that the
  password does not open.
- A safe is recognized as open, and as the target of a copy, through links too.
- Z-A sorting is descending.
- "Properties" and "References" of the entry menu are about the open entry, not
  the current group.
- Duplicating keeps protected attributes, attachments and the custom icon, and
  works whatever characters the title has.
- Attribute names may contain quotes. A copied attribute leaves the clipboard
  like any other secret.
- The warning before deleting for good also counts what is in a group inside
  the recycle bin.
- An attachment's name is reduced to its last component before it is used as a
  file name.
- A safe that is locked while it holds changes that could not be written says
  so, and quitting asks first.

Accepted:

- Copying to the clipboard, the word list and the passphrase are synchronous.
- The key provider history is written as compact JSON, without Python's spaces
  and `\u` escapes. Either program reads both.
- Unreadable history is logged and treated as empty; Python raises.
- Log lines use the Python format, but carry only this code's messages.

## What `--self-check` verifies

`build.rs` derives a table from the `.ui` files and from the Python classes that
bind them, so there is no hand-kept list of children, handlers or actions. For
each template the check then verifies:

- The Rust type has the GType name and parent that the template declares, every
  type that the XML names is registered, and every `<signal handler>` has a Rust
  callback. This runs for all templates before any is built, because GTK aborts
  instead of failing on these.
- Every `Gtk.Template.Child()` of the Python class is bound.
- Every template signal, emitted with placeholder arguments, reaches its handler.
  A handler shared by several widgets is proven reachable, not connected at every
  one of them.
- Every `install_action` name of the Python class is installed.
- The widget maps in a window.

It also verifies `style.css`, every icon name in the XML and in the Rust sources,
the behavior of the custom widgets, and that the main window is presented. Any
GLib warning, critical or error fails the run. The one warning labeled `canary`
is deliberate and proves that the capture works.

The table depends on `gsecrets/`. When a Python class is removed during the port,
`build.rs` needs another source for that file.

## Layout

The modules mirror `gsecrets/`: `src/*.rs` for the top-level files,
`src/widgets/` for `gsecrets/widgets/`, `src/provider/` for the key providers.
`src/registry.rs` lists the template types.

## Porting notes

- The templates use `swapped="no"` (or the default), so the template instance is
  the **last** handler argument. For a signal of the template root it is passed
  twice: as emitter and as last argument.
- A handler used by an object **outside** `<template>` (the popover in
  `expiration_date_row.ui`) is looked up in the same class.
- Templates instantiate each other, so a missing handler in `ExpirationDateRow`
  aborts while `EntryPage` is being built.
- A popover declared outside the template (`references_dialog.ui`) needs
  `set_parent` in `constructed` and `unparent` in `dispose`.
- Python calls `install_action` in `__init__`; in Rust it belongs in
  `class_init`.
- Handler argument types are checked only when the signal fires.
- `YubiKeyInfo.serial` and `.slot` are declared as strings in Python, but its
  getters return the integers, and the provider configuration saves them as JSON
  numbers. Rust declares `u32`, which matches what is saved.
- String properties default to `NULL` in the Rust parameter specification and to
  `""` in Python. The initial value is `""` in both.
- Add style classes with `add_css_class`. The `css_classes` builder property
  replaces the classes that GTK sets itself, such as `image-button`, and changes
  the size of the button.
- `GtkSourceView` needs `sourceview5::init()` and the type registered before the
  notes dialog is built.
- Popping up a popover before its window is on screen blocked inside the Wayland
  client library in the headless session.
- Presenting `PasswordGeneratorDialog` while another dialog is still closing can
  log a `gtk_widget_is_ancestor` critical. This is a bug in GTK (4.24.2), also
  reproducible from Python without any code of Cipher: `gtk_label_grab_focus`
  uses the previously focused widget after focus has moved away from it, which
  may have freed it. It needs a selectable label as the first focusable widget.
  The check uses a new window per widget, which avoids it.
- GTK ignores `close()` called from within `close-request`, so whatever
  `Window::save_and_close` waits for must close from an idle callback.
- An actionable widget takes its sensitivity from its action, overriding a
  `sensitive` binding. Disable the action instead.
- glib-rs does not wrap `g_unix_signal_add`; `application.rs` declares it.
- A response connected by its detail (`response::delete`) only runs when the
  signal is emitted with it.
- `AdwToastOverlay` shows one toast at a time, so tests read
  `Window::notifications`.
- There is no keyboard in the headless session, so no window is active unless a
  test runs `wtype`, which brings one for as long as it runs.
