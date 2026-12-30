# cipher-gtk

Cipher's GTK application in Rust, on the existing templates (`data/gtk/*.ui`),
which are loaded unmodified with gtk4-rs and libadwaita-rs.

Safes are created, unlocked, browsed, edited, saved, locked and kept in step
with changes made elsewhere through `cipher-core`, with key files, smart cards
and YubiKeys, and they serve the browser extension. Quick and fingerprint unlock,
the tray, starting at login, locking on suspend, website icons and the breach
check are there too; see "Not ported" for what is not.

## Build, run, test

```sh
cd rust
cargo build --workspace
target/debug/cipher-gtk [--debug] [SAFE.kdbx...]
cargo test --workspace
```

Building needs the GTK 4, libadwaita and GtkSourceView 5 development files,
`glib-compile-resources`, `glib-compile-schemas`, `msgfmt` and `xmllint`. Tests
also need `sway`, `wtype`, `dbus-run-session`, `python3` with `gi`, `openssl`
and the `en_US.UTF-8` locale, and one of them Node and a checkout of Cipher Bridge beside this
repository (or named by `CIPHER_BRIDGE_DIR`), without which it says "skipped".

The build compiles the GSettings schema and the translations of `po/` into its
output directory, and the binary uses them from there while they exist. Running
it in your session therefore reads and writes your real settings under
`io.github.steeb_k.Cipher.Devel`.

| Build variable | Effect |
| --- | --- |
| `CIPHER_PROFILE=default` | The release ID and no devel style, as Meson's `profile`. The default here is development. |
| `CIPHER_LOCALEDIR` | Where an installed build finds its translations. |
| `CIPHER_SCHEMA_DIR` | Where an installed build finds the compiled GSettings schema. |
| `PKCS11_LIB` | The smart card module, by default `/usr/lib/opensc-pkcs11.so`. The variable `CIPHER_PKCS11_LIB` overrides it at run time. |

`cargo test` never touches the real desktop: `tests/shell.rs`,
`tests/safes.rs`, `tests/losses.rs`, `tests/providers.rs`, `tests/browser.rs`,
`tests/desktop.rs`, `tests/network.rs`, `tests/firsthand.rs`, `tests/rekeyed.rs`
and `tests/takeover.rs` re-run themselves under `tests/headless.sh`, a private sway
and D-Bus session with a scratch home and in-memory settings. Its directory is
made under `TMPDIR`, which has to be short: the browser socket is in it, and the
path of a Unix socket cannot be longer than 107 bytes. The same script runs
other things there:

```sh
cipher-gtk/tests/headless.sh target/debug/cipher-gtk --self-check
```

`tests/safes.rs` drives whole safes: create, unlock, edit, save, lock, merge,
conflicts, unwritable files and quitting. It takes a name filter. With
`CIPHER_SHOTS=DIR` it saves pictures of the main pages (needs `grim`), and with
`CIPHER_KEEP=DIR` some of the files it wrote, to check with another KeePass
implementation.

`tests/rekeyed.rs` is about a safe whose file gets another password or key, or is
replaced by another safe, while it is open.

`tests/providers.rs` covers recovery copies at unlock and the hardware keys.
The YubiKey is the simulated one of `src/provider/sim.rs`; the smart card is the
PKCS#11 module in `../test-pkcs11`, with keys that `openssl` makes. In a test
session USB is never looked at. The `softhsm` test runs the same flows with a
real PKCS#11 module and says "skipped" unless `CIPHER_SOFTHSM` names
`libsofthsm2.so` and `CIPHER_SOFTHSM_UTIL` its `softhsm2-util`; it makes a token
of its own in the scratch directory. `tests/data/yubico_transcripts.json` is what
`python-yubico` exchanges with a simulated key, written by the script beside it.

`tests/browser.rs` covers the socket, the pairing question, the list of paired
browsers, the registration (into scratch directories only) and the extension's
own code talking to the application through `cipher-proxy`.

`tests/desktop.rs` covers quick and fingerprint unlock, suspend and screen lock,
the tray and starting at login. fprintd, logind, the screen savers, the status
notifier watcher and the background portal are played by
`tests/fakes/services.py` on the private bus. `headless.sh` makes that bus the
system bus too, and in a test session the application refuses any other
(`src/dbus.rs`), so the real services cannot be reached.

`tests/network.rs` covers website icons and the breach check against a server of
its own. In a test session requests to other than this machine are refused
(`src/net.rs`).

`tests/losses.rs` tries to lose something: edits that meet a save, a lock, a
merge, a quit or a panic, and keys that change in parts. Some of it needs a
variable and says "skipped" without:

| Variable | Test |
| --- | --- |
| `CIPHER_SAFES`, `CIPHER_KEEP` | One edit in every safe of a list, to compare with `kdbx-roundtrip --diff` |
| `CIPHER_FIXTURE`, `CIPHER_SHOTS` | Pictures of every page of one safe |
| `CIPHER_SMALL_DISK` | A disk that is full; a small tmpfs in `unshare -m` will do |
| `CIPHER_SLOW` | The real inactivity timer |

## Packaging

### Meson

```sh
meson setup BUILD --prefix=PREFIX -Drust=true [-Dprofile=development]
meson install -C BUILD
```

`-Drust=true` installs the Rust application instead of the Python one. `data/`
and `po/` are the same for both; `../meson.build` runs cargo (release,
`--locked`, and `--offline` with `-Dcargo_offline=true`) and sets `CIPHER_PROFILE`,
`CIPHER_SCHEMA_DIR`, `CIPHER_LOCALEDIR` and `PKCS11_LIB` for the prefix. It does
not need the Python modules.

Installed are `bin/cipher` (`cipher-gtk`), `bin/cipher-proxy` beside it, the
schema, translations, desktop file, metainfo, MIME type and icons. A development
build installs the icon with the hazard strip,
`data/icons/hicolor/scalable/apps/io.github.steeb_k.Cipher.Devel.svg`, which is
`cipher.svg` with a strip added; redo it when the artwork changes. There is no
D-Bus service file, as in Python. The browser manifests are written by the
application, not installed, and a development build writes none.

### Flatpak

| Manifest in `../../flatpak` | Builds |
| --- | --- |
| `io.github.steeb_k.Cipher.Devel.rust.json` | `io.github.steeb_k.Cipher.Devel`, a development build. That is also the ID of the Python development manifest, so installing one replaces the other. |
| `io.github.steeb_k.Cipher.rust.json` | `io.github.steeb_k.Cipher`, a release build with the plain icon. That is the ID of the released Python application: it takes over its settings and data. It replaces that application if both are installed for the user (`--user`) or both for the system, and from the same branch. A system-wide one stays beside one installed with `--user`, which `flatpak run` prefers; uninstalling the latter brings back the former. |

Both include `rust-module-pcsc-lite.json` and `rust-module-opensc.json`. Nothing
publishes the release manifest; CI only builds it.

```sh
flatpak install flathub org.gnome.Sdk//50 org.gnome.Platform//50 \
    org.freedesktop.Sdk.Extension.rust-stable//25.08
flatpak-builder --user --install --force-clean _build/flatpak \
    flatpak/io.github.steeb_k.Cipher.Devel.rust.json
```

The crates are vendored through `../../flatpak/rust-cargo-sources.json`. After a
change of `Cargo.lock`, run `tools/generate-cargo-sources.py`; CI checks it.

| Permission | What needs it |
| --- | --- |
| `--socket=wayland`, `--socket=fallback-x11`, `--share=ipc` | The window; `ipc` is for X11. |
| `--device=dri` | GPU rendering. Covered by `all`, listed as in the Python manifest. |
| `--device=all` | YubiKeys, which `provider/usb.rs` reaches through `/dev/bus/usb`. `--device=usb` shows the sandbox the same and nothing else, but needs Flatpak 1.16; to be narrowed once a key has been tried. |
| `--socket=pcsc` | Smart cards, through OpenSC and the host's `pcscd`. |
| `--share=network` | Website icons and the breach check. |
| `--system-talk-name=net.reactivated.Fprint` | Fingerprint unlock. |
| `--system-talk-name=org.freedesktop.login1` | Locking on suspend. |
| `--talk-name=org.gnome.ScreenSaver`, `--talk-name=org.freedesktop.ScreenSaver` | Locking with the screen where the desktop portal does not tell of it. Without these the sandbox drops the signals that `sleep.rs` listens for. |
| `--talk-name=org.kde.StatusNotifierWatcher` | The tray icon. |

The browser socket needs none: it is in `$XDG_RUNTIME_DIR/app/$FLATPAK_ID`,
which the host sees too. Start at login goes through the background portal, and
recovery copies are kept in the application's data directory
(`~/.var/app/ID/data/secrets/copies`), since the document portal gives access to
the safe's file only.

The release manifest has in addition the Python release manifest's seven
`--filesystem=...NativeMessagingHosts:create` entries, for registering with
browsers, and nothing else; a unit test in `src/browser/native_host.rs` holds it
to that. A development build never registers, so its manifest does not ask for
them.

What a release build writes there is what the Python application writes, byte
for byte (`tests/browser.rs` runs both): the manifest names a script beside it,
which runs `flatpak run --command=cipher-proxy io.github.steeb_k.Cipher`, and
`cipher-proxy` finds the socket in `$XDG_RUNTIME_DIR/app/io.github.steeb_k.Cipher`.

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

## Key providers

`src/provider/` has one row type per provider and `ProviderRows`, the three of a
page. `Key` keeps one part per provider, so that each can be kept, replaced or
removed, and they are joined in the order of `composition-key.md`: key file,
smart card signature, YubiKey response.

A YubiKey is held as its serial number and slot, not as an answer: when the safe
has another KDF seed (a copy, an outside change) it is asked again. A new seed
that comes from outside is taken up when the user saves, since the key may want
to be touched. Before a safe is first locked to a key, it is asked twice and the
answers compared. That finds an unsteady key and not one that is steadily wrong:
such a safe opens with this key and program, and not with a spare key.

A smart card signs twice before it locks a safe, and is refused if two of its
certificates have the chosen name. A module that does not answer is given up
after 30 seconds; the thread it holds is lost until the application ends. It runs
inside the application, so one that crashes takes the application with it. A PIN
is given to the card once each time it is typed, and never an empty one.
`src/provider/otp.rs` is the protocol of the OTP interface, tested against
frames recorded from `python-yubico`; `usb.rs` carries it over `nusb`. **The USB
part has never run against a device**: enumeration, claiming the interface
(which detaches the keyboard driver for the moment), the two control transfers,
handing the interface back, the product names, and the waiting for a touch.

## Browser integration

`src/browser/` surrounds `cipher_core::browser`:

- `server.rs`: the socket, `BrowserServer` in the runtime directory, mode 0600
  in a 0700 directory, clients of the same user only, one thread and one reading
  thread per client.
- `host.rs`: each request runs on the thread of the safe that is served
  (`SafeHandle`): the unlocked one whose window was used last, as in Python and
  KeePassXC. When that becomes another one, clients are told `database-unlocked`
  so that they look again. A pairing belongs to the safe it was asked about,
  whichever is served by the time of the answer. Nothing on the main loop is
  borrowed. No lock is held while the user is asked, and the client is answered
  meanwhile.
- `service.rs`: the setting, the pairing questions, the signals. If another
  instance is listening, the switch in the settings shows off and says why, and
  switching it tries again.
- `naming.rs`: the name a browser is paired under: what it says it is, the
  computer's host name and the date. A Flatpak shares the host's host name, so
  this needs no permission. The name is in the safe, so the computer's name goes
  wherever the safe is synced to, readable for whoever can open it.
- `native_host.rs`: the manifests. Development builds do not register, and
  neither does a build without `cipher-proxy` beside it. A build that starts
  with integration off leaves the manifests alone.

Any program of the user can ask to be paired, and a yes gives it every password
the safe has for a page. So the question (`service.rs`):

- comes one at a time, over the window of the safe it is about, and names that
  safe. The browser's name is one of a fixed list or not shown;
- has Cancel for Enter, Escape and closing. "Connect" is off for the first
  second, and again for a second whenever the window gets the focus, so that a
  key or click that was under way does not answer it;
- ends when the browser goes away, the safe is locked or its window closes.
  Those that wait for that safe end with it;
- is not asked for ten minutes after three in a row, within ten minutes, ended
  without a yes. A browser that goes away counts too, or reconnecting would get
  around it. The user is told, and again when a request is turned away, at most
  once in five seconds; the window is not brought forward for it. The browser is
  told that the refusal is only for now, without how long. Switching integration
  off and on forgives.

At most 32 clients are served. One that has not exchanged keys within 60 seconds
is dropped, so that idle connections do not keep browsers out. A program of the
same user that does exchange keys can still hold a place for as long as it likes.

The proxy is `../cipher-proxy`. A development build listens in
`$XDG_RUNTIME_DIR/io.github.steeb_k.Cipher.Devel`; point the proxy there with
`CIPHER_BROWSER_SOCKET`.

## Desktop integration

All D-Bus is GDBus through `gio`, which GTK already brings in: it runs on the
main loop, passes the file descriptor of the logind inhibitor and needs no
second async runtime.

- `fingerprint.rs`: fprintd. The reader is claimed only while an unlock page is
  in the active window, a password has opened that safe in this run and the
  screen is not locked. One task at a time brings claim and verification in line
  with that. Only a match and a no-match count as attempts, three of them after
  each lock, however often the page is shown. A match counts only while the page
  still asks for one when it arrives, and unlocks only if neither the machine
  nor its screen was locked in the quarter of a second that the page shows it.
- `sleep.rs`: `PrepareForSleep` of logind with a delay inhibitor, and
  `ActiveChanged` of the GNOME and freedesktop screen savers. The inhibitor is
  let go once the safes are written and fprintd has answered the release of the
  reader, and after four seconds in any case. A safe that is being unlocked when
  either happens is locked again as soon as it is open, and the password field
  is emptied.
- `tray.rs`: a `StatusNotifierItem` with a `dbusmenu`.
- `autostart.rs`: an entry in `$XDG_CONFIG_HOME/autostart`, or in a sandbox the
  background portal. Development builds write nothing outside a test session.

For quick and fingerprint unlock the composite key of a locked safe is kept in
memory, only while one of the two settings is on, and never written anywhere. It
belongs to the thread of that safe and is overwritten when it goes: when the
safe is opened, when another safe takes the window, when both settings are off,
when the file does not open with it anymore, and once the quick attempt and the
three fingers are used up. A safe opened without a password keeps none. When the
process ends it goes with the process, without being overwritten.
Switching the settings on while a safe is locked takes effect after its next
full unlock.

`net.rs` makes the only network requests, with `ureq` (blocking, rustls with the
platform's certificates, no cookie store, no async runtime). The core asks
through `IconFetcher` and `BreachSource`, so another front end can bring its own.
Of an entry's address only the host and the port are used, never its path, user
name or password. A page or a redirect of a site on the internet cannot make
Cipher ask this machine or the local network, by address or by a name that
resolves there; the resolver that checks this uses `ureq`'s `unversioned` API,
which may change in a minor release. Behind a proxy only the spelling of a host
can be checked. HTTP and SOCKS proxies of the environment are used, except for
the local network.

## Not ported

Passkeys, and publishing a release (see "Packaging"). The Python application has no import or export beyond
"Save a Copy" and "Merge from File", which are ported.

## Differences from Python

Deliberate, where Python is wrong:

- After a failed quick unlock attempt the key provider rows come back. Python
  leaves them hidden, so a key file or card that is not remembered cannot be
  chosen.
- The key for quick unlock is kept only while quick or fingerprint unlock is on.
  Python keeps it whenever a safe is locked.
- There is one quick unlock attempt per lock, also if the safe is chosen again.
- Starting fprintd on demand is allowed; it exits when it has nothing to do.
- A safe that was being unlocked when the machine suspended, or its screen was
  locked, stays locked.
- Hiding the window and showing it again gives no more fingerprint attempts.
  Python counts anew each time the page appears.
- Suspending waits until the fingerprint reader is really released.
- Locking with the screen also works outside a sandbox. Python relies on GTK,
  and GTK 4.24 hears of a screen lock only through the desktop portal.
- The tray item is registered again when the panel comes back, and "Show Window"
  shows every window.
- Quitting from the tray asks about unsaved changes in a window that is shown.
- The autostart entry quotes the path, so it works with spaces in it. A portal
  that refuses switches the setting off again. One that cannot be reached does so
  only when the user has just changed the setting, not at startup, where it may
  be late.
- A YubiKey that is not connected is said to be missing, not that the password
  is wrong.
- A browser integration that could not take the socket is not shown as on.
- A search leaves out the recycle bin and what is in it. When something there
  matches, a button below the results says how many and lists them, marked
  "Deleted", for that search only. Python lists them among the rest. This holds
  also when the search is started inside the bin.
- The password audit and the check for leaked passwords leave out the recycle
  bin, so a deleted entry does not make a password "reused". The statistics
  count what is in it apart.
- "Save Automatically", "Run in the Background" and "Browser Integration" are on
  by default (the schema is shared, so in Python too).
- The first save after unlocking, and of each day, keeps a backup of the file as
  it was, and the last one of an earlier day is kept as a daily backup. Safe
  Settings offers a copy of each, and so does the unlock page if the file is
  missing or damaged and nothing else was set aside.
- A window is only hidden while a tray host is there to bring it back with.
  Without one, closing quits, and the settings say so. Starting minimized waits
  ten seconds for a panel before it shows the window. If the tray goes away, a
  hidden window is shown again after the same ten seconds, and at once if running
  in the background is switched off.
- Opening a safe that is already open brings its window to the front, also from
  the command line, and also by another spelling of its path or by the path the
  document portal gives. Python says "Safe is already open" and leaves it there.
  A new window does not reopen a safe that another one has. If two windows
  unlock one safe at the same time, the second one gives way. Hard links count as
  one file until a save, which gives the saved name a file of its own.
- Errors that have an obvious next step have a button for it, and say what went
  wrong where it is known.
- A file to merge that the safe's password does not open is asked for its own
  password and key, and so is a safe that was given another password elsewhere
  while it was open.
- Merging a copy of the open safe says that it is one and how many entries
  changed.
- Deleting or moving the group that is shown, or one above it, goes up first.
  Python refuses with "Operation aborted". Pasting inside a group that was cut
  goes up too, moves nothing and keeps everything cut.
- A recent file without a path is left out of the menu.
- A recovery file of the Python application that was merged is renamed, not
  deleted. One under an earlier password is offered at unlock.
- Merging a file that is another safe asks first. Safes that the Python
  application made share one root group, so two of those are told apart by having
  nothing in common.
- Website icons over plain `http` are only fetched from the local network, for
  an entry whose URL says `http`. Downloading all icons leaves out the recycle
  bin.
- The breach check asks nothing until its button is pressed (Python asks the
  website whether it is there when the dialog opens), and a failure is shown
  instead of closing the application.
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
- Copied text carries the hint that tells clipboard managers not to keep it
  (`x-kde-passwordManagerHint`). GTK tells other programs only that the hint is
  there, not its value, which KDE's Klipper compares: it recorded every
  password. So on Wayland secrets are offered by `src/clipboard/wayland.rs`,
  and by GTK only where that is refused, and on X11.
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
- Deleting asks first whenever something goes for good: a selection, also when
  nothing else is in it, what is in a group inside the recycle bin, and a single
  entry or group by its own menu. Python asks only about a mix, and looks at the
  bin's own items.
- An attachment's name is reduced to its last component before it is used as a
  file name.
- A safe that is locked while it holds changes that could not be written says
  so, and quitting asks first.

- A safe whose file is missing or damaged can be opened from a recovery copy,
  and copies that the password does not open can be merged with theirs. The copy
  is written to the safe's file only when the user asks for it. A file that has
  come back by then is merged with, and one that is another safe or has another
  password is left alone.
- Copies set aside by the Python application for another safe at the same path
  are not merged.
- The smart card certificate a safe was opened with is chosen again. Python
  saves it and never reads it back.
- A safe that uses a smart card or a YubiKey keeps it through a credential
  change unless it is removed there.
- A YubiKey is not needed to save.
- A browser can be seen in the settings, renamed and revoked.
- Pairing a browser is one "Connect" button. Nobody names it. Requests that
  arrive together are asked about one after another.
- The password generator marks what it copies as secret and clears it later,
  also when no safe is open. So does copying or cutting by keyboard or menu from
  a password field that is shown, and from the generator's label. Text that is
  only selected is not marked: GTK puts it on the primary selection.
- The clipboard is cleared when its time is up, wherever the focus is, and on
  quitting. Python waits until the window is focused again, and the password is
  mostly needed elsewhere.
- A pairing question closes when its browser goes away, and a pairing is
  reported as made only once it is saved.
- Switching integration off disconnects every browser.
- The proxy ends when the application closes the connection. With Python's, the
  extension shows the state from before a restart until it asks again.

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
- GTK 4.22, which the GNOME 50 runtime has, takes a popover down again at once
  if there is no room for it beside its anchor. GTK 4.24 shows it.
- On a window narrower than 450 pixels an `AdwDialog` is a bottom sheet, which
  has a hidden button of its own. Emitting `clicked` there reopens a closed
  dialog, and closing that aborts in `adw-dialog-host.c`. No user can reach the
  button; code that walks through a dialog's widgets has to start at its child.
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
