# cipher-gtk

Cipher's GTK application in Rust, on the existing templates (`data/gtk/*.ui`),
which are loaded unmodified with gtk4-rs and libadwaita-rs.

The **application shell** is ported: everything that does not need an open safe.
It does not open, unlock or write safes yet, apart from copying the stock
database for a new one.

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

`cargo test` never touches the real desktop: `tests/shell.rs` re-runs itself
under `tests/headless.sh`, a private sway and D-Bus session with a scratch home
and in-memory settings. The same script runs other things there:

```sh
cipher-gtk/tests/headless.sh target/debug/cipher-gtk --self-check
```

## What is ported

- **Application** (`application.py`): ID, flags, `--debug`, the `app.*` actions,
  all accelerators, single instance, opening files, start minimized, stop
  signals, the window groups.
- **Settings** (`config_manager.py`): a typed getter and setter for every key,
  and the key provider history, which lives in the `last-used-key-provider` key.
- **Translations**: the `secrets` domain, with Python's msgids.
- **Window** (`widgets/window.py`): the views, `win.*` actions, both file
  choosers, the new-safe copy, window size, toasts, banners, the About dialog,
  run in background, hide after unlock, closing and quitting, unsaved changes.
- **Recent files** and their menu on the header bars.
- **Unlock and create pages**: file name, missing-file banner, password match
  check, generator button.
- **Settings dialog**, including the icon color swatches.
- **Password and passphrase generators and strength**. `password_generator.rs`
  and `passphrase_generator.rs` have no GTK types and can move into the core.
  Strength uses `zxcvbn` 3.1.0, the crate inside the application's
  `zxcvbn-rs-py` 0.2.0; 324 recorded scores match.
  `tests/data/generate_strength_scores.py` records them again.

## The seam to the core

`src/safe.rs` holds every point where a safe is needed:

- `open_safe`, `unlock`, `new_safe_copied` and `set_credentials` are stubs that
  name the Python methods they stand for. `new_safe_copied` shows the create
  page without first unlocking the copy.
- `UnlockedSafe` is what the window and application ask of an unlocked safe.
  Implement it and pass it to `Window::set_unlocked_safe`. The window's logic
  for it is written and tested with a fake.

Still to do, marked `TODO` in the code:

| Python | Where |
| --- | --- |
| `native_host.register_installed` / `unregister_installed`, `_start_browser_server`, `_on_icon_color_changed` | `application.rs` |
| `_update_tray_icon`, `tray.TrayIcon` | `application.rs` |
| `autostart.set_enabled` | `application.rs` |
| `sleep_lock.SleepLock`, `_on_lock_on_suspend_changed` | `application.rs` |
| Quick and fingerprint unlock: `on_enter`, `on_leave`, `_map_fingerprint_reader` | `unlock_database.rs` |
| `Providers(self)` and the real key provider rows | `widgets/window.rs`, `provider/` |
| Enabling `win.db.save_dirty`, disabling `win.new_database` | with the core |

The settings for the tray, autostart, browser and locking can be toggled but
have no effect yet. With run in background on, only starting Cipher again
brings a hidden window back.

Lock on session lock, and save before exit, belong to `UnlockedDatabase`; exit
and stop signals already call `UnlockedSafe::save_before_exit`.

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

Views of an open safe (entry and group pages, browsing panel, safe settings and
the like) are still skeletons: their handlers only log. The key provider rows
are built but inert, and no PKCS#11 library or USB device is touched.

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
- Models behind the lists (`browsing_panel.ui`, sorting with
  `Gtk.PropertyExpression` over `SafeElement`, `GObject.SignalGroup` in the rows)
  require the database elements to be `GObject` types in this crate.
- `unlocked_database.py` binds the model's `is-dirty` to an action's `enabled`,
  and `win.sort-order` is stateful.
