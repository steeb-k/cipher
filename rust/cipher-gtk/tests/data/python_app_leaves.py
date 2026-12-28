# SPDX-License-Identifier: GPL-3.0-only
"""The data of a user of the Python application, made by its own code.

    python_app_leaves.py SOURCE APP_ID write SAFE KEYFILE OTHER_SAFE...
    python_app_leaves.py SOURCE APP_ID check SAFE KEYFILE

"write" leaves settings, the recent safes and the remembered key providers as
the application would, and prints where it would set aside the unsaved changes
of each OTHER_SAFE. "check" reads it all back, as after going back to the
Python application. For tests/takeover.rs, which sets the XDG directories and
GSETTINGS_BACKEND=keyfile, as in a Flatpak.

The settings and recent modules are imported as they are. The other methods are
taken out of their classes, whose modules need much more than this.
"""

import ast
import hashlib
import json
import sys
import types
from pathlib import Path

from gi.repository import Gio, GLib

source, app_id, mode, safe, keyfile, *others = sys.argv[1:]
sys.path.insert(0, source)

const = types.ModuleType("gsecrets.const")
const.APP_ID = app_id
const.SHORT_NAME = "secrets"
sys.modules["gsecrets.const"] = const
# Only an annotation here, and its module wants pykeepass.
sorting = types.ModuleType("gsecrets.sorting")
sorting.SortingHat = type("SortingHat", (), {"SortOrder": int})
sys.modules["gsecrets.sorting"] = sorting

import gsecrets  # noqa: E402

gsecrets.const = const
from gsecrets import config_manager as config  # noqa: E402
from gsecrets.recent_manager import RecentManager  # noqa: E402


def method(path, cls, name):
    tree = ast.parse((Path(source) / "gsecrets" / path).read_text())
    body = next(
        n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls
    ).body
    found = next(
        n for n in body if isinstance(n, ast.FunctionDef) and n.name == name
    )
    found.returns = None
    for argument in found.args.args:
        argument.annotation = None
    namespace = {
        "Gio": Gio,
        "GLib": GLib,
        "Path": Path,
        "RecentManager": RecentManager,
        "config": config,
        "const": const,
        "hashlib": hashlib,
        "json": json,
    }
    exec(compile(ast.Module([found], []), path, "exec"), namespace)
    return namespace[name]


def provider(name, path, **attributes):
    cls = type(name, (), {"config": method(path, name, "config")})
    found = cls()
    found.available, found.key = True, b"key"
    vars(found).update(attributes)
    return found


add_to_history = method("database_manager.py", "DatabaseManager", "add_to_history")
recovery_path = method("unlocked_database.py", "UnlockedDatabase", "_recovery_path")


def opened(path, *providers):
    add_to_history(types.SimpleNamespace(_path=path, _key_providers=providers))


# What each key is set to, none of them the default.
BOOLEANS = {
    "lock-on-session-lock": False,
    "lock-on-suspend": False,
    "save-automatically": False,
    "remember-unlock-method": False,
    "development-backup-mode": True,
    "generator-use-uppercase": False,
    "generator-use-lowercase": False,
    "generator-use-numbers": True,
    "generator-use-symbols": True,
    "quick-unlock": True,
    "fingerprint-quick-unlock": True,
    "browser-integration": False,
    "autostart": True,
    "run-in-background": False,
    "minimize-after-unlock": True,
    "start-minimized": True,
}

card = provider(
    "Pkcs11Provider", "provider/pkcs11_provider.py", _active_certificate="My Card"
)
token = provider(
    "YubiKeyProvider",
    "provider/yubikey_provider.py",
    active_key=types.SimpleNamespace(serial=4711, slot=2),
)

if mode == "write":
    for key, value in BOOLEANS.items():
        config.setting.set_boolean(key, value)
    config.set_database_lock_timeout(17)
    config.set_clear_clipboard(45)
    config.set_generator_length(24)
    config.set_generator_words(5)
    config.set_generator_separator("+")
    config.set_window_size([900, 700])
    config.setting.set_enum("sort-order", 1)
    config.set_icon_color("green")
    config.set_first_start_screen(True)

    opened("/nowhere/with a card.kdbx", card, token)
    for other in others:
        opened(other)
    opened(safe, provider("FileProvider", "provider/file_provider.py",
                          keyfile_path=keyfile))
    for other in others:
        stand_in = types.SimpleNamespace(
            database_manager=types.SimpleNamespace(path=other)
        )
        print(recovery_path(stand_in))
    stand_in = types.SimpleNamespace(
        database_manager=types.SimpleNamespace(path=safe)
    )
    print(recovery_path(stand_in))
    # A safe on a server, which has no path here.
    uris = config.setting.get_strv("last-opened-list")
    config.setting.set_strv("last-opened-list", ["davs://example.org/a.kdbx", *uris])
else:
    for key, value in BOOLEANS.items():
        assert config.setting.get_boolean(key) == value, key
    assert config.get_database_lock_timeout() == 17
    assert config.get_clear_clipboard() == 45
    assert config.get_generator_length() == 24
    assert config.get_generator_words() == 5
    assert config.get_generator_separator() == "+"
    width, height = config.get_window_size().unpack()
    assert width > 0 and height > 0, (width, height)
    assert config.get_sort_order() == 1
    assert config.get_icon_color() == "green"
    assert config.get_first_start_screen()

    uri = Gio.File.new_for_path(safe).get_uri()
    # Others were opened since: the last of them is the one to reopen.
    recents = [f.get_uri() for f in RecentManager()]
    assert uri in recents
    assert config.get_last_opened_database() == recents[-1]
    assert recents[-1] != uri
    assert config.get_provider_config(safe, "FileProvider") == {"url": keyfile}
    with_card = "/nowhere/with a card.kdbx"
    assert config.get_provider_config(with_card, "Pkcs11Provider") == {
        "label": "My Card"
    }
    assert config.get_provider_config(with_card, "YubiKeyProvider") == {
        "serial": 4711,
        "slot": 2,
    }

Gio.Settings.sync()
