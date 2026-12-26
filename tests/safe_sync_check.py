#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check how a safe is saved, reloaded and merged with its file.

A safe in a synced folder is written by more than one device. These checks
drive DatabaseManager through the situations that used to lose passwords: a
file changed underneath an open safe, a change made while a save was being
written, and a sync client replacing the file with a version that lacks what
was last saved here.

Standalone, like the other checks, and without a display:

    tests/safe_sync_check.py
"""

from __future__ import annotations

import atexit
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

APP_ID = "io.github.steeb_k.Cipher.SelfTest"
PASSWORD = "check"
KEYFILE = b"a key file is just bytes to the manager"


def _install_schema() -> None:
    """Compile this application's GSettings schema into a temporary directory.

    Importing gsecrets.config_manager calls Gio.Settings.new(APP_ID) at module
    level, which aborts the process outright if the schema is not installed.
    """
    schema_dir = Path(tempfile.mkdtemp(prefix="cipher-sync-schema-"))
    atexit.register(shutil.rmtree, schema_dir, True)

    template = (REPO_ROOT / "data" / "org.gnome.World.Secrets.gschema.xml.in").read_text()
    schema = (
        template.replace("@APP_ID@", APP_ID)
        .replace("@APP_PATH@", "/" + APP_ID.replace(".", "/") + "/")
        .replace("@GETTEXT_PACKAGE@", "secrets")
    )
    (schema_dir / f"{APP_ID}.gschema.xml").write_text(schema)

    subprocess.run(
        ["glib-compile-schemas", str(schema_dir)], check=True, capture_output=True
    )
    os.environ["GSETTINGS_SCHEMA_DIR"] = str(schema_dir)
    os.environ["GSETTINGS_BACKEND"] = "memory"


_install_schema()

module = types.ModuleType("gsecrets.const")
module.APP_ID = APP_ID
module.VERSION = "test"
module.IS_DEVEL = False
module.NAME = "Cipher"
sys.modules["gsecrets.const"] = module

import gi  # noqa: E402

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import GLib  # noqa: E402
from pykeepass import PyKeePass, create_database  # noqa: E402

from gsecrets.database_manager import DatabaseManager  # noqa: E402
from gsecrets.safe_element import SafeGroup  # noqa: E402

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(name)
    mark = "PASS" if condition else "FAIL"
    print(f"  [{mark}] {name}" + (f" -- {detail}" if detail and not condition else ""))


def wait(start, finish):
    """Run an asynchronous manager operation to completion and return its result."""
    loop = GLib.MainLoop()
    outcome: dict = {}

    def on_done(manager, result):
        try:
            outcome["value"] = finish(manager, result)
        except GLib.Error as err:
            outcome["error"] = err
        loop.quit()

    start(on_done)
    GLib.timeout_add_seconds(30, loop.quit)
    loop.run()
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


def settle() -> None:
    """Let idle callbacks run, as loading the entries does after unlocking."""
    context = GLib.MainContext.default()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if not context.iteration(False):
            time.sleep(0.01)


def open_manager(path: Path, keyfile: bytes | None = None) -> DatabaseManager:
    manager = DatabaseManager([], str(path))
    wait(
        lambda cb: manager.unlock_async(PASSWORD, keyfile, cb),
        lambda m, result: m.unlock_finish(result),
    )
    settle()
    return manager


def save(manager: DatabaseManager) -> bool:
    return wait(manager.save_async, lambda m, result: m.save_finish(result))


def file_changed(manager: DatabaseManager) -> bool:
    return wait(
        manager.check_file_changes_async,
        lambda m, result: m.check_file_changes_finish(result),
    )


def read_file(manager: DatabaseManager):
    return wait(manager.read_file_async, lambda m, result: m.read_file_finish(result))


def titles_in_memory(manager: DatabaseManager) -> list[str]:
    entries = manager.entries
    return sorted(entries.get_item(i).name for i in range(entries.get_n_items()))


def titles_in_file(path: Path, keyfile: bytes | None = None) -> list[str]:
    import io  # noqa: PLC0415

    kp = PyKeePass(str(path), PASSWORD, io.BytesIO(keyfile) if keyfile else None)
    return sorted(entry.title or "" for entry in kp.entries)


def other_device(path: Path, title: str) -> None:
    """Change the file the way another device syncing it would."""
    kp = PyKeePass(str(path), PASSWORD)
    kp.add_entry(kp.root_group, title, "user", "pw")
    # Written beside the file and moved over it, as a sync client does, and
    # late enough that the modification time is sure to differ.
    time.sleep(0.05)
    temporary = path.with_suffix(".incoming")
    kp.save(str(temporary))
    temporary.replace(path)


with tempfile.TemporaryDirectory() as tmp:
    tmpdir = Path(tmp)

    print("Saving")
    path = tmpdir / "safe.kdbx"
    create_database(str(path), password=PASSWORD).save()
    manager = open_manager(path)
    root = SafeGroup.get_root(manager)

    check("a freshly opened safe has nothing to save", save(manager) is False)
    check("and its file is not seen as changed", file_changed(manager) is False)

    root.new_entry("first", "user", "pw")
    check("an edit marks the safe as unsaved", manager.is_dirty)
    check("which a save writes", save(manager) is True)
    check("leaving the safe clean", not manager.is_dirty)
    check("with the entry in the file", "first" in titles_in_file(path))
    check("and its own write is not taken for a foreign change",
          file_changed(manager) is False)

    print("\nA change made while a save is being written")
    root.new_entry("second", "user", "pw")
    results: list[bool] = []
    loop = GLib.MainLoop()

    def on_saved(m, result):
        results.append(m.save_finish(result))
        if len(results) == 2:
            loop.quit()

    def edit_during_save():
        root.new_entry("third", "user", "pw")
        manager.save_async(on_saved)
        return GLib.SOURCE_REMOVE

    manager.save_async(on_saved)
    GLib.idle_add(edit_during_save)
    GLib.timeout_add_seconds(30, loop.quit)
    loop.run()
    check("both saves finish", len(results) == 2)
    check("the safe ends up clean", not manager.is_dirty)
    check("and the later entry is in the file, not only marked saved",
          {"second", "third"} <= set(titles_in_file(path)),
          str(titles_in_file(path)))

    print("\nA provisional new entry")
    before = path.stat().st_mtime_ns
    blank = root.new_entry(provisional=True)
    check("does not mark the safe as unsaved", not manager.is_dirty)
    check("is removed when left untouched", blank.discard_if_untouched())
    check("leaving no trace in memory", "" not in titles_in_memory(manager))
    check("and nothing to save", save(manager) is False)
    check("so the file is not rewritten", path.stat().st_mtime_ns == before)
    typed = root.new_entry(provisional=True)
    typed.props.name = "typed into"
    check("typing into one makes it an ordinary entry",
          manager.is_dirty and not typed.discard_if_untouched())
    save(manager)

    print("\nThe file changed by another device, nothing unsaved here")
    other_device(path, "from the phone")
    check("the change is noticed", file_changed(manager) is True)
    other, signature, token = read_file(manager)
    contributed = manager.adopt_merged(other, signature, token)
    check("the file is taken up", contributed is not None)
    check("with nothing of ours missing from it",
          contributed is not None and not contributed.target_changed)
    check("so nothing needs saving", not manager.is_dirty)
    check("the other device's entry is shown",
          "from the phone" in titles_in_memory(manager))
    check("along with what was here", "first" in titles_in_memory(manager))
    check("and the file is no longer seen as changed",
          file_changed(manager) is False)

    print("\nBoth changed")
    root = SafeGroup.get_root(manager)
    root.new_entry("from the desktop", "user", "pw")
    other_device(path, "from the phone again")
    check("the change is noticed", file_changed(manager) is True)
    other, signature, token = read_file(manager)
    check("taking the file up is refused while there are unsaved changes",
          manager.adopt_merged(other, signature, token) is None)
    manager.merge_from(other, signature)
    check("merging keeps the entry made here",
          "from the desktop" in titles_in_memory(manager))
    check("and brings in the other device's",
          "from the phone again" in titles_in_memory(manager))
    check("the merge needs saving", manager.is_dirty)
    check("which is not taken for a conflict with the file just merged",
          file_changed(manager) is False)
    save(manager)
    check("after which the file has both",
          {"from the desktop", "from the phone again"} <= set(titles_in_file(path)))

    print("\nThe file replaced by a version that lacks what was saved here")
    # What a sync client does when two devices changed the file: one version
    # wins and the other is set aside as a "conflicted copy".
    older = tmpdir / "older.kdbx"
    shutil.copy(path, older)
    root = SafeGroup.get_root(manager)
    root.new_entry("saved here before the conflict", "user", "pw")
    save(manager)
    kp = PyKeePass(str(older), PASSWORD)
    kp.add_entry(kp.root_group, "the server's version", "user", "pw")
    time.sleep(0.05)
    kp.save()
    older.replace(path)

    check("nothing is unsaved", not manager.is_dirty)
    check("the replacement is noticed", file_changed(manager) is True)
    other, signature, token = read_file(manager)
    contributed = manager.adopt_merged(other, signature, token)
    check("the copy in memory turns out to hold something the file lacks",
          contributed is not None and contributed.target_changed)
    check("so the safe needs saving", manager.is_dirty)
    check("what was saved here is kept",
          "saved here before the conflict" in titles_in_memory(manager))
    check("beside what the server had",
          "the server's version" in titles_in_memory(manager))
    save(manager)
    check("and the file has both again",
          {"saved here before the conflict", "the server's version"}
          <= set(titles_in_file(path)))

    print("\nDeleting")
    doomed = manager.find_entry(
        next(
            manager.entries.get_item(i)
            for i in range(manager.entries.get_n_items())
            if manager.entries.get_item(i).name == "first"
        ).uuid
    )
    stale = tmpdir / "stale.kdbx"
    shutil.copy(path, stale)
    doomed.delete()
    save(manager)
    time.sleep(0.05)
    shutil.copy(stale, tmpdir / "stale-touched.kdbx")
    (tmpdir / "stale-touched.kdbx").replace(path)
    other, signature, token = read_file(manager)
    manager.adopt_merged(other, signature, token)
    check("an entry deleted here does not come back from an older file",
          "first" not in titles_in_memory(manager), str(titles_in_memory(manager)))

    print("\nWriting when the process is about to end")
    root = SafeGroup.get_root(manager)
    root.new_entry("typed just before logout", "user", "pw")
    manager.save_sync()
    check("a blocking save writes the file",
          "typed just before logout" in titles_in_file(path))
    check("and leaves the safe clean", not manager.is_dirty)

    print("\nA safe opened with a key file")
    import io  # noqa: E402

    keyed = tmpdir / "keyed.kdbx"
    create_database(str(keyed), password=PASSWORD, keyfile=io.BytesIO(KEYFILE)).save()
    manager = open_manager(keyed, KEYFILE)
    SafeGroup.get_root(manager).new_entry("keyed entry", "user", "pw")
    check("saves", save(manager) is True)
    check("to a file its key file still opens",
          "keyed entry" in titles_in_file(keyed, KEYFILE))
    kp = PyKeePass(str(keyed), PASSWORD, io.BytesIO(KEYFILE))
    kp.add_entry(kp.root_group, "keyed from the phone", "user", "pw")
    time.sleep(0.05)
    kp.save()
    other, signature, token = read_file(manager)
    manager.adopt_merged(other, signature, token)
    check("reads its changed file again",
          "keyed from the phone" in titles_in_memory(manager))
    SafeGroup.get_root(manager).new_entry("keyed after reload", "user", "pw")
    check("and saves what it took up", save(manager) is True)
    check("still openable with the key file",
          {"keyed entry", "keyed from the phone", "keyed after reload"}
          <= set(titles_in_file(keyed, KEYFILE)))

    print("\nA file that is not there")
    missing = DatabaseManager([], str(tmpdir / "missing.kdbx"))
    try:
        wait(
            lambda cb: missing.unlock_async(PASSWORD, None, cb),
            lambda m, result: m.unlock_finish(result),
        )
    except GLib.Error as err:
        from gsecrets.err import QUARK, ErrorType  # noqa: PLC0415

        check("is reported as missing, not as a wrong password",
              err.matches(QUARK, ErrorType.FILE_NOT_FOUND), err.message)
    else:
        check("is reported as missing, not as a wrong password", False)

print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
sys.exit(1 if FAILED else 0)
