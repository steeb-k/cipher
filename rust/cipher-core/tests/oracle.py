#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Make reference results with the Python application, for tests/oracle.rs.

Lab data only. Run with the application's interpreter:

    flatpak run --filesystem=$HOME/cipher --filesystem=$HOME/cipher-testlab \\
        --command=python3 io.github.steeb_k.Cipher \\
        cipher-core/tests/oracle.py $HOME/cipher-testlab/model-oracle 300 200

The two numbers are how many merge pairs and how many edit scripts to make.
With `--fixtures` the small representative set in tests/data/oracle is made.
`--merge DIRECTORY` only merges pairs made elsewhere, by tests/merge_cases.rs or
tests/merge_devices.rs.

Merge pairs are two diverged copies of one safe, `ours` and `theirs`, and
`merged`, what gsecrets.merge makes of them. Edit scripts are a list of
operations, applied here through gsecrets' SafeEntry and SafeGroup, with the
safe they started from and the one they ended with.
"""

from __future__ import annotations

import atexit
import base64
import io
import json
import logging
import os
import random
import shutil
import subprocess
import sys
import tempfile
import types
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))

APP_ID = "io.github.steeb_k.Cipher.SelfTest"


def _install_schema() -> None:
    schema_dir = Path(tempfile.mkdtemp(prefix="cipher-oracle-schema-"))
    atexit.register(shutil.rmtree, schema_dir, True)
    template = (REPO / "data" / "org.gnome.World.Secrets.gschema.xml.in").read_text()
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
from pykeepass import PyKeePass  # noqa: E402

from gsecrets import custom_icons, merge  # noqa: E402
from gsecrets.browser import store  # noqa: E402
from gsecrets.database_manager import DatabaseManager  # noqa: E402
from gsecrets.safe_element import SafeEntry, SafeGroup  # noqa: E402

T0 = datetime(2025, 1, 1, tzinfo=UTC)

# Bases with the password of each.
BASES = {
    "base4": (HERE / "data/oracle/base4.kdbx", "check"),
    "base31": (HERE / "data/kdbx31_base.kdbx", "demopass"),
    "base41": (
        HERE / "data/formats/keepass-rs/test_db_kdbx41_features.kdbx",
        "demopass",
    ),
}

WORDS = ["", "alpha", "beta", "gamma delta", "pässwörd ✓", "a<b>&c'd;e", " lead", "x"]
ICONS = [bytes([137, 80, 78, 71, 13, 10, 26, 10, n]) * 3 for n in range(4)]
FILES = [b"", b"one", b"two" * 100, b"three", bytes(range(256))]


def load(data: bytes, password: str) -> PyKeePass:
    return PyKeePass(io.BytesIO(data), password=password)


def dump(kp: PyKeePass) -> bytes:
    with io.BytesIO() as buffer:
        kp.save(buffer)
        return buffer.getvalue()


def key(element) -> str:
    return element._element.findtext("UUID")  # noqa: SLF001


def stamp(element, seconds: int, name: str = "LastModificationTime") -> None:
    element._set_times_property(name, T0 + timedelta(seconds=seconds))  # noqa: SLF001


class Side:
    """One copy of a safe, changed the way the application changes it."""

    def __init__(self, kp: PyKeePass, rng: random.Random, tag: str) -> None:
        self.kp = kp
        self.rng = rng
        self.tag = tag
        self.made = 0

    def name(self) -> str:
        self.made += 1
        return f"{self.tag}{self.made}"

    def when(self) -> int:
        # Few different values, so that both sides often hit the same second.
        return 1000 + self.rng.randrange(40)

    def entries(self):
        return self.kp.entries or []

    def groups(self):
        return [g for g in self.kp.groups if not g.is_root_group]

    def some_entry(self):
        entries = self.entries()
        return self.rng.choice(entries) if entries else None

    def some_group(self, root: bool = True):
        groups = self.kp.groups if root else self.groups()
        return self.rng.choice(groups) if groups else None

    def add_group(self, parent=None):
        parent = parent or self.some_group()
        group = self.kp.add_group(parent, "group " + self.name())
        when = self.when()
        stamp(group, when)
        stamp(group, when, "LocationChanged")
        return group

    def add_entry(self, parent=None):
        parent = parent or self.some_group()
        entry = self.kp.add_entry(
            parent,
            "entry " + self.name(),
            self.rng.choice(WORDS),
            self.rng.choice(WORDS),
            icon="0",
            force_creation=True,
        )
        when = self.when()
        stamp(entry, when)
        stamp(entry, when, "LocationChanged")
        if self.rng.random() < 0.3:
            self.attach(entry)
        if self.rng.random() < 0.2:
            self.icon(entry)
        return entry

    def attach(self, entry) -> None:
        data = self.rng.choice(FILES)
        entry.add_attachment(self.kp.add_binary(data), "file " + self.name())

    def icon(self, element) -> None:
        icon = custom_icons.add_icon(self.kp, self.rng.choice(ICONS))
        custom_icons.set_element_icon(element, icon)

    def edit(self, entry=None, same_second: bool = False) -> None:
        entry = entry or self.some_entry()
        if entry is None:
            return
        if self.rng.random() < 0.5:
            entry.save_history()
        what = self.rng.choice(
            ["password", "username", "title", "notes", "url", "attribute", "file",
             "icon", "tags", "unfile"]
        )
        if what == "attribute":
            entry.set_custom_property(
                self.rng.choice(["pin", "color of door", "key"]),
                self.rng.choice(WORDS),
                protect=self.rng.random() < 0.5,
            )
        elif what == "file":
            self.attach(entry)
        elif what == "icon":
            self.icon(entry)
        elif what == "tags":
            entry.tags = [self.name(), "t"]
        elif what == "unfile":
            found = entry._element.findall("Binary")  # noqa: SLF001
            if found:
                entry._element.remove(self.rng.choice(found))  # noqa: SLF001
        else:
            setattr(entry, what, self.rng.choice(WORDS) + self.name())
        stamp(entry, 1500 if same_second else self.when())

    def delete(self, element) -> None:
        deleted = merge._deleted_objects(self.kp, create=True)  # noqa: SLF001
        before = len(deleted)
        merge.record_deletion(self.kp, element._element)  # noqa: SLF001
        when = self.kp._encode_time(T0 + timedelta(seconds=self.when()))  # noqa: SLF001
        for record in deleted[before:]:
            record.find("DeletionTime").text = when
        element.delete()

    def move(self, element, destination) -> None:
        if destination is None or element is None:
            return
        node = destination._element  # noqa: SLF001
        if node is element._element or element._element in node.iterancestors():  # noqa: SLF001
            return
        destination.append(element)
        merge.record_move(self.kp, element._element)  # noqa: SLF001
        stamp(element, self.when(), "LocationChanged")

    def trash(self, element) -> None:
        bin_ = self.kp.recyclebin_group
        if bin_ is not None and (
            element._element is bin_._element  # noqa: SLF001
            or bin_._element in element._element.iterancestors()  # noqa: SLF001
        ):
            self.delete(element)
            return
        if bin_ is not None and element._element in bin_._element.iterancestors():  # noqa: SLF001
            return
        known = {key(g) for g in self.kp.groups}
        if element._element.tag == "Entry":  # noqa: SLF001
            self.kp.trash_entry(element)
        else:
            self.kp.trash_group(element)
        for group in self.kp.groups:
            if key(group) not in known:
                stamp(group, self.when())
                stamp(group, self.when(), "LocationChanged")
        merge.record_move(self.kp, element._element)  # noqa: SLF001
        stamp(element, self.when(), "LocationChanged")

    def rename_group(self) -> None:
        group = self.some_group(root=False)
        if group is None:
            return
        group.name = "renamed " + self.name()
        if self.rng.random() < 0.3:
            group.notes = self.rng.choice(WORDS)
        stamp(group, self.when())

    def act(self) -> None:
        choice = self.rng.choices(
            ["add", "group", "edit", "same", "delete", "delete group", "move",
             "move group", "rename", "trash", "history"],
            weights=[12, 6, 30, 8, 10, 6, 10, 6, 6, 5, 6],
        )[0]
        if choice == "add":
            self.add_entry()
        elif choice == "group":
            self.add_group()
        elif choice == "edit":
            self.edit()
        elif choice == "same":
            self.edit(same_second=True)
        elif choice == "delete" and self.entries():
            self.delete(self.some_entry())
        elif choice == "delete group" and self.groups():
            self.delete(self.some_group(root=False))
        elif choice == "move":
            self.move(self.some_entry(), self.some_group())
        elif choice == "move group":
            self.move(self.some_group(root=False), self.some_group())
        elif choice == "rename":
            self.rename_group()
        elif choice == "trash":
            element = self.some_entry() if self.rng.random() < 0.6 else self.some_group(root=False)
            if element is not None:
                self.trash(element)
        elif choice == "history":
            entry = self.some_entry()
            if entry is not None and entry.history:
                entry.delete_history(self.rng.choice(entry.history))


def populate(kp: PyKeePass, rng: random.Random) -> None:
    side = Side(kp, rng, "base ")
    for _ in range(rng.randrange(1, 4)):
        side.add_group()
    for _ in range(rng.randrange(2, 8)):
        entry = side.add_entry()
        for _ in range(rng.randrange(0, 3)):
            entry.save_history()
            entry.password = rng.choice(WORDS) + side.name()
            stamp(entry, 100 + rng.randrange(100))
    # Everything in the base is older than every change to a copy of it.
    for element in [*kp.groups, *kp.entries]:
        stamp(element, rng.randrange(500))
        stamp(element, rng.randrange(500), "LocationChanged")


def merge_pair(seed: int, out: Path, fixtures: bool) -> None:
    rng = random.Random(seed)
    kind = "base31" if seed % 5 == 3 else "base41" if seed % 10 == 9 else "base4"
    path, password = BASES[kind]
    kp = load(path.read_bytes(), password)
    populate(kp, rng)
    if rng.random() < 0.2:
        kp._xpath("/KeePassFile/Meta", first=True).find(  # noqa: SLF001
            "HistoryMaxItems"
        ).text = str(rng.choice([0, 1, 3]))
    base = dump(kp)

    ours = Side(load(base, password), rng, "ours ")
    theirs = Side(load(base, password), rng, "theirs ")

    # A group one side deletes while the other works inside it.
    inside = [g for g in ours.groups() if g.entries or g.subgroups]
    if inside and rng.random() < 0.4:
        uuid_text = key(rng.choice(inside))
        deleter, worker = rng.sample([ours, theirs], 2)
        group = next(g for g in worker.kp.groups if key(g) == uuid_text)
        action = rng.choice(["edit", "add", "move in", "move out", "subgroup", "nothing"])
        if action == "edit" and group.entries:
            worker.edit(rng.choice(group.entries))
        elif action == "add":
            worker.add_entry(group)
        elif action == "move in":
            worker.move(worker.some_entry(), group)
        elif action == "move out" and group.entries:
            worker.move(rng.choice(group.entries), worker.kp.root_group)
        elif action == "subgroup":
            worker.add_entry(worker.add_group(group))
        deleter.delete(next(g for g in deleter.kp.groups if key(g) == uuid_text))

    for side in (ours, theirs):
        for _ in range(rng.randrange(0, 9)):
            side.act()
        if rng.random() < 0.15:
            store.set_association(side.kp, rng.choice(["one", "two"]), side.name())

    directory = out / "merge" / f"{seed:04}"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "ours.kdbx").write_bytes(dump(ours.kp))
    (directory / "theirs.kdbx").write_bytes(dump(theirs.kp))
    reference_merge(directory, password)


def reference_merge(directory: Path, password: str) -> None:
    source_bytes = (directory / "theirs.kdbx").read_bytes()
    merged = load((directory / "ours.kdbx").read_bytes(), password)
    result = merge.merge(merged, load(source_bytes, password))
    (directory / "merged.kdbx").write_bytes(dump(merged))
    # A second pass over the same source. Python puts the history of an entry
    # it has just added in order only then.
    merge.merge(merged, load(source_bytes, password))
    (directory / "merged-again.kdbx").write_bytes(dump(merged))
    (directory / "result.json").write_text(
        json.dumps(
            {
                "password": password,
                "added": result.added,
                "updated": result.updated,
                "removed": result.removed,
                "moved": result.moved,
                "kept": result.kept,
            }
        )
    )


#
# Edit operations, through gsecrets
#


class Script:
    def __init__(self, data: bytes, password: str, rng: random.Random) -> None:
        self.rng = rng
        self.manager = DatabaseManager(None, "/nonexistent")
        self.manager.db = load(data, password)
        db = self.manager.db
        self.manager.groups.splice(0, 0, [SafeGroup(self.manager, g) for g in db.groups])
        self.manager.entries.splice(0, 0, [SafeEntry(self.manager, e) for e in db.entries])
        self.ops: list[dict] = []
        # UUID text of what the script made, by its name in the script.
        self.names: dict[str, str] = {}
        self.made = 0

    def handle(self, element) -> str:
        """How the script refers to an entry or group."""
        text = key(element.element)
        for name, other in self.names.items():
            if other == text:
                return name
        return text

    def register(self, element) -> str:
        name = f"new{len(self.names)}"
        self.names[name] = key(element.element)
        return name

    def entries(self) -> list:
        store_ = self.manager.entries
        return [store_.get_item(i) for i in range(store_.get_n_items())]

    def groups(self) -> list:
        store_ = self.manager.groups
        return [store_.get_item(i) for i in range(store_.get_n_items())]

    def entry(self):
        entries = self.entries()
        return self.rng.choice(entries) if entries else None

    def group(self, root: bool = True):
        groups = [g for g in self.groups() if root or not g.is_root_group]
        return self.rng.choice(groups) if groups else None

    def log(self, op: str, **arguments) -> None:
        self.ops.append({"op": op, **arguments})

    def word(self) -> str:
        self.made += 1
        return self.rng.choice(WORDS) + str(self.made)

    def step(self) -> None:  # noqa: C901, PLR0912, PLR0915
        rng = self.rng
        op = rng.choice(
            ["new_entry", "new_group", "field", "field", "field", "notes", "name",
             "attribute", "attribute", "delete_attribute", "color", "icon", "tags",
             "otp", "expires", "expiry", "custom_icon", "clear_icon", "attach",
             "detach", "save_history", "save_history", "delete_history", "duplicate",
             "move", "trash", "delete", "provisional", "meta"]
        )
        if op == "new_entry":
            group = self.group()
            title, user, password = "made " + self.word(), rng.choice(WORDS), rng.choice(WORDS)
            made = group.new_entry(title, user, password)
            self.log(op, group=self.handle(group), title=title, user=user,
                     password=password, new=self.register(made))
        elif op == "new_group":
            parent = self.group()
            name, icon = "made " + self.word(), rng.choice([None, "48", "3"])
            notes = rng.choice(["", "some notes"])
            made = parent.new_subgroup(name, icon, notes)
            self.log(op, group=self.handle(parent), name=name,
                     icon=int(icon) if icon else None, notes=notes,
                     new=self.register(made))
        elif op == "name":
            element = self.group(root=False) if rng.random() < 0.4 else self.entry()
            if element is None:
                return
            value = rng.choice(["", "named " + self.word(), element.props.name])
            element.props.name = value
            self.log(op, id=self.handle(element), value=value)
        elif op == "notes":
            element = self.group(root=False) if rng.random() < 0.3 else self.entry()
            if element is None:
                return
            element.props.notes  # noqa: B018  (the setter compares with it)
            value = rng.choice(["", "line one\nline two " + self.word()])
            element.props.notes = value
            self.log(op, id=self.handle(element), value=value)
        elif op == "meta":
            what = rng.choice(["name", "description", "default_username"])
            value = rng.choice(["", self.word()])
            if what == "default_username":
                self.manager.default_username = value
            else:
                setattr(self.manager.props, what, value)
            self.log(op, what=what, value=value)
        elif op == "move":
            element = self.group(root=False) if rng.random() < 0.3 else self.entry()
            destination = self.group()
            if element is None:
                return
            node = destination.element._element  # noqa: SLF001
            if element.is_group and (
                node is element.element._element  # noqa: SLF001
                or element.element._element in node.iterancestors()  # noqa: SLF001
            ):
                return
            element.move_to(destination)
            self.log(op, id=self.handle(element), group=self.handle(destination))
        elif op in ("trash", "delete"):
            element = self.group(root=False) if rng.random() < 0.3 else self.entry()
            if element is None:
                return
            bin_ = self.manager.db.recyclebin_group
            if bin_ is not None and element.element._element in bin_._element.iterancestors():  # noqa: SLF001
                return
            handle = self.handle(element)
            known = {key(g) for g in self.manager.db.groups}
            if op == "trash":
                element.trash()
            else:
                element.delete()
            made = [g for g in self.groups() if key(g.element) not in known]
            self.log(op, id=handle, new=self.register(made[0]) if made else None)
        elif op == "provisional":
            group = self.group()
            made = group.new_entry(provisional=True)
            made.discard_if_untouched()
            self.log(op, group=self.handle(group))
        else:
            self.entry_step(op)

    def entry_step(self, op: str) -> None:  # noqa: C901, PLR0912, PLR0915
        rng = self.rng
        entry = self.entry()
        if entry is None:
            return
        handle = self.handle(entry)
        if op == "field":
            field = rng.choice(["username", "password", "url"])
            value = rng.choice(["", "v " + self.word(), getattr(entry.props, field)])
            setattr(entry.props, field, value)
            self.log(op, id=handle, field=field, value=value)
        elif op == "attribute":
            entry.props.attributes  # noqa: B018
            name = rng.choice(["pin", "door code", "key file"])
            value, protected = rng.choice(["", self.word()]), rng.random() < 0.5
            entry.set_attribute(name, value, protected)
            self.log(op, id=handle, key=name, value=value, protected=protected)
        elif op == "delete_attribute":
            attributes = entry.props.attributes
            if not attributes.get_n_items():
                return
            name = attributes.get_item(rng.randrange(attributes.get_n_items())).key
            entry.delete_attribute(name)
            self.log(op, id=handle, key=name)
        elif op == "color":
            color = rng.choice(["NoneColorButton", "BlueColorButton", "RedColorButton"])
            entry.props.color  # noqa: B018
            entry.props.color = color
            self.log(op, id=handle, value=color)
        elif op == "icon":
            icon = str(rng.randrange(69))
            entry.props.icon  # noqa: B018
            entry.props.icon = icon
            self.log(op, id=handle, value=int(icon))
        elif op == "tags":
            tags = rng.choice([[], ["a"], ["a", "b c"], [self.word().replace(";", "")]])
            entry.tags = tags
            self.log(op, id=handle, value=tags)
        elif op == "otp":
            secret = rng.choice(["", "JBSWY3DPEHPK3PXP", "GEZD GNBV GY3T QOJQ", "MZXW6YTB"])
            # Python rebuilds the URI even for the same secret.
            if secret and entry.props.otp == secret.replace(" ", ""):
                return
            entry.props.otp = secret
            self.log(op, id=handle, value=secret)
        elif op == "expires":
            value = rng.random() < 0.6
            entry.props.expires = value
            self.log(op, id=handle, value=value)
        elif op == "expiry":
            when = datetime(rng.choice([2001, 2031]), rng.randrange(1, 13), 5, 6, 7, 8, tzinfo=UTC)
            entry.expiry_time = GLib.DateTime.new_utc(
                when.year, when.month, when.day, when.hour, when.minute, when.second
            )
            self.log(op, id=handle, value=int(when.timestamp()))
        elif op == "custom_icon":
            data = rng.choice(ICONS)
            entry.set_custom_icon(data, "an icon")
            self.log(op, id=handle, data=base64.b64encode(data).decode(), name="an icon")
        elif op == "clear_icon":
            entry.clear_custom_icon()
            self.log(op, id=handle)
        elif op == "attach":
            entry.props.attachments  # noqa: B018
            data, name = rng.choice(FILES[1:]), "file " + self.word()
            entry.add_attachment(data, name)
            self.log(op, id=handle, name=name, data=base64.b64encode(data).decode())
        elif op == "detach":
            attachments = entry.props.attachments
            if not attachments:
                return
            index = rng.randrange(len(attachments))
            number = attachments[index].id
            # pykeepass takes the data away from everything else that uses it,
            # history included, so only where nothing else does.
            refs = self.manager.db.tree.getroot().findall(".//Binary/Value[@Ref]")
            if sum(1 for r in refs if r.get("Ref") == str(number)) != 1:
                return
            entry.delete_attachment(attachments[index])
            # Its other attachments may have new numbers.
            entry._attachments = None  # noqa: SLF001
            self.log(op, id=handle, index=index)
        elif op == "save_history":
            entry.save_history()
            self.log(op, id=handle)
        elif op == "delete_history":
            history = entry.history
            if not history:
                return
            index = rng.randrange(len(history))
            entry.delete_history(history[index])
            self.log(op, id=handle, index=index)
        elif op == "duplicate":
            element = entry.element._element  # noqa: SLF001
            # The application drops protection, attachments and the custom
            # icon from a copy; that is tested apart.
            if (
                element.find("Binary") is not None
                or element.find("CustomIconUUID") is not None
                or any(
                    s.findtext("Key") != "Password" and s.find("Value").get("Protected") == "True"
                    for s in element.findall("String")
                )
            ):
                return
            auto = element.find("AutoType")
            if auto is None or auto.findtext("DefaultSequence") or len(auto.findall("Association")) != 1:
                return
            count = len(self.entries())
            entry.duplicate()
            made = self.entries()[count]
            self.log(op, id=handle, title=made.props.name, new=self.register(made))


def edit_script(seed: int, out: Path, steps: int) -> None:
    rng = random.Random(10_000 + seed)
    path, password = BASES["base31" if seed % 6 == 5 else "base4"]
    kp = load(path.read_bytes(), password)
    populate(kp, rng)
    base = dump(kp)
    started = datetime.now(UTC)

    script = Script(base, password, rng)
    for _ in range(steps):
        script.step()

    directory = out / "edit" / f"{seed:04}"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "base.kdbx").write_bytes(base)
    (directory / "result.kdbx").write_bytes(dump(script.manager.db))
    (directory / "ops.json").write_text(
        json.dumps(
            {"password": password, "made": int(started.timestamp()), "ops": script.ops},
            indent=1,
        )
    )


def main() -> None:
    logging.disable(logging.CRITICAL)
    if sys.argv[1] == "--merge":
        found = sorted(Path(sys.argv[2]).glob("merge/*/password"))
        for password in found:
            reference_merge(password.parent, password.read_text())
        print(f"{len(found)} pairs merged in {sys.argv[2]}")
        return
    if sys.argv[1] == "--fixtures":
        out, pairs, scripts = HERE / "data/oracle", 25, 8
    else:
        out, pairs, scripts = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
    for seed in range(pairs):
        merge_pair(seed, out, sys.argv[1] == "--fixtures")
    for seed in range(scripts):
        edit_script(seed, out, 40)
    print(f"{pairs} merge pairs and {scripts} edit scripts in {out}")


if __name__ == "__main__":
    main()
