#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-only
"""Checks for gsecrets.merge against real KDBX files.

Standalone rather than a pytest module, like the browser checks, so it runs
with nothing but python and pykeepass:

    tests/merge_check.py

Exits non-zero if any check fails.
"""

from __future__ import annotations

import io
import shutil
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from pykeepass import PyKeePass, create_database  # noqa: E402

from gsecrets import custom_icons, merge  # noqa: E402

PASSWORD = "check"
ICON = b"\x89PNG\r\n\x1a\nA" * 4

failures = 0


def check(condition: bool, message: str) -> None:
    global failures  # noqa: PLW0603
    if condition:
        print(f"ok   {message}")
    else:
        failures += 1
        print(f"FAIL {message}")


def titles(kp: PyKeePass) -> list[str]:
    return sorted(entry.title or "" for entry in kp.entries)


def reopen(kp: PyKeePass) -> PyKeePass:
    """Write a database out and read it back, as saving and reloading would."""
    buffer = io.BytesIO()
    kp.save(buffer)
    buffer.seek(0)
    return PyKeePass(buffer, password=PASSWORD)


def later(kp: PyKeePass, element, seconds: int) -> None:
    """Make an entry or group look modified some seconds from now."""
    element.mtime = datetime.now(UTC) + timedelta(seconds=seconds)


with tempfile.TemporaryDirectory() as tmp:
    base_path = Path(tmp) / "base.kdbx"
    base = create_database(str(base_path), password=PASSWORD)
    work = base.add_group(base.root_group, "Work")
    base.add_entry(base.root_group, "shared", "user", "base-password")
    base.add_entry(base.root_group, "untouched", "user", "pw")
    base.add_entry(work, "doomed", "user", "pw")
    base.add_entry(work, "moving", "user", "pw")
    attached = base.add_entry(work, "attached", "user", "pw")
    attached.add_attachment(base.add_binary(b"base attachment"), "base.txt")
    base.save()

    def copy(name: str) -> PyKeePass:
        path = Path(tmp) / name
        shutil.copy(base_path, path)
        return PyKeePass(str(path), password=PASSWORD)

    # -- each side adds something -----------------------------------------
    ours, theirs = copy("ours1.kdbx"), copy("theirs1.kdbx")
    ours.add_entry(ours.root_group, "desktop-only", "user", "pw")
    new_group = theirs.add_group(theirs.root_group, "Phone")
    phone_entry = theirs.add_entry(new_group, "phone-only", "user", "pw")
    phone_entry.add_attachment(theirs.add_binary(b"phone attachment"), "phone.txt")
    icon_uuid = custom_icons.add_icon(theirs, ICON, "phone")
    custom_icons.set_element_icon(phone_entry, icon_uuid)

    result = merge.merge(ours, theirs)
    ours = reopen(ours)
    check("desktop-only" in titles(ours), "an entry added here survives")
    check("phone-only" in titles(ours), "an entry added there arrives")
    check(result.added == 2, "the new group and entry are counted")
    arrived = ours.find_entries(title="phone-only", first=True)
    check(arrived.group.name == "Phone", "it arrives inside its new group")
    check(
        [a.data for a in arrived.attachments] == [b"phone attachment"],
        "its attachment comes along with the right data",
    )
    check(
        custom_icons.get_icon(ours, custom_icons.element_icon(arrived)) == ICON,
        "its custom icon comes along",
    )
    kept = ours.find_entries(title="attached", first=True)
    check(
        [a.data for a in kept.attachments] == [b"base attachment"],
        "an existing attachment still has its own data",
    )
    check(len(titles(ours)) == 7, "nothing is duplicated")

    again = merge.merge(ours, theirs)
    check(not again.target_changed, "merging the same file again changes nothing")

    # -- both sides change the same entry ----------------------------------
    ours, theirs = copy("ours2.kdbx"), copy("theirs2.kdbx")
    mine = ours.find_entries(title="shared", first=True)
    mine.password = "desktop-password"
    later(ours, mine, 10)
    yours = theirs.find_entries(title="shared", first=True)
    yours.password = "phone-password"
    later(theirs, yours, 20)

    result = merge.merge(ours, theirs)
    ours = reopen(ours)
    shared = ours.find_entries(title="shared", first=True)
    check(shared.password == "phone-password", "the later change wins")
    check(
        "desktop-password" in [old.password for old in shared.history],
        "the earlier change is kept in the entry's history",
    )
    check(result.updated == 1, "one entry counted as updated")

    ours, theirs = copy("ours3.kdbx"), copy("theirs3.kdbx")
    mine = ours.find_entries(title="shared", first=True)
    mine.password = "desktop-password"
    later(ours, mine, 20)
    yours = theirs.find_entries(title="shared", first=True)
    yours.password = "phone-password"
    later(theirs, yours, 10)

    result = merge.merge(ours, theirs)
    ours = reopen(ours)
    shared = ours.find_entries(title="shared", first=True)
    check(shared.password == "desktop-password", "a later change here is kept")
    check(
        "phone-password" in [old.password for old in shared.history],
        "and the other side's version goes to history",
    )
    check(result.kept == 1 and not result.updated, "counted as kept, not updated")

    # -- histories are united ----------------------------------------------
    ours, theirs = copy("ours4.kdbx"), copy("theirs4.kdbx")
    yours = theirs.find_entries(title="shared", first=True)
    yours.save_history()
    yours.password = "second"
    later(theirs, yours, 5)
    yours.save_history()
    yours.password = "third"
    later(theirs, yours, 10)
    merge.merge(ours, theirs)
    merge.merge(ours, theirs)
    ours = reopen(ours)
    shared = ours.find_entries(title="shared", first=True)
    check(shared.password == "third", "a newer version with history arrives")
    check(
        [old.password for old in shared.history] == ["base-password", "second"],
        "with its history in order and without duplicates",
    )

    # -- deletions ---------------------------------------------------------
    ours, theirs = copy("ours5.kdbx"), copy("theirs5.kdbx")
    gone = theirs.find_entries(title="doomed", first=True)
    merge.record_deletion(theirs, gone._element)  # noqa: SLF001
    theirs.delete_entry(gone)
    result = merge.merge(ours, theirs)
    check("doomed" not in titles(ours), "an entry deleted there is deleted here")
    check(result.removed == 1, "and counted as removed")

    ours, theirs = copy("ours6.kdbx"), copy("theirs6.kdbx")
    gone = ours.find_entries(title="doomed", first=True)
    merge.record_deletion(ours, gone._element)  # noqa: SLF001
    ours.delete_entry(gone)
    merge.merge(ours, theirs)
    check("doomed" not in titles(ours), "an entry deleted here does not come back")

    ours, theirs = copy("ours7.kdbx"), copy("theirs7.kdbx")
    gone = theirs.find_entries(title="doomed", first=True)
    merge.record_deletion(theirs, gone._element)  # noqa: SLF001
    theirs.delete_entry(gone)
    mine = ours.find_entries(title="doomed", first=True)
    mine.password = "changed-after-the-deletion"
    later(ours, mine, 3600)
    merge.merge(ours, theirs)
    check(
        "doomed" in titles(ours),
        "an entry changed here after being deleted there is kept",
    )
    check(
        not any(
            uuid == mine._element.findtext("UUID")  # noqa: SLF001
            for uuid in merge.tombstones(ours)
        ),
        "and its deletion record is dropped",
    )

    ours, theirs = copy("ours8.kdbx"), copy("theirs8.kdbx")
    group = theirs.find_groups(name="Work", first=True)
    merge.record_deletion(theirs, group._element)  # noqa: SLF001
    theirs.delete_group(group)
    ours.add_entry(ours.find_groups(name="Work", first=True), "new-at-work", "u", "p")
    merge.merge(ours, theirs)
    check(
        ours.find_groups(name="Work", first=True) is not None
        and titles(ours) == ["new-at-work", "shared", "untouched"],
        "a group deleted there stays while it holds something added here",
    )

    # A group deleted with a record for the group alone, as some
    # applications leave it, takes the untouched entries inside with it.
    ours, theirs = copy("ours8b.kdbx"), copy("theirs8b.kdbx")
    group = theirs.find_groups(name="Work", first=True)
    theirs.delete_group(group)
    merge._write_tombstones(  # noqa: SLF001
        theirs,
        {group._element.findtext("UUID"): datetime.now(UTC) + timedelta(seconds=5)},  # noqa: SLF001
    )
    result = merge.merge(ours, theirs)
    check(
        titles(ours) == ["shared", "untouched"]
        and ours.find_groups(name="Work", first=True) is None,
        "a group deleted there goes, with the entries inside it",
    )

    ours, theirs = copy("ours8c.kdbx"), copy("theirs8c.kdbx")
    group = ours.find_groups(name="Work", first=True)
    ours.delete_group(group)
    merge._write_tombstones(  # noqa: SLF001
        ours,
        {group._element.findtext("UUID"): datetime.now(UTC) + timedelta(seconds=5)},  # noqa: SLF001
    )
    merge.merge(ours, theirs)
    check(
        titles(ours) == ["shared", "untouched"],
        "a group deleted here does not come back with its entries",
    )

    # -- moves -------------------------------------------------------------
    ours, theirs = copy("ours9.kdbx"), copy("theirs9.kdbx")
    moving = theirs.find_entries(title="moving", first=True)
    theirs.move_entry(moving, theirs.root_group)
    moving._set_times_property(  # noqa: SLF001
        "LocationChanged", datetime.now(UTC) + timedelta(seconds=30)
    )
    result = merge.merge(ours, theirs)
    moved = ours.find_entries(title="moving", first=True)
    check(moved.group.is_root_group, "an entry moved there is moved here")
    check(result.moved == 1, "and counted as moved")

    ours, theirs = copy("ours10.kdbx"), copy("theirs10.kdbx")
    moving = ours.find_entries(title="moving", first=True)
    ours.move_entry(moving, ours.root_group)
    merge.record_move(ours, moving._element)  # noqa: SLF001
    moving._set_times_property(  # noqa: SLF001
        "LocationChanged", datetime.now(UTC) + timedelta(seconds=30)
    )
    merge.merge(ours, theirs)
    moved = ours.find_entries(title="moving", first=True)
    check(moved.group.is_root_group, "an entry moved here stays where it was put")

    # -- group changes -----------------------------------------------------
    ours, theirs = copy("ours11.kdbx"), copy("theirs11.kdbx")
    group = theirs.find_groups(name="Work", first=True)
    group.name = "Office"
    later(theirs, group, 30)
    merge.merge(ours, theirs)
    renamed = ours.find_groups(name="Office", first=True)
    check(renamed is not None, "a group renamed there is renamed here")
    check(
        renamed is not None and len(renamed.entries) == 3,
        "and keeps the entries it had",
    )

    # -- nothing is lost in either direction -------------------------------
    ours, theirs = copy("ours12.kdbx"), copy("theirs12.kdbx")
    ours.add_entry(ours.root_group, "a", "u", "p")
    theirs.add_entry(theirs.root_group, "b", "u", "p")
    merge.merge(ours, theirs)
    merge.merge(theirs, ours)
    check(titles(ours) == titles(theirs), "merging both ways gives the same entries")

sys.exit(1 if failures else 0)
