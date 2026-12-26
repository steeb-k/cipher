# SPDX-License-Identifier: GPL-3.0-only
"""Merging two copies of the same KeePass database.

A safe kept in a synced folder is edited from more than one device, and the
copies meet again as two files that both descend from one. Writing either over
the other loses whatever the other device did, so the two are combined:

* an entry or group present on only one side is kept, unless the other side
  recorded deleting it after its last change;
* an entry changed on both sides keeps the version changed last, and the other
  version goes into the entry's history, so no password is ever dropped;
* histories, deletion records and custom icons are united.

merge() brings everything the *source* knows into the *target* and leaves the
source alone. Both must be open with pykeepass. Everything here is plain lxml
on pykeepass objects, with no GTK, so it can be checked without a display
(tests/merge_check.py).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import typing
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from lxml import etree
from lxml.builder import E

from gsecrets import custom_icons

if typing.TYPE_CHECKING:
    from lxml.etree import _Element
    from pykeepass import PyKeePass

ROOT_PATH = "/KeePassFile/Root"
META_PATH = "/KeePassFile/Meta"
EPOCH = datetime.min.replace(tzinfo=UTC)

# Parts of an entry that change without the entry itself having been edited.
VOLATILE_TIMES = ("LastAccessTime", "UsageCount", "LocationChanged")


class MergeError(Exception):
    """The two databases cannot be merged."""


@dataclass
class MergeResult:
    """What a merge brought into the target."""

    added: int = 0  # entries and groups that only the source had
    updated: int = 0  # entries and groups the source had a newer version of
    removed: int = 0  # entries and groups the source had deleted
    moved: int = 0  # entries and groups the source had moved
    kept: int = 0  # entries where the target's newer version won

    @property
    def target_changed(self) -> bool:
        return bool(self.added or self.updated or self.removed or self.moved)


def _root(kp: PyKeePass) -> _Element:
    return kp._xpath(ROOT_PATH, first=True)  # noqa: SLF001


def _uuid_text(element: _Element) -> str:
    return element.findtext("UUID") or ""


def _time(kp: PyKeePass, element: _Element, name: str) -> datetime:
    """A time of an entry or group, or the earliest possible one if unset."""
    text = element.findtext(f"Times/{name}")
    if not text:
        return EPOCH
    try:
        return kp._decode_time(text)  # noqa: SLF001
    except (ValueError, binascii.Error, OverflowError):
        return EPOCH


def _set_time(kp: PyKeePass, element: _Element, name: str, value: datetime) -> None:
    times = element.find("Times")
    if times is None:
        times = etree.SubElement(element, "Times")
    field = times.find(name)
    if field is None:
        field = etree.SubElement(times, name)
    field.text = kp._encode_time(value)  # noqa: SLF001


def _is_group_child(element: _Element) -> bool:
    parent = element.getparent()
    return parent is not None and parent.tag == "Group"


def _index(kp: PyKeePass) -> tuple[dict[str, _Element], dict[str, _Element]]:
    """Every group and every current (non-history) entry, by UUID text."""
    root = _root(kp)
    groups = {_uuid_text(group): group for group in root.iter("Group")}
    entries = {
        _uuid_text(entry): entry for entry in root.iter("Entry") if _is_group_child(entry)
    }
    return groups, entries


def _parent_uuid(element: _Element) -> str:
    parent = element.getparent()
    if parent is None or parent.tag != "Group":
        return ""
    return _uuid_text(parent)


#
# Deletion records
#


def _deleted_objects(kp: PyKeePass, *, create: bool) -> _Element | None:
    root = _root(kp)
    deleted = root.find("DeletedObjects")
    if deleted is None and create:
        deleted = etree.SubElement(root, "DeletedObjects")
    return deleted


def tombstones(kp: PyKeePass) -> dict[str, datetime]:
    """When each deleted entry or group was deleted, by UUID text."""
    deleted = _deleted_objects(kp, create=False)
    if deleted is None:
        return {}

    out: dict[str, datetime] = {}
    for item in deleted.findall("DeletedObject"):
        uuid_text = item.findtext("UUID")
        text = item.findtext("DeletionTime")
        if not uuid_text:
            continue
        try:
            when = kp._decode_time(text) if text else EPOCH  # noqa: SLF001
        except (ValueError, binascii.Error, OverflowError):
            when = EPOCH
        if uuid_text not in out or when > out[uuid_text]:
            out[uuid_text] = when
    return out


def _write_tombstones(kp: PyKeePass, records: dict[str, datetime]) -> None:
    deleted = _deleted_objects(kp, create=bool(records))
    if deleted is None:
        return

    for item in deleted.findall("DeletedObject"):
        deleted.remove(item)
    for uuid_text, when in records.items():
        deleted.append(
            E.DeletedObject(
                E.UUID(uuid_text),
                E.DeletionTime(kp._encode_time(when)),  # noqa: SLF001
            )
        )


def record_deletion(kp: PyKeePass, element: _Element) -> None:
    """Note that an entry or group, and all it contains, was deleted now.

    Without the record another copy of the database cannot tell a deleted
    entry from one it has and this copy never saw, and a merge would bring it
    back. pykeepass does not write these itself.
    """
    now = datetime.now(UTC)
    deleted = _deleted_objects(kp, create=True)
    uuids = [_uuid_text(element)]
    for child in element.iter("Group", "Entry"):
        if child is not element and _is_group_child(child):
            uuids.append(_uuid_text(child))

    for uuid_text in uuids:
        if uuid_text:
            deleted.append(
                E.DeletedObject(
                    E.UUID(uuid_text),
                    E.DeletionTime(kp._encode_time(now)),  # noqa: SLF001
                )
            )


def record_move(kp: PyKeePass, element: _Element) -> None:
    """Note that an entry or group was moved to another group now."""
    _set_time(kp, element, "LocationChanged", datetime.now(UTC))


#
# Attachments and icons, which live outside the entry that uses them
#


class _Binaries:
    """Copies attachment data from the source and remaps references to it."""

    def __init__(self, target: PyKeePass, source: PyKeePass) -> None:
        self._target = target
        self._source_data = source.binaries
        self._known: dict[bytes, int] | None = None

    def _digest(self, data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    def _target_index(self, data: bytes) -> int:
        if self._known is None:
            self._known = {
                self._digest(existing): index
                for index, existing in enumerate(self._target.binaries)
            }

        digest = self._digest(data)
        if digest not in self._known:
            self._known[digest] = self._target.add_binary(data)
        return self._known[digest]

    def adopt(self, element: _Element) -> None:
        """Point a copied entry's attachments at the target's own data."""
        for value in element.iterfind(".//Binary/Value[@Ref]"):
            try:
                data = self._source_data[int(value.get("Ref"))]
            except (ValueError, IndexError):
                continue
            value.set("Ref", str(self._target_index(data)))


def _merge_icons(target: PyKeePass, source: PyKeePass) -> None:
    source_icons = custom_icons._icons_element(source, create=False)  # noqa: SLF001
    if source_icons is None or not len(source_icons):
        return

    target_icons = custom_icons._icons_element(target, create=True)  # noqa: SLF001
    known = {icon.findtext("UUID") for icon in target_icons.findall("Icon")}
    for icon in source_icons.findall("Icon"):
        if icon.findtext("UUID") not in known:
            target_icons.append(deepcopy(icon))


#
# Comparing and combining versions of one entry
#


def _fingerprint(kp: PyKeePass, entry: _Element) -> bytes:
    """A digest of what an entry holds, ignoring its history and bookkeeping.

    Attachments are compared by content, since the number an entry refers to
    them by differs from file to file.
    """
    copy = deepcopy(entry)
    history = copy.find("History")
    if history is not None:
        copy.remove(history)

    times = copy.find("Times")
    if times is not None:
        for name in VOLATILE_TIMES:
            field = times.find(name)
            if field is not None:
                times.remove(field)

    references = copy.findall("Binary/Value[@Ref]")
    if references:
        binaries = kp.binaries
        for value in references:
            try:
                data = binaries[int(value.get("Ref"))]
            except (ValueError, IndexError):
                data = b""
            value.set("Ref", hashlib.sha256(data).hexdigest())

    for element in copy.iter():
        if element.text is not None and not element.text.strip():
            element.text = None
        element.tail = None

    return hashlib.sha256(etree.tostring(copy, method="c14n")).digest()


def _without_history(entry: _Element) -> _Element:
    copy = deepcopy(entry)
    history = copy.find("History")
    if history is not None:
        copy.remove(history)
    return copy


def _history_limit(kp: PyKeePass) -> int:
    text = kp._xpath(META_PATH, first=True).findtext("HistoryMaxItems")  # noqa: SLF001
    try:
        return int(text) if text else -1
    except ValueError:
        return -1


def _combine_history(
    target: PyKeePass,
    entry: _Element,
    versions: list[_Element],
) -> None:
    """Add versions to an entry's history, oldest first, without duplicates."""
    history = entry.find("History")
    if history is None:
        history = etree.SubElement(entry, "History")

    current = _fingerprint(target, entry)
    seen = {current}
    merged: list[_Element] = []
    for version in [*history.findall("Entry"), *versions]:
        digest = _fingerprint(target, version)
        if digest in seen:
            continue
        seen.add(digest)
        merged.append(version)

    merged.sort(key=lambda version: _time(target, version, "LastModificationTime"))

    limit = _history_limit(target)
    if limit >= 0 and len(merged) > limit:
        merged = merged[len(merged) - limit :]

    for version in history.findall("Entry"):
        history.remove(version)
    for version in merged:
        history.append(version)

    if not len(history):
        entry.remove(history)


#
# The merge
#


def _shallow_group(group: _Element) -> _Element:
    """A copy of a group without the entries and groups inside it."""
    copy = etree.Element("Group")
    for child in group:
        if child.tag not in ("Group", "Entry"):
            copy.append(deepcopy(child))
    return copy


def _is_inside(element: _Element, ancestor: _Element) -> bool:
    return any(parent is ancestor for parent in element.iterancestors())


def merge(target: PyKeePass, source: PyKeePass) -> MergeResult:  # noqa: C901, PLR0912, PLR0915
    """Bring everything the source knows into the target.

    The target is changed in place; the source is only read. Raises MergeError
    when the two cannot be combined, in which case the target is untouched.
    """
    # pylint: disable=too-many-locals, too-many-branches, too-many-statements
    if target.version[0] != source.version[0]:
        # Times and attachments are stored differently, so elements cannot be
        # carried across as they are.
        msg = "the two files use different versions of the KDBX format"
        raise MergeError(msg)

    try:
        target_root_group = _root(target).find("Group")
        source_root_group = _root(source).find("Group")
    except AttributeError as err:
        msg = "one of the files has no content"
        raise MergeError(msg) from err

    if target_root_group is None or source_root_group is None:
        msg = "one of the files has no root group"
        raise MergeError(msg)

    result = MergeResult()
    binaries = _Binaries(target, source)

    target_groups, target_entries = _index(target)
    source_groups, source_entries = _index(source)
    target_dead = tombstones(target)
    source_dead = tombstones(source)

    # The root groups stand for each other whatever their UUIDs: a database
    # has exactly one.
    source_root_uuid = _uuid_text(source_root_group)

    def target_parent_for(source_element: _Element) -> _Element:
        parent_uuid = _parent_uuid(source_element)
        if parent_uuid == source_root_uuid:
            return target_root_group
        return target_groups.get(parent_uuid, target_root_group)

    def deleted_here(uuid_text: str, source_element: _Element) -> bool:
        # Deleted itself, or inside a group that was: not every application
        # records each entry of a group it deletes.
        # Something changed in the very second its group was deleted is
        # given the benefit of the doubt.
        changed = _time(source, source_element, "LastModificationTime")
        if uuid_text in target_dead and target_dead[uuid_text] >= changed:
            return True

        return any(
            target_dead[uuid] > changed
            for uuid in map(_uuid_text, source_element.iterancestors("Group"))
            if uuid in target_dead and uuid not in target_groups
        )

    # Entries the source has and the target lacks, unless deleted here since.
    incoming = {
        uuid_text
        for uuid_text, entry in source_entries.items()
        if uuid_text not in target_entries and not deleted_here(uuid_text, entry)
    }

    # Groups: document order visits a parent before its children, so a new
    # group's parent is always in place by the time it is needed.
    needed_groups: set[str] = set()
    for uuid_text in incoming:
        for ancestor in source_entries[uuid_text].iterancestors("Group"):
            needed_groups.add(_uuid_text(ancestor))

    for uuid_text, source_group in source_groups.items():
        if source_group is source_root_group:
            continue

        target_group = target_groups.get(uuid_text)
        if target_group is None:
            if deleted_here(uuid_text, source_group) and uuid_text not in needed_groups:
                continue

            new_group = _shallow_group(source_group)
            target_parent_for(source_group).append(new_group)
            target_groups[uuid_text] = new_group
            target_dead.pop(uuid_text, None)
            result.added += 1
            continue

        if target_group is target_root_group:
            continue

        newer = _time(source, source_group, "LastModificationTime") > _time(
            target, target_group, "LastModificationTime"
        )
        moved = _time(source, source_group, "LocationChanged") > _time(
            target, target_group, "LocationChanged"
        )

        if newer:
            location = target_group.find("Times/LocationChanged")
            location_text = location.text if location is not None else None
            for child in list(target_group):
                if child.tag not in ("Group", "Entry"):
                    target_group.remove(child)
            for position, child in enumerate(_shallow_group(source_group)):
                target_group.insert(position, child)
            if not moved and location_text is not None:
                kept = target_group.find("Times/LocationChanged")
                if kept is not None:
                    kept.text = location_text
            result.updated += 1

        if moved and _parent_uuid(source_group) != _parent_uuid(target_group):
            destination = target_parent_for(source_group)
            if destination is not target_group and not _is_inside(
                destination, target_group
            ):
                destination.append(target_group)
                location = source_group.findtext("Times/LocationChanged")
                if location:
                    field = target_group.find("Times/LocationChanged")
                    if field is not None:
                        field.text = location
                result.moved += 1

    # Entries.
    for uuid_text, source_entry in source_entries.items():
        target_entry = target_entries.get(uuid_text)

        if target_entry is None:
            if uuid_text not in incoming:
                continue

            new_entry = deepcopy(source_entry)
            binaries.adopt(new_entry)
            target_parent_for(source_entry).append(new_entry)
            target_entries[uuid_text] = new_entry
            target_dead.pop(uuid_text, None)
            result.added += 1
            continue

        source_time = _time(source, source_entry, "LastModificationTime")
        target_time = _time(target, target_entry, "LastModificationTime")
        source_moved = _time(source, source_entry, "LocationChanged") > _time(
            target, target_entry, "LocationChanged"
        )

        # The source's versions, with attachments pointing at target data, so
        # they can be compared with and kept beside the target's own.
        theirs = deepcopy(source_entry)
        binaries.adopt(theirs)
        their_history_element = theirs.find("History")
        their_history = (
            their_history_element.findall("Entry")
            if their_history_element is not None
            else []
        )
        their_current = _without_history(theirs)

        same = _fingerprint(target, their_current) == _fingerprint(target, target_entry)

        if not same and source_time > target_time:
            # Theirs is the newer one: it takes the entry's place and ours
            # becomes history.
            ours_current = _without_history(target_entry)
            our_history_element = target_entry.find("History")
            our_history = (
                our_history_element.findall("Entry")
                if our_history_element is not None
                else []
            )
            parent = target_entry.getparent()
            location = target_entry.findtext("Times/LocationChanged")

            replacement = their_current
            parent.replace(target_entry, replacement)
            if not source_moved and location:
                field = replacement.find("Times/LocationChanged")
                if field is not None:
                    field.text = location
            _combine_history(
                target, replacement, [*our_history, *their_history, ours_current]
            )
            target_entries[uuid_text] = replacement
            target_entry = replacement
            result.updated += 1
        else:
            # Ours stays. Theirs is kept as history when it differs, which
            # covers both an older version and one changed in the same second.
            before = len(target_entry.findall("History/Entry"))
            extra = [] if same else [their_current]
            _combine_history(target, target_entry, [*their_history, *extra])
            after = len(target_entry.findall("History/Entry"))
            if not same:
                result.kept += 1
            elif after != before:
                result.updated += 1

        if source_moved and _parent_uuid(source_entry) != _parent_uuid(target_entry):
            destination = target_parent_for(source_entry)
            destination.append(target_entry)
            location = source_entry.findtext("Times/LocationChanged")
            if location:
                field = target_entry.find("Times/LocationChanged")
                if field is not None:
                    field.text = location
            result.moved += 1

    # What the source deleted after the target last changed it: the entry
    # itself, or a group it is in.
    for uuid_text, entry in list(target_entries.items()):
        if uuid_text in source_entries:
            continue

        changed = _time(target, entry, "LastModificationTime")
        deleted = uuid_text in source_dead and source_dead[uuid_text] >= changed
        deleted = deleted or any(
            source_dead[uuid] > changed
            for uuid in map(_uuid_text, entry.iterancestors("Group"))
            if uuid in source_dead and uuid not in source_groups
        )
        if deleted:
            parent = entry.getparent()
            if parent is not None:
                parent.remove(entry)
            del target_entries[uuid_text]
            result.removed += 1

    # Groups last and deepest first, and only once nothing is left in them: a
    # group deleted there may hold something added here.
    doomed = [
        (uuid_text, group)
        for uuid_text, group in target_groups.items()
        if uuid_text in source_dead
        and uuid_text not in source_groups
        and group is not target_root_group
        and source_dead[uuid_text] >= _time(target, group, "LastModificationTime")
    ]
    doomed.sort(key=lambda item: -len(list(item[1].iterancestors())))
    for uuid_text, group in doomed:
        if group.find("Entry") is not None or group.find("Group") is not None:
            continue
        parent = group.getparent()
        if parent is not None:
            parent.remove(group)
        del target_groups[uuid_text]
        result.removed += 1

    # Deletion records: the union, minus anything that exists after all.
    records = dict(source_dead)
    for uuid_text, when in target_dead.items():
        if uuid_text not in records or when > records[uuid_text]:
            records[uuid_text] = when
    for uuid_text in list(records):
        if uuid_text in target_entries or uuid_text in target_groups:
            del records[uuid_text]
    if records != tombstones(target):
        _write_tombstones(target, records)

    _merge_icons(target, source)
    _adopt_recycle_bin(target, source, target_groups)

    return result


def _adopt_recycle_bin(
    target: PyKeePass,
    source: PyKeePass,
    target_groups: dict[str, _Element],
) -> None:
    """Use the source's recycle bin when the target has none of its own."""
    target_meta = target._xpath(META_PATH, first=True)  # noqa: SLF001
    source_meta = source._xpath(META_PATH, first=True)  # noqa: SLF001
    if target_meta is None or source_meta is None:
        return

    theirs = source_meta.findtext("RecycleBinUUID")
    field = target_meta.find("RecycleBinUUID")
    ours = field.text if field is not None else None

    def usable(text: str | None) -> bool:
        if not text or text not in target_groups:
            return False
        try:
            return UUID(bytes=base64.b64decode(text)).int != 0
        except (ValueError, binascii.Error):
            return False

    if usable(ours) or not usable(theirs):
        return

    if field is None:
        field = etree.SubElement(target_meta, "RecycleBinUUID")
    field.text = theirs
