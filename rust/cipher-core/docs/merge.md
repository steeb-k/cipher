# Merging

`merge(target, source)` brings into `target` what `source` has. It began as the
merge of the Python application (`gsecrets/merge.py`), with everything matched
by UUID; what is different is listed below.

The result counts entries and groups `added`, `updated`, `removed`, `moved`
and `kept`, and `custom_data` items taken. `target_changed()` says whether the
target is any different, and so needs saving. That can be so with nothing
counted, or only `kept`: an older version that went into the history, or a
deletion that was taken note of, is lost if it is not saved.

## What counts as the same

KeePassDX, KeePassXC and others write the whole safe in their own form when one
entry changes. If that counted, every save on a phone would look like a change of
every entry. So an entry is compared by what it says:

- the order of its parts does not matter, except among parts of the same name and
  key;
- a part that is empty or has its default value is as good as absent: history,
  colors, `OverrideURL`, tags, icon 0, `QualityCheck`, the standard fields and the
  parts of `AutoType`;
- times, booleans, colors and tags are compared by value and not by spelling;
- `Protected` counts for the fields a user added. For the standard ones the
  settings of the safe say it;
- when it was last used and where it is are not part of it, as in Python.

Anything else, and any element not known here, counts as a difference.

## Rules

- **Versions.** Of two versions of an entry, the one with the later
  `LastModificationTime` is the current one and the other goes into history. In
  the same second the target's stays. Versions with the same content are kept
  once, and one that equals the current version is dropped. History is then
  trimmed to the target's limits. Of versions from the same second, the one
  trimmed does not depend on the order they arrived in.
- **Groups.** The version with the later `LastModificationTime` gives name,
  notes, icon and the rest. What the crate does not know in the older version
  is kept. See below for what counts as a change of a group.
- **Deletions.** A deletion record removes the entry or group it names, if that
  was changed no later than the record says, and nothing else. An entry in a
  deleted group that has no record of its own was not known where the group was
  deleted, so it stays, and the groups around it stay with it. KeePass,
  KeePassXC, KeePassDX and Cipher record everything in a group they delete.
  The records of what does not survive are kept, so it stays deleted however
  often and in whatever order the copies are merged. The record of what does
  survive is dropped.
- **Moving is wanting to keep.** An entry moved after it was deleted elsewhere
  stays, unless it was moved into the recycle bin. Its `LastModificationTime` is
  then raised to the time of the move, because other programs, and Cipher up to
  0.9.2, compare a deletion with that alone and would delete it again. An older
  copy that differs in nothing else is not put into the history.
- **Places.** The side with the later `LocationChanged` decides where an item
  is. If each side moved one group into the other, the later move stays and the
  earlier one is undone.
- **Attachments** are matched by content and renumbered. Only files that were
  referred to before, or came with the merge, are removed. A reference to no
  file that comes with an entry is moved to a number of 2^30 or more, so that
  it cannot come to mean a file.
- **Custom icons** of both sides are kept, so an unused icon removed on one side
  comes back from the other.
- **Recycle bin.** One that only the source has is adopted. If the two sides
  have different ones, the one with the later `RecycleBinChanged` stays the
  recycle bin and the other is moved into it. If neither side says when, as with
  bins made by Cipher up to 0.9.2, the target keeps its own.
- **Name, description and default user name** of the safe come from the side
  with the later `DatabaseNameChanged`, `DatabaseDescriptionChanged` or
  `DefaultUserNameChanged`. Editing them sets those times.
- **Versions of the format.** KDBX 3 and 4 are not merged with each other. A
  failed merge leaves the target as it was.

## Custom data

Python keeps only the target's `CustomData`, which loses browser associations
made on the other side. Here, in `Meta`, in groups and, through history, in
entries:

- items only one side has are kept;
- for a key both have, the item with the later `LastModificationTime` wins, and
  an item without a time never replaces one;
- in `Meta` the tie goes to the target, in a group to the newer group;
- of two items with one key in a file, the last is the one that counts.

There are no deletion records for custom data, so an item removed on one side
comes back from a copy that still has it. Removing a browser association has to
be done again after such a merge, or on every device. KeePassXC compares the
whole of `CustomData` by one time and, if the source's is newer, removes from
the target what the source lacks; that would lose an association made on the
other side in the meantime, which cannot be told from a removed one. A browser
that comes back can be removed again, and one that is lost has to be paired
again without anyone knowing why, so nothing is removed here. KeePassDX unites
the items as well.

The other settings in `Meta` (history limits, colors and so on) stay the
target's, as in Python.

## What counts as a change of a group

Its name, notes, icon and expiry do. Adding an entry or group to it, or moving
or deleting one in it, does not: `LastModificationTime` stays as it was. Python
moves it, and since it is the only time there is for the group's own fields, an
entry added on one device undid a rename made earlier on another.

KeePassXC does move the time of a group when its contents change. A rename made
here can therefore still be undone by an entry added later in KeePassXC on a
copy that has not seen the rename. From the times alone that is the same as a
rename that somebody changed back.

## Other differences from Python

- In Python a record for a group also removes the entries in it that have no
  record. That loses entries added on another device, for good if the result is
  saved over the only copy, and brings back others when the same file is merged
  again.
- In Python an entry moved out of a group deleted elsewhere is deleted.
- In Python `target_changed` is false when only histories or deletion records
  changed.
- The history of an entry that only the source has is put in order and trimmed
  at once. Python does it when the same file is merged a second time.
- History is trimmed by size as well as by count.
- An empty `History` element stays.
- Python compares entries by their exact XML, so that a safe rewritten by
  KeePassDX counts as changed throughout. See "What counts as the same".
- Deletion records keep their elements, unknown ones included.

## Adopting a file changed elsewhere

`adopt_merged(file, memory)` takes the safe just read from disk, merges the copy
in memory into it and returns the safe to carry on with, what memory added (if
anything changed, it needs saving), and the error if the two could not be
merged, in which case the file's safe is returned unchanged.

Here the target is a file that needs no saving of its own accord, so a history
is only touched if memory holds a version that says something the file does not.
KeePassDX moves `LastModificationTime` when it moves an entry, into the recycle
bin for one, and keeps no version. The same content from another time is
therefore no news. `merge` itself still puts a history in order and within the
limits, as Python does.

## Clocks

Everything is decided by the times devices write, in whole seconds. A clock that
is wrong makes its device's changes too old or too new. An edit, a move or a
deletion made here is always given a time later than the last one the item has,
so that what a user does to something they see is never undone by its past.

Of two changes made in the same second each side keeps its own as the current
one and has the other in history. Nothing is lost, but two copies merged into
each other stay different until the next edit. With one shared file, as in a
synchronized folder, the version in the file is the one both end up with.

## Properties

Tested by `tests/merge_properties.rs`, `tests/merge_cases.rs` and
`tests/merge_devices.rs` with random edits: merging the same source again
changes nothing; merging either way gives the same live entries with the same
values, ties aside; no entry live on either side disappears unless a record at
least as new as its last change names it; every version keeps its own files and
icon; and three devices that merge in turn end up the same, with nothing lost
and nothing deleted coming back, as long as their clocks are right.
