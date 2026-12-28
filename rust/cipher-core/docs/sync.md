# Keeping a safe in step with its file

A safe in a synchronized folder is written by more than one device. A
`Session` holds one safe and the `Storage` of its file, and is the only thing
that writes it. It is plain blocking code: no threads, timers or global state.
The application decides when to call it, from a worker thread, and mirrors
`is_locked`, `is_dirty` and `problem` afterward. Each safe has its own session.
`Session` is `Send`.

## Storage

| Method | Does |
|---|---|
| `read` | The whole file. |
| `signature` | A cheap description of the file's version. |
| `replace` | Replaces the file as a whole if it is still the version with the expected SHA-256, checked as late as possible. |
| `write_copy`, `copies`, `read_copy`, `remove_copy` | Copies kept for the file, named by opaque strings. |

`FileStorage` is the `std::fs` implementation:

- `replace` writes `.cipher-<tag>-<random>.part.tmp` in the same directory,
  gives it the permissions and, if the user may, the group of the file it
  replaces (a new file is readable by its owner only), syncs it, renames it to
  `.cipher-<tag>-<random>.tmp`, reads and compares the file, puts the new one in
  its place and syncs the directory. The tag stands for the file's name. On a
  failure before that the temporary file is removed and the file is as it was.
- "Puts in its place" is an exchange of the two files where the system can do
  that (Linux, on ext4, btrfs, XFS, tmpfs and others). What was replaced is then
  at hand and is compared again. If it is not what was expected, because another
  program wrote the file between the comparison and the exchange, it is kept as
  a recovery copy, and `replace` says so (`Displaced`).
- Elsewhere, and on every FUSE file system, it is a rename, before which the
  signature is compared once more. The document portal of Flatpak is one of
  these: it reports success for an exchange and forgets the old file.
- A process that is killed leaves its temporary file behind. `copies` makes a
  finished one that is older than a minute a recovery copy, since it can hold a
  version that was replaced and not read yet, and removes an unfinished one after
  a day.
- A symbolic link is followed and stays a link.
- A file without write permission is not replaced, although a rename could.
- The signature is size, device, inode, modification and change time.
- Copies are `<name> (recovery <16 hex digits>).kdbx` and
  `<name> (replaced <16 hex digits>).kdbx`, readable by their owner only.
  `FileStorage::new` puts them beside the file the link leads to, from where a
  sync client will carry them to other devices. `with_copies_in` puts them in a
  directory of the application's own, by the hash of the safe's path as it was
  given, and still finds those beside the file.
- **Through the document portal, `with_copies_in` is required.** The application
  sees only the one file. The portal lets it make others beside it, under other
  names, and after the next login does not show them anymore. Without a
  directory `write_copy` therefore fails there, so that nobody is told that
  something was set aside.
- Ownership, access control lists, extended attributes and hard links of the old
  file are not kept: another hard link keeps the old version.

GIO's `replace_contents`, which the Python application uses, writes into the file
itself, so not as a whole, if that is a symbolic link, has several hard links or
is in a directory that is not writable. Here the first two are replaced as a
whole, and the last is a `WriteFailed`.

## State

| State | `is_locked` | Safe in memory | `is_dirty` |
|---|---|---|---|
| Locked | yes | none | no |
| Locked, holding changes | yes | kept, out of reach | yes |
| Clean | no | yes | no |
| Dirty | no | yes | yes |

`problem` is independent of these. It is set by an operation that failed and
stays until `clear_problem`, another problem replaces it, or it is over: after a
save that succeeds, `overwrite`, `discard_local_changes`, `reopen_with`, a fresh
read at `unlock`, and, unless it was about writing, a look at the file that
finds it good.

Dirty means: something in memory is not known to be in the safe's file.

The session remembers the file as it last read or wrote it (signature and
SHA-256). "The file changed" means that its contents no longer have that hash.
It also remembers whether it has written the file: what it wrote may be gone
from there, so that a clean safe can be worth keeping too ("Wrote" below).

`revision` changes whenever the safe in memory was replaced by another one, by
whatever call and whether or not that call succeeded.

## Transitions

| Operation | From | To | Written |
|---|---|---|---|
| `create` | | Clean | The file. With `over`, a "replaced" copy of the file that was there |
| `unlock_from_copy` | Locked | Dirty | Nothing |
| `open`, `unlock` | Locked | Clean, or Dirty if a recovery copy added something | Nothing. A recovery copy with nothing new is removed. |
| `unlock` | Locked, holding changes | Dirty | Nothing |
| `edit` | Clean, Dirty | Dirty if the document or the settings differ | Nothing |
| `poll`, `refresh`, file unchanged | | the same | Nothing |
| `poll`, `refresh`, file changed | Clean | Clean, or Dirty if memory had something the file lacks | Nothing |
| `poll`, `refresh`, file changed | Dirty | Dirty (merged) | Nothing |
| `poll`, `refresh`, file cannot be taken in | | the same, problem | Recovery copy if Dirty or Wrote, or the file is damaged |
| `save` | Clean, file unchanged | Clean | Nothing |
| `edit_and_save` | Clean, Dirty | Clean | The file |
| `edit_and_save`, failed | Clean, Dirty | As before the call, unless the file was already replaced | Pending changes, as `save` does |
| `save` | Dirty | Clean | The file |
| `save` | Dirty | Dirty, problem | See "When a save fails" |
| `overwrite` | Clean, Dirty | Clean | The file, after a "replaced" copy of what could not be taken in |
| `overwrite`, failed | Clean, Dirty | Dirty if something had to be given up | The "replaced" copy. The file counts as not taken in, as before |
| `discard_local_changes` | Clean, Dirty | Clean | A "replaced" copy of memory, if Dirty or the file changed |
| `reopen_with` | Clean, Dirty | Clean or Dirty | Nothing |
| `merge_from`, `merge_copy` | Clean, Dirty | Dirty if it added something | Nothing |
| `change_credentials` | Clean, Dirty | Clean | Pending changes first, then the file with the new credentials |
| `change_credentials`, failed | Clean, Dirty | As the save before it left it; Dirty if `Unverified` or `ChangedButUnsaved` | See "Credentials" |
| `save_before_exit` | Clean, Dirty | Clean or Dirty | The file, or else a recovery copy |
| `lock` | Clean, Dirty | Locked, or Locked holding changes | As `save_before_exit` |

`edit` marks the safe dirty by comparing the document and the settings, so
reading through it does not. It refuses `Safe::set_credentials`: only
`change_credentials` checks that a hardware response belongs to the seed the
file is written with, and the wrong one locks everybody out. Everything else on
a locked session does nothing and says so.

`edit_and_save` is for a change that somebody else asked for and is told about,
such as a login from the browser. Changes that were pending are saved first. If
the new one cannot be saved it is taken out of memory again, with the recovery
copy that held it, so that it is not saved later without anyone knowing. If the
file was replaced and only the check of it failed, the change may be in the file
and stays.

## Saving

1. Read the file. If its contents are not what was last read or written, open
   it with the credentials, and merge what is in memory into it (`adopt_merged`,
   see [merge.md](merge.md)). If it cannot be opened, holds protected values that
   are not text, or cannot be merged, stop: the file stays as it is.
2. If nothing is dirty, stop.
3. Refuse a safe with `unreadable_strings() != 0`.
4. Serialize, and check the bytes with `verify_written`.
5. `replace`. If the file turns out to have changed, start over from 1, at most
   five times.
6. Read the file back and compare it with the bytes written. If it differs,
   start over: another program may have written it right after, and is merged. If
   it cannot be opened, the result is `Unverified`.
7. If `replace` displaced a version, merge it and start over. One that has
   another password or cannot be merged is put back, and the save fails as if
   it had been seen in time. One that is damaged was being written into: it is
   tried again whenever the file is looked at, and at the next unlock.
8. Only now the safe is clean, and recovery copies whose contents it holds are
   removed, unless they have been written again since they were read.

A poll compares signatures first and reads only when they differ. A save always
compares contents, so a change that keeps size and times, as can happen with
coarse time stamps, is not missed by `save`. `refresh` compares contents too, and
so does the first `poll` that comes two seconds or more after a version was
read: from then on any change shows in the times.

A file that could not be taken in is remembered, so that it is not decrypted
again every few seconds, and a poll reports it once. A save reports it each
time.

### When a save fails

| `ProblemKind` | Meaning | File | Recovery copy |
|---|---|---|---|
| `Unreadable(WrongCredentials)` | Another password or key | untouched | if Dirty or Wrote |
| `Unreadable(Damaged)` | Truncated, garbage, half synchronized | untouched | yes |
| `Unmergeable` | Opens, but cannot be merged, or is another safe | untouched | if Dirty or Wrote |
| `SeedChanged` | The seed changed, so the hardware key has to be asked again | untouched | if Dirty or Wrote |
| `Missing` | Deleted or renamed | not created | yes |
| `ReadFailed` | The system said no | untouched | yes |
| `WriteFailed` | The system said no | untouched | if Dirty or Wrote |
| `KeepsChanging` | Changed during each of five attempts | theirs | yes |
| `Unverified` | Read-back differs, or the directory sync failed | unknown | yes |
| `Unsaveable` | Memory cannot be written as a file that reads back | untouched | none possible |

A recovery copy is a verified, encrypted safe, read back after writing. A
session keeps writing the same one until a save succeeds. If it cannot be
written, `Problem::recovery_error` says why and the changes are only in memory.

A poll that finds the file missing or unreadable for a moment reports nothing
when nothing is dirty.

### What the user can do

- `overwrite`: write anyway. A file that can be merged still is merged; one that
  cannot is kept as a "replaced" copy first.
- `reopen_with`: the other device changed the password; use the new one and keep
  both sides' changes. After `SeedChanged`, with the response to
  `file_kdf_seed()`; the password is probably the same, but the application lets
  the user enter another one as well.
- `discard_local_changes`: take the file, keeping memory as a "replaced" copy.
  If that copy cannot be written, nothing is discarded.
- `export`: the safe as bytes, to save a copy elsewhere.
- `merge_from`: take in another copy, such as a "conflicted copy".
  `is_copy_of_this` says beforehand whether it is one: the root group is the
  same and, since the safes that the Python application makes all share one
  (issue #20), so is some entry, group or deletion, or one side has none.
  Recovery copies go by the root group alone.

A changed file is another safe, and is refused with `Unmergeable`, if its root
group is another one. If the root group is one of the three that the Python
application and its predecessors gave every new safe, something else must be in
both safes too. Exempt from that is a safe that was empty when it was opened,
since two devices may each have added the first entries. With `reopen_with`, a
file that has nothing in it is refused as well unless the safe is empty too.
Otherwise the safe would be mixed with another one and saved with its password.

## When a changed file is written back

After taking in a changed file, the session is dirty, and so gets saved, only if
memory holds something the file lacks: an entry or group that no record deletes,
a newer version or a later move, an older version with other content that is not
in the history, a deletion record, an icon, custom data, or a setting changed
here. A file that says the same in another form is taken as it is
(see "What counts as the same" in [merge.md](merge.md)).

This is more than thrift. A write that nobody needs goes to the server while the
other device may still be saving. Seen with Nextcloud and KeePassDX, when each
save on the phone was answered with one:

- The phone deleted a second entry before the answer to the first was uploaded.
  The desktop client found both sides changed and made a "conflicted copy" of
  the answer, in which the second entry was still there.
- The phone's upload met the desktop's and was refused (HTTP 423). It came later
  and replaced what had been written in the meantime.

Merging with memory cannot be left out, even with nothing unsaved. The phone
replaces whatever the server has, so a file can arrive that lacks what was saved
here before, and then memory is where it still is.

## Conflicted copies

If both the file and the server's version changed, the Nextcloud client renames
the file to `<name> (conflicted copy <date> <time>).kdbx` and puts the server's
version in its place. Syncthing makes a `<name>.sync-conflict-<date>-<time>-<id>.kdbx`.
A session goes by the path, also through the document portal, so it takes in the
new file, adds what it had saved before, and saves that. The file at the path
ends up with the changes of both sides, and everything the copy holds is in it.

The copy is from before the merge, so an entry that was deleted elsewhere can
still be in it. Merging it (`merge_from`) does not bring that entry back, since
the deletion is known by then. If no session was open when the conflict arose,
merging the copy is the way to get at what only it has.

The application neither looks for such copies nor removes them. In a Flatpak it
cannot see them, because the document portal shows it the one file.

What a user does with one: unlock the safe, choose "Merge from File…" in the main
menu and pick the conflicted copy. Cipher says that it is a copy of this safe, adds what
only the copy has, and tells how many entries changed (none, if it had nothing
new). Look that what you expect is there, then delete the conflicted copy.

That choice never replaces the safe with the copy. A copy that does not open with
the safe's password, because it was changed on one side, is asked for its own,
and so is a safe whose file was given another password while it was open.

## Recovery copies at unlock

Every recovery copy of the file is opened with the credentials and, if its root
group is the same, merged in. It is removed only after a save that holds its
contents has been verified (at once, if it adds nothing). One that does not
open, for instance after a password change, stays, is listed in
`Unlocked::unmerged`, and can be merged with its own credentials
(`merge_copy`). One that is damaged or belongs to another safe stays too, and is
listed in `Unlocked::unusable`. With a hardware key, the response for a copy is
to the seed in that copy (`kdf_seed` of its bytes).

If the file is missing or damaged, `unlock` fails. `recovery_copies` lists what
there is, and `unlock_from_copy` opens one in the file's place. `save` then
merges with a file that has come back. One that is still gone or damaged takes
`overwrite`, which is for the user to ask for: it may be on its way from another
device. Until then what is changed goes into the recovery copy that was opened,
unless another session has written to it meanwhile: a copy is only ever replaced
by the session that knows what is in it.

## The backups before saves

`FileStorage::arm_backup` has `replace` keep what it replaces: the exact bytes on
disk, not a new encryption of them. The application arms it after each unlock of
the safe's own file. A backup is then taken by the first save after that, and by
the first save of each later local day while the safe stays unlocked: by the
automatic save, a manual one, the browser, locking or quitting.

There are at most two per safe:

| Backup | File name | Is |
| --- | --- | --- |
| Recent | `<name> (backup <local time>).kdbx` | The one taken last |
| Daily | `<name> (daily backup).kdbx` | The last one taken on an earlier day than that |

When a new recent backup takes the place of one from an earlier day, that one is
renamed to be the daily backup, in the place of the daily one there was. When it
takes the place of one of the same day, that one is removed. The daily backup is
so the file as it was before the last unlock-and-save of an earlier day, or
before the first save of that day if there was only one. It is not the state at
the very start of that day where the safe was unlocked and saved several times:
that would take a third file.

- Both are in `<directory>/<name>-<8 hex digits of the path's hash>/`, the path
  with its links followed, so that every spelling of it finds the same ones, mode
  0600 in directories of mode 0700. The application's directory is `backups` in
  its data directory, beside the recovery copies of a Flatpak. The single backup
  that earlier builds made has the recent one's name and is taken up as that.
- The new one is written whole and synced before the file is replaced. The
  others are renamed or removed only after the file was replaced. The daily
  backup has one name, so renaming onto it replaces it in one step: there is
  never a moment without one, or with two. A process that is killed in between
  can leave a second recent one; the newest counts, and the next backup settles
  the rest.
- The day is the local date in the name, as it was when the backup was taken.
  Another time zone or the end of summer time changes nothing that was taken. A
  clock that was set back makes nothing due until the next unlock or a later
  day; a recent backup dated in the future becomes the daily one only if there
  is none, and otherwise gives way to the new recent one like one of the same
  day.
- A save that fails and is tried again does not write it again, and the others
  stay until a save succeeds. A file that is the same as a recent backup that is
  there is not kept twice, whatever the times say, and one that is the same as
  the new one does not become the daily backup. A second backup within one second
  gets a number after the time, so that it does not overwrite the first before
  the file was replaced.
- If it cannot be taken, the save goes ahead, and `take_backup_failure` says so
  once. No later save of that day takes it: the file is not what it was anymore.
- A `replace` that does not happen (`Changed`, `Io`) leaves it due.
- Only the version that was expected is kept: after a merge that is the other
  device's. A new safe, or a file that was gone, has nothing to keep, and no
  later save of that day takes one either.
- `save` only replaces a file that opened as this safe. `overwrite` also replaces
  one that did not, and that one, which is set aside as a "replaced" copy, must
  not push out a backup of a good one: the application calls `disarm_backup`
  before such an `overwrite`, and `rearm_backup` after it, in case nothing was
  replaced.
- `backups` lists them, the recent one first, also while the safe is locked,
  missing or damaged.
- Each opens with the password the safe had when it was taken; a password change
  is a save like any other. Nothing reads them back by itself, and the
  application only hands out copies.

## Ending and locking

`save_before_exit` saves like `save`. It returns `Clean`, `Saved`,
`SetAside(name)` or `NotSaved(problem)`, and each outcome once: further calls
return `None` unless something was edited, taken in or written meanwhile. Each
call looks at the file, and while something is not in it tries again; it returns
only an outcome of another kind. It blocks for as long as the storage does; an
application that must not block calls it on a worker.

If the file is gone or damaged and no recovery copy could be written, the
outcome is `NotSaved` and the safe counts as dirty, even if nothing was edited.

`lock` does the same and forgets the safe. If changes are neither in the file
nor in a recovery copy, the safe stays in memory: `is_locked` and `is_dirty` are
both true, `safe` is `None`, and `unlock` with the same password and key gives
it back. An application that ends in this state loses those changes, and should
say so. The password is the one the safe had when it was locked, even if the
file has another by now: taking the file's would let anybody who can replace the
file read what is in memory.

Passwords, protected fields, attachments and keys are wiped from memory when the
safe is forgotten. Titles, user names, addresses and notes are only freed, and
can be found in the memory of the process until it is used again.

## Credentials, settings and the KDF seed

Saves keep the KDF seed, as the Python application does;
`set_seed_policy(KdfSeed::Rotate)` draws a new one each time. With a hardware
response in the key it is always kept.

`change_credentials` saves what is pending, then writes with the new
credentials. A new hardware response has to be computed for `kdf_seed()`, and
that seed is passed along; if it is not the file's, nothing happens. If the
write fails, the session is as before. If it is only unconfirmed
(`Unverified`), the session keeps the new credentials and tries both on the file
from then on. `ChangedButUnsaved` means that the file has the new credentials and
the session keeps them, but that a version displaced at that moment could not be
saved after it was merged.

A merged safe is built from the file, so cipher, compression, key derivation and
history limits changed here are applied to it: those that differ from the file
they were changed in, or all of them if this side's `SettingsChanged` is later.

If one side is KDBX 4 and the other 3.1, because another device upgraded the
safe, the 3.1 side is upgraded with the other's key derivation and merged. A
pair of 3.1 safes stays 3.1.

## For the application

- Discard an untouched new entry (`Safe::discard`) before `save`, `poll` or
  `lock`, as the Python application does; otherwise it is saved.
- After a `Report` with `external` set, or whenever `revision` is different,
  everything held from the safe is stale. Look things up again by UUID.
  `external` can be set with empty lists, when another device wrote the same
  content.
- `poll` never writes. Call `save` if `is_dirty` and saving automatically.
- Python saves two seconds after the last change (ten at most), polls every five
  seconds and on return to the window. Those timers belong to the application.
- A `Storage` for a virtual file system or a document provider may not be able
  to write beside the file. It can keep copies anywhere, as long as `copies`
  finds them again for the same file.

## Deliberate differences from the Python application

1. The file is checked by its contents before writing, not by size and
   modification time, and again just before the rename.
2. What is written is verified first and read back afterward.
3. A failed save keeps a recovery copy at once, not only when the process ends.
4. Each recovery copy has a name of its own; Python has one per safe and
   overwrites it. They are removed after a verified save; Python removes one as
   soon as it is merged into memory, before it is saved.
5. A missing file is not recreated by a save; that takes `overwrite`.
6. "Overwrite" and "load their version" keep what they give up.
7. Locking writes and forgets the safe; Python keeps it in memory, unsaved
   changes and all.
8. A changed file that cannot be merged never simply wins, not even with nothing
   unsaved.
9. KDBX 3.1 and 4 are merged by upgrading; Python refuses.
10. Settings changed here survive a merge with a changed file.
11. An edit that only went into history is saved, since the merge says that the
    target changed (`MergeResult::target_changed`).
12. A file that is damaged while nothing is unsaved is reported and memory is
    set aside; Python shows a notification once.
13. A file that turns out to be another safe is not merged.
14. A file that KeePassDX saved is not written back unless something is missing
    from it. Python does that from the second time on.
15. The file is always replaced as a whole. See "Storage" for where GIO does not.

## Limits

- Where files cannot be exchanged, which includes every safe a Flatpak opens
  through the document portal, there is a moment between the last comparison and
  the rename in which another writer's file is replaced unseen. With a
  writer that replaced the file several times a second, through the portal, 16
  of 3,879 versions were lost in 1,635 saves, so it is about a millisecond per
  save. A
  device that still holds what was lost merges it back at its next poll; one that
  has locked or exited does not, and then the sync service's file versions are
  the only net. No lock is honored by sync clients.
- A session that has only read the safe and has nothing unsaved leaves no
  recovery copy when the file has another password at the time it is locked. A
  copy under the old password would otherwise be left on every device each time
  the password is changed.
- A writer that changes the file in place can be read half done. It shows as
  `Damaged` and passes when the writer finishes.
- Network and FUSE file systems may not rename atomically, may cache reads so
  that the read-back proves less than it seems, and may ignore `fsync`.
- An entry deleted by a program that records no deletion comes back.
- Restoring an older version of the file while a session is unlocked is merged
  with what is in memory. Lock first when rolling a safe back.
- That a safe rewritten by another program needs no write is tested with files
  of KeePassDX 4.6.3 only. KeePassXC rewrites entries too, and it has not been
  tried whether these rules cover its form. Where they do not, one more save,
  and once an extra history version of each entry, follow a save by KeePassXC.
- A write that is needed can still meet a change made elsewhere at the same time,
  and leave a conflicted copy.
- A single old version that was removed from the history of an entry elsewhere
  comes back from memory, since nothing records that.
- Of two settings changes on two devices, this side's wins here if it was not
  yet in the file.
