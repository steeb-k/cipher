# Keeping a safe in step with its file

A safe in a synchronized folder is written by more than one device. A
`Session` holds one safe and the `Storage` of its file, and is the only thing
that writes it. It is plain blocking code: no threads, timers or global state.
The application decides when to call it, from a worker thread, and mirrors
`is_locked`, `is_dirty` and `problem` afterward. Each safe has its own session.

## Storage

| Method | Does |
|---|---|
| `read` | The whole file. |
| `signature` | A cheap description of the file's version. |
| `replace` | Replaces the file as a whole, after asking `still_expected` as late as it can. |
| `write_copy`, `copies`, `read_copy`, `remove_copy` | Copies kept for the file, named by opaque strings. |

`FileStorage` is the `std::fs` implementation:

- `replace` writes `.cipher-<random>.tmp` in the same directory, gives it the
  permissions of the file it replaces (a new file is readable by its owner
  only), syncs it, calls `still_expected`, renames it over the file and syncs
  the directory. On a failure before the rename the temporary file is removed
  and the file is as it was. A process that is killed in between leaves the
  temporary file behind; it is never cleaned up, since it could be another
  process's write in progress.
- A symbolic link is followed and stays a link. GIO's `replace_contents`
  without `REPLACE_DESTINATION`, which the Python application uses, is
  documented to do the same.
- A file without write permission is not replaced, although a rename could.
- The signature is size, device, inode, modification and change time.
- Copies are `<name> (recovery <16 hex digits>).kdbx` and
  `<name> (replaced <16 hex digits>).kdbx` beside the file the link leads to,
  readable by their owner only. A sync client will carry them to other devices.
- Ownership, extended attributes and hard links of the old file are not kept.

## State

| State | `is_locked` | Safe in memory | `is_dirty` |
|---|---|---|---|
| Locked | yes | none | no |
| Locked, holding changes | yes | kept, out of reach | yes |
| Clean | no | yes | no |
| Dirty | no | yes | yes |

`problem` is independent of these. It is set by an operation that failed and
stays until `clear_problem`, another problem replaces it, or `overwrite`,
`discard_local_changes`, `reopen_with` or a fresh read at `unlock` resolves it.
A later successful save does not clear it.

Dirty means: something in memory is not known to be in the safe's file.

The session remembers the file as it last read or wrote it (signature and
SHA-256). "The file changed" means that its contents no longer have that hash.

## Transitions

| Operation | From | To | Written |
|---|---|---|---|
| `open`, `unlock` | Locked | Clean, or Dirty if a recovery copy added something | Nothing. A recovery copy with nothing new is removed. |
| `unlock` | Locked, holding changes | Dirty | Nothing |
| `edit` | Clean, Dirty | Dirty if the document differs | Nothing |
| `poll`, `refresh`, file unchanged | | the same | Nothing |
| `poll`, `refresh`, file changed | Clean | Clean, or Dirty if memory had something the file lacks | Nothing |
| `poll`, `refresh`, file changed | Dirty | Dirty (merged) | Nothing |
| `poll`, `refresh`, file cannot be taken in | | the same, problem | Recovery copy if Dirty or the file is damaged |
| `save` | Clean, file unchanged | Clean | Nothing |
| `save` | Dirty | Clean | The file |
| `save` | Dirty | Dirty, problem | See "When a save fails" |
| `overwrite` | Clean, Dirty | Clean | The file, after a "replaced" copy of what could not be taken in |
| `discard_local_changes` | Clean, Dirty | Clean | A "replaced" copy of memory, if Dirty or the file changed |
| `reopen_with` | Clean, Dirty | Clean or Dirty | Nothing |
| `merge_from`, `merge_copy` | Clean, Dirty | Dirty if it added something | Nothing |
| `change_credentials` | Clean, Dirty | Clean | Pending changes first, then the file with the new credentials |
| `save_before_exit` | Clean, Dirty | Clean or Dirty | The file, or else a recovery copy |
| `lock` | Clean, Dirty | Locked, or Locked holding changes | As `save_before_exit` |

`edit` marks the safe dirty by comparing the document, so reading through it
does not. Everything else on a locked session does nothing and says so.

## Saving

1. Read the file. If its contents are not what was last read or written, open
   it with the credentials, and merge what is in memory into it (`adopt_merged`,
   see [merge.md](merge.md)). If it cannot be opened, holds protected values that
   are not text, or cannot be merged, stop: the file stays as it is.
2. If nothing is dirty, stop.
3. Refuse a safe with `unreadable_strings() != 0`.
4. Serialize, and check the bytes with `verify_written`.
5. `replace`. Just before the rename the file is read and hashed again. If it
   changed, start over from 1, at most five times.
6. Read the file back and compare it with the bytes written.
7. Only now the safe is clean, and recovery copies whose contents it holds are
   removed.

A poll compares signatures first and reads only when they differ. A save always
compares contents, so a change that keeps size and times, as can happen with
coarse time stamps, is missed by `poll` but not by `save`. `refresh` compares
contents too.

A file that could not be taken in is remembered, so that it is not decrypted
again every few seconds, and a poll reports it once. A save reports it each
time.

### When a save fails

| `ProblemKind` | Meaning | File | Recovery copy |
|---|---|---|---|
| `Unreadable(WrongCredentials)` | Another password or key | untouched | if Dirty |
| `Unreadable(Damaged)` | Truncated, garbage, half synchronized | untouched | yes |
| `Unmergeable` | Opens, but cannot be merged | untouched | if Dirty |
| `SeedChanged` | A pending hardware-key lock no longer fits the seed | untouched | if Dirty |
| `Missing` | Deleted or renamed | not created | yes |
| `ReadFailed`, `WriteFailed` | The system said no | untouched | if Dirty |
| `KeepsChanging` | Changed during each of five attempts | theirs | if Dirty |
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
  both sides' changes.
- `discard_local_changes`: take the file, keeping memory as a "replaced" copy.
  If that copy cannot be written, nothing is discarded.
- `export`: the safe as bytes, to save a copy elsewhere.
- `merge_from`: take in another copy, such as a "conflicted copy".

## Recovery copies at unlock

Every recovery copy of the file is opened with the credentials and, if its root
group is the same, merged in. It is removed only after a save that holds its
contents has been verified (at once, if it adds nothing). One that does not
open, for instance after a password change, stays, is listed in
`Unlocked::unmerged`, and can be merged with its own credentials
(`merge_copy`). With a hardware key, the response for a copy is to the seed in
that copy (`kdf_seed` of its bytes).

## Ending and locking

`save_before_exit` saves like `save`. It returns `Clean`, `Saved`,
`SetAside(name)` or `NotSaved(problem)`, and each outcome once: further calls
return `None` unless something was edited or taken in meanwhile. While something
is not in the file a further call tries again and returns only an outcome of
another kind. It blocks for as long as the storage does; an application that
must not block calls it on a worker.

If the file is gone or damaged and no recovery copy could be written, the
outcome is `NotSaved` and the safe counts as dirty, even if nothing was edited.

`lock` does the same and forgets the safe. If changes are neither in the file
nor in a recovery copy, the safe stays in memory: `is_locked` and `is_dirty` are
both true, `safe` is `None`, and `unlock` with the same password and key gives
it back. An application that ends in this state loses those changes, and should
say so.

## Credentials, settings and the KDF seed

Saves keep the KDF seed, as the Python application does;
`set_seed_policy(KdfSeed::Rotate)` draws a new one each time. With a hardware
response in the key it is always kept.

`change_credentials` saves what is pending, then writes with the new
credentials. A new hardware response has to be computed for `kdf_seed()`, and
that seed is passed along; if it is not the file's, nothing happens. If the
write fails, the session is as before. If it is only unconfirmed
(`Unverified`), the session keeps the new credentials and tries both on the file
from then on.

A merged safe is built from the file, so cipher, compression, key derivation and
history limits changed here are applied to it: those that differ from the file
they were changed in, or all of them if this side's `SettingsChanged` is later.

If one side is KDBX 4 and the other 3.1, because another device upgraded the
safe, the 3.1 side is upgraded with the other's key derivation and merged. A
pair of 3.1 safes stays 3.1.

## For the application

- Discard an untouched new entry (`Safe::discard`) before `save`, `poll` or
  `lock`, as the Python application does; otherwise it is saved.
- After a `Report` with `external` set, everything held from the safe is stale.
  Look things up again by UUID. It can be set with empty lists, when another
  device wrote the same content.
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
4. Recovery copies are beside the safe, not in the application's data directory,
   and each has a name of its own. They are removed after a verified save;
   Python removes one as soon as it is merged into memory, before it is saved.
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

## Limits

- `unlock` needs the safe's file. While it is missing, recovery copies stay
  where they are and are not offered.
- Between the last comparison and the rename there is a moment, of microseconds,
  in which another writer's file is replaced. No portable call renames only if
  the target is unchanged, and no lock is honored by sync clients. A device that
  still holds what was lost merges it back at its next poll; the sync service's
  file versions are the other net.
- A writer that changes the file in place can be read half done. It shows as
  `Damaged` and passes when the writer finishes.
- Network and FUSE file systems may not rename atomically, may cache reads so
  that the read-back proves less than it seems, and may ignore `fsync`.
- An entry deleted by a program that records no deletion comes back.
- Restoring an older version of the file while a session is unlocked is merged
  with what is in memory. Lock first when rolling a safe back.
- Of two settings changes on two devices, this side's wins here if it was not
  yet in the file.
