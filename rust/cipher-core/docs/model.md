# The model and editing

The XML tree is the only copy of a safe. `EntryRef` and `GroupRef` are views
into it, and every edit is a method of `Safe` that changes the tree. What the
crate does not know about (elements, attributes, their order) is never rebuilt,
so it survives editing and merging.

Entries and groups are named by `Uuid`. A reference into the tree does not
survive an edit; a `Uuid` does. Of two elements with one `Uuid`, the first in
the document is the one an operation reaches.

## API

| Area | Functions |
|---|---|
| Finding | `entries`, `groups`, `root_group`, `entry`, `group`, `parent_of`, `is_inside`, `path_of`, `root_uuid`, `recycle_bin` |
| Reading an entry | `title`, `username`, `password`, `url`, `notes`, `field`, `is_protected`, `attribute_keys`, `color`, `tags`, `otp`, `otp_secret`, `history`, `attachment_names`, `attachment_data`, `attachments`, `icon`, `custom_icon`, the times, `expires`, `expired` |
| Editing | `set_name` (title or group name), `set_notes`, `set_username`, `set_password`, `set_url`, `set_attribute`, `remove_attribute`, `set_color`, `set_tags`, `set_otp_secret`, `set_otp`, `set_icon`, `set_custom_icon`, `clear_custom_icon`, `set_expires`, `set_expiry_time`, `add_attachment`, `remove_attachment`, `touch`, `set_time` |
| History | `save_history`, `delete_history`, `restore_history` |
| Structure | `add_entry`, `add_provisional_entry`, `discard`, `add_group`, `duplicate_entry`, `move_to`, `trash`, `delete`, `add_tombstone` |
| Safe | `database_name`, `description`, `default_username`, `history_max_items`, `history_max_size` and their setters, `icons`, `icon_data`, `add_icon`, `remove_unreferenced_icons`, `custom_data`, `set_custom_data`, `remove_custom_data`, `reference`, `dereference` |
| Settings | `set_cipher`, `set_compressed`, `set_kdf`, `set_credentials`, `upgrade_to_kdbx4` |
| Writing | `serialize`, `verify_written` |
| Merging | `merge`, `adopt_merged` (see [merge.md](merge.md)) |

The caller saves a version with `save_history` before editing an entry; the
setters do not do it by themselves, as in the Python application.

## Invariants

- A value goes into a protected element only through the tree's setters, so it
  is never written in the plain, and the reverse.
- History is oldest first. It is trimmed from the oldest end to
  `HistoryMaxItems` and `HistoryMaxSize`, counting size as KeePassXC does.
- Deleting writes a `DeletedObjects` record for every entry and group deleted,
  and moving writes `LocationChanged`.
- An attachment's file is removed only when nothing, history included, refers
  to it any longer. The other references are renumbered.
- Times are written as the safe's version does (base64 seconds in 4.x, ISO
  8601 with `Z` in 3.1) and either is read.
- A KDBX 3.1 safe stays 3.1 until `upgrade_to_kdbx4` is called.
- Changing the credentials or the KDF makes a new KDF seed, except with a
  challenge-response key, whose answer belongs to the seed.

## Writing a file

`serialize` gives the bytes. Before they replace a file, `verify_written` opens
them again and checks that no protected value is unreadable and that the tree,
the inner header and the settings are those in memory. Replacing the file
atomically is the caller's job.

## Differences from the Python application

Deliberate:

- History is appended oldest first and trimmed by count and by size. Python
  trims by neither when saving.
- Deletion records and `LocationChanged` are always written.
- A duplicate keeps which attributes are protected, the attachments, the custom
  icon and the Auto-Type settings. Python drops them.
- Deleting removes only attachments nothing refers to, and renumbers history
  and, in KDBX 3.1, the IDs in `Meta/Binaries` too. pykeepass can leave history
  pointing at another file, and in 3.1 leaves the IDs as they were while it
  renumbers the references.
- New UUIDs are random (version 4). pykeepass writes version 1 UUIDs, which
  hold the computer's network address and the time.
- A new safe gets its own UUIDs, times and KDF seed. In Python every new safe
  keeps the seed of the stock database.
- Changing the password makes a new KDF seed.
- Times in KDBX 3.1 are whole seconds ending in `Z`.
- `restore_history` is new.
- A safe cannot be given credentials without a password and a key, or with a key
  that is empty, which Python ignores without a word.
- A change of the settings that fails leaves the safe as it was. Python keeps
  the new credentials after a failed change.

- Adding, moving or deleting something in a group does not change the group's
  modification time; see [merge.md](merge.md).
- An edit gets a time later than the last one even if that is in the future.
- `DatabaseNameChanged`, `DatabaseDescriptionChanged`, `DefaultUserNameChanged`,
  `RecycleBinChanged`, `MasterKeyChanged` and `SettingsChanged` are written.

## KDBX 3.1 safes with stale attachment IDs

A KDBX 3.1 safe in which the Python application has deleted an attachment has
IDs in `Meta/Binaries` with gaps or duplicates, and references that mean the
position. The Python application reads it right; KeePassXC goes by ID and shows
the wrong file or none. Opening such a safe numbers the pool by position in
memory, and the next save repairs the file. It is recognized by IDs that are
not 0, 1, 2 and so on, none of them lower than its position, with every
reference lower than the number of files. A reference beyond that can only be
an ID, and then nothing is changed.

What a deleted attachment did to the history cannot be repaired: there, the
wrong reference looks like any other.

Kept as Python does it, though it may be worth changing:

- `RecycleBinEnabled` is ignored.
- A new safe names KeePassXC as its `Generator`, as the stock database does.

Not here:

- Generating one-time codes (only the stored field is handled).
- Everything about files on disk, recent safes and remembered key providers
  (`database_manager.py`), and everything about widgets and filtering.

## Tests

`tests/oracle.py` makes reference merges and edit scripts with the Python
application; `tests/oracle.rs` repeats them and compares the trees. A small set
is in `tests/data/oracle`. For the large one:

    flatpak run --filesystem=$HOME/cipher --filesystem=$HOME/cipher-testlab \
        --command=python3 io.github.steeb_k.Cipher \
        cipher-core/tests/oracle.py $HOME/cipher-testlab/model-oracle 500 300

`tests/merge_devices.rs` plays three devices that edit and merge in turn, and
`tests/merge_cases.rs` makes pairs with attachments, icons and full histories.
Both write their pairs to `CIPHER_CASES_DIR`, `oracle.py --merge` merges those
with Python, and `tests/oracle.rs` compares them if `CIPHER_TESTLAB` is the
directory that has them in `model-oracle`. Of 1625 pairs, five differ there that
the comparison does not excuse, all for reasons given in [merge.md](merge.md):
three have groups moved into each other, and in two an older copy differs only
in the time that a move gave the newer one.

To open what the tests write with pykeepass and KeePassXC:

    CIPHER_REWRITE_DIR=$HOME/cipher-testlab/model-out cargo test -p cipher-core
    python3 cipher-core/tests/check_model_outputs.py $HOME/cipher-testlab/model-out
