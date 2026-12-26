# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

import io
import json
import logging
import threading
from pathlib import Path
from time import perf_counter

from gi.repository import Gio, GLib, GObject
from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

import gsecrets.config_manager as config
from gsecrets import merge
from gsecrets.err import ErrorType, error, generic_error
from gsecrets.recent_manager import RecentManager
from gsecrets.safe_element import SafeEntry, SafeGroup
from gsecrets.utils import LazyValue, compare_passwords

# GTK uses G_PRIORITY_HIGH_IDLE + 10 for resizing operations, and
# G_PRIORITY_HIGH_IDLE + 20 for redrawing operations. We use a slightly lower
# priority.
PRIORITY = GLib.PRIORITY_HIGH_IDLE + 25
BATCH_SIZE: int = 10

FILE_ATTRIBUTES = ",".join(
    (
        Gio.FILE_ATTRIBUTE_STANDARD_SIZE,
        Gio.FILE_ATTRIBUTE_TIME_MODIFIED,
        Gio.FILE_ATTRIBUTE_TIME_MODIFIED_USEC,
    )
)

# What identifies one version of the file: its size and modification time.
FileSignature = tuple[int, int, int]


class DatabaseManager(GObject.Object):
    # pylint: disable=too-many-public-methods
    # pylint: disable=too-many-instance-attributes
    """Implements database functionality that is independent of the UI.

    Useful attributes:
     .path: str containing the filepath of the database
     .is_dirty: bool telling whether the database is in a dirty state

    Group objects are of type `pykeepass.group.Group`
    Entry objects are of type `pykeepass.entry.Entry`
    Instances of both have useful attributes:
    .uuid: a `uuid.UUID` object
    """

    # self.db contains a `PyKeePass` database
    _elements_loaded = False
    password_try = ""
    save_running = False
    _opened = False

    # The version of the file that the copy in memory came from or was last
    # written as. A file that no longer matches was changed by something else.
    file_signature: FileSignature | None = None
    # The version of the file seen by the most recent check.
    seen_signature: FileSignature | None = None

    # Counts changes made in memory, so a save can tell whether anything was
    # changed while it was writing.
    _generation = 0
    _saved_generation = 0
    # Counts completed writes.
    save_count = 0

    # True while the lists of entries and groups are being replaced wholesale.
    rebuilding = False

    # Only used for setting the credentials to their actual values in case of
    # errors.
    old_password: str = ""
    composition_key: bytes | None = None

    trash_bin: SafeGroup | None = None
    root: SafeGroup | None = None

    locked = GObject.Property(type=bool, default=False)
    is_dirty = GObject.Property(type=bool, default=False)

    # To be emitted when the elements list model needs to be re sorted.
    sorting_changed = GObject.Signal(arg_types=(bool,))

    # Emitted after every entry and group was replaced by a new object, because
    # the file was loaded again or merged with. Anything held from before is
    # stale and has to be looked up again by UUID.
    reloaded = GObject.Signal()

    def __init__(self, key_providers: list, database_path: str) -> None:
        """Initialize the database handling logic.

        :param str database_path: The database path
        """
        super().__init__()

        self.entries = Gio.ListStore.new(SafeEntry)
        self.groups = Gio.ListStore.new(SafeGroup)

        self._key_providers = key_providers
        self._path = database_path
        self.db: PyKeePass = None

        self._save_lock = threading.Lock()
        self.connect("notify::is-dirty", self._on_is_dirty_notify)

    def _on_is_dirty_notify(self, _dbm, _pspec):
        if self.is_dirty:
            self._generation += 1

    def unlock_async(
        self,
        password: str,
        composition_key: bytes | None = None,
        callback: Gio.AsyncReadyCallback = None,
    ) -> None:
        """Unlocks and opens a safe.

        This pykeepass to open a safe database. If the database cannot
        be opened, an exception is raised.

        :param str password: password to use or an empty string
        :param str composition_key: composition_key as bytes
        :param GAsyncReadyCallback: callback run after the unlock operation ends
        """
        self._opened = False

        def unlock_task(task, _source_object, _task_data, _cancellable):
            if Path(self._path).suffix == ".kdb":
                # NOTE kdb is a an older format for Keepass databases.
                err = error(ErrorType.UNSUPPORTED_FORMAT)
                task.return_error(err)
                return

            try:
                db, signature = self._read(self._path, password, composition_key)
            except GLib.Error as err:
                task.return_error(err)
            else:
                self.composition_key = composition_key
                self.file_signature = signature
                task.return_value(db)

        task = Gio.Task.new(self, None, callback)
        task.run_in_thread(unlock_task)

    def unlock_finish(self, result):
        """Finish unlocking.

        Can raise errors.
        """
        _success, db = result.propagate_value()

        self.db = db
        self._opened = True
        logging.debug("Opening of safe %s was successful", self.path)

        if not self._elements_loaded:
            # The root group is wanted before the lists below have loaded.
            self.root = SafeGroup(self, db.root_group)

            now = perf_counter()
            GLib.idle_add(self._load_groups, now, priority=PRIORITY)
            GLib.idle_add(self._load_entries, now, priority=PRIORITY)

            self._elements_loaded = True

        self.notify("description")
        self.notify("name")

    def _load_groups(self, then):
        total = len(self.db.groups)
        n_loaded = self.groups.get_n_items()

        if n_loaded == total:
            elapsed = perf_counter() - then
            logging.debug("Finished loading %s groups in %.2fs", n_loaded, elapsed)
            return GLib.SOURCE_REMOVE

        to_load = min(BATCH_SIZE, total - n_loaded)

        groups = [
            self.root if self.root and g.is_root_group else SafeGroup(self, g)
            for g in self.db.groups[n_loaded : n_loaded + to_load]
        ]
        self.groups.splice(n_loaded, 0, groups)

        return GLib.SOURCE_CONTINUE

    def _load_entries(self, then):
        total = len(self.db.entries)
        n_loaded = self.entries.get_n_items()

        if n_loaded == total:
            elapsed = perf_counter() - then
            logging.debug("Finished loading %s entries in %.2fs", n_loaded, elapsed)
            return GLib.SOURCE_REMOVE

        to_load = min(BATCH_SIZE, total - n_loaded)

        entries = [
            SafeEntry(self, e) for e in self.db.entries[n_loaded : n_loaded + to_load]
        ]
        self.entries.splice(n_loaded, 0, entries)

        return GLib.SOURCE_CONTINUE

    #
    # Database Modifications
    #

    def save_async(self, callback: Gio.AsyncReadyCallback) -> None:
        """Write all changes to database.

        This consists in two parts, we first save it to a byte stream in memory
        and then we write the contents of the stream into the database using
        Gio. This is done in this way since pykeepass save is not atomic,
        whereas GFile operations are.

        Note that certain operations in pykeepass can fail at the middle of the
        operation, nuking the database in the process.
        """
        task = Gio.Task.new(self, None, callback)
        task.run_in_thread(self._save_task)

    def _save_task(self, task, _obj, _data, _cancellable):
        # One write at a time. A save asked for while another is running waits
        # and then writes whatever was changed in the meantime, where it used to
        # give up and leave the safe marked as saved.
        with self._save_lock:
            if not self.is_dirty or self._generation == self._saved_generation:
                task.return_boolean(False)
                logging.debug("Safe has nothing to save")
                return

            logging.debug("Saving database %s", self.path)
            self.save_running = True
            try:
                self._write(task)
            finally:
                self.save_running = False

    def _write(self, task):
        generation = self._generation
        try:
            contents = self.serialize()
        except Exception as err:  # pylint: disable=broad-except
            task.return_error(generic_error(str(err)))
            return

        gfile = Gio.File.new_for_path(self._path)
        try:
            gfile.replace_contents(
                contents, None, False, Gio.FileCreateFlags.NONE, None
            )
        except GLib.Error as err:
            task.return_error(err)
            return

        self._saved_generation = generation
        self.save_count += 1
        self.file_signature = self._query_signature(self._path)
        task.return_boolean(True)

    def serialize(self) -> bytes:
        """The database as the bytes of a KDBX file."""
        with io.BytesIO() as buf:
            self.db.save(buf)
            return buf.getvalue()

    def save_finish(self, result: Gio.AsyncResult) -> bool:
        """Finish save_async.

        Returns whether the safe was saved. Can raise GLib.Error.
        """
        is_saved = result.propagate_boolean()
        self._mark_clean_if_saved()

        if is_saved:
            logging.debug("Database %s saved successfully", self.path)

        return is_saved

    def _mark_clean_if_saved(self) -> None:
        """Clear the dirty flag unless something changed during the save."""
        if self._generation == self._saved_generation:
            if self.is_dirty:
                self.is_dirty = False
        else:
            logging.debug("Safe changed while it was being saved")

    def save_sync(self) -> None:
        """Write the database now, blocking. Can raise GLib.Error.

        For when the process is about to end and there is no main loop left
        to finish an asynchronous save.
        """
        with self._save_lock:
            generation = self._generation
            try:
                contents = self.serialize()
            except Exception as err:  # pylint: disable=broad-except
                raise generic_error(str(err)) from err

            gfile = Gio.File.new_for_path(self._path)
            gfile.replace_contents(
                contents, None, False, Gio.FileCreateFlags.NONE, None
            )
            self._saved_generation = generation
            self.save_count += 1
            self.file_signature = self._query_signature(self._path)

        self._mark_clean_if_saved()

    def mark_clean(self) -> None:
        """Forget unsaved changes, as when the user chooses to discard them."""
        self._saved_generation = self._generation
        self.is_dirty = False

    def set_credentials_async(
        self,
        password: str,
        composition_key: bytes | None = None,
        callback: Gio.AsyncReadyCallback = None,
    ) -> None:
        """Set credentials for safe.

        It does almost the same as save_async, with the difference that
        correctly handles errors, it won't leave the database in a state where
        its fields have the incorrect values.
        """

        def set_credentials_task(task, obj, data, cancellable):
            self.old_password = self.password
            self.password = password

            self.composition_key = composition_key
            if composition_key:
                self.db.keyfile = io.BytesIO(composition_key)
            else:
                self.db.keyfile = None

            self.is_dirty = True

            self._save_task(task, obj, data, cancellable)

        task = Gio.Task.new(self, None, callback)
        task.run_in_thread(set_credentials_task)

    def set_credentials_finish(self, result):
        try:
            is_saved = result.propagate_boolean()
        except GLib.Error:
            self.password = self.old_password

            raise

        self._mark_clean_if_saved()
        if is_saved:
            logging.debug("Credentials changed successfully")

        return is_saved

    def add_to_history(self) -> None:
        gfile = Gio.File.new_for_path(self._path)
        uri = gfile.get_uri()

        recents = RecentManager()
        recents.add_item(gfile)

        # Set last opened database.
        config.set_last_opened_database(uri)

        if not config.get_remember_composite_key():
            return

        keyprovider_pairs = config.get_last_used_key_provider()

        data = {}
        for key_provider in self._key_providers:
            if key_provider.available and key_provider.key:
                provider_config = key_provider.config()
                data[type(key_provider).__name__] = provider_config

        keyprovider_pairs[uri] = json.dumps(data)
        config.set_last_used_key_provider(keyprovider_pairs)

    @staticmethod
    def _query_signature(path: str) -> FileSignature | None:
        """The size and modification time of a file. Blocking."""
        gfile = Gio.File.new_for_path(path)
        try:
            info = gfile.query_info(FILE_ATTRIBUTES, Gio.FileQueryInfoFlags.NONE, None)
        except GLib.Error:
            logging.exception("Could not read file size")
            return None

        return DatabaseManager._signature_from_info(info)

    @staticmethod
    def _signature_from_info(info: Gio.FileInfo) -> FileSignature:
        return (
            info.get_size(),
            info.get_attribute_uint64(Gio.FILE_ATTRIBUTE_TIME_MODIFIED),
            info.get_attribute_uint32(Gio.FILE_ATTRIBUTE_TIME_MODIFIED_USEC),
        )

    @staticmethod
    def _read(
        path: str,
        password: str | None,
        composition_key: bytes | None,
    ) -> tuple[PyKeePass, FileSignature | None]:
        """Open a database file. Blocking. Raises GLib.Error.

        The file is read in one go and decrypted from memory, so the size and
        time noted alongside describe exactly the bytes that were opened.
        """
        gfile = Gio.File.new_for_path(path)
        signature = None
        try:
            info = gfile.query_info(FILE_ATTRIBUTES, Gio.FileQueryInfoFlags.NONE, None)
            signature = DatabaseManager._signature_from_info(info)
            _success, contents, _etag = gfile.load_contents(None)
        except GLib.Error as err:
            if err.matches(Gio.io_error_quark(), Gio.IOErrorEnum.NOT_FOUND):
                raise error(ErrorType.FILE_NOT_FOUND) from err
            raise

        try:
            db = PyKeePass(
                io.BytesIO(contents),
                password,
                io.BytesIO(composition_key) if composition_key else None,
            )
        except CredentialsError as err:
            raise error(ErrorType.CREDENTIALS_ERROR) from err
        except Exception as err:  # pylint: disable=broad-except
            raise generic_error(str(err)) from err

        db.filename = path
        return db, signature

    def check_file_changes_async(self, callback: Gio.AsyncReadyCallback) -> None:
        task = Gio.Task.new(self, None, callback)
        task.run_in_thread(self._check_file_changes_task)

    def _check_file_changes_task(self, task, _obj, _data, _cancellable):
        gfile = Gio.File.new_for_path(self._path)
        try:
            info = gfile.query_info(FILE_ATTRIBUTES, Gio.FileQueryInfoFlags.NONE, None)
        except GLib.Error as err:
            self.seen_signature = None
            task.return_error(err)
        else:
            self.seen_signature = self._signature_from_info(info)
            task.return_boolean(self.file_signature != self.seen_signature)

    def check_file_changes_finish(self, result: Gio.AsyncResult) -> bool:
        """Finish check_file_changes_async.

        Returns whether the file was changed, can raise GLib.Error.
        """
        return result.propagate_boolean()

    def file_changed_sync(self) -> bool:
        """Whether the file differs from the copy in memory. Blocking.

        Raises GLib.Error when the file cannot be examined.
        """
        gfile = Gio.File.new_for_path(self._path)
        info = gfile.query_info(FILE_ATTRIBUTES, Gio.FileQueryInfoFlags.NONE, None)
        return self.file_signature != self._signature_from_info(info)

    #
    # Changes made to the file by something else
    #

    def read_file_async(
        self,
        callback: Gio.AsyncReadyCallback,
        path: str | None = None,
    ) -> None:
        """Open a file with this safe's credentials, without adopting it.

        By default the safe's own file, to see what another device wrote to
        it; or any other copy of the safe, to merge it in.
        """
        password = self.db.password
        composition_key = self.composition_key
        generation = self._generation

        def read_task(task, _obj, _data, _cancellable):
            try:
                db, signature = self._read(path or self._path, password, composition_key)
            except GLib.Error as err:
                task.return_error(err)
            else:
                task.return_value((db, signature, generation))

        task = Gio.Task.new(self, None, callback)
        task.run_in_thread(read_task)

    def read_file_finish(
        self, result: Gio.AsyncResult
    ) -> tuple[PyKeePass, FileSignature | None, int]:
        """Finish read_file_async. Can raise GLib.Error.

        Returns the database, the version of the file it was read from, and
        a token for adopt().
        """
        _success, value = result.propagate_value()
        return value

    def read_file_sync(self) -> tuple[PyKeePass, FileSignature | None]:
        """Open the safe's own file again. Blocking. Can raise GLib.Error."""
        return self._read(self._path, self.db.password, self.composition_key)

    def adopt(
        self,
        db: PyKeePass,
        signature: FileSignature | None,
        token: int | None = None,
    ) -> bool:
        """Replace the copy in memory with a database read from the file.

        Refuses, returning False, when something was changed in memory since
        the file was read: that change would be lost.
        """
        if self.is_dirty or (token is not None and token != self._generation):
            return False

        self.db = db
        self.file_signature = signature
        self._rebuild_elements()
        return True

    def adopt_merged(
        self,
        db: PyKeePass,
        signature: FileSignature | None,
        token: int | None = None,
    ) -> merge.MergeResult | None:
        """Take up the file as it is now, keeping what only this copy has.

        The copy in memory has no unsaved changes, but that does not make it
        redundant. When a sync client finds a file changed on two devices it
        keeps one and sets the other aside as a "conflicted copy"; if the one
        set aside was ours, the file now lacks what was last saved from here
        and this copy is the only place it still exists where the safe can
        reach. So the two are merged, and the safe is left needing a save
        when the file turned out to be missing something.

        Returns None, changing nothing, when something was changed in memory
        since the file was read; merge_from() is the way then. Otherwise
        returns what this copy contributed.
        """
        if self.is_dirty or (token is not None and token != self._generation):
            return None

        try:
            contributed = merge.merge(db, self.db)
        except merge.MergeError as err:
            # Nothing unsaved is at stake, so the file simply wins.
            logging.warning("Could not merge with the changed safe: %s", err)
            contributed = merge.MergeResult()

        self.db = db
        self.file_signature = signature
        self._rebuild_elements()
        if contributed.target_changed:
            self.is_dirty = True

        return contributed

    def merge_from(
        self,
        other: PyKeePass,
        signature: FileSignature | None = None,
    ) -> merge.MergeResult:
        """Bring another copy's changes into the one in memory.

        Pass the signature when the other copy is the safe's own file as it
        is now, so that saving afterward is not taken for a conflict with it.
        Raises merge.MergeError, leaving everything as it was.
        """
        result = merge.merge(self.db, other)
        if signature is not None:
            self.file_signature = signature

        self._rebuild_elements()
        # Whatever this side had that the file does not still needs writing.
        self.is_dirty = True
        return result

    def _rebuild_elements(self) -> None:
        """Wrap every entry and group afresh after the database was replaced."""
        for index in range(self.entries.get_n_items()):
            self.entries.get_item(index).retire()

        self.rebuilding = True
        try:
            self.root = None
            self.trash_bin = None
            groups = [SafeGroup(self, group) for group in self.db.groups]
            entries = [SafeEntry(self, entry) for entry in self.db.entries]
            self.groups.splice(0, self.groups.get_n_items(), groups)
            self.entries.splice(0, self.entries.get_n_items(), entries)
            self._elements_loaded = True
        finally:
            self.rebuilding = False

        self.notify("name")
        self.notify("description")
        self.emit(self.reloaded)

    def find_entry(self, uuid) -> SafeEntry | None:
        for index in range(self.entries.get_n_items()):
            entry = self.entries.get_item(index)
            if entry.uuid == uuid:
                return entry

        return None

    def find_group(self, uuid) -> SafeGroup | None:
        for index in range(self.groups.get_n_items()):
            group = self.groups.get_item(index)
            if group.uuid == uuid:
                return group

        return None

    @property
    def password(self) -> str:
        """Get the current password or '' if not set."""
        if db := self.db:
            return db.password or ""

        return ""

    @password.setter
    def password(self, new_password: str | None) -> None:
        """Set database password (None if a old_composition key is used)."""
        self.db.password = new_password
        self.is_dirty = True

    @GObject.Property(type=str, default="")
    def name(self) -> str:
        """Get the database name or '' if not set."""
        return self.db.database_name or ""

    @name.setter  # type: ignore
    def name(self, new_name: str | None) -> None:
        """Set database name."""
        self.db.database_name = new_name
        self.is_dirty = True

    @GObject.Property(type=str, default="")
    def description(self) -> str:
        """Get the database description or '' if not set."""
        return self.db.database_description or ""

    @description.setter  # type: ignore
    def description(self, new_description: str | None) -> None:
        """Set database description."""
        self.db.database_description = new_description
        self.is_dirty = True

    @property
    def default_username(self) -> str:
        """Get the default username or '' if not set."""
        return self.db.default_username or ""

    @default_username.setter
    def default_username(self, new_username: str | None) -> None:
        """Set default username."""
        self.db.default_username = new_username
        self.is_dirty = True

    #
    # Read Database
    #

    # Check if entry with title in group exists
    def check_entry_in_group_exists(self, title, group):
        entry = self.db.find_entries(
            title=title,
            group=group,
            recursive=False,
            history=False,
            first=True,
        )
        return entry is not None

    #
    # Database creation methods
    #

    # Set the first password entered by the user (for comparing reasons)
    def set_password_try(self, password):
        self.password_try = password

    def compare_passwords(self, password2: str) -> bool:
        """Compare the first password entered by the user with the second one.

        It also does not allow empty passwords.
        :returns: True if passwords match and are non-empty.
        """
        return compare_passwords(self.password_try, password2)

    def parent_checker(self, current_group, moved_group):
        """Return True if moved_group is an ancestor of current_group."""
        # recursively invoke ourself until we reach the root group
        if current_group.is_root_group:
            return False
        if current_group.uuid == moved_group.uuid:
            return True
        return self.parent_checker(current_group.parentgroup, moved_group)

    @property
    def version(self):
        """Returns the database version."""
        return self.db.version

    @property
    def opened(self) -> bool:
        return self._opened

    @property
    def path(self) -> str:
        return self._path

    def get_salt_as_lazy(self) -> LazyValue[bytes]:
        path = self.path
        return LazyValue(lambda: DatabaseManager.salt_from_path(path))

    # This is static so as there is no need to carry around a
    # DatabaseManager object in another thread
    @staticmethod
    def salt_from_path(path: str) -> bytes:
        db = PyKeePass(path, None, None, decrypt=False)
        return db.database_salt
