# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

import hashlib
import logging
import os
import typing
from dataclasses import dataclass, field
from enum import Enum
from gettext import gettext as _
from gettext import ngettext
from pathlib import Path

from gi.repository import Adw, Gio, GLib, GObject, Gtk

import gsecrets.config_manager
from gsecrets import const, favicon
from gsecrets.err import QUARK, ErrorType
from gsecrets.merge import MergeError
from gsecrets.browser.matching import hostname
from gsecrets.icon_download import BulkIconDownload
from gsecrets.entry_page import EntryPage
from gsecrets.entry_row import EntryRow
from gsecrets.group_page import GroupPage
from gsecrets.group_row import GroupRow
from gsecrets.safe_element import SafeElement, SafeEntry, SafeGroup
from gsecrets.selection_manager import SelectionManager
from gsecrets.unlocked_headerbar import UnlockedHeaderBar
from gsecrets.widgets.browsing_panel import BrowsingPanel
from gsecrets.widgets.database_settings_dialog import DatabaseSettingsDialog
from gsecrets.widgets.properties_dialog import PropertiesDialog
from gsecrets.widgets.references_dialog import ReferencesDialog
from gsecrets.widgets.unsaved_changes_dialog import UnsavedChangesDialog

if typing.TYPE_CHECKING:
    from collections.abc import Callable

    from gsecrets.database_manager import DatabaseManager
    from gsecrets.widgets.window import Window

# How soon a change is written to the file, in seconds, and the longest that
# continuous editing can put that off.
SAVE_DELAY = 2
SAVE_DELAY_MAX = 10
# How often the file is looked at for changes made by something else.
WATCH_INTERVAL = 5


class Problem(Enum):
    """Why changes made here are stuck in memory."""

    # The file was changed elsewhere and the two could not be merged.
    CONFLICT = 1
    # The file could not be written.
    SAVE = 2


@dataclass
class SyncRequest:
    """One pass of bringing the file and the copy in memory in line."""

    # Asked for by the user, who should hear how it went.
    manual: bool = False
    # Whether changes made here may be written.
    save: bool = False
    callbacks: list = field(default_factory=list)

    def absorb(self, other: SyncRequest) -> None:
        self.manual = self.manual or other.manual
        self.save = self.save or other.save
        self.callbacks.extend(other.callbacks)


class UndoData:
    def __init__(self, elements, toast):
        self.elements = elements
        self.toast = toast


class AttributeUndoData:
    # pylint: disable=too-many-arguments
    def __init__(
        self,
        toast: Adw.Toast,
        entry: SafeEntry,
        key: str,
        value: str,
        protected: bool = False,
    ):
        self.toast = toast
        self.key = key
        self.value = value
        self.entry = entry
        self.protected = protected


@Gtk.Template(resource_path="/org/gnome/World/Secrets/gtk/unlocked_database.ui")
class UnlockedDatabase(Adw.BreakpointBin):
    # pylint: disable=too-many-instance-attributes
    # pylint: disable=too-many-public-methods
    __gtype_name__ = "UnlockedDatabase"

    # The bulk website-icon fetch in progress, if any. See download_website_icons().
    _icon_download: BulkIconDownload | None = None

    # Connection handlers
    db_locked_handler: int | None = None
    # Used only to delete the clipboard if the window is not active.
    on_is_active_handler: int | None = None
    _current_element: SafeElement | None = None
    _lock_timer_handler: int | None = None
    save_loop: int | None = None  # If int, the file is watched and saved to
    session_handler_id: int | None = None

    _dirty_handler: int | None = None
    _reloaded_handler: int | None = None
    _window_active_handler: int | None = None
    _save_timeout: int | None = None
    _dirty_since: int | None = None
    _sync_current: SyncRequest | None = None
    _sync_pending: SyncRequest | None = None
    problem: Problem | None = None
    # A version of the file that could not be read or merged, so that it is
    # not tried again every few seconds.
    _failed_signature = None
    _unsaved_dialog: Adw.Dialog | None = None
    _provisional_entry: SafeEntry | None = None
    # The element whose page fills the content pane, if any.
    _edited_element: SafeElement | None = None
    # True while the view is being pointed at new objects after a reload.
    restoring = False

    _problem_banner = Gtk.Template.Child()

    headerbar_stack = Gtk.Template.Child()
    _split_view = Gtk.Template.Child()
    toolbar_view = Gtk.Template.Child()
    _select_entry_status_page = Gtk.Template.Child()
    _empty_page = Gtk.Template.Child()

    _search_active: bool = False
    _search_bar = Gtk.Template.Child()
    _search_entry = Gtk.Template.Child()

    _selection_mode: bool = False
    _selection_mode_headerbar = Gtk.Template.Child()
    _selection_mode_action_bar = Gtk.Template.Child()
    _delete_selection_button = Gtk.Template.Child()
    _cut_selection_button = Gtk.Template.Child()
    _paste_selection_button = Gtk.Template.Child()
    _selection_mode_title = Gtk.Template.Child()
    _cut_paste_button_stack = Gtk.Template.Child()
    _clear_selection_button = Gtk.Template.Child()

    undo_data: UndoData | None = None
    attribute_undo_data: AttributeUndoData | None = None

    def __init__(self, window: Window, dbm: DatabaseManager):
        super().__init__()
        # Instances
        self.window: Window = window
        self.database_manager: DatabaseManager = dbm

        root_group = SafeGroup.get_root(dbm)
        self.props.current_element = root_group

        # Headerbars
        self.headerbar = UnlockedHeaderBar(self)

        self.headerbar_stack.add_child(self.headerbar)
        self.headerbar_stack.props.visible_child = self.headerbar

        self._select_entry_status_page.props.icon_name = f"{const.APP_ID}-symbolic"

        self.active_element: SafeElement | None = None

        # Browser Mode
        self.browsing_panel = BrowsingPanel(self)
        self.toolbar_view.props.content = self.browsing_panel

        self.setup()

        self.clipboard = self.get_clipboard()

        self.db_locked_handler = self.database_manager.connect(
            "notify::locked",
            self._on_database_lock_changed,
        )
        self._dirty_handler = dbm.connect("notify::is-dirty", self._on_dirty_notify)
        self._reloaded_handler = dbm.connect("reloaded", self._on_database_reloaded)
        self._window_active_handler = window.connect(
            "notify::is-active", self._on_window_active_notify
        )
        GLib.idle_add(self._merge_recovery_copy)

        # Sets the menu's save button sensitive property.
        save_action = window.lookup_action("db.save_dirty")
        dbm.bind_property("is-dirty", save_action, "enabled")

        search_action = Gio.PropertyAction.new("db.search", self, "search-active")
        window.add_action(search_action)

        def on_locked(dbm, _spec):
            if dbm.locked:
                self._search_bar.set_key_capture_widget(None)
            else:
                self._search_bar.set_key_capture_widget(window)

        dbm.connect("notify::locked", on_locked)
        self._search_bar.set_key_capture_widget(window)

        self._search_entry.connect("search-changed", self._on_search_changed)
        self._search_entry.connect("next-match", self._on_search_next_match)
        self._search_entry.connect("previous-match", self._on_search_previous_match)
        self.bind_property(
            "search-active",
            self._search_bar,
            "search-mode-enabled",
            GObject.BindingFlags.SYNC_CREATE | GObject.BindingFlags.BIDIRECTIONAL,
        )

        self._split_view.connect("notify::show-content", self._on_show_content_notify)
        self._split_view.connect("notify::collapsed", self._on_collapsed_notify)

        self._selection_manager = SelectionManager(self)

    def inner_dispose(self):
        logging.debug("Database disposed")
        self.cleanup()

        if self.db_locked_handler:
            self.database_manager.disconnect(self.db_locked_handler)
            self.db_locked_handler = None

        for handler in (self._dirty_handler, self._reloaded_handler):
            if handler:
                self.database_manager.disconnect(handler)
        self._dirty_handler = None
        self._reloaded_handler = None

        if self._window_active_handler:
            self.window.disconnect(self._window_active_handler)
            self._window_active_handler = None

    def setup(self):
        self.start_save_loop()
        self.start_database_lock_timer()

        app = self.window.props.application
        self.session_handler_id = app.connect(
            "notify::screensaver-active",
            self.on_session_lock,
        )

    def listbox_row_factory(self, element: SafeElement) -> Gtk.Widget:
        if element.is_entry:
            row = EntryRow(self)
            row.props.safe_entry = element
            return row

        row = GroupRow(self)
        row.props.safe_group = element
        return row

    def show_edit_page(self, element: SafeElement, new: bool = False) -> None:
        self.start_database_lock_timer()
        # Sets the accessed time.
        element.touch()

        self._split_view.props.show_content = True

        if self.active_element == element:
            return

        self._discard_provisional_entry(unless=element)
        self._present_edit_page(element, new)

    def _present_edit_page(self, element: SafeElement, new: bool = False) -> None:
        self.active_element = element
        self._edited_element = element

        if element.is_group:
            page = GroupPage(self, element)
        else:
            page = EntryPage(self, element, new)

        page = Adw.NavigationPage.new(page, "Edit")
        self._split_view.props.content = page

        self.browsing_panel.selection_model.props.selected_item = element

    def show_browser_page(self, group: SafeGroup) -> None:
        self.start_database_lock_timer()
        if self._discard_provisional_entry():
            self._split_view.props.content = self._empty_page
            self._edited_element = None

        self.active_element = group
        self.props.current_element = group
        self._split_view.props.show_content = False
        self.browsing_panel.visit_group(group)

    def _navigate_back(self):
        if element := self.active_element:
            parent_group = element.parentgroup
            self.show_browser_page(parent_group)
            return

        self.show_browser_page(self.current_element)

    #
    # Group and Entry Management
    #

    @GObject.Property(type=SafeElement)
    def current_element(self) -> SafeElement:
        # FIXME Rename to current_group, check all uses
        return self._current_element

    @current_element.setter  # type: ignore
    def current_element(self, element: SafeElement) -> None:
        self._current_element = element

    #
    # Events
    #

    def lock_safe(self):
        self.database_manager.props.locked = True

    def on_add_entry_action(self) -> None:
        """CB when the Add Entry menu was clicked."""
        group = self.props.current_element
        # Not a change to the safe until something is typed into it; see
        # _discard_provisional_entry().
        new_entry: SafeEntry = group.new_entry(provisional=True)
        self.show_edit_page(new_entry, new=True)
        self._provisional_entry = new_entry

    def _discard_provisional_entry(self, unless: SafeElement | None = None) -> bool:
        """Drop the new entry if the user left it without entering anything.

        Returns whether an entry was removed.
        """
        entry = self._provisional_entry
        if entry is None or (unless is not None and unless == entry):
            return False

        self._provisional_entry = None
        if not entry.discard_if_untouched():
            return False

        logging.debug("Dropped a new entry that was left empty")
        if self.active_element == entry:
            self.active_element = None
        return True

    def on_add_group_action(self) -> None:
        """CB when menu entry Add Group is clicked."""
        group = self.props.current_element
        safe_group = group.new_subgroup()
        self.show_edit_page(safe_group)

    def on_element_delete_action(self) -> None:
        """Delete the visible entry from the menu."""
        if element := self.active_element:
            parent_group = element.parentgroup
            self.browsing_panel.unselect(element)
            self.active_element = parent_group
            if element.trash():
                elements = []
            else:
                elements = [(element, parent_group)]

            self._split_view.props.content = self._empty_page
            self._edited_element = None
            self.deleted_notification(elements)
            self._navigate_back()

    def deleted_notification(self, elements):
        n_del = len(elements)
        if n_del:
            label = ngettext(
                "Element deleted",
                "{} Elements deleted",
                n_del,
            ).format(n_del)
        else:
            label = _("Deletion completed")

        toast = Adw.Toast.new(label)

        if n_del:
            toast.props.button_label = _("Undo")
            toast.props.action_name = "win.db.undo_delete"

        if data := self.undo_data:
            data.toast.dismiss()

        def dismissed_db(toast):
            if (data := self.undo_data) and data.toast == toast:
                self.undo_data = None

        toast.connect("dismissed", dismissed_db)

        self.undo_data = UndoData(elements, toast)
        self.window.toast_overlay.add_toast(toast)

    def undo_delete(self):
        if data := self.undo_data:
            for element, element_parent in data.elements:
                element.move_to(element_parent)

            self.undo_data = None

    def attribute_deleted(self, entry, key, value, protected):
        toast = Adw.Toast.new(_("Attribute deleted"))
        toast.props.button_label = _("Undo")
        toast.props.action_name = "win.db.undo_attribute_delete"

        if data := self.attribute_undo_data:
            data.toast.dismiss()

        undo_data = AttributeUndoData(toast, entry, key, value, protected)
        self.attribute_undo_data = undo_data
        self.window.toast_overlay.add_toast(toast)

    def undo_attribute_delete(self):
        if data := self.attribute_undo_data:
            data.toast.dismiss()
            data.entry.set_attribute(data.key, data.value, data.protected)

            self.attribute_undo_data = None

    def on_entry_duplicate_action(self):
        if element := self.active_element:
            element.duplicate()

    def send_to_clipboard(
        self,
        text: str,
        message: str = "",
        toast_overlay: Adw.ToastOverlay | None = None,
    ) -> None:
        if not message:
            message = _("Copied")

        self.start_database_lock_timer()

        if self.on_is_active_handler:
            self.disconnect(self.on_is_active_handler)
            self.on_is_active_handler = None

        self.clipboard.set(text)

        if toast_overlay:
            window = toast_overlay.get_root()
            toast = Adw.Toast.new(message)
            toast_overlay.add_toast(toast)
        else:
            window = self.window
            self.window.send_notification(message)

        clear_clipboard_time = gsecrets.config_manager.get_clear_clipboard()
        clipboard_last_content = self.clipboard.get_content()

        def callback():
            if window.props.is_active:
                if clipboard_last_content == self.clipboard.get_content():
                    logging.debug("Clipboard cleared")
                    self.clipboard.set_content(None)
            else:
                logging.debug(
                    "Could not clear the clipboard, it will clear on new focus",
                )

                def on_is_active(window, _pspec):
                    if self.on_is_active_handler:
                        window.disconnect(self.on_is_active_handler)
                        self.on_is_active_handler = None

                    # Only clear clipboard if we set ourselves the content.
                    if clipboard_last_content == self.clipboard.get_content():
                        logging.debug("Clipboard cleared")
                        self.clipboard.set_content(None)

                self.on_is_active_handler = window.connect(
                    "notify::is-active",
                    on_is_active,
                )

            return GLib.SOURCE_REMOVE

        GLib.timeout_add_seconds(clear_clipboard_time, callback)

    def show_database_settings(self) -> None:
        DatabaseSettingsDialog(self).present(self)

    def on_session_lock(self, app: Gtk.Application, _pspec: GObject.ParamSpec) -> None:
        if (
            app.props.screensaver_active
            and not self.database_manager.props.locked
            and gsecrets.config_manager.get_lock_on_session_lock()
        ):
            self.lock_timeout_database()

    #
    # Dialog Creator
    #

    def show_references_dialog(self) -> None:
        """Show a Group/Entry reference dialog.

        Invoked by the app.entry.references action
        """
        ReferencesDialog(self).present(self)

    def show_properties_dialog(self) -> None:
        """Show a Group/Entry property dialog.

        Invoked by the app.element.properties action
        """
        PropertiesDialog(self).present(self)

    #
    # Utils
    #

    def _on_database_lock_changed(self, _database_manager, _value):
        locked = self.database_manager.props.locked
        if locked:
            if self._discard_provisional_entry():
                self._split_view.props.content = self._empty_page
                self._edited_element = None
                self.active_element = self.props.current_element

            self.cleanup()
            if gsecrets.config_manager.get_save_automatically():
                self.auto_save_database()

            filepath = self.database_manager.path
            self.window.start_database_opening_routine(filepath)
        else:
            self.window.view = self.window.View.UNLOCKED_DATABASE
            self.setup()
            # Whatever another device did while the safe was locked.
            self.synchronize()

    def lock_timeout_database(self):
        self.database_manager.props.locked = True

        # NOTE: Notification that a safe has been locked.
        self.window.send_notification(_("Safe locked due to inactivity"))

    #
    # Helper Methods
    #

    def cleanup(self) -> None:
        """Stop all ongoing operations.

        * stop the save loop
        * cancel all timers
        * stop lisening to screensaver

        This is the opposite of setup().
        """
        logging.debug("Cleaning database %s", self.database_manager.path)

        if self._lock_timer_handler:
            GLib.source_remove(self._lock_timer_handler)
            self._lock_timer_handler = None

        # Do not listen to screensaver kicking in anymore
        if self.session_handler_id:
            app = self.window.props.application
            if app:
                app.disconnect(self.session_handler_id)

            self.session_handler_id = None

        # stop the save loop
        if self.save_loop:
            GLib.source_remove(self.save_loop)
            self.save_loop = None

        if self._save_timeout:
            GLib.source_remove(self._save_timeout)
            self._save_timeout = None
            self._dirty_since = None

        # Cleanup temporal files created when opening attachments.
        def callback(gfile, result):
            try:
                gfile.delete_finish(result)
            except GLib.Error:
                logging.exception("Could not delete temporal file")

        cache_dir = Path(GLib.get_user_cache_dir()) / const.SHORT_NAME / "tmp"
        for root, _dirs, files in os.walk(cache_dir):
            for file_name in files:
                file_path = Path(root) / file_name
                gfile = Gio.File.new_for_path(str(file_path))
                gfile.delete_async(GLib.PRIORITY_DEFAULT, None, callback)

    def download_website_icons(self) -> None:
        """Fetch an icon for every entry that has a URL and no icon yet.

        Entries that already have one are left alone, whether it came from an
        earlier run or was chosen by hand: this fills gaps, it does not
        replace. Results land as they arrive, and the safe is saved once at
        the end.
        """
        if self._icon_download is not None and self._icon_download.running:
            self.window.send_notification(_("Website icons are already being downloaded"))
            return

        entries = self.database_manager.entries
        jobs = [
            (entry, entry.props.url)
            for entry in (entries.get_item(i) for i in range(entries.get_n_items()))
            if entry.props.url and entry.props.custom_icon is None
        ]
        if not jobs:
            self.window.send_notification(_("Every entry with a URL already has an icon"))
            return

        self.window.send_notification(
            ngettext(
                "Downloading the icon for {count} entry…",
                "Downloading icons for {count} entries…",
                len(jobs),
            ).format(count=len(jobs))
        )

        self._icon_download = BulkIconDownload(
            favicon.fetch, self._on_website_icon, self._on_website_icons_done
        )
        self._icon_download.start(jobs)

    def _on_website_icon(self, entry: SafeEntry, data: bytes | None) -> None:
        # The safe can lock while a run is in progress. The model is still
        # here, but nothing should be written to a locked safe.
        if data is None or self.props.database_locked:
            return

        entry.set_custom_icon(data, name=hostname(entry.props.url))

    def _on_website_icons_done(self, found: int, missing: int) -> None:
        self._icon_download = None
        if self.props.database_locked:
            return

        if found:
            message = ngettext(
                "Downloaded {found} icon", "Downloaded {found} icons", found
            ).format(found=found)
            if missing:
                message += " " + ngettext(
                    "({missing} site had none)", "({missing} sites had none)", missing
                ).format(missing=missing)
            self.auto_save_database()
        else:
            message = _("No icons found")

        self.window.send_notification(message)

    #
    # Keeping the file and the copy in memory in line
    #

    def save_database(self) -> None:
        """Save the database because the user asked to.

        Shows a notification after saving, and the reason if it could not be.
        """

        def on_done(saved: bool) -> None:
            if not saved and self.problem is not None:
                self.present_unsaved_dialog()

        self.synchronize(manual=True, on_done=on_done)

    def auto_save_database(self) -> None:
        """Save the database without the user having asked."""
        logging.debug("Automatically saving database")
        self.synchronize(save=True)

    def synchronize(
        self,
        *,
        manual: bool = False,
        save: bool | None = None,
        on_done: Callable[[bool], None] | None = None,
    ) -> None:
        """Bring the file and the copy in memory in line with each other.

        What that takes depends on which of the two changed:

        * only the copy in memory: it is saved;
        * only the file, because another device wrote to it: it is loaded;
        * both: the file is merged into the copy in memory, which is then
          saved. Nothing is discarded; see gsecrets.merge.

        Changes made here are written only if `save` allows it, which by
        default follows the save-automatically setting. `on_done` is called
        with whether everything made here is now in the file.

        Never shows a dialog. When changes cannot be saved, `problem` says why
        and a banner offers the ways out.
        """
        if save is None:
            save = manual or gsecrets.config_manager.get_save_automatically()

        request = SyncRequest(manual=manual, save=save)
        if on_done is not None:
            request.callbacks.append(on_done)

        if self._sync_current is not None:
            # One at a time. This one runs when the current one is through,
            # so that it sees whatever changed in the meantime.
            if self._sync_pending is None:
                self._sync_pending = request
            else:
                self._sync_pending.absorb(request)
            return

        self._start_sync(request)

    def _start_sync(self, request: SyncRequest) -> None:
        self._sync_current = request
        self.database_manager.check_file_changes_async(self._on_sync_checked)

    def _finish_sync(self) -> None:
        request = self._sync_current
        self._sync_current = None

        saved = not self.database_manager.is_dirty
        if saved:
            self._set_problem(None)

        if request is not None:
            for callback in request.callbacks:
                callback(saved)

        if self._sync_pending is not None:
            pending = self._sync_pending
            self._sync_pending = None
            self._start_sync(pending)

    def _notify_if_visible(self, message: str) -> None:
        """Mention something that happened without the user asking for it."""
        if self.window.props.visible and not self.database_manager.props.locked:
            self.window.send_notification(message)

    def _on_sync_checked(self, dbm, result):
        request = self._sync_current
        try:
            changed = dbm.check_file_changes_finish(result)
        except GLib.Error as err:
            logging.warning("Could not examine the safe's file: %s", err.message)
            if dbm.is_dirty and request.save:
                if request.manual:
                    # Asked for outright, so try to write it regardless. Where
                    # the file was only deleted this puts it back.
                    dbm.save_async(self._on_sync_saved)
                    return

                self._set_problem(Problem.SAVE)

            self._finish_sync()
            return

        if not changed:
            self._save_or_finish()
            return

        if dbm.is_dirty and not request.save:
            # Both changed, and saving is the user's call. Merging waits
            # until they make it.
            self._finish_sync()
            return

        if not request.manual and dbm.seen_signature == self._failed_signature:
            # Already known to be unreadable. Not worth decrypting again
            # every few seconds.
            if dbm.is_dirty:
                self._set_problem(Problem.CONFLICT)
            self._finish_sync()
            return

        logging.debug("The safe was changed by something else; reading it")
        dbm.read_file_async(self._on_sync_read)

    def _on_sync_read(self, dbm, result):
        request = self._sync_current
        try:
            other, signature, token = dbm.read_file_finish(result)
        except GLib.Error as err:
            logging.warning("Could not read the changed safe: %s", err.message)
            self._sync_failed_to_combine(
                _("Could not load changes made to the safe elsewhere")
            )
            return

        self._failed_signature = None

        # An empty new entry must not be taken for something worth merging.
        if self._discard_provisional_entry():
            self._split_view.props.content = self._empty_page
            self._edited_element = None
            self.active_element = self.props.current_element

        contributed = dbm.adopt_merged(other, signature, token)
        if contributed is not None:
            if contributed.target_changed:
                # The file lacked something last saved from here; it goes
                # back in.
                logging.debug("The changed safe was missing: %s", contributed)
                self._notify_if_visible(_("Merged with changes made elsewhere"))
            else:
                logging.debug("Loaded the safe again after it was changed elsewhere")
                self._notify_if_visible(_("Safe updated with changes made elsewhere"))

            self._save_or_finish()
            return

        if not request.save:
            self._finish_sync()
            return

        try:
            merged = dbm.merge_from(other, signature)
        except MergeError as err:
            logging.warning("Could not merge the changed safe: %s", err)
            self._sync_failed_to_combine(None)
            return

        logging.debug("Merged the safe with changes made elsewhere: %s", merged)
        self._notify_if_visible(_("Merged with changes made elsewhere"))
        self._save_or_finish()

    def _sync_failed_to_combine(self, message: str | None) -> None:
        dbm = self.database_manager
        first_time = self._failed_signature != dbm.seen_signature
        self._failed_signature = dbm.seen_signature
        if dbm.is_dirty:
            self._set_problem(Problem.CONFLICT)
        elif message and first_time:
            self._notify_if_visible(message)

        self._finish_sync()

    def _save_or_finish(self) -> None:
        request = self._sync_current
        dbm = self.database_manager
        if dbm.is_dirty and request.save:
            dbm.save_async(self._on_sync_saved)
            return

        if request.manual and not dbm.is_dirty:
            self.window.send_notification(_("No changes made"))

        self._finish_sync()

    def _on_sync_saved(self, dbm, result):
        request = self._sync_current
        try:
            is_saved = dbm.save_finish(result)
        except GLib.Error:
            logging.exception("Could not save Safe")
            self._set_problem(Problem.SAVE)
            if request.manual:
                self.window.send_notification(_("Could not save Safe"))
        else:
            self._set_problem(None)
            if request.manual:
                if is_saved:
                    self.window.send_notification(_("Safe saved"))
                else:
                    self.window.send_notification(_("No changes made"))

        self._finish_sync()

    def _set_problem(self, problem: Problem | None) -> None:
        if problem == self.problem:
            return

        self.problem = problem
        banner = self._problem_banner
        if problem is None:
            banner.props.revealed = False
            return

        if problem == Problem.CONFLICT:
            banner.props.title = _(
                "Changes made here are not saved. "
                "The safe was changed elsewhere and the two could not be merged."
            )
            banner.props.button_label = _("_Resolve…")
        else:
            banner.props.title = _(
                "Changes made here are not saved. The safe's file could not be written."
            )
            banner.props.button_label = _("Save a _Copy…")

        banner.props.revealed = True

    @Gtk.Template.Callback()
    def _on_problem_banner_button_clicked(self, _banner):
        if self.problem == Problem.CONFLICT:
            self.present_unsaved_dialog()
        else:
            self.save_copy()

    def present_unsaved_dialog(self, quitting: bool = False) -> None:
        """Offer the ways out when changes made here cannot be saved.

        Only ever one at a time, and only when the user is there to answer:
        asked for from the banner, or after a save or quit of theirs failed.
        """
        if dialog := self._unsaved_dialog:
            dialog.force_close()

        dialog = UnsavedChangesDialog(
            self,
            conflict=self.problem == Problem.CONFLICT,
            quitting=quitting,
        )

        def on_closed(closed):
            if self._unsaved_dialog == closed:
                self._unsaved_dialog = None

        dialog.connect("closed", on_closed)
        self._unsaved_dialog = dialog
        dialog.present(self.window)

    def overwrite_their_version(self) -> None:
        """Write the copy in memory over whatever the file holds now."""

        def on_saved(dbm, result):
            try:
                dbm.save_finish(result)
            except GLib.Error:
                logging.exception("Could not save Safe")
                self._set_problem(Problem.SAVE)
                self.window.send_notification(_("Could not save Safe"))
            else:
                self._failed_signature = None
                self._set_problem(None)
                self.window.send_notification(_("Safe saved"))

        self.database_manager.save_async(on_saved)

    def load_their_version(self) -> None:
        """Give up the changes made here for what the file holds now."""

        def on_read(dbm, result):
            try:
                other, signature, _token = dbm.read_file_finish(result)
            except GLib.Error as err:
                logging.warning("Could not read the changed safe: %s", err.message)
                self.window.send_notification(_("Their version could not be opened"))
                return

            dbm.mark_clean()
            dbm.adopt(other, signature)
            self._failed_signature = None
            self._set_problem(None)
            self.window.send_notification(_("Loaded their version"))

        self.database_manager.read_file_async(on_read)

    def save_copy(self) -> None:
        """Write the safe as it is in memory to a file of the user's choosing.

        The safe stays attached to its own file. This is the way out when that
        file cannot be written, and a way to take a backup at any time.
        """
        gfile = Gio.File.new_for_path(self.database_manager.path)
        dialog = Gtk.FileDialog.new()
        dialog.props.title = _("Save a Copy")
        dialog.props.initial_name = f"{Path(gfile.get_basename()).stem} (copy).kdbx"
        dialog.save(self.window, None, self._on_save_copy_response)

    def _on_save_copy_response(self, dialog, result):
        try:
            dest = dialog.save_finish(result)
        except GLib.Error as err:
            if not err.matches(Gtk.DialogError.quark(), Gtk.DialogError.DISMISSED):
                logging.exception("Could not choose where to save a copy")
            return

        try:
            contents = self.database_manager.serialize()
        except Exception:  # pylint: disable=broad-except
            logging.exception("Could not write the safe out")
            self.window.send_notification(_("Could not save the copy"))
            return

        def on_replaced(gfile, result):
            try:
                gfile.replace_contents_finish(result)
            except GLib.Error:
                logging.exception("Could not save the copy")
                self.window.send_notification(_("Could not save the copy"))
            else:
                self.window.send_notification(_("Copy saved"))

        dest.replace_contents_bytes_async(
            GLib.Bytes.new(contents),
            None,
            False,
            Gio.FileCreateFlags.REPLACE_DESTINATION,
            None,
            on_replaced,
        )

    def merge_from_file(self) -> None:
        """Merge another copy of this safe into it.

        For the copies a sync client sets aside when two devices change the
        safe at once ("conflicted copy"), which otherwise sit beside the safe
        holding passwords it does not have.
        """
        keepass_filter = Gtk.FileFilter()
        keepass_filter.add_mime_type("application/x-keepass2")
        keepass_filter.add_pattern("*.kdbx")
        keepass_filter.set_name("KeePass 3.1/4 " + _("Safe"))
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(keepass_filter)

        dialog = Gtk.FileDialog.new()
        dialog.props.title = _("Merge from File")
        dialog.props.filters = filters
        dialog.props.accept_label = _("_Merge")
        dialog.open(self.window, None, self._on_merge_file_response)

    def _on_merge_file_response(self, dialog, result):
        try:
            gfile = dialog.open_finish(result)
        except GLib.Error as err:
            if not err.matches(Gtk.DialogError.quark(), Gtk.DialogError.DISMISSED):
                logging.exception("Could not choose a file to merge")
            return

        path = gfile.get_path()
        if not path:
            self.window.send_notification(_("File does not have a valid path"))
            return

        if path == self.database_manager.path:
            self.window.send_notification(_("That is the safe that is open"))
            return

        self._merge_file(path, self._on_file_merged)

    def _merge_file(self, path: str, callback: Callable[[bool, bool], None]) -> None:
        """Merge the file at path in; callback gets (merged, wrong credentials)."""

        def on_read(dbm, result):
            try:
                other, _signature, _token = dbm.read_file_finish(result)
            except GLib.Error as err:
                logging.warning("Could not open %s to merge it: %s", path, err.message)
                callback(False, err.matches(QUARK, ErrorType.CREDENTIALS_ERROR))
                return

            try:
                merged = dbm.merge_from(other)
            except MergeError as err:
                logging.warning("Could not merge %s: %s", path, err)
                callback(False, False)
                return

            logging.debug("Merged %s: %s", path, merged)
            callback(True, False)
            self.synchronize()

        self.database_manager.read_file_async(on_read, path)

    def _on_file_merged(self, merged: bool, wrong_credentials: bool) -> None:
        if merged:
            self.window.send_notification(_("File merged into the safe"))
        elif wrong_credentials:
            self.window.send_notification(
                _("The file does not open with this safe's password")
            )
        else:
            self.window.send_notification(_("Could not merge the file"))

    #
    # Changes that could not be saved before the application ended
    #

    def _recovery_path(self) -> Path:
        digest = hashlib.sha256(self.database_manager.path.encode()).hexdigest()[:16]
        directory = Path(GLib.get_user_data_dir()) / const.SHORT_NAME / "recovered"
        return directory / f"{digest}.kdbx"

    def save_before_exit(self) -> None:
        """Write unsaved changes now, blocking, because the process is ending.

        Reached when the session ends or the process is told to stop, where
        there is no time to ask and no main loop to wait on. If the file was
        changed elsewhere it is merged with first, and if the changes cannot
        go into the file at all they are set aside to be merged in the next
        time the safe is unlocked.
        """
        dbm = self.database_manager
        if dbm.db is None or not dbm.is_dirty:
            return

        self._discard_provisional_entry()
        try:
            if dbm.file_changed_sync():
                other, signature = dbm.read_file_sync()
                dbm.merge_from(other, signature)

            dbm.save_sync()
        except Exception:  # pylint: disable=broad-except
            logging.exception("Could not save the safe before exiting")
        else:
            logging.info("Saved the safe before exiting")
            return

        path = self._recovery_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(dbm.serialize())
            path.chmod(0o600)
        except Exception:  # pylint: disable=broad-except
            logging.exception("Could not set the unsaved changes aside either")
        else:
            logging.warning("Unsaved changes were set aside in %s", path)

    def _merge_recovery_copy(self) -> int:
        """Merge in changes set aside by save_before_exit() last time."""
        path = self._recovery_path()
        if not path.exists():
            return GLib.SOURCE_REMOVE

        def on_merged(merged: bool, _wrong_credentials: bool) -> None:
            if not merged:
                # Left where it is, to be tried again at the next unlock.
                return

            path.unlink(missing_ok=True)
            self.window.send_notification(
                _("Recovered changes that could not be saved last time")
            )

        self._merge_file(str(path), on_merged)
        return GLib.SOURCE_REMOVE

    #
    # Saving soon after a change, and noticing changes made elsewhere
    #

    def _on_dirty_notify(self, _dbm, _pspec):
        # May arrive from the thread that changes the safe's credentials.
        GLib.idle_add(self._schedule_save)

    def _schedule_save(self) -> int:
        dbm = self.database_manager
        if not dbm.is_dirty:
            if self._save_timeout:
                GLib.source_remove(self._save_timeout)
                self._save_timeout = None
            self._dirty_since = None
            return GLib.SOURCE_REMOVE

        if not gsecrets.config_manager.get_save_automatically():
            return GLib.SOURCE_REMOVE

        # Shortly after the last change, so that typing is not interrupted
        # by a save per keystroke, but never put off for long.
        now = GLib.get_monotonic_time()
        if self._dirty_since is None:
            self._dirty_since = now

        latest = self._dirty_since + SAVE_DELAY_MAX * GLib.USEC_PER_SEC
        delay = min(SAVE_DELAY * GLib.USEC_PER_SEC, max(0, latest - now))

        if self._save_timeout:
            GLib.source_remove(self._save_timeout)
        self._save_timeout = GLib.timeout_add(delay // 1000, self._on_save_timeout)
        return GLib.SOURCE_REMOVE

    def _on_save_timeout(self) -> int:
        self._save_timeout = None
        self._dirty_since = None
        self.synchronize()
        return GLib.SOURCE_REMOVE

    def _on_window_active_notify(self, window, _pspec):
        # Coming back to the window is when stale contents would be noticed.
        if window.props.is_active and not self.database_manager.props.locked:
            self.synchronize()

    def _on_database_reloaded(self, dbm):
        """Point the view at the new objects after the safe was replaced.

        Every entry and group is a new object, so what is shown is found
        again by UUID. Whatever no longer exists is left behind.
        """
        self._provisional_entry = None
        if data := self.undo_data:
            data.toast.dismiss()
            self.undo_data = None
        if data := self.attribute_undo_data:
            data.toast.dismiss()
            self.attribute_undo_data = None
        if self._selection_mode:
            self.props.selection_mode = False

        old_group = self._current_element
        group = (dbm.find_group(old_group.uuid) if old_group else None) or dbm.root
        self.props.current_element = group
        self.browsing_panel.rebind_group(group)

        edited = self._edited_element
        was_active = edited is not None and self.active_element == edited
        show_content = self._split_view.props.show_content
        self._edited_element = None
        self.active_element = group

        if edited is None:
            return

        if edited.is_entry:
            replacement = dbm.find_entry(edited.uuid)
        else:
            replacement = dbm.find_group(edited.uuid)

        if replacement is None:
            self._split_view.props.content = self._empty_page
            self._edited_element = None
            self._split_view.props.show_content = False
            return

        # Without the side effects of the user opening it: this must not
        # count as activity that puts off locking.
        self.restoring = True
        try:
            self._present_edit_page(replacement)
        finally:
            self.restoring = False

        self._split_view.props.show_content = show_content
        if not was_active:
            self.active_element = group

    def start_database_lock_timer(self):
        if self._lock_timer_handler:
            GLib.source_remove(self._lock_timer_handler)
            self._lock_timer_handler = None

        if self.database_manager.props.locked:
            return

        timeout = gsecrets.config_manager.get_database_lock_timeout() * 60
        if timeout:
            self._lock_timer_handler = GLib.timeout_add_seconds(
                timeout,
                self.lock_timeout_database,
            )

    def start_save_loop(self):
        logging.debug("Starting to watch the safe's file")
        if self.save_loop:
            GLib.source_remove(self.save_loop)
        self.save_loop = GLib.timeout_add_seconds(WATCH_INTERVAL, self._on_watch_tick)

    def _on_watch_tick(self) -> bool:
        # Loads what another device wrote, and is the backstop for saving
        # what the timer started by a change did not.
        if self._sync_current is None:
            self.synchronize()

        return GLib.SOURCE_CONTINUE

    def go_back(self):
        if self._search_active:
            self.props.search_active = False
            return

        if self._selection_mode:
            self.props.selection_mode = False
            return

        self._navigate_back()

    @Gtk.Template.Callback()
    def _on_selection_go_back_button_clicked(self, _button):
        self.headerbar.on_go_back_button_clicked(None)

    @GObject.Property(type=bool, default=False)
    def search_active(self) -> bool:
        """Property to know if search is active.

        It is used by Search to update the widgets accordingly.

        :returns: True is search is active
        :rtype: bool
        """
        return self._search_active

    @search_active.setter  # type: ignore
    def search_active(self, value: bool) -> None:
        """Set the search mode.

        :param value: new search_active
        """
        self._search_active = value

        if not value:
            self.browsing_panel.set_search(None)

    # TODO This property does not emit a notify signal when the manager locked
    # property is updated.
    @GObject.Property(type=bool, default=False)
    def database_locked(self):
        """Get database lock status.

        :returns: True if the database is locked
        :rtype: bool
        """
        return self.database_manager.props.locked

    @GObject.Property(type=bool, default=False)
    def selection_mode(self) -> bool:
        return self._selection_mode

    @selection_mode.setter  # type: ignore
    def selection_mode(self, value: bool) -> None:
        self._selection_mode = value
        self._selection_mode_action_bar.set_revealed(value)

        if value:
            self.headerbar_stack.props.visible_child = self._selection_mode_headerbar
        else:
            self.headerbar_stack.props.visible_child = self.headerbar
            self._clear_selection()

    @Gtk.Template.Callback()
    def _on_selection_cancel_clicked(self, _button):
        self.props.selection_mode = False

    @Gtk.Template.Callback()
    def _on_clear_selection_clicked(self, _button):
        self.start_database_lock_timer()
        self._clear_selection()

    @Gtk.Template.Callback()
    def _on_cut_selection_clicked(self, _button):
        self.start_database_lock_timer()
        self._selection_manager.cut_selection()
        self._update_selection()

    @Gtk.Template.Callback()
    def _on_paste_selection_clicked(self, _button):
        self.start_database_lock_timer()
        self._selection_manager.paste_selection()
        self._update_selection()
        self.props.selection_mode = False

    @Gtk.Template.Callback()
    def _on_delete_selection_clicked(self, _button):
        self.start_database_lock_timer()
        if (
            element := self.browsing_panel.selection_model.selected_item
        ) and element.selected:
            self._split_view.props.content = self._empty_page
            self._edited_element = None
            self._navigate_back()

        self._selection_manager.delete_selection()
        self._update_selection()
        self.props.selection_mode = False

    def add_selection(self, element):
        if element.is_group:
            self._selection_manager.add_group(element)
        else:
            self._selection_manager.add_entry(element)

        self._update_selection()

    def remove_selection(self, element):
        if element.is_group:
            self._selection_manager.remove_group(element)
        else:
            self._selection_manager.remove_entry(element)

        self._update_selection()

    def _clear_selection(self):
        self._selection_manager.clear_selection()
        self._update_selection()

    def _update_selection(self):
        n_selected = self._selection_manager.selected_elements
        cut_mode = self._selection_manager.cut_mode
        non_empty_selection = n_selected > 0

        self._cut_selection_button.props.sensitive = non_empty_selection
        self._delete_selection_button.props.sensitive = non_empty_selection
        self._clear_selection_button.props.sensitive = non_empty_selection

        if n_selected == 0:
            title = _("Select Items")
        else:
            # TRANSLATORS e.g. "21 Selected". What is selected is an 'Item'.
            title = ngettext("{} Selected", "{} Selected", n_selected).format(
                n_selected,
            )

        self._selection_mode_title.props.title = title

        self._delete_selection_button.props.sensitive = n_selected > 0

        if cut_mode:
            visible_child = self._cut_selection_button
        else:
            visible_child = self._paste_selection_button

        self._cut_paste_button_stack.props.visible_child = visible_child

    def _update_selection_on_collapsed(self):
        nav = self._split_view
        hide_selection = nav.props.collapsed and not nav.props.show_content
        self.browsing_panel.hide_selection(hide_selection)

    def _on_show_content_notify(self, _split_view, _pspec):
        self._update_selection_on_collapsed()

    def _on_collapsed_notify(self, _split_view, _pspec):
        self._update_selection_on_collapsed()

    def _on_search_changed(self, search_entry):
        self.browsing_panel.set_search(search_entry.props.text)

    def _on_search_next_match(self, _search_entry):
        self.browsing_panel.select_next()

    def _on_search_previous_match(self, _search_entry):
        self.browsing_panel.select_previous()
