# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

import logging
import typing
from gettext import gettext as _
from pathlib import Path

from gi.repository import Adw, Gio, GLib, Gtk

import gsecrets.config_manager
from gsecrets import const
from gsecrets.database_manager import DatabaseManager
from gsecrets.err import QUARK, ErrorType
from gsecrets.fingerprint_verifier import FingerprintVerifier
from gsecrets.unlocked_database import UnlockedDatabase
from gsecrets.utils import compare_passwords

if typing.TYPE_CHECKING:
    from gsecrets.widgets.window import Window


@Gtk.Template(resource_path="/org/gnome/World/Secrets/gtk/unlock_database.ui")
class UnlockDatabase(Adw.Bin):
    # pylint: disable=too-many-instance-attributes

    __gtype_name__ = "UnlockDatabase"

    database_manager: DatabaseManager | None = None
    _missing_file_banner = False

    password_entry = Gtk.Template.Child()
    key_group = Gtk.Template.Child()
    provider_group = Gtk.Template.Child()
    status_page = Gtk.Template.Child()
    headerbar = Gtk.Template.Child()
    unlock_button = Gtk.Template.Child()
    banner = Gtk.Template.Child()
    _progress = Gtk.Template.Child()
    fingerprint_img = Gtk.Template.Child()

    FPRINT_MAX_TRIES = 3

    def __init__(self, window: Window, database_file: Gio.File) -> None:
        super().__init__()

        filepath = database_file.get_path()

        self.window = window
        self.composition_key = None

        # Reset headerbar to initial state if it already exists.
        self.headerbar.title.props.title = database_file.get_basename()

        if database := self.window.unlocked_db:
            is_current = database.database_manager.path == filepath
            if is_current:
                self.database_manager = database.database_manager

        if not self.database_manager:
            self.database_manager = DatabaseManager(
                window.key_providers.get_key_providers(),
                filepath,
            )

        # Always, not only for development builds. The template cannot name the
        # icon itself because .ui files are not templated with the application
        # ID, and the literal it used to carry -- org.gnome.World.Secrets --
        # still resolves on any machine with upstream Secrets installed, so this
        # screen quietly displayed a different application's logo.
        self.status_page.props.icon_name = gsecrets.const.APP_ID

        self.fprint: FingerprintVerifier | None = None
        self.fprint_tries = 0
        self._fprint_toast: Adw.Toast | None = None
        if gsecrets.config_manager.get_fingerprint_quick_unlock():
            self._map_fingerprint_reader()

        self.quick_unlock_failed = False

        self.event_controller = Gtk.EventControllerFocus.new()
        self.add_controller(self.event_controller)
        self._focus_controller_attached = True
        self.event_controller.connect("enter", self.on_enter)
        self.event_controller.connect("leave", self.on_leave)

        # Watching the toplevel is what the focus controller above cannot do.
        # It reports focus moving between widgets within the window, which says
        # nothing about whether the window itself is the one the user is looking
        # at -- alt-tabbing away, or hiding to the tray, leaves the unlock view
        # holding focus exactly as it was.
        self._window_active_handler: int | None = None
        self._suspending_handler: int | None = None

        settings = self.window.application.settings
        settings.connect(
            "changed::fingerprint-quick-unlock",
            self._on_fingerprint_settings_changed,
        )

        self.window.set_default_widget(self.unlock_button)

        for key_provider in self.window.key_providers.get_key_providers():
            if key_provider.available:
                widget = key_provider.create_unlock_widget(self.database_manager)
                self.provider_group.add(widget)

    def do_map(self):  # pylint: disable=arguments-differ
        Gtk.Widget.do_map(self)
        # do_unmap() tears this view down. Upstream that is the end of its life,
        # because closing the window quits the application. With the
        # run-in-background setting the window is only hidden and this same
        # instance is mapped again on reopen, so __init__ does not run and
        # anything undone there has to be put back explicitly.
        if not self._focus_controller_attached:
            self.add_controller(self.event_controller)
            self._focus_controller_attached = True

        # Reset the retry budget per appearance rather than per instance.
        # Otherwise it accumulates across reopens until fingerprint unlock is
        # refused outright, with no way back short of restarting.
        self.fprint_tries = 0

        if self.fprint is None and gsecrets.config_manager.get_fingerprint_quick_unlock():
            self._map_fingerprint_reader()

        if self._window_active_handler is None:
            self._window_active_handler = self.window.connect(
                "notify::is-active",
                self._on_window_active_changed,
            )

        if self._suspending_handler is None:
            self._suspending_handler = self.window.application.connect(
                "notify::suspending",
                self._on_suspending_changed,
            )

        self._update_missing_file_banner()

        # Arming the reader is otherwise driven by focus entering this view,
        # which showing the window again does not do -- leaving the sensor dead
        # until the user clicks into the password field.
        self._sync_fingerprint_reader()

    def do_unmap(self):  # pylint: disable=arguments-differ
        Gtk.Widget.do_unmap(self)
        self._progress.end_pulse()
        if self._focus_controller_attached:
            self.remove_controller(self.event_controller)
            self._focus_controller_attached = False
        if self._window_active_handler is not None:
            self.window.disconnect(self._window_active_handler)
            self._window_active_handler = None
        if self._suspending_handler is not None:
            self.window.application.disconnect(self._suspending_handler)
            self._suspending_handler = None
        self._unmap_fingerprint_reader()

        # The tries start over in do_map(), so what was said about them must not
        # still be there then. A toast does not time out while it is hidden.
        self.fingerprint_img.remove_css_class("error")
        if toast := self._fprint_toast:
            self._fprint_toast = None
            toast.dismiss()

    def _on_window_active_changed(self, _window, _spec) -> None:
        self._sync_fingerprint_reader()
        self._update_missing_file_banner()

    def _on_suspending_changed(self, _application, _spec) -> None:
        self._sync_fingerprint_reader()

    def on_enter(self, _user_data):
        if self.database_manager and self.database_manager.password != "":
            if (
                gsecrets.config_manager.get_quick_unlock()
                and not self.quick_unlock_failed
            ):
                self.window.show_banner(_("Quick Unlock active"))
                self.provider_group.props.visible = False
            self._sync_fingerprint_reader()
        else:
            logging.debug("Quick unlock disabled as no password is available.")

    def on_leave(self, _user_data):
        self._stop_fingerprint_reader()

    def grab_entry_focus(self):
        self.password_entry.grab_focus()

    def is_safe_open_elsewhere(self) -> bool:
        """Whether the safe is already open.

        Return True if the safe is already open but not in the
        current window.
        """
        is_current = False
        db_path = self.database_manager.path  # type: ignore
        is_open = self.window.application.is_safe_open(db_path)

        if database := self.window.unlocked_db:
            is_current = database.database_manager.path == db_path

        return is_open and not is_current

    def _on_generated_composite_key(self, providers, result):
        self._set_sensitive(True)

        try:
            self.composition_key = providers.generate_composite_key_finish(result)
        except GLib.Error:
            logging.exception("Could not generate composite key")
            self.window.send_notification(_("Failed to generate composite key"))
            return

        entered_pwd = self.password_entry.get_text()

        if self.is_safe_open_elsewhere():
            self.window.send_notification(
                # TRANSLATORS For example: "Safe ~/MySafe.kdbx is already open"
                _("Safe {path} is already open").format(
                    path=self.database_manager.path,
                ),
            )
            return

        if not self.database_manager.opened:
            self._open_database()
            return

        quick_unlock = (
            gsecrets.config_manager.get_quick_unlock()
            and not self.quick_unlock_failed
            and entered_pwd == self.database_manager.password[-4:]
        )

        full_unlock = (
            compare_passwords(entered_pwd, self.database_manager.password)
            and self.database_manager.composition_key == self.composition_key
        )

        if quick_unlock or full_unlock:
            self.database_manager.props.locked = False
            self.database_manager.add_to_history()
        else:
            self._unlock_failed()

    @Gtk.Template.Callback()
    def _on_entry_activated(self, _widget: Gtk.Widget) -> None:
        self.unlock_button.activate()

    @Gtk.Template.Callback()
    def _on_unlock_button_clicked(self, _widget: Gtk.Button) -> None:
        if not self.database_manager:
            return

        self._set_sensitive(False)
        self.window.key_providers.generate_composite_key_async(
            self.database_manager.get_salt_as_lazy(),
            self._on_generated_composite_key,
        )

    #
    # Open Database
    #

    def _open_database(self):
        self._progress.start_pulse()

        self._set_sensitive(False)

        password = self.password_entry.props.text

        self.database_manager.unlock_async(
            password,
            self.composition_key,
            self._unlock_callback,
        )

    def _unlock_callback(self, database_manager, result):
        try:
            database_manager.unlock_finish(result)
        except GLib.Error as err:
            if err.matches(QUARK, ErrorType.FILE_NOT_FOUND):
                # Not a wrong password, and saying so would send the user
                # looking in the wrong place.
                self._unlock_failed(_("The safe\u2019s file is not available"))
                self._update_missing_file_banner()
                return

            if not err.matches(QUARK, ErrorType.CREDENTIALS_ERROR):
                logging.exception("Could not unlock safe")

            self._unlock_failed()
            return

        opened = Gio.File.new_for_path(database_manager.path)

        self.window.action_set_enabled("win.new_database", False)

        if gsecrets.config_manager.get_development_backup_mode():
            self.store_backup(opened)

        database_manager.add_to_history()

        if self.window.unlocked_db is None:
            database = UnlockedDatabase(self.window, database_manager)
            self.window.unlocked_db = database
            self.window.unlocked_db_bin.props.child = database

        self.window.view = self.window.View.UNLOCKED_DATABASE
        self._reset_page()

    #
    # Helper Functions
    #

    def _update_missing_file_banner(self) -> None:
        """Say so while the safe's file cannot be found.

        A safe in a synced folder or on a drive that is not there yet would
        otherwise look like a password that stopped working.
        """
        if not self.database_manager or self.database_manager.opened:
            return

        missing = not Gio.File.new_for_path(self.database_manager.path).query_exists()
        if missing:
            self.show_banner(
                _("This safe\u2019s file cannot be found. It may not have synced yet.")
            )
            self._missing_file_banner = True
        elif self._missing_file_banner:
            self.close_banner()
            self._missing_file_banner = False

    def _unlock_failed(self, message: str | None = None) -> None:
        self.window.send_notification(message or _("Failed to unlock Safe"))

        self.password_entry.add_css_class("error")
        self.password_entry.delete_text(0, -1)
        self._set_sensitive(True)
        self._progress.end_pulse()

        self.quick_unlock_failed = True

        # Regrab the focus of the entry.
        self.password_entry.grab_focus()

    def _reset_page(self):
        self.password_entry.set_text("")
        self.password_entry.remove_css_class("error")

        self._set_sensitive(True)

        self._progress.end_pulse()

        self.quick_unlock_failed = True
        self.provider_group.props.visible = True

    def _set_sensitive(self, sensitive):
        delegate = self.password_entry.get_delegate()
        if delegate.has_focus() and not sensitive:
            self.window.props.focus_widget = None

        for key in self.key_group:
            key.set_sensitive(sensitive)

        for key in self.provider_group:
            key.set_sensitive(sensitive)

        self.unlock_button.set_sensitive(sensitive)
        self.headerbar.set_sensitive(sensitive)

    def store_backup(self, gfile):
        cache_dir = Path(GLib.get_user_cache_dir()) / const.SHORT_NAME / "backup"
        if not cache_dir.exists():
            cache_dir.mkdir(parents=True)

        current_time = GLib.DateTime.new_now_local().format("%F_%T")
        basename = Path(gfile.get_basename()).stem
        backup_name = basename + "_backup_" + current_time + ".kdbx"
        backup = Gio.File.new_for_path(str(cache_dir / backup_name))

        def callback(gfile, result):
            try:
                gfile.copy_finish(result)
            except GLib.Error as err:
                logging.warning("Could not save database backup: %s", err.message)

        if GLib.check_version(2, 81, 0) is None:
            gfile.copy_async(
                backup,
                Gio.FileCopyFlags.NONE,
                GLib.PRIORITY_DEFAULT,
                None,
                None,
                callback,
            )
        else:
            gfile.copy_async(
                backup,
                Gio.FileCopyFlags.NONE,
                GLib.PRIORITY_DEFAULT,
                None,
                None,
                None,
                callback,
            )

    def show_banner(self, label: str) -> None:
        self.banner.set_title(label)
        self.banner.set_revealed(True)

    def close_banner(self):
        self.banner.set_revealed(False)

    #
    # Fingerprint-related stuff
    #

    def _on_fingerprint_settings_changed(self, _settings, _key):
        if gsecrets.config_manager.get_fingerprint_quick_unlock():
            logging.debug("Fingerprint got enabled, mapping fingerprint reader...")
            self._map_fingerprint_reader()
            self._sync_fingerprint_reader()
        else:
            logging.debug("Fingerprint got disabled, unmapping fingerprint reader...")
            self._unmap_fingerprint_reader()

    def _fingerprint_wanted(self) -> bool:
        """Whether the sensor may be claimed at this instant.

        fprintd gives the reader to one client at a time, so for as long as
        Cipher holds it nothing else on the machine can read a finger -- not
        sudo, not the screen lock, not the login prompt. That is an acceptable
        trade only while the user is actually looking at the unlock screen and
        might present a finger to it.

        Being mapped is not enough on its own, and neither is holding focus.
        Focus survives the window being hidden, so a safe that locks on a timer
        while Cipher sits in the tray builds an unlock view, focuses its
        password entry, and would arm the sensor indefinitely with nothing on
        screen to explain why every other fingerprint prompt on the system has
        started refusing. The toplevel being active is the part that says the
        window is genuinely in front of the user.
        """
        if self.fprint is None:
            return False

        if not self.get_mapped() or not self.window.is_active():
            return False

        # A verification left running through a suspend can leave the reader
        # unusable for the whole system; see fingerprint_verifier._SleepGuard.
        if self.window.application.suspending:
            return False

        if not self.database_manager or self.database_manager.password == "":
            logging.debug("Quick unlock disabled as no password is available.")
            return False

        # Only start reading if there are still tries left.
        return self.fprint_tries < self.FPRINT_MAX_TRIES

    def _sync_fingerprint_reader(self) -> None:
        """Bring the reader in line with whether it is currently wanted."""
        if self._fingerprint_wanted():
            self._start_fingerprint_reader()
        else:
            self._stop_fingerprint_reader()

    def _start_fingerprint_reader_cb(self) -> None:
        if not self.fprint:
            return

        async def cb():
            if await self.fprint.verify_start():
                self.fingerprint_img.props.visible = True

        app = Gio.Application.get_default()
        app.create_asyncio_task(cb())

    def _start_fingerprint_reader(self) -> None:
        if not self.fprint:
            return
        self.fprint.connect(self._start_fingerprint_reader_cb)

    def _stop_fingerprint_reader(
        self, verifier: FingerprintVerifier | None = None
    ) -> None:
        # The verifier is taken as an argument so callers that are about to drop
        # their reference can hand it over. Reading self.fprint inside the task
        # instead would see whatever the attribute holds by the time the task
        # runs, not what it held when the stop was requested.
        verifier = verifier or self.fprint
        if not verifier:
            return

        async def disconnect():
            await verifier.verify_stop()
            verifier.disconnect()

            self.fingerprint_img.props.visible = False

            # Focus may have left and come back in the meantime. Whatever asked
            # for the reader then was ignored, as it was still claimed.
            if verifier is self.fprint and self._fingerprint_wanted():
                self._start_fingerprint_reader()

        app = Gio.Application.get_default()
        app.create_asyncio_task(disconnect())

    def _map_fingerprint_reader(self) -> None:
        logging.debug("Connecting to the fingerprint device...")
        try:
            self.fprint = FingerprintVerifier(
                self._on_fingerprint_success,
                self._on_fingerprint_retry,
                self._on_fingerprint_failure,
                self._fingerprint_wanted,
            )
        except RuntimeError as err:
            logging.debug("Failed initialize fingerprint: %s", err)

    def _unmap_fingerprint_reader(self) -> None:
        if not self.fprint:
            return
        logging.debug("Disconnecting the fingerprint device...")
        # Clear the attribute first, then hand the verifier to the stop task.
        # Doing it the other way round loses the race: the assignment runs
        # immediately while the task runs later, so the task would find None
        # and skip the release, leaving fprintd holding the claim for the rest
        # of the process's life -- which, running in the background, is a long
        # time. Every later Claim then fails with AlreadyInUse.
        verifier, self.fprint = self.fprint, None
        self._stop_fingerprint_reader(verifier)

    def _on_fingerprint_success(self):
        """Success callback of the the FingerprintVerifier."""
        self.fingerprint_img.add_css_class("success")
        GLib.timeout_add(250, self._after_fingerprint_success)
        logging.debug("Fingerprint success")

    def _after_fingerprint_success(self):
        """Unlocks database after animation of _on_fingerprint_success."""
        self.database_manager.props.locked = False

    def _on_fingerprint_retry(self):
        """Retry callback of the the FingerprintVerifier."""
        self.fingerprint_img.add_css_class("retry")
        GLib.timeout_add(850, self._after_fingerprint_retry)
        logging.debug("Fingerprint retry")

    def _after_fingerprint_retry(self):
        """Cleans up animation after _on_fingerprint_retry."""
        self.fingerprint_img.remove_css_class("retry")

    def _on_fingerprint_failure(self):
        """Failure callback of the the FingerprintVerifier."""
        self.fprint_tries += 1

        # Captured now rather than read inside the task. Hiding the window
        # unmaps this view and sets self.fprint to None, and a retry scheduled
        # just before that would otherwise dereference it and die with an
        # unretrieved AttributeError.
        verifier = self.fprint

        async def start_fprint():
            if verifier is None or verifier is not self.fprint:
                logging.debug("Fingerprint reader went away; abandoning retry")
                return

            status = await verifier.verify_start()
            # A start declined because the window is no longer in front is not
            # a refusal: the reader comes back when the window does.
            if not status and self._fingerprint_wanted():
                # in case fingerprint sensor itself refuses
                self.fingerprint_img.add_css_class("error")
                self._fprint_toast = self.window.send_notification(
                    _("Please unlock using the password."),
                )
                logging.debug(
                    "Retry after verify-no-match failed. Fingerprint disabled.",
                )

        if self.fprint_tries >= self.FPRINT_MAX_TRIES:
            # at most 3 tries for unlocking with the fingerprint sensor
            self.fingerprint_img.add_css_class("error")
            self._fprint_toast = self.window.send_notification(
                _("Maximum tries reached. Please unlock using the password."),
            )
            if fprint := self.fprint:
                fprint.disconnect()

            logging.debug("Max tries reached. Fingerprint disabled.")
        else:
            # else start verification again
            self.fingerprint_img.add_css_class("warning")
            GLib.timeout_add(850, self._after_fingerprint_warning)
            logging.debug("Fingerprint no-match for try %i", self.fprint_tries)
            app = Gio.Application.get_default()
            app.create_asyncio_task(start_fprint())

    def _after_fingerprint_warning(self):
        """Cleans up.

        Animation after _on_fingerprint_failure if FPRINT_MAX_TRIES not reached
        """
        self.fingerprint_img.remove_css_class("warning")
