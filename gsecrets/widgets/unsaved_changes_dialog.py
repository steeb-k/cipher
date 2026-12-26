# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

import typing
from gettext import gettext as _

from gi.repository import Adw

if typing.TYPE_CHECKING:
    from gsecrets.unlocked_database import UnlockedDatabase


class UnsavedChangesDialog(Adw.AlertDialog):
    """The ways out when changes made here cannot be saved to the safe's file.

    Shown only when the user is there to answer it: from the banner, or after
    a save or quit of theirs failed. Ordinarily two changed copies are merged
    without asking, so this is for what is left, where the file cannot be read
    with this safe's password, cannot be merged, or cannot be written.

    The suggested answer keeps everything, and the default is to do nothing.
    """

    __gtype_name__ = "UnsavedChangesDialog"

    def __init__(
        self,
        unlocked_database: UnlockedDatabase,
        conflict: bool,
        quitting: bool,
    ):
        super().__init__()

        self._unlocked_database = unlocked_database

        if conflict:
            self.props.heading = _("Safe Changed Elsewhere")
            self.props.body = _(
                "The safe was changed from somewhere else, and those changes "
                "could not be merged with the ones made here.\n\n"
                "Saving a copy keeps both: the changes made here go into a "
                "new file and the safe is left as it is."
            )
        else:
            self.props.heading = _("Could Not Save Safe")
            self.props.body = _(
                "The safe\u2019s file could not be written. It may have been "
                "moved, renamed or deleted.\n\n"
                "The changes made here exist only in this window. Save a copy "
                "to keep them."
            )

        # A narrow dialog stacks its buttons with the last one on top, so
        # the answers are added from the most drastic to the safest.
        if quitting:
            self.add_response("discard", _("_Quit Without Saving"))
            self.set_response_appearance("discard", Adw.ResponseAppearance.DESTRUCTIVE)
        if conflict:
            self.add_response("overwrite", _("_Overwrite Theirs"))
            self.set_response_appearance(
                "overwrite", Adw.ResponseAppearance.DESTRUCTIVE
            )
            self.add_response("load", _("_Discard Mine and Load Theirs"))
            self.set_response_appearance("load", Adw.ResponseAppearance.DESTRUCTIVE)
        self.add_response("cancel", _("Don\u2019t Quit") if quitting else _("_Cancel"))
        self.add_response("copy", _("Save a _Copy…"))
        self.set_response_appearance("copy", Adw.ResponseAppearance.SUGGESTED)

        self.props.default_response = "cancel"
        self.props.close_response = "cancel"
        self.props.prefer_wide_layout = False

        self.connect("response", self._on_response)

    def _on_response(self, _dialog, response):
        database = self._unlocked_database
        if response == "copy":
            database.save_copy()
        elif response == "load":
            database.load_their_version()
        elif response == "overwrite":
            database.overwrite_their_version()
        elif response == "discard":
            database.window.force_close()
