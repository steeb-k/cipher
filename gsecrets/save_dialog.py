# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

from gi.repository import Adw, Gtk


@Gtk.Template(resource_path="/org/gnome/World/Secrets/gtk/save_dialog.ui")
class SaveDialog(Adw.AlertDialog):
    __gtype_name__ = "SaveDialog"

    def __init__(self, window, quitting=False):
        super().__init__()

        self.window = window
        self._quitting = quitting

    @Gtk.Template.Callback()
    def _on_discard(self, _dialog, _response):
        self.window.force_close()

    @Gtk.Template.Callback()
    def _on_save(self, _dialog, _response):
        self.window.save_and_close(self._quitting)
