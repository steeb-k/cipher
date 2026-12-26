# SPDX-License-Identifier: GPL-3.0-only
"""Registering the native messaging host with the browser.

A browser extension cannot open Cipher's socket itself. It asks the browser to
start a native messaging host by name, and the browser looks that name up in a
manifest in the user's home directory to learn which program to run. That
program is cipher-proxy, which carries messages between the browser and the
socket. Without the manifest the extension fails to connect and nothing on
Cipher's side ever hears about it, so Cipher writes the manifest itself whenever
browser integration is on, and takes it away when it is turned off.

The two browser families allow a host differently. Firefox and its relatives
name the extension by its ID. Chromium and its relatives name an origin made
from an ID the browser derives from the public key in the extension's
manifest; Cipher Bridge carries a key for exactly this reason, so the ID is the
same wherever the extension is loaded from and can be written down here.

Under Flatpak the manifest cannot name cipher-proxy directly: the browser runs
on the host, where /app/bin does not exist. It names a small script instead,
written beside the manifest, which starts the proxy inside the sandbox. The
manifest directory is the one place both sides can see, which is why the
script lives there.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path

HOST_NAME = "io.github.steeb_k.cipher_bridge"
EXTENSION_ID = "cipher-bridge@steeb-k.github.io"
# Derived from the "key" in Cipher Bridge's Chromium manifest, which its
# tools/rebrand-manifests.py sets. The two have to change together.
CHROMIUM_ORIGIN = "chrome-extension://lgagepfankgfhilohiffgajjgckgleih/"
PROXY_NAME = "cipher-proxy"

LAUNCHER_TEMPLATE = """\
#!/bin/sh
# Written by Cipher while browser integration is on. Starts the native
# messaging host inside Cipher's Flatpak sandbox, where it can reach the
# running application.
exec flatpak run --command={proxy} {flatpak_id} "$@"
"""


@dataclass(frozen=True)
class Target:
    """A directory a browser reads host manifests from."""

    directory: Path
    # Whether the browser allows a host by origin, as Chromium does, rather
    # than by extension ID.
    chromium: bool = False
    # Whether to create the directory when it is missing. True where the
    # browser is common enough that it not existing yet says nothing; False
    # where creating it would leave a browser's directory in the home of
    # someone who does not use that browser.
    create: bool = False


def default_targets(home: Path) -> list[Target]:
    # ~/.config spelled out rather than asked of GLib: inside a Flatpak the
    # config directory is the sandbox's own, and the browsers are not in it.
    config = home / ".config"
    chromium_like = [
        config / "chromium",
        config / "google-chrome",
        config / "BraveSoftware" / "Brave-Browser",
        config / "vivaldi",
        config / "microsoft-edge",
    ]
    return [
        # Firefox reads ~/.mozilla/native-messaging-hosts in every version,
        # including those that keep the profile under ~/.config/mozilla, so
        # this one directory covers them all.
        Target(home / ".mozilla" / "native-messaging-hosts", create=True),
        Target(home / ".librewolf" / "native-messaging-hosts"),
        *(Target(d / "NativeMessagingHosts", chromium=True) for d in chromium_like),
    ]


def manifest_path(target: Target) -> Path:
    return target.directory / f"{HOST_NAME}.json"


def launcher_path(target: Target) -> Path:
    return target.directory / f"{HOST_NAME}.sh"


def build_manifest(program: Path, chromium: bool = False) -> dict:
    manifest = {
        "name": HOST_NAME,
        "description": "Cipher Bridge native messaging host",
        "path": str(program),
        "type": "stdio",
    }
    if chromium:
        manifest["allowed_origins"] = [CHROMIUM_ORIGIN]
    else:
        manifest["allowed_extensions"] = [EXTENSION_ID]
    return manifest


def _write_if_changed(path: Path, content: str, mode: int) -> None:
    try:
        unchanged = path.read_text(encoding="utf-8") == content
    except (OSError, UnicodeDecodeError):
        unchanged = False

    if not unchanged:
        path.write_text(content, encoding="utf-8")
    if path.stat().st_mode & 0o777 != mode:
        path.chmod(mode)


def _usable(target: Target) -> bool:
    if target.directory.is_dir():
        return True
    if not target.create and not target.directory.parent.is_dir():
        return False
    target.directory.mkdir(parents=True, exist_ok=True)
    return True


def register(
    targets: list[Target], proxy: Path, flatpak_id: str | None = None
) -> list[Path]:
    """Write the manifest for each browser. Returns the manifests written.

    With flatpak_id, the manifest names a launcher script written beside it
    rather than the proxy itself. A browser that cannot be registered is
    logged and skipped: the others still work, and so does Cipher.
    """
    written = []
    for target in targets:
        try:
            if not _usable(target):
                continue

            program = proxy
            if flatpak_id:
                program = launcher_path(target)
                launcher = LAUNCHER_TEMPLATE.format(
                    proxy=PROXY_NAME, flatpak_id=flatpak_id
                )
                _write_if_changed(program, launcher, 0o755)

            manifest = json.dumps(build_manifest(program, target.chromium), indent=4) + "\n"
            _write_if_changed(manifest_path(target), manifest, 0o644)
            written.append(manifest_path(target))
        except OSError as err:
            logging.warning(
                "Could not register the browser host in %s: %s", target.directory, err
            )

    return written


def unregister(
    targets: list[Target], proxy: Path, flatpak_id: str | None = None
) -> None:
    """Remove the manifests register() would have written.

    A manifest that names some other program is left alone. It belongs to a
    different copy of Cipher, most likely one run from a checkout, and turning
    integration off here says nothing about that one.
    """
    for target in targets:
        program = launcher_path(target) if flatpak_id else proxy
        manifest = manifest_path(target)
        try:
            found = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(found, dict) or found.get("path") != str(program):
            continue

        try:
            manifest.unlink()
            if flatpak_id:
                launcher_path(target).unlink(missing_ok=True)
        except OSError as err:
            logging.warning(
                "Could not remove the browser host from %s: %s", target.directory, err
            )


def _installation() -> tuple[list[Target], Path, str | None] | None:
    from gsecrets import const  # noqa: PLC0415

    # cipher-proxy looks for the socket of the default application ID. A
    # development build listens elsewhere, so registering it would point the
    # browser at a host that can never connect, in place of one that can.
    if const.IS_DEVEL:
        return None

    flatpak_id = None
    if const.IS_FLATPAK:
        flatpak_id = os.environ.get("FLATPAK_ID", const.APP_ID)

    return default_targets(Path.home()), Path(const.BINDIR) / PROXY_NAME, flatpak_id


def register_installed() -> None:
    """Register this installation of Cipher with the browsers."""
    if installation := _installation():
        register(*installation)


def unregister_installed() -> None:
    """Undo register_installed()."""
    if installation := _installation():
        unregister(*installation)
