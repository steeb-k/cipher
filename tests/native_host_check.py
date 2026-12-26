#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-only
"""Checks for gsecrets.browser.native_host.

Covers what is written for a browser to find, for a normal install and for a
Flatpak, and what is left alone. Standalone rather than a pytest module, like
the browser checks; touches nothing outside a temporary directory:

    tests/native_host_check.py

Exits non-zero if any check fails.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from gsecrets.browser import native_host  # noqa: E402
from gsecrets.browser.native_host import Target  # noqa: E402

FAILURES: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        FAILURES.append(message)
        print(f"FAIL {message}")
    else:
        print(f"ok   {message}")


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def check_normal_install(home: Path) -> None:
    proxy = home / "bin" / "cipher-proxy"
    targets = native_host.default_targets(home)
    firefox, librewolf = targets[:2]
    chromium = next(t for t in targets if t.directory.parent.name == "chromium")

    written = native_host.register(targets, proxy)
    manifest = native_host.manifest_path(firefox)

    check(written == [manifest], "only Firefox is registered when nothing else is there")
    check(not librewolf.directory.parent.exists(), "no directory is made for LibreWolf")
    check(not (home / ".config").exists(), "nor for any Chromium")
    found = read(manifest)
    check(found["path"] == str(proxy), "the manifest names the proxy")
    check(found["name"] == native_host.HOST_NAME, "the manifest carries the host name")
    check(
        found["allowed_extensions"] == [native_host.EXTENSION_ID],
        "only Cipher Bridge is allowed to start the host",
    )
    check(
        not native_host.launcher_path(firefox).exists(),
        "a normal install writes no launcher",
    )

    before = manifest.stat().st_mtime_ns
    native_host.register(targets, proxy)
    check(manifest.stat().st_mtime_ns == before, "an unchanged manifest is not rewritten")

    librewolf.directory.parent.mkdir()
    written = native_host.register(targets, proxy)
    check(
        native_host.manifest_path(librewolf) in written,
        "LibreWolf is registered once its directory exists",
    )

    chromium.directory.parent.mkdir(parents=True)
    written = native_host.register(targets, proxy)
    found = read(native_host.manifest_path(chromium))
    check(
        native_host.manifest_path(chromium) in written,
        "Chromium is registered once its directory exists",
    )
    check(
        found.get("allowed_origins") == [native_host.CHROMIUM_ORIGIN]
        and "allowed_extensions" not in found,
        "Chromium is given the extension's origin, not its Firefox ID",
    )
    check(
        len(written) == 3,
        "the Chromium relatives that are not installed are still left out",
    )

    native_host.unregister(targets, proxy)
    check(not manifest.exists(), "turning integration off removes the manifest")
    check(
        not native_host.manifest_path(chromium).exists(),
        "and Chromium's",
    )
    check(
        not native_host.manifest_path(librewolf).exists(),
        "and LibreWolf's with it",
    )


def check_flatpak(home: Path) -> None:
    proxy = Path("/app/bin/cipher-proxy")
    targets = [native_host.default_targets(home)[0]]
    firefox = targets[0]
    flatpak_id = "io.github.steeb_k.Cipher"

    native_host.register(targets, proxy, flatpak_id)
    manifest = native_host.manifest_path(firefox)
    launcher = native_host.launcher_path(firefox)

    check(
        read(manifest)["path"] == str(launcher),
        "under Flatpak the manifest names the launcher, not a path inside the sandbox",
    )
    check(launcher.stat().st_mode & 0o111 == 0o111, "the launcher is executable")
    script = launcher.read_text(encoding="utf-8")
    check(script.startswith("#!/bin/sh\n"), "the launcher is a shell script")
    check(
        f'exec flatpak run --command=cipher-proxy {flatpak_id} "$@"' in script,
        "the launcher starts the proxy inside the sandbox",
    )

    native_host.unregister(targets, proxy, flatpak_id)
    check(
        not manifest.exists() and not launcher.exists(),
        "turning integration off removes the manifest and the launcher",
    )


def check_foreign_manifest(home: Path) -> None:
    targets = [native_host.default_targets(home)[0]]
    manifest = native_host.manifest_path(targets[0])
    manifest.parent.mkdir(parents=True, exist_ok=True)
    checkout = {"name": native_host.HOST_NAME, "path": "/src/cipher/tools/cipher-proxy"}
    manifest.write_text(json.dumps(checkout), encoding="utf-8")

    native_host.unregister(targets, home / "bin" / "cipher-proxy")
    check(manifest.exists(), "a manifest naming another copy of Cipher is left alone")

    manifest.write_text("not json", encoding="utf-8")
    native_host.unregister(targets, home / "bin" / "cipher-proxy")
    check(manifest.exists(), "an unreadable manifest is left alone")

    native_host.register(targets, home / "bin" / "cipher-proxy")
    check(
        read(manifest)["path"] == str(home / "bin" / "cipher-proxy"),
        "registering replaces whatever was there",
    )


def check_unwritable(home: Path) -> None:
    blocked = home / "blocked"
    blocked.write_text("a file where a directory is wanted", encoding="utf-8")
    targets = [
        Target(blocked / "native-messaging-hosts", create=True),
        native_host.default_targets(home)[0],
    ]

    written = native_host.register(targets, home / "bin" / "cipher-proxy")
    check(
        written == [native_host.manifest_path(targets[1])],
        "a browser that cannot be registered does not stop the next one",
    )


def main() -> int:
    for step in (
        check_normal_install,
        check_flatpak,
        check_foreign_manifest,
        check_unwritable,
    ):
        with tempfile.TemporaryDirectory() as home:
            step(Path(home))

    if FAILURES:
        print(f"\n{len(FAILURES)} check(s) failed")
        return 1
    print("\nall checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
