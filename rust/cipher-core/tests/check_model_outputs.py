#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Open what the model tests wrote with pykeepass and with KeePassXC.

Lab data only. Run on the host:

    CIPHER_REWRITE_DIR=$HOME/cipher-testlab/model-out cargo test -p cipher-core
    python3 cipher-core/tests/check_model_outputs.py $HOME/cipher-testlab/model-out

Every safe has to open in both with the expected entries and history. The
safe `model-trim` is then edited by KeePassXC, whose own trimming of the
history has to remove the oldest versions.
"""

import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
LAB = Path.home() / "cipher-testlab"
FOLDERS = [f"--filesystem={REPOSITORY}", f"--filesystem={LAB}"]


def keepassxc(password, *arguments):
    command = ["flatpak", "run", *FOLDERS, "--command=keepassxc-cli"]
    command += ["org.keepassxc.KeePassXC", *arguments]
    return subprocess.run(
        command, input=password.encode() + b"\n", capture_output=True, check=False
    )


def export(path, password):
    """The live entries: title, number of versions, passwords of the history."""
    done = keepassxc(password, "export", "-q", "-f", "xml", str(path))
    if done.returncode:
        raise ValueError(done.stderr.decode(errors="replace").strip())
    root = ET.fromstring(done.stdout)

    def value(entry, key):
        for string in entry.findall("String"):
            if string.findtext("Key") == key:
                return string.findtext("Value") or ""
        return ""

    out = []
    for group in root.find("Root").iter("Group"):
        for entry in group.findall("Entry"):
            old = [value(e, "Password") for e in entry.findall("History/Entry")]
            out.append((value(entry, "Title"), old, value(entry, "Password")))
    return out


def with_pykeepass(path):
    """Runs inside the Cipher sandbox."""
    from pykeepass import PyKeePass

    expected = json.loads(Path(path).read_text())
    safe = PyKeePass(expected["file"], password=expected["password"])
    found = [
        [e.title or "", len(e.history)] for e in safe.entries or [] if not e.is_a_history_entry
    ]
    print(json.dumps(found))


def check(expected_path):
    expected = json.loads(expected_path.read_text())
    wanted = Counter(expected["entries"])
    history = Counter((title, count) for title, count in expected["history"])

    command = ["flatpak", "run", *FOLDERS, "--command=python3"]
    command += ["io.github.steeb_k.Cipher", __file__, "--pykeepass", str(expected_path)]
    done = subprocess.run(command, capture_output=True, check=False)
    if done.returncode:
        return f"pykeepass: {done.stderr.decode(errors='replace')[-500:]}"
    found = json.loads(done.stdout)
    if Counter(title for title, _ in found) != wanted:
        return f"pykeepass entries: {found}"
    if Counter((title, count) for title, count in found) != history:
        return f"pykeepass history: {found}"

    try:
        found = export(expected["file"], expected["password"])
    except ValueError as error:
        return f"keepassxc: {error}"
    if Counter(title for title, _, _ in found) != wanted:
        return f"keepassxc entries: {[t for t, _, _ in found]}"
    if Counter((title, len(old)) for title, old, _ in found) != history:
        return f"keepassxc history: {found}"
    return None


def trimming(directory):
    original = directory / "model-trim" / "model-trim.kdbx"
    password = json.loads((directory / "model-trim" / "expected.json").read_text())["password"]
    path = directory / "model-trim" / "edited-by-keepassxc.kdbx"
    shutil.copy(original, path)
    done = keepassxc(password, "edit", "-q", "-u", "changed", str(path), "mark")
    if done.returncode:
        return f"keepassxc edit: {done.stderr.decode(errors='replace')}"
    [(_, old, current)] = export(path, password)
    print(f"  after KeePassXC's trimming to 3: history {old}, current {current}")
    if old != ["p3", "p4", "p5"] or current != "p5":
        return f"KeePassXC kept {old}"
    return None


def main():
    if sys.argv[1] == "--pykeepass":
        with_pykeepass(sys.argv[2])
        return 0
    directory = Path(sys.argv[1]).resolve() / "model"
    failures, total = [], 0
    for expected in sorted(directory.glob("*/expected.json")):
        total += 1
        problem = check(expected)
        if problem:
            failures.append(f"{expected.parent.name}: {problem}")
    problem = trimming(directory)
    if problem:
        failures.append(problem)
    print(f"{total} safes opened in pykeepass and KeePassXC, {len(failures)} failures")
    for failure in failures:
        print("FAILED", failure)
    return 1 if failures or not total else 0


if __name__ == "__main__":
    sys.exit(main())
