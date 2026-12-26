#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check that other programs read a rewritten safe as they read the original.

Lab data only: the programs are handed the passwords, and their output holds
every value in plain text (in memory here; nothing is written).

    CIPHER_REWRITE_DIR=$HOME/cipher-testlab/storage-out \\
        cargo test -p cipher-core --test roundtrip
    python3 cipher-core/tests/cross_check.py $HOME/cipher-testlab/storage-out

pykeepass runs in Cipher's Flatpak and KeePassXC's command line tool in its
own, so both have to be installed. For each pair in the `list.json` files
under the given directory, both programs read both safes, and what they show
has to be the same, apart from the header hash of KDBX 3.1.
"""

import json
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

CIPHER = "io.github.steeb_k.Cipher"
KEEPASSXC = "org.keepassxc.KeePassXC"


def pykeepass_view(path, password, key_file):
    """Everything pykeepass makes of a safe."""
    from lxml import etree
    from pykeepass import PyKeePass

    safe = PyKeePass(path, password, key_file)
    tree = etree.fromstring(etree.tostring(safe.tree))
    for element in tree.findall("Meta/HeaderHash"):
        element.text = ""
    return {
        "xml": etree.tostring(tree),
        "binaries": list(safe.binaries),
        "version": safe.version,
        "salt": safe.database_salt,
        "entries": len(safe.entries or []),
    }


def inside(lists):
    """Runs in Cipher's Flatpak. Prints one JSON result for each pair."""
    for item in lists:
        where = item["original"], item["password"], item["key_file"]
        try:
            before = pykeepass_view(*where)
        except Exception as error:  # pylint: disable=broad-except
            print(json.dumps({"skip": f"{type(error).__name__}"}))
            continue
        try:
            after = pykeepass_view(item["rewritten"], *where[1:])
            differs = [key for key in before if before[key] != after[key]]
            # A rotated save has to have a new KDF seed, a kept one the same.
            if item["seed_rotated"]:
                differs = sorted(set(differs) ^ {"salt"})
            print(json.dumps({"differs": differs, "entries": after["entries"]}))
        except Exception as error:  # pylint: disable=broad-except
            print(json.dumps({"error": f"{type(error).__name__}: {error}"}))


def keepassxc_export(path, item, folders):
    command = ["flatpak", "run", *folders, "--command=keepassxc-cli", KEEPASSXC]
    command += ["export", "-q", "-f", "xml"]
    if item["key_file"]:
        command += ["--key-file", item["key_file"]]
    if item["password"] is None:
        command.append("--no-password")
    command.append(path)
    done = subprocess.run(
        command,
        input=(item["password"] or "") + "\n",
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if done.returncode != 0 or "<KeePassFile" not in done.stdout:
        return None
    return canonical(done.stdout)


def steady(export, path, item, folders):
    """Blank in `export` what differs between two exports of the same file:
    KeePassXC gives some odd values a new time or a new UUID on every load."""
    again = keepassxc_export(path, item, folders)
    if again is None:
        return export
    pairs = zip(export.split(b"<"), again.split(b"<"))
    return b"<".join(a if a == b else b"?" for a, b in pairs)


def same_in_keepassxc(before, item, folders):
    """Whether KeePassXC shows the rewritten safe as it showed the original."""
    after = keepassxc_export(item["rewritten"], item, folders)
    if after is None or after == before:
        return after == before, after
    # Ignore what changes from one load of the original to the next.
    mask = before
    for _ in range(3):
        mask = steady(mask, item["original"], item, folders)
    pieces = list(zip(mask.split(b"<"), after.split(b"<")))
    same = len(mask.split(b"<")) == len(after.split(b"<"))
    return same and all(a in (b, b"?") for a, b in pieces), after


def canonical(export):
    """KeePassXC writes custom data in a different order on every run, so sort
    it; and leave out the header hash, which it takes from the file, and the
    time of the last change, which it may set while loading."""
    root = ElementTree.fromstring(export)
    for element in root.iter():
        element.tail = None  # Indentation, which would move when sorting.
        if element.findtext("Key") == "_LAST_MODIFIED":
            element.find("Value").text = ""
        if len(element):
            element.text = None
        if element.tag == "CustomData":
            element[:] = sorted(element, key=lambda item: item.findtext("Key") or "")
        elif element.tag == "HeaderHash":
            element.text = ""
    return ElementTree.tostring(root)


def main():
    top = Path(sys.argv[1]).resolve()
    repository = Path(__file__).resolve().parents[3]
    failed = False
    for listing in sorted(top.rglob("list.json")):
        items = json.loads(listing.read_text())
        folders = {str(top), str(repository)}
        for item in items:
            for name in ("original", "key_file"):
                if item[name]:
                    folders.add(str(Path(item[name]).parent))
        folders = [f"--filesystem={folder}" for folder in sorted(folders)]

        done = subprocess.run(
            ["flatpak", "run", *folders, "--command=python3", CIPHER]
            + [__file__, "--inside", str(listing)],
            capture_output=True,
            text=True,
            check=True,
        )
        results = [
            json.loads(line)
            for line in done.stdout.splitlines()
            if line.startswith("{")
        ]
        assert len(results) == len(items), done.stderr[-2000:]

        counts = {"pykeepass": [0, 0], "keepassxc": [0, 0]}
        for item, result in zip(items, results):
            name = Path(item["rewritten"]).name
            if "skip" in result:
                print(f"  pykeepass cannot open the original {name}: {result['skip']}")
            else:
                counts["pykeepass"][1] += 1
                if result.get("differs") == []:
                    counts["pykeepass"][0] += 1
                else:
                    print(f"  FAILED pykeepass {name}: {result}")
                    failed = True

            before = keepassxc_export(item["original"], item, folders)
            if before is None:
                print(f"  keepassxc cannot open the original {name}")
                continue
            if "\ufffd".encode("ascii", "xmlcharrefreplace") in before:
                # It assumes Salsa20 in KDBX 3.1, and shows noise for ChaCha20.
                print(f"  keepassxc cannot read the protected values of {name}")
                continue
            counts["keepassxc"][1] += 1
            same, after = same_in_keepassxc(before, item, folders)
            if same:
                counts["keepassxc"][0] += 1
            else:
                why = "cannot open" if after is None else "shows differences"
                print(f"  FAILED keepassxc {why}: {name}")
                failed = True

        summary = ", ".join(
            f"{program}: {same} of {total} the same"
            for program, (same, total) in counts.items()
        )
        print(f"{listing.parent.name} ({len(items)} safes): {summary}")
    sys.exit(1 if failed else 0)


if sys.argv[1:2] == ["--inside"]:
    inside(json.loads(Path(sys.argv[2]).read_text()))
else:
    main()
