#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Write the Flatpak sources that vendor the crates of rust/Cargo.lock.

    tools/generate-cargo-sources.py           # rewrite the file
    tools/generate-cargo-sources.py --check   # fail if it is out of date

Run it after every change of rust/Cargo.lock. It needs no network: the lock file
names each crate and its checksum. Only crates.io is supported, which is all the
workspace uses.

The module that uses the sources has to set CARGO_HOME to the "cargo" directory
of its build directory.
"""

import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "rust" / "Cargo.lock"
OUTPUT = ROOT / "flatpak" / "rust-cargo-sources.json"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
VENDOR = "cargo/vendor"

# A path in $CARGO_HOME/config.toml is relative to the parent of $CARGO_HOME.
CONFIG = f"""\
[source.vendored-sources]
directory = "{VENDOR}"

[source.crates-io]
replace-with = "vendored-sources"
"""


def sources() -> list[dict]:
    packages = tomllib.loads(LOCK.read_text(encoding="utf-8"))["package"]
    result = []
    for package in sorted(packages, key=lambda p: (p["name"], p["version"])):
        source = package.get("source")
        if source is None:  # a member of the workspace
            continue
        name, version = package["name"], package["version"]
        if source != CRATES_IO:
            sys.exit(f"{name} {version} is not from crates.io: {source}")
        checksum = package["checksum"]
        dest = f"{VENDOR}/{name}-{version}"
        result.append(
            {
                "type": "archive",
                "archive-type": "tar-gzip",
                "url": f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
                "sha256": checksum,
                "dest": dest,
            }
        )
        result.append(
            {
                "type": "inline",
                "contents": json.dumps({"package": checksum, "files": {}}),
                "dest": dest,
                "dest-filename": ".cargo-checksum.json",
            }
        )
    result.append(
        {
            "type": "inline",
            "contents": CONFIG,
            "dest": "cargo",
            "dest-filename": "config.toml",
        }
    )
    return result


def main() -> int:
    content = json.dumps(sources(), indent=4) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != content:
            print(
                f"{OUTPUT.relative_to(ROOT)} is out of date; run {Path(__file__).name}",
                file=sys.stderr,
            )
            return 1
    elif sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    else:
        OUTPUT.write_text(content, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
