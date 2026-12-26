#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Make safes with pykeepass for tests/key_compat.rs to open.

Run with the application's own interpreter:

    flatpak run --filesystem=/path/to/cipher --command=python3 \
        io.github.steeb_k.Cipher rust/cipher-core/tests/make_key_fixtures.py

The hardware providers are simulated with fixed bytes. tests/data/kdbx31_base.kdbx
is test_db_kdbx3_with_attachments.kdbx from keepass-rs (MIT license, password
"demopass"), used because pykeepass cannot create a KDBX 3.1 file itself.
"""

import base64
import hashlib
import hmac
import io
import json
import random
import shutil
from pathlib import Path

from pykeepass import PyKeePass, create_database
from pykeepass.kdbx_parsing.common import compute_key_composite

DATA = Path(__file__).resolve().parent / "data"
KEYS = DATA / "keys"
PASSWORD = "fixture"

rng = random.Random(20261226)


def noise(length):
    return bytes(rng.getrandbits(8) for _ in range(length))


def xml_v1(data, version="1.00", root="KeyFile"):
    meta = f"<Meta><Version>{version}</Version></Meta>" if version else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f"<{root}>{meta}<Key><Data>{data}</Data></Key></{root}>\n"
    ).encode()


def xml_v2(key, digest=None):
    digest = digest or hashlib.sha256(key).hexdigest()[:8].upper()
    text = key.hex().upper()
    spaced = " ".join(text[i : i + 8] for i in range(0, len(text), 8))
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<KeyFile>\n'
        "  <Meta><Version>2.0</Version></Meta>\n"
        f'  <Key><Data Hash="{digest}">\n    {spaced}\n  </Data></Key>\n'
        "</KeyFile>\n"
    ).encode()


key32 = noise(32)
b64 = base64.b64encode(key32).decode()
hex64 = noise(32).hex()

keyfile_random = noise(128)  # What "Generate Keyfile" writes: 16 + 16 + 96.
keyfile_xml = xml_v2(noise(32))
pkcs11 = noise(256)  # RSA-2048 signature, the same on every unlock.


def yubikey(salt):
    """What python-yubico answers for this salt, with a made-up secret."""
    pad = b"\xff" if salt[-1:] == b"\0" else b"\0"
    return hmac.new(b"fixture-secret-20byt", salt.ljust(64, pad), "sha1").digest()


# name -> key file bytes
SHAPES = {
    "arbitrary": keyfile_random,
    "raw32": key32,
    "raw31": noise(31),
    "raw33": noise(33),
    "hex64-lower": hex64.encode(),
    "hex64-upper": hex64.upper().encode(),
    "hex64-mixed": (hex64[:32] + hex64[32:].upper()).encode(),
    "almost-hex-63": hex64[:63].encode(),
    "almost-hex-nonhex": (hex64[:63] + "g").encode(),
    "almost-hex-newline": (hex64 + "\n").encode(),
    "xml-v1": xml_v1(b64),
    "xml-v2": xml_v2(noise(32)),
    "xml-v1-long": xml_v1(base64.b64encode(noise(48)).decode()),
    "almost-xml-no-version": xml_v1(b64, version=None),
    "almost-xml-version-3": xml_v1(b64, version="3.0"),
    "xml-other-root": xml_v1(b64, root="Other"),
    "almost-xml-truncated": xml_v1(b64)[:-12],
    "almost-xml-trailing": xml_v1(b64) + noise(20),
    "almost-xml-leading-newline": b"\n" + xml_v1(b64),
    "almost-xml-not-keyfile": b"<a><b>not a key file</b></a>",
}

# Keys made the way Providers.generate_composite_key_async does: the raw bytes of
# each provider in use, in the order file, smart card, YubiKey.
COMPOSITIONS = {
    "compose-file-pkcs11-yubikey": (keyfile_random, pkcs11, True),
    "compose-file-yubikey": (keyfile_random, None, True),
    "compose-xml-yubikey": (keyfile_xml, None, True),
    "compose-xml-pkcs11": (keyfile_xml, pkcs11, False),
    "compose-hex-yubikey": (hex64.encode(), None, True),
    "compose-yubikey-only": (None, None, True),
    "compose-pkcs11-only": (None, pkcs11, False),
}

manifest = []


def record(name, path, password, key):
    """Note one safe, after checking that pykeepass opens it again."""
    if key is not None:
        (KEYS / f"{name}.key").write_bytes(key)
    db = PyKeePass(str(path), password, io.BytesIO(key) if key else None)
    assert db.find_entries(title="entry", first=True), name
    header = PyKeePass(str(path), None, None, decrypt=False)
    manifest.append(
        {
            "name": name,
            "database": path.name,
            "key": f"{name}.key" if key is not None else None,
            "password": password,
            "version": list(db.version),
            "kdf_salt": header.database_salt.hex(),
        }
    )


def cheap_kdf(db):
    """Give the safe its own salt and settings fast enough for a debug build."""
    header = db.kdbx.header.value.dynamic_header
    parameters = header.kdf_parameters.data.dict
    parameters["S"].value = noise(32)
    parameters["M"].value = 1024 * 1024
    parameters["I"].value = 1
    parameters["P"].value = 1
    del db.kdbx.header["data"]


def make(name, password, key_for_salt):
    path = KEYS / f"{name}.kdbx"
    db = create_database(str(path), PASSWORD)
    cheap_kdf(db)
    db.add_entry(db.root_group, "entry", "user", "secret")
    db.save()
    # As the application does: read the salt, make the key, set it, save.
    db = PyKeePass(str(path), PASSWORD)
    key = key_for_salt(db.database_salt)
    db.password = password
    db.keyfile = io.BytesIO(key) if key else None
    db.save()
    record(name, path, password, key)


def make_kdbx31(name, key_for_salt):
    path = KEYS / f"{name}.kdbx"
    shutil.copy(DATA / "kdbx31_base.kdbx", path)
    db = PyKeePass(str(path), "demopass")
    db.add_entry(db.root_group, "entry", "user", "secret")
    key = key_for_salt(db.database_salt)
    db.password = PASSWORD
    db.keyfile = io.BytesIO(key) if key else None
    db.save()
    record(name, path, PASSWORD, key)


def composition(keyfile, card, with_yubikey):
    return lambda salt: (
        (keyfile or b"") + (card or b"") + (yubikey(salt) if with_yubikey else b"")
    )


def vectors():
    """What pykeepass makes of many inputs, including ones it refuses."""
    inputs = dict(SHAPES)
    v2key = noise(32)
    good = base64.b64encode(noise(32)).decode()
    inputs.update(
        {
            "empty": b"",
            "whitespace": b"   \n",
            "xml-v1-ignored-characters": xml_v1(f" {good[:10]}\n !{good[10:]} "),
            "xml-v1-bad-padding": xml_v1(good[:-2]),
            "xml-v1-empty-data": xml_v1(""),
            "xml-v1-only-junk": xml_v1("!!!"),
            "xml-v1-excess-data": xml_v1("aGVsbG8=aGVsbG8="),
            "xml-v1-non-ascii": xml_v1("é" + good),
            "xml-v1-comment": xml_v1(good[:8] + "<!-- c -->" + good[8:]),
            "xml-v1-cdata": xml_v1(f"<![CDATA[{good}]]>"),
            "xml-v1-bom": b"\xef\xbb\xbf" + xml_v1(good),
            "xml-v1-utf16": b"\xff\xfe"
            + f"<K><Meta><Version>1.0</Version></Meta><Key><Data>{good}</Data></Key></K>".encode(
                "utf-16-le"
            ),
            "xml-v1-leading-space-no-declaration": b"  "
            + xml_v1(good).split(b"\n", 1)[1],
            "xml-v1-trailing-nul": xml_v1(good) + b"\0",
            "xml-v1-trailing-comment": xml_v1(good) + b"<!-- c -->\n",
            "xml-v1-trailing-element": xml_v1(good) + b"<a/>",
            "xml-v1-doctype": b"<!DOCTYPE K><K><Meta><Version>1.0</Version></Meta>"
            + f"<Key><Data>{good}</Data></Key></K>".encode(),
            "xml-v1-namespace": xml_v1(good).replace(b"<KeyFile>", b'<KeyFile xmlns="u">'),
            "xml-v1-no-data": b"<K><Meta><Version>1.0</Version></Meta></K>",
            "xml-empty-version": xml_v1(good, version=" ").replace(b"> </V", b"></V"),
            "xml-v1-padded-version": xml_v1(good, version=" 1.0"),
            "xml-v2-bad-hash": xml_v2(v2key, "00000000"),
            "xml-v2-no-hash": xml_v2(v2key).replace(b" Hash=", b" Other="),
            "xml-v2-odd-hex": xml_v2(v2key).replace(b'">\n    ', b'">\n    A '),
            "xml-v2-empty-data": b'<K><Meta><Version>2.0</Version></Meta><Key><Data Hash="E3B0C442"/></Key></K>',
            "hex-0x": ("0x" + hex64[:62]).encode(),
            "hex-spaces": (" " + hex64[:62] + " ").encode(),
            "hex-underscore": (hex64[:31] + "_" + hex64[:32]).encode(),
            "hex-sign": ("-" + hex64[:63]).encode(),
            "not-utf8-xml": b"<K>\xff</K>",
        }
    )
    for index in range(40):
        head = rng.choice([xml_v1(good), xml_v2(v2key), hex64.encode(), key32])
        inputs[f"random-tail-{index}"] = head + noise(rng.choice([20, 256, 276]))

    out = []
    for name, data in inputs.items():
        try:
            composite = compute_key_composite(None, io.BytesIO(data)).hex()
            # BytesIO is always true, so an empty one is read like any other.
        except Exception:  # pylint: disable=broad-except
            composite = None
        out.append({"name": name, "input": data.hex(), "composite": composite})
    return out


def main():
    shutil.rmtree(KEYS, ignore_errors=True)
    KEYS.mkdir(parents=True)

    for name, key in SHAPES.items():
        make(name, PASSWORD, lambda _salt, key=key: key)
    for name, parts in COMPOSITIONS.items():
        make(name, PASSWORD, composition(*parts))
    make("password-only", PASSWORD, lambda _salt: None)
    # An empty key file: the application treats it as no key file at all.
    make("empty-key", PASSWORD, lambda _salt: b"")
    # Without a password the application passes "", which is not the same as none.
    make("key-only-empty-password", "", lambda _salt: keyfile_random)
    make("key-only-no-password", None, lambda _salt: keyfile_random)
    make_kdbx31("kdbx31-arbitrary", lambda _salt: keyfile_random)
    make_kdbx31("kdbx31-compose-xml-yubikey", composition(keyfile_xml, None, True))

    (KEYS / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    (KEYS / "vectors.json").write_text(json.dumps(vectors(), indent=1) + "\n")
    print(f"{len(manifest)} safes written to {KEYS}")


main()
