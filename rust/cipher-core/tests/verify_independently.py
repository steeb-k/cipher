#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check rewritten safes without using any of cipher-core.

Lab data only. The container is taken apart here with hashlib, hmac,
pycryptodome and argon2-cffi, and the safes are also opened with pykeepass:

    CIPHER_REWRITE_DIR=$HOME/cipher-testlab/storage-out \\
        cargo test -p cipher-core --test roundtrip
    flatpak run --filesystem=$HOME/cipher --filesystem=$HOME/cipher-testlab \\
        --command=python3 io.github.steeb_k.Cipher \\
        cipher-core/tests/verify_independently.py $HOME/cipher-testlab/storage-out

For every safe in the `list.json` files it checks

- the header hash and HMAC, the block HMACs or hashes and their order, the
  padding, the stream start bytes, and `Meta/HeaderHash` in every version;
- that header fields, KDF parameters, attachments and the whole tree, with
  blanks, comments and attributes, are those of the original;
- that pykeepass sees the same tree, attachments and references;
- that the KDF seed was kept or replaced as asked, and that no master seed, IV,
  key, start bytes or hidden first value occurs twice among all files.
"""

import base64
import hashlib
import hmac
import json
import logging
import struct
import sys
import zlib
from pathlib import Path

from argon2 import low_level as argon2
from Cryptodome.Cipher import AES, ChaCha20, Salsa20
from lxml import etree
from pykeepass import PyKeePass
from pykeepass.kdbx_parsing.common import compute_key_composite
from pykeepass.kdbx_parsing.twofish import Twofish

SALSA_NONCE = bytes.fromhex("e830094b97205d2a")
DERIVED = {}


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def sha512(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


def number(data):
    return int.from_bytes(data, "little")


def aes_kdf(key, seed, rounds):
    """Encrypting zeros in CBC mode encrypts the IV again and again."""
    halves = []
    for half in (key[:16], key[16:]):
        cipher = AES.new(seed, AES.MODE_CBC, half)
        for done in range(0, rounds, 1 << 20):
            size = min(rounds - done, 1 << 20)
            half = cipher.encrypt(bytes(16 * size))[-16:]
        halves.append(half)
    return sha256(*halves)


def dictionary(data):
    out, at = {}, 2
    while data[at]:
        size = number(data[at + 1 : at + 5])
        key = data[at + 5 : at + 5 + size].decode()
        at += 5 + size
        size = number(data[at : at + 4])
        out[key] = data[at + 4 : at + 4 + size]
        at += 4 + size
    return out


def derive(composite, fields, major):
    if major == 3:
        seed, rounds = fields[5], number(fields[6])
        parameters = {"R": rounds}
    else:
        parameters = dictionary(fields[11])
        seed = parameters.pop("S")
        rounds = number(parameters.get("R", b""))
    where = (composite, seed, str(sorted(parameters.items())))
    if where not in DERIVED:
        kind = parameters.get("$UUID", b"\xc9")[0]
        if kind in (0xC9, 0x7C):
            DERIVED[where] = aes_kdf(composite, seed, rounds)
        else:
            DERIVED[where] = argon2.hash_secret_raw(
                composite,
                seed,
                number(parameters["I"]),
                number(parameters["M"]) // 1024,
                number(parameters["P"]),
                32,
                {0xEF: argon2.Type.D, 0x9E: argon2.Type.ID}[kind],
                number(parameters["V"]),
            )
    return DERIVED[where], seed, parameters


def blocks4(data, base):
    """The payload of KDBX 4, with the HMAC of every block checked."""
    out, at, index = b"", 0, 0
    while True:
        tag, size = data[at : at + 32], data[at + 32 : at + 36]
        block = data[at + 36 : at + 36 + number(size)]
        assert len(block) == number(size), "block cut short"
        place = struct.pack("<Q", index)
        key = sha512(place, base)
        want = hmac.new(key, place + size + block, "sha256").digest()
        assert tag == want, "block HMAC"
        at += 36 + len(block)
        index += 1
        out += block
        if not block:
            assert at == len(data), "data after the last block"
            return out


def blocks3(data):
    """The payload of KDBX 3.1, with the hash and number of every block checked."""
    out, at, index = b"", 0, 0
    while True:
        assert number(data[at : at + 4]) == index, "block number"
        want, size = data[at + 4 : at + 36], number(data[at + 36 : at + 40])
        block = data[at + 40 : at + 40 + size]
        at += 40 + size
        index += 1
        if not size:
            assert want == bytes(32) and at == len(data), "last block"
            return out
        assert want == sha256(block), "block hash"
        out += block


def flat(element):
    if not isinstance(element.tag, str):
        return (str(element.tag), element.text, element.tail)
    text = element.text or ""
    if element.tag == "HeaderHash":
        text = ""
    children = [flat(child) for child in element]
    return (element.tag, element.items(), text, element.tail or "", children)


def take_apart(path, composite, ours):
    data = Path(path).read_bytes()
    minor, major = struct.unpack_from("<HH", data, 8)
    at, listed = 12, []
    while not listed or listed[-1][0] != 0:
        width = 2 if major == 3 else 4
        size = number(data[at + 1 : at + 1 + width])
        start = at + 1 + width
        listed.append((data[at], data[start : start + size]))
        at = start + size
    header, fields = data[:at], dict(listed)
    transformed, seed, parameters = derive(composite, fields, major)
    master = sha256(fields[4], transformed)
    if major == 4:
        base = sha512(fields[4], transformed, b"\1")
        assert data[at : at + 32] == sha256(header), "header hash"
        want = hmac.new(sha512(b"\xff" * 8, base), header, "sha256").digest()
        assert data[at + 32 : at + 64] == want, "header HMAC"
        body = blocks4(data[at + 64 :], base)
    else:
        body = data[at:]

    kind, iv = fields[2][0], fields[7]
    if kind == 0xD6:
        assert len(iv) == 12
        plain = ChaCha20.new(key=master, nonce=iv).decrypt(body)
    else:
        assert len(iv) == 16
        if kind == 0x31:
            plain = AES.new(master, AES.MODE_CBC, iv).decrypt(body)
        else:
            plain = Twofish.new(master, mode=Twofish.MODE_CBC, IV=iv).decrypt(body)
        padding = plain[-1]
        assert plain.endswith(bytes([padding]) * padding), "padding"
        plain = plain[:-padding]

    inner = []
    if major == 3:
        assert plain[:32] == fields[9], "stream start bytes"
        plain = blocks3(plain[32:])
        stream, key = number(fields[10]), fields[8]
    if number(fields[3]):
        plain = zlib.decompress(plain, 31)
    if major == 4:
        at = 0
        while not inner or inner[-1][0] != 0:
            size = number(plain[at + 1 : at + 5])
            inner.append((plain[at], plain[at + 5 : at + 5 + size]))
            at += 5 + size
        plain = plain[at:]
        stream, key = number(dict(inner)[1]), dict(inner)[2]

    tree = etree.fromstring(plain, etree.XMLParser(huge_tree=True))
    if stream == 2:
        cipher = Salsa20.new(key=sha256(key), nonce=SALSA_NONCE)
    else:
        assert stream == 3
        cipher = ChaCha20.new(key=sha512(key)[:32], nonce=sha512(key)[32:44])
    hidden = None
    for element in tree.iter(etree.Element):
        content = "".join(element.itertext()).strip()
        if element.get("Protected") == "True" and content:
            content = base64.b64decode(content, validate=True)
            # Shorter ones could be equal by chance.
            if hidden is None and len(content) >= 8:
                hidden = content
            element.text = "protected " + cipher.decrypt(content).hex()

    stored = tree.findtext("Meta/HeaderHash")
    if ours and stored:
        assert base64.b64decode(stored) == sha256(header), "Meta/HeaderHash"
    changing = {4, 5, 7, 8, 9, 11}
    return {
        "same": {
            "version": (major, minor),
            "fields": [(i, None if i in changing else v) for i, v in listed],
            "kdf": parameters,
            "inner header": [(i, None if i == 2 else v) for i, v in inner],
            "has header hash": stored is not None,
            "tree": flat(tree),
            "around": [
                [node.text for node in tree.itersiblings(preceding=before)]
                for before in (True, False)
            ],
        },
        "once": {
            "master seed": fields[4],
            "IV": iv,
            "master key": master,
            "inner stream key": key,
            "start bytes": fields.get(9),
            "first hidden value": hidden,
        },
        "seed": seed,
        "transformed": transformed,
    }


def pykeepass_view(item, path, transformed):
    safe = PyKeePass(
        path, item["password"], item["key_file"], transformed_key=transformed
    )
    references = []
    for entry in safe.entries:
        for one in [entry, *entry.history]:
            for file in one.attachments:
                try:
                    content = file.binary
                except Exception as error:  # pylint: disable=broad-except
                    content = type(error).__name__
                references.append((str(one.uuid), file.filename, content))
    return {
        "pykeepass tree": flat(safe.tree.getroot()),
        "pykeepass binaries": list(safe.binaries),
        "pykeepass references": references,
        "pykeepass version": safe.version,
    }


def main():
    logging.getLogger("pykeepass").setLevel(logging.CRITICAL)
    seen, failed, checked = {}, 0, 0
    for listing in sorted(Path(sys.argv[1]).rglob("list.json")):
        for item in json.loads(listing.read_text()):
            composite = compute_key_composite(item["password"], item["key_file"])
            wrong = []
            try:
                before = take_apart(item["original"], composite, False)
                after = take_apart(item["rewritten"], composite, True)
                views = [
                    side["same"] | pykeepass_view(item, item[name], side["transformed"])
                    for side, name in ((before, "original"), (after, "rewritten"))
                ]
                wrong += [key for key in views[0] if views[0][key] != views[1][key]]
                if item["original"] != item["rewritten"]:
                    if (before["seed"] != after["seed"]) != item["seed_rotated"]:
                        wrong.append("KDF seed")
                    for name, value in before["once"].items():
                        seen.setdefault((name, value), item["original"])
                for name, value in after["once"].items():
                    if value and (name, value) in seen:
                        wrong.append(f"{name} used before in {seen[name, value]}")
                    seen[name, value] = item["rewritten"]
            except Exception as error:  # pylint: disable=broad-except
                wrong.append(f"{type(error).__name__}: {error}")
            checked += 1
            if wrong:
                failed += 1
                print(f"FAILED {item['rewritten']}: {', '.join(wrong)}")
    print(f"{checked - failed} of {checked} rewritten safes are right")
    sys.exit(1 if failed or not checked else 0)


if __name__ == "__main__":
    main()
