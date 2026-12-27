# SPDX-License-Identifier: GPL-3.0-only
"""Records what python-yubico says to a YubiKey, into yubico_transcripts.json.

Run it with the Python of the application, which has python-yubico 1.3.3:
flatpak run --command=python3 io.github.steeb_k.Cipher generate_yubico_transcripts.py

No key is opened. The device is the class below, written from the protocol and
not from the Rust code: it takes the feature reports, checks the CRC and answers
with HMAC-SHA1. "lt64" is a slot in variable-length mode, which leaves off the
padding, "fixed" one that uses all 64 bytes.
"""

import hashlib
import hmac
import json
import random
import sys

from yubico import yubico_util
from yubico import yubikey_usb_hid as hid

SECRET = b"0123456789abcdefghij"
SERIAL = 1234567


class Device(hid.YubiKeyHIDDevice):
    # pylint: disable=super-init-not-called
    def __init__(self, mode):
        self.debug = False
        self.mode = mode
        self.frame = bytearray(70)
        self.pending = []
        self.writes = []
        self.reads = []
        self._status = hid.YubiKeyUSBHIDStatus(self._read())

    def _debug(self, *_args, **_kwargs):
        pass

    def _close(self):
        pass

    def _read(self):
        return self.pending.pop(0) if self.pending else bytes([0, 5, 4, 3, 1, 3, 0, 0])

    def _raw_write(self, data, debug_str=None):
        self.writes.append(data.hex())
        if data[7] == 0x8F:
            self.pending = []
            return
        sequence = data[7] & 0x1F
        if sequence == 0:
            self.frame = bytearray(70)
        self.frame[sequence * 7 : sequence * 7 + 7] = data[:7]
        if sequence == 9:
            self.answer()

    def answer(self):
        payload = bytes(self.frame[:64])
        assert int.from_bytes(self.frame[65:67], "little") == yubico_util.crc16(payload)
        if self.frame[64] == 0x10:
            data = SERIAL.to_bytes(4, "big")
        else:
            message = payload.rstrip(payload[-1:]) if self.mode == "lt64" else payload
            data = hmac.new(SECRET, message, hashlib.sha1).digest()
        data += (0xFFFF ^ yubico_util.crc16(data)).to_bytes(2, "little")
        data += bytes(-len(data) % 7)
        self.pending = [
            data[n * 7 : n * 7 + 7] + bytes([0x40 | n]) for n in range(len(data) // 7)
        ]
        self.pending.append(bytes(7) + b"\x40")
        self.reads = [report.hex() for report in self.pending]


def key(mode):
    found = object.__new__(hid.YubiKeyUSBHID)
    found.debug = False
    found._device = Device(mode)
    found.capabilities = hid.YubiKeyUSBHIDCapabilities("", (5, 4, 3), True)
    return found


def main():
    rng = random.Random(5)

    def draw(length):
        return bytes(rng.randrange(256) for _ in range(length))

    challenges = [
        draw(32),
        draw(32),
        draw(31) + b"\0",
        bytes(32),
        bytes(31) + b"\1",
        b"\1" + bytes(31),
        b"\xff" * 32,
        bytes(14) + bytes(range(1, 19)),
        draw(63) + b"\0",
        bytes(range(64)),
    ]
    transcripts = []
    for mode in ("lt64", "fixed"):
        for slot, challenge in enumerate(challenges):
            slot = slot % 2 + 1
            asked = key(mode)
            response = asked.challenge_response(challenge, slot=slot, may_block=False)
            transcripts.append(
                {
                    "slot": slot,
                    "challenge": challenge.hex(),
                    "writes": asked._device.writes,
                    "reads": asked._device.reads,
                    "response": bytes(response).hex(),
                }
            )
    asked = key("lt64")
    serial = asked.serial(may_block=False)
    transcripts.append(
        {"serial": serial, "writes": asked._device.writes, "reads": asked._device.reads}
    )
    json.dump(transcripts, sys.stdout, indent=1)
    print()


main()
