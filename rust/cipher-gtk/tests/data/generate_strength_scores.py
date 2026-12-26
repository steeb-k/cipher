# SPDX-License-Identifier: GPL-3.0-only
"""Writes strength_scores.json next to this file, using the zxcvbn module of
the Python application:

    flatpak run --filesystem=/path/to/cipher --command=python3 \\
        io.github.steeb_k.Cipher \\
        /path/to/cipher/rust/cipher-gtk/tests/data/generate_strength_scores.py
"""

import json
import pathlib
import random
import string

from zxcvbn_rs_py import zxcvbn

# Seeded, so that the list is the same on every run.
rng = random.Random(1)

WORDS = (
    "password dragon monkey sunshine princess football shadow master welcome"
    " ninja correct horse battery staple zebra quantum violin lantern marble"
    " pelican walrus anchor glacier meadow cipher safe secret letmein qwerty"
    " admin love summer winter michael jennifer jordan hunter berlin paris"
).split()

passwords = [
    "", "a", "1", " ", "password", "Password1", "P@ssw0rd", "123456",
    "123456789", "qwerty", "qwertyuiop", "1qaz2wsx", "zxcvbnm", "asdfghjkl",
    "aaaaaaaa", "abcabcabc", "abcdefgh", "987654321", "2024", "19841231",
    "31/12/1999", "Tr0ub4dour&3", "correct horse battery staple",
    "correcthorsebatterystaple", "drowssap", "DRAGON", "pässwörd",
    "пароль123", "密码密码密码", "🔑🔒🔑🔒", "a" * 120, "Ab1!" * 40,
]

printable = string.ascii_letters + string.digits + string.punctuation + " "
for length in range(1, 33):
    for alphabet in (string.ascii_lowercase, string.digits, printable):
        passwords.append("".join(rng.choice(alphabet) for _ in range(length)))

for _ in range(180):
    words = rng.sample(WORDS, rng.randint(1, 4))
    separator = rng.choice(["", "-", " ", ".", "_"])
    password = separator.join(words)
    if rng.random() < 0.5:
        password = password.capitalize()
    if rng.random() < 0.5:
        password += str(rng.randint(0, 2030))
    if rng.random() < 0.3:
        password = password.translate(str.maketrans("aeios", "43105"))
    if rng.random() < 0.3:
        password += rng.choice("!?$#")
    passwords.append(password)

passwords += rng.sample(WORDS, 20)

scored = [[p, int(zxcvbn(p).score) if p else 0] for p in dict.fromkeys(passwords)]
target = pathlib.Path(__file__).with_name("strength_scores.json")
lines = ",\n".join(json.dumps(case, ensure_ascii=False) for case in scored)
target.write_text(f"[\n{lines}\n]\n", encoding="utf-8")
print(len(scored), "passwords written")
