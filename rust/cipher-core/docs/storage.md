# How `cipher-core` stores a safe

A password manager must not lose what it does not understand. `cipher-core`
therefore does what pykeepass does: it keeps the whole XML tree and the original
header, and changes only what has to change.

## Layers

| Module | Holds |
|---|---|
| `kdbx` | The encrypted container, KDBX 3.1 and 4.x: header fields, key derivation, outer cipher, compression, block stream, KDBX 4 inner header. |
| `xml` | The document as an ordered tree of elements, attributes, text, CDATA and comments. |
| `Safe` | Both together, with the credentials. |

## What a save changes

- A new master seed, encryption IV and inner stream key, and in KDBX 3.1 new
  stream start bytes.
- The KDF seed only with `KdfSeed::Rotate`. `KdfSeed::Keep` keeps it, and no
  key derivation is run. When a YubiKey response is part of the key
  (`KeySource::ChallengeResponse`), `Rotate` is an error.
- `Meta/HeaderHash`, if the safe has one, in every version. KeePassDX writes it
  into KDBX 4 safes too, and it and KeePass refuse a safe in which it is wrong.

Version, cipher, KDF and its parameters, compression, and header and KDF fields
that are unknown here are written back as read. There is no upgrade of the
format.

Before a file is returned, its XML is read again and compared with the tree.
`Error::Unwritable` means that they differ, for example because an edit put plain
text into an element marked as protected; there is no file then.

## Protected values

Every element with `Protected="True"` uses the key stream, whatever its name and
wherever it is, in document order. This is the rule of KeePass. KeePassXC and
KeePassDX follow it for every element they know. pykeepass does so only for
elements named `Value`, and therefore cannot read the passwords of a KDBX 3.1
safe with a protected attachment (`Meta/Binaries/Binary`).

| Case | Here | Others |
|---|---|---|
| Empty | Uses nothing | The same |
| `Protected="true"` | Protected | KeePassXC, KeePassDX: the same. KeePass, pykeepass: not protected. Nobody writes it. |
| Unused bits set in the last base64 character | Decrypted | The same |
| Base64 without its padding | Decrypted | KeePassXC, KeePassDX: the same. KeePass refuses the file. pykeepass leaves it and uses nothing. |
| Not base64 | Left alone, uses nothing | pykeepass mostly the same. KeePass refuses the file. |

If a safe follows other rules, everything after the first difference is noise.
`Safe::unreadable_strings` counts what shows it. Do not save such a safe.

## The same tree, not the same bytes

The tree after a save and a read is equal to the tree before. The bytes of the
XML can differ where XML says it does not matter: the quotes around attributes,
which characters are written as references, line ends (normalized when read, as
every XML reader does) and `<a></a>` written as `<a/>`. The gzip data and the
block boundaries differ too.

## Limits

A safe is refused, with an error, if

- its XML is not well formed, is not UTF-8, holds a NUL character, uses an
  entity defined in a DTD, or nests elements more than 1024 deep;
- it asks for more than `kdbx::Limits` allows: by default 1 GiB of payload,
  4 GiB of Argon2 memory, 256 GiB of Argon2 memory times iterations (some
  minutes), 2^20 Argon2 iterations times lanes, 512 lanes and 2^30 AES-KDF rounds
  (about a minute);
- it uses the ARC4 inner stream of early KeePass 2, or an unknown cipher, KDF
  or compression.

A KDBX 3.1 safe with a wrong `Meta/HeaderHash` is refused, as by KeePass,
KeePassXC and KeePassDX, but not pykeepass. Nothing else protects that header: a
changed inner stream key would turn all protected values into noise unnoticed. In
KDBX 4 the header has an HMAC, so a wrong one is only put right when saving.

## Secrets in memory

Composite and derived keys, protected values, decrypted payloads, passwords and
key bytes in `Credentials` are wiped when dropped, where they are held in one
place. Copies made while parsing, encoding and compressing are not all wiped,
and unprotected values in the tree are ordinary strings. `Debug` output shows no
content.

## Checking it

- `tests/roundtrip.rs`: cipher-core compared with itself.
- `tests/verify_independently.py`: the files it wrote, taken apart in Python and
  read with pykeepass.
- `tests/cross_check.py`: the same files in pykeepass and KeePassXC.
- `fuzz/`: damaged files and damaged payloads.

## Editing and merging

Both work on the tree (`xml::Element`), so they keep what they do not touch.
See [model.md](model.md) and [merge.md](merge.md).
