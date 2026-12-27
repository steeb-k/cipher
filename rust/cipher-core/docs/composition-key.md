# How Cipher turns its key providers into a KeePass key

Taken from the Python application (`gsecrets/provider/`, `database_manager.py`,
`unlock_database.py`) and pykeepass 4.1.1.post1 as shipped in the Flatpak. This
is Cipher's own scheme. It is **not** KeePassXC's challenge-response scheme.

## The composition key

`Providers.generate_composite_key_async` concatenates the raw bytes of every
provider that is in use, with no separator, length prefix, or hashing:

    composition key = keyfile bytes || smart card signature || YubiKey response

The order is that of `KEY_PROVIDERS`: `FileProvider`, `Pkcs11Provider`,
`YubiKeyProvider`. If the result is empty, there is no composition key (`None`).

| Provider | Bytes | Details |
|---|---|---|
| Key file | The whole file, unmodified | "Generate Keyfile" writes 128 random-looking bytes (16 nonce, 16 tag, 96 ciphertext). |
| Smart card (PKCS#11) | The RSA signature, raw (the length of the modulus) | Mechanism `CKM_SHA1_RSA_PKCS` over the ASCII string below, with the private key whose `CKA_LABEL` is selected, on the first slot with a token. |
| YubiKey | 20 bytes of HMAC-SHA1 | See below. |

The signed string (the one used by KeePass-Smart-Certificate-Key-Provider):

    Data text for KeePass Password Safe Plugin - {F3EF424C-7517-4D58-A3FB-C1FB458FDDB6}!

### YubiKey

The challenge is the safe's KDF seed, read from the unencrypted header before
unlocking (`DatabaseManager.salt_from_path`, `PyKeePass.database_salt`): item `S`
of the KDF parameters in KDBX 4, the transform seed in KDBX 3.1.
`cipher_core::kdf_seed` returns the same value.

`python-yubico`'s `challenge_response` is called with its defaults
(`mode='HMAC'`, `variable=True`) and the chosen slot. It pads the 32-byte seed to
64 bytes before sending it: with `0x00`, or with `0xFF` if the seed's last byte is
`0x00`. A Rust implementation has to send exactly those 64 bytes in HMAC mode, or
a slot configured for fixed-length challenges answers differently.

A provider that is selected but not found (YubiKey unplugged, no certificate) is
left out without an error in Python. The Rust application reports it instead.

## From composition key to database key

The composition key is passed to pykeepass as the key file
(`io.BytesIO(composition_key)`, or no key file when it is `None`). pykeepass
`compute_key_composite` reduces the **whole concatenation** to one element:

1. If lxml parses the bytes as XML and `Meta/Version` has text (the root element's
   name is not checked):
   - starting with `1.0`: base64 decode of `Key/Data` (any length);
   - starting with `2.0`: hex decode of `Key/Data`, checked against its `Hash`
     attribute (first four bytes of SHA-256); a bad or missing hash is an error;
   - anything else, or a missing `Key/Data` element: fall through.
2. Exactly 32 bytes: used as they are.
3. Exactly 64 hexadecimal characters, either case: decoded.
4. Otherwise: SHA-256 of the bytes.

The database composite key is `SHA-256(SHA-256(password) || element)`.

The application passes the password field's text, so an empty field is `""` and
contributes `SHA-256("")`. That differs from "no password" as KeePass defines it
for key-only safes.

## Why `cipher-core` reads key files itself

`src/key_file.rs` applies pykeepass's rules. The `keepass` crate's own differ:
with an XML key file followed by hardware bytes, it ignores everything after
`</KeyFile>`, so safes made that way would not open. It also accepts XML with no
version, unknown versions, truncated XML and bad version 2.0 hashes, where
pykeepass hashes the file or fails.

Remaining differences from pykeepass, none of which a real key file or provider
produces:

- XML in UTF-32 or a multi-byte legacy encoding: read by lxml, hashed here.
- XML that libxml2 refuses and `roxmltree` reads, so that lxml hashes it and
  `cipher-core` does not: names starting with a colon, namespace addresses that
  are not valid URIs, references to characters that do not exist, a second byte
  order mark, and names over 50,000 or text over 10,000,000 characters.
- The reverse: `xmlns=""`, and processing instructions with a name that starts
  with `xml`, such as `<?xml1.0 ?>`.
- XML with more than 300 nodes is refused with an error, which keeps hostile
  nesting from overflowing the stack.

## Saving with a YubiKey

The response is computed from the KDF seed at unlock and reused for saves, so a
save must keep the seed, as pykeepass does; otherwise the next unlock asks the
YubiKey a different question and the user is locked out. `Credentials` records
that a response is part of the key (`KeySource::ChallengeResponse`), and
`Safe::serialize` then refuses `KdfSeed::Rotate`. See `storage.md`.

`keepass-0.18.11-compat.patch` in this directory is from the feasibility trial,
when `cipher-core` was built on the `keepass` crate. Nothing uses it now.
