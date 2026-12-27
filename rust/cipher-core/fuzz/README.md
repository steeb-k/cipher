# Fuzzing `cipher-core`

Needs a nightly toolchain and `cargo install cargo-fuzz --locked`. From
`rust/cipher-core`:

    cargo +nightly fuzz run file fuzz/corpus/file SEEDS
    cargo +nightly fuzz run payload fuzz/corpus/payload -- -dict=fuzz/xml.dict -max_len=40000
    cargo +nightly fuzz run edits fuzz/corpus/edits -- -dict=fuzz/xml.dict -max_len=40000
    cargo +nightly fuzz run session fuzz/corpus/session -- -max_len=120
    cargo +nightly fuzz run browser fuzz/corpus/browser -- -timeout=20
    cargo +nightly fuzz run icon fuzz/corpus/icon -- -max_len=20000

- `file` takes whole files. It puts the header hash of KDBX 4 right first, so
  that changed KDF parameters are looked at. Use small safes as seeds.
- `payload` takes what is inside the encryption and makes a file with right
  hashes and HMACs around it. The first byte says what kind (bit 0: KDBX 3.1,
  1: ChaCha20, 2: gzip, 3: the input is the gzip data itself, 4: the input has
  the block stream or padding in it); the rest is the KDBX 4 inner header, if
  any, and the XML. What opens has to be saved and be the same afterwards.
- `edits` opens such a file twice, applies random edits to the two copies, merges
  them now and then, and checks that nothing panics, that both can be written
  and pass `verify_written`, and that merging again changes nothing. After the
  kind comes the number of operations (modulo 32), then four bytes for each,
  then the payload. Inputs for `payload` become seeds by putting those in.
- `session` drives two sessions on one storage in memory, which fails, is
  written, damaged and emptied by others, as every two bytes say. After each step
  every password that was said to be saved or set aside has to be in the file,
  in a copy or in a session. `tests/session_faults.rs` runs the same model with
  random bytes.
- `browser` talks to `Connection::handle` as two clients, one paired and one that
  knows everything but the key: raw messages, sealed requests with any fields,
  saves that fail, locking. No panic, no password for the second client, nothing
  left in the safe of a request that was answered with an error.
- `icon` takes a page and an image from a site. Use small images of every kind
  as seeds.
