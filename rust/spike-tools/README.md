# spike-tools

Measuring tools for the Rust rewrite's feasibility trial.

## kdbx-roundtrip

Opens each KDBX file through `cipher-core`, writes it back, opens the result,
and reports how the decrypted XML, the attachments and the header differ. The
input files are never written to.

```sh
cd rust
cargo run --release -p spike-tools -- DIR_OR_FILE... \
    --manifest manifest.toml --out REPORT_DIR
```

A directory contributes its `*.kdbx` files (not those in subdirectories). Each
input gets `REPORT_DIR/<parent>__<name>.txt` and `.json`. The exit status is 0
if every file opened, saved and reopened (whatever was lost), 1 if any failed
and 2 for bad usage.

Options:

- `--redact`: leave names and values out of the reports.
- `--rotate-seed`: save with a new KDF seed. By default it is kept, and a
  change to it is reported.
- `--dump-xml`: also write `.before.xml` and `.after.xml`. **These hold every
  password in plain text.** Use on lab data only.
- `--keep-rewritten`: also write the rewritten safe as `.rewritten.kdbx`, to
  open with other programs.
- `--diff BEFORE AFTER`: compare two files, either `.kdbx` (unlocked as the
  manifest says) or decrypted XML from `--dump-xml`. In XML files, attachment
  reference numbers are not resolved if the attachments were stored outside
  the XML (KDBX 4).

### Manifest

TOML, or JSON if the name ends in `.json`. Files are looked up by the path as
given, then by file name. Key file paths are relative to the manifest.

```toml
default_password = "..."
# default_key_file = "safe.keyx"

[files."other.kdbx"]
password = "..."
key_file = "other.keyx"
# no_password = true   # unlock with the key file alone
# no_key_file = true   # ignore default_key_file
```

Without a password there, the environment variable `SAFE_PASSWORD` is used.

### Reading a report

Findings are grouped by kind and by the path of element names, with a count and
a few examples; the JSON report has every one. Protected values and passwords
are compared as plain text but shown only as a length. Other values, including
entry titles and custom fields that are not protected, are shown unless
`--redact` is given.

Not counted as differences: whitespace between elements, comments, attribute
order, the order of differently named elements, `Protected="False"`, the text
and base64 forms of the same instant, and attachment reference numbers (content
is compared by hash). The master seed, IV and inner stream key are not shown,
since every save draws them anew. (`cipher-core`'s own tests are stricter and
ask for an identical tree.)

`REORDERED` covers entries, groups, history and autotype associations, where
order matters, and also custom fields, attachments, custom data, icons and
deletion records, where it mostly does not.

The container is read by `cipher_core::kdbx`. The XML that is compared is the
one stored in the file, parsed and unprotected by the tool itself, so the
measurement does not depend on the tree that `cipher-core` keeps and writes.
For an independent reading of the container too, run
`cipher-core/tests/cross_check.py`, which asks pykeepass and KeePassXC.

Run the tests with `cargo test -p spike-tools`.
