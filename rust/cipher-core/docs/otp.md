# One-time passwords

`Otp` (`src/code.rs`) reads an entry's `otp` field and computes codes. The
clock is a parameter: `code(unix_seconds)` and `remaining(unix_seconds)`.

The field is an `otpauth://` URI (in either case) or a bare base32 secret, with
or without spaces and dashes. Read from a URI: `secret` (the first), `issuer`,
`algorithm` (SHA1, SHA256, SHA512, also as `HMAC-SHA-256`), `digits` (1 to 10, as
KeePassXC allows), `period`, `counter` and `encoder=steam` (five characters in
Steam's alphabet). TOTP follows RFC 6238, HOTP RFC 4226. An HOTP gives the code
at its stored counter; nothing moves the counter on.

An entry without an `otp` field may have the attributes of other programs, which
are read and never written:

- `TOTP Seed` and `TOTP Settings` (`30;6`, `30;S` for Steam), as older KeePassXC
  and KeeTrayTOTP have them;
- `TimeOtp-Secret`, `-Secret-Hex`, `-Secret-Base32` or `-Secret-Base64`, with
  `TimeOtp-Length`, `-Period` and `-Algorithm`, as KeePass 2 has them.

KeeOTP's `key=...&step=30&size=6` in the `otp` field is read as well. KeePassXC
looks at `TOTP Settings` first; here the `otp` field comes first, since that is
where Cipher stores a secret that is entered. KeePass's `HmacOtp-*` is not read:
its counter would have to be moved on in the safe with every code.

`Safe::one_time_password` and `Safe::otp_code` resolve field references.
`Safe::set_otp_secret` and `EntryRef::otp_secret` know only the `otp` field.

Writing: `Safe::set_otp_secret` changes only the secret of an existing URI.
`Otp::to_uri` writes a whole URI, with the parameters in the order pyotp writes
them and the defaults left out.

## Deliberate differences from Python

- An HOTP has a code. In Python an `otpauth://hotp/` entry raises
  `AttributeError` wherever its code is wanted: the application closes when a
  list with such an entry is shown, and a browser request that matches it gets no
  logins at all.
- The other programs' attributes above are read.
- A URI is split before it is percent-decoded. pyotp decodes it first, so an
  escaped `&`, `?` or `:` in a title breaks it.
- An unknown parameter is ignored, and an `issuer` that differs from the one in
  the label wins. pyotp refuses the entry in both cases.
- The issuer and account of a URI are kept when it is written again.
- A secret stored for an entry titled `AT&T`, `Why?`, `C# Corner` or `x+y` is
  read. pyotp writes such an address and then rejects it, so the Python
  application loses the code once the safe is opened again.
