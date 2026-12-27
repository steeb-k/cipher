# Password audit

`Safe::audit` lists weak passwords (zxcvbn score 0 is insecure, 1 is weak),
groups of entries that share a password and the number of passwords used once.
The scores come from the `zxcvbn` crate, which the Python application's library
wraps.

`Safe::breach_check` takes the SHA-1 of every password and `BreachCheck::run`
asks a `BreachSource` for the range of each five-digit prefix, once per prefix.
The source does `GET BREACH_RANGE_URL + prefix`; this crate makes no requests.
Nothing else about a password is given to the source. With the header
`Add-Padding: true` the size of the answer says nothing either; the padding is
read as it should be. Of two lines for one password the larger count holds.
An answer that is not a range, or a failed request, is an error for the whole
check. The application's source is in `cipher-gtk/src/net.rs`; it also treats an
empty or overlong answer as a failure.

`generate_password` (`src/generate.rs`) is the random password generator with
the application's settings. The passphrase generator is not ported.

## Deliberate differences from Python

- The recycle bin is left out, unless `include_recycled` is on.
- A password that is a field reference is judged by what it stands for, and
  does not count as reuse.
- A failed request is reported. In Python it closes the application.
