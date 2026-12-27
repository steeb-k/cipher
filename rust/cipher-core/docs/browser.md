# Browser integration

`cipher_core::browser` speaks the KeePassXC-Browser protocol as Cipher Bridge
does. It does not care how messages travel.

```text
Integration::new(Config)      browser integration switched on
  .connect() -> Connection    one per client connection
    .handle(host, bytes)      one JSON message in, the reply out (async);
                              None: close the connection
    .signal(Signal)           database-locked, -unlocked, icon-color
    .on_close(closer)         how to cut this client off
  .turn_off()                 cuts off every client
```

The application implements `BrowserHost`: reading the safe, changing and saving
it (`Session::edit_and_save`), the question whether to pair a browser (async),
the unlock prompt, locking, the icon color, the generator settings, favicon
fetching and the clock.

A change that is answered with an error is not in the safe, in memory either.
`change_safe` has to see to that when saving fails, and `edit_and_save` does. The
exception is a file that was replaced but could not be read back: the browser is
told of a failure, and the change stays, as it may be in the file.

`handle` is `start` and, for a pairing, `finish`. A transport that has to keep
answering while the user is being asked calls the two itself: `start` never
waits, and hands back a `PendingPairing`; dropping it withdraws the question.

`handle` borrows its host until the reply is there, also while the user is being
asked, so every connection needs a host of its own that shares the application's
state and holds no lock or `RefCell` borrow across the question. Saving happens
inside `change_safe` and derives the key again, which can take a second. In an
application with a main loop the session therefore belongs on a thread of its
own, with the connections, and only the question and the prompts go to the main
loop. The future of `handle` need not be `Send`; `Connection` is.

`turn_off` may be called from any thread. Once it has returned no request changes
the safe, but one that already did may still be saving.

The transport keeps what Python has: a Unix socket at the paths
`tools/cipher-proxy` tries, directory mode 0700 and socket mode 0600, JSON
objects back to back (`SocketFramer`), and native messaging between browser and
proxy (`NativeFramer`, `native_frame`). The socket server itself belongs to the
application, and so does registering the native messaging host. It should give
up on a client that does not read its replies, and close the connection when a
framer reports an error.

## Messages

`change-public-keys`, `get-databasehash`, `associate`, `test-associate`,
`get-logins`, `set-login`, `get-totp`, `get-database-groups`,
`create-new-group`, `generate-password`, `lock-database` and the `triggerUnlock`
flag. Anything else, such as auto-type and passkeys, is answered with error 12.

`version` is `2.7.0`, the protocol level: the extension turns features on by it
alone, and shows it as Cipher's version. The handshake also carries
`cipherVersion`, `protocolVersion`, `features` and `iconColor`, and
`get-databasehash` carries `cipherVersion`. The current extension ignores all
but `iconColor`, so it keeps showing 2.7.0 until it reads `cipherVersion`.

Errors are `{action, error, errorCode}`, the code a string.

## Encryption

NaCl's `crypto_box`, from the crate of that name, checked against PyNaCl's
output. A public key of small order is refused, as libsodium refuses it. Every
key exchange makes new keys. Nonces are not remembered: a message can be
repeated on the connection it was sealed for, by the client that sealed it.

## Pairings

In `Meta/CustomData`, key `Cipher_Browser_<name>`, value the browser's base64
identification key. The database hash is the SHA-256 of the root group's UUID
in lowercase hex. Both are as Python has them, so existing pairings keep
working. `Safe::browser_pairings`, `add_browser_pairing` and
`revoke_browser_pairing` list, add and revoke.

Revoking empties the value and stamps the item with `LastModificationTime`
rather than removing it, because merging cannot remove items: the newer, empty
item wins over the other copy's. Python and pykeepass read an empty value as no
pairing. The Python application does not merge these items at all: if it has
unsaved changes and an older copy open, it writes the pairing back into the
file. A session here that still knows of the revocation puts that right with the
next merge; otherwise the pairing has to be revoked again.

If two devices that are not in touch each pair a browser under one name, the
pairing made later stays. The other browser is told that its association failed
and has to be paired again, which then gives it a name with ` (2)`. Keeping both
would also bring back a revoked pairing whose name was given to another browser.

A client has to have shown its key on this connection (`associate` or
`test-associate`) before `set-login`, `get-totp`, the group requests and
`generate-password`, and the safe that is open has to still hold that pairing.
Only one pairing is asked about at a time; meanwhile others are refused.

## Which entries a page is offered

The entry's URL and every attribute whose name starts with `KP2A_URL` count.

- **Host:** the same, or the page's host is a subdomain of the entry's. Not for
  addresses, and not below a public suffix such as `com`, `co.uk` or `github.io`
  (the list is that of the `psl` crate): those match only themselves. An entry
  for `www.example.com` is also offered on `example.com`, but not on its other
  subdomains.
- **Scheme:** an `https` entry only on `https`. An `http` entry on `http` and
  `https`. An entry without a scheme on `https`, and on `http` only for local
  names and addresses (loopback, private and link-local addresses, single
  labels, `.localhost`, `.local`, `.lan`, `.internal`, `.home.arpa`) or if it
  says port 80. An entry with another scheme only on that scheme.
- **Port:** an entry that names a port only on that port. One that names none,
  or its scheme's usual one, on every port.

Compared with others, `yes` for offered:

| Entry | Page | Python | KeePassXC 2.7.12 | Here |
| --- | --- | --- | --- | --- |
| `https://example.com` | `https://a.example.com` | yes | yes | yes |
| `https://example.com` | `http://example.com` | yes | no | no |
| `http://example.com` | `https://example.com` | yes | no | yes |
| `example.com` | `https://example.com` | yes | yes | yes |
| `example.com` | `http://example.com` | yes | no | no |
| `example.com` | `https://example.com:8443` | yes | yes | yes |
| `https://example.com:8443` | `https://example.com` | yes | no | no |
| `https://example.com:443` | `https://example.com` | yes | no | yes |
| `https://www.example.com` | `https://example.com` | no | no | yes |
| `https://co.uk` | `https://bbc.co.uk` | yes | no | no |
| `https://github.io` | `https://x.github.io` | yes | no | no |
| `192.168.1.1` | `http://192.168.1.1` | yes | no | yes |
| `localhost` | `http://localhost:3000` | yes | no | yes |
| `localhost:3000` | `http://localhost:8080` | yes | no | no |
| `1.1` | `http://192.168.1.1` | yes | no | no |
| `https://bücher.example` | `https://xn--bcher-kva.example` | no | yes | yes |
| `https://example.com` | `https://example.com.` | no | no | yes |

KeePassXC's column is its own matching code with its default settings. Its
wildcards and quoted exact addresses in further URLs are not read.

## Deliberate differences from Python

- Switching integration off ends connected clients too (`turn_off`,
  `on_close`).
- Error codes are strings, so the code 0 does not leave the extension waiting.
  Specific codes are used where Python sent 0: empty password 6, missing entry
  or no usable one-time password 18.
- A save that fails is answered with an error, not with success.
- Entries in the recycle bin are not offered, filled, or given a one-time
  password, and the bin is not listed as a group, saved into or created into.
- An update saves the old version to history first, if anything changes.
- A second pairing under a name takes the name with ` (2)`; the dialog is given
  a free name to suggest, and the host is told what was stored.
- Pairings can be listed and revoked, and a revoked one stops working at once.
- Scheme and port are compared, public suffixes known, and further URLs read
  (above).
- A login, password or URL with a field reference in it is not stored (code 6).
  The page chooses what is in its form, and references are resolved in what is
  sent: a page that had `{REF:P@T:Bank}` saved as its password would be given the
  bank's the next time.
- Field references are resolved in what is sent. An update that sends back the
  same text leaves the reference in place.
- Saving a new login never fails over the characters in its name. pykeepass
  refuses a user name with `"` in it, and a second entry with the same title
  and user name in a group. Here the second is made; only the very same login
  (title, user name, password and URL) is not stored twice.
- One question about a pairing at a time.
- `get-totp` for an HOTP entry is an error rather than a code.
- The group tree is listed to a depth of 60, and a path of more than 32 new
  levels is refused.
- At most 32 key exchanges are remembered on one connection.
- The application's socket server serves 32 clients and drops one that has not
  completed a key exchange within 60 seconds of connecting, so that idle
  connections cannot keep browsers out. `Connection::has_exchanged_keys` says
  which is which.
- The handshake has the fields named above.
