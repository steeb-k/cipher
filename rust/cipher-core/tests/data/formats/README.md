# One safe for each version, cipher and key derivation

Read by `tests/roundtrip.rs`. Each directory has a `manifest.toml` with the
passwords and key files. All of it is test data with made-up contents.

| Directory | Origin | License |
|---|---|---|
| `keepass-rs/` | `tests/resources` of [keepass-rs](https://github.com/sseemayer/keepass-rs) | MIT, below |
| `pykeepass/` | `tests` of [pykeepass](https://github.com/libkeepass/pykeepass) | GPL-3.0 |
| `lab/` | Made for this project's feasibility trial with Cipher, KeePassDX, Keepass2Android and KeePassXC; the `synthetic-` files were edited with pykeepass to hold content no client writes | GPL-3.0-only |

## keepass-rs license

```
MIT License

Copyright (c) 2019 Stefan Seemayer

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
