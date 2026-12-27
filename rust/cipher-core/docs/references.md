# Field references

`{REF:x@y:z}`, as [KeePass documents them](https://keepass.info/help/base/fieldrefs.html):
`x` is the field that is wanted and `y` the one to search, among `T` (title),
`U` (user name), `P` (password), `A` (URL), `N` (notes) and `I` (UUID); `y` may
also be `O`, any other field. The letters and `REF` may be in either case.

`z` is a UUID in hexadecimal, or text. The first entry whose field is exactly
that text is taken, as in KeePassXC; if there is none, the first whose field has
the text somewhere in it, whatever the case, as in KeePass.

`Safe::dereference` replaces them, also in what they lead to. It gives `None`
for a reference to nothing, a circle (12 levels), more than 1000 references or
more than 1 MiB of text. `Safe::resolve` and `Safe::resolved_field` give the text
as written in that case. KeePass's other placeholders, such as `{TITLE}` and
`{S:name}`, stay as they are written.

Whatever stores text that others chose has to keep references out of it, or it
gives them a way to another entry's password. The browser handler does.

## Deliberate differences from Python

The Python application writes references but never resolves one. Here they are
resolved for what the browser is sent and compares, for the URLs that are
matched, for one-time passwords and in the password audit. The list and the
search show and look at the text as written, as Python does.
