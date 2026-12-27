# Favicons

`fetch_icon(entry_url, fetcher)` asks the site itself for its page at
`https://host/`, takes the icons declared in `<head>`, largest first, then
`/favicon.ico`, and returns the first that is an image, as a PNG no larger than
128 pixels. Store it with
`Safe::set_custom_icon(entry, &png, icon_name(url).as_deref())`.

The requests are made by an `IconFetcher`. It should follow redirects, stop at
the given limit, use a time limit (Python: 10 s) and may send a browser-like
user agent (Python: `Mozilla/5.0 (X11; Linux x86_64) Cipher`). What a page names
as its icon can be any `http` or `https` address, so the fetcher has to refuse
those that a site has no business sending us to; `cipher-gtk/src/net.rs` says
which.

PNG, ICO, GIF, JPEG, BMP and WebP are decoded. Images over 4096 pixels on a
side, or over 2 MiB, are refused.

## Deliberate differences from Python

- **SVG icons are not used.** GdkPixbuf renders them; there is no small
  renderer to take along. The next candidate is tried, which most often is
  `/favicon.ico`. A site whose only icon is an SVG gets none.
- A port in an `https` or scheme-less entry URL is kept. Python asks port 443.
- Only `http` and `https` entry URLs are asked about.
- An `http` entry URL of the local network (`localhost`, `.local`, private and
  link-local addresses) is asked over `http`, since such devices seldom speak
  TLS. Every other one is asked over `https`.
- At most 16 declared icons are tried.
