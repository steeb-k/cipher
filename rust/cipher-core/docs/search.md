# Search and ordering

`Safe::search` and `Safe::list_group` (`src/search.rs`). Groups come before
entries in every order. The orders are those of the `sort-order` setting:
title A to Z, Z to A, oldest first (the default), newest first. Rows that
compare equal stay in the order of the file.

Search covers every group and entry below the root group: names and notes, and
for entries also URL, user name and tags. Text is compared in lower case. An
empty query matches everything. The recycle bin is searched, as in Python,
unless `include_recycled` is off.

`Safe::recycled_ids` lists what is in the recycle bin.

## Deliberate differences from Python

- Z to A is descending. Python's sorter for it is the ascending one (the menu
  does not offer it).
- Titles are ordered by their letters without case and accents, then with
  them. GTK orders by the locale's collation, so the two can differ for some
  languages and for punctuation.
