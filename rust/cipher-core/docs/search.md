# Search and ordering

`Safe::search` and `Safe::list_group` (`src/search.rs`). Groups come before
entries in every order. The orders are those of the `sort-order` setting:
title A to Z, Z to A, oldest first (the default), newest first. Rows that
compare equal stay in the order of the file.

Search covers every group and entry below the root group: names and notes, and
for entries also URL, user name and tags. Text is compared in lower case. An
empty query matches everything.

The recycle bin, and what is in it at any depth, is left out unless
`include_recycled` is on. `Safe::search_with_deleted` returns both, apart, so
that a front end can say how many deleted items match and show them when asked.
The bin itself is in neither list. It is the group that the safe names, whatever
it is called and also if the safe says that its recycle bin is off, because
deleting moves things there all the same. The root group is never taken for it.

`Safe::recycled_ids` lists what is in the recycle bin.

## Deliberate differences from Python

- A search leaves out the recycle bin. Python always searches it.
- Z to A is descending. Python's sorter for it is the ascending one (the menu
  does not offer it).
- Titles are ordered by their letters without case and accents, then with
  them. GTK orders by the locale's collation, so the two can differ for some
  languages and for punctuation.
