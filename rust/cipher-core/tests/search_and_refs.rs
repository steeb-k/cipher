// SPDX-License-Identifier: GPL-3.0-only

mod features_support;

use cipher_core::xml::{Element, Node};
use cipher_core::{ListItem, Safe, SearchOptions, SortOrder, Time, TimeField, Trashed, Uuid};
use features_support::{entry, new_safe, root};

fn names(safe: &Safe, items: &[ListItem]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            ListItem::Group(id) => format!("[{}]", safe.group(*id).unwrap().name()),
            ListItem::Entry(id) => safe.entry(*id).unwrap().title().unwrap().to_string(),
        })
        .collect()
}

/// Titles made in this order, a day apart.
fn dated() -> (Safe, Uuid) {
    let mut safe = new_safe();
    let top = root(&safe);
    let group = safe.add_group(top, "work", None, "the Office").unwrap();
    let other = safe.add_group(top, "Archive", None, "").unwrap();
    let mut made = vec![group, other];
    for title in ["delta", "Éclair", "alpha", "echo"] {
        made.push(entry(&mut safe, top, title, "", ""));
    }
    for (day, id) in made.into_iter().enumerate() {
        let time = Time::from_unix(1_700_000_000 + day as i64 * 86_400);
        safe.set_time(id, TimeField::Created, time).unwrap();
    }
    (safe, group)
}

#[test]
fn groups_come_first_in_every_order() {
    let (safe, _) = dated();
    let top = root(&safe);
    let list = |order| names(&safe, &safe.list_group(top, order));
    assert_eq!(
        list(SortOrder::TitleAscending),
        ["[Archive]", "[work]", "alpha", "delta", "echo", "Éclair"]
    );
    assert_eq!(
        list(SortOrder::TitleDescending),
        ["[work]", "[Archive]", "Éclair", "echo", "delta", "alpha"]
    );
    assert_eq!(
        list(SortOrder::OldestFirst),
        ["[work]", "[Archive]", "delta", "Éclair", "alpha", "echo"]
    );
    assert_eq!(
        list(SortOrder::NewestFirst),
        ["[Archive]", "[work]", "echo", "alpha", "Éclair", "delta"]
    );
    assert_eq!(SortOrder::default(), SortOrder::OldestFirst);
    // The numbers in the setting's schema.
    assert_eq!(
        [0, 1, 2, 3, 4, -1].map(SortOrder::from_setting),
        [
            Some(SortOrder::TitleAscending),
            Some(SortOrder::TitleDescending),
            Some(SortOrder::OldestFirst),
            Some(SortOrder::NewestFirst),
            None,
            None,
        ]
    );
}

#[test]
fn search_looks_where_the_application_looks() {
    let mut safe = new_safe();
    let top = root(&safe);
    let group = safe
        .add_group(top, "Cloud", None, "shared ACCOUNTS")
        .unwrap();
    let id = entry(
        &mut safe,
        group,
        "Mail",
        "Grüße",
        "https://mail.example.org",
    );
    safe.set_notes(id, "Recovery codes inside").unwrap();
    safe.set_tags(id, &["Personal".into()]).unwrap();
    safe.set_attribute(id, "PIN", "hidden-attribute", true)
        .unwrap();
    let find = |query: &str| {
        names(
            &safe,
            &safe.search(query, SortOrder::OldestFirst, SearchOptions::default()),
        )
    };
    for query in [
        "mail",
        "MAIL",
        "grüße",
        "GRÜ",
        "example.org",
        "codes",
        "person",
    ] {
        assert_eq!(find(query), ["Mail"], "{query}");
    }
    assert_eq!(find("accounts"), ["[Cloud]"]);
    // Neither the password nor the user's own attributes, nor the root group.
    for query in ["secret", "hidden-attribute", "PIN"] {
        assert!(find(query).is_empty(), "{query}");
    }
    assert_eq!(find(""), ["[Cloud]", "Mail"]);
}

#[test]
fn the_recycle_bin_can_be_left_out_of_a_search() {
    let mut safe = new_safe();
    let top = root(&safe);
    let id = entry(&mut safe, top, "old thing", "", "");
    safe.trash(id).unwrap();
    let find = |include_recycled| {
        safe.search(
            "old thing",
            SortOrder::OldestFirst,
            SearchOptions { include_recycled },
        )
    };
    assert_eq!(find(true), [ListItem::Entry(id)]);
    assert!(find(false).is_empty());
    let default = safe.search(
        "old thing",
        SortOrder::OldestFirst,
        SearchOptions::default(),
    );
    assert!(default.is_empty());
}

fn set_meta(safe: &mut Safe, key: &str, value: &str) {
    let meta = safe.document_mut().root.child_mut("Meta").unwrap();
    if meta.child(key).is_none() {
        meta.children.push(Node::Element(Element::new(key)));
    }
    meta.child_mut(key).unwrap().set_text(value);
}

/// Which group is the bin is what the safe says, not a name or a flag.
#[test]
fn the_recycle_bin_is_the_group_that_the_safe_names() {
    let mut safe = new_safe();
    let top = root(&safe);
    let other = safe.add_group(top, "Recycle Bin", None, "").unwrap();
    let kept = entry(&mut safe, other, "thing kept", "", "");
    let gone = entry(&mut safe, top, "thing gone", "", "");
    safe.trash(gone).unwrap();
    let bin = safe.recycle_bin().unwrap();
    assert_ne!(bin, other);
    safe.set_name(bin, "Old things").unwrap();
    let search = |safe: &Safe| safe.search_with_deleted("thing", SortOrder::OldestFirst);
    let apart = |safe: &Safe| {
        let results = search(safe);
        assert_eq!(results.found, [ListItem::Entry(kept)]);
        // The bin matches too, and is not a result.
        assert_eq!(results.deleted, [ListItem::Entry(gone)]);
    };
    apart(&safe);
    // Switched off, it still holds what was deleted before.
    set_meta(&mut safe, "RecycleBinEnabled", "False");
    apart(&safe);
    // One that is not there, none, or the root group: nothing is deleted.
    let missing = Uuid([7; 16]).encode();
    let none = Uuid::NIL.encode();
    for id in [missing, none, String::new(), "?".into(), top.encode()] {
        set_meta(&mut safe, "RecycleBinUUID", &id);
        assert_eq!(safe.recycle_bin(), None, "{id}");
        assert!(safe.recycled_ids().is_empty());
        let results = search(&safe);
        assert_eq!((results.found.len(), results.deleted.len()), (3, 0), "{id}");
    }
}

/// Otherwise every entry would be in the bin already, and deleted for good.
#[test]
fn deleting_recycles_also_if_the_root_group_is_named_as_the_bin() {
    let mut safe = new_safe();
    let top = root(&safe);
    let id = entry(&mut safe, top, "thing", "", "");
    set_meta(&mut safe, "RecycleBinUUID", &top.encode());
    assert_eq!(safe.trash(id).unwrap(), Trashed::Recycled);
    assert!(safe.entry(id).is_some());
    assert_eq!(safe.parent_of(id), safe.recycle_bin());
}

#[test]
fn deleted_matches_are_kept_apart_at_any_depth() {
    let mut safe = new_safe();
    let top = root(&safe);
    let live = entry(&mut safe, top, "bin live", "", "");
    // With no recycle bin there is nothing to keep apart.
    let all = safe.search_with_deleted("bin", SortOrder::OldestFirst);
    assert_eq!(all.found, [ListItem::Entry(live)]);
    assert!(all.deleted.is_empty());

    let outer = safe.add_group(top, "bin outer", None, "").unwrap();
    let inner = safe.add_group(outer, "bin inner", None, "").unwrap();
    let deep = entry(&mut safe, inner, "bin deep", "", "");
    let shallow = entry(&mut safe, top, "bin shallow", "", "");
    safe.trash(outer).unwrap();
    safe.trash(shallow).unwrap();
    // "bin" is also in the name of the recycle bin, which is in neither list.
    let results = safe.search_with_deleted("bin", SortOrder::OldestFirst);
    assert_eq!(results.found, [ListItem::Entry(live)]);
    let mut deleted = results.deleted.clone();
    deleted.sort_by_key(|item| format!("{item:?}"));
    let mut expected = vec![
        ListItem::Group(outer),
        ListItem::Group(inner),
        ListItem::Entry(deep),
        ListItem::Entry(shallow),
    ];
    expected.sort_by_key(|item| format!("{item:?}"));
    assert_eq!(deleted, expected);
    let default = safe.search("bin", SortOrder::OldestFirst, SearchOptions::default());
    assert_eq!(default, [ListItem::Entry(live)]);
}

#[test]
fn references_are_resolved_and_circles_left_as_written() {
    let mut safe = new_safe();
    let top = root(&safe);
    let source = entry(&mut safe, top, "source", "alice", "https://a.example");
    let reference = Safe::reference(source, 'U');
    let id = entry(&mut safe, top, "user", &reference, "");
    assert_eq!(
        safe.resolved_field(id, "UserName").unwrap().as_str(),
        "alice"
    );
    assert_eq!(
        safe.resolve(&format!("{reference} at {}", Safe::reference(source, 'A')))
            .as_str(),
        "alice at https://a.example"
    );
    // To itself, and in a circle of two.
    let own = Safe::reference(id, 'P');
    safe.set_password(id, &own).unwrap();
    assert_eq!(*safe.resolved_field(id, "Password").unwrap(), own);
    safe.set_password(source, &own).unwrap();
    let there = Safe::reference(source, 'P');
    safe.set_password(id, &there).unwrap();
    assert_eq!(*safe.resolved_field(id, "Password").unwrap(), there);
    // To nothing, and no such field or entry.
    let gone = Safe::reference(Uuid([9; 16]), 'P');
    assert_eq!(*safe.resolve(&gone), gone);
    assert_eq!(safe.resolved_field(id, "Nope").unwrap().as_str(), "");
    assert!(safe.resolved_field(Uuid([9; 16]), "Title").is_none());
}

#[test]
fn references_are_read_as_keepass_documents_them() {
    let mut safe = new_safe();
    let top = root(&safe);
    let bank = entry(&mut safe, top, "My Bank", "alice", "https://bank.example");
    let exact = entry(&mut safe, top, "Bank", "bob", "");
    safe.set_attribute(exact, "Customer", "No. 4711", false)
        .unwrap();
    for (value, expected) in [
        // The letters in any case, and more than sixteen in one value.
        ("{ref:u@t:Bank}".to_owned(), Some("bob".to_owned())),
        (format!("{{REF:u@i:{}}}", bank.hex()), Some("alice".into())),
        ("{REF:U@T:Bank}".repeat(40), Some("bob".repeat(40))),
        // The same text before one it occurs in; the first if there are more.
        ("{REF:U@T:bank}".into(), Some("alice".into())),
        ("{REF:U@A:bank.ex}".into(), Some("alice".into())),
        // `O` is any other field, to search only.
        ("{REF:T@O:4711}".into(), Some("Bank".into())),
        ("{REF:O@T:Bank}".into(), Some("{REF:O@T:Bank}".into())),
        ("{REF:U@T:nobody}".into(), None),
        // Not references.
        (
            "{REF:U@T:}{REF:é@T:x}{REF:".into(),
            Some("{REF:U@T:}{REF:é@T:x}{REF:".into()),
        ),
        ("é{{REF:U@T:Bank}}é".into(), Some("é{bob}é".into())),
    ] {
        let found = safe.dereference(&value).map(|text| text.to_string());
        assert_eq!(found, expected, "{value}");
    }

    // One after another is no circle, however many meet at the end.
    let mut last = Safe::reference(exact, 'U');
    for step in 0..10 {
        let id = entry(&mut safe, top, &format!("step {step}"), &last, "");
        last = Safe::reference(id, 'U');
    }
    assert_eq!(safe.dereference(&last).unwrap().as_str(), "bob");

    // Each level twice the one below: this has to end soon.
    let mut last = Safe::reference(exact, 'U');
    for step in 0..11 {
        let id = entry(
            &mut safe,
            top,
            &format!("twice {step}"),
            &last.repeat(9),
            "",
        );
        last = Safe::reference(id, 'U');
    }
    assert!(safe.dereference(&last).is_none());
}

#[test]
fn accents_and_case_only_decide_between_equal_letters() {
    let mut safe = new_safe();
    let top = root(&safe);
    for title in ["echo", "Ébène", "Zoé", "zoe", "eb", "éb"] {
        entry(&mut safe, top, title, "", "");
    }
    let sorted = safe.list_group(top, SortOrder::TitleAscending);
    assert_eq!(
        names(&safe, &sorted),
        ["eb", "éb", "Ébène", "echo", "zoe", "Zoé"]
    );
}
