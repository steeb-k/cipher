// SPDX-License-Identifier: GPL-3.0-only
//! `tests/custom_icons_check.py` of the Python application, check for check.

mod support;

use support::*;

#[test]
fn custom_icons() {
    let mut safe = new_safe();
    let top = root(&safe);
    let entry = safe.add_entry(top, "Example", "user", "secret").unwrap();
    let other = safe.add_entry(top, "Other", "user", "secret").unwrap();
    // As pykeepass makes an entry that was not asked to have an icon.
    remove_icon_id(&mut safe, other);

    assert!(safe.icons().is_empty(), "new database has no custom icons");
    let custom = |safe: &cipher_core::Safe, id| safe.entry(id).unwrap().custom_icon();
    assert_eq!(custom(&safe, entry), None, "new entry has no custom icon");

    let a = safe.add_icon(ICON, Some("example.com")).unwrap();
    assert_eq!(
        safe.icon_data(a).as_deref(),
        Some(ICON),
        "added icon reads back"
    );
    assert_eq!(
        safe.add_icon(ICON, None).unwrap(),
        a,
        "identical data is stored once"
    );
    let b = safe.add_icon(ICON_B, None).unwrap();
    assert_ne!(a, b, "different data gets a different uuid");
    assert_eq!(safe.icons().len(), 2, "two icons listed");

    safe.set_custom_icon(entry, ICON, None).unwrap();
    assert_eq!(custom(&safe, entry), Some(a), "entry points at icon");
    assert_eq!(
        safe.entry(entry).unwrap().icon(),
        Some(0),
        "built-in icon number is untouched"
    );
    let tags = |safe: &cipher_core::Safe| -> Vec<String> {
        safe.entry(entry)
            .unwrap()
            .element()
            .elements()
            .map(|e| e.name.clone())
            .collect()
    };
    let position = |name: &str| tags(&safe).iter().position(|t| t == name).unwrap();
    assert_eq!(
        position("CustomIconUUID"),
        position("IconID") + 1,
        "reference sits next to IconID"
    );

    safe.clear_custom_icon(entry).unwrap();
    assert_eq!(custom(&safe, entry), None, "reference can be cleared");
    safe.set_custom_icon(entry, ICON, None).unwrap();
    safe.set_custom_icon(entry, ICON_B, None).unwrap();
    assert_eq!(
        tags(&safe)
            .iter()
            .filter(|t| *t == "CustomIconUUID")
            .count(),
        1,
        "re-pointing replaces rather than duplicates the reference"
    );

    assert_eq!(safe.remove_unreferenced_icons(), 1, "one orphan removed");
    assert_eq!(safe.icon_data(a), None, "orphan is gone");
    assert_eq!(
        safe.icon_data(b).as_deref(),
        Some(ICON_B),
        "referenced icon survives"
    );

    let mut reopened = reopen(&mut safe);
    assert_eq!(
        custom(&reopened, entry),
        Some(b),
        "reference survives save and reload"
    );
    assert_eq!(
        reopened.icon_data(b).as_deref(),
        Some(ICON_B),
        "icon data survives save and reload"
    );
    assert_eq!(
        custom(&reopened, other),
        None,
        "untouched entry stays untouched"
    );
    reopened.set_custom_icon(other, ICON_B, None).unwrap();
    assert_eq!(
        custom(&reopened, other),
        Some(b),
        "an entry without IconID can still point at an icon"
    );
    emit(&mut reopened, "custom-icons");
}

fn remove_icon_id(safe: &mut cipher_core::Safe, id: cipher_core::Uuid) {
    use cipher_core::xml::Node;
    fn walk(element: &mut cipher_core::xml::Element, id: &str) {
        let found = element.name == "Entry"
            && element
                .child("UUID")
                .and_then(|u| u.text())
                .is_some_and(|u| *u == id);
        if found {
            element
                .children
                .retain(|n| !matches!(n, Node::Element(e) if e.name == "IconID"));
        }
        for node in &mut element.children {
            if let Node::Element(child) = node {
                walk(child, id);
            }
        }
    }
    walk(&mut safe.document_mut().root, &id.encode());
}

/// KDBX 4.1 icons carry a name and a modification time.
#[test]
fn icons_of_kdbx41_are_named() {
    let file = include_bytes!("data/formats/keepass-rs/test_db_kdbx41_features.kdbx");
    let mut safe = cipher_core::Safe::open(file, cipher_core::Credentials::password("demopass"))
        .expect("the fixture opens");
    assert_eq!(safe.version().minor, 1);
    let id = safe.add_icon(ICON, Some("named")).unwrap();
    let icon = safe
        .document()
        .root
        .child("Meta")
        .and_then(|m| m.child("CustomIcons"))
        .and_then(|i| {
            i.elements().find(|i| {
                i.child("UUID")
                    .and_then(|u| u.text())
                    .is_some_and(|u| *u == id.encode())
            })
        })
        .unwrap();
    assert!(icon.child("LastModificationTime").is_some());
    assert_eq!(*icon.child("Name").unwrap().text().unwrap(), "named");
}
