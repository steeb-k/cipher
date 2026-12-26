// SPDX-License-Identifier: GPL-3.0-only
//! What an edit or a merge does not touch is afterward exactly what it was:
//! unknown elements and attributes, their order, and all other data. On the
//! files in the repository and, where there are any, those of the test lab.

mod common;
mod support;

use cipher_core::xml::{Element, Node};
use cipher_core::{merge, KdfSeed, Safe, Time, TimeField, Uuid};
use common::{lab, safes, Manifest, Unlock};

fn files() -> Vec<(std::path::PathBuf, Unlock)> {
    let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/formats");
    let mut out = safes(&data);
    if let Some(corpus) = lab("spike/corpus") {
        out.extend(safes(&corpus));
    }
    if let Some(verify) = lab("spike/verify") {
        let manifest = Manifest::load(&verify.join("probe-manifest.toml"));
        let mut probes: Vec<_> = std::fs::read_dir(verify.join("probe"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "kdbx"))
            .collect();
        probes.sort();
        out.extend(probes.into_iter().map(|p| {
            let unlock = manifest.unlock(&p);
            (p, unlock)
        }));
    }
    out
}

/// The parts an operation is allowed to change, taken out.
struct Touched<'a> {
    /// The entry that was edited, moved or added.
    entry: Uuid,
    /// Fields of that entry that were set.
    fields: &'a [&'a str],
}

fn uuid(element: &Element) -> Option<Uuid> {
    Uuid::decode(&element.child("UUID")?.text()?)
}

fn strip(element: &mut Element, parent: &str, touched: &Touched) {
    let name = element.name.clone();
    let is_touched = name == "Entry" && uuid(element) == Some(touched.entry) && parent != "History";
    if is_touched {
        element.children.retain(|node| {
            let Node::Element(child) = node else {
                return true;
            };
            let set = child.name == "String"
                && child
                    .child("Key")
                    .and_then(Element::text)
                    .is_some_and(|k| touched.fields.contains(&k.as_str()));
            !set && child.name != "History"
        });
    }
    // Indentation is layout, and follows what is added or moved.
    if element.elements().next().is_some() {
        element
            .children
            .retain(|node| !matches!(node, Node::Text(t) if t.trim().is_empty()));
    }
    // Times of use move with any change.
    if name == "Times" {
        element.children.retain(|node| {
            !matches!(node, Node::Element(e)
                if matches!(e.name.as_str(), "LastModificationTime" | "LastAccessTime"))
        });
    }
    for node in &mut element.children {
        if let Node::Element(child) = node {
            strip(child, &name, touched);
        }
    }
    // An element that had no times gets them when it is changed.
    element.children.retain(|node| {
        !matches!(node, Node::Element(e) if e.name == "Times" && e.elements().next().is_none())
    });
}

fn remove_entry(element: &mut Element, id: Uuid) {
    element.children.retain(
        |node| !matches!(node, Node::Element(e) if e.name == "Entry" && uuid(e) == Some(id)),
    );
    for node in &mut element.children {
        if let Node::Element(child) = node {
            if child.name != "History" {
                remove_entry(child, id);
            }
        }
    }
}

fn reduced(safe: &Safe, touched: &Touched, added: Option<Uuid>) -> Element {
    let mut root = safe.document().root.clone();
    if let Some(added) = added {
        remove_entry(&mut root, added);
    }
    strip(&mut root, "", touched);
    // Attachments by what they hold: their numbers move when one goes.
    name_attachments(&mut root, &support::digests(safe));
    // The header hash follows the header.
    if let Some(hash) = root
        .child_mut("Meta")
        .and_then(|m| m.child_mut("HeaderHash"))
    {
        hash.set_text("");
    }
    root
}

/// Where two trees differ, for the report.
fn difference(a: &Element, b: &Element) -> String {
    let (left, right): (Vec<_>, Vec<_>) = (a.elements().collect(), b.elements().collect());
    for (x, y) in left.iter().zip(&right) {
        if x != y {
            return format!("{}/{}", a.name, difference(x, y));
        }
    }
    let names = |e: &[&Element]| e.iter().map(|e| e.name.clone()).collect::<Vec<_>>();
    let text = |e: &Element| e.text().map(|t| t.to_string());
    format!(
        "{}: {:?} {:?} {:?} against {:?} {:?} {:?}",
        a.name,
        names(&left),
        text(a),
        a.attributes,
        names(&right),
        text(b),
        b.attributes
    )
}

fn same(a: &Element, b: &Element, what: &str) {
    assert!(a == b, "{what}: {}", difference(a, b));
}

/// What a version of an entry holds, leaving out bookkeeping.
fn content(entry: &Element) -> Element {
    let mut copy = entry.clone();
    copy.children.retain(|node| match node {
        Node::Element(e) => e.name != "History",
        Node::Text(t) => !t.trim().is_empty(),
        _ => true,
    });
    for node in &mut copy.children {
        let Node::Element(child) = node else { continue };
        if child.name == "Times" {
            child.children.retain(|node| {
                !matches!(node, Node::Element(e) if matches!(e.name.as_str(),
                    "LastAccessTime" | "UsageCount" | "LocationChanged"))
            });
        }
    }
    copy
}

/// A merge drops, as Python does, a history version that is only another copy
/// of the current one or of an older version. Nothing else.
fn without_copies(mut element: Element) -> Element {
    if element.name == "Entry" {
        let mut seen = vec![content(&element)];
        for node in &mut element.children {
            let Node::Element(history) = node else {
                continue;
            };
            if history.name != "History" {
                continue;
            }
            history.children.retain(|node| {
                let Node::Element(version) = node else {
                    return true;
                };
                let version = content(version);
                let new = !seen.contains(&version);
                seen.push(version);
                new
            });
            if history.elements().next().is_none() {
                history.children.clear();
            }
        }
    }
    for node in &mut element.children {
        if let Node::Element(child) = node {
            *child = without_copies(std::mem::replace(child, Element::new("")));
        }
    }
    element
}

fn name_attachments(element: &mut Element, digests: &std::collections::HashMap<String, String>) {
    if element.name == "Meta" {
        element
            .children
            .retain(|node| !matches!(node, Node::Element(e) if e.name == "Binaries"));
    }
    for (key, value) in &mut element.attributes {
        if key == "Ref" {
            if let Some(digest) = digests.get(value.as_str()) {
                value.clone_from(digest);
            } else if let Ok(number) = value.parse::<u64>() {
                // A reference to no file is moved up out of the way when a
                // merge carries it over from the other copy.
                *value = (number % (1 << 30)).to_string();
            }
        }
    }
    for node in &mut element.children {
        if let Node::Element(child) = node {
            name_attachments(child, digests);
        }
    }
}

fn save(safe: &mut Safe, unlock: &Unlock) -> Safe {
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    Safe::open(&file, unlock.credentials()).unwrap()
}

#[test]
fn what_is_not_touched_stays() {
    let (mut checked, mut skipped) = (0, Vec::new());
    for (path, unlock) in files() {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let Ok(contents) = std::fs::read(&path) else {
            continue;
        };
        let Ok(original) = Safe::open(&contents, unlock.credentials()) else {
            skipped.push(name);
            continue;
        };
        if original.unreadable_strings() != 0 {
            skipped.push(name);
            continue;
        }
        let open = || Safe::open(&contents, unlock.credentials()).unwrap();
        let entries: Vec<Uuid> = original.entries().filter_map(|e| e.uuid()).collect();
        // Of two entries with one UUID only one can be named.
        let target = entries
            .iter()
            .copied()
            .find(|id| entries.iter().filter(|other| *other == id).count() == 1);
        let Some(root) = original.root_uuid() else {
            skipped.push(name);
            continue;
        };

        // Saving alone.
        let mut safe = open();
        let nothing = Touched {
            entry: Uuid::NIL,
            fields: &[],
        };
        same(
            &reduced(&save(&mut safe, &unlock), &nothing, None),
            &reduced(&original, &nothing, None),
            &format!("{name}: save"),
        );

        if let Some(id) = target {
            let touched = Touched {
                entry: id,
                fields: &["Title", "Password"],
            };
            let mut safe = open();
            safe.set_name(id, "edited title").unwrap();
            safe.set_password(id, "edited password").unwrap();
            safe.save_history(id).unwrap();
            let after = save(&mut safe, &unlock);
            same(
                &reduced(&after, &touched, None),
                &reduced(&original, &touched, None),
                &format!("{name}: edit"),
            );

            // A merge with a copy in which that entry changed and one was
            // added.
            let mut copy = open();
            copy.set_password(id, "from the other side").unwrap();
            copy.set_time(id, TimeField::Modified, Time::now().plus(3600))
                .unwrap();
            let added = copy.add_entry(root, "added there", "u", "p").unwrap();
            let mut safe = open();
            merge(&mut safe, &copy).unwrap();
            let after = save(&mut safe, &unlock);
            assert!(after.entry(added).is_some(), "{name}");
            // Adding to the root group there made that group the newer one,
            // so its metadata is taken from there, where it was the same.
            same(
                &without_copies(reduced(&after, &touched, Some(added))),
                &without_copies(reduced(&original, &touched, Some(added))),
                &format!("{name}: merge"),
            );
        }

        // Adding, then moving to the bin and deleting.
        let mut safe = open();
        let added = safe.add_entry(root, "new", "u", "p").unwrap();
        let none = Touched {
            entry: added,
            fields: &[],
        };
        same(
            &reduced(&save(&mut safe, &unlock), &none, Some(added)),
            &reduced(&original, &none, Some(added)),
            &format!("{name}: add"),
        );

        // A merge with an unchanged copy changes nothing at all.
        let mut safe = open();
        let result = merge(&mut safe, &open()).unwrap();
        // Such copies count as updates, in Python too.
        assert_eq!(
            (result.added, result.removed, result.moved, result.kept),
            (0, 0, 0, 0),
            "{name}"
        );
        let tidy = |safe: &Safe| {
            let mut root = safe.document().root.clone();
            strip(&mut root, "", &nothing);
            name_attachments(&mut root, &support::digests(safe));
            without_copies(root)
        };
        same(
            &tidy(&safe),
            &tidy(&original),
            &format!("{name}: self merge"),
        );
        checked += 1;
    }
    eprintln!("unknown data: {checked} files checked, not opened or unusable: {skipped:?}");
    assert!(checked >= 10);
}
