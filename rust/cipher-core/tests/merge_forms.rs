// SPDX-License-Identifier: GPL-3.0-only
//! The same entry written in another form is no change, and anything that says
//! something else is.

mod support;

use cipher_core::xml::{Element, Node};
use cipher_core::{adopt_merged, KdfSeed, MergeResult, Safe, Time};
use support::*;

fn node(name: &str, text: &str) -> Node {
    let mut element = Element::new(name);
    if !text.is_empty() {
        element.set_text(text);
    }
    Node::Element(element)
}

fn string(key: &str, value: &str) -> Node {
    let mut element = Element::new("String");
    element.children = vec![node("Key", key), node("Value", value)];
    Node::Element(element)
}

fn drop(element: &mut Element, name: &str) {
    element
        .children
        .retain(|node| !matches!(node, Node::Element(e) if e.name == name));
}

fn field<'a>(entry: &'a mut Element, key: &str) -> &'a mut Element {
    entry
        .elements_mut()
        .find(|e| {
            e.name == "String"
                && e.child("Key")
                    .and_then(|k| k.text())
                    .is_some_and(|k| *k == *key)
        })
        .unwrap_or_else(|| panic!("no {key}"))
}

fn base() -> Vec<u8> {
    let mut safe = new_safe();
    let top = root(&safe);
    let id = safe.add_entry(top, "one", "", "secret").unwrap();
    safe.set_tags(id, &["a".into(), "b".into()]).unwrap();
    safe.set_attribute(id, "Plain", "x", false).unwrap();
    safe.set_attribute(id, "Hidden", "y", true).unwrap();
    safe.serialize(KdfSeed::Keep).unwrap()
}

/// What memory adds to a file in which the entry was changed like this.
fn after(change: impl Fn(&mut Element)) -> (MergeResult, Safe) {
    let base = base();
    let mut file = open(&base);
    let top = file.document_mut().root.child_mut("Root").unwrap();
    let entry = top.child_mut("Group").unwrap().child_mut("Entry").unwrap();
    change(entry);
    let adopted = adopt_merged(file, &open(&base));
    assert!(adopted.error.is_none());
    (adopted.contributed, adopted.safe)
}

type Change = (&'static str, fn(&mut Element));

#[test]
fn another_form_is_no_change() {
    let forms: &[Change] = &[
        ("order", |e| e.children.reverse()),
        ("order of times", |e| {
            e.child_mut("Times").unwrap().children.reverse();
        }),
        ("empty elements", |e| {
            for name in [
                "ForegroundColor",
                "BackgroundColor",
                "OverrideURL",
                "CustomData",
            ] {
                drop(e, name);
                e.children.push(node(name, ""));
            }
        }),
        ("no empty elements", |e| {
            for name in [
                "ForegroundColor",
                "BackgroundColor",
                "OverrideURL",
                "History",
            ] {
                drop(e, name);
            }
        }),
        ("no empty fields", |e| {
            e.children.retain(|n| {
                !matches!(n, Node::Element(e) if e.name == "String"
                    && e.child("Value").and_then(|v| v.text()).is_none_or(|v| v.is_empty()))
            });
        }),
        ("defaults", |e| {
            for name in ["IconID", "AutoType", "QualityCheck", "CustomIconUUID"] {
                drop(e, name);
            }
            e.children.push(node("IconID", "0"));
            e.children.push(node("QualityCheck", "true"));
            e.children
                .push(node("CustomIconUUID", "AAAAAAAAAAAAAAAAAAAAAA=="));
            let mut auto_type = Element::new("AutoType");
            auto_type.children = vec![
                node("Enabled", "true"),
                node("DataTransferObfuscation", "0"),
            ];
            e.children.push(Node::Element(auto_type));
        }),
        ("no defaults", |e| {
            for name in ["IconID", "AutoType", "QualityCheck"] {
                drop(e, name);
            }
        }),
        ("time as text", |e| {
            for time in e.child_mut("Times").unwrap().elements_mut() {
                let parsed = time.text().and_then(|text| Time::parse(&text));
                if let Some(parsed) = parsed.filter(|_| time.name.ends_with("Time")) {
                    time.set_text(parsed.encode(3));
                }
            }
        }),
        ("spelling of a boolean", |e| {
            let times = e.child_mut("Times").unwrap();
            times.child_mut("Expires").unwrap().set_text("false");
        }),
        ("separator of tags", |e| {
            e.child_mut("Tags").unwrap().set_text("a, b");
        }),
        ("protection of a standard field", |e| {
            let value = field(e, "Password").child_mut("Value").unwrap();
            value.attributes.clear();
            value.set_text("secret");
        }),
    ];
    for (name, change) in forms {
        let (result, mut safe) = after(change);
        assert!(!result.target_changed(), "{name}: {result:?}");
        assert_eq!(result, MergeResult::default(), "{name}");
        let safe = reopen(&mut safe);
        let entry = safe.entry(entry(&safe, "one")).unwrap();
        assert_eq!(entry.history().count(), 0, "{name}");
    }
}

#[test]
fn another_content_is_a_change() {
    let changes: &[Change] = &[
        ("a field", |e| e.children.push(string("URL", "u"))),
        ("a field that is gone", |e| {
            e.children.retain(|n| {
                !matches!(n, Node::Element(e) if e.name == "String"
                    && e.child("Key").and_then(|k| k.text()).is_some_and(|k| *k == *"Password"))
            });
        }),
        ("white space", |e| {
            field(e, "Plain").child_mut("Value").unwrap().set_text("x ");
        }),
        ("an empty attribute", |e| {
            e.children.push(string("Empty", ""))
        }),
        ("protection of an attribute", |e| {
            let value = field(e, "Hidden").child_mut("Value").unwrap();
            value.attributes.clear();
            value.set_text("y");
        }),
        ("a tag", |e| e.child_mut("Tags").unwrap().set_text("a;b;c")),
        ("a color", |e| {
            drop(e, "ForegroundColor");
            e.children.push(node("ForegroundColor", "#FF0000"));
        }),
        ("an icon", |e| {
            drop(e, "IconID");
            e.children.push(node("IconID", "5"));
        }),
        ("no auto-type", |e| {
            drop(e, "AutoType");
            let mut auto_type = Element::new("AutoType");
            auto_type.children = vec![node("Enabled", "False")];
            e.children.push(Node::Element(auto_type));
        }),
        ("expiry", |e| {
            let times = e.child_mut("Times").unwrap();
            times.child_mut("Expires").unwrap().set_text("True");
        }),
        ("something unknown", |e| {
            e.children.push(node("Novelty", ""))
        }),
    ];
    for (name, change) in changes {
        let (result, mut safe) = after(change);
        assert!(result.target_changed(), "{name}");
        // The file's stays, and memory's is kept in its history.
        let safe = reopen(&mut safe);
        let entry = safe.entry(entry(&safe, "one")).unwrap();
        assert_eq!(entry.history().count(), 1, "{name}");
    }
}
