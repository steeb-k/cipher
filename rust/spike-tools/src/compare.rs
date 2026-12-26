// SPDX-License-Identifier: GPL-3.0-only
//! Structural comparison of two decrypted KeePass XML documents.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, NaiveDateTime};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::kdbx::{pool_binary, Attachment};

#[derive(Debug, Clone, Default)]
pub struct Node {
    name: String,
    attrs: BTreeMap<String, String>,
    /// For an element with children, only if there is more than whitespace.
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }
    fn is_protected(&self) -> bool {
        self.attrs.contains_key("Protected")
    }
    fn count(&self) -> usize {
        1 + self.children.iter().map(Node::count).sum::<usize>()
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct AttachmentStats {
    /// Name-and-content references from entries, history entries included.
    pub references: usize,
    /// Distinct contents in the pool.
    pub distinct_contents: usize,
    /// Pool items no entry refers to.
    pub unreferenced: usize,
}

pub struct Document {
    root: Node,
    pub attachments: AttachmentStats,
    pub contents: BTreeSet<String>,
    /// How many pool items have each content, unreferenced ones included.
    unreferenced: BTreeMap<String, usize>,
}

fn from_xml(node: roxmltree::Node) -> Node {
    let mut out = Node {
        name: node.tag_name().name().to_owned(),
        ..Node::default()
    };
    for a in node.attributes() {
        // An explicit "False" says the same as leaving the flag out.
        if matches!(a.name(), "Protected" | "ProtectInMemory")
            && a.value().eq_ignore_ascii_case("false")
        {
            continue;
        }
        out.attrs.insert(a.name().to_owned(), a.value().to_owned());
    }
    out.children = node
        .children()
        .filter(|c| c.is_element())
        .map(from_xml)
        .collect();
    out.text = node
        .children()
        .filter(|c| c.is_text())
        .filter_map(|c| c.text())
        .collect();
    if !out.children.is_empty() && out.text.trim().is_empty() {
        out.text.clear();
    }
    out
}

fn content_id(data: &[u8]) -> String {
    format!(
        "sha256:{} ({} bytes)",
        hex::encode(Sha256::digest(data)),
        data.len()
    )
}

/// Parse a decrypted document and replace attachment reference numbers with
/// what they point at. `header` is the KDBX 4 inner header pool.
pub fn load(xml: &str, header: &[Attachment]) -> Result<Document> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let mut root = from_xml(doc.root_element());

    let mut pool: HashMap<String, (String, bool)> = header
        .iter()
        .enumerate()
        .map(|(i, a)| (i.to_string(), (content_id(&a.data), a.memory_protected)))
        .collect();

    if let Some(meta) = root.children.iter_mut().find(|c| c.name == "Meta") {
        if let Some(i) = meta.children.iter().position(|c| c.name == "Binaries") {
            for binary in meta.children.remove(i).children {
                let compressed = binary
                    .attrs
                    .get("Compressed")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let data = pool_binary(&binary.text, compressed)?;
                let id = binary.attrs.get("ID").cloned().unwrap_or_default();
                pool.insert(id, (content_id(&data), binary.is_protected()));
            }
        }
    }

    let mut used = BTreeSet::new();
    let mut references = 0;
    resolve(&mut root, false, &pool, &mut used, &mut references)?;
    let contents: BTreeSet<String> = pool.values().map(|v| v.0.clone()).collect();
    let mut unreferenced = BTreeMap::new();
    for (_, (content, _)) in pool.iter().filter(|(id, _)| !used.contains(*id)) {
        *unreferenced.entry(content.clone()).or_insert(0) += 1;
    }
    Ok(Document {
        attachments: AttachmentStats {
            references,
            distinct_contents: contents.len(),
            unreferenced: unreferenced.values().sum(),
        },
        contents,
        unreferenced,
        root,
    })
}

fn resolve(
    node: &mut Node,
    in_entry_binary: bool,
    pool: &HashMap<String, (String, bool)>,
    used: &mut BTreeSet<String>,
    references: &mut usize,
) -> Result<()> {
    if in_entry_binary && node.name == "Value" {
        *references += 1;
        if let Some(id) = node.attrs.remove("Ref") {
            match pool.get(&id) {
                Some((content, protected)) => {
                    used.insert(id);
                    node.attrs.insert("Content".into(), content.clone());
                    if *protected {
                        node.attrs.insert("MemoryProtected".into(), "True".into());
                    }
                }
                None => {
                    node.attrs
                        .insert("Content".into(), format!("dangling reference {id}"));
                }
            }
        } else {
            let compressed = node
                .attrs
                .remove("Compressed")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let data = pool_binary(&node.text, compressed)?;
            node.attrs.insert("Content".into(), content_id(&data));
            node.text.clear();
        }
    }
    let binary = node.name == "Binary";
    for child in &mut node.children {
        resolve(child, binary, pool, used, references)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Missing,
    Added,
    Changed,
    Reordered,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub kind: Kind,
    /// Element names only, so that repeats of one change group together.
    pub pattern: String,
    /// Where it happened, naming groups and entries.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// Whether an element holds a point in time.
fn is_time(name: &str) -> bool {
    name.ends_with("Time") || name.ends_with("Changed")
}

/// Seconds since the Unix epoch, from KDBX 3 text or KDBX 4 base64.
fn instant(text: &str) -> Option<f64> {
    let t = text.trim();
    if let Ok(d) = DateTime::parse_from_rfc3339(t) {
        return Some(d.timestamp() as f64 + f64::from(d.timestamp_subsec_nanos()) / 1e9);
    }
    if let Ok(d) = NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(d.and_utc().timestamp() as f64);
    }
    let bytes: [u8; 8] = B64.decode(t).ok()?.try_into().ok()?;
    // Seconds since 0001-01-01T00:00:00Z.
    Some((i64::from_le_bytes(bytes).checked_sub(62_135_596_800)?) as f64)
}

fn show_time(text: &str) -> String {
    instant(text)
        .and_then(|s| DateTime::from_timestamp(s.floor() as i64, 0))
        .map_or_else(
            || text.to_owned(),
            |d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        )
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// What one side of a comparison knows about where it is.
#[derive(Clone, Default)]
struct Place {
    path: String,
    pattern: String,
    /// Inside a password field, or one that is protected on either side.
    secret: bool,
}

pub struct Comparer {
    /// Leave names and values out of the findings.
    pub redact: bool,
    pub findings: Vec<Finding>,
}

const STANDARD_KEYS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

impl Comparer {
    pub fn new(redact: bool) -> Self {
        Self {
            redact,
            findings: Vec::new(),
        }
    }

    pub fn compare(&mut self, before: &Document, after: &Document) {
        let place = Place {
            path: format!("/{}", before.root.name),
            pattern: format!("/{}", before.root.name),
            secret: false,
        };
        if before.root.name != after.root.name {
            self.push(
                Kind::Changed,
                &place,
                Some(before.root.name.clone()),
                Some(after.root.name.clone()),
            );
            return;
        }
        self.node(&before.root, &after.root, &place);

        // Pool items no entry refers to have no place in the tree.
        let keys: BTreeSet<&String> = before
            .unreferenced
            .keys()
            .chain(after.unreferenced.keys())
            .collect();
        for key in keys {
            let count = |d: &Document| d.unreferenced.get(key).copied().unwrap_or(0);
            let (x, y) = (count(before), count(after));
            let at = Place {
                path: format!("(attachment pool)/{key}"),
                pattern: "(attachment pool)/unreferenced item".into(),
                secret: false,
            };
            if x > y {
                self.push(Kind::Missing, &at, Some(format!("{x} item(s)")), None);
            } else if y > x {
                self.push(Kind::Added, &at, None, Some(format!("{y} item(s)")));
            }
        }
    }

    fn push(&mut self, kind: Kind, place: &Place, before: Option<String>, after: Option<String>) {
        self.findings.push(Finding {
            kind,
            pattern: place.pattern.clone(),
            path: place.path.clone(),
            before,
            after,
        });
    }

    fn value(&self, node_name: &str, text: &str, secret: bool) -> String {
        if secret {
            format!("<secret, {} chars>", text.chars().count())
        } else if is_time(node_name) && instant(text).is_some() {
            show_time(text)
        } else if self.redact {
            format!("<redacted, {} chars>", text.chars().count())
        } else {
            format!("{:?}", truncate(text, 60))
        }
    }

    fn describe(&self, node: &Node, secret: bool) -> String {
        if !node.children.is_empty() {
            let names: BTreeSet<&str> = node.children.iter().map(|c| c.name.as_str()).collect();
            let names: Vec<&str> = names.into_iter().collect();
            return format!("{} elements: {}", node.count() - 1, names.join(", "));
        }
        let mut out = if node.text.is_empty() {
            "(empty)".to_owned()
        } else {
            self.value(&node.name, &node.text, secret || node.is_protected())
        };
        for (k, v) in &node.attrs {
            out.push_str(&format!(" {k}={v}"));
        }
        out
    }

    fn node(&mut self, a: &Node, b: &Node, place: &Place) {
        let names: BTreeSet<&String> = a.attrs.keys().chain(b.attrs.keys()).collect();
        for name in names {
            let at = Place {
                path: format!("{}/@{name}", place.path),
                pattern: format!("{}/@{name}", place.pattern),
                secret: place.secret,
            };
            match (a.attrs.get(name), b.attrs.get(name)) {
                (Some(x), None) => self.push(Kind::Missing, &at, Some(x.clone()), None),
                (None, Some(y)) => self.push(Kind::Added, &at, None, Some(y.clone())),
                (Some(x), Some(y)) if x != y => {
                    self.push(Kind::Changed, &at, Some(x.clone()), Some(y.clone()))
                }
                _ => {}
            }
        }

        if a.children.is_empty() && b.children.is_empty() {
            let same = a.text == b.text
                || (is_time(&a.name)
                    && matches!((instant(&a.text), instant(&b.text)), (Some(x), Some(y)) if x == y));
            if !same {
                let secret = place.secret || a.is_protected() || b.is_protected();
                let before = self.value(&a.name, &a.text, secret);
                let after = self.value(&b.name, &b.text, secret);
                self.push(Kind::Changed, place, Some(before), Some(after));
            }
            return;
        }

        if a.text != b.text {
            let secret = place.secret || a.is_protected() || b.is_protected();
            let before = self.value(&a.name, &a.text, secret);
            let after = self.value(&b.name, &b.text, secret);
            self.push(Kind::Changed, place, Some(before), Some(after));
        }

        let left = self.keyed(a);
        let right = self.keyed(b);
        let right_index: HashMap<&(String, String, usize), usize> =
            right.iter().enumerate().map(|(i, c)| (&c.0, i)).collect();
        let left_keys: BTreeSet<&(String, String, usize)> = left.iter().map(|c| &c.0).collect();

        for (key, label, x) in &left {
            let secret = place.secret
                || (x.name == "String"
                    && self.is_secret_string(x, right_index.get(key).map(|&i| right[i].2)));
            let at = Self::step(place, a, x, label, secret);
            match right_index.get(key) {
                Some(&i) => self.node(x, right[i].2, &at),
                None => {
                    let text = self.describe(x, secret);
                    self.push(Kind::Missing, &at, Some(text), None);
                }
            }
        }
        for (key, label, y) in &right {
            if !left_keys.contains(key) {
                let secret = place.secret || (y.name == "String" && self.is_secret_string(y, None));
                let at = Self::step(place, b, y, label, secret);
                let text = self.describe(y, secret);
                self.push(Kind::Added, &at, None, Some(text));
            }
        }

        // Order carries meaning for entries, groups and autotype associations.
        // For the others it does not, but clients may show them in file order,
        // and an order that changes with every save makes files hard to compare.
        for name in [
            "Entry",
            "Group",
            "Association",
            "String",
            "Binary",
            "Item",
            "Icon",
            "DeletedObject",
        ] {
            let common = |from: &[((String, String, usize), String, &Node)],
                          other: &BTreeSet<&(String, String, usize)>| {
                from.iter()
                    .filter(|c| c.0 .0 == name && other.contains(&c.0))
                    .map(|c| (c.0.clone(), c.1.clone()))
                    .collect::<Vec<_>>()
            };
            let right_keys: BTreeSet<&(String, String, usize)> =
                right.iter().map(|c| &c.0).collect();
            let x = common(&left, &right_keys);
            let y = common(&right, &left_keys);
            if x.iter().map(|c| &c.0).ne(y.iter().map(|c| &c.0)) {
                let at = Place {
                    path: format!("{}/{name}", place.path),
                    pattern: format!("{}/{name}", place.pattern),
                    secret: false,
                };
                let order = |v: &[((String, String, usize), String)]| {
                    truncate(
                        &v.iter()
                            .map(|c| c.1.as_str())
                            .collect::<Vec<_>>()
                            .join(", "),
                        300,
                    )
                };
                self.push(Kind::Reordered, &at, Some(order(&x)), Some(order(&y)));
            }
        }
    }

    fn is_secret_string(&self, a: &Node, b: Option<&Node>) -> bool {
        [Some(a), b].into_iter().flatten().any(|s| {
            s.child_text("Key") == Some("Password")
                || s.child("Value").is_some_and(Node::is_protected)
        })
    }

    /// Children with a key that identifies each among its siblings, and a
    /// label for showing it in a path.
    fn keyed<'a>(&self, parent: &'a Node) -> Vec<((String, String, usize), String, &'a Node)> {
        let mut seen: HashMap<(String, String), usize> = HashMap::new();
        parent
            .children
            .iter()
            .map(|c| {
                let (ident, label) = self.identify(parent, c);
                let n = seen.entry((c.name.clone(), ident.clone())).or_insert(0);
                let key = (c.name.clone(), ident, *n);
                *n += 1;
                let label = if key.2 > 0 {
                    format!("{label} (#{})", key.2 + 1)
                } else {
                    label
                };
                (key, label, c)
            })
            .collect()
    }

    fn identify(&self, parent: &Node, node: &Node) -> (String, String) {
        let text = |name: &str| node.child_text(name).unwrap_or("").to_owned();
        let short = |uuid: &str| {
            let bytes = B64.decode(uuid).unwrap_or_default();
            truncate(&hex::encode(bytes), 8)
        };
        let name = |s: &str| {
            if self.redact {
                format!("#{}", &hex::encode(Sha256::digest(s.as_bytes()))[..8])
            } else {
                truncate(s, 40)
            }
        };
        match node.name.as_str() {
            "Entry" if parent.name == "History" => {
                let modified = node
                    .child("Times")
                    .and_then(|t| t.child_text("LastModificationTime"))
                    .unwrap_or("");
                let t = show_time(modified);
                (t.clone(), t)
            }
            "Entry" | "Group" => {
                let uuid = text("UUID");
                let title = if node.name == "Group" {
                    node.child_text("Name")
                } else {
                    node.children
                        .iter()
                        .filter(|s| s.name == "String" && s.child_text("Key") == Some("Title"))
                        .filter_map(|s| s.child("Value"))
                        .find(|v| !v.is_protected())
                        .map(|v| v.text.as_str())
                };
                let id = short(&uuid);
                let label = match title {
                    Some(t) if !self.redact => format!("{} {id}", truncate(t, 40)),
                    _ => id,
                };
                (uuid, label)
            }
            "String" | "Item" => {
                let key = text("Key");
                let label = if STANDARD_KEYS.contains(&key.as_str()) {
                    key.clone()
                } else {
                    name(&key)
                };
                (key, label)
            }
            "Binary" => {
                let key = text("Key");
                let label = name(&key);
                (key, label)
            }
            "Icon" | "DeletedObject" => {
                let uuid = text("UUID");
                let label = short(&uuid);
                (uuid, label)
            }
            "Association" => {
                let window = text("Window");
                let label = name(&window);
                (window, label)
            }
            _ => (String::new(), String::new()),
        }
    }

    fn step(place: &Place, parent: &Node, node: &Node, label: &str, secret: bool) -> Place {
        let segment = if label.is_empty() {
            node.name.clone()
        } else if label.starts_with(" (") {
            format!("{}{label}", node.name)
        } else {
            format!("{}[{label}]", node.name)
        };
        // Nested groups count as one level, and custom data is told apart by
        // its key, which names the program that wrote it.
        let pattern = if node.name == "Group" && parent.name == "Group" {
            place.pattern.clone()
        } else if node.name == "Item" {
            format!("{}/{segment}", place.pattern)
        } else {
            format!("{}/{}", place.pattern, node.name)
        };
        Place {
            path: format!("{}/{segment}", place.path),
            pattern,
            secret,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"<KeePassFile><Meta><Generator>x</Generator><Unknown a="1">kept?</Unknown>
      <Binaries><Binary ID="0">aGVsbG8=</Binary></Binaries></Meta>
      <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>root</Name>
      <Entry><UUID>AQAAAAAAAAAAAAAAAAAAAA==</UUID>
        <Times><LastModificationTime>2024-01-02T03:04:05Z</LastModificationTime></Times>
        <String><Key>Title</Key><Value>one</Value></String>
        <String><Key>Password</Key><Value Protected="True">hunter2</Value></String>
        <Binary><Key>a.txt</Key><Value Ref="0"/></Binary>
        <History><Entry><Times><LastModificationTime>2023-01-01T00:00:00Z</LastModificationTime></Times></Entry>
          <Entry><Times><LastModificationTime>2023-02-01T00:00:00Z</LastModificationTime></Times></Entry></History>
      </Entry></Group></Root></KeePassFile>"#;

    fn run(after: &str) -> Vec<Finding> {
        let mut c = Comparer::new(false);
        c.compare(&load(BASE, &[]).unwrap(), &load(after, &[]).unwrap());
        c.findings
    }

    fn only(after: &str, kind: Kind, pattern_end: &str) -> Finding {
        let mut f = run(after);
        assert_eq!(f.len(), 1, "{f:#?}");
        let f = f.remove(0);
        assert_eq!(f.kind, kind, "{f:#?}");
        assert!(f.pattern.ends_with(pattern_end), "{f:#?}");
        f
    }

    #[test]
    fn identical() {
        assert!(run(BASE).is_empty());
    }

    #[test]
    fn formatting_and_time_encoding_are_ignored() {
        let ticks = 1_704_164_645_i64 + 62_135_596_800;
        let after = BASE
            .replace("2024-01-02T03:04:05Z", &B64.encode(ticks.to_le_bytes()))
            .replace("<Meta>", "<Meta>\n\n   ")
            .replace(
                "<Key>Title</Key><Value>one</Value>",
                "<Value>one</Value><Key>Title</Key>",
            );
        assert!(run(&after).is_empty(), "{:#?}", run(&after));
    }

    #[test]
    fn lost_element_and_attribute() {
        only(
            &BASE.replace(r#"<Unknown a="1">kept?</Unknown>"#, ""),
            Kind::Missing,
            "/Meta/Unknown",
        );
        only(&BASE.replace(r#" a="1""#, ""), Kind::Missing, "/Unknown/@a");
        only(
            &BASE.replace(r#" Protected="True""#, ""),
            Kind::Missing,
            "/String/Value/@Protected",
        );
    }

    #[test]
    fn changed_secret_is_not_printed() {
        let f = only(
            &BASE.replace("hunter2", "hunter3"),
            Kind::Changed,
            "/String/Value",
        );
        assert!(!format!("{f:?}").contains("hunter"));
    }

    #[test]
    fn attachment_content() {
        let f = only(
            &BASE.replace("aGVsbG8=", "aGVsbG9v"),
            Kind::Changed,
            "/Binary/Value/@Content",
        );
        assert!(f.path.contains("Binary[a.txt]"));
    }

    #[test]
    fn history_order() {
        let after = BASE
            .replace("2023-01-01", "TEMP")
            .replace("2023-02-01", "2023-01-01")
            .replace("TEMP", "2023-02-01");
        only(&after, Kind::Reordered, "/History/Entry");
    }

    #[test]
    fn changed_time() {
        only(
            &BASE.replace("03:04:05Z", "03:04:06Z"),
            Kind::Changed,
            "/LastModificationTime",
        );
    }

    #[test]
    fn string_order() {
        let title = "<String><Key>Title</Key><Value>one</Value></String>";
        let after = BASE
            .replace(title, "")
            .replace("<Binary><Key>a.txt", &format!("{title}<Binary><Key>a.txt"));
        only(&after, Kind::Reordered, "/Entry/String");
    }

    #[test]
    fn text_beside_elements() {
        only(
            &BASE.replace("<Name>root</Name>", "<Name>root</Name>stray"),
            Kind::Changed,
            "/Root/Group",
        );
    }

    #[test]
    fn unreferenced_attachment() {
        let extra = r#"<Binary ID="0">aGVsbG8=</Binary><Binary ID="1">AAAA</Binary>"#;
        let before = BASE.replace(r#"<Binary ID="0">aGVsbG8=</Binary>"#, extra);
        let mut c = Comparer::new(false);
        c.compare(&load(&before, &[]).unwrap(), &load(BASE, &[]).unwrap());
        assert_eq!(c.findings.len(), 1, "{:#?}", c.findings);
        assert_eq!(c.findings[0].kind, Kind::Missing);
    }
}
