// SPDX-License-Identifier: GPL-3.0-only
//! Read access to the groups and entries of a safe. The tree stays the only
//! copy of the data; these are views of it.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use zeroize::Zeroizing;

use crate::id::Uuid;
use crate::time::Time;
use crate::xml::Element;
use crate::{Error, Safe};

/// The entry color attribute, as Cipher and GNOME Secrets name it.
pub const COLOR_KEY: &str = "color_prop_LcljUMJZ9X";
pub const OTP_KEY: &str = "otp";

/// Keys that pykeepass does not allow custom attributes to have.
pub const RESERVED_KEYS: [&str; 10] = [
    "Title", "UserName", "Password", "URL", "Tags", "IconID", "Times", "History", "Notes", "otp",
];

/// An entry, as it is in the tree.
#[derive(Clone, Copy)]
pub struct EntryRef<'a> {
    safe: &'a Safe,
    element: &'a Element,
}

/// A group, as it is in the tree.
#[derive(Clone, Copy)]
pub struct GroupRef<'a> {
    safe: &'a Safe,
    element: &'a Element,
}

/// A file attached to an entry.
pub struct Attachment {
    pub name: String,
    pub data: Zeroizing<Vec<u8>>,
}

/// A color an entry can have in Cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    None,
    Blue,
    Green,
    Yellow,
    Orange,
    Red,
    Purple,
    Brown,
}

impl Color {
    pub const ALL: [Self; 8] = [
        Self::None,
        Self::Blue,
        Self::Green,
        Self::Yellow,
        Self::Orange,
        Self::Red,
        Self::Purple,
        Self::Brown,
    ];

    /// As stored in the entry.
    pub fn stored(self) -> &'static str {
        match self {
            Self::None => "NoneColorButton",
            Self::Blue => "BlueColorButton",
            Self::Green => "GreenColorButton",
            Self::Yellow => "YellowColorButton",
            Self::Orange => "OrangeColorButton",
            Self::Red => "RedColorButton",
            Self::Purple => "PurpleColorButton",
            Self::Brown => "BrownColorButton",
        }
    }

    pub fn from_stored(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|color| color.stored() == text)
    }
}

pub(crate) fn uuid_of(element: &Element) -> Option<Uuid> {
    element
        .child("UUID")
        .and_then(Element::text)
        .and_then(|text| Uuid::decode(&text))
}

pub(crate) fn time_of(element: &Element, name: &str) -> Option<Time> {
    element
        .child("Times")
        .and_then(|times| times.child(name))
        .and_then(Element::text)
        .and_then(|text| Time::parse(&text))
}

/// The `String` element holding the field named `key`.
pub(crate) fn string_field<'a>(entry: &'a Element, key: &str) -> Option<&'a Element> {
    entry
        .children_named("String")
        .find(|string| is_key(string, key))
}

pub(crate) fn is_key(string: &Element, key: &str) -> bool {
    string
        .child("Key")
        .and_then(Element::text)
        .is_some_and(|text| *text == *key)
}

pub(crate) fn value_of<'a>(entry: &'a Element, key: &str) -> Option<&'a Element> {
    string_field(entry, key)?.child("Value")
}

/// The keys of the custom attributes, each once, in order.
pub(crate) fn custom_keys(entry: &Element) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for string in entry.children_named("String") {
        let Some(key) = string.child("Key").and_then(Element::text) else {
            continue;
        };
        if !RESERVED_KEYS.contains(&key.as_str()) && !keys.contains(&key) {
            keys.push(key.to_string());
        }
    }
    keys
}

pub(crate) fn history_of(entry: &Element) -> impl Iterator<Item = &Element> {
    entry
        .children_named("History")
        .flat_map(|history| history.children_named("Entry"))
}

pub(crate) fn root_group_element(safe: &Safe) -> Option<&Element> {
    safe.document().root.child("Root")?.child("Group")
}

fn collect<'a>(group: &'a Element, groups: &mut Vec<&'a Element>, entries: &mut Vec<&'a Element>) {
    groups.push(group);
    for child in group.elements() {
        match child.name.as_str() {
            "Entry" => entries.push(child),
            "Group" => collect(child, groups, entries),
            _ => {}
        }
    }
}

/// The child indices leading from the element holding the root group to the
/// group or current entry with this UUID.
pub(crate) fn locate(root: &Element, id: Uuid) -> Option<Vec<usize>> {
    use crate::xml::Node;
    fn search(element: &Element, id: Uuid, path: &mut Vec<usize>) -> bool {
        for (index, node) in element.children.iter().enumerate() {
            let Node::Element(child) = node else {
                continue;
            };
            if child.name != "Group" && child.name != "Entry" {
                continue;
            }
            path.push(index);
            if uuid_of(child) == Some(id) || (child.name == "Group" && search(child, id, path)) {
                return true;
            }
            path.pop();
        }
        false
    }
    let mut path = Vec::new();
    search(root, id, &mut path).then_some(path)
}

pub(crate) fn element_at<'a>(mut element: &'a Element, path: &[usize]) -> Option<&'a Element> {
    use crate::xml::Node;
    for &index in path {
        match element.children.get(index)? {
            Node::Element(child) => element = child,
            _ => return None,
        }
    }
    Some(element)
}

pub(crate) fn element_at_mut<'a>(
    mut element: &'a mut Element,
    path: &[usize],
) -> Option<&'a mut Element> {
    use crate::xml::Node;
    for &index in path {
        match element.children.get_mut(index)? {
            Node::Element(child) => element = child,
            _ => return None,
        }
    }
    Some(element)
}

impl Safe {
    fn walk(&self) -> (Vec<&Element>, Vec<&Element>) {
        let (mut groups, mut entries) = (Vec::new(), Vec::new());
        if let Some(root) = self.document().root.child("Root") {
            for group in root.children_named("Group") {
                collect(group, &mut groups, &mut entries);
            }
        }
        (groups, entries)
    }

    /// The entries of all groups in document order, without their history.
    pub fn entries(&self) -> impl Iterator<Item = EntryRef<'_>> {
        self.walk().1.into_iter().map(move |element| EntryRef {
            safe: self,
            element,
        })
    }

    /// All groups in document order, the root group first.
    pub fn groups(&self) -> impl Iterator<Item = GroupRef<'_>> {
        self.walk().0.into_iter().map(move |element| GroupRef {
            safe: self,
            element,
        })
    }

    /// The entries and groups that are on record as deleted.
    pub(crate) fn deleted_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.document()
            .root
            .child("Root")
            .and_then(|root| root.child("DeletedObjects"))
            .into_iter()
            .flat_map(|deleted| deleted.children_named("DeletedObject"))
            .filter_map(uuid_of)
    }

    pub fn root_group(&self) -> Option<GroupRef<'_>> {
        root_group_element(self).map(|element| GroupRef {
            safe: self,
            element,
        })
    }

    fn found(&self, id: Uuid, name: &str) -> Option<&Element> {
        let root = self.document().root.child("Root")?;
        element_at(root, &locate(root, id)?).filter(|element| element.name == name)
    }

    pub fn entry(&self, id: Uuid) -> Option<EntryRef<'_>> {
        self.found(id, "Entry").map(|element| EntryRef {
            safe: self,
            element,
        })
    }

    pub fn group(&self, id: Uuid) -> Option<GroupRef<'_>> {
        self.found(id, "Group").map(|element| GroupRef {
            safe: self,
            element,
        })
    }

    /// The group holding an entry or group; `None` for the root group and for
    /// what is not there.
    pub fn parent_of(&self, id: Uuid) -> Option<Uuid> {
        let root = self.document().root.child("Root")?;
        let mut path = locate(root, id)?;
        path.pop();
        if path.is_empty() {
            return None;
        }
        element_at(root, &path).and_then(uuid_of)
    }

    /// Whether `id` is `group` or somewhere inside it.
    pub fn is_inside(&self, id: Uuid, group: Uuid) -> bool {
        let Some(root) = self.document().root.child("Root") else {
            return false;
        };
        match (locate(root, id), locate(root, group)) {
            (Some(inner), Some(outer)) => inner.starts_with(&outer),
            _ => false,
        }
    }

    /// The names of the groups from below the root group down to this group or
    /// entry, the latter named by its title.
    pub fn path_of(&self, id: Uuid) -> Option<Vec<String>> {
        let root = self.document().root.child("Root")?;
        let path = locate(root, id)?;
        let mut names = Vec::new();
        for length in 2..=path.len() {
            let element = element_at(root, &path[..length])?;
            names.push(if element.name == "Group" {
                element.text_of("Name")
            } else {
                value_of(element, "Title")
                    .and_then(Element::text)
                    .map(|t| t.to_string())
                    .unwrap_or_default()
            });
        }
        Some(names)
    }

    /// Field references of an entry, `{REF:P@I:...}`, as the references
    /// dialog offers them. `field` is one of `T`, `U`, `P`, `A`, `N`.
    pub fn reference(id: Uuid, field: char) -> String {
        format!("{{REF:{field}@I:{}}}", id.hex())
    }

    /// Replace the field references in a value, as KeePass writes and reads
    /// them: `{REF:P@I:UUID}`, in either case. `None` if one refers to nothing
    /// or they go around in a circle. The rules are in `docs/references.md`.
    pub fn dereference(&self, value: &str) -> Option<Zeroizing<String>> {
        let mut out = Zeroizing::new(String::new());
        let mut left = MAX_REFERENCES;
        self.expand(value, MAX_REFERENCE_DEPTH, &mut left, &mut out)?;
        Some(out)
    }

    fn expand(
        &self,
        value: &str,
        depth: usize,
        left: &mut usize,
        out: &mut Zeroizing<String>,
    ) -> Option<()> {
        let mut rest = value;
        while let Some(reference) = find_reference(rest) {
            *left = left.checked_sub(1)?;
            let entry = self.referred(reference.searched, reference.text)?;
            let found = match reference.wanted {
                'I' => Zeroizing::new(entry.uuid()?.hex()),
                wanted => entry.field(key_of(wanted)?).unwrap_or_default(),
            };
            append(out, &rest[..reference.range.start])?;
            self.expand(&found, depth.checked_sub(1)?, left, out)?;
            rest = &rest[reference.range.end..];
        }
        append(out, rest)
    }

    /// The first entry with this text in a field: the same text if there is
    /// such an entry, or else one it occurs in, whatever the case.
    fn referred(&self, searched: char, text: &str) -> Option<EntryRef<'_>> {
        if searched == 'I' {
            return self.entry(Uuid::from_hex(text)?);
        }
        let find = |matches: &dyn Fn(&str) -> bool| {
            self.entries().find(|entry| {
                let has = |key: &str| entry.field(key).is_some_and(|value| matches(&value));
                match key_of(searched) {
                    Some(key) => has(key),
                    None => entry.attribute_keys().iter().any(|key| has(key)),
                }
            })
        };
        let lower = text.to_lowercase();
        find(&|value| value == text)
            .or_else(|| find(&|value| value.to_lowercase().contains(&lower)))
    }
}

/// How many references one value may lead to, and how far they may lead on.
const MAX_REFERENCES: usize = 1000;
const MAX_REFERENCE_DEPTH: usize = 12;
const MAX_REFERENCE_TEXT: usize = 1 << 20;

fn append(out: &mut Zeroizing<String>, text: &str) -> Option<()> {
    if out.len() + text.len() > MAX_REFERENCE_TEXT {
        return None;
    }
    out.push_str(text);
    Some(())
}

/// The field a letter stands for. `O`, any other field, has none.
fn key_of(letter: char) -> Option<&'static str> {
    Some(match letter {
        'T' => "Title",
        'U' => "UserName",
        'P' => "Password",
        'A' => "URL",
        'N' => "Notes",
        _ => return None,
    })
}

struct Reference<'a> {
    range: std::ops::Range<usize>,
    wanted: char,
    searched: char,
    text: &'a str,
}

/// Whether [`Safe::dereference`] would replace something in this text.
pub(crate) fn has_reference(text: &str) -> bool {
    find_reference(text).is_some()
}

/// The first `{REF:x@y:z}` in a text.
fn find_reference(text: &str) -> Option<Reference<'_>> {
    const LENGTH: usize = "{REF:x@y:".len();
    text.match_indices('{').find_map(|(start, _)| {
        let head = text.as_bytes().get(start..start + LENGTH)?;
        let (wanted, searched) = (head[5].to_ascii_uppercase(), head[7].to_ascii_uppercase());
        let is_one = head[..5].eq_ignore_ascii_case(b"{REF:")
            && b"TUPANI".contains(&wanted)
            && head[6] == b'@'
            && b"TUPANIO".contains(&searched)
            && head[8] == b':';
        if !is_one {
            return None;
        }
        // All of the head is ASCII, so this is on a character boundary.
        let tail = &text[start + LENGTH..];
        let end = tail.find('}').filter(|&end| end > 0)?;
        Some(Reference {
            range: start..start + LENGTH + end + 1,
            wanted: char::from(wanted),
            searched: char::from(searched),
            text: &tail[..end],
        })
    })
}

/// What entries and groups have in common.
macro_rules! element_getters {
    () => {
        pub fn element(&self) -> &'a Element {
            self.element
        }

        pub fn uuid(&self) -> Option<Uuid> {
            uuid_of(self.element)
        }

        /// The number of the built-in icon.
        pub fn icon(&self) -> Option<u32> {
            self.element.text_of("IconID").parse().ok()
        }

        /// The UUID of the custom icon, which takes the built-in one's place.
        pub fn custom_icon(&self) -> Option<Uuid> {
            Uuid::decode(&self.element.text_of("CustomIconUUID"))
        }

        pub fn created(&self) -> Option<Time> {
            time_of(self.element, "CreationTime")
        }

        pub fn modified(&self) -> Option<Time> {
            time_of(self.element, "LastModificationTime")
        }

        pub fn accessed(&self) -> Option<Time> {
            time_of(self.element, "LastAccessTime")
        }

        pub fn location_changed(&self) -> Option<Time> {
            time_of(self.element, "LocationChanged")
        }

        pub fn expires(&self) -> bool {
            self.element
                .child("Times")
                .is_some_and(|times| times.text_of("Expires").eq_ignore_ascii_case("true"))
        }

        pub fn expiry_time(&self) -> Option<Time> {
            time_of(self.element, "ExpiryTime")
        }

        pub fn expired(&self, now: Time) -> bool {
            self.expires() && self.expiry_time().is_some_and(|expiry| now > expiry)
        }
    };
}

impl<'a> GroupRef<'a> {
    element_getters!();

    pub fn name(&self) -> String {
        self.element.text_of("Name")
    }

    pub fn notes(&self) -> String {
        self.element.text_of("Notes")
    }

    /// The entries in this group itself.
    pub fn entries(&self) -> impl Iterator<Item = EntryRef<'a>> + 'a {
        let safe = self.safe;
        self.element
            .children_named("Entry")
            .map(move |element| EntryRef { safe, element })
    }

    pub fn subgroups(&self) -> impl Iterator<Item = GroupRef<'a>> + 'a {
        let safe = self.safe;
        self.element
            .children_named("Group")
            .map(move |element| GroupRef { safe, element })
    }
}

impl<'a> EntryRef<'a> {
    element_getters!();

    /// The value of the string field named `key`.
    pub fn field(&self, key: &str) -> Option<Zeroizing<String>> {
        value_of(self.element, key)?.text()
    }

    /// Whether the field is marked to be kept protected in memory.
    pub fn is_protected(&self, key: &str) -> bool {
        value_of(self.element, key).is_some_and(Element::is_protected)
    }

    pub fn title(&self) -> Option<Zeroizing<String>> {
        self.field("Title")
    }

    pub fn username(&self) -> Option<Zeroizing<String>> {
        self.field("UserName")
    }

    pub fn password(&self) -> Option<Zeroizing<String>> {
        self.field("Password")
    }

    pub fn url(&self) -> Option<Zeroizing<String>> {
        self.field("URL")
    }

    pub fn notes(&self) -> Option<Zeroizing<String>> {
        self.field("Notes")
    }

    /// The keys of the attributes the user added, in order: every field but
    /// the standard ones, the one-time password and the color.
    pub fn attribute_keys(&self) -> Vec<String> {
        let mut keys = custom_keys(self.element);
        keys.retain(|key| key != COLOR_KEY);
        keys
    }

    pub fn color(&self) -> Color {
        self.field(COLOR_KEY)
            .and_then(|text| Color::from_stored(&text))
            .unwrap_or(Color::None)
    }

    pub fn tags(&self) -> Vec<String> {
        let tags = self.element.text_of("Tags");
        if tags.is_empty() {
            return Vec::new();
        }
        tags.replace(',', ";")
            .split(';')
            .map(str::to_owned)
            .collect()
    }

    /// The one-time password field: an `otpauth://` URI or a bare secret.
    pub fn otp(&self) -> Option<Zeroizing<String>> {
        self.field(OTP_KEY).filter(|text| !text.is_empty())
    }

    /// The secret of the one-time password, if the field can be understood.
    pub fn otp_secret(&self) -> Option<Zeroizing<String>> {
        crate::otp::secret(&self.otp()?)
    }

    /// Earlier versions of the entry, oldest first.
    pub fn history(&self) -> impl Iterator<Item = EntryRef<'a>> + 'a {
        let safe = self.safe;
        history_of(self.element).map(move |element| EntryRef { safe, element })
    }

    /// The names of the attached files, in order.
    pub fn attachment_names(&self) -> Vec<String> {
        self.element
            .children_named("Binary")
            .map(|binary| binary.text_of("Key"))
            .collect()
    }

    /// The content of the attachment at this place among
    /// [`attachment_names`](Self::attachment_names); `None` if the safe does
    /// not hold it.
    pub fn attachment_data(&self, index: usize) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let Some(value) = self
            .element
            .children_named("Binary")
            .nth(index)
            .and_then(|binary| binary.child("Value"))
        else {
            return Ok(None);
        };
        match value.attribute("Ref") {
            Some(reference) => self.safe.pooled(reference),
            None => self.safe.stored(value).map(Some),
        }
    }

    /// The attached files. One whose content is not in the safe is left out
    /// here; the tree still has its reference.
    pub fn attachments(&self) -> Result<Vec<Attachment>, Error> {
        let mut out = Vec::new();
        for (index, name) in self.attachment_names().into_iter().enumerate() {
            if let Some(data) = self.attachment_data(index)? {
                out.push(Attachment { name, data });
            }
        }
        Ok(out)
    }
}

/// The base64 data of a custom icon.
pub(crate) fn icon_data(icon: &Element) -> Option<Vec<u8>> {
    let text = icon.text_of("Data");
    let text: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    (!text.is_empty())
        .then(|| BASE64.decode(text).ok())
        .flatten()
}
