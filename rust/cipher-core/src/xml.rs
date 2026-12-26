// SPDX-License-Identifier: GPL-3.0-only
//! The XML of a safe as a complete tree.
//!
//! Nothing is interpreted: every element, attribute, text and comment is kept
//! in order, known or not. The only change is that the content of elements
//! marked `Protected="True"` is decrypted while reading and encrypted while
//! writing, both in document order, which is the order of the key stream.
//!
//! A write followed by a read gives an equal tree. The bytes may differ from
//! the file that was read in ways that XML says do not matter: quoting, which
//! characters are written as references, line ends and `<a></a>` for `<a/>`.
//!
//! Limits: the XML has to be UTF-8, entities defined in a DTD are not
//! expanded, and elements may be nested [`MAX_DEPTH`] deep.

use std::fmt;

use base64::{
    alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD as BASE64},
    engine::DecodePaddingMode,
    Engine as _,
};
use quick_xml::{events::BytesStart, events::Event, Reader};
use zeroize::Zeroizing;

use crate::kdbx::InnerStream;
use crate::Error;

/// Far deeper than any group tree, and shallow enough to walk recursively.
/// libxml2, which pykeepass uses, stops at 256.
pub const MAX_DEPTH: usize = 1024;

/// Whoever marked a value as protected has encrypted it, so decode what can be
/// decoded, or the key stream is out of step for everything that follows. All
/// programs ignore the unused bits of the last character. Missing padding is
/// decoded by KeePassXC and KeePassDX, while KeePass refuses the file.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The plain content of a protected element. Wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Protected(Zeroizing<Vec<u8>>);

impl Protected {
    pub fn new(plain: Vec<u8>) -> Self {
        Self(Zeroizing::new(plain))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Protected {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Protected(..)")
    }
}

/// A part of the document. `Debug` shows no content.
#[derive(Clone, PartialEq, Eq)]
pub enum Node {
    Element(Element),
    /// Text with references resolved and line ends normalized.
    Text(String),
    Protected(Protected),
    CData(String),
    Comment(String),
    /// What is between `<?` and `?>`.
    Instruction(String),
    /// What follows `<!DOCTYPE`.
    Doctype(String),
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Element(element) => element.fmt(f),
            Self::Text(text) => write!(f, "Text({} bytes)", text.len()),
            Self::Protected(value) => value.fmt(f),
            Self::CData(text) => write!(f, "CData({} bytes)", text.len()),
            Self::Comment(_) => f.write_str("Comment"),
            Self::Instruction(_) => f.write_str("Instruction"),
            Self::Doctype(_) => f.write_str("Doctype"),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Element {
    pub name: String,
    /// Names and unescaped values, in order.
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl fmt::Debug for Element {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Element")
            .field("name", &self.name)
            .field("children", &self.children)
            .finish_non_exhaustive()
    }
}

impl Element {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn is_protected(&self) -> bool {
        self.attribute("Protected")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(element) => Some(element),
            _ => None,
        })
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.elements().filter(move |element| element.name == name)
    }

    /// The first child element of that name.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.elements().find(|element| element.name == name)
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut Element> {
        self.children.iter_mut().find_map(|node| match node {
            Node::Element(element) if element.name == name => Some(element),
            _ => None,
        })
    }

    /// The text of the first child element of that name; empty if there is
    /// none or it is not text.
    pub(crate) fn text_of(&self, name: &str) -> String {
        self.child(name)
            .and_then(Element::text)
            .map(|text| text.to_string())
            .unwrap_or_default()
    }

    pub fn elements_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|node| match node {
            Node::Element(element) => Some(element),
            _ => None,
        })
    }

    /// Append a child element.
    pub(crate) fn push(&mut self, element: Element) {
        self.children.push(Node::Element(element));
    }

    /// An element holding one text.
    pub(crate) fn leaf(name: &str, text: impl Into<String>) -> Self {
        let mut element = Self::new(name);
        element.set_text(text);
        element
    }

    pub(crate) fn with_children(name: &str, children: Vec<Element>) -> Self {
        let mut element = Self::new(name);
        element.children = children.into_iter().map(Node::Element).collect();
        element
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.children
            .iter()
            .position(|node| matches!(node, Node::Element(element) if element.name == name))
    }

    /// The first child element of that name, appended if there is none.
    pub(crate) fn ensure_child(&mut self, name: &str) -> &mut Element {
        let at = match self.position(name) {
            Some(at) => at,
            None => {
                self.push(Element::new(name));
                self.children.len() - 1
            }
        };
        match &mut self.children[at] {
            Node::Element(element) => element,
            _ => unreachable!("the position of an element"),
        }
    }

    /// Remove the first child element of that name.
    pub(crate) fn take_child(&mut self, name: &str) -> Option<Element> {
        let at = self.position(name)?;
        match self.children.remove(at) {
            Node::Element(element) => Some(element),
            _ => None,
        }
    }

    /// Set the text of a child where it is, appending the child if missing.
    pub(crate) fn set_child_text(&mut self, name: &str, text: impl Into<String>) {
        self.ensure_child(name).set_text(text);
    }

    /// Set the text of a child and move it to the end, as pykeepass does when
    /// it replaces an element. The element itself is kept, so attributes
    /// and anything else in it that is not known here survive.
    pub(crate) fn set_child_text_last(&mut self, name: &str, text: impl Into<String>) {
        let mut child = self.take_child(name).unwrap_or_else(|| Element::new(name));
        child.set_text(text);
        self.push(child);
    }

    /// The content as bytes: the text, or the plain content if protected.
    pub fn bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        for node in &self.children {
            match node {
                Node::Text(text) | Node::CData(text) => out.extend_from_slice(text.as_bytes()),
                Node::Protected(value) => out.extend_from_slice(value.expose()),
                _ => {}
            }
        }
        out
    }

    /// The content as text, or `None` if protected content is not UTF-8.
    pub fn text(&self) -> Option<Zeroizing<String>> {
        std::str::from_utf8(&self.bytes())
            .ok()
            .map(|text| Zeroizing::new(text.to_owned()))
    }

    /// Replace the content with one text. In a protected element it is kept
    /// protected; elsewhere, characters that XML cannot hold are dropped, as
    /// KeePass, KeePassXC and KeePassDX do.
    pub fn set_text(&mut self, text: impl Into<String>) {
        let mut text = text.into();
        let node = if self.is_protected() {
            Node::Protected(Protected::new(text.into_bytes()))
        } else {
            text.retain(allowed);
            Node::Text(text)
        };
        self.children = vec![node];
        join_texts(&mut self.children);
    }
}

/// A whole document.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Document {
    /// Whether the file started with a byte order mark.
    pub byte_order_mark: bool,
    /// What is between `<?` and `?>` in the XML declaration.
    pub declaration: Option<String>,
    /// Comments, white space and such before and after the root element.
    pub prolog: Vec<Node>,
    pub root: Element,
    pub epilog: Vec<Node>,
}

/// Join texts that are next to each other and drop empty ones, as reading the
/// written XML would. Removing an element between two texts leaves such a pair.
fn join_texts(nodes: &mut Vec<Node>) {
    let mut joined: Vec<Node> = Vec::with_capacity(nodes.len());
    for mut node in nodes.drain(..) {
        match (&mut node, joined.last_mut()) {
            (Node::Text(text), Some(Node::Text(before))) => {
                before.push_str(text);
                continue;
            }
            (Node::Text(text), _) if text.is_empty() => continue,
            (Node::Protected(value), _) if value.expose().is_empty() => continue,
            (Node::Element(element), _) => join_texts(&mut element.children),
            _ => {}
        }
        joined.push(node);
    }
    *nodes = joined;
}

/// Whether XML 1.0 can hold this character at all.
fn allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{fffe}' && c != '\u{ffff}')
}

/// XML turns every kind of line end into a line feed before anything else.
fn normalize_line_ends(text: &str) -> String {
    if text.contains('\r') {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        text.to_owned()
    }
}

struct Parser<'a> {
    stream: &'a mut InnerStream,
    stack: Vec<Element>,
    root: Option<Element>,
    prolog: Vec<Node>,
    epilog: Vec<Node>,
    position: u64,
}

impl Parser<'_> {
    fn error(&self, reason: &'static str) -> Error {
        Error::Xml {
            reason,
            position: self.position,
        }
    }

    fn element(&self, start: &BytesStart) -> Result<Element, Error> {
        let mut element = Element::new(start.name().as_ref());
        if element.name.is_empty() {
            return Err(self.error("an element without a name"));
        }
        for attribute in start.attributes() {
            let attribute = attribute.map_err(|_| self.error("a malformed attribute"))?;
            // Literal white space in a value stands for a space.
            let value = normalize_line_ends(&attribute.value).replace(['\t', '\n'], " ");
            let value = quick_xml::escape::unescape(&value)
                .map_err(|_| self.error("a malformed reference in an attribute"))?
                .into_owned();
            element
                .attributes
                .push((attribute.key.as_ref().to_owned(), value));
        }
        Ok(element)
    }

    fn open(&mut self, element: Element) -> Result<(), Error> {
        if self.stack.is_empty() && self.root.is_some() {
            return Err(self.error("a second root element"));
        }
        if self.stack.len() >= MAX_DEPTH {
            return Err(self.error("elements nested too deeply"));
        }
        self.stack.push(element);
        Ok(())
    }

    fn close(&mut self) -> Result<(), Error> {
        let mut element = self
            .stack
            .pop()
            .ok_or_else(|| self.error("an end tag without a start tag"))?;
        self.unprotect(&mut element)?;
        match self.stack.last_mut() {
            Some(parent) => parent.children.push(Node::Element(element)),
            None => self.root = Some(element),
        }
        Ok(())
    }

    /// Decrypt the content of a protected element. Protected elements hold no
    /// elements, so closing order is document order.
    fn unprotect(&mut self, element: &mut Element) -> Result<(), Error> {
        if !element.is_protected() || element.elements().next().is_some() {
            return Ok(());
        }
        let encoded: String = element
            .bytes()
            .iter()
            .filter(|byte| !byte.is_ascii_whitespace())
            .map(|&byte| char::from(byte))
            .collect();
        // Content that is not base64 was never encrypted: leave it alone, and
        // do not use up any of the key stream on it.
        let Ok(mut plain) = LENIENT.decode(&encoded) else {
            return Ok(());
        };
        if plain.is_empty() {
            return Ok(());
        }
        self.stream.apply(&mut plain)?;
        let mut value = Some(Node::Protected(Protected::new(plain)));
        element.children = std::mem::take(&mut element.children)
            .into_iter()
            .filter_map(|node| match node {
                Node::Text(_) | Node::CData(_) => value.take(),
                other => Some(other),
            })
            .collect();
        Ok(())
    }

    /// Where a node that is not an element goes.
    fn add(&mut self, node: Node) {
        match self.stack.last_mut() {
            Some(parent) => parent.children.push(node),
            None if self.root.is_none() => self.prolog.push(node),
            None => self.epilog.push(node),
        }
    }

    /// Text comes in pieces around references; join them.
    fn text(&mut self, piece: &str) -> Result<(), Error> {
        if piece.is_empty() {
            return Ok(());
        }
        if self.stack.is_empty() && !piece.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) {
            return Err(self.error("text outside the root element"));
        }
        let siblings = match self.stack.last_mut() {
            Some(parent) => &mut parent.children,
            None if self.root.is_none() => &mut self.prolog,
            None => &mut self.epilog,
        };
        match siblings.last_mut() {
            Some(Node::Text(text)) => text.push_str(piece),
            _ => siblings.push(Node::Text(piece.to_owned())),
        }
        Ok(())
    }
}

impl Document {
    /// Read stored XML, decrypting protected content with `stream`.
    pub fn parse(xml: &[u8], stream: &mut InnerStream) -> Result<Self, Error> {
        let bad = |reason, position| Error::Xml { reason, position };
        let text = std::str::from_utf8(xml)
            .map_err(|error| bad("it is not UTF-8", error.valid_up_to() as u64))?;
        let (byte_order_mark, text) = match text.strip_prefix('\u{feff}') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        // The one character that could not be written back, even as a reference.
        if let Some(at) = text.find('\0') {
            return Err(bad("it holds a NUL character", at as u64));
        }
        let mut reader = Reader::from_str(text);
        let mut parser = Parser {
            stream,
            stack: Vec::new(),
            root: None,
            prolog: Vec::new(),
            epilog: Vec::new(),
            position: 0,
        };
        let mut declaration = None;
        loop {
            let event = reader
                .read_event()
                .map_err(|_| bad("it is not well formed", reader.error_position()))?;
            parser.position = reader.buffer_position();
            match event {
                Event::Eof => break,
                Event::Start(start) => {
                    let element = parser.element(&start)?;
                    parser.open(element)?;
                }
                Event::Empty(start) => {
                    let element = parser.element(&start)?;
                    parser.open(element)?;
                    parser.close()?;
                }
                Event::End(_) => parser.close()?,
                Event::Text(content) => parser.text(&normalize_line_ends(&content))?,
                Event::GeneralRef(reference) => {
                    let character = reference
                        .resolve_char_ref()
                        .map_err(|_| parser.error("a bad character reference"))?;
                    let mut buffer = [0; 4];
                    let resolved = match character {
                        Some(character) => character.encode_utf8(&mut buffer),
                        None => quick_xml::escape::resolve_predefined_entity(&reference)
                            .ok_or_else(|| parser.error("an unknown entity"))?,
                    };
                    if parser.stack.is_empty() {
                        return Err(parser.error("a reference outside the root element"));
                    }
                    parser.text(resolved)?;
                }
                Event::CData(content) => {
                    if parser.stack.is_empty() {
                        return Err(parser.error("CDATA outside the root element"));
                    }
                    parser.add(Node::CData(normalize_line_ends(&content)));
                }
                Event::Comment(content) => {
                    parser.add(Node::Comment(normalize_line_ends(&content)));
                }
                Event::PI(content) => {
                    parser.add(Node::Instruction(normalize_line_ends(&content)));
                }
                Event::DocType(content) => {
                    parser.add(Node::Doctype(normalize_line_ends(&content)));
                }
                Event::Decl(content) => {
                    // What is written back is UTF-8, so it must not say otherwise.
                    let other = content.encoding().is_some_and(|encoding| {
                        !encoding.is_ok_and(|name| name.eq_ignore_ascii_case("utf-8"))
                    });
                    declaration = Some(if other {
                        r#"xml version="1.0" encoding="utf-8""#.to_owned()
                    } else {
                        normalize_line_ends(&content)
                    });
                }
            }
        }
        if !parser.stack.is_empty() {
            return Err(parser.error("it is cut short"));
        }
        let root = parser
            .root
            .take()
            .ok_or_else(|| parser.error("there is no root element"))?;
        Ok(Self {
            byte_order_mark,
            declaration,
            prolog: parser.prolog,
            root,
            epilog: parser.epilog,
        })
    }

    /// Make the tree what reading its XML would give, as far as edits can have
    /// split or emptied texts.
    pub(crate) fn join_texts(&mut self) {
        join_texts(&mut self.prolog);
        join_texts(&mut self.root.children);
        join_texts(&mut self.epilog);
    }

    /// Write the XML, encrypting protected content with `stream`.
    ///
    /// This does not check that the tree can be read back;
    /// [`Safe::serialize`](crate::Safe::serialize) does.
    pub fn serialize(&self, stream: &mut InnerStream) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut out = Zeroizing::new(String::new());
        if self.byte_order_mark {
            out.push('\u{feff}');
        }
        if let Some(declaration) = &self.declaration {
            out.push_str("<?");
            out.push_str(declaration);
            out.push_str("?>");
        }
        for node in &self.prolog {
            write_node(&mut out, node, stream)?;
        }
        write_element(&mut out, &self.root, stream)?;
        for node in &self.epilog {
            write_node(&mut out, node, stream)?;
        }
        Ok(Zeroizing::new(std::mem::take(&mut *out).into_bytes()))
    }
}

fn escape(out: &mut String, text: &str, attribute: bool) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\n' if !attribute => out.push('\n'),
            '\t' if !attribute => out.push('\t'),
            // Would not survive being read again if written literally.
            c if c < ' ' => {
                out.push_str("&#");
                out.push_str(&u32::from(c).to_string());
                out.push(';');
            }
            c => out.push(c),
        }
    }
}

fn write_node(out: &mut String, node: &Node, stream: &mut InnerStream) -> Result<(), Error> {
    let mut wrap = |start: &str, content: &str, end: &str| {
        out.push_str(start);
        out.push_str(content);
        out.push_str(end);
    };
    match node {
        Node::Element(element) => write_element(out, element, stream)?,
        Node::Text(text) => escape(out, text, false),
        Node::Protected(value) => {
            let mut hidden = value.expose().to_vec();
            stream.apply(&mut hidden)?;
            BASE64.encode_string(&hidden, out);
        }
        Node::CData(text) => wrap("<![CDATA[", text, "]]>"),
        Node::Comment(text) => wrap("<!--", text, "-->"),
        Node::Instruction(text) => wrap("<?", text, "?>"),
        Node::Doctype(text) => wrap("<!DOCTYPE ", text, ">"),
    }
    Ok(())
}

fn write_element(
    out: &mut String,
    element: &Element,
    stream: &mut InnerStream,
) -> Result<(), Error> {
    out.push('<');
    out.push_str(&element.name);
    for (name, value) in &element.attributes {
        out.push(' ');
        out.push_str(name);
        out.push_str("=\"");
        escape(out, value, true);
        out.push('"');
    }
    if element.children.is_empty() {
        out.push_str("/>");
        return Ok(());
    }
    out.push('>');
    for node in &element.children {
        write_node(out, node, stream)?;
    }
    out.push_str("</");
    out.push_str(&element.name);
    out.push('>');
    Ok(())
}
