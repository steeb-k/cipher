// SPDX-License-Identifier: GPL-3.0-only
//! The pool of attached files: in the inner header of KDBX 4, in
//! `Meta/Binaries` of KDBX 3.1. Entries refer to it by number.

use std::collections::BTreeSet;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use zeroize::{Zeroize, Zeroizing};

use crate::kdbx::{gunzip, gzip, InnerField};
use crate::xml::Element;
use crate::{Error, Safe};

/// A reference to nothing is moved up here when it is carried into another
/// pool, where its number might otherwise mean some other file.
pub(crate) const DANGLING: u64 = 1 << 30;

/// Call `visit` with the value of every `Ref` attribute on an attachment.
pub(crate) fn for_each_ref(element: &mut Element, visit: &mut impl FnMut(&mut String)) {
    let binary = element.name == "Binary";
    for child in element.elements_mut() {
        if binary && child.name == "Value" {
            for (name, value) in &mut child.attributes {
                if name == "Ref" {
                    visit(value);
                }
            }
        }
        for_each_ref(child, visit);
    }
}

/// The numbers referred to anywhere inside an element.
pub(crate) fn refs_in(element: &Element) -> BTreeSet<u64> {
    fn walk(element: &Element, found: &mut BTreeSet<u64>) {
        let binary = element.name == "Binary";
        for child in element.elements() {
            if binary && child.name == "Value" {
                if let Some(number) = child.attribute("Ref").and_then(|r| r.parse().ok()) {
                    found.insert(number);
                }
            }
            walk(child, found);
        }
    }
    let mut found = BTreeSet::new();
    walk(element, &mut found);
    found
}

/// Files by the number they are referred to by.
pub(crate) type Pool = Vec<(u64, Zeroizing<Vec<u8>>)>;

impl Safe {
    /// Attachment number `reference`.
    pub(crate) fn pooled(&self, reference: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        if self.version().major >= 4 {
            let index: Option<usize> = reference.parse().ok();
            return Ok(index
                .and_then(|index| self.container().binaries().nth(index))
                .map(|data| Zeroizing::new(data.to_vec())));
        }
        self.meta_binaries()
            .find(|binary| binary.attribute("ID") == Some(reference))
            .map(|binary| self.stored(binary))
            .transpose()
    }

    /// The `Binary` elements of `Meta/Binaries`.
    pub(crate) fn meta_binaries(&self) -> impl Iterator<Item = &Element> {
        self.document()
            .root
            .child("Meta")
            .and_then(|meta| meta.child("Binaries"))
            .into_iter()
            .flat_map(|binaries| binaries.children_named("Binary"))
    }

    /// Undo what pykeepass, and with it Cipher before the rewrite, does to a
    /// KDBX 3.1 safe when an attachment is deleted: the references after it are
    /// counted down, and the IDs they refer to are not. pykeepass reads such a
    /// pool by position, everyone else by ID, and shows the wrong files.
    ///
    /// Writing IDs with gaps or duplicates is the mark of pykeepass; the other
    /// programs number the pool anew whenever they save. So the position is
    /// what the references mean, unless something about them says otherwise.
    /// The numbers are put right in memory, and in the file by the next save.
    pub(crate) fn renumber_stale_pool(&mut self) {
        if self.version().major >= 4 {
            return;
        }
        let ids: Option<Vec<u64>> = self
            .meta_binaries()
            .map(|binary| binary.attribute("ID")?.parse().ok())
            .collect();
        let Some(ids) = ids else {
            return;
        };
        let stale = ids.iter().zip(0..).any(|(&id, at)| id != at);
        // pykeepass only ever removes from the pool and adds at its end with
        // the length as the ID, so no ID is lower than its position.
        let by_pykeepass = ids.iter().zip(0..).all(|(&id, at)| id >= at);
        let count = ids.len() as u64;
        let positions = refs_in(&self.document.root)
            .iter()
            .all(|&reference| reference < count);
        if !(stale && by_pykeepass && positions) {
            return;
        }
        let binaries = self
            .document
            .root
            .child_mut("Meta")
            .and_then(|meta| meta.child_mut("Binaries"));
        let files = binaries
            .into_iter()
            .flat_map(|binaries| binaries.elements_mut())
            .filter(|element| element.name == "Binary");
        for (at, binary) in files.enumerate() {
            for (name, value) in &mut binary.attributes {
                if name == "ID" {
                    *value = at.to_string();
                }
            }
        }
    }

    /// The content of an element that holds a file in base64, or, if it is
    /// protected, the file itself.
    pub(crate) fn stored(&self, element: &Element) -> Result<Zeroizing<Vec<u8>>, Error> {
        let data = if element.is_protected() {
            element.bytes()
        } else {
            let text: Vec<u8> = element
                .bytes()
                .iter()
                .copied()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect();
            Zeroizing::new(
                BASE64
                    .decode(text)
                    .map_err(|_| Error::Damaged("an attachment is not base64"))?,
            )
        };
        let compressed = element
            .attribute("Compressed")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
        if compressed && !data.is_empty() {
            gunzip(&data, self.limits.max_payload)
        } else {
            Ok(data)
        }
    }

    /// Every file in the pool with the number it is referred to by.
    pub(crate) fn pool(&self) -> Result<Pool, Error> {
        if self.version().major >= 4 {
            return Ok((0..)
                .zip(self.container().binaries())
                .map(|(number, data)| (number, Zeroizing::new(data.to_vec())))
                .collect());
        }
        let mut out = Vec::new();
        for binary in self.meta_binaries() {
            if let Some(number) = binary.attribute("ID").and_then(|id| id.parse().ok()) {
                out.push((number, self.stored(binary)?));
            }
        }
        Ok(out)
    }

    /// Put a file into the pool and return its number. `flags` is the KDBX 4
    /// flags byte; 1 asks for protection in memory.
    pub(crate) fn pool_add(&mut self, data: &[u8], flags: u8) -> Result<u64, Error> {
        if self.version().major >= 4 {
            let number = self.container.binaries().count() as u64;
            let mut field = Vec::with_capacity(data.len() + 1);
            field.push(flags);
            field.extend_from_slice(data);
            let inner = &mut self.container.inner;
            let at = inner
                .iter()
                .position(|field| field.id == InnerField::END)
                .unwrap_or(inner.len());
            inner.insert(
                at,
                InnerField {
                    id: InnerField::BINARY,
                    data: field,
                },
            );
            return Ok(number);
        }
        let number = self
            .meta_binaries()
            .filter_map(|binary| binary.attribute("ID")?.parse::<u64>().ok())
            .max()
            .map_or(0, |highest| highest.saturating_add(1));
        let mut element = Element::leaf("Binary", BASE64.encode(&*gzip(data)?));
        element.attributes = vec![
            ("ID".into(), number.to_string()),
            ("Compressed".into(), "True".into()),
        ];
        self.document
            .root
            .ensure_child("Meta")
            .ensure_child("Binaries")
            .push(element);
        Ok(number)
    }

    /// The KDBX 4 flags byte of a file; 1 for KDBX 3.1.
    pub(crate) fn pool_flags(&self, number: u64) -> u8 {
        usize::try_from(number)
            .ok()
            .filter(|_| self.version().major >= 4)
            .and_then(|number| {
                self.container
                    .inner
                    .iter()
                    .filter(|field| field.id == InnerField::BINARY)
                    .nth(number)
            })
            .and_then(|field| field.data.first().copied())
            .unwrap_or(1)
    }

    /// Of these files, remove those that nothing refers to any more, and give
    /// the ones after them their new numbers. Files that were already unused
    /// before are not among the candidates and stay.
    pub(crate) fn release(&mut self, candidates: &BTreeSet<u64>) {
        // Highest first, so that the numbers still to come do not move.
        for &number in candidates.iter().rev() {
            if refs_in(&self.document.root).contains(&number) {
                continue;
            }
            if !self.pool_remove(number) {
                continue;
            }
            for_each_ref(&mut self.document.root, &mut |reference| {
                if let Ok(other) = reference.parse::<u64>() {
                    if other > number && other < DANGLING {
                        *reference = (other - 1).to_string();
                    }
                }
            });
        }
    }

    fn pool_remove(&mut self, number: u64) -> bool {
        if self.version().major >= 4 {
            let at = usize::try_from(number).ok().and_then(|number| {
                self.container
                    .inner
                    .iter()
                    .enumerate()
                    .filter(|(_, field)| field.id == InnerField::BINARY)
                    .nth(number)
                    .map(|(at, _)| at)
            });
            let Some(at) = at else {
                return false;
            };
            self.container.inner.remove(at).data.zeroize();
            return true;
        }
        // The numbers of KDBX 3.1 are written out, and pykeepass expects them
        // to be contiguous.
        let ids: Vec<Option<u64>> = self
            .meta_binaries()
            .map(|binary| binary.attribute("ID").and_then(|id| id.parse().ok()))
            .collect();
        if !ids.contains(&Some(number)) {
            return false;
        }
        let Some(binaries) = self
            .document
            .root
            .child_mut("Meta")
            .and_then(|meta| meta.child_mut("Binaries"))
        else {
            return false;
        };
        let at = binaries.children.iter().position(|node| {
            matches!(node, crate::xml::Node::Element(e)
                if e.name == "Binary" && e.attribute("ID") == Some(&number.to_string()))
        });
        let Some(at) = at else {
            return false;
        };
        binaries.children.remove(at);
        for binary in binaries.elements_mut() {
            for (name, value) in &mut binary.attributes {
                if name == "ID" {
                    if let Ok(other) = value.parse::<u64>() {
                        if other > number {
                            *value = (other - 1).to_string();
                        }
                    }
                }
            }
        }
        true
    }
}
