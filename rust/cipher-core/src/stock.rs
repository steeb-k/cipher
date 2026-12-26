// SPDX-License-Identifier: GPL-3.0-only
//! The tree of a new safe: that of `data/database.kdbx`, the database the
//! Python application copies, with a new UUID and new times.

use crate::id::Uuid;
use crate::time::Time;
use crate::xml::{Document, Element};
use crate::Error;

const NIL: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

pub(crate) fn document(name: &str) -> Result<Document, Error> {
    let now = Time::now().encode(4);
    let leaf = |name: &str, text: &str| Element::leaf(name, text);
    let time = |name: &str| Element::leaf(name, now.clone());

    let protection = [
        ("ProtectTitle", "False"),
        ("ProtectUserName", "False"),
        ("ProtectPassword", "True"),
        ("ProtectURL", "False"),
        ("ProtectNotes", "False"),
    ];
    let meta = Element::with_children(
        "Meta",
        vec![
            leaf("Generator", "KeePassXC"),
            leaf("DatabaseName", name),
            time("DatabaseNameChanged"),
            leaf("DatabaseDescription", ""),
            time("DatabaseDescriptionChanged"),
            leaf("DefaultUserName", ""),
            time("DefaultUserNameChanged"),
            leaf("MaintenanceHistoryDays", "365"),
            leaf("Color", ""),
            time("MasterKeyChanged"),
            leaf("MasterKeyChangeRec", "-1"),
            leaf("MasterKeyChangeForce", "-1"),
            Element::with_children(
                "MemoryProtection",
                protection
                    .iter()
                    .map(|(name, value)| leaf(name, value))
                    .collect(),
            ),
            leaf("CustomIcons", ""),
            leaf("RecycleBinEnabled", "True"),
            leaf("RecycleBinUUID", NIL),
            time("RecycleBinChanged"),
            leaf("EntryTemplatesGroup", NIL),
            time("EntryTemplatesGroupChanged"),
            leaf("LastSelectedGroup", NIL),
            leaf("LastTopVisibleGroup", NIL),
            leaf("HistoryMaxItems", "10"),
            leaf("HistoryMaxSize", "6291456"),
            time("SettingsChanged"),
        ],
    );
    let times = Element::with_children(
        "Times",
        vec![
            time("LastModificationTime"),
            time("CreationTime"),
            time("LastAccessTime"),
            time("ExpiryTime"),
            leaf("Expires", "False"),
            leaf("UsageCount", "0"),
            time("LocationChanged"),
        ],
    );
    let group = Element::with_children(
        "Group",
        vec![
            leaf("UUID", &Uuid::random()?.encode()),
            leaf("Name", "Root"),
            leaf("Notes", ""),
            leaf("IconID", "48"),
            times,
            leaf("IsExpanded", "True"),
            leaf("DefaultAutoTypeSequence", ""),
            leaf("EnableAutoType", "null"),
            leaf("EnableSearching", "null"),
            leaf("LastTopVisibleEntry", NIL),
        ],
    );
    Ok(Document {
        byte_order_mark: false,
        declaration: Some(r#"xml version="1.0" encoding="utf-8" standalone="yes""#.into()),
        prolog: Vec::new(),
        root: Element::with_children(
            "KeePassFile",
            vec![
                meta,
                Element::with_children("Root", vec![group, leaf("DeletedObjects", "")]),
            ],
        ),
        epilog: Vec::new(),
    })
}
