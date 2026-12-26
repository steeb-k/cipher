// SPDX-License-Identifier: GPL-3.0-only
//! The text and JSON reports.

use std::{collections::BTreeMap, fmt::Write as _, path::Path};

use serde::Serialize;

use crate::{
    compare::{AttachmentStats, Document, Finding, Kind},
    kdbx::Header,
};

const EXAMPLES: usize = 3;

#[derive(Serialize)]
struct Group {
    kind: Kind,
    pattern: String,
    count: usize,
}

fn group(findings: &[Finding]) -> BTreeMap<(Kind, &str), Vec<&Finding>> {
    let mut groups: BTreeMap<(Kind, &str), Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        groups.entry((f.kind, &f.pattern)).or_default().push(f);
    }
    groups
}

/// Differences that follow from converting KDBX 3 to 4, or from how the
/// comparison itself works.
fn remark(pattern: &str) -> &'static str {
    if pattern.ends_with("/Meta/HeaderHash") {
        " (KDBX 3 only; KDBX 4 authenticates the header instead)"
    } else {
        ""
    }
}

pub fn findings_text(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "No differences in the XML.\n".into();
    }
    let mut out = String::new();
    let mut last = None;
    for ((kind, pattern), list) in group(findings) {
        if last != Some(kind) {
            let title = match kind {
                Kind::Missing => "MISSING after rewrite",
                Kind::Added => "ADDED by rewrite",
                Kind::Changed => "CHANGED",
                Kind::Reordered => "REORDERED",
            };
            let _ = writeln!(out, "\n== {title} ==");
            last = Some(kind);
        }
        let _ = writeln!(out, "{:>6} x {pattern}{}", list.len(), remark(pattern));
        for f in list.iter().take(EXAMPLES) {
            let _ = writeln!(out, "           at {}", f.path);
            if let Some(v) = &f.before {
                let _ = writeln!(out, "             before: {v}");
            }
            if let Some(v) = &f.after {
                let _ = writeln!(out, "             after:  {v}");
            }
        }
        if list.len() > EXAMPLES {
            let _ = writeln!(
                out,
                "           ... {} more in the JSON report",
                list.len() - EXAMPLES
            );
        }
    }
    out
}

#[derive(Serialize)]
pub struct Report {
    file: String,
    error: Option<String>,
    header_before: Header,
    header_after: Header,
    attachments_before: AttachmentStats,
    attachments_after: AttachmentStats,
    attachment_contents_lost: Vec<String>,
    groups: Vec<Group>,
    findings: Vec<Finding>,
}

impl Report {
    pub fn new(
        path: &Path,
        header_before: Header,
        header_after: Header,
        before: &Document,
        after: &Document,
        findings: Vec<Finding>,
    ) -> Self {
        Self {
            file: path.display().to_string(),
            error: None,
            header_before,
            header_after,
            attachments_before: before.attachments.clone(),
            attachments_after: after.attachments.clone(),
            attachment_contents_lost: before
                .contents
                .difference(&after.contents)
                .cloned()
                .collect(),
            groups: group(&findings)
                .into_iter()
                .map(|((kind, pattern), list)| Group {
                    kind,
                    pattern: pattern.to_owned(),
                    count: list.len(),
                })
                .collect(),
            findings,
        }
    }

    pub fn failed(path: &Path, error: String) -> Self {
        Self {
            file: path.display().to_string(),
            error: Some(error),
            header_before: Header::new(),
            header_after: Header::new(),
            attachments_before: AttachmentStats::default(),
            attachments_after: AttachmentStats::default(),
            attachment_contents_lost: Vec::new(),
            groups: Vec::new(),
            findings: Vec::new(),
        }
    }

    fn header_changes(&self) -> Vec<String> {
        let keys: std::collections::BTreeSet<&String> = self
            .header_before
            .keys()
            .chain(self.header_after.keys())
            .collect();
        keys.into_iter()
            .filter(|k| self.header_before.get(*k) != self.header_after.get(*k))
            .cloned()
            .collect()
    }

    fn count(&self, kind: Kind) -> usize {
        self.findings.iter().filter(|f| f.kind == kind).count()
    }

    pub fn summary(&self) -> String {
        match &self.error {
            Some(e) => format!("{}: FAILED: {e}", self.file),
            None => format!(
                "{}: {} -> {}; missing {}, added {}, changed {}, reordered {}, header settings changed: {}",
                self.file,
                self.header_before.get("version").map_or("?", String::as_str),
                self.header_after.get("version").map_or("?", String::as_str),
                self.count(Kind::Missing),
                self.count(Kind::Added),
                self.count(Kind::Changed),
                self.count(Kind::Reordered),
                match self.header_changes() {
                    c if c.is_empty() => "none".to_owned(),
                    c => c.join(", "),
                },
            ),
        }
    }

    pub fn text(&self) -> String {
        let mut out = format!("{}\n", self.summary());
        if self.error.is_some() {
            return out;
        }
        let _ = writeln!(out, "\n== Header (before | after) ==");
        let keys: std::collections::BTreeSet<&String> = self
            .header_before
            .keys()
            .chain(self.header_after.keys())
            .collect();
        for key in keys {
            let a = self.header_before.get(key).map_or("-", String::as_str);
            let b = self.header_after.get(key).map_or("-", String::as_str);
            let mark = if a == b { " " } else { "*" };
            let _ = writeln!(out, "{mark} {key}: {a} | {b}");
        }
        let (a, b) = (&self.attachments_before, &self.attachments_after);
        let _ = writeln!(
            out,
            "\n== Attachments (before | after) ==\n  references from entries and history: {} | {}\n  distinct contents: {} | {}\n  unreferenced pool items: {} | {}",
            a.references, b.references, a.distinct_contents, b.distinct_contents, a.unreferenced, b.unreferenced
        );
        for content in &self.attachment_contents_lost {
            let _ = writeln!(out, "  content lost: {content}");
        }
        out.push_str(&findings_text(&self.findings));
        out
    }
}
