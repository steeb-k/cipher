// SPDX-License-Identifier: GPL-3.0-only
//! Measure what a read and write through cipher-core loses or changes.

mod compare;
mod kdbx;
mod report;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{anyhow, bail, Context, Result};
use cipher_core::{Credentials, KdfSeed, KeySource, Safe};
use clap::Parser;
use serde::Deserialize;

use report::Report;

#[derive(Parser)]
#[command(about = "Read KDBX files, write them back and report what changed")]
struct Args {
    /// Directories to take .kdbx files from (not searched below), or files.
    inputs: Vec<PathBuf>,
    /// TOML or JSON file with passwords and key files.
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Where to write the reports.
    #[arg(long, required_unless_present = "diff")]
    out: Option<PathBuf>,
    /// Leave names and values out of the reports.
    #[arg(long)]
    redact: bool,
    /// Also write the decrypted XML from before and after. It holds every
    /// password in plain text: use on lab data only.
    #[arg(long)]
    dump_xml: bool,
    /// Save with a new KDF seed instead of keeping it.
    #[arg(long)]
    rotate_seed: bool,
    /// Also write the rewritten safe, to open with other programs.
    #[arg(long)]
    keep_rewritten: bool,
    /// Compare two files instead: decrypted XML (as written by --dump-xml) or
    /// .kdbx, unlocked as the manifest says.
    #[arg(long, num_args = 2, value_names = ["BEFORE", "AFTER"])]
    diff: Option<Vec<PathBuf>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    default_password: Option<String>,
    default_key_file: Option<PathBuf>,
    #[serde(default)]
    files: BTreeMap<String, ManifestEntry>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    password: Option<String>,
    key_file: Option<PathBuf>,
    /// Unlock with the key file alone.
    #[serde(default)]
    no_password: bool,
    /// Ignore `default_key_file` for this file.
    #[serde(default)]
    no_key_file: bool,
}

impl Manifest {
    fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading manifest {}", path.display()))?;
        // Parser messages quote the offending line, which may hold a password.
        let mut manifest: Self = if path.extension().is_some_and(|e| e == "json") {
            match serde_json::from_str(&text) {
                Ok(m) => m,
                Err(e) => bail!("bad manifest at line {}", e.line()),
            }
        } else {
            match toml::from_str::<Self>(&text) {
                Ok(m) => m,
                Err(e) => bail!("bad manifest: {}", e.message()),
            }
        };
        let base = path.parent().unwrap_or(Path::new("."));
        let fix = |p: &mut Option<PathBuf>| {
            if let Some(p) = p {
                *p = base.join(&p);
            }
        };
        fix(&mut manifest.default_key_file);
        for entry in manifest.files.values_mut() {
            fix(&mut entry.key_file);
        }
        Ok(manifest)
    }

    /// Looked up by full path first, then by file name. The environment
    /// variable SAFE_PASSWORD stands in when nothing else gives a password.
    fn credentials(&self, path: &Path) -> Result<Credentials> {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let entry = self
            .files
            .get(&path.display().to_string())
            .or_else(|| self.files.get(name));
        let password = if entry.is_some_and(|e| e.no_password) {
            None
        } else {
            entry
                .and_then(|e| e.password.clone())
                .or_else(|| self.default_password.clone())
                .or_else(|| std::env::var("SAFE_PASSWORD").ok())
        };
        let default_key_file = match entry {
            Some(e) if e.no_key_file => None,
            _ => self.default_key_file.as_ref(),
        };
        let key_file = entry
            .and_then(|e| e.key_file.as_ref())
            .or(default_key_file)
            .map(|p| fs::read(p).with_context(|| format!("reading key file {}", p.display())))
            .transpose()?;
        let credentials = Credentials::new(password);
        Ok(match key_file {
            Some(bytes) => credentials.with_key(bytes, KeySource::Fixed),
            None => credentials,
        })
    }
}

fn gather(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for input in inputs {
        if input.is_dir() {
            let mut found: Vec<PathBuf> = fs::read_dir(input)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("kdbx"))
                })
                .collect();
            found.sort();
            files.extend(found);
        } else {
            files.push(input.clone());
        }
    }
    if files.is_empty() {
        bail!("no .kdbx files found");
    }
    Ok(files)
}

fn process(
    path: &Path,
    args: &Args,
    manifest: &Manifest,
    out: &Path,
    stem: &str,
) -> Result<Report> {
    let credentials = manifest.credentials(path)?;

    let original = fs::read(path)?;
    let mut safe = Safe::open(&original, credentials.clone()).context("open")?;
    let seed = if args.rotate_seed {
        KdfSeed::Rotate
    } else {
        KdfSeed::Keep
    };
    let written = safe.serialize(seed).context("save")?;
    Safe::open(&written, credentials.clone()).context("reopen what was written")?;

    if args.keep_rewritten {
        fs::write(out.join(format!("{stem}.rewritten.kdbx")), &written)?;
    }

    let before = kdbx::decode(&original, &credentials).context("reading the original")?;
    let after = kdbx::decode(&written, &credentials).context("reading the rewritten")?;

    if args.dump_xml {
        fs::write(out.join(format!("{stem}.before.xml")), &before.xml)?;
        fs::write(out.join(format!("{stem}.after.xml")), &after.xml)?;
    }

    let a = compare::load(&before.xml, &before.attachments)?;
    let b = compare::load(&after.xml, &after.attachments)?;
    let mut comparer = compare::Comparer::new(args.redact);
    comparer.compare(&a, &b);

    Ok(Report::new(
        path,
        before.header,
        after.header,
        &a,
        &b,
        comparer.findings,
    ))
}

fn run(args: &Args) -> Result<bool> {
    let manifest = match &args.manifest {
        Some(path) => Manifest::load(path)?,
        None => Manifest::default(),
    };
    if let Some(pair) = &args.diff {
        let load = |p: &Path| -> Result<_> {
            if !p
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("kdbx"))
            {
                let document = compare::load(&fs::read_to_string(p)?, &[])?;
                return Ok((kdbx::Header::new(), document));
            }
            let c = manifest.credentials(p)?;
            let d = kdbx::decode(&fs::read(p)?, &c)?;
            Ok((d.header, compare::load(&d.xml, &d.attachments)?))
        };
        let ((header_a, a), (header_b, b)) = (load(&pair[0])?, load(&pair[1])?);
        let mut comparer = compare::Comparer::new(args.redact);
        comparer.compare(&a, &b);
        let report = Report::new(&pair[0], header_a, header_b, &a, &b, comparer.findings);
        print!("{}", report.text());
        return Ok(true);
    }

    let out = args.out.as_deref().context("--out is required")?;
    fs::create_dir_all(out)?;

    let mut all_ok = true;
    let mut used: BTreeMap<String, usize> = BTreeMap::new();
    for path in gather(&args.inputs)? {
        // Files of the same name in different directories must not collide.
        let parent = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .unwrap_or("dir");
        let file = path.file_stem().and_then(|n| n.to_str()).unwrap_or("safe");
        let mut stem = format!("{parent}__{file}");
        let n = used.entry(stem.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            stem = format!("{stem}-{n}");
        }

        // A panic in the library under test is a finding, not a reason to stop.
        let outcome = std::panic::catch_unwind(|| process(&path, args, &manifest, out, &stem))
            .unwrap_or_else(|panic| {
                let message = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("no message");
                Err(anyhow!("PANIC: {message}"))
            });
        let report = outcome.unwrap_or_else(|err| {
            all_ok = false;
            Report::failed(&path, format!("{err:#}"))
        });
        fs::write(out.join(format!("{stem}.txt")), report.text())?;
        fs::write(
            out.join(format!("{stem}.json")),
            serde_json::to_string_pretty(&report)?,
        )?;
        println!("{}", report.summary());
    }
    Ok(all_ok)
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}
