// SPDX-License-Identifier: GPL-3.0-only
//! Read a safe and write it straight back, to see what does not survive.
//!
//!     cargo run --example roundtrip -- IN.kdbx OUT_DIR [KEY_FILE]
//!
//! The password comes from the environment variable SAFE_PASSWORD. Writes
//! the rewritten safe and the decrypted XML from before and after into
//! OUT_DIR, for comparing. **The XML files hold the safe's contents**, so use
//! this on lab data only.

use std::{env, fs, path::Path, process::ExitCode};

use cipher_core::{inner_xml, Credentials, KdfSeed, KeySource, Safe};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: roundtrip IN.kdbx OUT_DIR [KEY_FILE]");
        return ExitCode::from(2);
    }

    match run(&args[1], &args[2], args.get(3).map(String::as_str)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}: {err}", args[1]);
            ExitCode::FAILURE
        }
    }
}

fn run(
    input: &str,
    out_dir: &str,
    key_file: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut credentials = Credentials::new(env::var("SAFE_PASSWORD").ok());
    if let Some(path) = key_file {
        credentials = credentials.with_key(fs::read(path)?, KeySource::Fixed);
    }

    let before = fs::read(input)?;
    let mut safe = Safe::open(&before, credentials.clone())?;
    let after = safe.serialize(KdfSeed::Keep)?;

    // Proves the result opens again with the same credentials.
    Safe::open(&after, credentials.clone())?;

    let stem = Path::new(input)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("safe");
    let out = Path::new(out_dir);
    fs::create_dir_all(out)?;
    fs::write(
        out.join(format!("{stem}.before.xml")),
        inner_xml(&before, &credentials)?,
    )?;
    fs::write(
        out.join(format!("{stem}.after.xml")),
        inner_xml(&after, &credentials)?,
    )?;
    fs::write(out.join(format!("{stem}.after.kdbx")), &after)?;
    println!("{input}: {} -> {} bytes", before.len(), after.len());
    Ok(())
}
