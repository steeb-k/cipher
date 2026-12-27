// SPDX-License-Identifier: GPL-3.0-only
//! Compiles the resource bundle from the original files in `../../data`.
//!
//! Meson generates two of the inputs from `.in` files. Both are reproduced in
//! `OUT_DIR` here, so nothing in `data/` is copied or modified. The only thing
//! skipped is Meson's translation merge into the metainfo file. The manifest
//! also gets the application icon under the `.Devel` name.
//!
//! It also derives, from the `.ui` files and the Python classes that bind them,
//! the table that `--self-check` compares the Rust types against.

use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

const BASE_APP_ID: &str = "io.github.steeb_k.Cipher";
const GETTEXT_PACKAGE: &str = "secrets";

fn main() {
    // Meson's `profile` option. Development is the default here, so that a
    // build from the tree never shares settings with an installed Cipher.
    println!("cargo:rerun-if-env-changed=CIPHER_PROFILE");
    println!("cargo:rerun-if-env-changed=CIPHER_LOCALEDIR");
    println!("cargo:rerun-if-env-changed=CIPHER_SCHEMA_DIR");
    let devel = env::var("CIPHER_PROFILE").map_or(true, |p| p != "default");
    let app_id = if devel {
        format!("{BASE_APP_ID}.Devel")
    } else {
        BASE_APP_ID.to_owned()
    };
    let app_path = format!("/{}/", app_id.replace('.', "/"));

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let data = manifest_dir.join("../../data");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());

    let configure = |input: &str, output: PathBuf| {
        let path = data.join(input);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
            .replace("@APPID@", &app_id)
            .replace("@APP_ID@", &app_id)
            .replace("@APP_PATH@", &app_path)
            .replace("@NAME@", "Cipher")
            .replace("@GETTEXT_PACKAGE@", GETTEXT_PACKAGE);
        fs::write(&output, text)
            .unwrap_or_else(|err| panic!("cannot write {}: {err}", output.display()));
    };

    let manifest = out.join("resources.gresource.xml");
    configure("resources.gresource.xml.in", manifest.clone());
    // The name is how msgfmt finds the rules for translating it.
    let metainfo_in = out.join(format!("untranslated.{app_id}.metainfo.xml"));
    configure(
        "org.gnome.World.Secrets.metainfo.xml.in.in",
        metainfo_in.clone(),
    );
    let po = manifest_dir.join("../../po");
    merge_metainfo(
        &metainfo_in,
        &out.join(format!("{app_id}.metainfo.xml")),
        &po,
    );

    let schemas = out.join("schemas");
    fs::create_dir_all(&schemas).expect("cannot create the schema directory");
    configure(
        "org.gnome.World.Secrets.gschema.xml.in",
        schemas.join(format!("{app_id}.gschema.xml")),
    );
    run(Command::new("glib-compile-schemas")
        .arg("--strict")
        .arg(&schemas));

    let localedir = out.join("locale");
    compile_translations(&po, &localedir);

    // The Python application installs its icon into the hicolor theme. Here it
    // is bundled, under the ID that the window asks for.
    let icons = data.join("icons/hicolor");
    // Development builds wear the hazard strip of GNOME's nightly icons.
    let icon = icons.join(if devel {
        format!("scalable/apps/{BASE_APP_ID}.Devel.svg")
    } else {
        "scalable/apps/cipher.svg".to_owned()
    });
    let symbolic = icons.join("symbolic/apps/cipher-symbolic.svg");
    println!("cargo:rerun-if-changed={}", icon.display());
    println!("cargo:rerun-if-changed={}", symbolic.display());
    let entry = format!(
        "  <file alias=\"icons/scalable/apps/{app_id}.svg\">{}</file>\n    \
         <file alias=\"icons/symbolic/apps/{app_id}-symbolic.svg\">{}</file>\n  </gresource>",
        icon.display(),
        symbolic.display()
    );
    // The tray's, which it draws itself for hosts that cannot find them.
    let mut tray = String::new();
    for color in [
        "blue",
        "brown",
        "green",
        "locked",
        "monochrome",
        "orange",
        "pink",
        "purple",
        "red",
        "yellow",
    ] {
        let file = icons.join(format!("scalable/apps/cipher-tray-{color}.svg"));
        println!("cargo:rerun-if-changed={}", file.display());
        tray.push_str(&format!(
            "\n    <file alias=\"icons/scalable/apps/{app_id}-tray-{color}.svg\">{}</file>",
            file.display()
        ));
    }
    let entry = entry.replace("\n  </gresource>", &format!("{tray}\n  </gresource>"));
    let text = fs::read_to_string(&manifest).expect("cannot read the manifest back");
    fs::write(&manifest, text.replace("  </gresource>", &entry)).expect("cannot add the icon");

    // `compile_resources` has cargo watch every file of the bundle, these two
    // included. Written while this script runs, they would look changed on
    // every build after it, which recompiles the crate each time. What they are
    // made of is watched above.
    for generated in [&manifest, &out.join(format!("{app_id}.metainfo.xml"))] {
        fs::File::options()
            .write(true)
            .open(generated)
            .and_then(|file| file.set_modified(SystemTime::UNIX_EPOCH))
            .unwrap_or_else(|err| panic!("cannot date {}: {err}", generated.display()));
    }

    write_expectations(&manifest_dir.join("../.."), &out);

    glib_build_tools::compile_resources(
        &[out.as_path(), data.as_path()],
        manifest.to_str().expect("OUT_DIR is not valid UTF-8"),
        "cipher.gresource",
    );

    println!("cargo:rustc-env=APP_ID={app_id}");
    println!(
        "cargo:rustc-env=CIPHER_PROFILE={}",
        if devel { "Devel" } else { "" }
    );
    println!("cargo:rustc-env=CIPHER_VERSION={}", version(&manifest_dir));
    // A build that will be installed (`rust/meson.build`) names the directories
    // of its prefix; otherwise the binary uses what was compiled here.
    for (variable, built) in [
        ("CIPHER_SCHEMA_DIR", schemas),
        ("CIPHER_LOCALEDIR", localedir),
    ] {
        let dir = env::var(variable).unwrap_or_else(|_| built.display().to_string());
        println!("cargo:rustc-env={variable}={dir}");
    }
}

fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|err| panic!("cannot run {command:?}: {err}"));
    assert!(status.success(), "{command:?} failed: {status}");
}

/// Meson's `i18n.merge_file`: adds the translations to the metainfo file, which
/// the About dialog reads.
fn merge_metainfo(input: &Path, output: &Path, po: &Path) {
    let merged = Command::new("msgfmt")
        .arg("--xml")
        .arg(format!("--template={}", input.display()))
        .arg("-d")
        .arg(po)
        .arg("-o")
        .arg(output)
        .status()
        .is_ok_and(|status| status.success());
    if !merged {
        println!("cargo:warning=msgfmt could not translate the metainfo file");
        fs::copy(input, output).expect("cannot copy the metainfo file");
    }
}

/// Compiles the languages of `po/LINGUAS` into a locale directory.
fn compile_translations(po: &Path, localedir: &Path) {
    println!("cargo:rerun-if-changed={}", po.display());
    let linguas = fs::read_to_string(po.join("LINGUAS")).expect("cannot read po/LINGUAS");
    for language in linguas.split_whitespace() {
        let dir = localedir.join(language).join("LC_MESSAGES");
        fs::create_dir_all(&dir).expect("cannot create the locale directory");
        run(Command::new("msgfmt")
            .arg("-o")
            .arg(dir.join(format!("{GETTEXT_PACKAGE}.mo")))
            .arg(po.join(format!("{language}.po"))));
    }
}

/// `const.VERSION`: the Meson project version. Python passes `git describe`
/// in the development profile, which no release in the metainfo matches, so
/// that libadwaita logs a critical.
fn version(manifest_dir: &Path) -> String {
    let meson = manifest_dir.join("../../meson.build");
    println!("cargo:rerun-if-changed={}", meson.display());
    fs::read_to_string(meson)
        .expect("cannot read meson.build")
        .lines()
        .find_map(|line| {
            let version = line.trim().strip_prefix("version: '")?;
            version.split('\'').next().map(str::to_owned)
        })
        .expect("meson.build declares no version")
}
/// Writes `expected.rs`, included by the self-check.
fn write_expectations(root: &Path, out: &Path) {
    let python = python_sources(&root.join("gsecrets"));
    let ui_dir = root.join("data/gtk");
    println!("cargo:rerun-if-changed={}", ui_dir.display());

    let mut paths: Vec<PathBuf> = fs::read_dir(&ui_dir)
        .expect("cannot list data/gtk")
        .map(|entry| entry.expect("cannot list data/gtk").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "ui"))
        .collect();
    paths.sort();

    let mut table = String::from("const EXPECTED: &[Expected] = &[\n");
    let mut plain = Vec::new();
    let mut icons = BTreeSet::new();

    for path in paths {
        println!("cargo:rerun-if-changed={}", path.display());
        let ui = path.file_stem().unwrap().to_str().unwrap().to_owned();
        let xml = fs::read_to_string(&path).expect("cannot read a .ui file");
        let doc = roxmltree::Document::parse(&xml)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));

        for node in doc.descendants() {
            let name = node.attribute("name").unwrap_or_default();
            if node.has_tag_name("property") && name.ends_with("icon-name") {
                icons.extend(node.text().map(str::to_owned));
            }
        }

        let Some(template) = doc.descendants().find(|n| n.has_tag_name("template")) else {
            plain.push(ui);
            continue;
        };
        let class = template.attribute("class").expect("template without class");
        let parent = template
            .attribute("parent")
            .expect("template without parent");

        let types: BTreeSet<&str> = doc
            .descendants()
            .filter(|n| n.has_tag_name("object"))
            .filter_map(|n| n.attribute("class"))
            .collect();

        let signals: BTreeSet<(&str, &str, &str, &str)> = doc
            .descendants()
            .filter(|n| n.has_tag_name("signal"))
            .map(|n| {
                let emitter = n.parent().expect("signal without an object");
                // The object that the emitter is declared in, which for an
                // event controller is the widget that it is attached to.
                let owner = emitter
                    .ancestors()
                    .skip(1)
                    .find(|a| a.has_tag_name("object") || a.has_tag_name("template"))
                    .and_then(|a| a.attribute("class"))
                    .unwrap_or_default();
                (
                    emitter.attribute("class").unwrap_or(class),
                    n.attribute("name").expect("signal without name"),
                    n.attribute("handler").expect("signal without handler"),
                    owner,
                )
            })
            .collect();

        let (children, actions) = python_class(&python, &ui);
        table.push_str(&format!(
            "    Expected {{ ui: {ui:?}, class: {class:?}, parent: {parent:?}, \
             types: &{:?}, children: &{:?}, signals: &{:?}, actions: &{:?} }},\n",
            types.iter().collect::<Vec<_>>(),
            children,
            signals.iter().collect::<Vec<_>>(),
            actions,
        ));
    }
    table.push_str("];\n");

    // Icon names that only the code mentions.
    let rust = Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("src");
    println!("cargo:rerun-if-changed={}", rust.display());
    for source in sources(&rust, "rs") {
        icons.extend(
            source
                .split('"')
                .filter(|s| s.ends_with("-symbolic") && !s.contains(char::is_whitespace))
                .map(str::to_owned),
        );
    }

    table.push_str(&format!(
        "const PLAIN_UI: &[&str] = &{plain:?};\nconst ICONS: &[&str] = &{:?};\n",
        icons.iter().collect::<Vec<_>>()
    ));
    fs::write(out.join("expected.rs"), table).expect("cannot write expected.rs");
}

fn sources(dir: &Path, extension: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).expect("cannot list sources") {
        let path = entry.expect("cannot list sources").path();
        if path.is_dir() {
            found.extend(sources(&path, extension));
        } else if path.extension().is_some_and(|ext| ext == extension) {
            println!("cargo:rerun-if-changed={}", path.display());
            found.push(fs::read_to_string(&path).expect("cannot read a source file"));
        }
    }
    found
}

fn python_sources(dir: &Path) -> Vec<String> {
    println!("cargo:rerun-if-changed={}", dir.display());
    sources(dir, "py")
}

/// The `Gtk.Template.Child()` names and `install_action` names of the Python
/// class that binds `gtk/{ui}.ui`.
fn python_class<'a>(sources: &'a [String], ui: &str) -> (Vec<&'a str>, Vec<&'a str>) {
    let resource = format!("/gtk/{ui}.ui\"");
    let (source, start) = sources
        .iter()
        .find_map(|s| s.find(&resource).map(|at| (s, at)))
        .unwrap_or_else(|| panic!("no Python class binds gtk/{ui}.ui"));

    let body = source[start..]
        .lines()
        .skip_while(|line| !line.starts_with("class "))
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with(' '));

    let mut children = Vec::new();
    let mut actions = Vec::new();
    let mut in_action = false;
    for line in body {
        if let Some((name, "Gtk.Template.Child()")) = line.trim().split_once(" = ") {
            children.push(name);
        }
        // The action name may be on the line after the call.
        in_action |= line.contains("install_action(");
        if in_action {
            if let Some(name) = line.split('"').nth(1) {
                actions.push(name);
                in_action = false;
            }
        }
    }
    (children, actions)
}
