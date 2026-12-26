// SPDX-License-Identifier: GPL-3.0-only
//! What the editing operations do beyond what is ported from the Python
//! application's tests.

mod support;

use cipher_core::{
    merge, Color, Credentials, Error, Kdf, KdfSeed, KeySource, MergeError, OuterCipher, Safe, Time,
    TimeField, Trashed, Uuid,
};
use support::*;

fn kdbx31() -> Safe {
    Safe::open(
        include_bytes!("data/kdbx31_base.kdbx"),
        Credentials::password("demopass"),
    )
    .unwrap()
}

fn with_entry(mut safe: Safe) -> (Safe, Uuid) {
    let top = root(&safe);
    let id = safe.add_entry(top, "mark", "user", "p0").unwrap();
    (safe, id)
}

fn pool(safe: &Safe) -> usize {
    if safe.version().major >= 4 {
        return safe.container().binaries().count();
    }
    safe.document()
        .root
        .child("Meta")
        .and_then(|m| m.child("Binaries"))
        .map_or(0, |b| b.elements().count())
}

/// The stock database and a new safe have the same tree but for UUIDs, times.
#[test]
fn a_new_safe_is_the_stock_database() {
    let stock = Safe::open(
        include_bytes!("data/stock-database.kdbx"),
        Credentials::password("liufhre86ewoiwejmrcu8owe"),
    )
    .unwrap();
    let new = Safe::create(Default::default()).unwrap();
    let new = new.unlock_with(credentials()).unwrap();
    assert_eq!(new.version(), stock.version());
    assert_eq!(new.cipher().unwrap(), stock.cipher().unwrap());
    assert_eq!(new.kdf().unwrap(), stock.kdf().unwrap());
    assert_eq!(new.compressed().unwrap(), stock.compressed().unwrap());

    fn shape(element: &cipher_core::xml::Element, out: &mut String) {
        out.push_str(&element.name);
        let text = element.text().map(|t| t.to_string()).unwrap_or_default();
        let varies = element.name == "UUID" || Time::parse(&text).is_some();
        if element.elements().next().is_none() {
            out.push('=');
            out.push_str(if varies { "?" } else { &text });
        }
        out.push('(');
        for child in element.elements() {
            shape(child, out);
        }
        out.push(')');
    }
    let (mut a, mut b) = (String::new(), String::new());
    shape(&new.document().root, &mut a);
    shape(&stock.document().root, &mut b);
    assert_eq!(a, b);
    assert_ne!(new.root_uuid(), stock.root_uuid());
    assert_ne!(new.kdf_seed().unwrap(), stock.kdf_seed().unwrap());
    let mut new = new;
    let top = root(&new);
    new.add_entry(top, "first", "user", "password").unwrap();
    emit(&mut new, "model-new-safe");
}

#[test]
fn history_is_oldest_first_and_trimmed_from_the_oldest() {
    for safe in [new_safe(), kdbx31()] {
        let major = safe.version().major;
        let (mut safe, id) = with_entry(safe);
        safe.set_history_limits(Some(3), None);
        for step in 1..=6 {
            safe.save_history(id).unwrap();
            safe.set_password(id, &format!("p{step}")).unwrap();
        }
        let file = safe.serialize(KdfSeed::Keep).unwrap();
        assert_eq!(safe.entry(id).unwrap().history().count(), 3, "KDBX {major}");
        let old: Vec<_> = safe
            .entry(id)
            .unwrap()
            .history()
            .map(|e| password(&e))
            .collect();
        assert_eq!(old, ["p3", "p4", "p5"], "{}", file.len());

        safe.delete_history(id, 1).unwrap();
        assert_eq!(history_passwords(&safe, id), ["p3", "p5"]);
        safe.restore_history(id, 0).unwrap();
        assert_eq!(password(&safe.entry(id).unwrap()), "p3");
        assert_eq!(history_passwords(&safe, id), ["p3", "p5", "p6"]);
        assert_eq!(safe.entry(id).unwrap().uuid(), Some(id));
        assert!(safe.delete_history(id, 3).is_err());

        safe.set_history_limits(Some(0), None);
        safe.save_history(id).unwrap();
        assert!(history_passwords(&safe, id).is_empty());
    }
}

#[test]
fn history_is_trimmed_to_its_size() {
    let (mut safe, id) = with_entry(new_safe());
    safe.set_history_limits(None, Some(2500));
    safe.set_notes(id, &"n".repeat(1000)).unwrap();
    for step in 0..6 {
        safe.save_history(id).unwrap();
        safe.set_password(id, &format!("s{step}")).unwrap();
    }
    assert_eq!(history_passwords(&safe, id), ["s3", "s4"]);
}

#[test]
fn attachments_are_shared_with_history_and_cleaned_up() {
    for safe in [new_safe(), kdbx31()] {
        let major = safe.version().major;
        let (mut safe, id) = with_entry(safe);
        let before = pool(&safe);
        safe.add_attachment(id, "one", b"first file").unwrap();
        safe.add_attachment(id, "two", b"second file").unwrap();
        safe.save_history(id).unwrap();
        safe.remove_attachment(id, 0).unwrap();
        assert_eq!(pool(&safe), before + 2, "history still has it: {major}");
        assert_eq!(data(&safe, id), [b"second file".to_vec()]);
        let old = |safe: &Safe| -> Vec<Vec<u8>> {
            let entry = safe.entry(id).unwrap();
            let version = entry.history().next().unwrap();
            version
                .attachments()
                .unwrap()
                .into_iter()
                .map(|a| a.data.to_vec())
                .collect()
        };
        assert_eq!(
            old(&safe),
            [b"first file".to_vec(), b"second file".to_vec()]
        );
        let mut safe2 = {
            let file = safe.serialize(KdfSeed::Keep).unwrap();
            Safe::open(
                &file,
                Credentials::password(if major == 3 { "demopass" } else { PASSWORD }),
            )
            .unwrap()
        };
        assert_eq!(old(&safe2), old(&safe));

        // With the history gone, so is the file only it held; the other one
        // gets its new number.
        safe2.delete_history(id, 0).unwrap();
        assert_eq!(pool(&safe2), before + 1, "{major}");
        assert_eq!(data(&safe2, id), [b"second file".to_vec()]);

        // Another entry's attachment keeps its content when numbers move.
        let top = root(&safe2);
        let other = safe2.add_entry(top, "other", "", "").unwrap();
        safe2.add_attachment(other, "three", b"third file").unwrap();
        safe2.delete(id).unwrap();
        assert_eq!(pool(&safe2), before + 1);
        assert_eq!(data(&safe2, other), [b"third file".to_vec()]);
        let password = if major == 3 { "demopass" } else { PASSWORD };
        emit_with(&mut safe2, &format!("model-attachments-{major}"), password);
    }
}

#[test]
fn trashing_and_deleting() {
    let (mut safe, id) = with_entry(new_safe());
    let top = root(&safe);
    let group = safe.add_group(top, "g", None, "").unwrap();
    let inner = safe.add_entry(group, "inner", "", "").unwrap();
    assert_eq!(safe.recycle_bin(), None);
    assert_eq!(safe.trash(id).unwrap(), Trashed::Recycled);
    let bin = safe.recycle_bin().unwrap();
    assert_eq!(safe.parent_of(id), Some(bin));
    assert_eq!(safe.group(bin).unwrap().name(), "Recycle Bin");
    assert_eq!(safe.trash(group).unwrap(), Trashed::Recycled);
    assert!(safe.is_inside(inner, bin));
    assert_eq!(safe.trash(inner).unwrap(), Trashed::Deleted);
    assert!(safe.entry(inner).is_none());
    assert_eq!(safe.trash(bin).unwrap(), Trashed::Deleted);
    assert_eq!(safe.recycle_bin(), None);

    assert!(matches!(safe.trash(top), Err(Error::NotAllowed(_))));
    assert!(matches!(safe.delete(top), Err(Error::NotAllowed(_))));
    let a = safe.add_group(top, "a", None, "").unwrap();
    let b = safe.add_group(a, "b", None, "").unwrap();
    assert!(matches!(safe.move_to(a, b), Err(Error::NotAllowed(_))));
    assert!(matches!(safe.move_to(a, a), Err(Error::NotAllowed(_))));
    assert!(matches!(safe.delete(Uuid([9; 16])), Err(Error::NotFound)));
    emit(&mut safe, "model-trash");
}

#[test]
fn fields_keep_their_protection() {
    let (mut safe, id) = with_entry(new_safe());
    assert!(safe.entry(id).unwrap().is_protected("Password"));
    assert!(!safe.entry(id).unwrap().is_protected("Title"));
    safe.set_attribute(id, "pin", "1234", true).unwrap();
    safe.set_attribute(id, "open", "x", false).unwrap();
    assert!(safe.entry(id).unwrap().is_protected("pin"));
    let copy = safe.duplicate_entry(id, "copy").unwrap();
    let entry = safe.entry(copy).unwrap();
    assert!(entry.is_protected("pin") && !entry.is_protected("open"));
    assert_eq!(*entry.field("pin").unwrap(), "1234");
    safe.set_attribute(id, "pin", "1234", false).unwrap();
    assert!(!safe.entry(id).unwrap().is_protected("pin"));
    assert!(safe.set_attribute(id, "Password", "x", false).is_err());
    assert!(safe.remove_attribute(id, "pin").unwrap());
    assert!(!safe.remove_attribute(id, "pin").unwrap());

    // What a duplicate carries over beyond the fields.
    safe.add_attachment(id, "f", b"data").unwrap();
    let icon = safe.set_custom_icon(id, ICON, None).unwrap();
    let copy = safe.duplicate_entry(id, "copy 2").unwrap();
    assert_eq!(data(&safe, copy), [b"data".to_vec()]);
    assert_eq!(safe.entry(copy).unwrap().custom_icon(), Some(icon));
    emit(&mut safe, "model-fields");
}

#[test]
fn details_of_an_entry() {
    let (mut safe, id) = with_entry(new_safe());
    assert!(safe.set_default_username("me@example.com"));
    let top = root(&safe);
    let defaulted = safe.add_entry(top, "d", "", "").unwrap();
    assert_eq!(
        *safe.entry(defaulted).unwrap().username().unwrap(),
        "me@example.com"
    );

    safe.set_tags(id, &["a".into(), "b c".into()]).unwrap();
    assert_eq!(safe.entry(id).unwrap().tags(), ["a", "b c"]);
    assert!(safe.set_tags(id, &["a;b".into()]).is_err());
    safe.set_color(id, Color::Red).unwrap();
    assert_eq!(safe.entry(id).unwrap().color(), Color::Red);
    assert!(safe.entry(id).unwrap().attribute_keys().is_empty());

    let expiry = Time::parse("2001-02-03T04:05:06Z").unwrap();
    safe.set_expiry_time(id, expiry).unwrap();
    assert!(!safe.entry(id).unwrap().expired(Time::now()));
    safe.set_expires(id, true).unwrap();
    assert!(safe.entry(id).unwrap().expired(Time::now()));

    safe.set_name(id, "My Site").unwrap();
    safe.set_otp_secret(id, "JBSW Y3DP").unwrap();
    let entry = safe.entry(id).unwrap();
    assert_eq!(
        *entry.otp().unwrap(),
        "otpauth://totp/My%20Site:Secret?secret=JBSWY3DP&issuer=My%20Site"
    );
    assert!(entry.is_protected("otp"));
    let custom = "otpauth://totp/x:y?secret=AAAA&period=60&digits=8&image=z";
    safe.set_otp(id, custom).unwrap();
    safe.set_otp_secret(id, "BBBB").unwrap();
    assert_eq!(
        *safe.entry(id).unwrap().otp().unwrap(),
        custom.replace("AAAA", "BBBB"),
        "the parameters stay"
    );
    assert!(!safe.set_otp_secret(id, "BBBB").unwrap());
    safe.set_otp_secret(id, "").unwrap();
    assert!(safe.entry(id).unwrap().otp().is_none());

    let reference = Safe::reference(id, 'P');
    safe.set_password(id, "the secret").unwrap();
    safe.set_url(defaulted, &reference).unwrap();
    assert_eq!(*safe.dereference(&reference).unwrap(), "the secret");
    assert_eq!(
        *safe.dereference("{REF:U@T:d}!").unwrap(),
        "me@example.com!"
    );
    assert!(safe.dereference("{REF:P@T:nothing}").is_none());
    safe.set_password(id, &reference).unwrap();
    assert!(safe.dereference(&reference).is_none(), "a circle");
    emit(&mut safe, "model-details");
}

#[test]
fn times_are_written_as_the_version_does() {
    let (mut safe, id) = with_entry(kdbx31());
    safe.set_password(id, "x").unwrap();
    safe.delete(id).unwrap();
    let text = |safe: &Safe| {
        let record = safe
            .document()
            .root
            .child("Root")
            .and_then(|r| r.child("DeletedObjects"))
            .and_then(|d| d.elements().last())
            .and_then(|o| o.child("DeletionTime"))
            .and_then(|t| t.text())
            .unwrap();
        record.to_string()
    };
    let written = text(&safe);
    assert!(written.len() == 20 && written.ends_with('Z'), "{written}");
    let (mut safe, id) = with_entry(new_safe());
    safe.delete(id).unwrap();
    assert!(text(&safe).ends_with('='), "{}", text(&safe));
}

#[test]
fn settings_change() {
    let (mut safe, _) = with_entry(new_safe());
    let seed = safe.kdf_seed().unwrap();
    for cipher in [
        OuterCipher::Aes256,
        OuterCipher::Twofish,
        OuterCipher::ChaCha20,
    ] {
        safe.set_cipher(cipher);
        safe.set_compressed(cipher != OuterCipher::Twofish);
        let again = reopen(&mut safe);
        assert_eq!(again.cipher().unwrap(), cipher);
        assert_eq!(again.compressed().unwrap(), cipher != OuterCipher::Twofish);
    }
    for kdf in [Kdf::Aes { rounds: 100 }, cheap_kdf()] {
        safe.set_kdf(kdf).unwrap();
        assert_eq!(reopen(&mut safe).kdf().unwrap(), kdf);
    }
    assert_ne!(safe.kdf_seed().unwrap(), seed);

    let seed = safe.kdf_seed().unwrap();
    safe.set_credentials(Credentials::password("other"))
        .unwrap();
    assert_ne!(safe.kdf_seed().unwrap(), seed, "a new password, a new seed");
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    assert!(Safe::open(&file, Credentials::password("other")).is_ok());
    assert!(Safe::open(&file, credentials()).is_err());

    // A YubiKey answers the seed the safe has.
    let seed = safe.kdf_seed().unwrap();
    let keyed = Credentials::password("p").with_key(seed.clone(), KeySource::ChallengeResponse);
    safe.set_credentials(keyed.clone()).unwrap();
    safe.set_kdf(Kdf::Aes { rounds: 50 }).unwrap();
    assert_eq!(safe.kdf_seed().unwrap(), seed);
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    assert!(Safe::open(&file, keyed).is_ok());

    let mut old = kdbx31();
    assert!(matches!(
        old.set_kdf(cheap_kdf()),
        Err(Error::NotAllowed(_))
    ));
    old.set_kdf(Kdf::Aes { rounds: 70 }).unwrap();
    old.set_cipher(OuterCipher::ChaCha20);
    let file = old.serialize(KdfSeed::Keep).unwrap();
    let again = Safe::open(&file, Credentials::password("demopass")).unwrap();
    assert_eq!((again.version().major, again.version().minor), (3, 1));
    assert_eq!(again.kdf().unwrap(), Kdf::Aes { rounds: 70 });
}

#[test]
fn kdbx31_stays_until_it_is_upgraded() {
    let (mut safe, id) = with_entry(kdbx31());
    safe.add_attachment(id, "f", b"attached").unwrap();
    safe.save_history(id).unwrap();
    let first = safe.entries().next().unwrap().uuid().unwrap();
    safe.delete(first).unwrap();
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    let demo = || Credentials::password("demopass");
    let mut safe = Safe::open(&file, demo()).unwrap();
    assert_eq!(safe.version().major, 3);

    let view = |safe: &Safe| -> Vec<_> {
        safe.entries()
            .map(|e| {
                (
                    e.uuid(),
                    title(&e),
                    password(&e),
                    e.created(),
                    e.modified(),
                    e.history().count(),
                    e.attachments()
                        .unwrap()
                        .into_iter()
                        .map(|a| (a.name, a.data.to_vec()))
                        .collect::<Vec<_>>(),
                )
            })
            .collect()
    };
    let before = view(&safe);
    safe.upgrade_to_kdbx4(cheap_kdf()).unwrap();
    assert!(safe.upgrade_to_kdbx4(cheap_kdf()).is_err());
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    safe.verify_written(&file, &demo()).unwrap();
    let again = Safe::open(&file, demo()).unwrap();
    assert_eq!((again.version().major, again.version().minor), (4, 0));
    // Times lose nothing: these had no fractions.
    assert!(view(&again) == before);
    let meta = again.document().root.child("Meta").unwrap();
    assert!(meta.child("Binaries").is_none() && meta.child("HeaderHash").is_none());
    let changed = meta.child("DatabaseNameChanged").unwrap().text().unwrap();
    assert!(!changed.contains(':'), "{}", *changed);
    assert!(again.container().binaries().count() > 0);
    emit_with(&mut safe, "model-upgraded", "demopass");
}

#[test]
fn different_versions_are_not_merged() {
    let mut a = new_safe();
    let before = a.document().clone();
    assert!(matches!(merge(&mut a, &kdbx31()), Err(MergeError::Version)));
    assert_eq!(a.document(), &before);
}

#[test]
fn what_would_not_read_back_is_refused() {
    let (mut safe, _) = with_entry(new_safe());
    let file = safe.serialize(KdfSeed::Keep).unwrap();
    safe.verify_written(&file, &credentials()).unwrap();
    assert!(safe
        .verify_written(&file, &Credentials::password("no"))
        .is_err());
    let mut damaged = file.clone();
    let at = damaged.len() / 2;
    damaged[at] ^= 1;
    assert!(safe.verify_written(&damaged, &credentials()).is_err());
    let top = root(&safe);
    safe.add_entry(top, "after", "", "").unwrap();
    assert!(matches!(
        safe.verify_written(&file, &credentials()),
        Err(Error::NotVerified(_))
    ));
}

#[test]
fn custom_data_of_both_sides_is_merged() {
    let mut base = new_safe();
    base.set_custom_data("Cipher_Browser_base", "k0");
    let file = base.serialize(KdfSeed::Keep).unwrap();
    let (mut ours, mut theirs) = (open(&file), open(&file));
    ours.set_custom_data("Cipher_Browser_here", "k1");
    theirs.set_custom_data("Cipher_Browser_there", "k2");
    theirs.set_custom_data("Cipher_Browser_base", "changed, without a time");
    let result = merge(&mut ours, &theirs).unwrap();
    assert_eq!(result.custom_data, 1);
    assert!(result.target_changed());
    let got = ours.custom_data();
    assert_eq!(got.len(), 3);
    assert!(got.contains(&("Cipher_Browser_base".into(), "k0".into())));
    assert!(!merge(&mut ours, &theirs).unwrap().target_changed());

    // With times, the later change wins, whichever side it is on.
    let stamp = |safe: &mut Safe, value: &str, time: &str| {
        use cipher_core::xml::{Element, Node};
        safe.set_custom_data("k", value);
        let data = safe
            .document_mut()
            .root
            .child_mut("Meta")
            .and_then(|m| m.child_mut("CustomData"))
            .unwrap();
        for node in &mut data.children {
            let Node::Element(item) = node else { continue };
            if item
                .child("Key")
                .and_then(|k| k.text())
                .is_some_and(|k| *k == "k")
            {
                let mut when = Element::new("LastModificationTime");
                when.set_text(time);
                item.children.push(Node::Element(when));
            }
        }
    };
    stamp(&mut ours, "old", "2024-01-01T00:00:00Z");
    stamp(&mut theirs, "new", "2025-01-01T00:00:00Z");
    let mut reversed = reopen(&mut theirs);
    merge(&mut ours, &theirs).unwrap();
    assert!(ours.custom_data().contains(&("k".into(), "new".into())));
    merge(&mut reversed, &ours).unwrap();
    assert!(reversed.custom_data().contains(&("k".into(), "new".into())));
}

/// Two items with one key, as some files have: an unchanged copy changes
/// nothing, whatever their times say.
#[test]
fn duplicate_custom_data_keys_are_left_alone() {
    use cipher_core::xml::{Element, Node};
    let mut base = new_safe();
    base.set_custom_data("k", "first");
    let data = base
        .document_mut()
        .root
        .child_mut("Meta")
        .and_then(|m| m.child_mut("CustomData"))
        .unwrap();
    let item = data.child("Item").unwrap().clone();
    let mut second = item.clone();
    second.child_mut("Value").unwrap().set_text("second");
    let mut newer = item;
    let mut when = Element::new("LastModificationTime");
    when.set_text("2030-01-01T00:00:00Z");
    newer.children.push(Node::Element(when));
    data.children = vec![Node::Element(newer), Node::Element(second)];
    let file = base.serialize(KdfSeed::Keep).unwrap();
    let mut ours = open(&file);
    let before = ours.document().clone();
    assert!(!merge(&mut ours, &open(&file)).unwrap().target_changed());
    assert_eq!(ours.document(), &before);
}

#[test]
fn touch_and_times() {
    let (mut safe, id) = with_entry(new_safe());
    let past = Time::parse("2000-01-01T00:00:00Z").unwrap();
    for field in [TimeField::Modified, TimeField::Accessed] {
        safe.set_time(id, field, past).unwrap();
    }
    safe.touch(id, false).unwrap();
    assert!(safe.entry(id).unwrap().accessed().unwrap() > past);
    assert_eq!(safe.entry(id).unwrap().modified(), Some(past));
    safe.touch(id, true).unwrap();
    assert!(safe.entry(id).unwrap().modified().unwrap() > past);
}

/// For `check_model_outputs.py`: KeePassXC trims this one when it edits the
/// entry, and what it has to remove is the oldest.
#[test]
fn history_for_keepassxc_to_trim() {
    let (mut safe, id) = with_entry(new_safe());
    for step in 1..=5 {
        safe.save_history(id).unwrap();
        safe.set_password(id, &format!("p{step}")).unwrap();
        let at = Time::parse("2025-01-01T00:00:00Z").unwrap();
        safe.set_time(id, TimeField::Modified, at.plus(step * 60))
            .unwrap();
    }
    safe.set_history_limits(Some(3), None);
    assert_eq!(history_passwords(&safe, id), ["p0", "p1", "p2", "p3", "p4"]);
    emit(&mut safe, "model-trim");
}
