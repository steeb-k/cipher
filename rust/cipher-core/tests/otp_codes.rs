// SPDX-License-Identifier: GPL-3.0-only
//! One-time passwords, against the RFCs' vectors, pyotp's answers and the
//! forms KeePassXC writes.

mod features_support;

use cipher_core::{Kdf, NewSafeOptions, Otp, OtpAlgorithm, OtpError, OtpKind, Safe};
use features_support::{entry, new_safe, root};

/// The RFCs' seeds, "12345678901234567890" and so on, in base32.
const SEED_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SEED_SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const SEED_SHA512: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

#[test]
fn rfc4226_counter_values() {
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (counter, code) in expected.iter().enumerate() {
        let uri = format!("otpauth://hotp/a?secret={SEED_SHA1}&counter={counter}");
        let otp = Otp::parse(&uri).unwrap();
        assert_eq!(
            otp.kind,
            OtpKind::Hotp {
                counter: counter as u64
            }
        );
        // The time makes no difference to an HOTP.
        assert_eq!(otp.code(0).as_str(), *code);
        assert_eq!(otp.code(1_000_000).as_str(), *code);
        assert_eq!(otp.remaining(5), None);
    }
}

#[test]
fn rfc6238_time_values() {
    let times = [
        59,
        1_111_111_109,
        1_111_111_111,
        1_234_567_890,
        2_000_000_000,
        20_000_000_000,
    ];
    let table = [
        (
            SEED_SHA1,
            "SHA1",
            [
                "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
            ],
        ),
        (
            SEED_SHA256,
            "SHA256",
            [
                "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
            ],
        ),
        (
            SEED_SHA512,
            "SHA512",
            [
                "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
            ],
        ),
    ];
    for (seed, algorithm, codes) in table {
        let uri = format!("otpauth://totp/a?secret={seed}&digits=8&algorithm={algorithm}");
        let otp = Otp::parse(&uri).unwrap();
        for (time, code) in times.into_iter().zip(codes) {
            assert_eq!(otp.code(time).as_str(), code, "{algorithm} at {time}");
        }
    }
}

/// The answers of pyotp 2 for what Python and KeePassXC write.
#[test]
fn the_same_codes_as_pyotp() {
    let s = "JBSWY3DPEHPK3PXP";
    let times = [59, 1_111_111_109, 2_000_000_000];
    let cases = [
        (
            format!("otpauth://totp/Example:alice?secret={s}&period=30&digits=6&issuer=Example"),
            ["996554", "071271", "890699"],
        ),
        (
            format!("otpauth://totp/Example:alice?secret={s}&period=60&digits=8&issuer=Example&algorithm=SHA256"),
            ["96023015", "83444909", "47926964"],
        ),
        (
            format!("otpauth://totp/x?secret={s}&digits=7&algorithm=SHA512"),
            ["1439887", "7365709", "0813052"],
        ),
        (
            format!("otpauth://totp/Steam:bob?secret={s}&period=30&digits=5&issuer=Steam&encoder=steam"),
            ["2YXGV", "CWDGV", "HNCVQ"],
        ),
    ];
    for (uri, codes) in cases {
        let otp = Otp::parse(&uri).unwrap();
        for (time, code) in times.into_iter().zip(codes) {
            assert_eq!(otp.code(time).as_str(), code, "{uri} at {time}");
        }
    }
    // pyotp adds what `at` is given to the URI's counter, hence 10 and 11.
    for (counter, code) in [(10, "930313"), (11, "288090")] {
        let otp = Otp::parse(&format!("otpauth://hotp/x?secret={s}&counter={counter}")).unwrap();
        assert_eq!(otp.code(0).as_str(), code);
    }
}

#[test]
fn a_bare_secret_is_a_totp_with_the_usual_settings() {
    let otp = Otp::parse("jbsw y3dp ehpk 3pxp").unwrap();
    assert_eq!(otp.kind, OtpKind::Totp { period: 30 });
    assert_eq!(otp.digits, 6);
    assert_eq!(otp.algorithm, OtpAlgorithm::Sha1);
    assert_eq!(otp.code(59).as_str(), "996554");
    assert_eq!(
        Otp::parse("JBSWY3DPEHPK3PXP====")
            .unwrap()
            .code(59)
            .as_str(),
        "996554"
    );
}

#[test]
fn remaining_seconds() {
    let otp = Otp::parse("JBSWY3DPEHPK3PXP").unwrap();
    for (time, left) in [(0, 30), (1, 29), (29, 1), (30, 30), (59, 1)] {
        assert_eq!(otp.remaining(time), Some(left), "{time}");
    }
    // The code changes exactly when the time runs out.
    assert_eq!(otp.code(30), otp.code(59));
    assert_ne!(otp.code(59), otp.code(60));
    let slow = Otp::parse("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=90").unwrap();
    assert_eq!((slow.period(), slow.remaining(91)), (Some(90), Some(89)));
}

#[test]
fn what_cannot_be_used_is_an_error() {
    for (field, error) in [
        ("", OtpError::Empty),
        ("not base32!", OtpError::BadSecret),
        ("A", OtpError::BadSecret),
        ("ABC", OtpError::BadSecret),
        ("key=", OtpError::Empty),
        (
            "key=JBSWY3DP&type=hotp&counter=1",
            OtpError::Unsupported("type"),
        ),
        ("key=4142&encoding=hex", OtpError::Unsupported("encoding")),
        ("otpauth://totp/a", OtpError::BadUri),
        ("otpauth://totp/a?issuer=b", OtpError::Empty),
        ("otpauth://motp/a?secret=JBSWY3DP", OtpError::BadUri),
        (
            "otpauth://totp/a?secret=JBSWY3DP&period=0",
            OtpError::Unsupported("period"),
        ),
        (
            "otpauth://totp/a?secret=JBSWY3DP&digits=0",
            OtpError::Unsupported("digits"),
        ),
        (
            "otpauth://totp/a?secret=JBSWY3DP&digits=11",
            OtpError::Unsupported("digits"),
        ),
        (
            "otpauth://totp/a?secret=JBSWY3DP&algorithm=MD5",
            OtpError::Unsupported("algorithm"),
        ),
    ] {
        assert_eq!(Otp::parse(field).map(|_| ()), Err(error), "{field}");
    }
}

#[test]
fn uris_are_read_leniently_and_written_as_pyotp_writes_them() {
    // An issuer that differs from the label's, and an unknown parameter, make
    // pyotp give up on the whole entry.
    let odd = Otp::parse("otpauth://totp/A%3Ame?secret=JBSWY3DP&issuer=B&lock=1").unwrap();
    assert_eq!(odd.issuer.as_deref(), Some("B"));
    assert_eq!(odd.account, "me");
    // An escaped `&` in the label does not cut the query short.
    let amp = Otp::parse("otpauth://totp/R%26D:x%3Fy?secret=JBSWY3DP&issuer=R%26D").unwrap();
    assert_eq!(
        (amp.issuer.as_deref(), amp.account.as_str()),
        (Some("R&D"), "x?y")
    );

    let mut plain = Otp::new("JBSWY3DPEHPK3PXP").unwrap();
    plain.issuer = Some("My Bank / Co".into());
    assert_eq!(
        plain.to_uri().as_str(),
        "otpauth://totp/My%20Bank%20/%20Co:Secret?secret=JBSWY3DPEHPK3PXP&issuer=My%20Bank%20%2F%20Co"
    );
    let mut all = Otp::new("JBSWY3DPEHPK3PXP").unwrap();
    all.issuer = Some("A".into());
    all.account = "b c".into();
    all.digits = 8;
    all.kind = OtpKind::Totp { period: 45 };
    all.algorithm = OtpAlgorithm::Sha256;
    assert_eq!(
        all.to_uri().as_str(),
        "otpauth://totp/A:b%20c?secret=JBSWY3DPEHPK3PXP&issuer=A&algorithm=SHA256&digits=8&period=45"
    );
    for uri in [
        all.to_uri().to_string(),
        "otpauth://totp/Steam:bob?secret=JBSWY3DPEHPK3PXP&issuer=Steam&digits=5&encoder=steam"
            .into(),
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=7".into(),
    ] {
        assert_eq!(Otp::parse(&uri).unwrap().to_uri().as_str(), uri);
    }
}

#[test]
fn an_entry_keeps_its_one_time_password_across_a_save() {
    let mut safe = Safe::create(NewSafeOptions {
        kdf: Kdf::Aes { rounds: 10 },
        ..NewSafeOptions::default()
    })
    .unwrap()
    .unlock_with(cipher_core::Credentials::password("p"))
    .unwrap();
    let root = safe.root_uuid().unwrap();
    let id = safe.add_entry(root, "Bank", "me", "pw").unwrap();
    assert!(safe.entry(id).unwrap().one_time_password().is_none());
    assert!(safe.otp_code(id, 59).is_none());

    safe.set_otp_secret(id, "JBSW Y3DP EHPK 3PXP").unwrap();
    let (code, left) = safe.otp_code(id, 59).unwrap();
    assert_eq!((code.as_str(), left), ("996554", Some(1)));

    let mut otp = safe
        .entry(id)
        .unwrap()
        .one_time_password()
        .unwrap()
        .unwrap();
    otp.digits = 8;
    safe.set_otp(id, &otp.to_uri()).unwrap();
    let file = safe.serialize(cipher_core::KdfSeed::Keep).unwrap();
    let again = Safe::open(&file, cipher_core::Credentials::password("p")).unwrap();
    assert_eq!(again.otp_code(id, 59).unwrap().0.len(), 8);

    safe.set_otp(id, "garbage!").unwrap();
    assert!(matches!(
        safe.entry(id).unwrap().one_time_password(),
        Some(Err(OtpError::BadSecret))
    ));
}

/// What Python writes for a secret added to an entry with such a title, and
/// then cannot read again.
#[test]
fn secrets_that_python_stored_and_cannot_read_are_read() {
    for (title, escaped) in [
        ("AT&T", "AT%26T"),
        ("Why?", "Why%3F"),
        ("C# Corner", "C%23%20Corner"),
        ("A:B", "A%3AB"),
        ("x+y", "x%2By"),
    ] {
        let uri =
            format!("otpauth://totp/{escaped}:Secret?secret=JBSWY3DPEHPK3PXP&issuer={escaped}");
        let otp = Otp::parse(&uri).unwrap();
        assert_eq!(otp.code(59).as_str(), "996554", "{title}");
        assert_eq!(otp.issuer.as_deref(), Some(title));
    }
}

/// Checked against `keepassxc-cli show --totp` 2.7.12, which reads all of them
/// but the bare secrets and KeePass's hexadecimal, base64 and text ones.
#[test]
fn what_other_programs_store_is_read() {
    const S: &str = "JBSWY3DPEHPK3PXP";
    let code = |fields: &[(&str, &str)]| {
        let mut safe = new_safe();
        let top = root(&safe);
        let id = entry(&mut safe, top, "x", "", "");
        for (key, value) in fields {
            if *key == "otp" {
                safe.set_otp(id, value).unwrap();
            } else {
                safe.set_attribute(id, key, value, true).unwrap();
            }
        }
        safe.otp_code(id, 59).map(|(code, _)| code.to_string())
    };
    let uri = |rest: &str| Otp::parse(&format!("otpauth://totp/x?secret={S}{rest}"));
    let at = |otp: Result<Otp, OtpError>| otp.unwrap().code(59).to_string();
    let plain = at(uri(""));
    assert_eq!(plain, "996554");
    let slow = at(uri("&period=60&digits=8"));
    let steam = at(uri("&encoder=steam"));

    for (fields, expected) in [
        (&[("otp", "JBSW-Y3DP EHPK-3PXP")][..], &plain),
        (&[("otp", "key=JBSWY3DPEHPK3PXP")], &plain),
        (&[("otp", "key=JBSWY3DPEHPK3PXP&size=8&step=60")], &slow),
        (&[("otp", "size=8&step=60&key=JBSWY3DPEHPK3PXP")], &slow),
        (&[("TOTP Seed", S), ("TOTP Settings", "30;6")], &plain),
        (&[("TOTP Seed", S), ("TOTP Settings", "60;8")], &slow),
        (&[("TOTP Seed", S), ("TOTP Settings", "30;S")], &steam),
        (
            &[("TOTP Seed", S), ("TOTP Settings", "30;6;http://t")],
            &plain,
        ),
        (&[("TOTP Seed", S)], &plain),
        (&[("TimeOtp-Secret-Base32", S)], &plain),
        (
            &[
                ("TimeOtp-Secret-Base32", S),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Period", "60"),
                ("TimeOtp-Algorithm", "HMAC-SHA-1"),
            ],
            &slow,
        ),
        (&[("TimeOtp-Secret-Hex", "48656C6c6f21 deadbeef")], &plain),
        (&[("TimeOtp-Secret-Base64", "SGVsbG8h3q2+7w==")], &plain),
        // What was entered in Cipher counts.
        (&[("otp", S), ("TOTP Seed", "AAAAAAAA")], &plain),
    ] {
        assert_eq!(code(fields).as_ref(), Some(expected), "{fields:?}");
    }
    let text = code(&[
        ("TimeOtp-Secret", "12345678901234567890"),
        ("TimeOtp-Length", "8"),
    ]);
    assert_eq!(text.unwrap(), "94287082", "RFC 6238");
    for bad in [
        &[("TimeOtp-Secret-Hex", "4")][..],
        &[("TimeOtp-Secret-Hex", "zz")],
        &[("TimeOtp-Secret-Hex", "é1")],
        &[("TimeOtp-Secret-Base64", "?")],
        &[("TOTP Seed", S), ("TOTP Settings", "0;6")],
        &[("TOTP Seed", S), ("TOTP Settings", "30;99")],
        // The counter of an HOTP would have to be moved on.
        &[("HmacOtp-Secret-Base32", S)],
    ] {
        assert_eq!(code(bad), None, "{bad:?}");
    }

    let ten = at(uri("&digits=10"));
    assert!(ten.len() == 10 && ten.ends_with(&plain), "{ten}");
    assert_eq!(at(uri("&digits=5")), plain[1..]);
    assert_eq!(
        at(uri("&secret=AAAAAAAA")),
        plain,
        "the first secret counts"
    );
    let upper = Otp::parse(&format!("OTPAUTH://TOTP/x?secret={S}"));
    assert_eq!(at(upper), plain);
}

#[test]
fn a_reference_to_a_one_time_password_is_followed() {
    let mut safe = new_safe();
    let top = root(&safe);
    let first = entry(&mut safe, top, "x", "", "");
    let second = entry(&mut safe, top, "y", "", "");
    safe.set_notes(first, "JBSWY3DPEHPK3PXP").unwrap();
    safe.set_otp(second, &cipher_core::Safe::reference(first, 'N'))
        .unwrap();
    assert_eq!(safe.otp_code(second, 59).unwrap().0.as_str(), "996554");
}

#[test]
fn every_base32_digit_counts() {
    let secret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    for (counter, code) in [(0, "081962"), (1, "408553")] {
        let uri = format!("otpauth://hotp/a?secret={secret}&counter={counter}");
        assert_eq!(Otp::parse(&uri).unwrap().code(0).as_str(), code);
    }
}

#[test]
fn the_secret_is_given_as_written_and_never_logged() {
    let otp = Otp::parse(SEED_SHA1).unwrap();
    assert_eq!(otp.secret(), SEED_SHA1);
    let logged = format!("{otp:?}");
    assert!(logged.starts_with("Otp {") && !logged.contains(SEED_SHA1));
}
