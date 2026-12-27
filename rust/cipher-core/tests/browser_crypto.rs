// SPDX-License-Identifier: GPL-3.0-only
//! `crypto_box` against what PyNaCl (libsodium) computes, and the framings.

use cipher_core::browser::{
    increment_nonce, native_frame, FramingError, NaclBox, NativeFramer, SecretKey, SocketFramer,
    MAX_MESSAGE,
};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn secret(first: u8) -> SecretKey {
    SecretKey::from_bytes(std::array::from_fn(|i| first + i as u8))
}

const BOXES: [&str; 3] = [
    "b6e7bd4746634255a9d95245f9f0dccc",
    "2b733bb3b39373cd08271e7b8fecd800918f7f82fd2a26cc4d707d0eb2a9253816f8c537a49309d6a29d50c6b2",
    "176ccf33e8a74d93ed3a4be6a678256252bf0e743ed1fe19ff2c2706252a8e582269bac08152e608f0fa8e01401ce3e4fa0f38cd872d057bb9c2794cabe69da915d495768ffff16c4d961e3635c31eb4750f0db0c5aa8fc1a3ef17147073b3ee6553d5d7581c1a7013176d0bf4fe7176cfe3186e79cd74a44f892c04a7bd9d2d1882597f615681421ba467b2067a4a2e41c74b7c7331598f485eb634f615bf8937e266470775976444470e79c03d83fac6891ff665d70752c66d6dc26c78f1ffb17643b04a3d141d617e27d5488344b431d0718683a7a459ead8ed6d51a6f40b4d3c90f60c6dfa1c971d5c1bc1cd63b06bd51819027578afe3d9e06e33ad0142586093e0d657e199a88ce53d6bb07701983259948da6a2edfab6cd3478ef767ac1eb77bae4f749c462777675e119f15a07e3774f07c24de3034d237a2b4f0e329220d5048d9a476d2ea9adb94e1153d3b4f77b02f23af77945eb3d456f50ba27a6ae3afb83b7462e3de4dfcbcfc03479343eb14b47678a9b23ff63543b06baa102288df59594be4b4974734a869c6ee4e8a848e1bcbdd9634501c99932fda10684dd4cfedf4f215c1bd93b4686792c65755d92beb01ad7fef94d137e9e4027059490c13c984283b7c433087b892a0cd42f025b8b45a96ac3b09ecf53b61d98ae6cf6445596efe356f4cbaa5b947323cd699579d5147f8d034e98b8a314e8fd3b242ce1e79acb584798598f827591c601",
];

fn message(number: usize) -> Vec<u8> {
    match number {
        0 => Vec::new(),
        1 => br#"{"action":"get-databasehash"}"#.to_vec(),
        _ => (0..=255u8).chain(0..=255).collect(),
    }
}

#[test]
fn boxes_are_libsodiums() {
    let (a, b) = (secret(1), secret(101));
    assert_eq!(
        a.public_key().to_vec(),
        hex("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c")
    );
    assert_eq!(
        b.public_key().to_vec(),
        hex("5714769d116bf76436ae74bc793d2c30ad1903c59ac5273805c7e2698b410c36")
    );
    let ours = NaclBox::new(&a, &b.public_key()).unwrap();
    let theirs = NaclBox::new(&b, &a.public_key()).unwrap();
    for (number, expected) in BOXES.iter().enumerate() {
        let mut nonce = [0; 24];
        nonce[..3].copy_from_slice(&[255, 255, number as u8]);
        let sealed = ours.seal(&nonce, &message(number));
        assert_eq!(sealed, hex(expected), "message {number}");
        assert_eq!(*theirs.open(&nonce, &sealed).unwrap(), message(number));
        // Any change is noticed.
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(theirs.open(&nonce, &changed).is_none());
        }
        nonce[23] ^= 1;
        assert!(theirs.open(&nonce, &sealed).is_none());
    }
    assert!(theirs.open(&[0; 24], &[0; 15]).is_none());
}

#[test]
fn a_public_key_that_makes_no_secret_is_refused() {
    // The points of small order, as libsodium lists them.
    let mut one = [0; 32];
    one[0] = 1;
    let p_and = |low: u8| {
        let mut bytes = [0xff; 32];
        (bytes[0], bytes[31]) = (low, 0x7f);
        bytes
    };
    let eight = |text: &str| -> [u8; 32] { hex(text).try_into().unwrap() };
    for bad in [
        [0; 32],
        one,
        eight("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        eight("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        p_and(0xec),
        p_and(0xed),
        p_and(0xee),
    ] {
        assert!(NaclBox::new(&secret(1), &bad).is_none(), "{bad:x?}");
    }
}

#[test]
fn nonces_count_little_endian() {
    let mut nonce = [0; 24];
    nonce[0] = 255;
    nonce[1] = 255;
    let next = increment_nonce(&nonce);
    assert_eq!(&next[..4], [0, 0, 1, 0]);
    assert_eq!(increment_nonce(&[255; 24]), [0; 24]);
}

#[test]
fn objects_are_split_off_the_socket_however_they_arrive() {
    let stream = " {\"a\":\"}{\"}{\"b\":{\"c\":\"é\\\"\"}}\n{\"d\":1}".as_bytes();
    let whole = SocketFramer::default().push(stream).unwrap();
    assert_eq!(whole.len(), 3);
    assert_eq!(whole[0], br#"{"a":"}{"}"#);
    for size in 1..8 {
        let mut framer = SocketFramer::default();
        let pieces: Vec<_> = stream
            .chunks(size)
            .flat_map(|chunk| framer.push(chunk).unwrap())
            .collect();
        assert_eq!(pieces, whole, "in pieces of {size}");
    }
}

#[test]
fn what_is_not_a_stream_of_objects_ends_the_connection() {
    for bad in ["[1]", "12", "{]", "{\"a\":1}x"] {
        assert_eq!(
            SocketFramer::default().push(bad.as_bytes()),
            Err(FramingError::NotJson),
            "{bad}"
        );
    }
    // As deep as the handler reads, and no deeper.
    for (depth, fine) in [(127, true), (128, false), (100_000, false)] {
        let nested = format!(
            "{{\"a\":{}1{}}}",
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        );
        assert_eq!(
            SocketFramer::default().push(nested.as_bytes()).is_ok(),
            fine,
            "{depth}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&nested).is_ok(),
            fine
        );
    }
    let mut framer = SocketFramer::default();
    let endless = format!("{{\"a\":\"{}", "x".repeat(MAX_MESSAGE));
    assert_eq!(framer.push(endless.as_bytes()), Err(FramingError::TooLarge));
}

#[test]
fn native_messages_have_their_length_before_them() {
    let mut stream = native_frame(b"{}").unwrap();
    assert_eq!(&stream[..4], 2u32.to_ne_bytes());
    stream.extend(native_frame(br#"{"a":1}"#).unwrap());
    let mut framer = NativeFramer::default();
    let messages: Vec<_> = stream
        .chunks(3)
        .flat_map(|chunk| framer.push(chunk).unwrap())
        .collect();
    assert_eq!(messages, [b"{}".to_vec(), br#"{"a":1}"#.to_vec()]);
    assert_eq!(
        NativeFramer::default().push(&u32::MAX.to_ne_bytes()),
        Err(FramingError::TooLarge)
    );
    assert!(native_frame(&vec![0; MAX_MESSAGE + 1]).is_err());
}

#[test]
fn a_message_that_trickles_in_costs_no_more_than_one_that_does_not() {
    // Reading it again from the start for every byte would take hours.
    let message = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_MESSAGE - 8));
    assert_eq!(message.len(), MAX_MESSAGE);
    let mut framer = SocketFramer::default();
    let mut messages = Vec::new();
    for byte in message.as_bytes() {
        messages.extend(framer.push(std::slice::from_ref(byte)).unwrap());
    }
    assert_eq!(messages, [message.into_bytes()]);
}
