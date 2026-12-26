// SPDX-License-Identifier: GPL-3.0-only
//! Puts a KDBX file with right hashes and HMACs around an input. Written apart
//! from cipher-core, so that a fault there does not hide itself.

use aes::Aes256;
use chacha20::ChaCha20;
use cipher::block_padding::{NoPadding, Pkcs7};
use cipher::{BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::io::Write;

const AES_ID: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CHACHA_ID: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const AES_KDF: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = Sha512::new();
    parts.iter().for_each(|part| hash.update(part));
    hash.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    parts.iter().for_each(|part| mac.update(part));
    mac.finalize().into_bytes().into()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn sized(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u32).to_le_bytes()[..], data].concat()
}

/// The password is "p". `kind` says what kind of file: see fuzz/README.md.
pub fn build(kind: u8, input: &[u8]) -> Vec<u8> {
    let old = kind & 1 != 0;
    let chacha = kind & 2 != 0;
    let compressed = kind & 4 != 0;
    // The input itself is the gzip data, or the 3.1 block stream, or includes
    // the padding.
    let raw = kind & 8 != 0;
    let whole_payload = kind & 16 != 0;

    let seed = [7u8; 32];
    let composite = Sha256::digest(Sha256::digest(b"p"));
    let aes = Aes256::new_from_slice(&seed).unwrap();
    let mut transformed = composite;
    for half in transformed.chunks_exact_mut(16) {
        aes.encrypt_block(half.try_into().unwrap());
    }
    let transformed = Sha256::digest(transformed);
    let master = Sha256::new()
        .chain_update(seed)
        .chain_update(transformed)
        .finalize();

    let iv = &[9u8; 16][..if chacha { 12 } else { 16 }];
    let cipher_id = if chacha { CHACHA_ID } else { AES_ID };
    let mut fields: Vec<(u8, Vec<u8>)> = vec![
        (2, cipher_id.to_vec()),
        (3, u32::from(compressed).to_le_bytes().to_vec()),
        (4, seed.to_vec()),
        (7, iv.to_vec()),
    ];
    if old {
        fields.push((5, seed.to_vec()));
        fields.push((6, 1u64.to_le_bytes().to_vec()));
        fields.push((8, vec![3; 32]));
        fields.push((9, vec![4; 32]));
        fields.push((10, 2u32.to_le_bytes().to_vec()));
    } else {
        let mut kdf = vec![0, 1, 0x42];
        kdf.extend(sized(b"$UUID"));
        kdf.extend(sized(&AES_KDF));
        kdf.push(5);
        kdf.extend(sized(b"R"));
        kdf.extend(sized(&1u64.to_le_bytes()));
        kdf.push(0x42);
        kdf.extend(sized(b"S"));
        kdf.extend(sized(&seed));
        kdf.push(0);
        fields.push((11, kdf));
    }
    fields.push((0, Vec::new()));
    let mut header = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
    header.extend([1, 0, if old { 3 } else { 4 }, 0]);
    for (id, value) in fields {
        header.push(id);
        if old {
            header.extend((value.len() as u16).to_le_bytes());
            header.extend(value);
        } else {
            header.extend(sized(&value));
        }
    }

    let mut plain = if compressed && !raw {
        gzip(input)
    } else {
        input.to_vec()
    };
    if old {
        let mut body = vec![4u8; 32];
        if whole_payload {
            body.extend(&plain);
        } else {
            let mut index = 0u32;
            for block in plain.chunks(1000) {
                body.extend(index.to_le_bytes());
                body.extend(Sha256::digest(block));
                body.extend(sized(block));
                index += 1;
            }
            body.extend(index.to_le_bytes());
            body.extend([0; 36]);
        }
        plain = body;
    }
    let encrypted = if chacha {
        let mut out = plain;
        ChaCha20::new_from_slices(&master, iv)
            .unwrap()
            .apply_keystream(&mut out);
        out
    } else {
        let encryptor = cbc::Encryptor::<Aes256>::new_from_slices(&master, iv).unwrap();
        if whole_payload && !old {
            plain.truncate(plain.len() / 16 * 16);
            encryptor.encrypt_padded_vec::<NoPadding>(&plain)
        } else {
            encryptor.encrypt_padded_vec::<Pkcs7>(&plain)
        }
    };
    if old {
        return [header, encrypted].concat();
    }
    let base = sha512(&[&seed, &transformed, &[1]]);
    let key = |index: u64| sha512(&[&index.to_le_bytes(), &base]);
    let mut out = header.clone();
    out.extend(Sha256::digest(&header));
    out.extend(hmac(&key(u64::MAX), &[&header]));
    for (index, block) in (0u64..).zip(encrypted.chunks(1000).chain([&[][..]])) {
        let block = sized(block);
        out.extend(hmac(&key(index), &[&index.to_le_bytes(), &block]));
        out.extend(block);
    }
    out
}
