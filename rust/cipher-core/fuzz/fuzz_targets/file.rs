// SPDX-License-Identifier: GPL-3.0-only
//! Whole files as they come. The header hash of KDBX 4 is put right first, so
//! that changed KDF parameters are looked at and not just refused.
#![no_main]

use cipher_core::kdbx::Header;
use cipher_core::{kdf_seed, Credentials, KdfSeed, Limits, Safe};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    let mut file = data.to_vec();
    let _ = kdf_seed(&file);
    if let Ok((header, length)) = Header::parse(&file) {
        assert_eq!(header.to_bytes().unwrap(), &file[..length]);
        if header.version.major == 4 && file.len() >= length + 32 {
            let hash = Sha256::digest(&file[..length]);
            file[length..length + 32].copy_from_slice(&hash);
        }
    }
    let limits = Limits {
        max_payload: 1 << 20,
        max_argon2_memory: 1 << 20,
        max_argon2_iterations: 8,
        max_argon2_parallelism: 4,
        max_argon2_work: 4 << 20,
        max_aes_rounds: 1000,
    };
    if let Ok(mut safe) = Safe::open_with_limits(&file, Credentials::password("p"), limits) {
        safe.serialize(KdfSeed::Keep).expect("opened but not saved");
    }
});
