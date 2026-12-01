// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Known-answer, round-trip and argument-validation tests for [`xts::Xts256`].

use rand::{Rng, SeedableRng, rngs::StdRng};
use xts::{Error, Xts256};

/// Decode a hex string into bytes; test vectors are stored as hex text.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("not a lowercase hex digit"),
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect()
}

/// Key of the IEEE 1619 XTS-AES-256 vector: two independent AES-256 halves.
const VECTOR_KEY: &str = concat!(
    "2718281828459045235360287471352662497757247093699959574966967627",
    "3141592653589793238462643383279502884197169399375105820974944592",
);

/// Plaintext of the IEEE 1619 XTS-AES-256 vector (512 bytes).
const VECTOR_PLAINTEXT: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
);

/// Ciphertext of the IEEE 1619 XTS-AES-256 vector for data unit 255.
const VECTOR_CIPHERTEXT: &str = concat!(
    "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b",
    "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd",
    "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0",
    "c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca",
    "2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0",
    "b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f",
    "93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec",
    "583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a",
    "84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1",
    "505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae",
    "9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29",
    "a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac",
    "6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f",
    "645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385",
    "1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa",
    "773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151",
);

/// IEEE 1619 XTS-AES-256 known-answer vector 10: a 512-byte data unit with the tweak of sector
/// number 255 (`ff` then zeros in the `plain64` encoding).
#[test]
fn ieee_1619_xts_aes_256_vector() {
    let key: [u8; 64] = unhex(VECTOR_KEY).try_into().unwrap();
    let plaintext = unhex(VECTOR_PLAINTEXT);
    let ciphertext = unhex(VECTOR_CIPHERTEXT);
    assert_eq!(plaintext.len(), 512);
    let xts = Xts256::new(&key).unwrap();

    let mut unit = plaintext.clone();
    xts.encrypt_sector(&mut unit, 255).unwrap();
    assert_eq!(unit, ciphertext, "encrypt must match the vector");

    xts.decrypt_sector(&mut unit, 255).unwrap();
    assert_eq!(unit, plaintext, "decrypt must invert the vector");
}

/// A 64-byte key with independent halves for tests that only exercise argument handling.
fn distinct_key(seed: u8) -> [u8; 64] {
    let mut key = [seed; 64];
    key[32..].fill(seed.wrapping_add(1));
    key
}

/// A random 64-byte key with independent halves (the XTS requirement).
fn random_key(rng: &mut StdRng) -> [u8; 64] {
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);
    if key[..32] == key[32..] {
        key[32] ^= 1;
    }
    key
}

/// Batched calls round-trip every accepted sector size.
#[test]
fn batched_sectors_round_trip() {
    let mut rng = StdRng::seed_from_u64(0x1e50f4d);
    for sector_size in [512usize, 4096] {
        for sectors in [1usize, 2, 7, 16] {
            let key = random_key(&mut rng);
            let first_sector = rng.next_u64();
            let xts = Xts256::new(&key).unwrap();
            let mut buf = vec![0u8; sector_size * sectors];
            rng.fill_bytes(&mut buf);
            let plaintext = buf.clone();

            xts.encrypt_sectors(&mut buf, sector_size, first_sector)
                .unwrap();
            assert_ne!(buf, plaintext, "ciphertext must differ");
            xts.decrypt_sectors(&mut buf, sector_size, first_sector)
                .unwrap();
            assert_eq!(buf, plaintext, "round trip, {sector_size}-byte sectors");
        }
    }
}

/// Single-sector calls round-trip both accepted sizes, and each sector number selects its own
/// tweak: encrypting two adjacent sectors separately equals encrypting them as one batch.
#[test]
fn single_sectors_round_trip_and_match_batches() {
    let mut rng = StdRng::seed_from_u64(0x2b_ad_5e_ed);
    for sector_size in [512usize, 4096] {
        let key = random_key(&mut rng);
        let xts = Xts256::new(&key).unwrap();
        let mut plaintext = vec![0u8; sector_size * 2];
        rng.fill_bytes(&mut plaintext);

        let mut separate = plaintext.clone();
        xts.encrypt_sector(&mut separate[..sector_size], 9).unwrap();
        xts.encrypt_sector(&mut separate[sector_size..], 10)
            .unwrap();

        let mut batched = plaintext.clone();
        xts.encrypt_sectors(&mut batched, sector_size, 9).unwrap();
        assert_eq!(separate, batched, "sector tweaks are independent");

        xts.decrypt_sector(&mut separate[..sector_size], 9).unwrap();
        xts.decrypt_sector(&mut separate[sector_size..], 10)
            .unwrap();
        assert_eq!(separate, plaintext);
    }
}

/// Equal key halves are refused before any context is keyed.
#[test]
fn equal_key_halves_are_rejected() {
    let mut key = [0u8; 64];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let first_half: [u8; 32] = key[..32].try_into().unwrap();
    key[32..].copy_from_slice(&first_half);
    assert!(matches!(Xts256::new(&key), Err(Error::DuplicateKey)));
    key[63] ^= 1;
    assert!(Xts256::new(&key).is_ok());
}

/// The batch entry points accept exactly 512- and 4096-byte sectors, whole buffers and no wrap.
#[test]
fn batched_argument_validation() {
    let xts = Xts256::new(&distinct_key(7)).unwrap();
    for sector_size in [0usize, 256, 1024, 2048, 8192] {
        assert_eq!(
            xts.encrypt_sectors(&mut [0u8; 4096], sector_size, 0),
            Err(Error::BadSectorSize),
            "sector size {sector_size}"
        );
    }
    assert_eq!(
        xts.encrypt_sectors(&mut [0u8; 1000], 512, 0),
        Err(Error::BadSectorSize)
    );
    assert_eq!(
        xts.decrypt_sectors(&mut [0u8; 4096], 4096, u64::MAX),
        Ok(())
    );
    assert_eq!(
        xts.encrypt_sectors(&mut [0u8; 8192], 4096, u64::MAX),
        Err(Error::TweakOverflow)
    );
    assert_eq!(xts.encrypt_sectors(&mut [], 512, u64::MAX), Ok(()));
}

/// A single data unit must be a non-empty multiple of the AES block.
#[test]
fn sector_length_validation() {
    let xts = Xts256::new(&distinct_key(9)).unwrap();
    assert_eq!(xts.encrypt_sector(&mut [], 0), Err(Error::BadLength));
    assert_eq!(xts.encrypt_sector(&mut [0u8; 15], 0), Err(Error::BadLength));
    assert_eq!(
        xts.decrypt_sector(&mut [0u8; 16], 0),
        Ok(()),
        "one AES block is a valid data unit"
    );
}

/// Errors are ordinary `std::error::Error` values; the cipher type's Debug output hides the key.
#[test]
fn error_and_debug_surfaces() {
    fn assert_error<E: std::error::Error>(_: &E) {}
    assert_error(&Error::DuplicateKey);
    assert!(!Error::BadLength.to_string().is_empty());
    let xts = Xts256::new(&distinct_key(3)).unwrap();
    assert_eq!(format!("{xts:?}"), "Xts256(..)");
}
