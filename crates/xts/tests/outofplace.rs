// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Out-of-place batch encryption ([`xts::Xts256::encrypt_sectors_into`]): one pass, no copy, the same
//! bytes as encrypting a copy in place, and the source left untouched.

use rand::{Rng, SeedableRng, rngs::StdRng};
use xts::{Error, Xts256};

/// The two accepted data unit sizes.
const SECTOR_SIZES: [usize; 2] = [512, 4096];

/// A random 64-byte key with independent halves (the XTS requirement).
fn random_key(rng: &mut StdRng) -> [u8; 64] {
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);
    if key[..32] == key[32..] {
        key[32] ^= 1;
    }
    key
}

/// A key with independent halves for tests that only exercise argument handling.
fn distinct_key(seed: u8) -> [u8; 64] {
    let mut key = [seed; 64];
    key[32..].fill(seed.wrapping_add(1));
    key
}

/// Out of place equals encrypting a copy in place, for both sector sizes, batch sizes from one unit to
/// 1024 units, and first sector numbers that include a crossing of the 32-bit unit boundary. The source
/// buffer is never modified.
#[test]
fn out_of_place_matches_in_place() {
    let mut rng = StdRng::seed_from_u64(0x0f_0f_0f);
    for sector_size in SECTOR_SIZES {
        for sectors in [1usize, 2, 8, 1024] {
            for first in [0u64, 1, 255, 0x1_0000_0000, u64::MAX - (sectors as u64 - 1)] {
                let key = random_key(&mut rng);
                let xts = Xts256::new(&key).unwrap();
                let mut plaintext = vec![0u8; sector_size * sectors];
                rng.fill_bytes(&mut plaintext);
                let original = plaintext.clone();

                let mut in_place = plaintext.clone();
                xts.encrypt_sectors(&mut in_place, sector_size, first)
                    .unwrap();

                let mut out_of_place = vec![0xa5u8; plaintext.len()];
                xts.encrypt_sectors_into(&plaintext, &mut out_of_place, sector_size, first)
                    .unwrap();
                assert_eq!(
                    out_of_place, in_place,
                    "{sector_size}-byte sectors x{sectors} at {first}"
                );
                assert_eq!(plaintext, original, "the source buffer must stay unchanged");
            }
        }
    }
}

/// The out-of-place ciphertext decrypts in place (the read path) back to the source.
#[test]
fn out_of_place_round_trips_in_place_decrypt() {
    let mut rng = StdRng::seed_from_u64(0x0f_0f_0f_0f);
    for sector_size in SECTOR_SIZES {
        for sectors in [1usize, 2, 8, 1024] {
            let xts = Xts256::new(&random_key(&mut rng)).unwrap();
            let first = 0x1_0000_0000 + 7;
            let mut plaintext = vec![0u8; sector_size * sectors];
            rng.fill_bytes(&mut plaintext);

            let mut ciphertext = vec![0u8; plaintext.len()];
            xts.encrypt_sectors_into(&plaintext, &mut ciphertext, sector_size, first)
                .unwrap();
            assert_ne!(ciphertext, plaintext, "ciphertext must differ");
            xts.decrypt_sectors(&mut ciphertext, sector_size, first)
                .unwrap();
            assert_eq!(
                ciphertext, plaintext,
                "{sector_size}-byte sectors x{sectors}"
            );
        }
    }
}

/// The batch entry point accepts exactly equal lengths, 512- and 4096-byte sectors, whole buffers and a
/// sector range that does not wrap; an empty batch is a no-op.
#[test]
fn out_of_place_argument_validation() {
    let xts = Xts256::new(&distinct_key(7)).unwrap();

    let src = [0u8; 4096];
    assert_eq!(
        xts.encrypt_sectors_into(&src, &mut [0u8; 2048], 4096, 0),
        Err(Error::MismatchedLengths),
        "destination shorter than the source"
    );
    assert_eq!(
        xts.encrypt_sectors_into(&src, &mut [0u8; 8192], 4096, 0),
        Err(Error::MismatchedLengths),
        "destination longer than the source"
    );

    for sector_size in [0usize, 256, 1024, 2048, 8192] {
        assert_eq!(
            xts.encrypt_sectors_into(&src, &mut [0u8; 4096], sector_size, 0),
            Err(Error::BadSectorSize),
            "sector size {sector_size}"
        );
    }
    assert_eq!(
        xts.encrypt_sectors_into(&[0u8; 1000], &mut [0u8; 1000], 512, 0),
        Err(Error::BadSectorSize),
        "not a whole number of sectors"
    );

    assert_eq!(
        xts.encrypt_sectors_into(&[0u8; 4096], &mut [0u8; 4096], 4096, u64::MAX),
        Ok(())
    );
    assert_eq!(
        xts.encrypt_sectors_into(&[0u8; 8192], &mut [0u8; 8192], 4096, u64::MAX),
        Err(Error::TweakOverflow)
    );
    assert_eq!(
        xts.encrypt_sectors_into(&[], &mut [], 4096, u64::MAX),
        Ok(())
    );
}
