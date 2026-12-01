// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Concurrent use of one shared `&Xts256` from several threads.

use rand::{Rng, SeedableRng, rngs::StdRng};
use xts::Xts256;

/// The data unit the concurrent runs use.
const SECTOR_SIZE: usize = 4096;
/// Threads that share one cipher.
const THREADS: usize = 8;
/// Sectors in the shared buffer, a multiple of [`THREADS`].
const SECTORS: usize = THREADS * 64;

/// Eight threads encrypting and decrypting disjoint sectors of one buffer through a shared
/// `&Xts256` produce exactly the bytes a single-threaded run produces.
#[test]
fn concurrent_sectors_match_a_single_threaded_run() {
    let mut rng = StdRng::seed_from_u64(0x00c0_4ec7);
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);
    if key[..32] == key[32..] {
        key[32] ^= 1;
    }
    let first_sector = 0x1234_5678u64;
    let mut plaintext = vec![0u8; SECTOR_SIZE * SECTORS];
    rng.fill_bytes(&mut plaintext);

    let reference = {
        let mut buf = plaintext.clone();
        Xts256::new(&key)
            .unwrap()
            .encrypt_sectors(&mut buf, SECTOR_SIZE, first_sector)
            .unwrap();
        buf
    };

    let xts = Xts256::new(&key).unwrap();
    let mut buf = plaintext.clone();
    run(&xts, &mut buf, first_sector, false);
    assert_eq!(buf, reference, "concurrent encrypt matches one thread");

    run(&xts, &mut buf, first_sector, true);
    assert_eq!(buf, plaintext, "concurrent decrypt restores the plaintext");
}

/// Split the buffer into one contiguous run of sectors per thread.
fn run(xts: &Xts256, buf: &mut [u8], first_sector: u64, decrypt: bool) {
    let per_thread = buf.len() / THREADS / SECTOR_SIZE;
    std::thread::scope(|scope| {
        for (index, chunk) in buf.chunks_mut(per_thread * SECTOR_SIZE).enumerate() {
            let first = first_sector + (index * per_thread) as u64;
            scope.spawn(move || {
                if decrypt {
                    xts.decrypt_sectors(chunk, SECTOR_SIZE, first).unwrap();
                } else {
                    xts.encrypt_sectors(chunk, SECTOR_SIZE, first).unwrap();
                }
            });
        }
    });
}
