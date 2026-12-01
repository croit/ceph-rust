// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Ignored throughput micro benchmark of AES-256-XTS over 4 KiB sectors, single- and
//! multi-threaded through one shared cipher.
//!
//! Run: `cargo test -p xts --release -- --ignored --nocapture`.

use std::hint::black_box;
use std::time::Instant;
use xts::Xts256;

/// One data unit per call, as the LUKS data path uses it.
const SECTOR_SIZE: usize = 4096;
/// 1024 sectors = 4 MiB of payload per round.
const SECTORS: usize = 1024;
/// Timed rounds; each round encrypts or decrypts the whole buffer once.
const ROUNDS: u32 = 32;
/// Threads that share the cipher in the multi-threaded row.
const THREADS: usize = 8;

#[test]
#[ignore = "T4: micro benchmark; run with --release --ignored --nocapture"]
fn throughput_4k_sectors() {
    let mut key = [0u8; 64];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(7).wrapping_add(1);
    }
    let xts = Xts256::new(&key).unwrap();
    let mut buf = vec![0x5au8; SECTOR_SIZE * SECTORS];
    let bytes = buf.len() as f64;
    println!(
        "AES-256-XTS, {SECTOR_SIZE}-byte sectors, {:.0} MiB buffer, {ROUNDS} rounds per direction",
        bytes / (1 << 20) as f64
    );
    for (label, threads) in [("1 thread", 1usize), ("8 threads", THREADS)] {
        for (direction, decrypt) in [("encrypt", false), ("decrypt", true)] {
            // Warm up the code path before timing.
            measure(&xts, &mut buf, threads, decrypt, 1);
            let gbs = measure(&xts, &mut buf, threads, decrypt, ROUNDS);
            println!("{label}, 4K: {direction} {gbs:.2} GB/s");
        }
    }
}

/// Run `rounds` whole-buffer passes on `threads` threads and return the aggregate GB/s.
fn measure(xts: &Xts256, buf: &mut [u8], threads: usize, decrypt: bool, rounds: u32) -> f64 {
    let bytes = buf.len() as f64 * f64::from(rounds);
    let start = Instant::now();
    if threads == 1 {
        for _ in 0..rounds {
            apply(xts, buf, 0, decrypt);
        }
    } else {
        let per_thread = buf.len() / threads;
        std::thread::scope(|scope| {
            for (index, chunk) in buf.chunks_mut(per_thread).enumerate() {
                let first = (index * per_thread / SECTOR_SIZE) as u64;
                scope.spawn(move || {
                    for _ in 0..rounds {
                        apply(xts, chunk, first, decrypt);
                    }
                });
            }
        });
    }
    bytes / start.elapsed().as_secs_f64() / 1e9
}

fn apply(xts: &Xts256, buf: &mut [u8], first_sector: u64, decrypt: bool) {
    if decrypt {
        xts.decrypt_sectors(black_box(buf), SECTOR_SIZE, first_sector)
            .unwrap();
    } else {
        xts.encrypt_sectors(black_box(buf), SECTOR_SIZE, first_sector)
            .unwrap();
    }
}
